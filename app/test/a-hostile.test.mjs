// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// Category A: hostile values. Odd file names, folders where files are expected, symlinks pointing outside the
// data folder, names in the database that try to leave their folder, and bad RETENTION_DAYS values.

import { test } from "node:test";
import assert from "node:assert/strict";
import fsp from "node:fs/promises";
import path from "node:path";
import * as C from "../dist/cleanup.js";
// Namespace import: a missing export is undefined (the test fails) instead of breaking the whole file.
const { applyRetention, cleanIncoming, deleteCapture, parseRetentionDays, requestRerun, requeueInterrupted, sweepOrphans, sweepWork } = C;
import { makeEnv } from "./helpers.mjs";

// ------------------------------------------------------------ RETENTION_DAYS

test("A1 parseRetentionDays: valid whole numbers 0..36500 are kept, without an error", () => {
  for (const [raw, want] of [["0", 0], ["1", 1], ["7", 7], ["36500", 36500], [undefined, 0], ["", 0]]) {
    const logs = [];
    assert.equal(parseRetentionDays(raw, (m) => logs.push(m)), want, `input ${JSON.stringify(raw)}`);
    assert.equal(logs.length, 0, `no error for ${JSON.stringify(raw)}`);
  }
});

test("A2 parseRetentionDays: bad values mean 0 (off) and log one error", () => {
  for (const raw of ["-1", "0.5", "1.5", "abc", "Infinity", "-Infinity", "1e9", "36501", "NaN", "7days", "0x10", " ", "1e3"]) {
    const logs = [];
    const got = parseRetentionDays(raw, (m) => logs.push(m));
    assert.equal(got, 0, `input ${JSON.stringify(raw)} gave ${got}`);
    assert.equal(logs.length, 1, `exactly one error logged for ${JSON.stringify(raw)} (got ${logs.length})`);
  }
});

test("A3 applyRetention with a non-integer or non-positive day count does nothing and sends no SQL", async () => {
  const env = await makeEnv();
  try {
    await env.capture({ status: "done", ageDays: 100 });
    for (const days of [0, -1, 0.5, Infinity, NaN]) {
      env.db.calls.length = 0;
      const n = await applyRetention(env.deps, days);
      assert.equal(n, 0, `days=${days}`);
      assert.equal(env.db.calls.length, 0, `no query for days=${days}`);
    }
    assert.equal(env.db.captures.size, 1);
  } finally {
    await env.cleanup();
  }
});

// ------------------------------------------------------------ odd names

const ODD = ["résumé-日本語.pcapng", "line\nbreak.pcap", "tab\there.pcap", " leading-space", "-dash", "...dots", "%41%2e.pcap", "emoji-😀.pcap", "x".repeat(240)];

test("A4 sweepOrphans keeps referenced odd names and removes unreferenced ones", async () => {
  const env = await makeEnv();
  try {
    for (const n of ODD) {
      await fsp.writeFile(path.join(env.dirs.captures, n), "kept");
      await env.capture({ stored_name: n, report: false });
      await fsp.writeFile(path.join(env.dirs.captures, `orphan-${n}`.slice(0, 250)), "orphan");
      await fsp.writeFile(path.join(env.dirs.reports, `orphan-${n}`.slice(0, 250)), "orphan");
    }
    await sweepOrphans(env.deps);
    assert.deepEqual(env.ls(env.dirs.captures), [...ODD].sort());
    assert.deepEqual(env.ls(env.dirs.reports), []);
  } finally {
    await env.cleanup();
  }
});

test("A5 folder where a file is expected: sweep keeps a referenced folder, removes an orphan folder, delete removes it", async () => {
  const env = await makeEnv();
  try {
    await fsp.mkdir(path.join(env.dirs.captures, "ref-dir", "sub"), { recursive: true });
    await fsp.writeFile(path.join(env.dirs.captures, "ref-dir", "sub", "f"), "x");
    const c = await env.capture({ stored_name: "ref-dir", report: false });
    await fsp.mkdir(path.join(env.dirs.reports, "orphan-dir", "deep"), { recursive: true });
    await fsp.writeFile(path.join(env.dirs.reports, "orphan-dir", "deep", "f"), "x");
    await sweepOrphans(env.deps);
    assert.ok(env.exists(path.join(env.dirs.captures, "ref-dir")), "referenced folder kept");
    assert.ok(!env.exists(path.join(env.dirs.reports, "orphan-dir")), "orphan folder removed");
    assert.equal(await deleteCapture(env.deps, c.id), true);
    assert.ok(!env.db.captures.has(c.id), "row deleted");
    assert.ok(!env.exists(path.join(env.dirs.captures, "ref-dir")), "folder removed by delete");
  } finally {
    await env.cleanup();
  }
});

test("A6 names in the database that try to leave their folder never touch anything outside it", async () => {
  for (const bad of ["..", ".", "", "../outside/sentinel", "../../outside", "/etc/passwd", "a/../../.."]) {
    const env = await makeEnv();
    try {
      const keepCap = path.join(env.dirs.captures, "keep.pcap");
      await fsp.writeFile(keepCap, "x");
      await env.capture({ stored_name: "keep.pcap", report: false });
      const c = await env.capture({ stored_name: bad, file_name: bad });
      const ok = await deleteCapture(env.deps, c.id);
      assert.equal(ok, true, `delete answered true for ${JSON.stringify(bad)}`);
      assert.ok(!env.db.captures.has(c.id), `row deleted for ${JSON.stringify(bad)}`);
      assert.ok(env.outsideIntact(), `outside untouched for ${JSON.stringify(bad)}`);
      for (const d of Object.values(env.dirs)) assert.ok(env.exists(d), `${d} still there for ${JSON.stringify(bad)}`);
      assert.ok(env.exists(keepCap), `other capture kept for ${JSON.stringify(bad)}`);
    } finally {
      await env.cleanup();
    }
  }
});

test("A7 a stored name of '..' or '.' never counts as a present capture file (requeue fails it, re-run answers 410)", async () => {
  for (const bad of ["..", ".", ""]) {
    const env = await makeEnv();
    try {
      const q = await env.capture({ status: "queued", stored_name: bad, report: false });
      await requeueInterrupted(env.deps);
      assert.equal(env.db.captures.get(q.id).status, "failed", `requeue of ${JSON.stringify(bad)}`);
      assert.deepEqual(env.state.queue, []);
      const d = await env.capture({ status: "done", stored_name: bad, report: false });
      const r = await requestRerun(env.deps, d.id);
      assert.equal(r.status, 410, `re-run of ${JSON.stringify(bad)}`);
    } finally {
      await env.cleanup();
    }
  }
});

// ------------------------------------------------------------ symlinks

test("A8 symlinks pointing outside are removed as links, never followed (sweep, incoming, delete)", async () => {
  const env = await makeEnv();
  try {
    const out = env.outside;
    await fsp.symlink(path.join(out, "sentinel"), path.join(env.dirs.captures, "orphan-link-file"));
    await fsp.symlink(path.join(out, "dir"), path.join(env.dirs.reports, "orphan-link-dir"));
    await fsp.mkdir(path.join(env.dirs.captures, "orphan-dir"));
    await fsp.symlink(path.join(out, "dir"), path.join(env.dirs.captures, "orphan-dir", "inner-link"));
    await fsp.symlink(path.join(out, "dir"), path.join(env.dirs.incoming, "in-link"));
    // A referenced capture whose file is a symlink to outside.
    await fsp.symlink(path.join(out, "sentinel"), path.join(env.dirs.captures, "ref-link"));
    const c = await env.capture({ stored_name: "ref-link", report: false });
    await sweepOrphans(env.deps);
    await cleanIncoming(env.deps);
    assert.ok(env.outsideIntact(), "outside untouched after sweeps");
    assert.deepEqual(env.ls(env.dirs.captures), ["ref-link"]);
    assert.deepEqual(env.ls(env.dirs.reports), []);
    assert.deepEqual(env.ls(env.dirs.incoming), []);
    assert.equal(await deleteCapture(env.deps, c.id), true);
    assert.ok(!env.exists(path.join(env.dirs.captures, "ref-link")), "link removed by delete");
    assert.ok(env.outsideIntact(), "outside untouched after delete");
  } finally {
    await env.cleanup();
  }
});

// fs.rm itself never follows a symlink (with or without recursive), so a removeEntry that dropped lstat and always
// called rm recursively would behave the same; that variant cannot be told apart here. What can be: a version that
// looked at the target (stat instead of lstat) fails on dangling links (ENOENT, so they would be left behind) and
// treats a link to a folder as a folder. These cases pin that down, plus the outcome that matters: the target
// outside the data folder is untouched and the link itself is gone.
test("A8c dangling links and links to outside folders are removed as links by every cleanup path", async () => {
  const env = await makeEnv();
  try {
    const out = env.outside;
    const missing = path.join(out, "does-not-exist");
    await fsp.symlink(missing, path.join(env.dirs.captures, "orphan-dangling"));
    await fsp.symlink(missing, path.join(env.dirs.reports, "orphan-dangling"));
    await fsp.symlink(missing, path.join(env.dirs.incoming, "in-dangling"));
    await fsp.symlink(missing, path.join(env.dirs.work, "91"));
    await fsp.symlink(path.join(out, "dir"), path.join(env.dirs.work, "92"));
    // A referenced capture whose file is a dangling link, and whose report file is a link to an outside folder.
    await fsp.symlink(missing, path.join(env.dirs.captures, "ref-dangling"));
    await fsp.symlink(path.join(out, "dir"), path.join(env.dirs.reports, "ref-report-link"));
    const c = await env.capture({ stored_name: "ref-dangling", file_name: "ref-report-link" });
    await sweepOrphans(env.deps);
    await cleanIncoming(env.deps);
    await sweepWork(env.deps);
    assert.deepEqual(env.ls(env.dirs.captures), ["ref-dangling"], "orphan dangling link removed, referenced one kept");
    assert.deepEqual(env.ls(env.dirs.reports), ["ref-report-link"]);
    assert.deepEqual(env.ls(env.dirs.incoming), []);
    assert.deepEqual(env.ls(env.dirs.work), []);
    assert.ok(env.outsideIntact(), "outside untouched after sweeps");
    assert.equal(await deleteCapture(env.deps, c.id), true);
    assert.deepEqual(env.ls(env.dirs.captures), [], "dangling capture link removed by delete");
    assert.deepEqual(env.ls(env.dirs.reports), [], "report link removed by delete");
    assert.ok(env.outsideIntact(), "outside untouched after delete");
    assert.ok(!env.logs.some((l) => l.includes("could not remove")), `no removal errors: ${env.logs.join(" | ")}`);
  } finally {
    await env.cleanup();
  }
});


test("A8b sweepWork removes a work/ symlink pointing outside as a link, never following it", async () => {
  const env = await makeEnv();
  try {
    await fsp.symlink(path.join(env.outside, "dir"), path.join(env.dirs.work, "77"));
    await fsp.symlink(path.join(env.outside, "sentinel"), path.join(env.dirs.work, "78"));
    await sweepWork(env.deps);
    assert.deepEqual(env.ls(env.dirs.work), []);
    assert.ok(env.outsideIntact());
  } finally {
    await env.cleanup();
  }
});

// ------------------------------------------------------------ incoming/

test("A9 cleanIncoming removes files, folders, odd names and links without throwing", async () => {
  const env = await makeEnv();
  try {
    await fsp.writeFile(path.join(env.dirs.incoming, "partial"), "x");
    await fsp.mkdir(path.join(env.dirs.incoming, "a-folder", "sub"), { recursive: true });
    await fsp.writeFile(path.join(env.dirs.incoming, "a-folder", "sub", "f"), "x");
    await fsp.writeFile(path.join(env.dirs.incoming, "new\nline-日本"), "x");
    await fsp.symlink(path.join(env.outside, "sentinel"), path.join(env.dirs.incoming, "link"));
    await cleanIncoming(env.deps);
    assert.deepEqual(env.ls(env.dirs.incoming), []);
    assert.ok(env.outsideIntact());
  } finally {
    await env.cleanup();
  }
});
