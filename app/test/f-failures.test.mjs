// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// Category F: failures. rm throwing EACCES/EBUSY, the database failing halfway, a failed report save, the empty or
// wrong database guard, stray work folders, and the login-failure map under a flood of addresses.

import { test } from "node:test";
import assert from "node:assert/strict";
import fsp from "node:fs/promises";
import path from "node:path";
import * as C from "../dist/cleanup.js";
import { faultyFs, makeEnv } from "./helpers.mjs";

const { applyRetention, cleanIncoming, pruneFailures, realFs, recordFailure, requeueInterrupted, saveReport, sweepOrphans, sweepWork } = C;

// ------------------------------------------------------------ rm failing mid-loop

test("F1 sweepOrphans: an EACCES on one orphan does not stop the others and does not throw", async () => {
  const env = await makeEnv({ fsOps: faultyFs((p) => p.endsWith("orphan-2"), "EACCES") });
  try {
    await env.capture({});
    for (const i of [1, 2, 3]) await fsp.writeFile(path.join(env.dirs.captures, `orphan-${i}`), "x");
    await fsp.writeFile(path.join(env.dirs.reports, "orphan-4"), "x");
    await sweepOrphans(env.deps);
    assert.ok(!env.exists(path.join(env.dirs.captures, "orphan-1")));
    assert.ok(env.exists(path.join(env.dirs.captures, "orphan-2")), "the one that failed is still there");
    assert.ok(!env.exists(path.join(env.dirs.captures, "orphan-3")));
    assert.ok(!env.exists(path.join(env.dirs.reports, "orphan-4")));
  } finally {
    await env.cleanup();
  }
});

test("F2 cleanIncoming: EBUSY on one entry does not stop the others and never throws", async () => {
  const env = await makeEnv({ fsOps: faultyFs((p) => p.endsWith("busy"), "EBUSY") });
  try {
    for (const n of ["a", "busy", "c"]) await fsp.writeFile(path.join(env.dirs.incoming, n), "x");
    await fsp.mkdir(path.join(env.dirs.incoming, "d", "e"), { recursive: true });
    await cleanIncoming(env.deps);
    assert.deepEqual(env.ls(env.dirs.incoming), ["busy"]);
  } finally {
    await env.cleanup();
  }
});

test("F3 cleanIncoming never throws even when the folder cannot be read", async () => {
  const env = await makeEnv({ fsOps: { ...realFs, readdir: async () => { throw Object.assign(new Error("EACCES: readdir"), { code: "EACCES" }); } } });
  try {
    await cleanIncoming(env.deps);
  } finally {
    await env.cleanup();
  }
});

test("F4 retention: an EACCES deleting one capture does not stop the rest; the count matches rows really removed", async () => {
  let victim = "";
  const env = await makeEnv({ fsOps: faultyFs((p) => victim !== "" && p.endsWith(victim), "EACCES") });
  try {
    const caps = [];
    for (let i = 0; i < 4; i++) caps.push(await env.capture({ status: "done", ageDays: 10 }));
    victim = caps[1].stored;
    const n = await applyRetention(env.deps, 1);
    for (const i of [0, 2, 3]) {
      assert.ok(!env.db.captures.has(caps[i].id), `capture ${i} row deleted`);
      assert.ok(!env.exists(path.join(env.dirs.captures, caps[i].stored)), `capture ${i} file deleted`);
    }
    const rowsGone = caps.filter((c) => !env.db.captures.has(c.id)).length;
    assert.equal(n, rowsGone, `returned ${n}, rows gone ${rowsGone}`);
  } finally {
    await env.cleanup();
  }
});

test("F5 retention: the DB failing on one DELETE leaves that capture whole (row and files) and the rest deleted", async () => {
  const env = await makeEnv();
  try {
    const caps = [];
    for (let i = 0; i < 4; i++) caps.push(await env.capture({ status: "done", ageDays: 10 }));
    env.db.hook = async (sql, params) => {
      if (sql.startsWith("DELETE FROM captures") && params[0] === caps[1].id) throw new Error("Lost connection to server during query");
    };
    const n = await applyRetention(env.deps, 1);
    assert.equal(n, 3);
    assert.ok(env.db.captures.has(caps[1].id), "failed capture's row kept");
    assert.ok(env.exists(path.join(env.dirs.captures, caps[1].stored)), "a kept row still has its capture file");
    assert.ok(env.exists(path.join(env.dirs.reports, caps[1].report)), "a kept row still has its report file");
    for (const i of [0, 2, 3]) assert.ok(!env.db.captures.has(caps[i].id));
  } finally {
    await env.cleanup();
  }
});

test("F6 requeueInterrupted: the DB failing on one row does not stop the others; the failed one is not queued", async () => {
  const env = await makeEnv();
  try {
    const a = await env.capture({ status: "queued" });
    const b = await env.capture({ status: "processing" });
    const c = await env.capture({ status: "queued" });
    env.db.hook = async (sql, params) => {
      if (sql.startsWith("UPDATE captures") && params[params.length - 1] === b.id) throw new Error("Deadlock found");
    };
    await requeueInterrupted(env.deps);
    assert.deepEqual(env.state.queue, [a.id, c.id]);
    assert.equal(env.db.captures.get(c.id).status, "queued");
  } finally {
    await env.cleanup();
  }
});

// ------------------------------------------------------------ empty or wrong database

test("F7 sweepOrphans with an empty DB but files present deletes nothing and says it skipped", async () => {
  const env = await makeEnv();
  try {
    for (const n of ["a.pcapng", "b.pcap"]) await fsp.writeFile(path.join(env.dirs.captures, n), "x");
    await fsp.writeFile(path.join(env.dirs.reports, "1-a.md"), "x");
    const n = await sweepOrphans(env.deps);
    assert.equal(n, 0);
    assert.deepEqual(env.ls(env.dirs.captures), ["a.pcapng", "b.pcap"]);
    assert.deepEqual(env.ls(env.dirs.reports), ["1-a.md"]);
    assert.ok(env.logs.some((l) => l.includes("orphan sweep skipped")), `logs: ${JSON.stringify(env.logs)}`);
  } finally {
    await env.cleanup();
  }
});

test("F8 sweepOrphans: a failing DB query deletes nothing", async () => {
  const env = await makeEnv();
  try {
    await fsp.writeFile(path.join(env.dirs.captures, "a.pcapng"), "x");
    env.db.hook = async () => { throw new Error("Unknown database 'wireshark'"); };
    await sweepOrphans(env.deps).catch(() => {});
    assert.deepEqual(env.ls(env.dirs.captures), ["a.pcapng"]);
  } finally {
    await env.cleanup();
  }
});

// ------------------------------------------------------------ work/

test("F9 sweepWork removes work folders of captures that are not queued or processing, and logs the count", async () => {
  const env = await makeEnv();
  try {
    const q = await env.capture({ status: "queued" });
    const p = await env.capture({ status: "processing" });
    const d = await env.capture({ status: "done" });
    const f = await env.capture({ status: "failed" });
    for (const n of [q.id, p.id, d.id, f.id, 999, "junk", "1x"]) {
      await fsp.mkdir(path.join(env.dirs.work, String(n), "suricata"), { recursive: true });
      await fsp.writeFile(path.join(env.dirs.work, String(n), "suricata", "eve.json"), "{}");
    }
    await fsp.writeFile(path.join(env.dirs.work, "stray-file"), "x");
    const n = await sweepWork(env.deps);
    assert.deepEqual(env.ls(env.dirs.work), [String(q.id), String(p.id)].sort());
    assert.equal(n, 6);
    assert.ok(env.logs.some((l) => /work/.test(l) && /\b6\b/.test(l)), `logs: ${JSON.stringify(env.logs)}`);
  } finally {
    await env.cleanup();
  }
});

test("F10 sweepWork: EBUSY on one folder does not stop the others", async () => {
  const env = await makeEnv({ fsOps: faultyFs((p) => p.endsWith(`${path.sep}5`), "EBUSY") });
  try {
    await env.capture({ status: "done" });
    for (const n of [5, 6, 7]) await fsp.mkdir(path.join(env.dirs.work, String(n)));
    await sweepWork(env.deps);
    assert.deepEqual(env.ls(env.dirs.work), ["5"]);
  } finally {
    await env.cleanup();
  }
});

// ------------------------------------------------------------ report save (write, commit, rename)

test("F11 saveReport: a failed DB commit leaves no new report file and no temp file", async () => {
  const env = await makeEnv();
  try {
    await assert.rejects(saveReport(realFs, env.dirs.reports, "7-x.md", "# new", async () => { throw new Error("commit failed"); }), /commit failed/);
    assert.deepEqual(env.ls(env.dirs.reports), []);
  } finally {
    await env.cleanup();
  }
});

test("F12 saveReport on a re-run: a failed commit keeps the old report file unchanged", async () => {
  const env = await makeEnv();
  try {
    await fsp.writeFile(path.join(env.dirs.reports, "7-x.md"), "# old");
    await assert.rejects(saveReport(realFs, env.dirs.reports, "7-x.md", "# new", async () => { throw new Error("commit failed"); }));
    assert.deepEqual(env.ls(env.dirs.reports), ["7-x.md"]);
    assert.equal(await fsp.readFile(path.join(env.dirs.reports, "7-x.md"), "utf8"), "# old");
  } finally {
    await env.cleanup();
  }
});

test("F13 saveReport: the final name appears only after the commit, with the new content", async () => {
  const env = await makeEnv();
  try {
    let seenAtCommit = null;
    await saveReport(realFs, env.dirs.reports, "7-x.md", "# new", async () => {
      seenAtCommit = env.exists(path.join(env.dirs.reports, "7-x.md"));
    });
    assert.equal(seenAtCommit, false, "final file did not exist yet during the commit");
    assert.deepEqual(env.ls(env.dirs.reports), ["7-x.md"]);
    assert.equal(await fsp.readFile(path.join(env.dirs.reports, "7-x.md"), "utf8"), "# new");
  } finally {
    await env.cleanup();
  }
});

// ------------------------------------------------------------ login-failure map

test("F14 100k failed logins from distinct addresses stay bounded by the cap, keeping the newest", () => {
  const failures = new Map();
  const t0 = 1_000_000;
  for (let i = 0; i < 100_000; i++) recordFailure(failures, `2001:db8::${i.toString(16)}`, t0 + i);
  assert.ok(failures.size <= 10_000, `size ${failures.size}`);
  assert.ok(failures.has(`2001:db8::${(99_999).toString(16)}`), "newest kept");
  assert.ok(!failures.has("2001:db8::0"), "oldest dropped");
  const firsts = [...failures.values()].map((v) => v.first);
  const minKept = Math.min(...firsts);
  for (let i = 0; i < 100_000 - failures.size; i++) assert.ok(t0 + i <= minKept);
});

test("F15 pruneFailures (the 10-minute timer) drops expired entries and enforces the cap on an oversized map", () => {
  const failures = new Map();
  const now = 10_000_000;
  for (let i = 0; i < 30_000; i++) failures.set(`ip${i}`, { count: 1, first: now - 1000 + (i % 1000) });
  failures.set("old", { count: 5, first: now - 16 * 60 * 1000 });
  pruneFailures(failures, now);
  assert.ok(!failures.has("old"), "expired entry dropped");
  assert.ok(failures.size <= 10_000, `size ${failures.size}`);
});

test("F16 recordFailure still counts repeat offenders correctly", () => {
  const failures = new Map();
  for (let i = 0; i < 12; i++) recordFailure(failures, "1.2.3.4", 1000 + i);
  assert.deepEqual(failures.get("1.2.3.4"), { count: 12, first: 1000 });
});
