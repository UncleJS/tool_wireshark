// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// Category C: property tests with fast-check.

import { test } from "node:test";
import assert from "node:assert/strict";
import fsp from "node:fs/promises";
import path from "node:path";
import fc from "fast-check";
import * as C from "../dist/cleanup.js";
import { makeEnv } from "./helpers.mjs";

const { applyRetention, parseRetentionDays, pruneExpired, sweepOrphans } = C;

const CHARS = ["a", "b", "Z", "0", "9", ".", "-", "_", " ", "é", "日", "😀", "\n", "\t", "%", "#", "$", "\\", "'", '"'];
/** File names a folder can hold: odd characters, never "." or "..". */
const nameArb = fc
  .array(fc.constantFrom(...CHARS), { minLength: 1, maxLength: 12 })
  .map((a) => a.join(""))
  .filter((n) => n !== "." && n !== "..");

/** A set of distinct names, each either referenced by a row or not, in captures/ or reports/. */
const layoutArb = fc.uniqueArray(fc.record({ name: nameArb, referenced: fc.boolean(), inReports: fc.boolean() }), { selector: (e) => e.name, maxLength: 12 });

async function build(layout) {
  const env = await makeEnv();
  for (const e of layout) {
    await fsp.writeFile(path.join(e.inReports ? env.dirs.reports : env.dirs.captures, e.name), "x");
    if (e.referenced) {
      if (e.inReports) await env.capture({ stored_name: `none-${e.name}`, file: false, file_name: e.name });
      else await env.capture({ stored_name: e.name, report: false });
    }
  }
  return env;
}

const listing = (env) => ({ captures: env.ls(env.dirs.captures), reports: env.ls(env.dirs.reports) });

test("C1 sweepOrphans never removes a referenced name, removes every unreferenced one, and skips an empty DB", async () => {
  await fc.assert(
    fc.asyncProperty(layoutArb, async (layout) => {
      const env = await build(layout);
      try {
        await sweepOrphans(env.deps);
        const l = listing(env);
        const has = (e) => (e.inReports ? l.reports : l.captures).includes(e.name);
        for (const e of layout) if (e.referenced) assert.ok(has(e), `referenced ${JSON.stringify(e.name)} removed`);
        if (env.db.captures.size === 0) {
          for (const e of layout) assert.ok(has(e), `empty DB: ${JSON.stringify(e.name)} removed`);
        } else {
          for (const e of layout) if (!e.referenced) assert.ok(!has(e), `orphan ${JSON.stringify(e.name)} kept`);
        }
      } finally {
        await env.cleanup();
      }
    }),
    { numRuns: 60 },
  );
});

test("C2 sweepOrphans is idempotent: a second run removes nothing more", async () => {
  await fc.assert(
    fc.asyncProperty(layoutArb, async (layout) => {
      const env = await build(layout);
      try {
        await sweepOrphans(env.deps);
        const first = listing(env);
        const n = await sweepOrphans(env.deps);
        assert.equal(n, 0);
        assert.deepEqual(listing(env), first);
      } finally {
        await env.cleanup();
      }
    }),
    { numRuns: 40 },
  );
});

const capArb = fc.record({
  status: fc.constantFrom("queued", "processing", "done", "failed"),
  ageDays: fc.integer({ min: 0, max: 30 }),
  member: fc.constantFrom("none", "none", "queue", "current", "rerunning"),
});

test("C3 retention never deletes queued, processing, current, queued-in-memory or re-running captures, and counts truly", async () => {
  await fc.assert(
    fc.asyncProperty(fc.array(capArb, { maxLength: 10 }), fc.integer({ min: 1, max: 20 }), async (caps, days) => {
      const env = await makeEnv();
      try {
        const made = [];
        let currentSet = false;
        for (const c of caps) {
          const m = await env.capture({ status: c.status, ageDays: c.ageDays });
          let member = c.member;
          if (member === "current" && currentSet) member = "none";
          if (member === "queue") env.state.queue.push(m.id);
          if (member === "current") (env.setCurrent(m.id), (currentSet = true));
          if (member === "rerunning") env.state.rerunning.add(m.id);
          made.push({ ...c, member, id: m.id });
        }
        const n = await applyRetention(env.deps, days);
        let deleted = 0;
        for (const c of made) {
          const gone = !env.db.captures.has(c.id);
          if (gone) deleted++;
          const protectedCap = c.status === "queued" || c.status === "processing" || c.member !== "none";
          const eligible = !protectedCap && c.ageDays > days;
          if (protectedCap) assert.ok(!gone, `protected capture ${JSON.stringify(c)} deleted`);
          assert.equal(gone, eligible, `capture ${JSON.stringify(c)} days=${days}`);
          if (c.member === "queue") assert.ok(env.state.queue.includes(c.id), "queue entry removed");
        }
        assert.equal(n, deleted, "returned count equals real deletions");
      } finally {
        await env.cleanup();
      }
    }),
    { numRuns: 80 },
  );
});

test("C4 pruneExpired keeps exactly the entries that are alive", () => {
  fc.assert(
    fc.property(fc.array(fc.tuple(fc.string(), fc.integer({ min: -1000, max: 1000 })), { maxLength: 50 }), fc.integer({ min: -1000, max: 1000 }), (entries, threshold) => {
      const map = new Map(entries);
      const expected = [...map].filter(([, v]) => v >= threshold).map(([k]) => k);
      const removed = pruneExpired(map, (v) => v >= threshold);
      assert.deepEqual([...map.keys()], expected);
      assert.equal(removed, new Map(entries).size - expected.length);
    }),
  );
});

test("C5 parseRetentionDays always returns a whole number from 0 to 36500, and the value itself when valid", () => {
  const raw = fc.oneof(
    fc.string(),
    fc.integer({ min: -100000, max: 100000 }).map(String),
    fc.double().map(String),
    fc.constantFrom("Infinity", "-Infinity", "NaN", "1e9", "0.5", "", " 7 ", "007", "+5"),
  );
  fc.assert(
    fc.property(raw, (s) => {
      const n = parseRetentionDays(s, () => {});
      assert.ok(Number.isInteger(n) && n >= 0 && n <= 36500, `${JSON.stringify(s)} gave ${n}`);
      if (/^\d+$/.test(s) && Number(s) <= 36500) assert.equal(n, Number(s));
    }),
    { numRuns: 500 },
  );
});
