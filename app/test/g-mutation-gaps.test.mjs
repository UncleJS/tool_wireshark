// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// Category G: exact boundaries and side effects that a mutation run showed the other categories did not pin down:
// session expiry, the login-failure window and cap, the re-run busy check, and who may clear a `deleting` mark.

import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import fc from "fast-check";
import * as C from "../dist/cleanup.js";
import { gate, makeEnv, tick } from "./helpers.mjs";

const { FAIL_WINDOW_MS, applyRetention, deleteCapture, pruneFailures, recordFailure, requestRerun, sessionAlive } = C;

const MIN = 60 * 1000;
const IDLE = 30 * MIN;
const MAX = 12 * 60 * MIN;
const T0 = Date.UTC(2026, 11, 5, 8, 0, 0);

// ------------------------------------------------------------ sessions

test("G1 sessionAlive: idle exactly idleMs is dead, one millisecond less is alive", () => {
  const s = { created: T0, lastSeen: T0 + MIN };
  assert.equal(sessionAlive(s, s.lastSeen + IDLE, IDLE, MAX), false);
  assert.equal(sessionAlive(s, s.lastSeen + IDLE - 1, IDLE, MAX), true);
  assert.equal(sessionAlive(s, s.lastSeen + IDLE + 1, IDLE, MAX), false);
});

test("G2 sessionAlive: age exactly maxMs is dead, one millisecond less is alive (while not idle)", () => {
  const at = (now) => sessionAlive({ created: T0, lastSeen: now - 1000 }, now, IDLE, MAX);
  assert.equal(at(T0 + MAX), false);
  assert.equal(at(T0 + MAX - 1), true);
  assert.equal(at(T0 + MAX + 1), false);
});

test("G3 sessionAlive: a recently used but too old session is dead, a fresh but idle one is dead", () => {
  const now = T0 + MAX + 5 * MIN;
  assert.equal(sessionAlive({ created: T0, lastSeen: now - 1 }, now, IDLE, MAX), false, "too old, not idle");
  const now2 = T0 + IDLE + MIN;
  assert.equal(sessionAlive({ created: T0, lastSeen: T0 }, now2, IDLE, MAX), false, "young, idle too long");
  assert.equal(sessionAlive({ created: T0, lastSeen: T0 }, T0, IDLE, MAX), true, "just logged in");
});

test("G4 sessionAlive matches the reference rule for realistic timestamps", () => {
  fc.assert(
    fc.property(
      fc.integer({ min: 1_500_000_000_000, max: 2_000_000_000_000 }),
      fc.integer({ min: 0, max: 2 * MAX }),
      fc.integer({ min: 0, max: 2 * IDLE }),
      fc.integer({ min: 1, max: 2 * IDLE }),
      fc.integer({ min: 1, max: 2 * MAX }),
      (created, used, quiet, idleMs, maxMs) => {
        const lastSeen = created + used;
        const now = lastSeen + quiet;
        const expected = now - lastSeen < idleMs && now - created < maxMs;
        assert.equal(sessionAlive({ created, lastSeen }, now, idleMs, maxMs), expected);
      },
    ),
    { numRuns: 2000 },
  );
});

// ------------------------------------------------------------ login failures

test("G5 the failure window is 15 minutes: an entry exactly at the window is kept, one millisecond older is dropped", () => {
  assert.equal(FAIL_WINDOW_MS, 900_000);
  const now = T0;
  const failures = new Map([
    ["edge", { count: 3, first: now - 900_000 }],
    ["old", { count: 3, first: now - 900_001 }],
    ["fresh", { count: 1, first: now - 1000 }],
    ["new", { count: 1, first: now }],
  ]);
  assert.equal(pruneFailures(failures, now), 1);
  assert.deepEqual([...failures.keys()].sort(), ["edge", "fresh", "new"]);
});

test("G6 pruneFailures returns expired plus capped counts", () => {
  const now = T0;
  const failures = new Map();
  for (let i = 0; i < 3; i++) failures.set(`old${i}`, { count: 1, first: now - FAIL_WINDOW_MS - 1 - i });
  for (let i = 0; i < 12; i++) failures.set(`ip${i}`, { count: 1, first: now - i });
  // 3 expire; 12 remain over a cap of 10, so they go down to floor(10 * 0.9) = 9: 3 more.
  assert.equal(pruneFailures(failures, now, 10), 6);
  assert.equal(failures.size, 9);
});

test("G7 the cap drops nothing at exactly max entries", () => {
  const failures = new Map();
  for (let i = 0; i < 10; i++) failures.set(`ip${i}`, { count: 1, first: T0 - i });
  assert.equal(pruneFailures(failures, T0, 10), 0);
  assert.equal(failures.size, 10);
});

test("G8 one over max drops down to 90% of max, oldest first by first failure, not by insertion order", () => {
  const failures = new Map();
  // Inserted newest first, so the oldest are at the end of the map.
  for (let i = 0; i < 11; i++) failures.set(`ip${i}`, { count: 1, first: T0 - i * 1000 });
  assert.equal(pruneFailures(failures, T0, 10), 2);
  assert.equal(failures.size, 9);
  assert.ok(!failures.has("ip10") && !failures.has("ip9"), "the two oldest dropped");
  for (let i = 0; i < 9; i++) assert.ok(failures.has(`ip${i}`), `ip${i} kept`);
});

test("G9 the cap keeps the newest whatever the insertion order", () => {
  fc.assert(
    fc.property(fc.shuffledSubarray([...Array(25).keys()], { minLength: 25, maxLength: 25 }), (order) => {
      const failures = new Map();
      for (const i of order) failures.set(`ip${i}`, { count: 1, first: T0 - i });
      assert.equal(pruneFailures(failures, T0, 20), 25 - 18);
      assert.deepEqual([...failures.keys()].map((k) => Number(k.slice(2))).sort((a, b) => a - b), [...Array(18).keys()]);
    }),
    { numRuns: 200 },
  );
});

test("G10 recordFailure applies the cap", () => {
  const failures = new Map();
  for (let i = 0; i < 3; i++) recordFailure(failures, `ip${i}`, T0 + i, 3);
  assert.equal(failures.size, 3, "at max: nothing dropped");
  recordFailure(failures, "ip3", T0 + 3, 3);
  // 4 > 3: down to floor(3 * 0.9) = 2, the newest two.
  assert.deepEqual([...failures.keys()].sort(), ["ip2", "ip3"]);
});

// ------------------------------------------------------------ re-run busy check

async function busyCase(setup) {
  const env = await makeEnv();
  try {
    const c = await env.capture({ status: "done" });
    const other = await env.capture({ status: "done" });
    setup(env, c.id, other.id);
    const queueBefore = [...env.state.queue];
    const r = await requestRerun(env.deps, c.id);
    assert.equal(r.status, 409);
    assert.match(String(r.body.error), /already queued/);
    assert.deepEqual(env.state.queue, queueBefore, "queue unchanged");
    assert.equal(env.db.calls.length, 0, "no query sent");
    assert.equal(env.db.captures.get(c.id).status, "done");
    return env;
  } catch (err) {
    await env.cleanup();
    throw err;
  }
}

test("G11 re-run of the capture being analysed is 409 'already queued' and queues nothing", async () => {
  const env = await busyCase((e, id) => e.setCurrent(id));
  await env.cleanup();
});

test("G12 re-run of a queued capture is 409 'already queued' and it stays queued exactly once", async () => {
  const env = await busyCase((e, id, other) => e.state.queue.push(other, id));
  try {
    // Capture 1 is the one re-run, capture 2 the other queued one.
    assert.deepEqual(env.state.queue, [2, 1]);
  } finally {
    await env.cleanup();
  }
});

test("G13 re-run of a capture already being re-run is 409 'already queued' and leaves its mark", async () => {
  const env = await busyCase((e, id) => e.state.rerunning.add(id));
  try {
    assert.ok(env.state.rerunning.has(1), "the first re-run's mark is kept");
  } finally {
    await env.cleanup();
  }
});

test("G14 a successful re-run answers 202 with exactly { id }", async () => {
  const env = await makeEnv();
  try {
    const c = await env.capture({ status: "done" });
    const r = await requestRerun(env.deps, c.id);
    assert.deepEqual(r, { status: 202, body: { id: c.id } });
  } finally {
    await env.cleanup();
  }
});

// ------------------------------------------------------------ delete

test("G15 two deletes of one capture: only the first may clear the deleting mark", async () => {
  const env = await makeEnv();
  try {
    const c = await env.capture({ status: "done" });
    const g = gate();
    let held = false;
    env.db.hook = async (sql) => {
      if (!held && sql.startsWith("SELECT c.stored_name")) {
        held = true;
        await g.wait;
      }
    };
    const first = deleteCapture(env.deps, c.id);
    while (!held) await tick();
    assert.ok(env.state.deleting.has(c.id));
    // The second is not refused: it removes the row and files, but the mark is not its own.
    assert.equal(await deleteCapture(env.deps, c.id), true);
    assert.ok(!env.db.captures.has(c.id));
    assert.ok(env.state.deleting.has(c.id), "mark kept while the first removal still runs");
    const r = await requestRerun(env.deps, c.id);
    assert.equal(r.status, 409);
    assert.match(String(r.body.error), /being deleted/);
    g.open();
    assert.equal(await first, true);
    assert.equal(env.state.deleting.size, 0, "mark cleared by the first removal");
  } finally {
    await env.cleanup();
  }
});

test("G16 deleting a capture that is not queued leaves the queue alone", async () => {
  const env = await makeEnv();
  try {
    const a = await env.capture({ status: "queued" });
    const b = await env.capture({ status: "queued" });
    const c = await env.capture({ status: "done" });
    env.state.queue.push(a.id, b.id);
    assert.equal(await deleteCapture(env.deps, c.id), true);
    assert.deepEqual(env.state.queue, [a.id, b.id]);
    assert.ok(!env.db.captures.has(c.id));
  } finally {
    await env.cleanup();
  }
});

test("G17 deleting a queued capture takes it (only it) off the queue", async () => {
  const env = await makeEnv();
  try {
    const a = await env.capture({ status: "queued" });
    const b = await env.capture({ status: "queued" });
    const c = await env.capture({ status: "queued" });
    env.state.queue.push(a.id, b.id, c.id);
    assert.equal(await deleteCapture(env.deps, b.id), true);
    assert.deepEqual(env.state.queue, [a.id, c.id]);
  } finally {
    await env.cleanup();
  }
});

test("G18 deleting a capture with no row sends no DELETE and touches no file", async () => {
  const env = await makeEnv();
  try {
    const keep = await env.capture({ status: "done" });
    assert.equal(await deleteCapture(env.deps, 99), true);
    assert.ok(!env.db.calls.some((s) => s.startsWith("DELETE")), env.db.calls.join("\n"));
    assert.ok(env.db.captures.has(keep.id));
    assert.ok(env.exists(path.join(env.dirs.captures, keep.stored)));
    assert.equal(env.state.deleting.size, 0);
  } finally {
    await env.cleanup();
  }
});

test("G19 a row that vanishes between read and DELETE is not counted and its files are left to the remover", async () => {
  const env = await makeEnv();
  try {
    const c = await env.capture({ status: "done", ageDays: 10 });
    env.db.hook = async (sql, params) => {
      // Someone else removes the row (the files are theirs to remove) just before this DELETE runs.
      if (sql.startsWith("DELETE FROM captures")) env.db.captures.delete(params[0]);
    };
    assert.equal(await applyRetention(env.deps, 1), 0);
    assert.ok(env.exists(path.join(env.dirs.captures, c.stored)), "capture file not touched");
    assert.ok(env.exists(path.join(env.dirs.reports, c.report)), "report file not touched");
    assert.ok(!env.logs.some((l) => l === `capture ${c.id}: deleted`), env.logs.join("\n"));
    assert.equal(env.state.deleting.size, 0);
  } finally {
    await env.cleanup();
  }
});

test("G20 deleting the capture being analysed is refused before any query or deleting mark", async () => {
  const env = await makeEnv();
  try {
    const c = await env.capture({ status: "processing" });
    env.setCurrent(c.id);
    const marks = [];
    env.db.hook = async () => marks.push(env.state.deleting.has(c.id));
    assert.equal(await deleteCapture(env.deps, c.id), false);
    assert.equal(env.db.calls.length, 0, "no query sent");
    assert.deepEqual(marks, []);
    assert.ok(env.db.captures.has(c.id));
  } finally {
    await env.cleanup();
  }
});

test("G21 a DELETE that answers no result header counts as nothing deleted", async () => {
  const env = await makeEnv();
  try {
    const c = await env.capture({ status: "done", ageDays: 10 });
    const query = env.deps.query;
    const deps = { ...env.deps, query: async (sql, params) => (sql.startsWith("DELETE") ? undefined : query(sql, params)) };
    assert.equal(await applyRetention(deps, 1), 0);
    assert.equal(await deleteCapture(deps, c.id), true, "not busy: answered as gone");
    assert.ok(env.exists(path.join(env.dirs.captures, c.stored)), "capture file not touched");
    assert.equal(env.state.deleting.size, 0);
  } finally {
    await env.cleanup();
  }
});
