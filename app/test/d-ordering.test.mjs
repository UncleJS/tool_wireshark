// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// Category D: order of events. Retention and delete racing a re-run, two retentions at once, and a capture that
// crashes the app on every attempt (poison capture).

import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import * as C from "../dist/cleanup.js";
import { gate, makeEnv, tick } from "./helpers.mjs";

const { applyRetention, deleteCapture, markProcessing, requestRerun, requeueInterrupted } = C;

test("D1 retention while a re-run is between its checks and the queue push leaves the capture alone", async () => {
  const env = await makeEnv();
  try {
    const c = await env.capture({ status: "done", ageDays: 10 });
    const g = gate();
    env.db.hook = async (sql) => {
      if (sql.startsWith("SELECT stored_name FROM captures")) await g.wait;
    };
    const rerun = requestRerun(env.deps, c.id);
    await tick();
    assert.ok(env.state.rerunning.has(c.id));
    env.db.hook = null; // retention's own queries are not held
    const n = await applyRetention(env.deps, 1);
    assert.equal(n, 0, "retention skipped the re-running capture");
    assert.ok(env.db.captures.has(c.id), "row kept");
    g.open();
    const r = await rerun;
    assert.equal(r.status, 202);
    assert.deepEqual(env.state.queue, [c.id]);
    assert.ok(env.exists(path.join(env.dirs.captures, c.stored)), "capture file kept");
  } finally {
    await env.cleanup();
  }
});

test("D2 retention does not cancel a re-run that was queued while retention was busy with other captures", async () => {
  const env = await makeEnv();
  try {
    const a = await env.capture({ status: "done", ageDays: 10 });
    const b = await env.capture({ status: "done", ageDays: 10 });
    const g = gate();
    let held = false;
    env.db.hook = async (sql, params) => {
      // Hold retention's delete of capture a until the re-run of b has been queued.
      if (!held && sql.startsWith("SELECT c.stored_name") && params[0] === a.id) {
        held = true;
        await g.wait;
      }
    };
    const ret = applyRetention(env.deps, 1);
    while (!held) await tick();
    const r = await requestRerun(env.deps, b.id);
    assert.equal(r.status, 202);
    g.open();
    const n = await ret;
    assert.ok(!env.db.captures.has(a.id), "a deleted");
    assert.ok(env.db.captures.has(b.id), "b kept: it is queued for a re-run");
    assert.deepEqual(env.state.queue, [b.id], "b still queued");
    assert.ok(env.exists(path.join(env.dirs.captures, b.stored)), "b's file kept");
    assert.equal(n, 1, "only a counted");
  } finally {
    await env.cleanup();
  }
});

test("D3 a delete during a re-run is refused (409) and leaves no orphan", async () => {
  const env = await makeEnv();
  try {
    const c = await env.capture({ status: "done" });
    const g = gate();
    env.db.hook = async (sql) => {
      if (sql.startsWith("SELECT stored_name FROM captures")) await g.wait;
    };
    const rerun = requestRerun(env.deps, c.id);
    await tick();
    env.db.hook = null;
    assert.equal(await deleteCapture(env.deps, c.id), false, "delete refused while re-running");
    g.open();
    assert.equal((await rerun).status, 202);
    assert.ok(env.db.captures.has(c.id));
    assert.ok(env.exists(path.join(env.dirs.captures, c.stored)));
    assert.ok(env.exists(path.join(env.dirs.reports, c.report)));
  } finally {
    await env.cleanup();
  }
});

test("D4 two retention runs at once delete each capture once and count each once", async () => {
  const env = await makeEnv();
  try {
    const caps = [];
    for (let i = 0; i < 5; i++) caps.push(await env.capture({ status: i % 2 ? "failed" : "done", ageDays: 10 }));
    const keep = await env.capture({ status: "done", ageDays: 0 });
    const [n1, n2] = await Promise.all([applyRetention(env.deps, 1), applyRetention(env.deps, 1)]);
    assert.equal(n1 + n2, 5, `counts ${n1} + ${n2}`);
    const logged = env.logs
      .filter((l) => l.startsWith("retention: removed"))
      .reduce((s, l) => s + Number(/removed (\d+)/.exec(l)[1]), 0);
    assert.equal(logged, 5, "log totals 5");
    for (const c of caps) {
      assert.ok(!env.db.captures.has(c.id));
      assert.ok(!env.exists(path.join(env.dirs.captures, c.stored)));
    }
    assert.ok(env.db.captures.has(keep.id));
  } finally {
    await env.cleanup();
  }
});

test("D5 poison capture: after 3 interrupted attempts it is marked failed and not queued again", async () => {
  const env = await makeEnv();
  try {
    const c = await env.capture({ status: "queued", report: false });
    for (let crash = 1; crash <= 3; crash++) {
      await requeueInterrupted(env.deps);
      assert.equal(env.db.captures.get(c.id).status, "queued", `start ${crash}: queued again`);
      assert.deepEqual(env.state.queue, [c.id]);
      // The queue picks it up, analysis starts, then the process dies.
      env.state.queue.length = 0;
      await markProcessing(env.deps.query, c.id);
      assert.equal(env.db.captures.get(c.id).status, "processing");
      assert.equal(env.db.captures.get(c.id).attempts, crash, `attempts after start ${crash}`);
    }
    await requeueInterrupted(env.deps);
    const row = env.db.captures.get(c.id);
    assert.equal(row.status, "failed");
    assert.ok(row.error?.startsWith("Interrupted 3 times"), `error text: ${row.error}`);
    assert.equal(row.finished, env.db.now, "finished time set");
    assert.deepEqual(env.state.queue, [], "not queued");
    assert.ok(env.exists(path.join(env.dirs.captures, c.stored)), "capture file kept so it can be re-run");
  } finally {
    await env.cleanup();
  }
});

test("D6 a manual re-run resets attempts, so a capture failed by the poison limit can be tried again", async () => {
  const env = await makeEnv();
  try {
    const c = await env.capture({ status: "failed", attempts: 3, report: false });
    const r = await requestRerun(env.deps, c.id);
    assert.equal(r.status, 202);
    assert.equal(env.db.captures.get(c.id).attempts, 0);
    assert.equal(env.db.captures.get(c.id).status, "queued");
    env.state.queue.length = 0;
    await requeueInterrupted(env.deps);
    assert.deepEqual(env.state.queue, [c.id], "queued again after the reset");
  } finally {
    await env.cleanup();
  }
});

test("D7 below the limit (attempts 2) an interrupted capture is still queued again", async () => {
  const env = await makeEnv();
  try {
    const c = await env.capture({ status: "processing", attempts: 2 });
    await requeueInterrupted(env.deps);
    assert.equal(env.db.captures.get(c.id).status, "queued");
    assert.deepEqual(env.state.queue, [c.id]);
  } finally {
    await env.cleanup();
  }
});

test("D8 a re-run during a delete's row read is refused; never queued with its row gone", async () => {
  for (const byRetention of [false, true]) {
    const env = await makeEnv();
    try {
      const c = await env.capture({ status: "done", ageDays: 10 });
      const g = gate();
      let held = false;
      env.db.hook = async (sql, params) => {
        if (!held && sql.startsWith("SELECT c.stored_name") && params[0] === c.id) {
          held = true;
          await g.wait;
        }
      };
      const del = byRetention ? applyRetention(env.deps, 1) : deleteCapture(env.deps, c.id);
      while (!held) await tick();
      const r = await requestRerun(env.deps, c.id);
      g.open();
      const d = await del;
      const deleted = byRetention ? d === 1 : d === true;
      const rowGone = !env.db.captures.has(c.id);
      const label = byRetention ? "retention" : "delete";
      // The bad outcome: the re-run is accepted and queued, and the row is deleted under it.
      assert.ok(!(r.status === 202 && rowGone), `${label}: re-run ${r.status} accepted but the row is gone`);
      assert.ok(!(env.state.queue.includes(c.id) && rowGone), `${label}: id queued with no row`);
      // What this code does: the delete wins, the re-run gets 409.
      assert.equal(r.status, 409, `${label}: re-run refused`);
      assert.ok(deleted && rowGone, `${label}: capture deleted`);
      assert.deepEqual(env.state.queue, []);
      assert.equal(env.state.rerunning.size, 0);
      assert.equal(env.state.deleting.size, 0, `${label}: deleting mark cleared`);
      // Once the delete is over, a re-run of the gone id is a plain 404.
      assert.equal((await requestRerun(env.deps, c.id)).status, 404);
    } finally {
      await env.cleanup();
    }
  }
});

test("D9 a capture queued or started while a delete reads its row is kept (the delete's second busy check)", async () => {
  // Retention: the start-up re-queue (which runs alongside the first retention pass) queues it during the read.
  // Delete: the analysis starts on it during the read.
  for (const [label, pickUp, run] of [
    ["retention/queued", (env, id) => env.state.queue.push(id), (env) => applyRetention(env.deps, 1)],
    ["retention/current", (env, id) => env.setCurrent(id), (env) => applyRetention(env.deps, 1)],
    ["delete/current", (env, id) => env.setCurrent(id), (env, id) => deleteCapture(env.deps, id)],
  ]) {
    const env = await makeEnv();
    try {
      const c = await env.capture({ status: "done", ageDays: 10 });
      const g = gate();
      let held = false;
      env.db.hook = async (sql, params) => {
        if (!held && sql.startsWith("SELECT c.stored_name") && params[0] === c.id) {
          held = true;
          await g.wait;
        }
      };
      const p = run(env, c.id);
      while (!held) await tick();
      pickUp(env, c.id);
      g.open();
      const out = await p;
      assert.ok(out === 0 || out === false, `${label}: removal refused (got ${out})`);
      assert.ok(env.db.captures.has(c.id), `${label}: row kept`);
      assert.ok(env.exists(path.join(env.dirs.captures, c.stored)), `${label}: capture file kept`);
      assert.ok(env.exists(path.join(env.dirs.reports, c.report)), `${label}: report file kept`);
      assert.equal(env.state.deleting.size, 0, `${label}: deleting mark cleared`);
    } finally {
      await env.cleanup();
    }
  }
});

test("D10 a re-run whose row vanishes before its UPDATE answers 404 and queues nothing", async () => {
  const env = await makeEnv();
  try {
    const c = await env.capture({ status: "done" });
    const g = gate();
    let held = false;
    env.db.hook = async (sql) => {
      if (!held && sql.startsWith("UPDATE captures SET status='queued'")) {
        held = true;
        await g.wait;
      }
    };
    const rerun = requestRerun(env.deps, c.id);
    while (!held) await tick();
    env.db.captures.delete(c.id); // removed by something outside this process's bookkeeping
    g.open();
    const r = await rerun;
    assert.equal(r.status, 404);
    assert.deepEqual(env.state.queue, []);
    assert.equal(env.state.rerunning.size, 0);
    assert.ok(!env.logs.some((l) => l.includes("re-run requested")), "no re-run logged");
  } finally {
    await env.cleanup();
  }
});

test("D11 the poison-limit error starts with 'Interrupted 3 times' and does not blame a crash alone", async () => {
  const env = await makeEnv();
  try {
    const c = await env.capture({ status: "processing", attempts: 3, report: false });
    await requeueInterrupted(env.deps);
    const err = env.db.captures.get(c.id).error;
    assert.ok(err.startsWith("Interrupted 3 times"), err);
    assert.match(err, /restart/);
    assert.match(err, /Re-run/);
  } finally {
    await env.cleanup();
  }
});
