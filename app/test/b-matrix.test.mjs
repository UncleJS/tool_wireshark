// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// Category B: combinations. Every combination (a superset of pairwise) of capture status × capture file present ×
// report file present × in-memory membership (none, queue, current, rerunning) × older/younger than retention,
// run through each cleanup job. Each test collects the combinations that went wrong and lists them.

import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import * as C from "../dist/cleanup.js";
import { makeEnv } from "./helpers.mjs";

const { applyRetention, deleteCapture, requeueInterrupted, sweepOrphans } = C;

const STATUS = ["queued", "processing", "done", "failed"];
const MEMBER = ["none", "queue", "current", "rerunning"];
const CASES = [];
for (const status of STATUS)
  for (const file of [true, false])
    for (const report of [true, false])
      for (const member of MEMBER)
        for (const old of [true, false]) CASES.push({ status, file, report, member, old });

const label = (c) => `${c.status}/file=${c.file}/report=${c.report}/${c.member}/${c.old ? "old" : "young"}`;

/** One environment per case: the capture under test plus an unrelated done capture (so the DB is never empty). */
async function setup(c) {
  const env = await makeEnv();
  await env.capture({ status: "done", ageDays: 0 });
  const cap = await env.capture({ status: c.status, ageDays: c.old ? 10 : 0, file: c.file, report: c.report });
  if (c.member === "queue") env.state.queue.push(cap.id);
  if (c.member === "current") env.setCurrent(cap.id);
  if (c.member === "rerunning") env.state.rerunning.add(cap.id);
  return { env, cap, capPath: path.join(env.dirs.captures, cap.stored), repPath: cap.report && path.join(env.dirs.reports, cap.report) };
}

async function forEachCase(check) {
  const bad = [];
  for (const c of CASES) {
    const s = await setup(c);
    try {
      const why = await check(c, s);
      if (why) bad.push(`${label(c)}: ${why}`);
    } catch (err) {
      bad.push(`${label(c)}: threw ${err?.message ?? err}`);
    } finally {
      await s.env.cleanup();
    }
  }
  assert.equal(bad.length, 0, `${bad.length}/${CASES.length} combinations wrong:\n${bad.slice(0, 20).join("\n")}`);
}

test("B1 retention deletes exactly the old done/failed captures that are not queued, current or being re-run", () =>
  forEachCase(async (c, { env, cap, capPath, repPath }) => {
    const want = (c.status === "done" || c.status === "failed") && c.old && c.member === "none";
    const n = await applyRetention(env.deps, 1);
    const gone = !env.db.captures.has(cap.id);
    if (gone !== want) return `row ${gone ? "deleted" : "kept"}, expected ${want ? "deleted" : "kept"}`;
    if (n !== (want ? 1 : 0)) return `returned ${n}`;
    if (want && (env.exists(capPath) || (repPath && env.exists(repPath)))) return "files left behind";
    if (!want && c.file && !env.exists(capPath)) return "capture file of a kept capture removed";
    if (c.member === "queue" && !env.state.queue.includes(cap.id)) return "removed from the queue";
    const logged = env.logs.filter((l) => l.startsWith("retention: removed"));
    if (want !== (logged.length === 1)) return `log ${JSON.stringify(logged)}`;
  }));

test("B2 deleteCapture refuses current and re-running captures and fully removes the rest", () =>
  forEachCase(async (c, { env, cap, capPath, repPath }) => {
    const refuse = c.member === "current" || c.member === "rerunning";
    const ok = await deleteCapture(env.deps, cap.id);
    if (ok !== !refuse) return `answered ${ok}`;
    const gone = !env.db.captures.has(cap.id);
    if (refuse) {
      if (gone) return "row deleted although refused";
      if (c.file && !env.exists(capPath)) return "file deleted although refused";
      return;
    }
    if (!gone) return "row kept";
    if (env.exists(capPath) || (repPath && env.exists(repPath))) return "files left behind";
    if (env.state.queue.includes(cap.id)) return "still queued";
  }));

test("B3 requeueInterrupted: queued/processing with file → queued once; without file → failed; others untouched", () =>
  forEachCase(async (c, { env, cap }) => {
    await requeueInterrupted(env.deps);
    const row = env.db.captures.get(cap.id);
    const times = env.state.queue.filter((x) => x === cap.id).length;
    if (c.status === "done" || c.status === "failed") {
      if (row.status !== c.status) return `status changed to ${row.status}`;
      if (times !== (c.member === "queue" ? 1 : 0)) return `in queue ${times} times`;
      return;
    }
    if (c.file) {
      if (row.status !== "queued") return `status ${row.status}`;
      if (times !== 1) return `in queue ${times} times`;
    } else {
      if (row.status !== "failed") return `status ${row.status}`;
      if (!row.error) return "no error text";
    }
  }));

test("B4 sweepOrphans never removes a file a row refers to", () =>
  forEachCase(async (c, { env, capPath, repPath }) => {
    await sweepOrphans(env.deps);
    if (c.file && !env.exists(capPath)) return "capture file removed";
    if (repPath && !env.exists(repPath)) return "report file removed";
  }));
