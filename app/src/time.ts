// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// The one place dates are formatted. Display: yyyy-MM-dd HH:mm:ss (24h). Machine: ISO 8601 UTC with Z.

const pad = (n: number, w = 2) => String(n).padStart(w, "0");

/** Time zone used in reports: the container's TZ (Quadlet Timezone=local gives the host's zone). */
export const REPORT_TZ = process.env.TZ || Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";

/** One formatter per zone: building an Intl.DateTimeFormat is slow, and reports format thousands of times. */
const formatters = new Map<string, Intl.DateTimeFormat>();
function formatterFor(timeZone: string): Intl.DateTimeFormat {
  let f = formatters.get(timeZone);
  if (!f) {
    f = new Intl.DateTimeFormat("en-GB", {
      timeZone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23",
    });
    formatters.set(timeZone, f);
  }
  return f;
}

/** yyyy-MM-dd HH:mm:ss in the given IANA zone, built from explicit parts (never a locale format). */
export function formatInZone(d: Date, timeZone = REPORT_TZ): string {
  const parts = formatterFor(timeZone).formatToParts(d);
  const get = (t: string) => parts.find((p) => p.type === t)?.value ?? "00";
  return `${get("year")}-${get("month")}-${get("day")} ${get("hour")}:${get("minute")}:${get("second")}`;
}

/** yyyy-MM-dd HH:mm:ss in UTC. */
export function formatUtc(d: Date): string {
  return (
    `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ` +
    `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`
  );
}

/** Full ISO 8601 UTC with Z and no milliseconds, for APIs. */
export function isoUtc(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** Epoch seconds (tshark frame.time_epoch) to Date. */
export const fromEpoch = (s: number) => new Date(s * 1000);

/** Human duration: 0.4 s, 12 s, 3 min 4 s, 1 h 2 min. Rounds first, so 59.6 s is "1 min 0 s", not "60 s". */
export function duration(seconds: number): string {
  if (seconds < 0.95) return `${Math.max(0, seconds).toFixed(1)} s`;
  const s = Math.round(seconds);
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`;
  const m = Math.round(s / 60);
  return `${Math.floor(m / 60)} h ${m % 60} min`;
}

/** Human byte size with 1024 steps. Moves up a unit when rounding would show 1024.0. */
export function bytes(n: number): string {
  if (n < 1024) return `${Math.round(n)} B`;
  const u = ["KiB", "MiB", "GiB", "TiB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1023.95 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(1)} ${u[i]}`;
}
