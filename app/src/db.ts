// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// MariaDB access. Every connection runs in UTC; every time column ends in _UTC.

import mysql from "mysql2/promise";

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS captures (
    id INT AUTO_INCREMENT PRIMARY KEY,
    original_name VARCHAR(255) NOT NULL,
    stored_name VARCHAR(255) NOT NULL,
    size_bytes BIGINT NOT NULL,
    sha256 CHAR(64) NOT NULL,
    status ENUM('queued','processing','done','failed') NOT NULL DEFAULT 'queued',
    stage VARCHAR(120) NULL,
    error TEXT NULL,
    packet_count INT NULL,
    first_packet_UTC DATETIME NULL,
    last_packet_UTC DATETIME NULL,
    uploaded_UTC DATETIME NOT NULL,
    started_UTC DATETIME NULL,
    finished_UTC DATETIME NULL,
    attempts INT NOT NULL DEFAULT 0
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
  `CREATE TABLE IF NOT EXISTS reports (
    id INT AUTO_INCREMENT PRIMARY KEY,
    capture_id INT NOT NULL,
    file_name VARCHAR(255) NOT NULL,
    markdown LONGTEXT NOT NULL,
    host_map_json LONGTEXT NULL,
    high_count INT NOT NULL DEFAULT 0,
    medium_count INT NOT NULL DEFAULT 0,
    low_count INT NOT NULL DEFAULT 0,
    created_UTC DATETIME NOT NULL,
    UNIQUE KEY (capture_id),
    FOREIGN KEY (capture_id) REFERENCES captures(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
  `CREATE TABLE IF NOT EXISTS ip_info_cache (
    ip VARCHAR(45) NOT NULL,
    source VARCHAR(20) NOT NULL,
    data LONGTEXT NOT NULL,
    checked_UTC DATETIME NOT NULL,
    PRIMARY KEY (ip, source)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
  `CREATE TABLE IF NOT EXISTS domain_info_cache (
    domain VARCHAR(255) NOT NULL,
    source VARCHAR(20) NOT NULL,
    data LONGTEXT NOT NULL,
    checked_UTC DATETIME NOT NULL,
    PRIMARY KEY (domain, source)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
  `CREATE TABLE IF NOT EXISTS blocklist_sources (
    source VARCHAR(40) PRIMARY KEY,
    url VARCHAR(500) NOT NULL,
    entry_count INT NOT NULL DEFAULT 0,
    error TEXT NULL,
    fetched_UTC DATETIME NULL
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
  `CREATE TABLE IF NOT EXISTS blocklist_entries (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    source VARCHAR(40) NOT NULL,
    kind ENUM('ip','domain','url') NOT NULL,
    value VARCHAR(255) NOT NULL,
    range_start INT UNSIGNED NULL,
    range_end INT UNSIGNED NULL,
    info VARCHAR(255) NULL,
    KEY (source),
    KEY (kind, value)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
  // Whitelist / blacklist / to-do marks. No foreign key to captures on purpose: deleting a capture (by hand or by
  // retention) must never delete its marks, so the capture name and the line text are copied in.
  `CREATE TABLE IF NOT EXISTS marks (
    id INT AUTO_INCREMENT PRIMARY KEY,
    kind ENUM('whitelist','blacklist','todo') NOT NULL,
    host VARCHAR(45) NULL,
    capture_id INT NULL,
    capture_name VARCHAR(255) NOT NULL,
    section VARCHAR(80) NOT NULL,
    line_text TEXT NOT NULL,
    line_key CHAR(64) NOT NULL,
    note MEDIUMTEXT NULL,
    done_UTC DATETIME NULL,
    created_UTC DATETIME NOT NULL,
    KEY (host),
    KEY (capture_id, line_key)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
];

export const pool = mysql.createPool({
  host: process.env.DB_HOST || "127.0.0.1",
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER || "wireshark",
  password: process.env.DB_PASSWORD || "",
  database: process.env.DB_NAME || "wireshark",
  connectionLimit: 8,
  timezone: "Z",
  dateStrings: false,
  charset: "utf8mb4",
});

pool.on("connection", (conn) => {
  // The promise pool hands out the callback-style connection here; without a callback a failure would be an
  // unhandled "error" event and crash the process.
  (conn as unknown as { query: (sql: string, cb: (err: Error | null) => void) => void }).query("SET time_zone = '+00:00'", (err) => {
    if (err) console.log(`could not set the session time zone to UTC: ${err.message}`);
  });
});

/** One row per host on the white/blacklist and one per report line on the to-do list. Rows that are none of these get NULL. */
// RTRIM: MariaDB refuses a CHAR column used as is in a generated column (its value depends on PAD_CHAR_TO_FULL_LENGTH).
const MARK_KEY_SQL = "CASE WHEN kind='todo' THEN CONCAT('t:', capture_id, ':', RTRIM(line_key)) WHEN host IS NOT NULL THEN CONCAT('h:', host) END";

let markKeyOk = false;
/** Whether marks has its unique key; when it does not, the marks API de-duplicates by hand. */
export const markKeyReady = () => markKeyOk;

/** Give marks a unique key. Databases from before it may hold duplicates (double clicks): merge them first, keeping
 *  the oldest row, every distinct note, and a done time if any copy had one. Never stops the app from starting. */
async function migrateMarkKeys(): Promise<void> {
  try {
    await pool.query(`ALTER TABLE marks ADD COLUMN IF NOT EXISTS mark_key VARCHAR(100) AS (${MARK_KEY_SQL}) PERSISTENT`);
    const [dups] = await pool.query("SELECT mark_key FROM marks WHERE mark_key IS NOT NULL GROUP BY mark_key HAVING COUNT(*) > 1");
    for (const { mark_key } of dups as { mark_key: string }[]) {
      const [rows] = await pool.query("SELECT id, note, done_UTC FROM marks WHERE mark_key=? ORDER BY id", [mark_key]);
      const list = rows as { id: number; note: string | null; done_UTC: Date | null }[];
      const keep = list[0];
      const notes = [...new Set(list.map((r) => r.note?.trim()).filter((n): n is string => !!n))].join("\n\n") || null;
      const done = keep.done_UTC ?? list.find((r) => r.done_UTC)?.done_UTC ?? null;
      await pool.query("UPDATE marks SET note=?, done_UTC=? WHERE id=?", [notes, done, keep.id]);
      await pool.query("DELETE FROM marks WHERE mark_key=? AND id<>?", [mark_key, keep.id]);
    }
    if ((dups as unknown[]).length) console.log(`marks: merged ${(dups as unknown[]).length} set(s) of duplicate marks`);
    await pool.query("CREATE UNIQUE INDEX IF NOT EXISTS uq_mark_key ON marks (mark_key)");
    markKeyOk = true;
  } catch (err) {
    console.log(`marks: could not add the unique key (${(err as Error).message}); duplicates stay possible`);
  }
}

export async function initDb(): Promise<void> {
  for (let attempt = 1; ; attempt++) {
    try {
      for (const sql of SCHEMA) await pool.query(sql);
      // Databases created before URL entries existed.
      await pool.query("ALTER TABLE blocklist_entries MODIFY kind ENUM('ip','domain','url') NOT NULL");
      // Databases created before entry details (malware family, first seen) were kept.
      await pool.query("ALTER TABLE blocklist_entries ADD COLUMN IF NOT EXISTS info VARCHAR(255) NULL");
      // Databases created before the interactive host map; older reports keep NULL until they are re-run.
      await pool.query("ALTER TABLE reports ADD COLUMN IF NOT EXISTS host_map_json LONGTEXT NULL AFTER markdown");
      // Databases created when notes were capped at 500 characters.
      await pool.query("ALTER TABLE marks MODIFY note MEDIUMTEXT NULL");
      // Databases created before the poison-capture limit: analyses started per capture (see MAX_ATTEMPTS in cleanup.ts).
      await pool.query("ALTER TABLE captures ADD COLUMN IF NOT EXISTS attempts INT NOT NULL DEFAULT 0");
      // The findings table was written but never read; its content is in the report.
      await pool.query("DROP TABLE IF EXISTS findings");
      await migrateMarkKeys();
      // Work interrupted by a restart is re-queued by the server (requeueInterrupted).
      return;
    } catch (err) {
      if (attempt >= 60) throw err;
      console.log(`database not ready (${(err as Error).message}); retry ${attempt}/60`);
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
}

/** Read a cached JSON value if younger than maxAgeHours. */
export async function cacheGet<T>(table: "ip_info_cache" | "domain_info_cache", key: string, source: string, maxAgeHours: number): Promise<T | undefined> {
  const col = table === "ip_info_cache" ? "ip" : "domain";
  const [rows] = await pool.query(
    `SELECT data FROM ${table} WHERE ${col}=? AND source=? AND checked_UTC > UTC_TIMESTAMP() - INTERVAL ? HOUR`,
    [key, source, maxAgeHours],
  );
  const r = (rows as { data: string }[])[0];
  return r ? (JSON.parse(r.data) as T) : undefined;
}

/** Remove cache rows older than the longest age any lookup accepts (30 days for RDAP and geolocation). */
export async function pruneCaches(maxAgeDays = 31): Promise<number> {
  let n = 0;
  for (const table of ["ip_info_cache", "domain_info_cache"]) {
    const [r] = await pool.query(`DELETE FROM ${table} WHERE checked_UTC < UTC_TIMESTAMP() - INTERVAL ? DAY`, [maxAgeDays]);
    n += (r as { affectedRows: number }).affectedRows;
  }
  return n;
}

export async function cachePut(table: "ip_info_cache" | "domain_info_cache", key: string, source: string, data: unknown): Promise<void> {
  const col = table === "ip_info_cache" ? "ip" : "domain";
  await pool.query(
    `INSERT INTO ${table} (${col}, source, data, checked_UTC) VALUES (?, ?, ?, UTC_TIMESTAMP())
     ON DUPLICATE KEY UPDATE data=VALUES(data), checked_UTC=VALUES(checked_UTC)`,
    [key, source, JSON.stringify(data)],
  );
}
