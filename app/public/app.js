// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
import { marked } from "/vendor/marked/marked.esm.js";
import mermaid from "/vendor/mermaid/mermaid.esm.min.mjs";
import { forgetHostMap, mountHostMap, refreshHostMap, restyleHostMap, selectHost, unmountHostMap } from "./hostmap.js";

const $ = (s) => document.querySelector(s);
const pad = (n) => String(n).padStart(2, "0");
/** UTC ISO string → local yyyy-MM-dd HH:mm:ss (built from parts, never a locale format). */
function localTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}
const escapeHtml = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);
/** A number from the server as text, or "—" when it is missing. */
const numText = (v) => (v == null || !Number.isFinite(Number(v)) ? "—" : String(Number(v)));
const size = (n) => (num(n) < 1048576 ? `${(num(n) / 1024).toFixed(1)} KiB` : `${(num(n) / 1048576).toFixed(1)} MiB`);
/** localStorage can throw (blocked storage); the app must keep working without it. */
const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch {} },
};

// ---------------------------------------------------------------- motion, focus and announcements
const motionQuery = matchMedia("(prefers-reduced-motion: reduce)");
const reduceMotion = () => motionQuery.matches;
const scrollBehavior = () => (reduceMotion() ? "auto" : "smooth");
/** Move focus to a heading (or other non-control) without scrolling it. */
function focusHeading(el) {
  if (!el) return;
  if (!el.hasAttribute("tabindex")) el.tabIndex = -1;
  el.focus({ preventScroll: true });
}
/** Polite screen reader message (#sr-status); cleared first so the same text is read again. */
let announceTimer;
function announce(msg) {
  const box = $("#sr-status");
  box.textContent = "";
  clearTimeout(announceTimer);
  announceTimer = setTimeout(() => { box.textContent = msg; }, 100);
}
/** A signal that aborts with the controller or after ms (just the controller where AbortSignal.any is missing). */
function timedSignal(signal, ms) {
  return typeof AbortSignal.any === "function" && typeof AbortSignal.timeout === "function" ? AbortSignal.any([signal, AbortSignal.timeout(ms)]) : signal;
}
/** Keyboard for a tab bar: arrows move (wrapping), Home and End jump to the ends. */
function onTabKey(e, tabs, activate) {
  const i = tabs.indexOf(e.target.closest('[role="tab"]'));
  if (i < 0) return;
  const n = tabs.length;
  const to = { ArrowRight: (i + 1) % n, ArrowLeft: (i - 1 + n) % n, Home: 0, End: n - 1 }[e.key];
  if (to === undefined) return;
  e.preventDefault();
  activate(tabs[to]);
  tabs[to].focus();
}

// ---------------------------------------------------------------- theme
function applyTheme(t, save) {
  document.documentElement.dataset.theme = t;
  if (save) store.set("theme", t);
  mermaid.initialize({ startOnLoad: false, securityLevel: "strict", theme: t === "light" ? "default" : "dark" });
  $("#theme-action").textContent = `: switch to ${t === "dark" ? "light" : "dark"}`;
}
applyTheme(document.documentElement.dataset.theme === "light" ? "light" : "dark", false);
/** Draw the diagrams again in the new theme (from the source kept in data-src) and restyle the host map. */
async function rethemeDiagrams() {
  for (const n of document.querySelectorAll(".mermaid[data-processed]")) {
    if (n.dataset.src == null) continue;
    n.textContent = n.dataset.src;
    n.removeAttribute("data-processed");
  }
  restyleHostMap();
  await runMermaid(document.querySelectorAll("#report .mermaid"));
}
$("#theme").addEventListener("click", () => {
  applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark", true);
  rethemeDiagrams();
});
// Another tab changed the theme.
window.addEventListener("storage", (e) => {
  if (e.key !== "theme" || (e.newValue !== "light" && e.newValue !== "dark") || e.newValue === document.documentElement.dataset.theme) return;
  applyTheme(e.newValue, false);
  rethemeDiagrams();
});

// ---------------------------------------------------------------- markdown: no raw HTML, safe links only
const safeUrl = (href) => /^(https?:|#)/i.test(href || "");
/** Heading ids used in the report being parsed, so repeated titles get -1, -2 ... */
const headingIds = new Set();
/** Taken: used earlier in this report, or by the page itself (anything but the old report's own content). */
function idTaken(id) {
  if (headingIds.has(id)) return true;
  const el = document.getElementById(id), report = document.getElementById("report");
  return !!el && !(el !== report && report.contains(el));
}
marked.use({
  renderer: {
    html: ({ text }) => {
      // The report's own <style> block is for offline .md viewers; the web view has its own CSS.
      if (/^<style>[\s\S]*<\/style>$/i.test(text.trim())) return "";
      // Only allow the line breaks the report itself uses inside table cells.
      return /^<br\s*\/?>$/i.test(text.trim()) ? "<br>" : escapeHtml(text);
    },
    link({ href, tokens, raw }) {
      const text = this.parser.parseInline(tokens);
      // Only [text](url) links written by the report itself; bare URLs / www. names from the capture stay plain text.
      if (!raw.startsWith("[") || !safeUrl(href)) return text;
      const ext = !href.startsWith("#");
      return `<a href="${escapeHtml(href)}"${ext ? ' target="_blank" rel="noopener noreferrer"' : ""}>${text}</a>`;
    },
    // No images in the web view: only their (escaped) alt text.
    image({ text }) {
      return escapeHtml(text);
    },
    // Severity counts under the report title (`HIGH 3`) show as pills; other code spans stay code.
    codespan({ text }) {
      const sev = /^(HIGH|MEDIUM|LOW|INFO) (\d+)$/.exec(text);
      if (sev) return `<span class="pill ${sev[1].toLowerCase()}">${sev[1]} ${sev[2]}</span>`;
      return `<code>${escapeHtml(text)}</code>`;
    },
    code({ text, lang }) {
      if (lang === "mermaid") return `<div class="mermaid" data-src="${escapeHtml(text)}">${escapeHtml(text)}</div>`;
      return `<pre><code>${escapeHtml(text)}</code></pre>`;
    },
    heading({ tokens, depth }) {
      const text = this.parser.parseInline(tokens);
      const base = text.replace(/<[^>]+>/g, "").toLowerCase().replace(/&#39;|&amp;|&[a-z]+;/g, "").replace(/[^\w\s-]/g, "").trim().replace(/\s+/g, "-") || "section";
      let id = base;
      for (let i = 1; idTaken(id); i++) id = `${base}-${i}`;
      headingIds.add(id);
      return `<h${depth} id="${id}">${text}</h${depth}>`;
    },
  },
});

// ---------------------------------------------------------------- server calls
class LoginRequired extends Error {}
/** fetch that shows the login form when the session is missing or ended. */
async function api(url, opts) {
  const res = await fetch(url, opts);
  if (res.status === 401 && url !== "/api/login") { showLogin(); throw new LoginRequired("login required"); }
  return res;
}
/** The server's {error} text, or the fallback with the HTTP status. */
async function errorText(res, fallback) {
  try { const j = await res.json(); if (j && typeof j.error === "string" && j.error) return j.error; } catch {}
  return `${fallback} (HTTP ${res.status})`;
}
/** GET JSON; throws with the server's error text when the answer is not OK. */
async function getJson(url, what, opts) {
  const res = await api(url, opts);
  if (!res.ok) throw new Error(await errorText(res, `Could not load ${what}`));
  return res.json();
}
const quiet = (err) => err instanceof LoginRequired || err?.name === "AbortError";
const failText = (err, what) => (err?.name === "TimeoutError" ? `${what} took too long; try again.` : err instanceof TypeError ? `${what} failed (network error).` : err?.message || `${what} failed.`);

// ---------------------------------------------------------------- views and login
const VIEWS = ["login-view", "list-view", "report-view", "lists-view"];
let loggedIn = false;
function showView(id) {
  for (const v of VIEWS) $(`#${v}`).hidden = v !== id;
  loggedIn = id !== "login-view";
  $("#logout").hidden = !loggedIn;
  $("#lists-link").hidden = !loggedIn;
}
function showLogin() {
  stopPolling();
  reportCtrl?.abort();
  searchCtrl?.abort();
  unmountHostMap();
  document.body.classList.remove("report-open");
  showView("login-view");
  $("#password").focus();
}
$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("#login-error");
  err.hidden = true;
  let res;
  try {
    res = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password: $("#password").value }) });
  } catch {
    err.textContent = "Login failed (network error).";
    err.hidden = false;
    return;
  }
  if (!res.ok) {
    err.textContent = await errorText(res, "Login failed");
    err.hidden = false;
    return;
  }
  $("#password").value = "";
  route();
});
$("#logout").addEventListener("click", async () => {
  try { await fetch("/api/logout", { method: "POST" }); } catch {}
  showLogin();
});

// ---------------------------------------------------------------- list (polled while something is being analysed)
let pollTimer = null;
let pollDelay = 2000;
const onList = () => loggedIn && location.hash === "" && !document.hidden;
function stopPolling() { clearTimeout(pollTimer); pollTimer = null; }
function schedule(ms) { stopPolling(); if (onList()) pollTimer = setTimeout(refreshList, ms); }

/** Messages above the captures table: the last load error, and a notice such as "could not open the report". */
let listLoadError = "", listNotice = "";
function showListMessage() {
  const p = $("#list-error");
  const msg = [listNotice, listLoadError].filter(Boolean).join(" ");
  if (p.textContent !== msg) p.textContent = msg;
  p.hidden = !msg;
}

/** Load the list; on errors keep trying with a growing delay (2 s up to 60 s). */
async function refreshList() {
  try {
    const active = await loadList();
    pollDelay = 2000;
    listLoadError = "";
    showListMessage();
    if (active) schedule(2000);
  } catch (err) {
    if (quiet(err)) return;
    if (location.hash === "") showView("list-view");
    listLoadError = `${failText(err, "Loading the capture list")} Retrying in ${Math.round(pollDelay / 1000)} s.`;
    showListMessage();
    schedule(pollDelay);
    pollDelay = Math.min(pollDelay * 2, 60000);
  }
}
document.addEventListener("visibilitychange", () => {
  if (document.hidden) return stopPolling();
  if (onList()) { refreshList(); loadStatus(); }
});

/** Each cell's last HTML, so a poll only rewrites cells that changed (focus and selection stay put). */
const cellHtml = new WeakMap();
function setCell(td, html) {
  if (cellHtml.get(td) === html) return false;
  td.innerHTML = html;
  cellHtml.set(td, html);
  return true;
}
/** Selector for a focused control in a captures row, to put focus back after a rewrite. */
function rowControl(el) {
  for (const s of [".del", ".rerun", "a.view", "a.md"]) if (el.matches(s)) return s;
  return null;
}

/** Returns true while a capture is queued or being analysed. */
async function loadList() {
  const rows = await getJson("/api/captures", "the capture list");
  if (location.hash === "") showView("list-view");
  const tb = $("#captures tbody");
  if (!Array.isArray(rows) || !rows.length) {
    if (!tb.querySelector("tr.empty")) tb.innerHTML = `<tr class="empty"><td colspan="7">No captures yet. Upload one above.</td></tr>`;
    return false;
  }
  tb.querySelector("tr.empty")?.remove();
  const focused = tb.contains(document.activeElement) ? document.activeElement : null;
  const focusKey = focused && [focused.closest("tr")?.dataset.id, rowControl(focused)];
  let active = false;
  const order = [];
  for (const r of rows) {
    const id = numText(r.id);
    const status = String(r.status ?? "").replace(/[^a-z]/g, "");
    const pills = status === "done"
      ? `<span class="pill high">${num(r.high_count)} high</span><span class="pill medium">${num(r.medium_count)} med</span><span class="pill low">${num(r.low_count)} low</span>`
      : "—";
    let st = status;
    if (status === "processing") { st = r.progress ? `Step ${num(r.progress.step)} of ${num(r.progress.steps)}: ${r.stage ?? ""}` : `processing: ${r.stage ?? ""}`; active = true; }
    if (status === "queued") { st = `queued${r.queue_position ? ` (#${num(r.queue_position)})` : ""}`; active = true; }
    if (status === "failed") st = `failed: ${r.error ?? ""}`;
    const actions = (status === "done" ? `<a class="btn btn-primary view" href="#report/${id}">View</a> <a class="btn md" href="/api/captures/${id}/report.md">.md</a> ` : "")
      + (status === "done" || status === "failed" ? `<button class="btn rerun" type="button">Re-run</button> ` : "")
      + (status !== "processing" ? (armed.has(Number(id)) ? `<button class="btn del btn-danger" type="button">Confirm</button>` : `<button class="btn del" type="button">Delete</button>`) : "");
    const cells = [
      id,
      `${escapeHtml(r.original_name)}<br><small>${size(r.size_bytes)}</small>`,
      localTime(r.uploaded_UTC),
      numText(r.packet_count),
      pills,
      `${escapeHtml(st)}${status === "processing" && r.progress ? progressHtml(r.progress) : ""}`,
      actions,
    ];
    let tr = tb.querySelector(`tr[data-id="${id}"]`);
    if (!tr) {
      tr = document.createElement("tr");
      tr.dataset.id = id;
      for (let i = 0; i < cells.length; i++) tr.append(document.createElement("td"));
      tr.cells[6].className = "actions";
    }
    tr.cells[5].className = `st-${status}`;
    cells.forEach((html, i) => {
      if (setCell(tr.cells[i], html)) for (const s of tr.cells[i].querySelectorAll(".prog-bar > span[data-pct]")) s.style.setProperty("--pct", `${s.dataset.pct}%`);
    });
    order.push(tr);
  }
  const keep = new Set(order);
  for (const tr of [...tb.rows]) if (!keep.has(tr)) tr.remove();
  if (order.some((tr, i) => tb.rows[i] !== tr)) tb.append(...order);
  if (focused && document.activeElement !== focused) {
    const again = focused.isConnected ? focused : focusKey[1] && tb.querySelector(`tr[data-id="${focusKey[0]}"] ${focusKey[1]}`);
    again?.focus({ preventScroll: true });
  }
  return active;
}

/** Duration as "1 h 5 min", "12 min 5 s" or "40 s". */
function duration(ms) {
  const t = Math.max(0, Math.round(num(ms) / 1000)), h = Math.floor(t / 3600), m = Math.floor((t % 3600) / 60), sec = t % 60;
  return h ? `${h} h ${m} min` : m ? `${m} min ${sec} s` : `${sec} s`;
}

/** Count, time-left estimate, overall bar and elapsed time for a capture being analysed. */
function progressHtml(p) {
  const done = num(p.done), total = num(p.total), step = num(p.step), steps = num(p.steps) || 1;
  const parts = [];
  if (total) {
    parts.push(`${done} of ${total}`);
    if (done > 0 && done < total) {
      const left = (total - done) * (num(p.step_elapsed_ms) / done);
      parts.push(left < 60000 ? "under a minute left" : `about ${Math.round(left / 60000)} min left`);
    }
  }
  const frac = (step - 1 + (total ? done / total : 0)) / steps;
  const pct = Math.min(100, Math.max(0, Math.round(frac * 100)));
  return `${parts.length ? `<div class="prog-detail">${parts.join(" · ")}</div>` : ""}
    <div class="prog-bar" role="progressbar" aria-label="Analysis progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct}"><span data-pct="${pct}"></span></div>
    <div class="prog-detail">${pct}% · elapsed ${duration(p.elapsed_ms)}</div>`;
}

function showUploadError(msg) {
  $("#upload-error").textContent = msg;
  $("#upload-error").hidden = false;
}

/** Analyse a stored capture again with the current code and lists; the list then shows its progress. */
async function rerun(id, btn) {
  if (btn) btn.disabled = true;
  try {
    const res = await api(`/api/captures/${id}/rerun`, { method: "POST" });
    if (!res.ok) showUploadError(await errorText(res, "Re-run failed"));
    else announce("Analysis started again.");
  } catch (err) {
    if (err instanceof LoginRequired) return;
    showUploadError(failText(err, "Re-run"));
  }
  if (btn) btn.disabled = false;
  if (location.hash === "") refreshList();
  else location.hash = "";
}

/** First click arms the button ("Confirm"), the second within 5 s deletes. Armed ids survive list refreshes. */
const armed = new Map();
async function deleteRow(btn, id) {
  if (!armed.has(id)) {
    btn.classList.add("btn-danger");
    btn.textContent = "Confirm";
    cellHtml.delete(btn.closest("td"));
    announce("Press Confirm within 5 seconds to delete this capture.");
    armed.set(id, setTimeout(() => {
      armed.delete(id);
      const b = document.querySelector(`#captures tr[data-id="${id}"] .del`);
      if (b) { b.classList.remove("btn-danger"); b.textContent = "Delete"; cellHtml.delete(b.closest("td")); }
    }, 5000));
    return;
  }
  clearTimeout(armed.get(id));
  armed.delete(id);
  btn.disabled = true;
  try {
    const res = await api(`/api/captures/${id}`, { method: "DELETE" });
    if (!res.ok) showUploadError(await errorText(res, "Delete failed"));
    else announce("Capture deleted.");
  } catch (err) {
    if (err instanceof LoginRequired) return;
    showUploadError(failText(err, "Delete"));
  }
  refreshList();
}
$("#captures tbody").addEventListener("click", (e) => {
  const b = e.target.closest("button");
  const id = Number(b?.closest("tr")?.dataset.id);
  if (!b || !id) return;
  if (b.classList.contains("del")) deleteRow(b, id);
  else if (b.classList.contains("rerun")) rerun(id, b);
});

async function loadStatus() {
  try {
    const s = await getJson("/api/status", "the status");
    const all = Array.isArray(s.blocklists) ? s.blocklists : [];
    const lists = all.filter((b) => num(b.entries) > 0);
    const item = (ok, text) => `<span class="${ok ? "ok" : "bad"}"><span aria-hidden="true">${ok ? "✔" : "✖"}</span> ${escapeHtml(text)}</span>`;
    const html = [
      item(s.suricata?.rules_present, s.suricata?.rules_present ? `Suricata rules (updated ${localTime(s.suricata.rules_updated_UTC)})` : "Suricata rules not loaded yet"),
      item(lists.length === all.length, `Blocklists ${lists.length}/${all.length} loaded`),
      item(s.virustotal, s.virustotal ? "VirusTotal key set" : "VirusTotal: no key"),
      item(s.abuseipdb, s.abuseipdb ? "AbuseIPDB key set" : "AbuseIPDB: no key"),
      ...("geo_lookup" in s ? [item(!!s.geo_lookup, s.geo_lookup ? "Geo lookup on" : "Geo lookup off")] : []),
      `<span>${num(s.retention_days) ? `Auto-delete after ${num(s.retention_days)} days` : "Auto-delete off"}</span>`,
    ].join("");
    setCell($("#status"), html);
  } catch {}
}
// Status every minute, only while the list is on screen.
setInterval(() => { if (onList()) loadStatus(); }, 60000);

// ---------------------------------------------------------------- upload
const uploads = new Set();
function upload(file) {
  $("#upload-error").hidden = true;
  $("#upload-note").textContent = "";
  const bar = $("#bar");
  bar.value = 0;
  $("#upload-text").textContent = `Uploading ${file.name}…`;
  $("#upload-progress").hidden = false;
  announce(`Uploading ${file.name}.`);
  const fd = new FormData();
  fd.append("file", file);
  const xhr = new XMLHttpRequest();
  uploads.add(xhr);
  const finish = () => { uploads.delete(xhr); if (!uploads.size) $("#upload-progress").hidden = true; };
  xhr.open("POST", "/api/captures");
  xhr.upload.onprogress = (e) => {
    if (!e.lengthComputable) return;
    bar.value = (e.loaded / e.total) * 100;
    $("#upload-text").textContent = `Uploading ${file.name}: ${size(e.loaded)} / ${size(e.total)}`;
  };
  // All bytes sent; the server still stores and checks the file.
  xhr.upload.onload = () => {
    bar.removeAttribute("value");
    $("#upload-text").textContent = `Saving ${file.name} on the server…`;
    announce("Upload sent; saving on the server.");
  };
  xhr.onload = () => {
    finish();
    if (xhr.status === 401) return showLogin();
    if (xhr.status !== 201) {
      let msg = `Upload failed (HTTP ${xhr.status})`;
      try { msg = JSON.parse(xhr.responseText).error || msg; } catch {}
      showUploadError(msg);
    } else announce(`${file.name} uploaded; analysis queued.`);
    refreshList();
  };
  xhr.onerror = () => { finish(); showUploadError("Upload failed (network error)."); };
  xhr.onabort = () => { finish(); $("#upload-note").textContent = `Upload of ${file.name} cancelled.`; };
  xhr.send(fd);
}
function uploadFiles(files) {
  if (!files?.length) return;
  upload(files[0]);
  if (files.length > 1) $("#upload-note").textContent = `Only one capture is uploaded at a time: uploading ${files[0].name}. Add the other ${files.length - 1} one by one.`;
}
$("#upload-cancel").addEventListener("click", () => { for (const x of [...uploads]) x.abort(); });
$("#file").addEventListener("change", (e) => {
  uploadFiles(e.target.files);
  e.target.value = ""; // the same file can be chosen again
});
const drop = $("#drop");
// A file dropped outside the drop zone must not make the browser open (and leave) the page.
document.addEventListener("dragover", (e) => e.preventDefault());
document.addEventListener("drop", (e) => e.preventDefault());
drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
drop.addEventListener("dragleave", (e) => { if (!drop.contains(e.relatedTarget)) drop.classList.remove("over"); });
drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); uploadFiles(e.dataTransfer?.files); });

// ---------------------------------------------------------------- report view
let currentReport = null;
/** Tab bar of the shown report ({ show, panelOf }). */
let currentTabs = null;
/** Open tab of the shown report (section id). */
let currentTab = null;
/** Aborted when another report opens or the report is left; stops stale answers winning. */
let reportCtrl = null;
/** Sections without a meaningful item count. */
const NO_COUNT = new Set(["summary", "host-map", "how-this-report-was-made"]);
const FOCUSABLE = "a[href], button, input, select, textarea, [tabindex]";

/** Split the rendered report into the header and one tab per section, Summary first. */
function buildTabs(el) {
  const sections = [];
  let cur = null;
  for (const node of [...el.childNodes]) {
    if (node.nodeName === "H2") {
      cur = { id: node.id, title: node.textContent, nodes: [node] };
      sections.push(cur);
    } else if (node.nodeName === "HR") cur = null; // the license footer stays below the tabs
    else if (cur) cur.nodes.push(node);
  }
  for (const sec of sections) {
    // Back-to-TOC links are not needed with tabs; the TOC itself is replaced by the tab bar.
    const isBack = (n) => n.nodeName === "P" && n.querySelector('a[href="#table-of-contents"]') && n.textContent.trim().startsWith("↑");
    sec.nodes = sec.nodes.filter((n) => (isBack(n) ? (n.remove(), false) : true));
    if (sec.id === "table-of-contents") sec.nodes.forEach((n) => n.remove());
  }
  const tabbed = sections.filter((x) => x.id !== "table-of-contents");
  if (!tabbed.length) return null;
  const bar = document.createElement("div");
  bar.className = "tabs";
  bar.setAttribute("role", "tablist");
  bar.setAttribute("aria-label", "Report sections");
  const panels = new Map();
  for (const sec of tabbed) {
    const panel = document.createElement("div");
    panel.className = "tab-panel";
    panel.id = `panel-${sec.id}`;
    panel.setAttribute("role", "tabpanel");
    sec.nodes[0].before(panel);
    for (const n of sec.nodes) panel.append(n);
    const rows = panel.querySelectorAll("table tbody tr").length;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "tab";
    btn.id = `tab-${sec.id}`;
    btn.dataset.section = sec.id;
    btn.setAttribute("role", "tab");
    btn.textContent = NO_COUNT.has(sec.id) ? sec.title : `${sec.title} (${rows})`;
    btn.dataset.title = sec.title;
    panel.setAttribute("aria-labelledby", btn.id);
    bar.append(btn);
    panels.set(sec.id, panel);
  }
  panels.values().next().value.before(bar);
  /** Host map mounted (cleared when loading it failed, so the next visit tries again). */
  let mapMounted = false;
  const show = async (id) => {
    if (!panels.has(id)) id = tabbed[0].id;
    currentTab = id;
    for (const b of bar.children) {
      const on = b.dataset.section === id;
      b.setAttribute("aria-selected", String(on));
      b.tabIndex = on ? 0 : -1;
      if (on && bar.scrollWidth > bar.clientWidth) b.scrollIntoView({ block: "nearest", inline: "nearest" });
    }
    for (const [pid, p] of panels) p.hidden = pid !== id;
    const panel = panels.get(id);
    if (id === "host-map" && !mapMounted) {
      mapMounted = true;
      try { await mountHostMap(panel, hostMapCtx(show)); } catch (err) { mapMounted = false; if (!quiet(err)) console.error(err); }
    }
    // Mermaid needs a visible element to measure: diagrams render when their tab is shown (again after a theme change).
    await runMermaid(panel.querySelectorAll(".mermaid"));
    // A panel without controls is itself in the tab order, so keyboard users can reach (and scroll) its text.
    if (panel.querySelector(FOCUSABLE)) panel.removeAttribute("tabindex");
    else panel.tabIndex = 0;
  };
  bar.addEventListener("click", (e) => { const b = e.target.closest(".tab"); if (b) show(b.dataset.section); });
  bar.addEventListener("keydown", (e) => onTabKey(e, [...bar.children], (t) => show(t.dataset.section)));
  return { show, panelOf: (node) => [...panels].find(([, p]) => p.contains(node))?.[0] };
}

/** Render the diagrams among nodes that are on screen and not drawn yet. */
async function runMermaid(nodes) {
  const list = [...nodes].filter((n) => !n.hasAttribute("data-processed") && n.getClientRects().length);
  if (list.length) try { await mermaid.run({ nodes: list }); } catch (err) { console.error(err); }
}

// ---------------------------------------------------------------- host map tab (hostmap.js)
/** Section name of marks set from the host map; their line text is "Host map | IP | name | owner". */
const HOST_MAP_SECTION = "Host map";
const hostMapIp = (m) => m.host ?? m.line_text.split(" | ")[1];
/** What the interactive host map needs from the report page. */
function hostMapCtx(show) {
  const signal = reportCtrl?.signal ?? new AbortController().signal;
  return {
    captureId: currentReport.id,
    api, errorText, escapeHtml, localTime, termTest, runMermaid, reduceMotion, announce,
    /** Signal for the host map request: the report's, plus a time limit. */
    timed: (ms) => timedSignal(signal, ms),
    /** Try loading the map again (after an error). */
    retry: () => show("host-map"),
    hiddenKinds: () => hidden,
    hostMark,
    todoFor: (ip) => marks.find((m) => m.kind === "todo" && m.capture_id === currentReport.id && m.section === HOST_MAP_SECTION && hostMapIp(m) === ip),
    /** Whitelist / blacklist the host, or add it to the to-do list; returns an error message or null. */
    async mark(kind, n) {
      const res = await api("/api/marks", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ kind, host: kind === "todo" ? null : n.ip, capture_id: currentReport.id, section: HOST_MAP_SECTION, line_text: [HOST_MAP_SECTION, n.ip, n.name, n.owner ?? ""].map((x) => String(x ?? "").replace(/\s*\|\s*/g, " / ")).join(" | ") }),
      });
      const err = res.ok ? null : await errorText(res, "Could not save the mark");
      await loadMarks();
      refreshMarks();
      return err;
    },
    async unmark(id) { return removeMark(id); },
    /** Search the report's tables for these addresses and open the tab that lists them. */
    async findInReport(q, all) {
      const bar = $("#report .search-bar");
      if (!bar) return;
      bar.querySelector(`.sm[data-mode="${all ? "all" : "any"}"]`)?.click();
      bar.querySelector(".sq").value = q;
      setSearch(q);
      applyFilter();
      await show(all ? "conversations-explained" : "whos-who");
      bar.scrollIntoView({ behavior: scrollBehavior(), block: "start" });
      bar.querySelector(".sq").focus({ preventScroll: true });
    },
  };
}

// ---------------------------------------------------------------- marks (whitelist, blacklist, to-do)
// Whitelist / blacklist label a host (IP) in every report; a to-do marks one line of one report.
let marks = [];
async function loadMarks(signal) {
  const list = await getJson("/api/marks", "the marks", { signal });
  marks = Array.isArray(list) ? list : [];
}

/** Report sections whose rows get the mark controls. */
const MARKABLE = new Set(["threats-and-red-flags", "things-worth-a-look", "whos-who", "contacted-without-a-dns-lookup", "conversations-explained"]);
const SECTION_NAME = {
  "threats-and-red-flags": "Threats and red flags",
  "things-worth-a-look": "Things worth a look",
  "whos-who": "Who's who",
  "contacted-without-a-dns-lookup": "Contacted without a DNS lookup",
  "conversations-explained": "Conversations explained",
};
const IPV4 = /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g;
const IPV6 = /(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])/gi;
/** IP addresses in a piece of text: IPv4, and IPv6 that is not a time (09:18:42) or a MAC address. */
function ipsIn(text) {
  const v6 = (text.match(IPV6) || []).filter((x) => (x.includes("::") || /[a-f]/i.test(x)) && !/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(x));
  return [...(text.match(IPV4) || []), ...v6];
}
/** The row's text as stored with a to-do: its cells, without the marks cell. */
const rowText = (tr) => [...tr.cells].filter((c) => !c.classList.contains("mark-cell")).map((c) => c.innerText.replace(/\s+/g, " ").trim()).join(" | ");
/** Hosts a row is about: the Host / Address cell in Who's who and Contacted without a DNS lookup, From and To
 *  in Conversations explained; in findings the What cell first, then Details. */
const HOST_CELLS = { "whos-who": [0], "contacted-without-a-dns-lookup": [0], "conversations-explained": [0, 1] };
function rowHosts(tr, section) {
  const cells = [...tr.cells];
  const found = (HOST_CELLS[section] ?? [1, 2]).flatMap((i) => ipsIn(cells[i]?.innerText ?? ""));
  return [...new Set(found)];
}
const hostMark = (ip) => marks.find((m) => m.host === ip && (m.kind === "whitelist" || m.kind === "blacklist"));
const todoMark = (section, text) => marks.find((m) => m.kind === "todo" && m.capture_id === currentReport.id && m.section === section && m.line_text === text);

/** Mark button content: the symbol is hidden from screen readers (the pressed state says it). */
const MK_TEXT = { whitelist: ["✓", "White"], blacklist: ["⛔", "Black"], todo: ["☐", "To-do"] };
const MK_TITLE = { whitelist: "Whitelist the host on this line (all captures)", blacklist: "Blacklist the host on this line (all captures)", todo: "Add this line to the to-do list" };
function mkLabel(kind, done = false) {
  const [sym, word] = MK_TEXT[kind];
  return `<span aria-hidden="true">${kind === "todo" && done ? "☑" : sym}</span> ${word}`;
}
const markButtons = () => Object.keys(MK_TEXT).map((k) => `<button type="button" class="mk" data-kind="${k}" title="${MK_TITLE[k]}" aria-describedby="d-mk-${k}">${mkLabel(k)}</button>`).join("");

/** Add a Marks column to every markable table; refreshMarks() then shows the current state.
 *  All row text is read first and the cells added afterwards, so the layout is worked out once. */
function decorateMarks(el) {
  const jobs = [];
  for (const panel of el.querySelectorAll(".tab-panel")) {
    const section = panel.id.replace(/^panel-/, "");
    if (!MARKABLE.has(section)) continue;
    for (const table of panel.querySelectorAll("table")) {
      const rows = [...(table.tBodies[0]?.rows ?? [])].map((tr) => ({ tr, text: rowText(tr), hosts: rowHosts(tr, section) }));
      jobs.push({ head: table.tHead?.rows[0], rows, section });
    }
  }
  for (const { head, rows, section } of jobs) {
    if (head) { const th = document.createElement("th"); th.textContent = "Mark"; th.className = "mark-cell"; th.scope = "col"; head.append(th); }
    for (const { tr, text, hosts } of rows) {
      tr.dataset.section = section;
      tr.dataset.text = text;
      tr.dataset.hosts = hosts.join(" ");
      const td = document.createElement("td");
      td.className = "mark-cell";
      td.innerHTML = `<div class="mark-btns">${markButtons()}</div><div class="mark-tags"></div><div class="mark-pick" hidden></div>`;
      tr.append(td);
    }
  }
  refreshMarks(el);
}

/** Selector for a focused mark control, so focus can come back after its row is rebuilt. */
function markControl(el) {
  if (el.matches(".mk")) return `.mk[data-kind="${el.dataset.kind}"]`;
  if (el.matches(".pick")) return `.pick[data-host="${CSS.escape(el.dataset.host)}"]`;
  for (const s of [".pick-all", ".pick-close"]) if (el.matches(s)) return s;
  return null;
}

/** Show each row's marks: pressed buttons and tags. */
function refreshMarks(el = $("#report")) {
  for (const tr of el.querySelectorAll("tr[data-section]:not(.mark-copy)")) {
    const hosts = tr.dataset.hosts ? tr.dataset.hosts.split(" ") : [];
    const hm = hosts.map(hostMark).filter(Boolean);
    const todo = todoMark(tr.dataset.section, tr.dataset.text);
    const has = { whitelist: hm.some((m) => m.kind === "whitelist"), blacklist: hm.some((m) => m.kind === "blacklist"), todo: !!todo };
    for (const b of tr.querySelectorAll(".mk")) {
      const k = b.dataset.kind;
      b.classList.toggle("on", has[k]);
      b.setAttribute("aria-pressed", String(has[k]));
      b.disabled = k !== "todo" && !hosts.length;
      b.title = b.disabled ? "No IP address on this line" : MK_TITLE[k];
      const lbl = `${k}:${!!todo?.done_UTC}`;
      if (!b.classList.contains("armed") && b.dataset.lbl !== lbl) { b.innerHTML = mkLabel(k, !!todo?.done_UTC); b.dataset.lbl = lbl; }
    }
    if (!tr.querySelector(".mark-pick").hidden) renderPick(tr);
    tr.dataset.marks = Object.keys(has).filter((k) => has[k]).join(" ");
    tr.querySelector(".mark-tags").innerHTML = [
      ...hm.map((m) => `<span class="mtag ${m.kind}">${m.kind === "whitelist" ? "Whitelisted" : "Blacklisted"}: ${escapeHtml(m.host)}</span>`),
      ...(todo ? [`<span class="mtag todo">${todo.done_UTC ? "To-do done" : "To-do"}</span>`] : []),
    ].join("");
  }
  renderMarkTabs(el);
  applyFilter(el);
}

// ---------------------------------------------------------------- Whitelist / Blacklist / To-do tabs in a report
const MARK_TABS = [["whitelist", "Whitelist", "on the whitelist"], ["blacklist", "Blacklist", "on the blacklist"], ["todo", "To-do", "on the to-do list"]];

/** Reports made before evidence links were written as [text](url): turn a web address that is the whole
 *  Evidence cell into a link (https only, opened in a new tab). */
function linkEvidence(el) {
  for (const table of el.querySelectorAll("table")) {
    const col = [...(table.tHead?.rows[0]?.cells ?? [])].findIndex((th) => th.textContent.trim() === "Evidence");
    if (col < 0) continue;
    for (const tr of table.tBodies[0]?.rows ?? []) {
      const td = tr.cells[col];
      const url = td?.textContent.trim();
      if (!td || td.querySelector("a") || !/^https:\/\/\S+$/.test(url)) continue;
      const a = document.createElement("a");
      a.href = url;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.textContent = url;
      td.replaceChildren(a);
    }
  }
}

/** Add the three tab sections (before the license footer) so buildTabs turns them into tabs. */
function addMarkSections(el) {
  const footer = [...el.children].reverse().find((n) => n.nodeName === "HR");
  for (const [kind, title] of MARK_TABS) {
    const h = document.createElement("h2");
    h.id = `marked-${kind}`;
    h.textContent = title;
    const box = document.createElement("div");
    box.className = "mark-list";
    box.dataset.kind = kind;
    footer ? footer.before(h, box) : el.append(h, box);
  }
}

/** Report tables scroll sideways on their own instead of widening the page. */
function wrapTables(el) {
  for (const table of el.querySelectorAll(":scope > table")) {
    const w = document.createElement("div");
    w.className = "tw";
    table.before(w);
    w.append(table);
  }
}

/** Fill each tab with copies of this report's rows that carry that mark, grouped by the section they come from.
 *  The copies keep their Mark buttons; the filter never hides them. */
function renderMarkTabs(el) {
  for (const box of el.querySelectorAll(".mark-list")) {
    const kind = box.dataset.kind;
    // Keep an open address chooser open, and the focused control focused, across the rebuild.
    const open = new Set([...box.querySelectorAll("tr.mark-copy")].filter((tr) => !tr.querySelector(".mark-pick").hidden).map((tr) => `${tr.dataset.section}\n${tr.dataset.text}\n${tr.querySelector(".mark-pick").dataset.kind}`));
    const act = box.contains(document.activeElement) ? document.activeElement : null;
    const actRow = act?.closest("tr");
    const actKey = actRow && `${actRow.dataset.section}\n${actRow.dataset.text}`;
    const actSel = act && markControl(act);
    box.innerHTML = "";
    const rows = [...el.querySelectorAll("tr[data-section]:not(.mark-copy)")].filter((tr) => (tr.dataset.marks || "").split(" ").includes(kind));
    if (!rows.length) {
      box.innerHTML = `<p><em>Nothing in this report is ${MARK_TABS.find(([k]) => k === kind)[2]}.</em></p>`;
    } else {
      for (const section of MARKABLE) {
        const list = rows.filter((tr) => tr.dataset.section === section);
        if (!list.length) continue;
        const h = document.createElement("h3");
        h.textContent = SECTION_NAME[section];
        const table = document.createElement("table");
        table.append(list[0].closest("table").tHead.cloneNode(true), document.createElement("tbody"));
        for (const tr of list) {
          const c = tr.cloneNode(true);
          c.classList.add("mark-copy");
          c.classList.remove("flash");
          c.removeAttribute("tabindex");
          c.hidden = false;
          const pick = c.querySelector(".mark-pick");
          const key = `${c.dataset.section}\n${c.dataset.text}\n${pick.dataset.kind}`;
          pick.hidden = !open.has(key);
          if (!pick.hidden) renderPick(c);
          table.tBodies[0].append(c);
        }
        const w = document.createElement("div");
        w.className = "tw";
        w.append(table);
        box.append(h, w);
      }
    }
    if (act && !act.isConnected) {
      const row = [...box.querySelectorAll("tr.mark-copy")].find((tr) => `${tr.dataset.section}\n${tr.dataset.text}` === actKey);
      const again = row && actSel && row.querySelector(actSel);
      if (again) again.focus({ preventScroll: true });
      else focusHeading(box.closest(".tab-panel")?.querySelector("h2"));
    }
  }
}

// ---------------------------------------------------------------- mark filter
// Hides rows that carry a mark; all off (show everything) by default. Remembered in this browser for every report.
const FILTER_KINDS = [["whitelist", "Hide whitelisted"], ["blacklist", "Hide blacklisted"], ["todo", "Hide to-do"]];
let hidden = new Set();
try { hidden = new Set(JSON.parse(store.get("markFilter") || "[]").filter((k) => FILTER_KINDS.some(([f]) => f === k))); } catch {}

/** The filter bar, placed above the tabs. */
function filterBar() {
  const bar = document.createElement("div");
  bar.className = "mark-filter";
  bar.setAttribute("role", "group");
  bar.setAttribute("aria-label", "Mark filter");
  bar.innerHTML = `<span aria-hidden="true">Filter:</span>` + FILTER_KINDS.map(([k, label]) =>
    `<button type="button" class="mf" data-kind="${k}" aria-pressed="${hidden.has(k)}">${label}</button>`).join("") +
    `<button type="button" class="mf-all">Hide all</button><button type="button" class="mf-none">Show all</button><span class="mf-note" role="status"></span>`;
  bar.addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    if (b.classList.contains("mf")) hidden.has(b.dataset.kind) ? hidden.delete(b.dataset.kind) : hidden.add(b.dataset.kind);
    else if (b.classList.contains("mf-all")) hidden = new Set(FILTER_KINDS.map(([k]) => k));
    else if (b.classList.contains("mf-none")) hidden.clear();
    store.set("markFilter", JSON.stringify([...hidden]));
    applyFilter();
  });
  return bar;
}

// ---------------------------------------------------------------- word / IP search
// In the report (default): rows whose text has any / all of the terms, case-insensitive. An IP address term
// matches only that whole address (10.0.0.1 does not match 10.0.0.15). "Search raw packets" asks the server
// to run the same terms over the capture file itself.
const search = { q: "", terms: [], mode: store.get("searchMode") === "all" ? "all" : "any" };
let searchCtrl = null;

function termTest(t) {
  const esc = t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(t)) return new RegExp(`(?<![\\d.])${esc}(?![\\d.])`, "i");
  if (t.includes(":") && /^[0-9a-f:.]+$/i.test(t)) return new RegExp(`(?<![0-9a-f:])${esc}(?![0-9a-f:])`, "i");
  return new RegExp(esc, "i");
}
function setSearch(q) {
  search.q = q;
  search.terms = q.trim().split(/\s+/).filter(Boolean).map(termTest);
}
function rowMatches(tr) {
  const text = [...tr.cells].filter((c) => !c.classList.contains("mark-cell")).map((c) => c.textContent).join(" \t ");
  return search.mode === "all" ? search.terms.every((r) => r.test(text)) : search.terms.some((r) => r.test(text));
}

/** The search bar, placed above the mark filter, with the raw-packet results box under it. */
function searchBar() {
  const wrap = document.createElement("div");
  wrap.innerHTML = `<div class="search-bar" role="search"><label for="report-q">Search:</label>
    <input type="search" id="report-q" class="sq" placeholder="Words or IP addresses, separated by spaces">
    <button type="button" class="sm" data-mode="any" title="Rows with at least one of the words" aria-describedby="d-sm-any">Any word</button>
    <button type="button" class="sm" data-mode="all" title="Rows with every one of the words" aria-describedby="d-sm-all">All words</button>
    <button type="button" class="sp" title="Search the packets in the capture file itself (runs on the server)" aria-describedby="d-sp">Search raw packets</button>
    <button type="button" class="sc">Clear</button><span class="sq-note" role="status"></span></div>
    <div class="packet-results" hidden></div>`;
  const input = wrap.querySelector(".sq");
  const results = wrap.querySelector(".packet-results");
  input.value = search.q;
  const modes = () => wrap.querySelectorAll(".sm").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.mode === search.mode)));
  modes();
  let t;
  input.addEventListener("input", () => { clearTimeout(t); t = setTimeout(() => { setSearch(input.value); applyFilter(); }, 150); });
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") { clearTimeout(t); setSearch(input.value); applyFilter(); } });
  wrap.addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    if (b.classList.contains("sm")) {
      search.mode = b.dataset.mode;
      store.set("searchMode", search.mode);
      modes();
      applyFilter();
    } else if (b.classList.contains("sc")) {
      input.value = "";
      setSearch("");
      searchCtrl?.abort();
      results.hidden = true;
      applyFilter();
      input.focus();
    } else if (b.classList.contains("sp")) searchPackets(input.value, results, b);
    else if (b.classList.contains("pr-close")) {
      results.hidden = true;
      wrap.querySelector(".sp").focus();
    }
  });
  return wrap;
}

/** Results box head line with a Close button. */
const prHead = (html) => `<p class="pr-head">${html} <button type="button" class="pr-close">Close</button></p>`;

async function searchPackets(q, box, btn) {
  box.hidden = false;
  if (!q.trim()) { box.innerHTML = prHead("Type a word or IP address first."); announce("Type a word or IP address first."); return; }
  searchCtrl?.abort();
  const ctrl = new AbortController();
  searchCtrl = ctrl;
  btn.disabled = true;
  box.innerHTML = `<p class="pr-head">Searching the packets in the capture file…</p>`;
  announce("Searching the packets in the capture file.");
  try {
    // The server stops a search after 120 s; the browser gives up a little later.
    const res = await api(`/api/captures/${currentReport.id}/packets?${new URLSearchParams({ q, mode: search.mode })}`, { signal: timedSignal(ctrl.signal, 130000) });
    let data = null;
    try { data = await res.json(); } catch {}
    if (ctrl !== searchCtrl) return;
    if (!res.ok || !data || !Array.isArray(data.packets)) {
      const msg = (data && typeof data.error === "string" && data.error) || `Search failed (HTTP ${res.status}).`;
      box.innerHTML = prHead(escapeHtml(msg));
      announce(msg);
      return;
    }
    const n = data.packets.length;
    const head = n
      ? `${data.more ? `More than ${num(data.limit)} packets match; showing the first ${num(data.limit)}.` : `${n} packet${n === 1 ? " matches" : "s match"}.`}`
      : "No packets match.";
    const slow = data.timed_out ? " The search took too long and was stopped; the list may be incomplete." : "";
    box.innerHTML = prHead(`<strong>Raw packets</strong> (${search.mode === "all" ? "all words" : "any word"}: ${escapeHtml(q.trim())}): ${head}${slow}`) +
      (n ? `<div class="pr-scroll"><table><thead><tr><th scope="col">No.</th><th scope="col">Time</th><th scope="col">Source</th><th scope="col">Destination</th><th scope="col">Protocol</th><th scope="col">Length</th><th scope="col">Info</th></tr></thead><tbody>${
        data.packets.map((p) => `<tr><td>${numText(p.no)}</td><td>${localTime(p.time_UTC)}</td><td>${escapeHtml(p.src)}</td><td>${escapeHtml(p.dst)}</td><td>${escapeHtml(p.proto)}</td><td>${numText(p.len)}</td><td>${escapeHtml(p.info)}</td></tr>`).join("")
      }</tbody></table></div>` : "");
    announce(`Raw packets: ${head}${slow}`);
  } catch (err) {
    if (err instanceof LoginRequired || (ctrl.signal.aborted && ctrl !== searchCtrl) || err?.name === "AbortError") return;
    const msg = err?.name === "TimeoutError" ? "The search took too long and was stopped." : "Search failed (network error).";
    box.innerHTML = prHead(msg);
    announce(msg);
  } finally {
    if (ctrl === searchCtrl) { searchCtrl = null; btn.disabled = false; }
  }
}

/** Hide marked rows per the filter, then update the filter buttons and the tab counts ("18 of 24"). */
function applyFilter(el = $("#report")) {
  let off = 0, matched = 0;
  // Mark filter: only the marked sections' own rows (never the Whitelist / Blacklist / To-do tabs).
  for (const tr of el.querySelectorAll("tr[data-section]:not(.mark-copy)")) {
    const marks = tr.dataset.marks ? tr.dataset.marks.split(" ") : [];
    tr.hidden = marks.some((k) => hidden.has(k));
    if (tr.hidden) off++;
  }
  // Word / IP search: every table row in every counted tab; both filters must let a row through.
  for (const panel of el.querySelectorAll(".tab-panel")) {
    if (NO_COUNT.has(panel.id.replace(/^panel-/, ""))) continue;
    for (const tr of panel.querySelectorAll("table tbody tr")) {
      const own = tr.dataset.section && !tr.classList.contains("mark-copy"); // already set by the mark filter
      if (own && tr.hidden) continue;
      if (!own) tr.hidden = false;
      if (!search.terms.length) continue;
      if (rowMatches(tr)) { matched++; continue; }
      tr.hidden = true;
    }
  }
  const sn = el.querySelector(".search-bar .sq-note");
  const snText = search.terms.length ? `${matched} matching row${matched === 1 ? "" : "s"} in this report` : "";
  if (sn && sn.textContent !== snText) sn.textContent = snText;
  for (const b of el.querySelectorAll(".mark-filter .mf")) b.setAttribute("aria-pressed", String(hidden.has(b.dataset.kind)));
  const note = el.querySelector(".mark-filter .mf-note");
  const noteText = hidden.size ? `${off} row${off === 1 ? "" : "s"} hidden` : "Showing everything";
  if (note && note.textContent !== noteText) note.textContent = noteText;
  for (const tab of el.querySelectorAll(".tabs .tab")) {
    const sec = tab.dataset.section;
    if (NO_COUNT.has(sec)) continue;
    const rows = [...el.querySelectorAll(`#panel-${CSS.escape(sec)} table tbody tr`)];
    const shown = rows.filter((r) => !r.hidden).length;
    tab.textContent = `${tab.dataset.title} (${shown === rows.length ? rows.length : `${shown} of ${rows.length}`})`;
  }
  refreshHostMap();
}

/** The report row for a section and line (the original, not a copy in the mark tabs). */
const findRow = (section, text) => [...$("#report").querySelectorAll("tr[data-section]:not(.mark-copy)")].find((r) => r.dataset.section === section && r.dataset.text === text);

async function addMark(tr, kind, host) {
  const { section, text } = tr.dataset;
  const res = await api("/api/marks", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ kind, host, capture_id: currentReport.id, section, line_text: text }),
  });
  const err = res.ok ? null : await errorText(res, "Could not save the mark");
  await loadMarks();
  refreshMarks();
  // After the refresh, which rewrites the tags.
  if (err) alertLine(findRow(section, text), err);
}
/** Returns an error message or null. */
async function removeMark(id) {
  const res = await api(`/api/marks/${id}`, { method: "DELETE" });
  const err = res.ok ? null : await errorText(res, "Could not remove the mark");
  await loadMarks();
  refreshMarks();
  if (err) announce(err);
  return err;
}
function alertLine(tr, msg) {
  tr?.querySelector(".mark-tags")?.insertAdjacentHTML("beforeend", `<span class="error">${escapeHtml(msg)}</span>`);
  announce(msg);
}

/** Mark buttons: set a mark; on a set mark, the first click arms "Remove?" and the second within 5 s removes it. */
async function onMarkClick(e) {
  const pb = e.target.closest(".mark-pick button");
  if (pb) return onPickClick(pb);
  const b = e.target.closest(".mk");
  if (!b) return;
  const tr = b.closest("tr");
  if (!tr) return; // the host map's own buttons (hostmap.js handles them)
  const kind = b.dataset.kind;
  const hosts = tr.dataset.hosts ? tr.dataset.hosts.split(" ") : [];
  // Several addresses on the line: White / Black open a chooser where each address is toggled on its own.
  if (kind !== "todo" && hosts.length > 1) {
    const box = tr.querySelector(".mark-pick");
    if (!box.hidden && box.dataset.kind === kind) { box.hidden = true; return; }
    box.dataset.kind = kind;
    box.hidden = false;
    renderPick(tr);
    return;
  }
  const existing = kind === "todo" ? [todoMark(tr.dataset.section, tr.dataset.text)].filter(Boolean) : hosts.map(hostMark).filter((m) => m && m.kind === kind);
  if (existing.length) {
    if (!b.classList.contains("armed")) {
      b.classList.add("armed");
      b.textContent = "Remove?";
      delete b.dataset.lbl;
      announce("Press again within 5 seconds to remove the mark.");
      setTimeout(() => { b.classList.remove("armed"); refreshMarks(); }, 5000);
      return;
    }
    b.classList.remove("armed");
    for (const m of existing) await removeMark(m.id);
    return;
  }
  return kind === "todo" ? addMark(tr, kind) : addMark(tr, kind, hosts[0]);
}
$("#report").addEventListener("click", (e) => {
  onMarkClick(e).catch((err) => { if (!quiet(err)) announce(failText(err, "Saving the mark")); });
});

/** The address chooser: one toggle per address (lit while on this list), All, and Close. */
function renderPick(tr) {
  const box = tr.querySelector(".mark-pick");
  const kind = box.dataset.kind;
  const hosts = tr.dataset.hosts.split(" ");
  const act = box.contains(document.activeElement) ? markControl(document.activeElement) : null;
  box.innerHTML = `<small>${kind === "whitelist" ? "Whitelist" : "Blacklist"} addresses (click to add or remove):</small>` +
    hosts.map((h) => {
      const m = hostMark(h);
      const on = m?.kind === kind;
      const other = m && !on ? ` title="Now on the ${m.kind}; clicking moves it"` : "";
      return `<button type="button" class="btn pick${on ? ` on ${kind}` : ""}" data-host="${escapeHtml(h)}" aria-pressed="${on}"${other}>${on ? `<span aria-hidden="true">${kind === "whitelist" ? "✓" : "⛔"}</span> ` : ""}${escapeHtml(h)}</button>`;
    }).join("") +
    `<button type="button" class="btn pick-all">All</button><button type="button" class="btn pick-close">Close</button>`;
  if (act) box.querySelector(act)?.focus({ preventScroll: true });
}

async function onPickClick(pb) {
  const tr = pb.closest("tr");
  const box = tr.querySelector(".mark-pick");
  const kind = box.dataset.kind;
  if (pb.classList.contains("pick-close")) {
    box.hidden = true;
    tr.querySelector(`.mk[data-kind="${kind}"]`)?.focus();
    return;
  }
  const hosts = pb.classList.contains("pick-all") ? tr.dataset.hosts.split(" ").filter((h) => hostMark(h)?.kind !== kind) : [pb.dataset.host];
  box.querySelectorAll("button").forEach((x) => (x.disabled = true));
  if (!pb.classList.contains("pick-all") && hostMark(pb.dataset.host)?.kind === kind) await removeMark(hostMark(pb.dataset.host).id);
  else for (const h of hosts) await addMark(tr, kind, h);
}

/** Open the tab holding a marked line, scroll to it, flash it and move focus to it. */
async function focusMark(id, tabs) {
  const m = marks.find((x) => x.id === id);
  if (!m) return;
  if (m.section === HOST_MAP_SECTION) {
    await tabs?.show("host-map");
    selectHost(hostMapIp(m), true);
    return;
  }
  const rows = [...$("#report").querySelectorAll("tr[data-section]:not(.mark-copy)")];
  const tr = rows.find((r) => r.dataset.section === m.section && (m.kind === "todo" ? r.dataset.text === m.line_text : r.dataset.hosts.split(" ").includes(m.host)))
    ?? rows.find((r) => m.host && r.dataset.hosts.split(" ").includes(m.host));
  if (!tr) return;
  tr.hidden = false; // a line opened from the Lists page shows even if the filter hides its kind
  await tabs?.show(tabs.panelOf(tr));
  tr.scrollIntoView({ behavior: scrollBehavior(), block: "center" });
  tr.tabIndex = -1;
  tr.focus({ preventScroll: true });
  tr.classList.add("flash");
  setTimeout(() => tr.classList.remove("flash"), 2500);
}

async function showReport(id, markId = null, moveFocus = false) {
  reportCtrl?.abort();
  searchCtrl?.abort();
  const ctrl = new AbortController();
  reportCtrl = ctrl;
  const signal = timedSignal(ctrl.signal, 30000);
  try {
    const res = await api(`/api/captures/${id}/report`, { signal });
    if (!res.ok) throw new Error(await errorText(res, "Could not open the report"));
    const body = await res.json();
    if (ctrl !== reportCtrl) return;
    currentReport = { id, ...body };
    forgetHostMap(id); // a re-run may have replaced it
    currentTab = null; // a newly opened report starts on the first tab (Summary)
    setSearch(""); // and with no search
    await loadMarks(signal);
  } catch (err) {
    if (err instanceof LoginRequired || ctrl !== reportCtrl || (err?.name === "AbortError" && ctrl.signal.aborted)) return;
    const notice = failText(err, "Opening the report");
    listNotice = notice;
    // A one-off notice: clear it after a while so it does not stay above the list for good.
    setTimeout(() => { if (listNotice === notice) { listNotice = ""; showListMessage(); } }, 20000);
    location.hash = "";
    return;
  }
  if (ctrl !== reportCtrl) return;
  unmountHostMap();
  showView("report-view");
  $("#download").href = `/api/captures/${currentReport.id}/report.md`;
  $("#rerun").disabled = false;
  const el = $("#report");
  el.classList.remove("cv");
  headingIds.clear();
  el.innerHTML = marked.parse(String(currentReport.markdown ?? ""));
  for (const th of el.querySelectorAll("th:not([scope])")) th.scope = "col";
  wrapTables(el);
  linkEvidence(el);
  addMarkSections(el);
  const tabs = buildTabs(el);
  currentTabs = tabs;
  el.querySelector(".tabs")?.before(searchBar(), filterBar());
  decorateMarks(el);
  // Row text is read; from now on tables further down a tab may skip rendering until scrolled near.
  el.classList.add("cv");
  // Diagrams outside any tab (none today) render straight away.
  await runMermaid([...el.querySelectorAll(".mermaid")].filter((n) => !n.closest(".tab-panel")));
  if (tabs) await tabs.show(currentTab);
  if (ctrl !== reportCtrl) return;
  if (markId) await focusMark(markId, tabs);
  else if (moveFocus) {
    window.scrollTo(0, 0);
    focusHeading(el.querySelector("h1") ?? el);
  }
}
// In-report anchors must not change the route; a link into another tab opens that tab first.
$("#report").addEventListener("click", async (e) => {
  const a = e.target.closest('a[href^="#"]');
  if (!a) return;
  e.preventDefault();
  const el = $("#report");
  const target = el.querySelector(`#${CSS.escape(a.getAttribute("href").slice(1))}`);
  if (!target) return;
  const sec = currentTabs?.panelOf(target);
  if (sec) await currentTabs.show(sec);
  target.scrollIntoView({ behavior: scrollBehavior() });
  focusHeading(target);
});

// ---------------------------------------------------------------- lists page
const LIST_KINDS = { whitelist: "Whitelisted hosts", blacklist: "Blacklisted hosts", todo: "To-do lines" };
let listTab = "whitelist";
/** The saved line text, with evidence links to the lookup providers (VirusTotal, AbuseIPDB) made clickable again.
 *  Only these https hosts are linked; anything else from the capture stays plain text. */
const PROVIDER_URL = /https:\/\/(?:www\.virustotal\.com|www\.abuseipdb\.com)\/[^\s|<>"']+/g;
function linkProviders(text) {
  let out = "", last = 0;
  for (const m of String(text ?? "").matchAll(PROVIDER_URL)) {
    out += escapeHtml(text.slice(last, m.index)) + `<a href="${escapeHtml(m[0])}" target="_blank" rel="noopener noreferrer">${escapeHtml(m[0])}</a>`;
    last = m.index + m[0].length;
  }
  return out + escapeHtml(String(text ?? "").slice(last));
}

function setListsMsg(msg, isError = false) {
  const p = $("#lists-msg");
  p.classList.toggle("error", isError);
  p.textContent = msg;
}

async function showLists(moveFocus = false) {
  try {
    await loadMarks();
  } catch (err) {
    if (quiet(err)) return;
    showView("lists-view");
    setListsMsg(failText(err, "Loading the lists"), true);
    return;
  }
  showView("lists-view");
  setListsMsg("");
  renderLists();
  if (moveFocus) { window.scrollTo(0, 0); focusHeading($("#lists-h")); }
}
function updateListCounts() {
  for (const k of Object.keys(LIST_KINDS)) $(`#ltab-${k} .n`).textContent = `(${marks.filter((m) => m.kind === k).length})`;
}
const EMPTY_LIST = `<tr><td colspan="7">Nothing on this list yet. Use the Mark column in a report's Threats, Who's who, Contacted without a DNS lookup, Conversations explained or Things worth a look tab.</td></tr>`;
/** Only the selected list's rows are rebuilt; the tabs stay (and keep focus). */
function renderLists() {
  for (const k of Object.keys(LIST_KINDS)) {
    const t = $(`#ltab-${k}`), on = k === listTab;
    t.setAttribute("aria-selected", String(on));
    t.tabIndex = on ? 0 : -1;
  }
  updateListCounts();
  $("#lists-panel").setAttribute("aria-labelledby", `ltab-${listTab}`);
  const table = $("#lists-table");
  table.caption.textContent = LIST_KINDS[listTab];
  const rows = marks.filter((m) => m.kind === listTab);
  const capture = (m) => `${escapeHtml(m.capture_name)}${m.report_exists ? "" : " <small>(capture deleted)</small>"}`;
  const open = (m) => (m.report_exists ? `<a class="btn" href="#report/${num(m.capture_id)}/mark/${num(m.id)}">Open line</a> ` : "");
  const note = (m) => `<textarea class="note" rows="2" maxlength="65000" data-id="${num(m.id)}" placeholder="Add a note" aria-label="Note">${escapeHtml(m.note ?? "")}</textarea>`;
  const remove = (m) => `<button type="button" class="btn rm" data-id="${num(m.id)}">Remove</button>`;
  const th = (cells) => `<tr>${cells.map((c) => `<th scope="col">${c}</th>`).join("")}</tr>`;
  table.tHead.innerHTML = listTab === "todo"
    ? th(["Done", "Line", "Section", "Capture", "Marked", "Note", '<span class="visually-hidden">Actions</span>'])
    : th(["Host", "Line it was marked on", "Section", "Capture", "Marked", "Note", '<span class="visually-hidden">Actions</span>']);
  table.tBodies[0].innerHTML = rows.map((m) => `<tr data-id="${num(m.id)}">${listTab === "todo"
    ? `<td><label class="done"><input type="checkbox" data-id="${num(m.id)}" aria-label="Done"${m.done_UTC ? " checked" : ""}> <span class="when">${m.done_UTC ? localTime(m.done_UTC) : ""}</span></label></td>`
    : `<td><code>${escapeHtml(m.host)}</code></td>`}<td class="line">${linkProviders(m.line_text)}</td><td>${escapeHtml(SECTION_NAME[m.section] ?? m.section)}</td><td>${capture(m)}</td><td>${localTime(m.created_UTC)}</td><td>${note(m)}</td><td class="actions">${open(m)}${remove(m)}</td></tr>`).join("") || EMPTY_LIST;
  table.querySelectorAll("textarea.note").forEach(growNote);
}
/** Notes grow with their text (multi-line); the box can also be dragged taller. */
function growNote(t) { t.style.height = "auto"; t.style.height = `${t.scrollHeight + 2}px`; }
$("#lists-table").addEventListener("input", (e) => { if (e.target.matches("textarea.note")) growNote(e.target); });
$("#lists-tabs").addEventListener("click", (e) => {
  const b = e.target.closest(".tab");
  if (!b || b.dataset.kind === listTab) return;
  listTab = b.dataset.kind;
  setListsMsg("");
  renderLists();
});
$("#lists-tabs").addEventListener("keydown", (e) => onTabKey(e, [...$("#lists-tabs").querySelectorAll('[role="tab"]')], (t) => {
  listTab = t.dataset.kind;
  setListsMsg("");
  renderLists();
}));
async function patchMark(id, body) {
  const res = await api(`/api/marks/${id}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!res.ok) throw new Error(await errorText(res, "Could not save"));
}
$("#lists-table").addEventListener("change", async (e) => {
  const t = e.target;
  try {
    if (t.classList.contains("note")) {
      await patchMark(t.dataset.id, { note: t.value });
      const m = marks.find((x) => x.id === Number(t.dataset.id));
      if (m) m.note = t.value;
      setListsMsg("Note saved.");
    } else if (t.type === "checkbox") {
      await patchMark(t.dataset.id, { done: t.checked });
      await loadMarks();
      const m = marks.find((x) => x.id === Number(t.dataset.id));
      const when = t.closest("label")?.querySelector(".when");
      if (when) when.textContent = m?.done_UTC ? localTime(m.done_UTC) : "";
      setListsMsg(t.checked ? "Marked as done." : "Marked as not done.");
    }
  } catch (err) {
    if (err instanceof LoginRequired) return;
    if (t.type === "checkbox") t.checked = !t.checked;
    setListsMsg(failText(err, "Saving"), true);
  }
});
$("#lists-table").addEventListener("click", async (e) => {
  const b = e.target.closest(".rm");
  if (!b) return;
  if (!b.classList.contains("btn-danger")) {
    b.classList.add("btn-danger");
    b.textContent = "Confirm";
    announce("Press Confirm within 5 seconds to remove this entry.");
    setTimeout(() => { if (b.isConnected) { b.classList.remove("btn-danger"); b.textContent = "Remove"; } }, 5000);
    return;
  }
  b.disabled = true;
  try {
    const res = await api(`/api/marks/${b.dataset.id}`, { method: "DELETE" });
    if (!res.ok) throw new Error(await errorText(res, "Could not remove the entry"));
  } catch (err) {
    if (err instanceof LoginRequired) return;
    b.disabled = false;
    setListsMsg(failText(err, "Removing"), true);
    return;
  }
  // Remove the row in place and move focus to the next entry's Remove button (or the list's tab).
  const tr = b.closest("tr");
  const next = tr.nextElementSibling ?? tr.previousElementSibling;
  marks = marks.filter((m) => m.id !== Number(b.dataset.id));
  tr.remove();
  updateListCounts();
  const tb = $("#lists-table").tBodies[0];
  if (!tb.rows.length) tb.innerHTML = EMPTY_LIST;
  (next?.querySelector(".rm") ?? $(`#ltab-${listTab}`)).focus();
  setListsMsg("Entry removed.");
});

// ---------------------------------------------------------------- routing
function route(e) {
  const fromNav = !!e; // a hashchange (not the first load or a login)
  const m = location.hash.match(/^#report\/(\d+)(?:\/mark\/(\d+))?$/);
  const lists = location.hash === "#lists";
  document.body.classList.toggle("report-open", !!m || lists);
  searchCtrl?.abort();
  if (!m) { reportCtrl?.abort(); reportCtrl = null; unmountHostMap(); }
  if (m || lists) { stopPolling(); listNotice = ""; }
  if (m) showReport(Number(m[1]), m[2] ? Number(m[2]) : null, fromNav).catch((err) => { if (!quiet(err)) console.error(err); });
  else if (lists) showLists(fromNav).catch((err) => { if (!quiet(err)) console.error(err); });
  else {
    $("#lists-view").hidden = true;
    $("#report-view").hidden = true;
    if (loggedIn) showView("list-view");
    showListMessage();
    if (fromNav) { window.scrollTo(0, 0); focusHeading($("#reports-h")); }
    refreshList();
    loadStatus();
  }
}
$("#back").addEventListener("click", () => { location.hash = ""; });
$("#rerun").addEventListener("click", () => currentReport && rerun(currentReport.id, $("#rerun")));
$("#home").addEventListener("click", (e) => { e.preventDefault(); location.hash = ""; });
window.addEventListener("hashchange", route);
route();
