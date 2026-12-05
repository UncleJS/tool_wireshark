// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
import { marked } from "/vendor/marked/marked.esm.js";
import mermaid from "/vendor/mermaid/mermaid.esm.min.mjs";

const $ = (s) => document.querySelector(s);
const pad = (n) => String(n).padStart(2, "0");
/** UTC ISO string → local yyyy-MM-dd HH:mm:ss (built from parts, never a locale format). */
function localTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}
const escapeHtml = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const size = (n) => (n < 1048576 ? `${(n / 1024).toFixed(1)} KiB` : `${(n / 1048576).toFixed(1)} MiB`);

// ---------------------------------------------------------------- theme
function applyTheme(t) {
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem("theme", t); } catch {}
  mermaid.initialize({ startOnLoad: false, securityLevel: "strict", theme: t === "light" ? "default" : "dark" });
}
applyTheme(document.documentElement.dataset.theme || "dark");
$("#theme").onclick = () => {
  applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
  if (!$("#report-view").hidden && currentReport) showReport(currentReport, false);
};

// ---------------------------------------------------------------- markdown: no raw HTML, safe links only
const safeUrl = (href) => /^(https?:|#)/i.test(href || "");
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
    image({ href, text }) {
      return /^https:\/\/img\.shields\.io\//.test(href || "") ? `<img src="${escapeHtml(href)}" alt="${escapeHtml(text)}">` : escapeHtml(text);
    },
    code({ text, lang }) {
      if (lang === "mermaid") return `<div class="mermaid">${escapeHtml(text)}</div>`;
      return `<pre><code>${escapeHtml(text)}</code></pre>`;
    },
    heading({ tokens, depth }) {
      const text = this.parser.parseInline(tokens);
      const id = text.replace(/<[^>]+>/g, "").toLowerCase().replace(/&#39;|&amp;|&[a-z]+;/g, "").replace(/[^\w\s-]/g, "").trim().replace(/\s+/g, "-");
      return `<h${depth} id="${id}">${text}</h${depth}>`;
    },
  },
});

// ---------------------------------------------------------------- login
/** fetch that shows the login form when the session is missing or ended. */
async function api(url, opts) {
  const res = await fetch(url, opts);
  if (res.status === 401 && url !== "/api/login") { showLogin(); throw new Error("login required"); }
  return res;
}
function showLogin() {
  clearTimeout(pollTimer);
  $("#list-view").hidden = true;
  $("#report-view").hidden = true;
  $("#logout").hidden = true;
  $("#login-view").hidden = false;
  $("#password").focus();
}
$("#login-form").onsubmit = async (e) => {
  e.preventDefault();
  $("#login-error").hidden = true;
  const res = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password: $("#password").value }) });
  if (!res.ok) {
    let msg = `Login failed (HTTP ${res.status})`;
    try { msg = (await res.json()).error || msg; } catch {}
    $("#login-error").textContent = msg;
    $("#login-error").hidden = false;
    return;
  }
  $("#password").value = "";
  $("#login-view").hidden = true;
  route();
};
$("#logout").onclick = async () => { await fetch("/api/logout", { method: "POST" }); showLogin(); };

// ---------------------------------------------------------------- list
let pollTimer = null;
async function loadList() {
  const res = await api("/api/captures");
  const rows = await res.json();
  $("#login-view").hidden = true;
  $("#logout").hidden = false;
  if (location.hash === "") $("#list-view").hidden = false;
  const tb = $("#captures tbody");
  tb.innerHTML = rows.length ? "" : `<tr><td colspan="7">No captures yet. Upload one above.</td></tr>`;
  let active = false;
  for (const r of rows) {
    const pills = r.status === "done"
      ? `<span class="pill high">${r.high_count ?? 0} high</span><span class="pill medium">${r.medium_count ?? 0} med</span><span class="pill low">${r.low_count ?? 0} low</span>`
      : "—";
    let st = r.status;
    if (r.status === "processing") { st = r.progress ? `Step ${r.progress.step} of ${r.progress.steps}: ${r.stage ?? ""}` : `processing: ${r.stage ?? ""}`; active = true; }
    if (r.status === "queued") { st = `queued${r.queue_position ? ` (#${r.queue_position})` : ""}`; active = true; }
    if (r.status === "failed") st = `failed: ${r.error ?? ""}`;
    const tr = document.createElement("tr");
    tr.dataset.id = r.id;
    tr.innerHTML = `<td>${r.id}</td><td>${escapeHtml(r.original_name)}<br><small>${size(r.size_bytes)}</small></td>
      <td>${localTime(r.uploaded_UTC)}</td><td>${r.packet_count ?? "—"}</td><td>${pills}</td>
      <td class="st-${r.status}">${escapeHtml(st)}${r.status === "processing" && r.progress ? progressHtml(r.progress) : ""}</td>
      <td class="actions">${r.status === "done" ? `<a class="btn btn-primary" href="#report/${r.id}">View</a> <a class="btn" href="/api/captures/${r.id}/report.md">.md</a> ` : ""}${r.status === "done" || r.status === "failed" ? `<button class="btn rerun" type="button">Re-run</button> ` : ""}${r.status !== "processing" ? (armed.has(r.id) ? `<button class="btn del btn-danger" type="button">Confirm</button>` : `<button class="btn del" type="button">Delete</button>`) : ""}</td>`;
    const del = tr.querySelector(".del");
    if (del) del.onclick = () => deleteRow(del, r.id);
    const rr = tr.querySelector(".rerun");
    if (rr) rr.onclick = () => rerun(r.id, rr);
    tb.appendChild(tr);
  }
  clearTimeout(pollTimer);
  if (active && location.hash === "") pollTimer = setTimeout(loadList, 2000);
}

/** Duration as "1 h 5 min", "12 min 5 s" or "40 s". */
function duration(ms) {
  const t = Math.max(0, Math.round(ms / 1000)), h = Math.floor(t / 3600), m = Math.floor((t % 3600) / 60), sec = t % 60;
  return h ? `${h} h ${m} min` : m ? `${m} min ${sec} s` : `${sec} s`;
}

/** Count, time-left estimate, overall bar and elapsed time for a capture being analysed. */
function progressHtml(p) {
  const parts = [];
  if (p.total) {
    parts.push(`${p.done} of ${p.total}`);
    if (p.done > 0 && p.done < p.total) {
      const left = (p.total - p.done) * (p.step_elapsed_ms / p.done);
      parts.push(left < 60000 ? "under a minute left" : `about ${Math.round(left / 60000)} min left`);
    }
  }
  const frac = (p.step - 1 + (p.total ? p.done / p.total : 0)) / p.steps;
  const pct = Math.round(frac * 100);
  return `${parts.length ? `<div class="prog-detail">${parts.join(" · ")}</div>` : ""}
    <div class="prog-bar" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct}"><span style="width:${pct}%"></span></div>
    <div class="prog-detail">${pct}% · elapsed ${duration(p.elapsed_ms)}</div>`;
}

/** Analyse a stored capture again with the current code and lists; the list then shows its progress. */
async function rerun(id, btn) {
  if (btn) btn.disabled = true;
  const res = await api(`/api/captures/${id}/rerun`, { method: "POST" });
  if (!res.ok) {
    let msg = `Re-run failed (HTTP ${res.status})`;
    try { msg = (await res.json()).error || msg; } catch {}
    $("#upload-error").textContent = msg;
    $("#upload-error").hidden = false;
  }
  if (location.hash === "") loadList();
  else location.hash = "";
}

/** First click arms the button ("Confirm"), the second within 5 s deletes. Armed ids survive list refreshes. */
const armed = new Map();
async function deleteRow(btn, id) {
  if (!armed.has(id)) {
    btn.classList.add("btn-danger");
    btn.textContent = "Confirm";
    armed.set(id, setTimeout(() => {
      armed.delete(id);
      const b = document.querySelector(`tr[data-id="${id}"] .del`);
      if (b) { b.classList.remove("btn-danger"); b.textContent = "Delete"; }
    }, 5000));
    return;
  }
  clearTimeout(armed.get(id));
  armed.delete(id);
  btn.disabled = true;
  const res = await api(`/api/captures/${id}`, { method: "DELETE" });
  if (!res.ok) {
    let msg = `Delete failed (HTTP ${res.status})`;
    try { msg = (await res.json()).error || msg; } catch {}
    $("#upload-error").textContent = msg;
    $("#upload-error").hidden = false;
  }
  loadList();
}

async function loadStatus() {
  try {
    const s = await (await api("/api/status")).json();
    const lists = s.blocklists.filter((b) => b.entries > 0);
    const item = (ok, text) => `<span class="${ok ? "ok" : "bad"}">${ok ? "✔" : "✖"} ${escapeHtml(text)}</span>`;
    $("#status").innerHTML = [
      item(s.suricata?.rules_present, s.suricata?.rules_present ? `Suricata rules (updated ${localTime(s.suricata.rules_updated_UTC)})` : "Suricata rules not loaded yet"),
      item(lists.length === s.blocklists.length, `Blocklists ${lists.length}/${s.blocklists.length} loaded`),
      item(s.virustotal, s.virustotal ? "VirusTotal key set" : "VirusTotal: no key"),
      item(s.abuseipdb, s.abuseipdb ? "AbuseIPDB key set" : "AbuseIPDB: no key"),
      `<span>${s.retention_days ? `Auto-delete after ${s.retention_days} days` : "Auto-delete off"}</span>`,
    ].join("");
  } catch {}
}

// ---------------------------------------------------------------- upload
function upload(file) {
  $("#upload-error").hidden = true;
  $("#upload-progress").hidden = false;
  const fd = new FormData();
  fd.append("file", file);
  const xhr = new XMLHttpRequest();
  xhr.open("POST", "/api/captures");
  xhr.upload.onprogress = (e) => {
    if (e.lengthComputable) {
      $("#bar").value = (e.loaded / e.total) * 100;
      $("#upload-text").textContent = `Uploading ${file.name}: ${size(e.loaded)} / ${size(e.total)}`;
    }
  };
  xhr.onload = () => {
    $("#upload-progress").hidden = true;
    if (xhr.status === 401) return showLogin();
    if (xhr.status !== 201) {
      let msg = `Upload failed (HTTP ${xhr.status})`;
      try { msg = JSON.parse(xhr.responseText).error || msg; } catch {}
      $("#upload-error").textContent = msg;
      $("#upload-error").hidden = false;
    }
    loadList();
  };
  xhr.onerror = () => { $("#upload-progress").hidden = true; $("#upload-error").textContent = "Upload failed (network error)."; $("#upload-error").hidden = false; };
  xhr.send(fd);
}
$("#file").onchange = (e) => e.target.files[0] && upload(e.target.files[0]);
const drop = $("#drop");
drop.ondragover = (e) => { e.preventDefault(); drop.classList.add("over"); };
drop.ondragleave = () => drop.classList.remove("over");
drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove("over"); if (e.dataTransfer.files[0]) upload(e.dataTransfer.files[0]); };

// ---------------------------------------------------------------- report view
let currentReport = null;
/** Open tab of the shown report (section id); kept when the theme re-renders the report. */
let currentTab = null;
/** Sections without a meaningful item count. */
const NO_COUNT = new Set(["summary", "host-map", "how-this-report-was-made"]);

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
    btn.setAttribute("aria-controls", panel.id);
    btn.textContent = NO_COUNT.has(sec.id) ? sec.title : `${sec.title} (${rows})`;
    panel.setAttribute("aria-labelledby", btn.id);
    bar.append(btn);
    panels.set(sec.id, panel);
  }
  panels.values().next().value.before(bar);
  const rendered = new Set();
  const show = async (id) => {
    if (!panels.has(id)) id = tabbed[0].id;
    currentTab = id;
    for (const b of bar.children) {
      const on = b.dataset.section === id;
      b.setAttribute("aria-selected", String(on));
      b.tabIndex = on ? 0 : -1;
    }
    for (const [pid, p] of panels) p.hidden = pid !== id;
    // Mermaid needs a visible element to measure, so diagrams render when their tab first opens.
    if (!rendered.has(id)) {
      rendered.add(id);
      const nodes = panels.get(id).querySelectorAll(".mermaid");
      if (nodes.length) try { await mermaid.run({ nodes }); } catch (err) { console.error(err); }
    }
  };
  bar.addEventListener("click", (e) => { const b = e.target.closest(".tab"); if (b) show(b.dataset.section); });
  bar.addEventListener("keydown", (e) => {
    const keys = { ArrowRight: 1, ArrowLeft: -1 };
    if (!(e.key in keys)) return;
    const tabs = [...bar.children];
    const i = (tabs.findIndex((b) => b.dataset.section === currentTab) + keys[e.key] + tabs.length) % tabs.length;
    show(tabs[i].dataset.section).then(() => tabs[i].focus());
    e.preventDefault();
  });
  return { show, panelOf: (node) => [...panels].find(([, p]) => p.contains(node))?.[0] };
}

async function showReport(id, fetchIt = true) {
  if (fetchIt) {
    const res = await api(`/api/captures/${id}/report`);
    if (!res.ok) { location.hash = ""; return; }
    currentReport = { id, ...(await res.json()) };
    currentTab = null; // a newly opened report starts on the first tab (Summary)
  }
  $("#login-view").hidden = true;
  $("#logout").hidden = false;
  $("#list-view").hidden = true;
  $("#report-view").hidden = false;
  $("#download").href = `/api/captures/${currentReport.id}/report.md`;
  $("#rerun").disabled = false;
  const el = $("#report");
  el.innerHTML = marked.parse(currentReport.markdown);
  const tabs = buildTabs(el);
  // In-report anchors must not change the route; a link into another tab opens that tab first.
  el.querySelectorAll('a[href^="#"]').forEach((a) => a.addEventListener("click", async (e) => {
    e.preventDefault();
    const target = document.getElementById(a.getAttribute("href").slice(1));
    if (!target) return;
    const sec = tabs?.panelOf(target);
    if (sec) await tabs.show(sec);
    target.scrollIntoView({ behavior: "smooth" });
  }));
  // Diagrams outside any tab (none today) render straight away.
  const loose = [...el.querySelectorAll(".mermaid")].filter((n) => !n.closest(".tab-panel"));
  if (loose.length) try { await mermaid.run({ nodes: loose }); } catch (err) { console.error(err); }
  if (tabs) await tabs.show(currentTab);
}

function route() {
  const m = location.hash.match(/^#report\/(\d+)$/);
  document.body.classList.toggle("report-open", !!m);
  if (m) showReport(Number(m[1])).catch(() => {});
  else {
    $("#report-view").hidden = true;
    loadList().catch(() => {});
    loadStatus();
  }
}
$("#back").onclick = () => { location.hash = ""; };
$("#rerun").onclick = () => currentReport && rerun(currentReport.id, $("#rerun"));
$("#home").onclick = (e) => { e.preventDefault(); location.hash = ""; };
window.addEventListener("hashchange", route);
route();
setInterval(loadStatus, 60000);
