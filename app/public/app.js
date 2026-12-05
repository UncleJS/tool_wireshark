// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
import { marked } from "/vendor/marked/marked.esm.js";
import mermaid from "/vendor/mermaid/mermaid.esm.min.mjs";
import { forgetHostMap, mountHostMap, refreshHostMap, selectHost } from "./hostmap.js";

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
  $("#logout").hidden = true; $("#lists-link").hidden = true;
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
  $("#logout").hidden = false; $("#lists-link").hidden = false;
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
    btn.dataset.title = sec.title;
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
      if (id === "host-map") await mountHostMap(panels.get(id), hostMapCtx(show));
      else await runMermaid(panels.get(id).querySelectorAll(".mermaid"));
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

async function runMermaid(nodes) {
  if (nodes.length) try { await mermaid.run({ nodes }); } catch (err) { console.error(err); }
}

// ---------------------------------------------------------------- host map tab (hostmap.js)
/** Section name of marks set from the host map; their line text is "Host map | IP | name | owner". */
const HOST_MAP_SECTION = "Host map";
const hostMapIp = (m) => m.host ?? m.line_text.split(" | ")[1];
/** What the interactive host map needs from the report page. */
function hostMapCtx(show) {
  return {
    captureId: currentReport.id,
    api, escapeHtml, localTime, termTest, runMermaid,
    hiddenKinds: () => hidden,
    hostMark,
    todoFor: (ip) => marks.find((m) => m.kind === "todo" && m.capture_id === currentReport.id && m.section === HOST_MAP_SECTION && hostMapIp(m) === ip),
    /** Whitelist / blacklist the host, or add it to the to-do list; returns an error message or null. */
    async mark(kind, n) {
      const res = await api("/api/marks", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ kind, host: kind === "todo" ? null : n.ip, capture_id: currentReport.id, section: HOST_MAP_SECTION, line_text: [HOST_MAP_SECTION, n.ip, n.name, n.owner ?? ""].map((x) => x.replace(/\s*\|\s*/g, " / ")).join(" | ") }),
      });
      let err = null;
      if (!res.ok) { err = `Could not save the mark (HTTP ${res.status})`; try { err = (await res.json()).error || err; } catch {} }
      await loadMarks();
      refreshMarks();
      return err;
    },
    async unmark(id) { await removeMark(id); return null; },
    /** Search the report's tables for these addresses and open the tab that lists them. */
    async findInReport(q, all) {
      const bar = $("#report .search-bar");
      if (!bar) return;
      bar.querySelector(`.sm[data-mode="${all ? "all" : "any"}"]`)?.click();
      bar.querySelector(".sq").value = q;
      setSearch(q);
      applyFilter();
      await show(all ? "conversations-explained" : "whos-who");
      bar.scrollIntoView({ behavior: "smooth", block: "start" });
    },
  };
}

// ---------------------------------------------------------------- marks (whitelist, blacklist, to-do)
// Whitelist / blacklist label a host (IP) in every report; a to-do marks one line of one report.
let marks = [];
async function loadMarks() { marks = await (await api("/api/marks")).json(); }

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

/** Add a Marks column to every markable table; refreshMarks() then shows the current state. */
function decorateMarks(el) {
  for (const panel of el.querySelectorAll(".tab-panel")) {
    const section = panel.id.replace(/^panel-/, "");
    if (!MARKABLE.has(section)) continue;
    for (const table of panel.querySelectorAll("table")) {
      const head = table.tHead?.rows[0];
      if (head) { const th = document.createElement("th"); th.textContent = "Mark"; th.className = "mark-cell"; head.append(th); }
      for (const tr of table.tBodies[0]?.rows ?? []) {
        tr.dataset.section = section;
        tr.dataset.text = rowText(tr);
        tr.dataset.hosts = rowHosts(tr, section).join(" ");
        const td = document.createElement("td");
        td.className = "mark-cell";
        td.innerHTML = `<div class="mark-btns"><button type="button" class="mk" data-kind="whitelist" title="Whitelist the host on this line (all captures)">✓ White</button><button type="button" class="mk" data-kind="blacklist" title="Blacklist the host on this line (all captures)">⛔ Black</button><button type="button" class="mk" data-kind="todo" title="Add this line to the to-do list">☐ To-do</button></div><div class="mark-tags"></div><div class="mark-pick" hidden></div>`;
        tr.append(td);
      }
    }
  }
  el.addEventListener("click", onMarkClick);
  refreshMarks(el);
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
      if (b.disabled) b.title = "No IP address on this line";
      if (!b.classList.contains("armed")) b.textContent = { whitelist: "✓ White", blacklist: "⛔ Black", todo: todo?.done_UTC ? "☑ To-do" : "☐ To-do" }[k];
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

/** Add the three tab sections (before the license footer) so buildTabs turns them into tabs. */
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

/** Fill each tab with copies of this report's rows that carry that mark, grouped by the section they come from.
 *  The copies keep their Mark buttons; the filter never hides them. */
function renderMarkTabs(el) {
  for (const box of el.querySelectorAll(".mark-list")) {
    const kind = box.dataset.kind;
    // Keep an open address chooser open across the rebuild.
    const open = new Set([...box.querySelectorAll("tr.mark-copy")].filter((tr) => !tr.querySelector(".mark-pick").hidden).map((tr) => `${tr.dataset.section}\n${tr.dataset.text}\n${tr.querySelector(".mark-pick").dataset.kind}`));
    box.innerHTML = "";
    const rows = [...el.querySelectorAll("tr[data-section]:not(.mark-copy)")].filter((tr) => (tr.dataset.marks || "").split(" ").includes(kind));
    if (!rows.length) {
      box.innerHTML = `<p><em>Nothing in this report is ${MARK_TABS.find(([k]) => k === kind)[2]}.</em></p>`;
      continue;
    }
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
        c.hidden = false;
        const pick = c.querySelector(".mark-pick");
        const key = `${c.dataset.section}\n${c.dataset.text}\n${pick.dataset.kind}`;
        pick.hidden = !open.has(key);
        if (!pick.hidden) renderPick(c);
        table.tBodies[0].append(c);
      }
      box.append(h, table);
    }
  }
}

// ---------------------------------------------------------------- mark filter
// Hides rows that carry a mark; all off (show everything) by default. Remembered in this browser for every report.
const FILTER_KINDS = [["whitelist", "Hide whitelisted"], ["blacklist", "Hide blacklisted"], ["todo", "Hide to-do"]];
let hidden = new Set();
try { hidden = new Set(JSON.parse(localStorage.getItem("markFilter") || "[]").filter((k) => FILTER_KINDS.some(([f]) => f === k))); } catch {}

/** The filter bar, placed above the tabs. */
function filterBar() {
  const bar = document.createElement("div");
  bar.className = "mark-filter";
  bar.innerHTML = `<span>Filter:</span>` + FILTER_KINDS.map(([k, label]) =>
    `<button type="button" class="mf" data-kind="${k}" aria-pressed="${hidden.has(k)}">${label}</button>`).join("") +
    `<button type="button" class="mf-all" title="Hide all three">Hide all</button><button type="button" class="mf-none" title="Show everything">Show all</button><span class="mf-note"></span>`;
  bar.addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    if (b.classList.contains("mf")) hidden.has(b.dataset.kind) ? hidden.delete(b.dataset.kind) : hidden.add(b.dataset.kind);
    else if (b.classList.contains("mf-all")) hidden = new Set(FILTER_KINDS.map(([k]) => k));
    else if (b.classList.contains("mf-none")) hidden.clear();
    try { localStorage.setItem("markFilter", JSON.stringify([...hidden])); } catch {}
    applyFilter();
  });
  return bar;
}

// ---------------------------------------------------------------- word / IP search
// In the report (default): rows whose text has any / all of the terms, case-insensitive. An IP address term
// matches only that whole address (10.0.0.1 does not match 10.0.0.15). "Search raw packets" asks the server
// to run the same terms over the capture file itself.
const search = { q: "", terms: [], mode: localStorage.getItem("searchMode") === "all" ? "all" : "any" };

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
  wrap.innerHTML = `<div class="search-bar"><span>Search:</span>
    <input type="search" class="sq" placeholder="Words or IP addresses, separated by spaces" aria-label="Search words or IP addresses">
    <button type="button" class="sm" data-mode="any" title="Rows with at least one of the words">Any word</button>
    <button type="button" class="sm" data-mode="all" title="Rows with every one of the words">All words</button>
    <button type="button" class="sp" title="Search the packets in the capture file itself (runs on the server)">Search raw packets</button>
    <button type="button" class="sc">Clear</button><span class="sq-note"></span></div>
    <div class="packet-results" hidden></div>`;
  const input = wrap.querySelector(".sq");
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
      try { localStorage.setItem("searchMode", search.mode); } catch {}
      modes();
      applyFilter();
    } else if (b.classList.contains("sc")) {
      input.value = "";
      setSearch("");
      wrap.querySelector(".packet-results").hidden = true;
      applyFilter();
    } else if (b.classList.contains("sp")) searchPackets(input.value, wrap.querySelector(".packet-results"), b);
    else if (b.classList.contains("pr-close")) wrap.querySelector(".packet-results").hidden = true;
  });
  return wrap;
}

async function searchPackets(q, box, btn) {
  box.hidden = false;
  if (!q.trim()) { box.innerHTML = `<p class="pr-head">Type a word or IP address first. <button type="button" class="pr-close">Close</button></p>`; return; }
  btn.disabled = true;
  box.innerHTML = `<p class="pr-head">Searching the packets in the capture file…</p>`;
  try {
    const res = await api(`/api/captures/${currentReport.id}/packets?${new URLSearchParams({ q, mode: search.mode })}`);
    const data = await res.json();
    if (!res.ok) { box.innerHTML = `<p class="pr-head">${escapeHtml(data.error || "Search failed.")} <button type="button" class="pr-close">Close</button></p>`; return; }
    const n = data.packets.length;
    const head = n
      ? `${data.more ? `More than ${data.limit} packets match; showing the first ${data.limit}.` : `${n} packet${n === 1 ? " matches" : "s match"}.`}`
      : "No packets match.";
    const slow = data.timed_out ? " The search took too long and was stopped; the list may be incomplete." : "";
    box.innerHTML = `<p class="pr-head"><strong>Raw packets</strong> (${search.mode === "all" ? "all words" : "any word"}: ${escapeHtml(q.trim())}): ${head}${slow} <button type="button" class="pr-close">Close</button></p>` +
      (n ? `<div class="pr-scroll"><table><thead><tr><th>No.</th><th>Time</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Length</th><th>Info</th></tr></thead><tbody>${
        data.packets.map((p) => `<tr><td>${p.no}</td><td>${localTime(p.time_UTC)}</td><td>${escapeHtml(p.src)}</td><td>${escapeHtml(p.dst)}</td><td>${escapeHtml(p.proto)}</td><td>${p.len}</td><td>${escapeHtml(p.info)}</td></tr>`).join("")
      }</tbody></table></div>` : "");
  } catch {
    box.innerHTML = `<p class="pr-head">Search failed. <button type="button" class="pr-close">Close</button></p>`;
  } finally {
    btn.disabled = false;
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
  if (sn) sn.textContent = search.terms.length ? `${matched} matching row${matched === 1 ? "" : "s"} in this report` : "";
  for (const b of el.querySelectorAll(".mark-filter .mf")) b.setAttribute("aria-pressed", String(hidden.has(b.dataset.kind)));
  const note = el.querySelector(".mark-filter .mf-note");
  if (note) note.textContent = hidden.size ? `${off} row${off === 1 ? "" : "s"} hidden` : "Showing everything";
  for (const tab of el.querySelectorAll(".tabs .tab")) {
    const sec = tab.dataset.section;
    if (NO_COUNT.has(sec)) continue;
    const rows = [...el.querySelectorAll(`#panel-${CSS.escape(sec)} table tbody tr`)];
    const shown = rows.filter((r) => !r.hidden).length;
    tab.textContent = `${tab.dataset.title} (${shown === rows.length ? rows.length : `${shown} of ${rows.length}`})`;
  }
  refreshHostMap();
}

async function addMark(tr, kind, host) {
  const res = await api("/api/marks", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ kind, host, capture_id: currentReport.id, section: tr.dataset.section, line_text: tr.dataset.text }),
  });
  if (!res.ok) { let m = `Could not save the mark (HTTP ${res.status})`; try { m = (await res.json()).error || m; } catch {} ; alertLine(tr, m); }
  await loadMarks();
  refreshMarks();
}
async function removeMark(id) {
  await api(`/api/marks/${id}`, { method: "DELETE" });
  await loadMarks();
  refreshMarks();
}
function alertLine(tr, msg) { tr.querySelector(".mark-tags").insertAdjacentHTML("beforeend", `<span class="error">${escapeHtml(msg)}</span>`); }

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
      setTimeout(() => { b.classList.remove("armed"); refreshMarks(); }, 5000);
      return;
    }
    b.classList.remove("armed");
    for (const m of existing) await removeMark(m.id);
    return;
  }
  return kind === "todo" ? addMark(tr, kind) : addMark(tr, kind, hosts[0]);
}

/** The address chooser: one toggle per address (lit while on this list), All, and Close. */
function renderPick(tr) {
  const box = tr.querySelector(".mark-pick");
  const kind = box.dataset.kind;
  const hosts = tr.dataset.hosts.split(" ");
  box.innerHTML = `<small>${kind === "whitelist" ? "Whitelist" : "Blacklist"} addresses (click to add or remove):</small>` +
    hosts.map((h) => {
      const m = hostMark(h);
      const on = m?.kind === kind;
      const other = m && !on ? ` title="Now on the ${m.kind}; clicking moves it"` : "";
      return `<button type="button" class="btn pick${on ? ` on ${kind}` : ""}" data-host="${escapeHtml(h)}" aria-pressed="${on}"${other}>${on ? (kind === "whitelist" ? "✓ " : "⛔ ") : ""}${escapeHtml(h)}</button>`;
    }).join("") +
    `<button type="button" class="btn pick-all">All</button><button type="button" class="btn pick-close">Close</button>`;
}

async function onPickClick(pb) {
  const tr = pb.closest("tr");
  const box = tr.querySelector(".mark-pick");
  const kind = box.dataset.kind;
  if (pb.classList.contains("pick-close")) { box.hidden = true; return; }
  const hosts = pb.classList.contains("pick-all") ? tr.dataset.hosts.split(" ").filter((h) => hostMark(h)?.kind !== kind) : [pb.dataset.host];
  box.querySelectorAll("button").forEach((x) => (x.disabled = true));
  if (!pb.classList.contains("pick-all") && hostMark(pb.dataset.host)?.kind === kind) await removeMark(hostMark(pb.dataset.host).id);
  else for (const h of hosts) await addMark(tr, kind, h);
}

/** Open the tab holding a marked line, scroll to it and flash it. */
async function focusMark(id, tabs) {
  const m = marks.find((x) => x.id === id);
  if (!m) return;
  if (m.section === HOST_MAP_SECTION) {
    await tabs?.show("host-map");
    selectHost(hostMapIp(m));
    return;
  }
  const tr = [...$("#report").querySelectorAll("tr[data-section]:not(.mark-copy)")].find((r) => r.dataset.section === m.section && (m.kind === "todo" ? r.dataset.text === m.line_text : r.dataset.hosts.split(" ").includes(m.host)))
    ?? [...$("#report").querySelectorAll("tr[data-section]:not(.mark-copy)")].find((r) => m.host && r.dataset.hosts.split(" ").includes(m.host));
  if (!tr) return;
  tr.hidden = false; // a line opened from the Lists page shows even if the filter hides its kind
  await tabs?.show(tabs.panelOf(tr));
  tr.scrollIntoView({ behavior: "smooth", block: "center" });
  tr.classList.add("flash");
  setTimeout(() => tr.classList.remove("flash"), 2500);
}

async function showReport(id, fetchIt = true, markId = null) {
  if (fetchIt) {
    const res = await api(`/api/captures/${id}/report`);
    if (!res.ok) { location.hash = ""; return; }
    currentReport = { id, ...(await res.json()) };
    forgetHostMap(id); // a re-run may have replaced it
    currentTab = null; // a newly opened report starts on the first tab (Summary)
    setSearch(""); // and with no search
    await loadMarks();
  }
  $("#lists-view").hidden = true;
  $("#login-view").hidden = true;
  $("#logout").hidden = false; $("#lists-link").hidden = false;
  $("#list-view").hidden = true;
  $("#report-view").hidden = false;
  $("#download").href = `/api/captures/${currentReport.id}/report.md`;
  $("#rerun").disabled = false;
  const el = $("#report");
  el.innerHTML = marked.parse(currentReport.markdown);
  linkEvidence(el);
  addMarkSections(el);
  const tabs = buildTabs(el);
  el.querySelector(".tabs")?.before(searchBar(), filterBar());
  decorateMarks(el);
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
  if (markId) await focusMark(markId, tabs);
}

// ---------------------------------------------------------------- lists page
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

async function showLists() {
  await loadMarks();
  $("#login-view").hidden = true;
  $("#logout").hidden = false; $("#lists-link").hidden = false;
  $("#list-view").hidden = true;
  $("#report-view").hidden = true;
  $("#lists-view").hidden = false;
  const kinds = [["whitelist", "Whitelist"], ["blacklist", "Blacklist"], ["todo", "To-do"]];
  $("#lists-tabs").innerHTML = kinds.map(([k, label]) => `<button type="button" class="tab" role="tab" data-kind="${k}" aria-selected="${k === listTab}">${label} (${marks.filter((m) => m.kind === k).length})</button>`).join("");
  const rows = marks.filter((m) => m.kind === listTab);
  const capture = (m) => `${escapeHtml(m.capture_name)}${m.report_exists ? "" : " <small>(capture deleted)</small>"}`;
  const open = (m) => (m.report_exists ? `<a class="btn" href="#report/${m.capture_id}/mark/${m.id}">Open line</a> ` : "");
  const note = (m) => `<textarea class="note" rows="2" maxlength="65000" data-id="${m.id}" placeholder="Add a note">${escapeHtml(m.note ?? "")}</textarea>`;
  const remove = (m) => `<button type="button" class="btn rm" data-id="${m.id}">Remove</button>`;
  const head = listTab === "todo"
    ? "<tr><th>Done</th><th>Line</th><th>Section</th><th>Capture</th><th>Marked</th><th>Note</th><th></th></tr>"
    : "<tr><th>Host</th><th>Line it was marked on</th><th>Section</th><th>Capture</th><th>Marked</th><th>Note</th><th></th></tr>";
  const body = rows.map((m) => `<tr>${listTab === "todo"
    ? `<td><label class="done"><input type="checkbox" data-id="${m.id}" ${m.done_UTC ? "checked" : ""}> ${m.done_UTC ? localTime(m.done_UTC) : ""}</label></td>`
    : `<td><code>${escapeHtml(m.host)}</code></td>`}<td class="line">${linkProviders(m.line_text)}</td><td>${escapeHtml(SECTION_NAME[m.section] ?? m.section)}</td><td>${capture(m)}</td><td>${localTime(m.created_UTC)}</td><td>${note(m)}</td><td class="actions">${open(m)}${remove(m)}</td></tr>`).join("");
  $("#lists-table").innerHTML = `<thead>${head}</thead><tbody>${body || `<tr><td colspan="7">Nothing on this list yet. Use the Mark column in a report's Threats, Who's who, Contacted without a DNS lookup, Conversations explained or Things worth a look tab.</td></tr>`}</tbody>`;
  $("#lists-table").querySelectorAll("textarea.note").forEach(growNote);
}
/** Notes grow with their text (multi-line); the box can also be dragged taller. */
function growNote(t) { t.style.height = "auto"; t.style.height = `${t.scrollHeight + 2}px`; }
$("#lists-table").addEventListener("input", (e) => { if (e.target.matches("textarea.note")) growNote(e.target); });
$("#lists-tabs").onclick = (e) => { const b = e.target.closest(".tab"); if (b) { listTab = b.dataset.kind; showLists(); } };
$("#lists-table").addEventListener("change", async (e) => {
  const t = e.target;
  if (t.classList.contains("note")) await api(`/api/marks/${t.dataset.id}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ note: t.value }) });
  else if (t.type === "checkbox") { await api(`/api/marks/${t.dataset.id}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ done: t.checked }) }); showLists(); }
});
$("#lists-table").addEventListener("click", async (e) => {
  const b = e.target.closest(".rm");
  if (!b) return;
  if (!b.classList.contains("btn-danger")) {
    b.classList.add("btn-danger");
    b.textContent = "Confirm";
    setTimeout(() => { b.classList.remove("btn-danger"); b.textContent = "Remove"; }, 5000);
    return;
  }
  await api(`/api/marks/${b.dataset.id}`, { method: "DELETE" });
  showLists();
});

function route() {
  const m = location.hash.match(/^#report\/(\d+)(?:\/mark\/(\d+))?$/);
  document.body.classList.toggle("report-open", !!m || location.hash === "#lists");
  if (m) showReport(Number(m[1]), true, m[2] ? Number(m[2]) : null).catch(() => {});
  else if (location.hash === "#lists") showLists().catch(() => {});
  else {
    $("#lists-view").hidden = true;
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
