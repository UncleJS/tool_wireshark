// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// Interactive host map for the Host map tab: Graph and Radial (Cytoscape), Sankey and Matrix (plain SVG / HTML),
// plus the static Mermaid diagrams from the Markdown report. Data: GET /api/captures/:id/hostmap.

const GROUPS = [["you", "Your machine"], ["lan", "Local network"], ["internet", "Internet"], ["other", "Multicast / broadcast"]];
const VIEWS = [["graph", "Graph"], ["radial", "Radial"], ["sankey", "Sankey"], ["matrix", "Matrix"], ["static", "Static (as in .md)"]];
/** Minimum host traffic steps for the "Hide hosts under" slider. */
const MIN_STEPS = [0, 1024, 10240, 102400, 1048576, 10485760, 104857600];
/** Above this many hosts the map starts with a traffic threshold so the first layout stays quick and readable. */
const START_HOSTS = 150;
/** Hard cap on hosts drawn at once (busiest first; your machine and threat hosts always): keeps the layout responsive. */
const MAX_DRAW = 400;
const SANKEY_PER_COLUMN = 12;
const MATRIX_MAX = 30;

const data = new Map(); // capture id → host map JSON (null: none stored)
const states = new Map(); // capture id → view and filter state, kept across re-renders and theme changes
let cytoscapeLib = null;
let mounted = null; // { ctx, root, state, map, cy, ... } of the open report

const fmtBytes = (n) => {
  if (n < 1024) return `${n} B`;
  const u = ["KiB", "MiB", "GiB", "TiB"];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${u[i]}`;
};
const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

async function loadData(ctx) {
  if (data.has(ctx.captureId)) return data.get(ctx.captureId);
  const res = await ctx.api(`/api/captures/${ctx.captureId}/hostmap`);
  const json = res.ok ? indexEdges(await res.json()) : null;
  data.set(ctx.captureId, json);
  return json;
}

/** Forget cached data for a capture (after a re-run). */
export function forgetHostMap(id) { data.delete(id); states.delete(id); }

/** Slider steps for this map: the fixed steps, plus the size of the START_HOSTS-th busiest host for big maps. */
function stepsFor(map) {
  if (map.nodes.length <= START_HOSTS) return { steps: MIN_STEPS, start: 0 };
  const cut = map.nodes.map((n) => n.bytes).sort((a, b) => b - a)[START_HOSTS - 1];
  const steps = [...new Set([...MIN_STEPS, cut])].sort((a, b) => a - b);
  return { steps, start: steps.indexOf(cut) };
}

function initialState(map) {
  return { view: "graph", groups: new Set(GROUPS.map(([g]) => g)), service: "", threats: false, min: stepsFor(map).start, find: "", selected: null };
}

/** Index of each edge in map.edges, set once when the data arrives. */
function indexEdges(map) { map.edges.forEach((e, i) => (e.i = i)); map.steps = stepsFor(map).steps; return map; }
const maxOf = (list, f) => list.reduce((mx, x) => Math.max(mx, f(x)), 1);

/** Mount the interactive map into the Host map tab panel. Returns false when there is no data (old report). */
export async function mountHostMap(panel, ctx) {
  const map = await loadData(ctx);
  if (!panel.isConnected) return false; // the report was re-rendered meanwhile; the newer mount wins
  const statics = [...panel.querySelectorAll(".mermaid")];
  if (!map) {
    const hint = document.createElement("p");
    hint.className = "hm-hint";
    hint.textContent = "This report was made before the interactive host map existed. Use ↻ Re-run analysis to get it; the static diagram is below.";
    panel.querySelector("h2")?.after(hint);
    await ctx.runMermaid(statics);
    mounted = null;
    return false;
  }
  if (!states.has(ctx.captureId)) states.set(ctx.captureId, initialState(map));
  const state = states.get(ctx.captureId);
  // The Markdown's static part (notes, diagrams) moves into the "Static" view.
  const staticBox = document.createElement("div");
  staticBox.className = "hm-static";
  const h2 = panel.querySelector("h2");
  for (const n of [...panel.childNodes]) if (n !== h2) staticBox.append(n);
  const root = document.createElement("div");
  root.className = "hm";
  root.innerHTML = toolbarHtml(map, state) + `<div class="hm-body"><div class="hm-stage"><div class="hm-canvas"></div></div><aside class="hm-side"></aside></div><p class="hm-status"></p>`;
  panel.append(root);
  root.querySelector(".hm-stage").append(staticBox);
  mounted = { ctx, root, state, map, staticBox, cy: null, visibleKey: "", staticDone: false, seq: 0 };
  bindToolbar(mounted);
  await render(mounted);
  return true;
}

/** Marks or the mark filter changed: restyle, or re-render if the visible hosts changed. */
export function refreshHostMap() {
  const m = mounted;
  if (!m || !m.root.isConnected) return;
  const vis = visible(m);
  if (vis.key !== m.visibleKey) return render(m);
  if (m.cy) m.cy.batch(() => m.cy.nodes("[ip]").forEach((n) => n.classes(nodeClasses(m, n.data("ip")))));
  if (m.state.selected) showSide(m, m.state.selected);
}

/** Select a host on the map (used when a to-do saved from the map is opened from the Lists page). */
export function selectHost(ip) {
  const m = mounted;
  if (!m || !m.map.nodes.some((n) => n.ip === ip)) return;
  m.state.selected = { type: "node", ip };
  showSide(m, m.state.selected);
  const n = m.cy?.$id(ip);
  if (n?.length) { m.cy.$(":selected").unselect(); n.select(); m.cy.animate({ center: { eles: n }, zoom: Math.max(m.cy.zoom(), 1) }, { duration: 300 }); }
}

// ---------------------------------------------------------------- toolbar and filters
function toolbarHtml(map, s) {
  const svc = new Map();
  for (const e of map.edges) for (const x of e.services) svc.set(x, (svc.get(x) ?? 0) + (x === e.services[0] ? e.bytes : 0));
  const services = [...svc].sort((a, b) => b[1] - a[1]).map(([x]) => x);
  const esc = (t) => String(t).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  return `<div class="hm-bar">
    <div class="hm-views" role="group" aria-label="Map view">${VIEWS.map(([v, l]) => `<button type="button" class="hm-view" data-view="${v}" aria-pressed="${s.view === v}">${l}</button>`).join("")}</div>
    <div class="hm-filters">
      ${GROUPS.slice(1).map(([g, l]) => `<label class="hm-chk"><input type="checkbox" data-group="${g}"${s.groups.has(g) ? " checked" : ""}> ${l}</label>`).join("")}
      <label class="hm-chk"><input type="checkbox" class="hm-threats"${s.threats ? " checked" : ""}> Threats only</label>
      <label>Service <select class="hm-service"><option value="">All</option>${services.map((x) => `<option${x === s.service ? " selected" : ""}>${esc(x)}</option>`).join("")}</select></label>
      <label title="Hide hosts that sent and received less than this in total">Hide hosts under <input type="range" class="hm-min" min="0" max="${map.steps.length - 1}" step="1" value="${s.min}"> <span class="hm-min-val"></span></label>
      <input type="search" class="hm-find" placeholder="Find host: name, IP or owner" aria-label="Find host" value="${esc(s.find)}">
      <button type="button" class="hm-fit" title="Fit the map to the window">Fit</button>
      <button type="button" class="hm-reset" title="Clear the filters and lay the map out again">Reset</button>
    </div>
  </div>`;
}

function bindToolbar(m) {
  const { root, state } = m;
  const minVal = () => (root.querySelector(".hm-min-val").textContent = m.map.steps[state.min] ? fmtBytes(m.map.steps[state.min]) : "show all");
  minVal();
  root.querySelector(".hm-views").addEventListener("click", (e) => {
    const b = e.target.closest(".hm-view");
    if (!b) return;
    state.view = b.dataset.view;
    root.querySelectorAll(".hm-view").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    render(m);
  });
  root.querySelector(".hm-filters").addEventListener("change", (e) => {
    const t = e.target;
    if (t.dataset.group) t.checked ? state.groups.add(t.dataset.group) : state.groups.delete(t.dataset.group);
    else if (t.classList.contains("hm-threats")) state.threats = t.checked;
    else if (t.classList.contains("hm-service")) state.service = t.value;
    else if (t.classList.contains("hm-min")) state.min = Number(t.value);
    else return;
    render(m);
  });
  root.querySelector(".hm-min").addEventListener("input", (e) => { state.min = Number(e.target.value); minVal(); });
  let timer;
  root.querySelector(".hm-find").addEventListener("input", (e) => {
    clearTimeout(timer);
    timer = setTimeout(() => { state.find = e.target.value; highlight(m); }, 150);
  });
  root.querySelector(".hm-fit").onclick = () => m.cy?.fit(undefined, 30);
  root.querySelector(".hm-reset").onclick = () => {
    const fresh = initialState(m.map);
    Object.assign(state, { ...fresh, view: state.view });
    const bar = root.querySelector(".hm-bar");
    bar.outerHTML = toolbarHtml(m.map, state);
    bindToolbar(m);
    render(m);
  };
}

/** Hosts and host pairs that pass the filters, plus a key that changes when that set changes. */
function visible(m) {
  const { map, state, ctx } = m;
  const hiddenKinds = ctx.hiddenKinds();
  const min = map.steps[state.min] ?? 0;
  const okNode = new Set(map.nodes.filter((n) => {
    if (n.group === "you") return true;
    if (!state.groups.has(n.group) || n.bytes < min) return false;
    const mk = ctx.hostMark(n.ip);
    return !(mk && hiddenKinds.has(mk.kind));
  }).map((n) => n.ip));
  let edges = map.edges.filter((e) => okNode.has(e.source) && okNode.has(e.target)
    && (!state.service || e.services.includes(state.service)) && (!state.threats || e.flagged));
  let used = new Set(edges.flatMap((e) => [e.source, e.target]));
  let capped = 0;
  if (used.size > MAX_DRAW) {
    // map.nodes is sorted busiest first.
    const keep = new Set(map.nodes.filter((n) => used.has(n.ip) && (n.group === "you" || n.flagged)).map((n) => n.ip));
    for (const n of map.nodes) if (keep.size < MAX_DRAW && used.has(n.ip)) keep.add(n.ip);
    capped = used.size - keep.size;
    edges = edges.filter((e) => keep.has(e.source) && keep.has(e.target));
    used = new Set(edges.flatMap((e) => [e.source, e.target]));
  }
  const nodes = map.nodes.filter((n) => used.has(n.ip));
  return { nodes, edges, capped, key: `${state.view}|${nodes.map((n) => n.ip).join(",")}|${edges.length}|${state.service}` };
}

const matches = (m, n) => {
  const terms = m.state.find.trim().split(/\s+/).filter(Boolean).map(m.ctx.termTest);
  if (!terms.length) return null;
  const text = [n.name, n.ip, n.owner ?? "", ...n.names].join(" \t ");
  return terms.some((r) => r.test(text));
};

function nodeClasses(m, ip) {
  const n = m.nodeBy.get(ip);
  const c = [n.group];
  if (n.flagged) c.push("threat");
  const mk = m.ctx.hostMark(ip);
  if (mk) c.push(mk.kind);
  const hit = matches(m, n);
  if (hit === true) c.push("match");
  else if (hit === false) c.push("faded");
  return c.join(" ");
}

function highlight(m) {
  if (m.cy) m.cy.batch(() => m.cy.nodes("[ip]").forEach((n) => n.classes(nodeClasses(m, n.data("ip")))));
  for (const el of m.root.querySelectorAll("[data-hm-ip]")) {
    const hit = matches(m, m.nodeBy.get(el.dataset.hmIp));
    el.classList.toggle("hm-match", hit === true);
    el.classList.toggle("hm-faded", hit === false);
  }
}

// ---------------------------------------------------------------- render
async function render(m) {
  const seq = ++m.seq;
  m.nodeBy = new Map(m.map.nodes.map((n) => [n.ip, n]));
  const vis = visible(m);
  m.visibleKey = vis.key;
  const canvas = m.root.querySelector(".hm-canvas");
  m.cy?.destroy();
  m.cy = null;
  canvas.replaceChildren();
  canvas.onclick = null;
  canvas.className = `hm-canvas hm-${m.state.view}`;
  const isStatic = m.state.view === "static";
  canvas.hidden = isStatic;
  m.staticBox.hidden = !isStatic;
  m.root.querySelector(".hm-filters").classList.toggle("hm-off", isStatic);
  const total = m.map.nodes.length;
  m.root.querySelector(".hm-status").textContent = isStatic
    ? "The diagrams as saved in the downloaded .md file; the filters do not apply to them."
    : `Showing ${vis.nodes.length} of ${m.map.totals.hosts} hosts and ${vis.edges.length} of ${m.map.totals.edges} host pairs.` +
      (vis.capped ? ` At most ${MAX_DRAW} hosts are drawn at once; ${vis.capped} less busy ones are left out.` : "") +
      (m.map.truncated ? ` The ${m.map.truncated} least busy pairs were not stored.` : "") +
      (vis.nodes.length < total ? " Change the filters or the traffic threshold to see more." : "");
  if (isStatic) {
    if (!m.staticDone) { m.staticDone = true; await m.ctx.runMermaid([...m.staticBox.querySelectorAll(".mermaid")]); }
  } else if (!vis.edges.length) canvas.innerHTML = `<p class="hm-empty">Nothing matches the filters.</p>`;
  else if (m.state.view === "sankey") drawSankey(m, canvas, vis);
  else if (m.state.view === "matrix") drawMatrix(m, canvas, vis);
  else if (!(await drawGraph(m, canvas, vis, seq))) return;
  if (m.state.selected) showSide(m, m.state.selected);
  else showSide(m, null);
  highlight(m);
}

// ---------------------------------------------------------------- graph and radial (Cytoscape)
/** Edge labels are drawn up to this many lines; above it they show on hover or when selected. */
const EDGE_LABELS = 24;
/** Grid cell for one host in the graph view (room for a two-line label). */
const CELL_W = 150, CELL_H = 72;

/** Graph view layout: each group a block of hosts in a grid, busiest first (internet hosts grouped by owner):
 *  local network on the left, your machine in the middle, the internet on the right, multicast / broadcast below.
 *  Unlike a force layout it is the same every time and never stretches a group across the map. */
function blockPositions(nodes) {
  const by = { you: [], lan: [], internet: [], other: [] };
  for (const n of nodes) (by[n.group] ?? by.other).push(n);
  by.internet.sort((a, b) => (a.owner ?? "~").localeCompare(b.owner ?? "~") || b.bytes - a.bytes);
  for (const g of ["you", "lan", "other"]) by[g].sort((a, b) => b.bytes - a.bytes);
  const pos = new Map();
  const grid = (list, cols, x0, y0) => list.forEach((n, i) => pos.set(n.ip, { x: x0 + (i % cols) * CELL_W, y: y0 + Math.floor(i / cols) * CELL_H }));
  const cols = (n, ratio) => Math.max(1, Math.ceil(Math.sqrt(n * ratio)));
  const lanCols = cols(by.lan.length, 0.5), netCols = cols(by.internet.length, 1.2);
  const lanH = Math.ceil(by.lan.length / lanCols) * CELL_H, netH = Math.ceil(by.internet.length / netCols) * CELL_H;
  const youH = by.you.length * CELL_H;
  const mid = Math.max(lanH, netH, youH) / 2;
  const lanW = by.lan.length ? lanCols * CELL_W : 0;
  grid(by.lan, lanCols, 0, mid - lanH / 2);
  const youX = lanW + (by.lan.length ? 180 : 0);
  grid(by.you, 1, youX, mid - youH / 2 + CELL_H / 2);
  grid(by.internet, netCols, youX + (by.you.length ? 240 : 0), mid - netH / 2);
  grid(by.other, Math.max(lanCols, Math.ceil(by.other.length / 2)), 0, 2 * mid + 120);
  return (el) => pos.get(el.id());
}
/** Draws the graph; false when a newer render started while Cytoscape was loading. */
async function drawGraph(m, canvas, vis, seq) {
  if (!cytoscapeLib) cytoscapeLib = (await import("/vendor/cytoscape/cytoscape.esm.min.mjs")).default;
  if (seq !== m.seq) return false;
  const radial = m.state.view === "radial";
  const maxNode = maxOf(vis.nodes, (n) => n.bytes);
  const maxEdge = maxOf(vis.edges, (e) => e.bytes);
  const scale = (v, max, lo, hi) => lo + (hi - lo) * (Math.log10(v + 1) / Math.log10(max + 1));
  const els = [];
  if (!radial) for (const [g, label] of GROUPS) if (vis.nodes.some((n) => n.group === g)) els.push({ data: { id: `group:${g}`, label }, classes: "group" });
  // Radial: sort by owner so hosts of one owner sit together on their ring.
  const nodes = radial ? [...vis.nodes].sort((a, b) => (a.owner ?? "~").localeCompare(b.owner ?? "~") || b.bytes - a.bytes) : vis.nodes;
  for (const n of nodes) {
    const name = n.name.length > 26 ? `${n.name.slice(0, 25)}…` : n.name;
    const label = n.name === n.ip ? n.ip : `${name}\n${n.ip}`;
    els.push({ data: { id: n.ip, ip: n.ip, label, size: scale(n.bytes, maxNode, 18, 56), ...(radial ? {} : { parent: `group:${n.group}` }) }, classes: nodeClasses(m, n.ip) });
  }
  const showLabels = vis.edges.length <= EDGE_LABELS;
  vis.edges.forEach((e, i) => els.push({
    data: { id: `e${i}`, source: e.source, target: e.target, width: scale(e.bytes, maxEdge, 1, 6), label: `${e.services.slice(0, 2).join(", ")}${e.services.length > 2 ? " …" : ""} · ${fmtBytes(e.bytes)}`, edge: e.i },
    classes: [e.flagged ? "threat" : "", showLabels ? "labelled" : ""].join(" "),
  }));
  const ring = { you: 4, lan: 3, other: 2, internet: 1 };
  const layout = radial
    ? { name: "concentric", concentric: (n) => ring[m.nodeBy.get(n.id())?.group] ?? 1, levelWidth: () => 1, minNodeSpacing: 18, animate: false, padding: 30 }
    : { name: "preset", positions: blockPositions(nodes), animate: false, fit: true, padding: 30 };
  const color = { text: css("--text"), bg: css("--bg"), panel: css("--panel-2"), border: css("--border"), muted: css("--muted"), accent: css("--accent"), ok: css("--ok"), info: css("--info"), high: css("--high"), medium: css("--medium") };
  m.cy = cytoscapeLib({
    container: canvas,
    elements: els,
    wheelSensitivity: 1.5,
    minZoom: 0.05,
    maxZoom: 4,
    layout,
    style: [
      { selector: "node", style: { label: "data(label)", "text-wrap": "wrap", "font-size": 10, "min-zoomed-font-size": 5, color: color.text, "text-valign": "bottom", "text-margin-y": 4, "text-outline-color": color.bg, "text-outline-width": 2, width: "data(size)", height: "data(size)", "background-color": color.info, "border-width": 1, "border-color": color.border } },
      { selector: "node.you", style: { "background-color": color.accent, shape: "round-rectangle" } },
      { selector: "node.lan", style: { "background-color": color.ok } },
      { selector: "node.other", style: { "background-color": color.muted, shape: "diamond" } },
      { selector: "node.threat", style: { "background-color": color.high, "border-color": color.high, "border-width": 3 } },
      { selector: "node.whitelist", style: { "border-color": color.ok, "border-width": 4, "border-style": "double" } },
      { selector: "node.blacklist", style: { "border-color": color.high, "border-width": 4, "border-style": "dashed" } },
      { selector: "node.match", style: { "border-color": color.medium, "border-width": 5, "z-index": 10 } },
      { selector: "node.faded", style: { opacity: 0.25 } },
      { selector: "node.group", style: { label: "data(label)", "text-valign": "top", "text-halign": "center", "font-size": 13, "font-weight": "bold", color: color.muted, "background-color": color.panel, "background-opacity": 0.5, "border-color": color.border, "border-width": 1, shape: "round-rectangle", padding: 18 } },
      { selector: "node:selected", style: { "overlay-color": color.accent, "overlay-opacity": 0.25, "overlay-padding": 6 } },
      { selector: "edge", style: { width: "data(width)", "line-color": color.muted, "target-arrow-color": color.muted, "target-arrow-shape": "triangle", "arrow-scale": 0.8, "curve-style": "bezier", opacity: 0.7 } },
      { selector: "edge.labelled, edge:selected, edge.hover", style: { label: "data(label)", "font-size": 9, color: color.text, "text-outline-color": color.bg, "text-outline-width": 2, "text-rotation": "autorotate" } },
      { selector: "edge.threat", style: { "line-color": color.high, "target-arrow-color": color.high, opacity: 0.9 } },
      { selector: "edge:selected", style: { "line-color": color.accent, "target-arrow-color": color.accent, opacity: 1 } },
    ],
  });
  m.cy.on("tap", "node[ip]", (e) => { m.state.selected = { type: "node", ip: e.target.id() }; showSide(m, m.state.selected); });
  m.cy.on("tap", "edge", (e) => { m.state.selected = { type: "edge", index: e.target.data("edge") }; showSide(m, m.state.selected); });
  m.cy.on("tap", (e) => { if (e.target === m.cy) { m.state.selected = null; showSide(m, null); } });
  m.cy.on("mouseover", "edge", (e) => e.target.addClass("hover"));
  m.cy.on("mouseout", "edge", (e) => e.target.removeClass("hover"));
  const sel = m.state.selected;
  if (sel?.type === "node") m.cy.$id(sel.ip).select();
  return true;
}

// ---------------------------------------------------------------- Sankey (SVG): client → service → destination
function drawSankey(m, canvas, vis) {
  const node = m.nodeBy;
  const cols = [
    (e) => { const n = node.get(e.source); return n.group === "you" ? `Your machine (${n.name})` : n.name; },
    (e) => e.services[0] ?? "Unknown",
    (e) => { const n = node.get(e.target); return n.group === "internet" ? n.owner ?? n.name : n.name; },
  ];
  const otherName = ["Other clients", "Other services", "Other destinations"];
  const keepers = cols.map((f) => {
    const t = new Map();
    for (const e of vis.edges) t.set(f(e), (t.get(f(e)) ?? 0) + e.bytes);
    return new Set([...t].sort((a, b) => b[1] - a[1]).slice(0, SANKEY_PER_COLUMN).map(([k]) => k));
  });
  const nameOf = (c, e) => (keepers[c].has(cols[c](e)) ? cols[c](e) : otherName[c]);
  // Nodes per column with value and the hosts behind them; links between neighbouring columns.
  const nodes = [new Map(), new Map(), new Map()];
  const links = new Map();
  for (const e of vis.edges) {
    const names = [0, 1, 2].map((c) => nameOf(c, e));
    names.forEach((nm, c) => {
      const n = nodes[c].get(nm) ?? { name: nm, col: c, value: 0, hosts: new Set(), threat: false };
      n.value += e.bytes;
      if (c === 0) n.hosts.add(e.source);
      if (c === 2) n.hosts.add(e.target);
      n.threat ||= e.flagged && c !== 1;
      nodes[c].set(nm, n);
    });
    for (const c of [0, 1]) {
      const k = `${c}\n${names[c]}\n${names[c + 1]}`;
      const l = links.get(k) ?? { from: nodes[c].get(names[c]), to: nodes[c + 1].get(names[c + 1]), value: 0, threat: false };
      l.value += e.bytes;
      l.threat ||= e.flagged;
      links.set(k, l);
    }
  }
  const gap = 10, nodeW = 14, pad = 8, charW = 6.6;
  const colNodes = nodes.map((c) => [...c.values()].sort((a, b) => b.value - a.value));
  // Labels: left column to the left of its bars, middle and right columns to the right; room is kept for each.
  const short = (s) => (s.length > 30 ? `${s.slice(0, 29)}…` : s);
  for (const list of colNodes) for (const n of list) n.text = `${short(n.name)} · ${fmtBytes(n.value)}`;
  const room = (c) => Math.ceil(Math.max(0, ...colNodes[c].map((n) => n.text.length)) * charW) + 12;
  const leftRoom = room(0), midRoom = room(1), rightRoom = room(2);
  const W = Math.max(leftRoom + midRoom + rightRoom + 3 * nodeW + 240, canvas.clientWidth || 900);
  const total = vis.edges.reduce((s, e) => s + e.bytes, 0) || 1;
  let H = Math.max(360, Math.max(...colNodes.map((c) => c.length)) * 34);
  const k = Math.min(...colNodes.map((c) => (H - pad * 2 - gap * (c.length - 1)) / total));
  // Middle column centred in the space between the left bars and the right labels.
  const x0 = leftRoom, x2 = W - rightRoom - nodeW;
  const xs = [x0, Math.min((x0 + x2) / 2, x2 - midRoom - nodeW - 60), x2];
  for (const [c, list] of colNodes.entries()) {
    let y = pad;
    // Each entry gets at least one label line of height, so small ones do not run into each other.
    for (const n of list) { n.x = xs[c]; n.y = y; n.h = Math.max(2, n.value * k); n.outY = y; n.inY = y; y += Math.max(n.h + gap, 18); }
    H = Math.max(H, y - gap + pad);
  }
  const linkList = [...links.values()].sort((a, b) => a.from.y - b.from.y || a.to.y - b.to.y);
  const svgNs = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNs, "svg");
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.setAttribute("width", "100%");
  svg.setAttribute("class", "hm-sankey");
  const el = (tag, attrs, parent = svg) => { const x = document.createElementNS(svgNs, tag); for (const [a, v] of Object.entries(attrs)) x.setAttribute(a, v); parent.append(x); return x; };
  const tip = (x, text) => { el("title", {}, x).textContent = text; };
  // Links: order the ends by the other side's position so bands do not cross inside a node.
  const byTarget = [...linkList].sort((a, b) => a.to.y - b.to.y);
  for (const l of byTarget) { l.y0 = l.from.outY; l.from.outY += l.value * k; }
  for (const l of linkList) { l.y1 = l.to.inY; l.to.inY += l.value * k; }
  for (const l of linkList) {
    const h = Math.max(1, l.value * k), x0 = l.from.x + nodeW, x1 = l.to.x, xm = (x0 + x1) / 2;
    const d = `M${x0},${l.y0} C${xm},${l.y0} ${xm},${l.y1} ${x1},${l.y1} L${x1},${l.y1 + h} C${xm},${l.y1 + h} ${xm},${l.y0 + h} ${x0},${l.y0 + h} Z`;
    const p = el("path", { d, class: `hm-link${l.threat ? " threat" : ""}${l.from.col === 0 ? " c0" : " c1"}` });
    tip(p, `${l.from.name} → ${l.to.name}: ${fmtBytes(l.value)}`);
  }
  for (const list of colNodes) for (const n of list) {
    const g = el("g", { class: `hm-snode${n.threat ? " threat" : ""}` });
    const r = el("rect", { x: n.x, y: n.y, width: nodeW, height: n.h, rx: 2 }, g);
    tip(r, `${n.name}: ${fmtBytes(n.value)} (${((n.value / total) * 100).toFixed(1)} %)`);
    const left = n.col === 0;
    const t = el("text", { x: left ? n.x - 6 : n.x + nodeW + 6, y: n.y + n.h / 2, "dominant-baseline": "middle", "text-anchor": left ? "end" : "start" }, g);
    t.textContent = n.text;
    if (n.hosts.size === 1) {
      const ip = [...n.hosts][0];
      g.dataset.hmIp = ip;
      g.classList.add("hm-click");
      g.addEventListener("click", () => { m.state.selected = { type: "node", ip }; showSide(m, m.state.selected); });
    }
  }
  canvas.append(svg);
  const note = document.createElement("p");
  note.className = "hm-note";
  note.textContent = `Left: hosts that started the conversations. Middle: the main service of each host pair. Right: who runs the destination (owner for internet hosts). Up to ${SANKEY_PER_COLUMN} per column; the rest are merged into "Other". Click a single host to see its details.`;
  canvas.append(note);
}

// ---------------------------------------------------------------- matrix (HTML table): clients × destinations
function drawMatrix(m, canvas, vis) {
  const sum = (key) => { const t = new Map(); for (const e of vis.edges) t.set(e[key], (t.get(e[key]) ?? 0) + e.bytes); return [...t].sort((a, b) => b[1] - a[1]).map(([ip]) => ip); };
  const rowsAll = sum("source"), colsAll = sum("target");
  const rows = rowsAll.slice(0, MATRIX_MAX), cols = colsAll.slice(0, MATRIX_MAX);
  const cell = new Map(vis.edges.map((e) => [`${e.source}\n${e.target}`, e]));
  const max = maxOf(vis.edges, (e) => e.bytes);
  const esc = (t) => String(t).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const name = (ip) => { const n = m.nodeBy.get(ip); return n.name === ip ? ip : `${n.name} (${ip})`; };
  let html = `<div class="hm-matrix-wrap"><table class="hm-matrix"><thead><tr><th class="hm-corner">From ↓ / To →</th>`;
  html += cols.map((ip) => `<th class="hm-col${m.nodeBy.get(ip).flagged ? " threat" : ""}" data-hm-ip="${esc(ip)}" title="${esc(name(ip))}"><span>${esc(m.nodeBy.get(ip).name.slice(0, 28))}</span></th>`).join("");
  html += `</tr></thead><tbody>`;
  for (const r of rows) {
    html += `<tr><th class="hm-row${m.nodeBy.get(r).flagged ? " threat" : ""}" data-hm-ip="${esc(r)}" title="${esc(name(r))}">${esc(m.nodeBy.get(r).name.slice(0, 32))}</th>`;
    for (const c of cols) {
      const e = cell.get(`${r}\n${c}`);
      if (!e) { html += `<td></td>`; continue; }
      const pct = Math.round(15 + 85 * (Math.log10(e.bytes + 1) / Math.log10(max + 1)));
      html += `<td class="hm-cell${e.flagged ? " threat" : ""}" style="--hm-v:${pct}%" data-edge="${e.i}" title="${esc(`${name(r)} → ${name(c)}: ${e.services.join(", ")} · ${fmtBytes(e.bytes)}`)}"></td>`;
    }
    html += `</tr>`;
  }
  html += `</tbody></table></div>`;
  const cut = rowsAll.length > rows.length || colsAll.length > cols.length;
  html += `<p class="hm-note">Rows: hosts that started conversations. Columns: hosts they talked to. Darker cells carried more data; red outlines are part of a threat finding. Click a cell for the details, or a name for the host.${cut ? ` Showing the busiest ${rows.length} of ${rowsAll.length} rows and ${cols.length} of ${colsAll.length} columns.` : ""}</p>`;
  canvas.innerHTML = html;
  canvas.onclick = (e) => {
    const td = e.target.closest("td[data-edge]");
    const th = e.target.closest("[data-hm-ip]");
    if (td) m.state.selected = { type: "edge", index: Number(td.dataset.edge) };
    else if (th) m.state.selected = { type: "node", ip: th.dataset.hmIp };
    else return;
    showSide(m, m.state.selected);
  };
}

// ---------------------------------------------------------------- side panel
function showSide(m, sel) {
  const side = m.root.querySelector(".hm-side");
  const esc = m.ctx.escapeHtml;
  if (!sel) {
    side.innerHTML = `<p class="hm-muted">Click a host or a line for details. Scroll to zoom and drag to move. Colours: <span class="hm-key you">your machine</span> <span class="hm-key lan">local</span> <span class="hm-key internet">internet</span> <span class="hm-key other">multicast</span> <span class="hm-key threat">threat</span>. A double ring is whitelisted and a dashed ring is blacklisted.</p>`;
    return;
  }
  if (sel.type === "edge") {
    const e = m.map.edges[sel.index];
    if (!e) return showSide(m, null);
    const a = m.nodeBy.get(e.source), b = m.nodeBy.get(e.target);
    side.innerHTML = `<h3>${esc(a.name)} → ${esc(b.name)}</h3>${e.flagged ? `<p class="hm-threat-note">⚠ Part of a threat finding.</p>` : ""}
      <dl class="hm-dl">
        <dt>From</dt><dd><button type="button" class="hm-link-btn" data-ip="${esc(a.ip)}">${esc(a.ip)}</button></dd>
        <dt>To</dt><dd><button type="button" class="hm-link-btn" data-ip="${esc(b.ip)}">${esc(b.ip)}</button></dd>
        <dt>Services</dt><dd>${esc(e.services.join(", "))}</dd>
        <dt>Ports</dt><dd>${esc(e.ports.slice(0, 12).join(", "))}${e.ports.length > 12 ? ` +${e.ports.length - 12}` : ""}</dd>
        <dt>Data</dt><dd>${fmtBytes(e.bytes)} (sent ${fmtBytes(e.bytesToServer)}, received ${fmtBytes(e.bytesToClient)})</dd>
        <dt>Packets</dt><dd>${e.packets}</dd>
        <dt>Connections</dt><dd>${e.connections}${e.resets ? `, ${e.resets} reset(s)` : ""}${!e.established && e.ports.some((p) => p.startsWith("tcp")) ? ", never connected" : ""}</dd>
        <dt>First seen</dt><dd>${esc(m.ctx.localTime(e.first_UTC))}</dd>
        <dt>Last seen</dt><dd>${esc(m.ctx.localTime(e.last_UTC))}</dd>
      </dl>
      <div class="hm-actions"><button type="button" class="btn hm-find-report" data-q="${esc(`${a.ip} ${b.ip}`)}" data-all="1">Find in report</button></div>`;
  } else {
    const n = m.nodeBy.get(sel.ip);
    if (!n) return showSide(m, null);
    const peers = m.map.edges.filter((e) => e.source === n.ip || e.target === n.ip).slice(0, 12);
    const mk = m.ctx.hostMark(n.ip);
    const todo = m.ctx.todoFor(n.ip);
    const group = Object.fromEntries(GROUPS)[n.group];
    side.innerHTML = `<h3>${esc(n.name)}</h3>${n.flagged ? `<p class="hm-threat-note">⚠ Named in a threat finding; see the Threats tab.</p>` : ""}
      <dl class="hm-dl">
        <dt>IP</dt><dd>${esc(n.ip)}</dd>
        ${n.names.length ? `<dt>Names</dt><dd>${esc(n.names.join(", "))}</dd>` : ""}
        <dt>Where</dt><dd>${esc(group)}${n.country ? ` · ${esc(n.country)}` : ""}</dd>
        ${n.owner ? `<dt>Owner</dt><dd>${esc(n.owner)}</dd>` : ""}
        <dt>Data</dt><dd>${fmtBytes(n.bytes)} with ${n.peers} peer${n.peers === 1 ? "" : "s"}</dd>
        ${n.blocklists.length ? `<dt>Blocklists</dt><dd class="hm-bad">${esc(n.blocklists.join(", "))}</dd>` : ""}
        ${n.noDns && n.group === "internet" ? `<dt>DNS</dt><dd>Contacted without a DNS lookup</dd>` : ""}
        ${mk ? `<dt>List</dt><dd>${mk.kind === "whitelist" ? "Whitelisted" : "Blacklisted"}${mk.note ? `: ${esc(mk.note)}` : ""}</dd>` : ""}
      </dl>
      <div class="hm-actions">
        <button type="button" class="mk hm-mark${mk?.kind === "whitelist" ? " on" : ""}" data-kind="whitelist" aria-pressed="${mk?.kind === "whitelist"}">✓ White</button>
        <button type="button" class="mk hm-mark${mk?.kind === "blacklist" ? " on" : ""}" data-kind="blacklist" aria-pressed="${mk?.kind === "blacklist"}">⛔ Black</button>
        <button type="button" class="mk hm-mark${todo ? " on" : ""}" data-kind="todo" aria-pressed="${!!todo}">${todo?.done_UTC ? "☑" : "☐"} To-do</button>
        <button type="button" class="btn hm-find-report" data-q="${esc(n.ip)}">Find in report</button>
      </div>
      <p class="hm-err error" hidden></p>
      ${peers.length ? `<h4>Talks with</h4><ul class="hm-peers">${peers.map((e) => {
        const other = m.nodeBy.get(e.source === n.ip ? e.target : e.source);
        return `<li><button type="button" class="hm-link-btn" data-ip="${esc(other.ip)}">${e.source === n.ip ? "→" : "←"} ${esc(other.name)}</button> <span class="hm-muted">${esc(e.services.slice(0, 2).join(", "))} · ${fmtBytes(e.bytes)}</span></li>`;
      }).join("")}</ul>` : ""}`;
  }
  side.onclick = async (ev) => {
    const b = ev.target.closest("button");
    if (!b) return;
    if (b.classList.contains("hm-link-btn")) return selectHost(b.dataset.ip);
    if (b.classList.contains("hm-find-report")) return m.ctx.findInReport(b.dataset.q, !!b.dataset.all);
    if (!b.classList.contains("hm-mark")) return;
    const n = m.nodeBy.get(sel.ip);
    const kind = b.dataset.kind;
    const existing = kind === "todo" ? m.ctx.todoFor(n.ip) : m.ctx.hostMark(n.ip)?.kind === kind ? m.ctx.hostMark(n.ip) : null;
    if (existing && !b.classList.contains("armed")) {
      b.classList.add("armed");
      b.textContent = "Remove?";
      setTimeout(() => { if (b.isConnected) showSide(m, m.state.selected); }, 5000);
      return;
    }
    b.disabled = true;
    const err = await (existing ? m.ctx.unmark(existing.id) : m.ctx.mark(kind, n));
    if (err) { const p = side.querySelector(".hm-err"); p.textContent = err; p.hidden = false; }
  };
}
