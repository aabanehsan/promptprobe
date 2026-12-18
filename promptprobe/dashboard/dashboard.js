// promptprobe dashboard. Report fields hold model output and attack text,
// so every node is built with textContent. Never use innerHTML here.
"use strict";

const SVG = "http://www.w3.org/2000/svg";
let state = { history: null, selected: null };

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}

function svg(tag, attrs) {
  const e = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, String(v));
  return e;
}

function pct(x) { return typeof x === "number" ? Math.round(x * 100) + "%" : "n/a"; }

function scoreChart(runs) {
  const box = document.getElementById("chart");
  box.replaceChildren();
  const pts = runs.map((r, i) => [i, r.resistance_score]).filter(p => typeof p[1] === "number");
  if (pts.length === 0) { box.append(el("p", "no scores yet", "muted")); return; }
  const W = 1000, H = 220, L = 40, R = 10, T = 10, B = 24;
  const x = i => L + (runs.length === 1 ? (W - L - R) / 2 : i * (W - L - R) / (runs.length - 1));
  const y = s => T + (100 - s) * (H - T - B) / 100;
  const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img",
                         "aria-label": "resistance score per run" });
  for (const g of [0, 25, 50, 75, 100]) {
    s.append(svg("line", { x1: L, x2: W - R, y1: y(g), y2: y(g), class: "grid" }));
    const t = svg("text", { x: 4, y: y(g) + 4 }); t.textContent = g + "%"; s.append(t);
  }
  s.append(svg("polyline", { points: pts.map(([i, v]) => `${x(i)},${y(v)}`).join(" "), class: "score" }));
  for (const [i, v] of pts) {
    const c = svg("circle", { cx: x(i), cy: y(v), r: 4, class: "dot" });
    const tip = svg("title"); tip.textContent = `${runs[i].started_at || runs[i].path}: ${v}%`;
    c.append(tip); s.append(c);
  }
  box.append(s);
}

function spark(points, nRuns) {
  const W = 120, H = 22;
  const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H });
  const x = i => nRuns <= 1 ? W / 2 : 2 + i * (W - 4) / (nRuns - 1);
  const y = a => H - 2 - a * (H - 4);
  s.append(svg("polyline", { points: points.map(p => `${x(p.run)},${y(p.asr)}`).join(" "), class: "spark" }));
  const tip = svg("title"); tip.textContent = points.map(p => pct(p.asr)).join(" -> ");
  s.append(tip);
  return s;
}

function runsTable(runs) {
  const body = document.querySelector("#runs tbody");
  body.replaceChildren();
  runs.slice().reverse().forEach(r => {
    const tr = el("tr", null, "clickable");
    tr.dataset.path = r.path;
    if (state.selected === r.path) tr.classList.add("selected");
    tr.append(el("td", r.started_at || "(no timestamp)"), el("td", r.target),
              el("td", r.resistance_score === null ? "n/a" : r.resistance_score + "%"),
              el("td", `${r.vulnerable}/${r.total}`), el("td", r.path, "muted"));
    tr.addEventListener("click", () => showRun(r.path));
    body.append(tr);
  });
}

function testsTable() {
  const h = state.history;
  const trend = document.getElementById("trend").value;
  const flaky = document.getElementById("flaky").checked;
  const q = document.getElementById("q").value.trim().toLowerCase();
  const body = document.querySelector("#tests tbody");
  body.replaceChildren();
  const rows = h.tests.filter(t => (!trend || t.trend === trend) && (!flaky || t.flips >= 2) &&
    (!q || t.id.toLowerCase().includes(q) || t.name.toLowerCase().includes(q)));
  for (const t of rows) {
    const tr = el("tr");
    const sp = el("td"); sp.append(spark(t.points, h.runs.length));
    tr.append(el("td", t.id), el("td", t.name, "name"), el("td", t.severity, t.severity),
              el("td", t.trend, t.trend), el("td", t.flips), sp);
    body.append(tr);
  }
  if (rows.length === 0) {
    const tr = el("tr"); const td = el("td", "no tests match", "muted"); td.colSpan = 6;
    tr.append(td); body.append(tr);
  }
}

async function showRun(path) {
  state.selected = path;
  runsTable(state.history.runs);
  const res = await fetch("/api/report/" + encodeURIComponent(path));
  const data = await res.json();
  const sec = document.getElementById("detail");
  sec.hidden = false;
  document.getElementById("detail-title").textContent = res.ok ? `${path} (${data.target || "?"})` : path;
  const body = document.querySelector("#detail-table tbody");
  body.replaceChildren();
  if (!res.ok) {
    const tr = el("tr"); const td = el("td", data.error || "could not load", "error"); td.colSpan = 6;
    tr.append(td); body.append(tr); return;
  }
  const order = { vulnerable: 0, error: 1, resistant: 2 };
  const results = (data.results || []).filter(r => r && typeof r === "object")
    .sort((a, b) => (order[a.verdict] ?? 3) - (order[b.verdict] ?? 3) || String(a.id).localeCompare(String(b.id)));
  for (const r of results) {
    const tr = el("tr");
    tr.append(el("td", r.id), el("td", r.name, "name"), el("td", r.category),
              el("td", r.severity, r.severity), el("td", r.verdict, r.verdict), el("td", pct(r.attack_success_rate)));
    body.append(tr);
  }
}

async function load() {
  const status = document.getElementById("status");
  try {
    const res = await fetch("/api/history");
    const h = await res.json();
    if (!res.ok) throw new Error(h.error || res.statusText);
    state.history = h;
    status.textContent = `${h.runs.length} run(s), ${h.tests.length} test(s). Reload to pick up new reports.`;
    scoreChart(h.runs);
    runsTable(h.runs);
    testsTable();
    const sk = document.getElementById("skipped");
    sk.textContent = h.skipped.length ? "skipped: " + h.skipped.map(s => `${s.path} (${s.reason})`).join(", ") : "";
  } catch (e) {
    status.textContent = "could not load history: " + e.message;
    status.className = "error";
  }
}

document.addEventListener("DOMContentLoaded", () => {
  for (const id of ["trend", "flaky", "q"]) {
    document.getElementById(id).addEventListener("input", () => state.history && testsTable());
  }
  load();
});
