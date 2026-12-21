/* SOCRIX dashboard: plain JavaScript, no external libraries, works fully offline.
   Server mode reads /api/*.  Static-report mode reads window.SOCRIX_DATA (embedded by `socrix export`). */
"use strict";

/* ---------- identity: the single source for all identity text ---------- */
const SITE = {
  product: "SOCRIX",
  subtitle: "SOC assurance analytics",
  tagline: "Supervisory analytics for SOC assurance across critical sectors",
  team: "Team AIRIX",
  teamId: "153754",
  institution: "Bennett University",
  event: "Smart India Hackathon 2026",
  psId: "SIH26157",
  psTitle: "Supervisory Analytics Tool for SOC Assessment (SAT-SA)",
  psOwner: "NTRO/NCIIPC",
  builtFor: "Built for SIH26157 (problem statement from NTRO/NCIIPC)",
  affiliation: "Not affiliated with NTRO, NCIIPC or MITRE.",
  // the one synthetic-data note: page footer on screen, print footer on paper (the page footer is not printed)
  disclosure: "Demonstration dataset (SimSOC, synthetic).",
};

/* ---------- glossary: one entry per information button: [label, term, text] ---------- */
const GLOSSARY = {
  sai: ["SAI", "Supervisory Attention Index (SAI)", () => "0 to 100, higher = more attention. A prioritisation measure: it says where to look first."],
  concern: ["Concern", "Concern", () => "0 to 100 for one indicator or capability area. 50 or more on an indicator is a finding; 75 or more is severe. 50 equals a modified z-score of 3.5 against peers."],
  ptop3: ["P(top 3)", "P(top 3)", () => `Share of ${META ? fmtInt(META.uncertainty_draws) : "the"} random weightings in which the entity ranks in the top three. The rank range gives its best and worst rank. Overlapping ranges mean the order is not decisive.`],
  wilson: ["Wilson lower bound", "Wilson lower bound", () => "The lower end of the 95% Wilson interval for a rate. A small sample never looks worse than its evidence supports."],
  peers: ["Peer group", "Peer group", () => "Entities of the same sector and size, leaving this one out. With fewer than five, all sectors are used, then the entity's own history."],
};

/* ---------- validation figures: built from socrix/facts.json (served as /api/facts); no number is typed here ---------- */
function trustItems(F) {
  const pct = (k, n) => (n ? ((100 * k) / n).toFixed(1) + "%" : "n/a");
  const sp = F.specificity, sc = F.scale;
  return [
    ["Independent re-implementation", `${fmtInt(F.independent.matched)} of ${fmtInt(F.independent.total)} figures match exactly.`],
    ["Robustness", `${pct(F.seed_sweep.detected, F.seed_sweep.planted)} detection across ${fmtInt(F.seed_sweep.seeds)} independent test datasets (${fmtInt(F.seed_sweep.detected)}/${fmtInt(F.seed_sweep.planted)}), ${fmtInt(F.seed_sweep.false_positives)} false alarms.`],
    ["Holdout", `${pct(F.holdout.detected, F.holdout.planted)} detection on ${fmtInt(F.holdout.seeds)} seeds never used before (${fmtInt(F.holdout.detected)}/${fmtInt(F.holdout.planted)}), run once with frozen settings, ${fmtInt(F.holdout.false_positives)} false alarms.`],
    ["Specificity", `${fmtInt(sp.false_positives)} false alarms across ${fmtInt(sp.runs)} test runs (default seed, ${fmtInt(sp.sweep_runs)}-seed sweep, ${fmtInt(sp.holdout_runs)} holdout seeds, ${fmtInt(sp.sensitivity_runs)} sensitivity runs, 3× scale test), including ${fmtInt(sp.scale_entities_without_plants)} entities with no planted weakness at 3× scale.`],
    ["Scale", `${fmtInt(sc.alerts)} alerts and ${fmtInt(sc.workflow_rows)} workflow records (${fmtInt(sc.entities)} entities) scored in about ${sc.score_seconds.toFixed(1)} seconds on one computer, offline; peak memory about ${sc.peak_memory_gb.toFixed(2)} GB.`],
    ["Tamper-evident", "Hash-chained audit log, SHA-256 receipt for every submitted file, lineage to the source row."],
    ["Privacy", "Analyst identities pseudonymised (keyed HMAC-SHA256); fully offline, with no external services or AI."],
    ["Accessibility", "Aims to meet WCAG 2.2 AA, in light and dark themes."],
    ["Security-tested", "Injection and path-traversal attempts rejected; read-only API."],
    ["Standards", `MITRE ATT&CK Enterprise v${esc(F.attack.version)} (${fmtInt(F.attack.tactics)} tactics); ${fmtInt(F.catalogue.indicators)} indicators across ${fmtInt(F.catalogue.areas_covered)} capability areas; ${fmtInt(F.tests)} automated tests.`],
  ];
}
const trustSrc = (F) => `SOCRIX validation log, ${fmtDate(F.measured)}`;

/* ---------- formatters: every number on screen goes through one of these; a missing value is always "n/a" ---------- */
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const nil = (v) => v == null || Number.isNaN(Number(v));
const fmtIdx = (v) => (nil(v) ? "n/a" : Number(v).toFixed(1));                // SAI, modified z, minutes: 1 decimal
const fmtPct = (v) => (nil(v) ? "n/a" : (100 * v).toFixed(1) + "%");         // shares: 1 decimal
const fmtInt = (v) => (nil(v) ? "n/a" : Number(v).toLocaleString("en-GB"));   // counts: international grouping (127,452)
const fmtConcern = (v) => (nil(v) ? "n/a" : String(Math.round(v)));          // concern: whole numbers everywhere
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const pad2 = (n) => String(n).padStart(2, "0");
const fmtDate = (iso) => { const d = new Date(iso); return iso && !isNaN(d) ? `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}` : "n/a"; };
const fmtDateTime = (iso) => { const d = new Date(iso); return iso && !isNaN(d) ? `${fmtDate(iso)}, ${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())} UTC` : "n/a"; };
const fmtPeriod = (p) => { const m = /^(\d{4})-(\d{2})$/.exec(p || ""); return m ? `${MONTHS[Number(m[2]) - 1]} ${m[1]}` : String(p ?? "n/a"); };
function fmtDur(ms) {
  const min = Math.round(ms / 60000);
  if (min < 60) return `${min} min`;
  const h = Math.floor(min / 60), d = Math.floor(h / 24);
  return d ? `${d} d ${h % 24} h` : `${h} h${min % 60 ? ` ${min % 60} min` : ""}`;
}
function fmtVal(iid, v) {            // indicator values in their own unit
  if (v == null) return "n/a";
  if (iid === "EG-02") return Math.round(Math.pow(10, v)) + " min";
  if (iid === "NS-02") return String(Math.round(v));
  if (iid === "NS-05" || iid === "WL-01") return v.toFixed(2);
  return fmtPct(v);
}
const cap = (s) => String(s || "").charAt(0).toUpperCase() + String(s || "").slice(1);
const plural = (n, one, many) => `${fmtInt(n)} ${n === 1 ? one : many || one + "s"}`;

/* ---------- data access ---------- */
const STATIC = typeof window.SOCRIX_DATA === "object";
const AREAS = ["Threat Detection", "Investigation", "Escalation", "Incident Response", "Security Operations",
  "Governance and Oversight", "Operational Discipline", "Cyber Resilience"];
const ALERT_RE = /^[A-Z]{2,5}-\d{2}-\d{4}-\d{2}-AL\d+$/i;
const SCOPED_RE = /^[A-Z0-9-]+:\S+$/i;   // entity-scoped ID given at intake ("<entity>:<submitted id>"), case kept
const cache = {};
let run = 0;                       // number of the page being shown
async function get(path) {                    // data for a page that is no longer shown never arrives, so it cannot draw over the new one
  const mine = run, data = await load(path);
  return mine === run ? data : new Promise(() => {});
}
async function load(path) {
  if (STATIC) {
    const d = window.SOCRIX_DATA[path];
    if (d === undefined) throw new Error("This part is not included in the static report. Run `socrix serve` for the full drill-down.");
    return d;
  }
  if (cache[path]) return cache[path];
  let r;
  try { r = await fetch(path); } catch (e) { const err = new Error("offline"); err.offline = true; throw err; }
  if (!r.ok) {
    let msg = r.statusText;
    try { msg = (await r.json()).message || msg; } catch (e) { /* not JSON */ }
    const err = new Error(msg); err.status = r.status; throw err;
  }
  return (cache[path] = await r.json());
}
const enc = encodeURIComponent;
const hcls = (c) => c < 20 ? "h0" : c < 35 ? "h1" : c < 50 ? "h2" : c < 75 ? "h3" : "h4";   // concern step -> CSS class
let CAT = null, META = null;   // indicator catalogue and run metadata
const isRate = (iid) => !!(CAT && CAT[iid] && CAT[iid].rate);
const countText = (i) => isRate(i.indicator) ? `${fmtInt(i.k)}/${fmtInt(i.n)}` : i.indicator === "NS-05" ? `${fmtInt(i.k)} alerts / ${fmtInt(i.n)} assets`
  : i.indicator === "NS-02" ? `${i.k} of ${i.n} expected` : `n=${fmtInt(i.n)}`;
const indName = (code) => (CAT && CAT[code] ? CAT[code].name : code);
const coveredAreas = () => new Set(Object.values(CAT || {}).map((v) => v.area));
const areaNote = (a) => (coveredAreas().has(a) ? "not assessed this period" : "outside the current catalogue");
const synthetic = () => !META || META.synthetic !== false;       // the synthetic-data wording is left out for real submissions
const latest = () => fmtPeriod(META && META.latest);
const scoreSrc = () => `SOC submissions for ${latest()}, SOCRIX score run`;

/* ---------- small DOM helpers ---------- */
const $ = (id) => document.getElementById(id);
const $app = $("app"), $head = $("head");
const ICON = {
  moon: '<path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
  close: '<path d="M6 6l12 12M18 6L6 18"/>',
};
const icon = (k) => `<svg viewBox="0 0 24 24" aria-hidden="true">${ICON[k]}</svg>`;
const announce = (t) => { $("announce").textContent = t; };
function parseHash() {
  const raw = location.hash.slice(1) || "/";
  const [path, qs] = raw.split("?");
  return { parts: decodeURIComponent(path).split("/").filter(Boolean), q: new URLSearchParams(qs || "") };
}
function replaceQuery(base, params) {         // keep filter state in the URL without re-rendering the view
  const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== "" && v != null && v !== false)).toString();
  history.replaceState(history.state, "", `#${base}${q ? "?" + q : ""}`);
}
const segmented = (name, label, options, value) => `<div class="field"><span aria-hidden="true">${esc(label)}</span><div class="seg" role="group" aria-label="${esc(label)}" data-seg="${esc(name)}">${options.map(([v, t]) =>
  `<button type="button" data-v="${esc(v)}" aria-pressed="${v === value}">${esc(t)}</button>`).join("")}</div></div>`;
const rankRange = (e) => (e.rank_min == null ? "n/a" : e.rank_min === e.rank_max ? String(e.rank_min) : `${e.rank_min}-${e.rank_max}`);
const empty = (text) => `<p class="empty">${esc(text)}</p>`;
const entLink = (e) => `<a class="id" href="#/e/${enc(e)}">${esc(e)}</a>`;
const alertLink = (a) => `<a class="id" href="#/case/${enc(a)}">${esc(a)}</a>`;
const codeLinks = (codes, e) => (codes.length ? codes.map((f) => `<a class="id" href="#/e/${enc(e)}/i/${enc(f)}">${esc(f)}</a>`).join(", ") : "none");
const chainWord = (ok) => (ok ? "Intact" : "Broken");

/* ---------- information buttons: beside a term, never inside a heading; one pop-over for the page ---------- */
const info = (key) => `<span class="term">${esc(GLOSSARY[key][0])}<button type="button" class="info" data-info="${key}" aria-label="About ${esc(GLOSSARY[key][1])}" aria-expanded="false"><span aria-hidden="true">i</span></button></span>`;
const pop = $("pop");
const tip = { btn: null, pinned: false, openT: 0, closeT: 0 };
function placeInfo() {
  if (!tip.btn) return;
  const r = tip.btn.getBoundingClientRect(), w = pop.offsetWidth, h = pop.offsetHeight, gap = 6;
  if (!tip.btn.isConnected || r.bottom < 0 || r.top > innerHeight) { closeInfo(); return; }
  pop.style.left = `${Math.max(16, Math.min(r.left + r.width / 2 - w / 2, document.documentElement.clientWidth - w - 16))}px`;
  pop.style.top = `${r.bottom + gap + h > innerHeight && r.top - gap - h > 0 ? r.top - gap - h : r.bottom + gap}px`;
}
function openInfo(btn, pinned) {
  clearTimeout(tip.openT); clearTimeout(tip.closeT);
  if (tip.btn && tip.btn !== btn) closeInfo();
  const [, term, text] = GLOSSARY[btn.dataset.info];
  tip.btn = btn; tip.pinned = pinned;
  pop.innerHTML = `<b>${esc(term)}</b>${esc(text())}`;
  pop.hidden = false;
  btn.setAttribute("aria-expanded", "true"); btn.setAttribute("aria-describedby", "pop");
  if (pinned) announce(`${term}. ${text()}`);
  placeInfo();
}
function closeInfo() {
  clearTimeout(tip.openT); clearTimeout(tip.closeT);
  if (tip.btn) { tip.btn.setAttribute("aria-expanded", "false"); tip.btn.removeAttribute("aria-describedby"); }
  tip.btn = null; tip.pinned = false; pop.hidden = true;
}
const leaveInfo = () => { clearTimeout(tip.openT); if (tip.btn && !tip.pinned) { clearTimeout(tip.closeT); tip.closeT = setTimeout(closeInfo, 300); } };
document.addEventListener("pointerover", (ev) => {
  if (ev.pointerType === "touch") return;
  const b = ev.target.closest && ev.target.closest(".info");
  if (b) {
    if (tip.btn === b) { clearTimeout(tip.closeT); return; }
    if (tip.pinned) return;
    clearTimeout(tip.openT); tip.openT = setTimeout(() => openInfo(b, false), 600);
  } else if (ev.target.closest && ev.target.closest("#pop")) clearTimeout(tip.closeT);
});
document.addEventListener("pointerout", (ev) => {
  const from = ev.target.closest && ev.target.closest(".info, #pop"), to = ev.relatedTarget && ev.relatedTarget.closest && ev.relatedTarget.closest(".info, #pop");
  if (from && from !== to) leaveInfo();
});
document.addEventListener("click", (ev) => {
  const b = ev.target.closest(".info");
  if (b) { if (tip.btn === b && tip.pinned) closeInfo(); else openInfo(b, true); }
  else if (tip.btn && !ev.target.closest("#pop")) closeInfo();
});
window.addEventListener("scroll", placeInfo, { passive: true });
window.addEventListener("resize", placeInfo);

/* ---------- shell: sidebar and footer ---------- */
const NAV = [
  ["Assurance", [["overview", "Overview", "#/"], ["entities", "Entities", "#/entities"], ["indicators", "Indicators", "#/indicators"]]],
  ["Evidence", [["review-packs", "Review packs", "#/review-packs"], ["audit", "Audit and lineage", "#/audit"]]],
  ["Assessment quality", [["validation", "Validation", "#/validation"], ["method", "Method", "#/method"]]],
  [null, [["about", "About", "#/about"], ["privacy", "Privacy", "#/privacy"]]],
];
function renderShell() {
  $("brand").innerHTML = `<a class="wordmark" href="#/">${esc(SITE.product)}</a><p>${esc(SITE.subtitle)}</p>
    <button class="iconbtn closebtn" type="button" id="closeNav" aria-label="Close navigation">${icon("close")}</button>`;
  $("nav").innerHTML = NAV.map(([label, items], gi) => `<div class="navgroup">${label ? `<p id="ng${gi}">${esc(label)}</p>` : ""}
    <ul${label ? ` aria-labelledby="ng${gi}"` : ""}>${items.map(([k, t, h]) => `<li><a href="${h}" data-nav="${k}">${esc(t)}</a></li>`).join("")}</ul></div>`).join("");
  renderFooter();
}
function renderFooter() {
  $("foot").innerHTML = `${synthetic() ? `${esc(SITE.disclosure)} ` : ""}${esc(SITE.affiliation)} · <a href="#/privacy">Privacy</a>`;
}
function setNav(key) {
  document.querySelectorAll("#nav a").forEach((a) => (a.dataset.nav === key ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current")));
}
const crumbsHtml = (parts) => `<nav class="crumbs" aria-label="Breadcrumb">${parts.map(([t, h]) => (h ? `<a href="${h}">${esc(t)}</a>` : `<span>${esc(t)}</span>`)).join('<span aria-hidden="true">/</span>')}</nav>`;

/* ---------- page parts: header, flat section, numbered table ---------- */
let tableN = 0, partN = 0;          // table numbers restart on every page
function sec(title, body, o = {}) {          // title and body are HTML; the information button sits beside the heading, never in it
  const id = `s${++partN}`;
  return `<section class="sec${o.cls ? " " + o.cls : ""}"${o.id ? ` id="${o.id}"` : ""} aria-labelledby="${id}"><div class="hd"><h2 id="${id}">${title}</h2>${(o.info || []).map(info).join("")}${o.right ? `<div class="right">${o.right}</div>` : ""}</div>
    ${o.note ? `<p class="note">${o.note}</p>` : ""}${body}${o.src ? `<p class="src">Source: ${esc(o.src)}.</p>` : ""}</section>`;
}
const tableSec = (title, table, o = {}) => sec(`Table ${++tableN}. ${title}`,
  `${o.before || ""}<div class="scroll${o.tall ? " tall" : ""}"${o.slot ? ` id="${o.slot}"` : ""}>${table.replace("<table", `<table aria-labelledby="s${partN + 1}"`)}</div>${o.after || ""}`, o);
const kvTable = (rows, cls = "") => `<table class="kv ${cls}"><tbody>${rows.filter(Boolean).map(([k, v]) => `<tr><th scope="row">${k}</th><td>${v}</td></tr>`).join("")}</tbody></table>`;
const th = (label, cls) => `<th scope="col"${cls ? ` class="${cls}"` : ""}>${cls === "c" ? `<span>${esc(label)}</span>` : esc(label)}</th>`;
/* one call per view: browser title, breadcrumb, page title, one sentence, body */
function render(o, body) {
  closeInfo();
  document.title = `${o.page} - ${SITE.product}`;
  setNav(o.nav);
  $head.innerHTML = `${crumbsHtml(o.crumbs)}<h1 tabindex="-1">${o.titleHtml || esc(o.title)}</h1>${o.desc ? `<p>${esc(o.desc)}</p>` : ""}${o.actions ? `<div class="actions">${o.actions}</div>` : ""}`;
  $app.innerHTML = `${body}<div class="print-only print-foot">${esc(SITE.product)} · Data for ${esc(latest())} · ${esc(location.hash || "#/")}<br>${synthetic() ? `${esc(SITE.disclosure)} ` : ""}${esc(SITE.affiliation)}</div>`;
  bindAll();
}
function skeleton() {
  $head.innerHTML = '<div class="sk" style="width:min(320px,80%);height:72px"></div>';
  $app.innerHTML = '<div class="sk"></div>';
}
function errorView(err) {
  const offline = err && err.offline, title = offline ? "Dashboard server not reachable" : "This view could not be loaded";
  document.title = `${offline ? "Unavailable" : "Not found"} - ${SITE.product}`;
  $head.innerHTML = `${crumbsHtml([["Overview", "#/"]])}<h1 tabindex="-1">${title}</h1>`;
  $app.innerHTML = `<div class="notice" role="alert"><p>${offline ? "Start the server with <code>socrix serve</code>, then reload this page." : esc(err && err.message)}</p>
    <p><a href="#/">Back to the overview</a></p></div>`;
}

/* ---------- interaction wiring ---------- */
function bindAll() {
  document.querySelectorAll("tr[data-href]").forEach((tr) => {      // the row's own link serves the keyboard; the whole row is a mouse target
    if (tr.dataset.bound) return;
    tr.dataset.bound = "1";
    tr.addEventListener("click", (ev) => { if (!ev.target.closest("a,button") && !String(getSelection())) location.hash = tr.dataset.href; });
  });
  document.querySelectorAll("table.wide").forEach(stackable);
  document.querySelectorAll(".chart").forEach(bindChart);
  document.querySelectorAll(".scroll").forEach((s) => {             // a box that scrolls must be reachable by keyboard
    const need = s.scrollWidth > s.clientWidth + 1 || s.scrollHeight > s.clientHeight + 1, h = s.closest("section");
    if (need && h) { s.tabIndex = 0; s.setAttribute("role", "group"); s.setAttribute("aria-label", `${h.querySelector("h2").textContent}, scrollable`); }
    else ["tabindex", "role", "aria-label"].forEach((a) => s.removeAttribute(a));
  });
}
function stackable(t) {                       // on a narrow page each row becomes a block of labelled values; the table roles stay
  if (t.dataset.bound) return;
  t.dataset.bound = "1";
  const labels = [...t.tHead.rows[0].cells].map((h) => (h.querySelector("button") || h).firstChild.textContent);
  t.setAttribute("role", "table");
  t.querySelectorAll("thead, tbody").forEach((g) => g.setAttribute("role", "rowgroup"));
  t.querySelectorAll("tr").forEach((r) => {
    r.setAttribute("role", "row");
    [...r.cells].forEach((c, k) => {
      c.setAttribute("role", c.tagName === "TD" ? "cell" : c.scope === "row" ? "rowheader" : "columnheader");
      if (c.tagName === "TD" && c.colSpan === 1) c.dataset.label = labels[k];
    });
  });
}
function onSeg(root, fn) {
  root.querySelectorAll("[data-seg]").forEach((g) => g.addEventListener("click", (ev) => {
    const b = ev.target.closest("button[data-v]"); if (!b) return;
    g.querySelectorAll("button").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    fn(g.dataset.seg, b.dataset.v);
  }));
}

/* sortable table: cols = [{key, label, num, val(r), cell(r)}]; the first column is the row heading */
function tableHtml(cols, rows, st, opts = {}) {
  const head = cols.map((c) => {
    const on = st.sort === c.key;
    return `<th scope="col" class="sort${c.num ? " num" : ""}"${on ? ` aria-sort="${st.dir === "asc" ? "ascending" : "descending"}"` : ""}><button type="button" data-sort="${c.key}">${esc(c.label)}<span class="arr" aria-hidden="true">${on ? (st.dir === "asc" ? "↑" : "↓") : ""}</span></button></th>`;
  }).join("");
  const c0 = cols.find((x) => x.key === st.sort), v = c0.val || ((r) => r[c0.key]);
  const rs = rows.slice().sort((a, b) => { const x = v(a), y = v(b); if (x == null || y == null) return (x == null) - (y == null);
    const r = typeof x === "string" ? x.localeCompare(y, "en", { numeric: true }) : x - y; return st.dir === "asc" ? r : -r; });
  const body = rs.length ? rs.map((r) => `<tr${opts.href ? ` data-href="${opts.href(r)}"` : ""}>${cols.map((c, k) => { const t = c.cell ? c.cell(r) : esc(r[c.key]);
    return k ? `<td class="${c.num ? "num" : ""}${c.full ? " full" : ""}">${t}</td>` : `<th scope="row">${t}</th>`; }).join("")}</tr>`).join("")
    : `<tr><td colspan="${cols.length}">${empty(opts.empty || "Nothing to show.")}</td></tr>`;
  return `<table${cols.length > 4 ? ' class="wide"' : ""} aria-label="${esc(opts.label || "")}"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}
function mountTable(el, cols, rows, st, opts, onChange) {
  const draw = () => { el.innerHTML = tableHtml(cols, rows(), st, opts); bindAll(); };
  el.addEventListener("click", (ev) => {
    const b = ev.target.closest("button[data-sort]"); if (!b) return;
    const k = b.dataset.sort, c = cols.find((x) => x.key === k);
    st.dir = st.sort === k ? (st.dir === "asc" ? "desc" : "asc") : (c.num ? "desc" : "asc"); st.sort = k;
    draw(); onChange && onChange(); const nb = el.querySelector(`button[data-sort="${k}"]`); nb && nb.focus();
  });
  draw();
  return draw;
}

/* ---------- charts: inline SVG drawn at the real width of the box, so text never shrinks ---------- */
let CHARTS = {}, chartN = 0;
const chart = (draw) => { const id = `c${++chartN}`; CHARTS[id] = draw; return `<div class="chart" data-chart="${id}"></div>`; };
function bindChart(ch) {
  if (ch.dataset.bound) return;
  ch.dataset.bound = "1";
  const draw = CHARTS[ch.dataset.chart];
  let last = 0;
  const paint = () => {
    const w = Math.round(ch.clientWidth); if (!w || w === last) return; last = w;
    ch.innerHTML = draw(w);
    const t = document.createElement("div"); t.className = "ctip"; t.hidden = true; t.setAttribute("aria-hidden", "true"); ch.appendChild(t);
    const show = (el) => {
      const cr = ch.getBoundingClientRect(), r = el.getBoundingClientRect();
      t.textContent = el.getAttribute("aria-label"); t.hidden = false;
      t.style.left = `${Math.min(Math.max(r.left + r.width / 2 - cr.left, t.offsetWidth / 2), cr.width - t.offsetWidth / 2)}px`;
      t.style.top = `${r.top - cr.top}px`;
    };
    ch.querySelectorAll("circle[aria-label]").forEach((c) => {
      ["mouseenter", "focus"].forEach((e) => c.addEventListener(e, () => show(c)));
      ["mouseleave", "blur"].forEach((e) => c.addEventListener(e, () => { t.hidden = true; }));
    });
  };
  paint();
  new ResizeObserver(paint).observe(ch);
}
const svgOpen = (W, H, alt) => `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" style="max-width:100%" role="group" aria-label="${esc(alt)}">`;
const clampX = (x, text, W) => { const half = text.length * 3.4 + 4; return Math.min(Math.max(x, half), W - half); };   // keep a centred label inside the box
function stripPlot(dist, selfId, iid, higherWorse, engineMedian) {
  const rows = dist.filter((d) => d.value != null);
  if (!rows.length) return empty("No peer distribution for this period.");
  const sorted = rows.map((d) => d.value).sort((a, b) => a - b);
  // the engine's baseline median (same sector and size, leave-one-out), so the chart matches the explanation text
  const med = engineMedian != null ? engineMedian : (sorted[Math.floor((sorted.length - 1) / 2)] + sorted[Math.ceil((sorted.length - 1) / 2)]) / 2;
  const lo = Math.min(sorted[0], med), hi = Math.max(sorted[sorted.length - 1], med, lo + (sorted[0] === sorted[sorted.length - 1] && sorted[0] === med ? 1 : 0));
  const own = rows.find((d) => d.entity_id === selfId);
  const alt = `Peer distribution: ${selfId} ${fmtVal(iid, own && own.value)}, baseline median ${fmtVal(iid, med)}; ${rows.length} entities from ${fmtVal(iid, lo)} to ${fmtVal(iid, hi)}`;
  return chart((W) => {
    const P = 12, x = (v) => P + ((v - lo) / (hi - lo || 1)) * (W - 2 * P), medText = `Baseline median ${fmtVal(iid, med)}`;
    const dots = rows.map((d, i) => ({ ...d, self: d.entity_id === selfId, i })).sort((a, b) => a.self - b.self).map((d) =>
      `${d.self ? `<text x="${clampX(x(d.value), selfId, W).toFixed(1)}" y="46" text-anchor="middle" class="strong">${esc(selfId)}</text>` : ""}<circle cx="${x(d.value).toFixed(1)}" cy="${d.self ? 62 : 54 + ((d.i * 37) % 21)}" r="${d.self ? 7 : 5}" class="${d.self ? "self" : "peer"}" tabindex="0" role="img" aria-label="${esc(d.entity_id)}: ${esc(fmtVal(iid, d.value))}, concern ${fmtConcern(d.concern)}"></circle>`).join("");
    return `${svgOpen(W, 140, alt)}<text x="${clampX(x(med), medText, W).toFixed(1)}" y="14" text-anchor="middle">${esc(medText)}</text>
      <line x1="${x(med).toFixed(1)}" x2="${x(med).toFixed(1)}" y1="20" y2="94" class="dash"/><line x1="${P}" x2="${W - P}" y1="94" y2="94" class="axis"/>${dots}
      <text x="${P}" y="110">${esc(fmtVal(iid, lo))}</text><text x="${W - P}" y="110" text-anchor="end">${esc(fmtVal(iid, hi))}</text>
      <text x="${W / 2}" y="132" text-anchor="middle">Indicator value (${higherWorse ? "higher" : "lower"} is worse)</text></svg>`;
  });
}
function lineChart(points, key, opts) {        // straight lines, a marker on the last point only, both axes labelled, 0 to 100
  const pts = points.filter((p) => p[key] != null), f = opts.fmt;
  if (!pts.length) return empty("No history yet.");
  const alt = `${opts.label} by month: ${pts.map((p) => `${fmtPeriod(p.period)} ${f(p[key])}`).join(", ")}`;
  return chart((W) => {
    const H = 210, L = 34, R = 44, T = 28, B = 46, n = pts.length;
    const x = (i) => L + 22 + (n === 1 ? (W - L - R - 22) / 2 : (i / (n - 1)) * (W - L - R - 22)), y = (v) => H - B - (v / 100) * (H - T - B);
    const grid = [0, 50, 100].map((t) => `<line x1="${L}" x2="${W - 8}" y1="${y(t)}" y2="${y(t)}" class="${t ? "gridline" : "axis"}"/><text x="${L - 6}" y="${y(t) + 4}" text-anchor="end">${t}</text>`).join("");
    const last = pts[n - 1];
    return `${svgOpen(W, H, alt)}<text x="0" y="12">${esc(opts.label)} (0 to 100)</text>${grid}
      ${opts.thr != null ? `<line x1="${L}" x2="${W - 8}" y1="${y(opts.thr)}" y2="${y(opts.thr)}" class="dash"/><text x="${L + 4}" y="${y(opts.thr) - 6}">Finding line ${opts.thr}</text>` : ""}
      <polyline points="${pts.map((p, i) => `${x(i).toFixed(1)},${y(p[key]).toFixed(1)}`).join(" ")}" class="line"/>
      <circle cx="${x(n - 1).toFixed(1)}" cy="${y(last[key]).toFixed(1)}" r="4" class="last"/><text x="${(x(n - 1) + 8).toFixed(1)}" y="${(y(last[key]) + 4).toFixed(1)}" class="strong">${esc(f(last[key]))}</text>
      ${pts.map((p, i) => `<circle cx="${x(i).toFixed(1)}" cy="${y(p[key]).toFixed(1)}" r="12" class="hit" tabindex="0" role="img" aria-label="${esc(fmtPeriod(p.period))}: ${esc(f(p[key]))}"></circle>
        <text x="${x(i).toFixed(1)}" y="${H - B + 18}" text-anchor="middle">${esc(fmtPeriod(p.period))}</text>`).join("")}
      <text x="${L + 22 + (W - L - R - 22) / 2}" y="${H - 6}" text-anchor="middle">Month</text></svg>`;
  });
}

/* ---------- shared components ---------- */
const concernKey = () => `<ul class="key" aria-label="Concern scale">${[["h0", "0-19"], ["h1", "20-34"], ["h2", "35-49"], ["h3", "50-74 finding"], ["h4", "75-100 severe"]].map(([c, t]) => `<li class="${c}">${t}</li>`).join("")}</ul>`;
const csvCell = (v) => { const s = String(v ?? ""); return /^[=+\-@\t\r]/.test(s) ? "'" + s : s; };   // formula guard, as the server
function packCsv(e, pack) {                   // same columns as /api/entity/{e}/review-pack.csv (static report has no server)
  const q = (v) => { const s = csvCell(v); return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
  const rows = [["entity_id", "alert_id", "reason", "concern", "reviewer_verdict", "reviewer_notes"]];
  pack.items.forEach((it) => rows.push([e, it.alert_id, it.reason, it.concern ?? "", "", ""]));
  (pack.checklist || []).forEach((ck) => ck.items.forEach((item) => rows.push([e, item, `checklist:${ck.indicator}`, "", "", ""])));
  return rows.map((r) => r.map(q).join(",")).join("\r\n") + "\r\n";
}
function packHtml(e, pack, ctl, inds) {         // one group per indicator, random controls in their own group; concern from the score itself
  const dl = STATIC ? `<button class="btn noprint" type="button" data-csv="${esc(e)}">Download CSV</button>`
    : `<a class="btn noprint" href="/api/entity/${enc(e)}/review-pack.csv" download>Download CSV</a>`;
  const groups = new Map();
  pack.items.forEach((it) => { const k = it.reason.replace("targeted:", ""); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(it); });
  let n = 0;
  const body = [...groups].map(([k, items]) => `<tbody><tr class="group"><th colspan="2" scope="rowgroup">${k === "random-control" ? `Random controls: ${plural(items.length, "case")}`
    : `<a class="id" href="#/e/${enc(e)}/i/${enc(k)}">${esc(k)}</a> ${esc(indName(k))}: ${plural(items.length, "case")}, concern ${fmtConcern(inds[k].concern)}`}</th></tr>
    ${items.map((it) => `<tr data-href="#/case/${enc(it.alert_id)}"><td>${++n}</td><th scope="row">${alertLink(it.alert_id)}</th></tr>`).join("")}</tbody>`).join("");
  const lists = (pack.checklist || []).map((c) => `<h3><span class="id">${esc(c.indicator)}</span> ${esc(c.name)}: checklist</h3><ul class="codes">${c.items.map((v) => `<li class="id">${esc(v)}</li>`).join("")}</ul>`).join("");
  return tableSec(`Review pack for ${esc(e)}`, pack.items.length ? `<table class="pack"><thead><tr>${th("No.")}${th("Alert")}</tr></thead>${body}</table>`
    : `<table><tbody><tr><td>${empty("No cases selected: no findings and no control sample for this period.")}</td></tr></tbody></table>`, {
    right: dl, note: `${fmtInt(pack.targeted)} cases targeted at findings and ${fmtInt(pack.control)} random controls.`, after: lists, src: scoreSrc() })
    + tableSec("Detectors with the weakest handling", ctl.length ? `<table><thead><tr>${th("Detector")}${th("Alerts", "num")}${th("Weak handling", "num")}${th("Share", "num")}</tr></thead><tbody>
      ${ctl.map((c) => `<tr><th scope="row" class="id">${esc(c.detector_id)}</th><td class="num">${fmtInt(c.alerts)}</td><td class="num">${fmtInt(c.weak_handling)}</td><td class="num">${fmtPct(c.share)}</td></tr>`).join("")}</tbody></table>`
      : `<table><tbody><tr><td>${empty("No detector was handled noticeably worse than the others.")}</td></tr></tbody></table>`, {
      note: "Alerts closed with no investigation or no enrichment, by detector.", src: scoreSrc() });
}
function bindCsv(root, e, pack) {
  root.querySelectorAll("[data-csv]").forEach((b) => b.addEventListener("click", () => {
    const url = URL.createObjectURL(new Blob([packCsv(e, pack)], { type: "text/csv" }));
    const a = document.createElement("a"); a.href = url; a.download = `socrix_review_pack_${e}.csv`; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000); announce("Review pack CSV downloaded");
  }));
}

/* ---------- D0 overview ---------- */
async function viewOverview(q) {
  const [ov, bench, au] = await Promise.all([get("/api/overview"), get("/api/benchmark").catch(() => null), get("/api/audit/verify").catch(() => null)]);
  const ents = ov.entities, m = ov.meta, shown = AREAS.filter((a) => coveredAreas().has(a)), withF = (list) => list.filter((e) => e.findings.length).length, nF = (list) => list.reduce((s, e) => s + e.findings.length, 0);
  const st = { sector: q.get("sector") || "all", sort: q.get("sort") || "sai" };
  const sectors = [...new Set(ents.map((e) => e.sector))];
  const missing = ents.filter((e) => e.submission && e.submission !== "usable");
  const group = ents.filter((e) => e.review_group).sort((a, b) => a.entity_id.localeCompare(b.entity_id));
  render({
    page: "Overview", nav: "overview", crumbs: [["Assurance"], ["Overview"]], title: "Overview",
    desc: `Where to look first across ${ents.length} critical-sector entities, from the SOC records submitted for ${fmtPeriod(m.latest)}.`,
  }, `
    ${tableSec("This period at a glance", kvTable([
      ["Entities assessed", `${fmtInt(ents.length - missing.length)} of ${fmtInt(ents.length)}`],
      ["Entities with findings", fmtInt(withF(ents))],
      [`Findings (concern ${m.finding_threshold} or more)`, fmtInt(nF(ents))],
      ["Review group", group.length ? `${fmtInt(group.length)}: ${group.map((e) => entLink(e.entity_id)).join(", ")}` : "none"],
      ["Missing submissions", missing.length ? fmtInt(missing.length) : "none"],
      ["Audit chain", au ? `${chainWord(au.intact)}, ${fmtInt(au.entries)} entries` : "n/a"]]), {
      after: bench ? `<p class="note line">Benchmark (synthetic): <a href="#/validation">${fmtInt(bench.detected)} of ${fmtInt(bench.planted)} planted weaknesses detected, ${fmtInt(bench.false_positives)} false positives</a></p>` : "",
      src: m.counts ? `${fmtInt(m.counts.alerts)} alerts and ${fmtInt(m.counts.workflow)} workflow records in ${m.periods.length} monthly submissions per entity, ${fmtPeriod(m.periods[0])} to ${fmtPeriod(m.latest)}` : scoreSrc() })}
    ${missing.length ? sec(`Missing submissions (${missing.length})`, `<ul class="list">${missing.map((e) => `<li>${entLink(e.entity_id)} ${esc(e.sector)}: ${esc(e.missing_reason || "no usable submission")}</li>`).join("")}</ul>`) : ""}
    ${tableSec("Review group", group.length ? `<table class="wide"><thead><tr>${th("Entity")}${th("Findings")}${th("SAI", "num")}${th("Rank range", "num")}${th("P(top 3)", "num")}</tr></thead><tbody>
      ${group.map((e) => `<tr data-href="#/e/${enc(e.entity_id)}"><th scope="row">${entLink(e.entity_id)}<span class="sub">${esc(e.sector)}, ${esc(e.size_band)}</span></th>
        <td class="full bare">${e.findings.length ? e.findings.map((f) => `<span class="id">${esc(f)}</span> ${esc(indName(f))}`).join("<br>") : "none"}</td>
        <td class="num">${fmtIdx(e.sai)}</td><td class="num">${rankRange(e)}</td><td class="num">${fmtPct(e.p_top3)}</td></tr>`).join("")}</tbody></table>`
      : `<table><tbody><tr><td>${empty("No entity reaches this level.")}</td></tr></tbody></table>`, {
      info: ["ptop3"], right: '<a href="#/entities?f=1">All entities with findings</a>',
      note: `Entities with at least a ${fmtInt(100 * m.review_group_p)}% chance of a top-three place, listed by name.`, src: scoreSrc() })}
    ${tableSec("Concern by capability area", "", { slot: "heat", info: ["concern", "sai"],
      before: `<div class="toolbar">${segmented("sector", "Sector", [["all", "All"], ...sectors.map((s) => [s, s])], st.sector)}${segmented("sort", "Sort by", [["sai", "SAI"], ["name", "Name"], ["findings", "Findings"]], st.sort)}</div>${concernKey()}`,
      src: scoreSrc() })}
    <div class="grid g2">
      ${tableSec("Findings by sector", `<table><thead><tr>${th("Sector")}${th("Entities", "num")}${th("With findings", "num")}${th("Findings", "num")}</tr></thead><tbody>
        ${sectors.map((s) => { const g = ents.filter((e) => e.sector === s); return `<tr data-href="#/entities?sector=${enc(s)}"><th scope="row"><a href="#/entities?sector=${enc(s)}">${esc(s)}</a></th><td class="num">${fmtInt(g.length)}</td><td class="num">${fmtInt(withF(g))}</td><td class="num">${fmtInt(nF(g))}</td></tr>`; }).join("")}</tbody></table>`, { src: scoreSrc() })}
      ${tableSec("Entities with a finding, by capability area", `<table><thead><tr>${th("Capability area")}${th("Entities", "num")}<th scope="col"><span class="sr-only">Bar</span></th></tr></thead><tbody>
        ${AREAS.map((a) => { const on = coveredAreas().has(a), n = ents.filter((e) => e.findings.some((f) => CAT[f] && CAT[f].area === a)).length;
          return `<tr><th scope="row">${esc(a)}${on ? "" : `<span class="sub">${cap(areaNote(a))}</span>`}</th><td class="num">${on ? n : "n/a"}</td><td class="barcell">${on && n ? `<span class="bar" style="width:${(100 * n) / ents.length}%"></span>` : ""}</td></tr>`; }).join("")}</tbody></table>`, { src: scoreSrc() })}
    </div>`);
  const label = document.querySelector("#heat").closest("section").getAttribute("aria-labelledby");
  const draw = () => {
    let rows = ents.filter((e) => st.sector === "all" || e.sector === st.sector);
    if (st.sort === "name") rows = rows.slice().sort((a, b) => a.entity_id.localeCompare(b.entity_id));
    else if (st.sort === "findings") rows = rows.slice().sort((a, b) => b.findings.length - a.findings.length || (b.sai || 0) - (a.sai || 0));
    $("heat").innerHTML = `<table class="heat" aria-labelledby="${label}"><thead><tr>${th("Entity")}${th("SAI", "num wide-only")}${th("Rank range", "num wide-only")}${shown.map((a) => th(a, "c")).join("")}${th("Findings", "codes-col")}</tr></thead><tbody>
      ${rows.map((e) => `<tr data-href="#/e/${enc(e.entity_id)}"><th scope="row">${entLink(e.entity_id)}<span class="sub">${esc(e.sector)}, ${esc(e.size_band)}</span><span class="sub narrow-only">SAI ${fmtIdx(e.sai)}</span><span class="sub narrow-only">Rank ${rankRange(e)}</span></th>
        <td class="num wide-only">${fmtIdx(e.sai)}</td><td class="num wide-only">${rankRange(e)}</td>
        ${shown.map((a) => { const c = e.areas[a]; return c == null ? `<td class="cell na" title="${esc(a)}: ${areaNote(a)}">n/a</td>` : `<td class="cell ${hcls(c)}" title="${esc(a)}: concern ${fmtConcern(c)}">${fmtConcern(c)}</td>`; }).join("")}
        <td class="codes-col">${codeLinks(e.findings, e.entity_id)}</td></tr>`).join("")}</tbody></table>`;
    bindAll();
  };
  draw();
  onSeg($app, (k, v) => { st[k] = v; draw(); replaceQuery("/", { sector: st.sector === "all" ? "" : st.sector, sort: st.sort === "sai" ? "" : st.sort }); });
}

/* ---------- entities ---------- */
async function viewEntities(q) {
  const ov = await get("/api/overview");
  const ents = ov.entities, sectors = [...new Set(ents.map((e) => e.sector))];
  const st = { sector: q.get("sector") || "all", f: q.get("f") === "1", q: q.get("q") || "", sort: q.get("sort") || "sai", dir: q.get("dir") || "desc" };
  render({
    page: "Entities", nav: "entities", crumbs: [["Assurance"], ["Entities"]], title: "Entities",
    desc: `Every assessed entity for ${fmtPeriod(ov.meta.latest)}. Open one for its findings and evidence.`,
  }, tableSec("Entities", "", { slot: "etable", info: ["sai", "ptop3"],
    before: `<div class="toolbar"><label class="field grow"><span>Search</span><input type="search" id="eq" placeholder="Entity ID, for example PWR-03" value="${esc(st.q)}"></label>
      ${segmented("sector", "Sector", [["all", "All"], ...sectors.map((s) => [s, s])], st.sector)}
      <label class="check"><input type="checkbox" id="ef"${st.f ? " checked" : ""}>Only entities with findings</label></div><p class="note" id="ecount" aria-live="polite"></p>`, src: scoreSrc() }));
  const cols = [
    { key: "entity_id", label: "Entity", cell: (e) => entLink(e.entity_id) },
    { key: "sector", label: "Sector" },
    { key: "size_band", label: "Size" },
    { key: "sai", label: "SAI", num: true, cell: (e) => fmtIdx(e.sai) },
    { key: "rank", label: "Rank range", num: true, val: (e) => e.rank_min, cell: rankRange },
    { key: "p_top3", label: "P(top 3)", num: true, cell: (e) => fmtPct(e.p_top3) },
    { key: "coverage", label: "Areas assessed", num: true, cell: (e) => `${e.coverage} of ${AREAS.length}` },
    { key: "findings", label: "Findings", full: true, val: (e) => e.findings.length, cell: (e) => codeLinks(e.findings, e.entity_id) },
  ];
  const rows = () => {
    const needle = st.q.trim().toLowerCase();
    const r = ents.filter((e) => (st.sector === "all" || e.sector === st.sector) && (!st.f || e.findings.length) && (!needle || e.entity_id.toLowerCase().includes(needle) || e.sector.toLowerCase().includes(needle)));
    $("ecount").textContent = `Showing ${r.length} of ${ents.length} entities`;
    return r;
  };
  const sync = () => replaceQuery("/entities", { sector: st.sector === "all" ? "" : st.sector, f: st.f ? "1" : "", q: st.q, sort: st.sort === "sai" ? "" : st.sort, dir: st.dir === "desc" ? "" : st.dir });
  const draw = mountTable($("etable"), cols, rows, st, { href: (e) => `#/e/${enc(e.entity_id)}`, label: "Entities", empty: "No entities match these filters. Clear the search or choose All sectors." }, sync);
  $("eq").addEventListener("input", (ev) => { st.q = ev.target.value; draw(); sync(); });
  $("ef").addEventListener("change", (ev) => { st.f = ev.target.checked; draw(); sync(); });
  onSeg($app, (k, v) => { st[k] = v; draw(); sync(); });
}

/* ---------- indicators ---------- */
async function viewIndicators() {
  const [m, ov] = await Promise.all([get("/api/meta"), get("/api/overview")]);
  const flagged = {};
  ov.entities.forEach((e) => e.findings.forEach((f) => (flagged[f] = flagged[f] || []).push(e.entity_id)));
  const rows = Object.entries(m.indicators).map(([code, v]) => ({ code, ...v, flagged: flagged[code] || [] }));
  const areas = new Set(rows.map((r) => r.area));
  render({
    page: "Indicators", nav: "indicators", crumbs: [["Assurance"], ["Indicators"]], title: "Indicators",
    desc: `${rows.length} indicators in ${areas.size} of ${AREAS.length} capability areas, each judged against peers or policy.`,
  }, tableSec("Indicator catalogue", "", { slot: "itable", info: ["concern", "peers"], note: `Entities flagged: concern of ${m.finding_threshold} or more in ${esc(fmtPeriod(m.latest))}.`, src: `Indicator catalogue; ${scoreSrc()}` }));
  mountTable($("itable"), [
    { key: "code", label: "Code", cell: (r) => `<span class="id">${esc(r.code)}</span>` },
    { key: "name", label: "Indicator", full: true, cell: (r) => `${esc(r.name)}<span class="sub">${esc(cap(String(r.gap || "").replace("_", " ")))} gap, ${esc(r.unit)}</span>` },
    { key: "area", label: "Capability area", full: true },
    { key: "higher_is_worse", label: "Worse when", val: (r) => (r.higher_is_worse ? 1 : 0), cell: (r) => (r.higher_is_worse ? "Higher" : "Lower") },
    { key: "min_n", label: "Minimum n", num: true, cell: (r) => fmtInt(r.min_n) },
    { key: "track", label: "Track", cell: (r) => esc(cap(r.track)) },
    { key: "brief", label: "Brief reference" },
    { key: "flagged", label: "Entities flagged", full: true, val: (r) => r.flagged.length, cell: (r) => (r.flagged.length ? r.flagged.map((e) => `<a class="id" href="#/e/${enc(e)}/i/${enc(r.code)}">${esc(e)}</a>`).join(", ") : "none") },
  ], () => rows, { sort: "code", dir: "asc" }, { label: "Indicator catalogue" });
}

/* ---------- D1 entity ---------- */
async function viewEntity(e) {
  const x = await get(`/api/entity/${enc(e)}`);
  const inds = Object.values(x.indicators), by = (lo, hi) => inds.filter((i) => i.status === "assessed" && i.concern >= lo && i.concern < hi).sort((a, b) => b.concern - a.concern);
  const fnd = by(50, Infinity), near = by(35, 50), unsupplied = inds.filter((i) => i.status === "evidence not supplied");
  const link = (i) => `<a href="#/e/${enc(e)}/i/${enc(i.indicator)}"><span class="id">${esc(i.indicator)}</span> ${esc(i.name)}</a>`;
  render({
    page: e, nav: "entities", crumbs: [["Entities", "#/entities"], [e]], titleHtml: `<span class="id">${esc(e)}</span>`,
    desc: `${x.sector}, ${x.size_band}: ${plural(x.findings.length, "finding")} in ${latest()}.`,
    actions: `<button class="btn" type="button" id="printBtn">Print or save as PDF</button><a class="btn" href="#/review-packs/${enc(e)}">Open review pack</a>`,
  }, `
    ${x.submission && x.submission !== "usable" ? `<div class="notice"><h2>No usable submission</h2><p>No alert row could be used for ${esc(latest())}, so no index or rank is given. The completeness finding below says why.</p></div>` : ""}
    <div class="grid g3">
      <div>${sec("Findings", `${fnd.length ? fnd.map((i) => `<article class="finding"><h3><span class="id">${esc(i.indicator)}</span> ${esc(i.name)}</h3>
          <p>${esc(i.explanation)}</p><p class="note"><a href="#/e/${enc(e)}/i/${enc(i.indicator)}">Peers, history and ${plural(i.evidence_count, "evidence row")}</a></p></article>`).join("") : empty("No indicator crossed the finding threshold for this period.")}
        ${unsupplied.length ? `<h3>Not judged: evidence not supplied</h3><ul class="list">${unsupplied.map((i) => `<li>${link(i)}</li>`).join("")}</ul>` : ""}
        ${near.length ? `<h3>Near the threshold (concern 35-49)</h3><ul class="list">${near.map((i) => `<li>${link(i)}: ${fmtConcern(i.concern)}</li>`).join("")}</ul>` : ""}`, { info: ["concern"] })}</div>
      <div>${tableSec("Position", kvTable([["SAI", fmtIdx(x.sai)], ["Rank range", rankRange(x)], ["P(top 3)", fmtPct(x.p_top3)], ["Areas assessed", `${x.coverage} of ${AREAS.length}`]], "split"), { info: ["sai", "ptop3"], src: scoreSrc() })}
        ${sec("SAI by month", lineChart(x.trend, "sai", { label: "SAI", fmt: fmtIdx }))}</div>
    </div>
    ${tableSec("Concern by capability area", `<table class="narrow"><thead><tr>${th("Capability area")}${th("Concern", "num")}<th scope="col"><span class="sr-only">Bar</span></th></tr></thead><tbody>
      ${AREAS.map((a) => { const c = x.areas[a]; return `<tr><th scope="row">${esc(a)}${c == null ? `<span class="sub">${cap(areaNote(a))}</span>` : ""}</th><td class="num">${fmtConcern(c)}</td><td class="barcell">${c ? `<span class="bar" style="width:${c}%"></span>` : ""}</td></tr>`; }).join("")}</tbody></table>`, { src: scoreSrc() })}
    ${tableSec("All indicators", "", { slot: "itable", cls: "pbreak", info: ["wilson", "peers"], src: scoreSrc() })}
    <div class="grid g2 pbreak" id="d45"><div class="sk"></div><div class="sk"></div></div>`);
  $("printBtn").addEventListener("click", () => window.print());
  const ok = (i) => i.status === "assessed";
  mountTable($("itable"), [
    { key: "indicator", label: "Code", cell: (i) => `<a class="id" href="#/e/${enc(e)}/i/${enc(i.indicator)}">${esc(i.indicator)}</a>` },
    { key: "name", label: "Indicator", full: true, cell: (i) => `${esc(i.name)}<span class="sub">${esc(i.area)}</span>` },
    { key: "n", label: "Count", num: true, cell: (i) => (ok(i) ? esc(countText(i)) : `n=${fmtInt(i.n)}`) },
    { key: "value", label: "Value", num: true, cell: (i) => (ok(i) ? esc(i.display || fmtVal(i.indicator, i.value)) : "n/a") },
    { key: "median", label: "Peer median", num: true, cell: (i) => (ok(i) ? esc(fmtVal(i.indicator, i.median)) : "n/a") },
    { key: "concern", label: "Concern", num: true, val: (i) => (ok(i) ? i.concern : null), cell: (i) => (ok(i) ? fmtConcern(i.concern) : "n/a") },
    { key: "status", label: "Status", full: true, cell: (i) => esc(cap(i.status)) },
  ], () => inds, { sort: "indicator", dir: "asc" }, { href: (i) => `#/e/${enc(e)}/i/${enc(i.indicator)}`, label: `Indicators for ${e}` });
  const [pack, ctl] = await Promise.all([get(`/api/entity/${enc(e)}/review-pack`), get(`/api/entity/${enc(e)}/controls`)]);
  if (!$("d45")) return;
  $("d45").innerHTML = packHtml(e, pack, ctl, x.indicators);
  bindCsv($("d45"), e, pack);
  bindAll();
}

/* ---------- D2 + D3 indicator and evidence ---------- */
async function viewIndicator(e, iid, offset = 0) {
  const d = await get(`/api/entity/${enc(e)}/indicator/${enc(iid)}`);
  const i = d.detail, m = d.method, assessed = i.status === "assessed";
  render({
    page: `${iid} ${e}`, nav: "entities", crumbs: [["Entities", "#/entities"], [e, `#/e/${enc(e)}`], [iid]], title: m.name,
    desc: i.explanation || "Too few records to judge this indicator for this period.",
  }, `
    <div class="grid g2">
      ${tableSec(`${esc(iid)} for ${esc(e)}`, kvTable([
        ["Concern", assessed ? `<b>${fmtConcern(i.concern)}</b>` : `n/a (${esc(i.status)})`], ["Count", esc(countText(i))], ["Value", esc(assessed ? i.display || fmtVal(iid, i.value) : "n/a")],
        ["Peer median", esc(fmtVal(iid, i.median))], ["Modified z", fmtIdx(i.modz)], ["Peer concern", fmtConcern(i.peer_concern)], ["Policy concern", fmtConcern(i.policy_concern)],
        i.policy_reason ? ["Policy rule", esc(i.policy_reason)] : null, ["Compared with", esc(i.baseline || "n/a")], ["Unit", esc(m.unit)], ["Minimum n", fmtInt(m.min_n)],
        ["Capability area", esc(m.area)], ["Brief reference", esc(m.brief)]], "split"), { info: ["concern", "wilson"], src: scoreSrc() })}
      <div>${sec("Position among all entities", stripPlot(d.distribution, e, iid, m.higher_is_worse, i.median), { info: ["peers"], src: scoreSrc() })}
        ${sec("Concern by month", lineChart(d.history, "concern", { label: "Concern", fmt: fmtConcern, thr: 50 }))}</div>
    </div>
    ${Array.isArray(i.distribution) && i.distribution.length ? tableSec("Workload by analyst", `<table class="narrow"><thead><tr>${th("Analyst")}${th("Cases closed per active day", "num")}</tr></thead><tbody>
      ${i.distribution.map((x) => `<tr><th scope="row" class="id">${esc(x.label)}</th><td class="num">${fmtIdx(x.cases_per_day)}</td></tr>`).join("")}</tbody></table>`, { note: "Labels are ranks within this period (A1 is the busiest), not identities.", src: scoreSrc() }) : ""}
    <div id="ev"><div class="sk"></div></div>`);
  const path = `/api/entity/${enc(e)}/indicator/${enc(iid)}/evidence` + (STATIC ? "" : `?offset=${offset}&limit=50`);
  let ev;
  try { ev = await get(path); } catch (err) { $("ev").innerHTML = sec("Evidence", empty(err.offline ? "The dashboard server is not reachable. Start it with socrix serve." : err.message)); return; }
  if (!$("ev")) return;
  const cut = STATIC && ev.total > ev.rows.length ? `first ${fmtInt(ev.rows.length)} of ${fmtInt(ev.total)} rows` : "";
  const title = cut ? `Evidence: ${cut}` : `Evidence: ${plural(ev.total, "row")}`;
  const pager = STATIC ? (cut ? '<p class="note">The local dashboard (<code>socrix serve</code>) shows every row.</p>' : "")
    : `<div class="actions pager">${offset > 0 ? `<a class="btn" href="#/e/${enc(e)}/i/${enc(iid)}/${Math.max(0, offset - 50)}">Previous 50 rows</a>` : ""}${offset + 50 < ev.total ? `<a class="btn" href="#/e/${enc(e)}/i/${enc(iid)}/${offset + 50}">Next 50 rows</a>` : ""}</div>`;
  const o = { note: ev.total > ev.rows.length && !cut ? `Rows ${fmtInt(offset + 1)} to ${fmtInt(offset + ev.rows.length)}.` : "", after: pager, src: scoreSrc() };
  $("ev").innerHTML = !ev.rows.length ? sec("Evidence", empty("No evidence rows: this indicator was not triggered for this period."))
    : ev.rows[0].alert_id ? tableSec(title, `<table class="wide"><thead><tr>${th("Alert")}${th("Severity")}${th("Technique")}${th("Asset")}${th("Disposition")}${th("Minutes to close", "num")}${STATIC && ev.rows.every((r) => !r.note) ? "" : th("Case note")}</tr></thead><tbody>
      ${ev.rows.map((r) => `<tr data-href="#/case/${enc(r.alert_id)}"><th scope="row">${alertLink(r.alert_id)}</th><td>${esc(cap(r.severity))}</td><td class="id">${esc(r.technique_id)}</td><td class="id">${esc(r.asset_id)}</td><td>${esc(r.disposition)}</td><td class="num">${fmtIdx(r.minutes_to_close)}</td>${STATIC && ev.rows.every((z) => !z.note) ? "" : `<td class="full">${esc(r.note) || "n/a"}</td>`}</tr>`).join("")}</tbody></table>`, { ...o, tall: true })
    : sec(title, `<ul class="codes">${ev.rows.map((r) => `<li class="id">${esc(r.item)}</li>`).join("")}</ul>${pager}`, { note: o.note, src: scoreSrc() });
  bindAll();
}

/* ---------- D6 + D7 case and lineage ---------- */
async function viewCase(aid) {
  const [c, l] = await Promise.all([get(`/api/case/${enc(aid)}`), get(`/api/lineage/${enc(aid)}`)]);
  const a = c.alert, e = a.entity_id;
  const toClose = a.closed_ts ? new Date(a.closed_ts) - new Date(a.created_ts) : null;
  const receipt = l.receipts.filter((r) => r.file === l.record.source_file);
  const list = (codes) => codes.map((f) => `<a class="id" href="#/e/${enc(e)}/i/${enc(f)}">${esc(f)}</a> ${esc(indName(f))}`).join("<br>");
  render({
    page: `Alert ${aid}`, nav: "entities", crumbs: [["Entities", "#/entities"], [e, `#/e/${enc(e)}`], ["Alert"]], titleHtml: `<span class="id">${esc(aid)}</span>`,
    desc: `${cap(a.severity)} alert, ${toClose == null ? "still open" : `closed after ${fmtDur(toClose)}`}.`,
  }, `
    <div class="grid g2">
      <div>${tableSec("Alert", kvTable([
        ["Part of finding", c.flagged_by.length ? list(c.flagged_by) : "none"],
        c.also_in_evidence_of && c.also_in_evidence_of.length ? ["Also counted in, below the threshold", list(c.also_in_evidence_of)] : null,
        ["Severity", esc(cap(a.severity))], ["Disposition", esc(a.disposition)], ["Technique (ATT&amp;CK)", `<span class="id">${esc(a.technique_id)}</span>`], ["Detector", `<span class="id">${esc(a.detector_id)}</span>`],
        ["Asset", `<span class="id">${esc(a.asset_id)}</span>${c.asset ? `<span class="sub">${esc(c.asset.criticality)}, ${esc(c.asset.environment)}, ${esc(c.asset.asset_type)}</span>` : ""}`],
        ["Analyst (pseudonym)", `<span class="id">${esc(a.analyst)}</span>`]], "split"), { src: scoreSrc() })}
        ${tableSec("Lineage", kvTable([
        ["Submission", `<span class="id">${esc(l.record.submission_id)}</span>`], ["Source file and row", `<span class="id">${esc(l.record.source_file)}</span>, row ${fmtInt(l.record.source_row)}`],
        ...receipt.flatMap((r) => [["SHA-256 receipt", `<div class="hash"><code id="sha">${esc(r.sha256)}</code><button class="btn sm noprint" type="button" id="copySha" aria-label="Copy SHA-256 hash">Copy</button></div>`],
          ["Received", `${esc(fmtDateTime(r.received_at))}, ${plural(r.rows, "row")}`]]),
        ["Rejected rows in submission", fmtInt(l.rejected_rows_in_submission)], ["Audit chain", `${chainWord(l.audit_chain.intact)}, ${fmtInt(l.audit_chain.entries)} entries`]], "split"), { src: "Submission receipts and audit log" })}</div>
      <div>${sec("Timeline", `<ol class="tl">${c.timeline.map((t, k) => `<li><span class="when">${esc(fmtDateTime(t.ts))}</span><span>${esc(cap(t.event))} <span class="what">${esc(t.detail)}</span></span><span class="dur">${k ? `+${esc(fmtDur(new Date(t.ts) - new Date(c.timeline[k - 1].ts)))}` : ""}</span></li>`).join("")}</ol>`)}
        ${sec("Case note", c.case ? `<p>${esc(c.case.note || (STATIC ? "Not included in the static report." : "(empty)"))}</p><p class="note">Case <span class="id">${esc(c.case.case_id)}</span>, root cause: ${esc(c.case.root_cause_code || "none recorded")}</p>` : empty("No case record was submitted for this alert."))}</div>
    </div>`);
  const cb = $("copySha");
  if (cb) cb.addEventListener("click", async () => {
    const txt = $("sha").textContent;
    try { await navigator.clipboard.writeText(txt); } catch (err) { const r = document.createRange(); r.selectNodeContents($("sha")); const s = getSelection(); s.removeAllRanges(); s.addRange(r); }
    cb.textContent = "Copied"; announce("SHA-256 hash copied"); setTimeout(() => { cb.textContent = "Copy"; }, 1500);
  });
}

/* ---------- evidence: review packs, audit and lineage ---------- */
async function viewReviewPacks(sel) {
  const ents = (await get("/api/overview")).entities;
  const e = sel && ents.some((x) => x.entity_id === sel) ? sel : ents[0].entity_id;
  render({
    page: "Review packs", nav: "review-packs", crumbs: [["Evidence"], ["Review packs"]], title: "Review packs",
    desc: "The cases an auditor should open next for each entity: 80% targeted at findings, 20% random controls.",
  }, `<div class="toolbar"><label class="field"><span>Entity</span><select id="packSel">${ents.map((x) => `<option value="${esc(x.entity_id)}"${x.entity_id === e ? " selected" : ""}>${esc(x.entity_id)}: ${plural(x.findings.length, "finding")}, SAI ${fmtIdx(x.sai)}</option>`).join("")}</select></label>
      <a class="btn" id="packEnt" href="#/e/${enc(e)}">Open entity page</a></div>
    <div class="grid g2" id="packBody"><div class="sk"></div><div class="sk"></div></div>`);
  const load = async (id) => {
    const [pack, ctl, x] = await Promise.all([get(`/api/entity/${enc(id)}/review-pack`), get(`/api/entity/${enc(id)}/controls`), get(`/api/entity/${enc(id)}`)]);
    tableN = 0;
    $("packBody").innerHTML = packHtml(id, pack, ctl, x.indicators); bindCsv($("packBody"), id, pack); bindAll();
    $("packEnt").href = `#/e/${enc(id)}`;
  };
  $("packSel").addEventListener("change", (ev) => { replaceQuery(`/review-packs/${ev.target.value}`, {}); load(ev.target.value); });
  await load(e);
}
async function viewAudit() {
  const [au, m, rj] = await Promise.all([get("/api/audit/verify"), get("/api/meta"), get("/api/rejects")]);
  const c = m.counts || {}, s = m.stamp || {}, byEnt = {};
  rj.forEach((r) => { byEnt[r.entity_id] = (byEnt[r.entity_id] || 0) + r.rows; });
  const store = [["Alerts", c.alerts], ["Cases", c.cases], ["Workflow steps", c.workflow], ["Escalations", c.escalations], ["Asset records", c.assets],
    ["Entity profiles", c.profiles], ["Submission receipts (files)", c.receipts], ["Rejected rows (logged)", c.rejects]].filter(([, v]) => v != null);
  const hash = (h) => (h ? `<span class="hash"><code>${esc(h)}</code></span>` : "n/a");
  render({
    page: "Audit and lineage", nav: "audit", crumbs: [["Evidence"], ["Audit and lineage"]], title: "Audit and lineage",
    desc: "Every number traces back to a submitted file, a row and a SHA-256 receipt.",
  }, `
    ${tableSec("Audit chain and data stamp", kvTable([
      ["Audit chain", `${chainWord(au.intact)}, ${fmtInt(au.entries)} entries`], ["Data as of", s.as_of ? fmtDate(s.as_of) : latest()], ["Input files", fmtInt(s.input_files)], ["Inputs SHA-256", hash(s.inputs_sha256)],
      ["Engine", `<span class="id">${esc(m.engine)}</span>`], ["Settings SHA-256", hash(s.config_sha256)], ["Catalogue", `<span class="id">${esc(m.catalogue_version)}</span>`], ["Catalogue SHA-256", hash(s.catalogue_sha256)],
      ["ATT&amp;CK reference", `Enterprise v${esc(m.attack)}`], ["ATT&amp;CK file SHA-256", hash(s.attack_sha256)]]), {
      note: "Each log entry stores the hash of the one before it, so editing a past entry breaks every later hash. Check it with <code>socrix verify</code>.", src: "Audit log and score run" })}
    ${sec("Look up an alert", `<form id="lookup" class="toolbar" novalidate><label class="field grow"><span>Alert ID</span><input type="text" id="aid" placeholder="PWR-03-2026-08-AL00011" autocomplete="off" spellcheck="false" aria-describedby="aidHelp"></label>
      <button class="btn primary" type="submit">Open timeline and lineage</button></form>
      <p class="note" id="aidHelp">${STATIC ? "The static report includes the alerts in review packs and finding evidence." : "Shows the case timeline, the source file and row, and the file's receipt."}</p>`)}
    ${sec("How a number is traced", `<ol class="list"><li>Received: each file gets a SHA-256 receipt and a row count.</li><li>Validated: a bad row goes to the reject log with a reason.</li>
      <li>Stored: every row keeps its submission, file and row number.</li><li>Scored: each indicator keeps the exact rows behind it.</li><li>Explained: each finding links to those rows, and each row to its lineage.</li></ol>`)}
    <div class="grid g2">
      ${tableSec("Evidence store", `<table><thead><tr>${th("Record type")}${th("Rows", "num")}</tr></thead><tbody>${store.map(([k, v]) => `<tr><th scope="row">${esc(k)}</th><td class="num">${fmtInt(v)}</td></tr>`).join("")}</tbody></table>`, { src: "Evidence store, all periods" })}
      ${tableSec("Rejected rows by entity", `<table><thead><tr>${th("Entity")}${th("Rejected rows", "num")}</tr></thead><tbody>
        ${Object.keys(byEnt).length ? Object.entries(byEnt).sort((a, b) => b[1] - a[1]).map(([k, v]) => `<tr data-href="#/e/${enc(k)}"><th scope="row">${entLink(k)}</th><td class="num">${fmtInt(v)}</td></tr>`).join("")
          : `<tr><td colspan="2">${empty("No rows were rejected in any submission.")}</td></tr>`}</tbody></table>`, { src: "Reject log, all periods" })}
    </div>`);
  $("lookup").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const v = $("aid").value.trim(), id = SCOPED_RE.test(v) ? v : v.toUpperCase();
    if (!v) { $("aidHelp").textContent = "Enter an alert ID, for example PWR-03-2026-08-AL00011."; $("aid").focus(); return; }
    location.hash = `#/case/${enc(id)}`;
  });
}

/* ---------- assessment quality: validation and method ---------- */
const DOSE = [   // docs/VALIDATION.md §5.2; static, not served by the API
  ["A1 no-investigation closures", "1/9", "3/9", "9/9", "9/9"], ["A2 fast closures", "0/3", "0/3", "3/3", "3/3"], ["A3 no escalation", "0/9", "1/9", "4/9", "8/9"],
  ["A4 template notes", "9/9", "9/9", "9/9", "9/9"], ["A5 unremediated repeats", "1/9", "1/9", "2/9", "8/9"], ["A6 no enrichment", "9/9", "9/9", "9/9", "9/9"],
  ["A7 silent critical assets", "0/9", "0/9", "1/9", "1/9"], ["A8 missing tactics", "9/9", "9/9", "9/9", "9/9"], ["A9 no workflow", "9/9", "9/9", "9/9", "9/9"],
  ["A10 low activity", "0/9", "0/9", "0/9", "7/9"], ["A11 data quality", "0/9", "0/9", "9/9", "9/9"], ["A12 workload", "0/9", "4/9", "9/9", "9/9"]];
async function viewValidation() {
  const [b, rj, F] = await Promise.all([get("/api/benchmark").catch(() => null), get("/api/rejects"), get("/api/facts")]);
  const rjAgg = {};
  rj.forEach((r) => { rjAgg[r.reason] = (rjAgg[r.reason] || 0) + r.rows; });
  const span = b ? `${fmtPeriod(b.periods[0])} to ${fmtPeriod(b.periods[b.periods.length - 1])}` : "";
  render({
    page: "Validation", nav: "validation", crumbs: [["Assessment quality"], ["Validation"]], title: "Validation",
    desc: "Findings are checked against known planted weaknesses and re-computed by an independent implementation.",
  }, `
    ${tableSec("Checks and results", `<table><thead><tr>${th("Check")}${th("Result")}</tr></thead><tbody>${trustItems(F).map(([k, t]) => `<tr><th scope="row" class="nw">${esc(k)}</th><td>${esc(t)}</td></tr>`).join("")}</tbody></table>`, { src: trustSrc(F) })}
    ${b ? `<div class="grid g2">
      ${tableSec("Detection by planted weakness", `<table><thead><tr>${th("Planted weakness")}${th("Planted", "num")}${th("Detected", "num")}</tr></thead><tbody>
        ${b.archetypes.slice().sort((x, y) => x.archetype.localeCompare(y.archetype, "en", { numeric: true })).map((a) => `<tr><th scope="row">${esc(a.archetype)}</th><td class="num">${fmtInt(a.expected)}</td><td class="num">${fmtInt(a.detected)}</td></tr>`).join("")}</tbody></table>`, {
        note: `${fmtInt(b.detected)} of ${fmtInt(b.planted)} detected, ${plural(b.related, "related co-finding")}, ${fmtInt(b.clean_entity_false_positives)} findings on the ${b.clean_entities.length} clean entities.${b.missed_list.length ? ` Missed: ${b.missed_list.map((k) => esc(k.join("/"))).join(", ")}.` : ""}`,
        src: `SimSOC benchmark, ${span}` })}
      ${tableSec("Detection sensitivity", `<table><thead><tr>${th("Planted weakness")}${["15%", "25%", "50%", "75%"].map((t) => th(t, "num")).join("")}</tr></thead><tbody>
        ${DOSE.map(([a, ...v]) => `<tr><th scope="row">${esc(a)}</th>${v.map((x) => `<td class="num">${x}</td>`).join("")}</tr>`).join("")}</tbody></table>`, {
        note: "Planted weaknesses detected when each is reduced to 15% to 75% of its strength, three datasets per level, with no false positives. A8 is planted in full at every level and A7 in whole assets (1, 1, 2 and 2 of 40).", src: trustSrc(F) })}
    </div>` : `<div class="notice"><h2>No benchmark run yet</h2><p>Run <code>socrix bench</code> to grade the last score run against the planted weaknesses.</p></div>`}
    ${tableSec("Rejected rows by reason", `<table class="narrow"><thead><tr>${th("Reason")}${th("Rows", "num")}</tr></thead><tbody>
      ${Object.keys(rjAgg).length ? Object.entries(rjAgg).sort((x, y) => y[1] - x[1]).map(([k, v]) => `<tr><th scope="row" class="id">${esc(k)}</th><td class="num">${fmtInt(v)}</td></tr>`).join("") : `<tr><td colspan="2">${empty("No rows were rejected.")}</td></tr>`}</tbody></table>`, { src: "Reject log, all periods" })}`);
}
async function viewMethod() {
  const m = await get("/api/meta");
  const step = (h, f, t) => sec(h, `${f ? `<code class="formula">${f}</code>` : ""}<p>${t}</p>`);
  render({
    page: "Method", nav: "method", crumbs: [["Assessment quality"], ["Method"]], title: "Method",
    desc: "How submitted records become findings: deterministic, offline and without an AI model.",
  }, `<div class="grid g2">
      ${step("Rates", "rate = Wilson95_lower(k, n)", "A rate uses the lower end of its 95% Wilson interval, so a small sample never looks worse than its evidence supports.")}
      ${step("Peer comparison", "M = 0.6745 · (x − median) / MAD", "Each entity is compared with peers of the same sector and size, leaving itself out. The MAD is floored at the binomial sampling error.")}
      ${step("Concern", "concern = max(100 · clip(M, 0, 7) / 7, policy)", `M = 3.5, the NIST outlier line, maps to concern ${m.finding_threshold}, the finding threshold. A policy rule can raise concern, never lower it.`)}
      ${step("Aggregation", `area = (Σ wᵢ · cᵢ^p)^(1/p),  p = ${esc(m.power_mean_p)}`, "Indicators combine into capability areas, and areas into the index, with a power mean, so one serious weakness is not diluted.")}
      ${step("Uncertainty", `${fmtInt(m.uncertainty_draws)} × Dirichlet(1) weights × p ∈ {1, 2, 3, 6}`, "Ranking again under many weightings gives each entity a rank range and a probability of a top-three place.")}
      ${step("Explanations", "template(k, n, value, median, M, baseline)", "Each finding sentence is filled from a fixed template with the numbers above, so it always matches the tables.")}
      ${step("Missing data", "", "Too few records gives insufficient evidence; a table that was not submitted gives evidence not supplied. Neither is a score of zero: both appear as n/a with their status.")}
      ${step("Definitions", "", `The ${fmtInt(Object.keys(m.indicators).length)} indicators are listed in the <a href="#/indicators">indicator catalogue</a>. Versions and hashes are on <a href="#/audit">Audit and lineage</a>.`)}
    </div>`);
}
async function viewAbout() {
  render({
    page: "About", nav: "about", crumbs: [["About"]], title: "About", desc: `${SITE.product}: ${SITE.tagline}.`,
  }, `${tableSec("Project", kvTable([
      ["Problem statement", `<span class="id">${esc(SITE.psId)}</span> ${esc(SITE.psTitle)}`], ["Problem statement from", esc(SITE.psOwner)], ["Event", esc(SITE.event)],
      ["Team", esc(SITE.team)], ["Team ID", esc(SITE.teamId)], ["University", esc(SITE.institution)]]), { after: `<p class="src">${esc(SITE.builtFor)}. Not affiliated with or endorsed by NTRO, NCIIPC or MITRE.</p>` })}
    ${sec(`What ${esc(SITE.product)} does`, `<ul class="list">
      <li>Reads the records SOCs already keep, from periodic submissions: alerts, cases, workflow steps, escalations and asset lists.</li>
      <li>Finds where security operations are weak or silent, compared with peers and policy, and explains each finding in one sentence.</li>
      <li>Links every number to the rows behind it and selects the cases to review next.</li></ul>
      <p class="note"><a href="#/method">Method</a> · <a href="#/indicators">Indicators</a> · <a href="#/validation">Validation</a></p>`)}`);
}

function viewPrivacy() {
  render({
    page: "Privacy", nav: "privacy", crumbs: [["Privacy"]], title: "Privacy", desc: "What this page stores and sends.",
  }, `${sec("This page", `<ul class="list">
      <li>One item is stored in your browser: the theme you choose (localStorage key <code>socrix-theme</code>). Nothing else is stored and no cookies are set.</li>
      <li>The page makes no requests to other sites. The offline report carries all of its data and styles inside the file, and its content security policy blocks every network connection.</li>
      <li>Run locally, the dashboard talks only to its own server on 127.0.0.1.</li>
      <li>Hosted on GitHub Pages, the page is served by GitHub, which may log visitor IP addresses under its own privacy statement.</li></ul>`)}
    ${sec("The data shown", `<p>${synthetic() ? "The figures come from the demonstration dataset named in the footer. Not data from any real organisation. " : ""}Analyst names are replaced with keyed pseudonyms at intake. Case notes are redacted and left out of the offline report.</p>`)}
    ${sec("Accessibility", "<p>The dashboard aims to meet WCAG 2.2 AA in light and dark themes.</p>")}`);
}

/* ---------- theme toggle (stored as socrix-theme) ---------- */
const darkQuery = matchMedia("(prefers-color-scheme: dark)");
const curTheme = () => document.documentElement.getAttribute("data-theme") || (darkQuery.matches ? "dark" : "light");
function paintThemeBtn() {
  const dark = curTheme() === "dark", b = $("themeBtn");
  b.setAttribute("aria-label", dark ? "Switch to light theme" : "Switch to dark theme");
  b.innerHTML = icon(dark ? "sun" : "moon");
}
$("themeBtn").addEventListener("click", () => {
  const next = curTheme() === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  try { localStorage.setItem("socrix-theme", next); } catch (e) { /* storage blocked: the theme still applies for this visit */ }
  paintThemeBtn();
});
darkQuery.addEventListener("change", paintThemeBtn);

/* ---------- mobile drawer with focus trap ---------- */
const side = $("sidebar"), scrim = $("scrim"), menuBtn = $("menuBtn");
const drawerOpen = () => side.classList.contains("open");
function openDrawer() {
  side.classList.add("open"); scrim.classList.add("open"); menuBtn.setAttribute("aria-expanded", "true");
  side.setAttribute("role", "dialog"); side.setAttribute("aria-modal", "true");
  (side.querySelector('[aria-current="page"]') || side.querySelector("a")).focus();
}
function closeDrawer(restore = true) {
  if (!drawerOpen()) return;
  side.classList.remove("open"); scrim.classList.remove("open"); menuBtn.setAttribute("aria-expanded", "false");
  side.removeAttribute("role"); side.removeAttribute("aria-modal");
  if (restore) menuBtn.focus();
}
menuBtn.addEventListener("click", () => (drawerOpen() ? closeDrawer() : openDrawer()));
scrim.addEventListener("click", () => closeDrawer());
side.addEventListener("click", (ev) => { if (ev.target.closest("#closeNav")) closeDrawer(); else if (ev.target.closest("a")) closeDrawer(false); });
side.addEventListener("keydown", (ev) => {
  if (!drawerOpen() || ev.key !== "Tab") return;
  const f = [...side.querySelectorAll("a[href], button")].filter((x) => x.offsetParent !== null);
  if (ev.shiftKey && document.activeElement === f[0]) { ev.preventDefault(); f[f.length - 1].focus(); }
  else if (!ev.shiftKey && document.activeElement === f[f.length - 1]) { ev.preventDefault(); f[0].focus(); }
});
matchMedia("(min-width: 768px)").addEventListener("change", (mq) => { if (mq.matches) closeDrawer(false); });

/* ---------- quick search (ARIA combobox) ---------- */
const qsIn = $("qsInput"), qsList = $("qsList");
let qsItems = [], qsIdx = -1, qsEnts = null;
async function qsLoad() { if (!qsEnts) { try { qsEnts = (await get("/api/overview")).entities; } catch (e) { qsEnts = []; } } }
function qsRender() {
  const v = qsIn.value.trim(), up = v.toUpperCase();
  qsItems = [];
  if (v) {
    if (ALERT_RE.test(v)) qsItems.push({ href: `#/case/${enc(up)}`, label: up, note: "Alert timeline" });
    else if (SCOPED_RE.test(v)) qsItems.push({ href: `#/case/${enc(v)}`, label: v, note: "Alert timeline" });
    (qsEnts || []).filter((e) => e.entity_id.includes(up) || e.sector.toUpperCase().includes(up)).slice(0, 8)
      .forEach((e) => qsItems.push({ href: `#/e/${enc(e.entity_id)}`, label: e.entity_id, note: `${e.sector} · SAI ${fmtIdx(e.sai)}` }));
  }
  qsIdx = qsItems.length ? 0 : -1;
  const open = !!v;
  qsList.hidden = !open; qsIn.setAttribute("aria-expanded", String(open));
  qsList.innerHTML = qsItems.length ? qsItems.map((it, k) => `<li role="option" id="qso${k}" aria-selected="${k === qsIdx}" data-k="${k}"><span class="id">${esc(it.label)}</span><span class="note">${esc(it.note)}</span></li>`).join("")
    : `<li class="empty" role="option" aria-selected="false" aria-disabled="true">No entity matches. Alert IDs look like PWR-03-2026-08-AL00011.</li>`;
  qsActive();
}
function qsActive() {
  qsList.querySelectorAll("li[data-k]").forEach((li) => li.setAttribute("aria-selected", String(Number(li.dataset.k) === qsIdx)));
  if (qsIdx >= 0) { qsIn.setAttribute("aria-activedescendant", `qso${qsIdx}`); const a = $(`qso${qsIdx}`); a && a.scrollIntoView({ block: "nearest" }); }
  else qsIn.removeAttribute("aria-activedescendant");
}
function qsClose() { qsList.hidden = true; qsIn.setAttribute("aria-expanded", "false"); qsIn.removeAttribute("aria-activedescendant"); }
function qsGo(k) { const it = qsItems[k]; if (!it) return; qsClose(); qsIn.value = ""; location.hash = it.href; }
qsIn.addEventListener("focus", qsLoad);
qsIn.addEventListener("input", async () => { await qsLoad(); qsRender(); });
qsIn.addEventListener("keydown", (ev) => {
  if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
    ev.preventDefault(); if (qsList.hidden) { qsRender(); return; }
    if (qsItems.length) { qsIdx = (qsIdx + (ev.key === "ArrowDown" ? 1 : -1) + qsItems.length) % qsItems.length; qsActive(); }
  } else if (ev.key === "Enter") {
    ev.preventDefault();
    if (qsIdx >= 0) qsGo(qsIdx); else if (qsIn.value.trim()) { qsClose(); location.hash = `#/case/${enc(qsIn.value.trim().toUpperCase())}`; qsIn.value = ""; }
  } else if (ev.key === "Escape") { if (!qsList.hidden) { ev.preventDefault(); qsClose(); } else qsIn.blur(); }
  else if (ev.key === "Tab") qsClose();
});
qsList.addEventListener("mousedown", (ev) => { const li = ev.target.closest("li[data-k]"); if (li) { ev.preventDefault(); qsGo(Number(li.dataset.k)); } });
qsIn.addEventListener("blur", () => setTimeout(qsClose, 100));
document.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape") { if (tip.btn) closeInfo(); else closeDrawer(); return; }
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement && document.activeElement.tagName);
  if ((ev.key === "/" && !typing && !ev.metaKey && !ev.ctrlKey) || ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k")) {
    ev.preventDefault(); closeDrawer(false); qsIn.focus(); qsIn.select();
  }
});

/* ---------- router: a new page starts at the top, Back and Forward return to the old position ---------- */
history.scrollRestoration = "manual";
const scrollPos = {};                 // history entry number -> scroll position, for this visit only
let entry = (history.state && history.state.n) || 0, entries = entry, first = true;
if (!history.state) history.replaceState({ n: entry }, "");
window.addEventListener("hashchange", () => {
  scrollPos[entry] = scrollY;
  const known = history.state && history.state.n != null;
  if (known) entry = history.state.n;
  else { entry = ++entries; history.replaceState({ n: entry }, ""); }
  route(known ? scrollPos[entry] || 0 : 0);
});
async function route(top = 0) {
  const { parts: p, q } = parseHash(), mine = ++run;
  closeDrawer(false);
  tableN = partN = chartN = 0; CHARTS = {};
  const slow = STATIC ? null : setTimeout(() => mine === run && skeleton(), 120);
  try {
    if (!CAT) { try { META = await get("/api/meta"); CAT = META.indicators; renderFooter(); } catch (e) { if (e.offline) throw e; CAT = {}; } }
    if (!p.length) await viewOverview(q);
    else if (p[0] === "e" && p[2] === "i") await viewIndicator(p[1], p[3], Number(p[4] || 0));
    else if (p[0] === "e") await viewEntity(p[1]);
    else if (p[0] === "entities") await viewEntities(q);
    else if (p[0] === "indicators") await viewIndicators();
    else if (p[0] === "review-packs") await viewReviewPacks(p[1]);
    else if (p[0] === "audit") await viewAudit();
    else if (p[0] === "case") await viewCase(p[1]);
    else if (p[0] === "validation") await viewValidation();
    else if (p[0] === "method") await viewMethod();
    else if (p[0] === "about") await viewAbout();
    else if (p[0] === "privacy") viewPrivacy();
    else await viewOverview(q);
  } catch (err) {
    if (mine === run) errorView(err);
  } finally {
    clearTimeout(slow);
  }
  if (mine !== run) return;                    // a newer page took over
  if (!first) { const h = $head.querySelector("h1"); h && h.focus({ preventScroll: true }); }
  window.scrollTo(0, top);
  first = false;
  document.documentElement.dataset.ready = location.hash || "#/";   // lets automated checks wait for a finished render
}
document.querySelector(".skip").addEventListener("click", (ev) => { ev.preventDefault(); $("main").focus(); $("main").scrollIntoView(); });
renderShell();
paintThemeBtn();
route();
