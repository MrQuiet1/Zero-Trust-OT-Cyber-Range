/* AutoMation Zero Trust IT/OT Cyber Range - dashboard client (no external libraries). */
"use strict";

const S = { topo: null, state: null, zones: {}, hist: {}, seen: new Set(), anims: 0, ws: null, scenarios: [], memo: {} };
function memo(key, val, fn) { const s = JSON.stringify(val); if (S.memo[key] === s) return; S.memo[key] = s; fn(); }
const $ = (id) => document.getElementById(id);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const tm = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour12: false });
const NS = "http://www.w3.org/2000/svg";

const TELE = [
  ["PLC-BIW-01", "weld_current", "Weld current (BIW-01)", "kA", [8.5, 10.5]],
  ["PLC-BIW-01", "electrode_temp", "Electrode temperature", "°C", [120, 240]],
  ["PLC-BIW-02", "conveyor_speed", "Conveyor speed (BIW-02)", "mm/s", [380, 520]],
  ["PLC-PAINT-01", "booth_temp", "Paint booth temperature", "°C", [20, 26]],
  ["PLC-PAINT-01", "solvent_lel", "Solvent concentration", "%LEL", [0, 15]],
  ["PLC-ASSY-07", "torque", "Tightening torque (ASSY-07)", "Nm", [40, 50]],
  ["IIOT", "vib-r1-gearbox", "Robot R1 gearbox vibration (IIoT)", "mm/s", [0, 7]],
  ["PLC-BIW-01", "robot1_torque", "Robot R1 axis torque", "%", [40, 80]],
];

const CONDUIT_LINES = [
  ["C-1", "Z5-EXT", "Z3.5-RA"], ["C-2", "Z4-CORP", "Z3.5-RA"], ["C-3", "Z3.5-RA", "Z3-ENG"],
  ["C-4", "Z3-OPS", "Z3.5-DATA"], ["C-5", "Z3.5-DATA", "Z5-GCP-NET"], ["C-6", "Z4-CORP", "Z3.5-DATA"],
  ["C-7", "Z3.5-XFER", "Z3-ENG"], ["C-8", "Z3-OPS", "Z2-BIW"], ["C-9", "Z3-ENG", "Z1-BIW-01"],
  ["C-10", "Z2-BIW", "Z1-BIW-01"], ["C-11", "ZS-BIW", "Z1-BIW-01"], ["C-12", "Z3-FLEET", "ZW-AGV"],
  ["C-13", "ZI-IIOT", "Z3.5-DATA"], ["C-14", "Z2-ASSY", "ZM-OOB"], ["C-15", "Z3-SEC", "Z3.5-DATA"],
  ["C-16", "Z4-CORP", "Z5-GCP-IIOT"], ["C-17", "Z4-IP", "Z5-GCP-IP"], ["C-18", "Z5-EXT", "Z5-GCP-EDGE"],
  ["C-19", "Z4-CORP", "Z5-GCP-ML"], ["C-21", "Z3.5-XFER", "Z5-GCP-ML"],
];

/* ------------------------------------------------------------------ websocket */
function connect() {
  const ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws");
  S.ws = ws;
  ws.onopen = () => setPill("pill-conn", "live", "ok");
  ws.onclose = () => { setPill("pill-conn", "reconnecting…", "bad"); setTimeout(connect, 1500); };
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.kind === "hello") { S.topo = msg.topology; drawTopology(); applyState(msg.state); }
    else if (msg.kind === "event") onEvent(msg.event);
    else if (msg.kind === "telemetry") applyTelemetry(msg.data);
    else if (msg.kind === "state") applyState(msg.state);
  };
}

function setPill(id, text, cls) { const el = $(id); el.textContent = text; el.className = "pill" + (cls ? " " + cls : ""); }

async function post(url, body) {
  const r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
  if (!r.ok) { const t = await r.text(); alert(t); }
  return r.ok ? r.json() : null;
}

/* ------------------------------------------------------------------ topology */
function svg(tag, attrs, parent) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  if (parent) parent.appendChild(el);
  return el;
}

function slColor(sl) {
  if (!sl || sl === "none") return "#64748b";
  if (sl.includes("4")) return "#b91c1c";
  if (sl.includes("3")) return "#f97316";
  return "#eab308";
}

function drawTopology() {
  const g = $("topo");
  g.innerHTML = "";
  const bands = [
    ["Level 5 · Internet & Google Cloud (SL-eq)", 12, 98], ["Level 4 · Corporate IT & IP enclave", 112, 196],
    ["Level 3.5 · Industrial DMZ (no pass-through)", 226, 302], ["Level 3 · Site operations", 336, 412],
    ["Level 2 · Area supervisory", 436, 508], ["Levels 1-0 · Cells, AGVs, IIoT overlay", 530, 606],
    ["Safety zones (isolated, SL 4 on RDF)", 630, 700],
  ];
  bands.forEach(([label, y0, y1], i) => {
    svg("rect", { x: 4, y: y0 - 6, width: 1172, height: y1 - y0 + 8, rx: 8, fill: i % 2 ? "#0e1a33" : "#0c172d", stroke: "#1a2742" }, g);
    const t = svg("text", { x: 14, y: y0 + 4, "text-anchor": "start", fill: "#6f86b3", "font-size": 9.5, "font-weight": 600 }, g);
    t.textContent = label;
  });
  // IDMZ firewalls
  [["IDMZ firewall A · IT-facing · A-1…A-99", 213], ["IDMZ firewall B · OT-facing · B-1…B-99", 322]].forEach(([lbl, y]) => {
    svg("line", { x1: 12, y1: y, x2: 980, y2: y, stroke: "#ef4444", "stroke-width": 2, "stroke-dasharray": "6 4", opacity: 0.55 }, g);
    const r = svg("rect", { x: 980, y: y - 9, width: 192, height: 18, rx: 9, fill: "#3b0d0d", stroke: "#ef4444" }, g);
    const t = svg("text", { x: 1076, y: y + 4, "text-anchor": "middle", fill: "#fecaca", "font-size": 10 }, g);
    t.textContent = lbl;
  });
  S.zones = {};
  const layer = svg("g", {}, g);
  for (const z of S.topo.zones) S.zones[z.id] = z;
  // conduit lines
  const lines = svg("g", { opacity: 0.55 }, layer);
  for (const [id, a, b] of CONDUIT_LINES) {
    const A = center(a), B = center(b);
    if (!A || !B) continue;
    svg("line", { x1: A[0], y1: A[1], x2: B[0], y2: B[1], stroke: "#3b5b8f", "stroke-width": 1.2 }, lines);
    const t = svg("text", { x: (A[0] + B[0]) / 2 + 3, y: (A[1] + B[1]) / 2 - 2, fill: "#7fa3d9", "font-size": 9 }, lines);
    t.textContent = id;
  }
  for (const z of S.topo.zones) {
    const L = z.layout; if (!L || L.w === undefined) continue;
    const grp = svg("g", { id: "zone-" + z.id }, layer);
    const col = slColor(z.sl_t);
    svg("rect", { x: L.x, y: L.y, width: L.w, height: L.h, rx: 6, fill: col + "22", stroke: col, "stroke-width": 1.4, class: "zrect" }, grp);
    const t1 = svg("text", { x: L.x + 6, y: L.y + 15, fill: "#e2e8f0", "font-size": 11, "font-weight": 700 }, grp);
    t1.textContent = z.id;
    const t2 = svg("text", { x: L.x + L.w - 6, y: L.y + 15, fill: col, "font-size": 10, "text-anchor": "end", "font-weight": 700 }, grp);
    t2.textContent = z.sl_t;
    const t3 = svg("text", { x: L.x + 6, y: L.y + 29, fill: "#94a3b8", "font-size": 9.5 }, grp);
    t3.textContent = z.name.length > Math.floor(L.w / 5.6) ? z.name.slice(0, Math.floor(L.w / 5.6) - 1) + "…" : z.name;
    if (z.vector) {
      const t4 = svg("text", { x: L.x + 6, y: L.y + 43, fill: "#64748b", "font-size": 9, "font-family": "monospace" }, grp);
      t4.textContent = "{" + z.vector.join(",") + "}";
    }
    const title = svg("title", {}, grp);
    title.textContent = `${z.id} - ${z.name}\nLevel ${z.level} - SL-T ${z.sl_t}\n${z.contents}\n${z.subnets.join(", ")}`;
  }
  S.animLayer = svg("g", {}, g);
}

function center(zid) {
  const z = S.zones[zid];
  if (!z || !z.layout || z.layout.w === undefined) return null;
  return [z.layout.x + z.layout.w / 2, z.layout.y + z.layout.h / 2];
}

function animateFlow(d) {
  if (!S.animLayer || S.anims > 60) return;
  const A = center(d.src_zone), B = center(d.dst_zone);
  if (!A || !B || (A[0] === B[0] && A[1] === B[1])) return;
  const allow = d.action === "allow";
  const bg = !!d.bg;
  const col = allow ? "#22c55e" : "#ef4444";
  const c = svg("circle", { r: bg ? 2.6 : 5, fill: col, opacity: bg ? 0.55 : 1 }, S.animLayer);
  const trail = bg ? null : svg("line", { x1: A[0], y1: A[1], x2: A[0], y2: A[1], stroke: col, "stroke-width": 2, opacity: 0.7 }, S.animLayer);
  const stop = allow ? 1 : 0.55, dur = bg ? 1100 : 1300;
  const t0 = performance.now();
  S.anims++;
  function step(now) {
    const p = Math.min(1, (now - t0) / dur) * stop;
    const x = A[0] + (B[0] - A[0]) * p, y = A[1] + (B[1] - A[1]) * p;
    c.setAttribute("cx", x); c.setAttribute("cy", y);
    if (trail) { trail.setAttribute("x2", x); trail.setAttribute("y2", y); }
    if (p < stop) requestAnimationFrame(step);
    else {
      if (!allow && !bg) {
        const t = svg("text", { x: x + 6, y: y - 6, fill: "#fecaca", "font-size": 10, "font-weight": 700 }, S.animLayer);
        t.textContent = "✕ " + d.rule;
        const ring = svg("circle", { cx: x, cy: y, r: 9, fill: "none", stroke: "#ef4444", "stroke-width": 2 }, S.animLayer);
        setTimeout(() => { t.remove(); ring.remove(); }, 2600);
      }
      setTimeout(() => { c.remove(); if (trail) trail.remove(); S.anims--; }, bg ? 150 : 900);
    }
  }
  requestAnimationFrame(step);
}

function flashZone(zid) {
  const grp = $("zone-" + zid);
  if (!grp) return;
  const r = grp.querySelector("rect");
  const old = r.getAttribute("stroke");
  r.setAttribute("stroke", "#ff2d2d"); r.setAttribute("stroke-width", 3.2);
  setTimeout(() => { r.setAttribute("stroke", old); r.setAttribute("stroke-width", 1.4); }, 2200);
}

/* ------------------------------------------------------------------ events */
function onEvent(ev) {
  const d = ev.details || {};
  if (ev.type === "flow") {
    animateFlow(d);
    if (!d.bg) addFlowRow(ev);
  } else if (ev.type === "alert") {
    addAlertRow(ev);
    if (d.zone) flashZone(d.zone);
  } else if (ev.type === "soar") {
    addSoarRow(ev);
  } else if (ev.type === "scenario") {
    const log = $("scenario-log");
    const st = d.step || {};
    const div = document.createElement("div");
    div.className = "step " + (st.status || "running");
    div.innerHTML = `<div class="t">${esc(tm(ev.ts))} · ${esc(ev.title)}</div>` + (st.control ? `<div class="r">control: ${esc(st.control)} · technique: ${esc(st.technique)}</div>` : "");
    log.prepend(div);
    while (log.children.length > 200) log.lastChild.remove();
  }
}

function addRow(tbody, html, max) {
  const tr = document.createElement("tr");
  tr.className = "new";
  tr.innerHTML = html;
  tbody.prepend(tr);
  while (tbody.children.length > (max || 150)) tbody.lastChild.remove();
}

function addAlertRow(ev) {
  if (S.seen.has(ev.id)) return; S.seen.add(ev.id);
  const d = ev.details || {};
  addRow($("tb-alerts"), `<td class="mono">${tm(ev.ts)}</td><td><span class="sev ${esc(ev.severity)}">${esc(ev.severity)}</span></td>
    <td>${esc(ev.title)}</td><td class="mono">${esc(d.attck || "")}</td><td class="mono">${esc(d.zone || "")}</td>
    <td>${esc((d.src_name ? d.src_name + " → " : "") + (d.dst_name ? d.dst_name + ": " : "") + (d.detail || ""))}</td>`);
}

function addFlowRow(ev) {
  if (S.seen.has(ev.id)) return; S.seen.add(ev.id);
  const d = ev.details || {};
  addRow($("tb-flows"), `<td class="mono">${tm(ev.ts)}</td><td class="act ${esc(d.action)}">${esc(d.action.toUpperCase())}</td>
    <td>${esc(d.src_name)}<div class="hint mono">${esc(d.src)} · ${esc(d.src_zone)}</div></td>
    <td>${esc(d.dst_name)}<div class="hint mono">${esc(d.dst)} · ${esc(d.dst_zone)}</div></td>
    <td class="mono">${esc(d.app)} ${esc(d.proto)}/${esc(d.port)}</td><td class="mono">${esc(d.rule)}</td><td class="mono">${esc(d.conduit || "–")}</td>
    <td>${esc(d.enforcement)}: ${esc(d.reason)}</td>`);
}

function addSoarRow(ev) {
  if (S.seen.has(ev.id)) return; S.seen.add(ev.id);
  const d = ev.details || {};
  const st = d.status || "";
  const cls = st.includes("refused") ? "badc" : (st === "executed" ? "okc" : "");
  addRow($("tb-soar"), `<td class="mono">${tm(ev.ts)}</td><td class="mono">${esc(d.playbook)}</td><td><span class="tier ${esc((d.tier || "").charAt(0))}">${esc(d.tier)}</span></td>
    <td>${esc(d.action)}${d.note ? `<div class="hint">${esc(d.note)}</div>` : ""}</td><td>${esc(d.target)}</td><td class="${cls}">${esc(st)}</td>`);
}

/* ------------------------------------------------------------------ telemetry */
function applyTelemetry(t) {
  if (!t) return;
  const host = $("tele");
  if (!host.dataset.built) {
    host.innerHTML = TELE.map((x, i) => `<div class="tcard"><div class="lbl"><span>${esc(x[2])}</span><span>${esc(x[3])}</span></div>
      <div class="val" id="tv${i}">–</div><canvas id="tc${i}" width="150" height="30"></canvas></div>`).join("");
    host.dataset.built = "1";
  }
  TELE.forEach((x, i) => {
    let v = null, online = true;
    if (x[0] === "IIOT") v = t.iiot && t.iiot[x[1]] ? t.iiot[x[1]].value : null;
    else { const s = (t.scada || {})[x[0]]; if (s) { v = s[x[1]]; online = s.online !== false; } }
    const key = x[0] + x[1];
    const h = S.hist[key] || (S.hist[key] = []);
    if (v !== null && v !== undefined && online) { h.push(v); if (h.length > 120) h.shift(); }
    const el = $("tv" + i);
    if (!online) { el.textContent = "NO RESPONSE"; el.className = "val alarm"; }
    else if (v !== null && v !== undefined) {
      el.textContent = Number(v).toFixed(x[3] === "mm/s" && x[0] !== "IIOT" ? 0 : 2);
      el.className = "val" + (v < x[4][0] || v > x[4][1] ? " alarm" : "");
    }
    spark($("tc" + i), h, x[4]);
  });
  $("safety-row").innerHTML = (t.safety || []).map((s) => `<div class="sbadge ${s.state === "RUN" ? "" : "trip"}">
    <b>${esc(s.name)}</b> · ${esc(s.zone)}<br>${s.state === "RUN" ? "RUN — functions healthy" : "SAFE-STOP: " + esc(s.trip_reason)}</div>`).join("");
  drawAgv(t.agvs || []);
  const b = t.broker || {}, c = t.cloud || {};
  const q = Object.values(b.quarantine || {}).reduce((a, n) => a + n, 0);
  $("pipe").innerHTML = [
    ["Island mode", t.island_mode ? "ON (IT-facing conduits closed)" : "off"],
    ["Broker accepted (C-13)", b.accepted], ["Quarantined in IDMZ", q], ["Store-and-forward buffer", b.buffered],
    ["Rejected TLS clients", b.rejected_connections], ["Cloud curated (ds_curated)", c.curated],
    ["Cloud quarantine", c.quarantine], ["Batches verified (TM-11)", (c.verified_share ?? "–") + "%"],
  ].map(([k, v]) => `<div class="kv"><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join("");
}

function spark(cv, data, band) {
  if (!cv) return;
  const ctx = cv.getContext("2d"), w = cv.width, h = cv.height;
  ctx.clearRect(0, 0, w, h);
  if (data.length < 2) return;
  let lo = Math.min(...data, band[0]), hi = Math.max(...data, band[1]);
  if (hi - lo < 1e-6) hi = lo + 1;
  const y = (v) => h - 2 - ((v - lo) / (hi - lo)) * (h - 4);
  ctx.fillStyle = "rgba(34,197,94,0.10)";
  ctx.fillRect(0, y(band[1]), w, y(band[0]) - y(band[1]));
  ctx.strokeStyle = "#38bdf8"; ctx.lineWidth = 1.5; ctx.beginPath();
  data.forEach((v, i) => { const x = (i / (data.length - 1)) * w; i ? ctx.lineTo(x, y(v)) : ctx.moveTo(x, y(v)); });
  ctx.stroke();
}

function drawAgv(agvs) {
  const cv = $("agv"), ctx = cv.getContext("2d");
  const W = cv.width, H = cv.height;
  ctx.clearRect(0, 0, W, H);
  ctx.strokeStyle = "#1f3b63"; ctx.lineWidth = 10; ctx.beginPath();
  ctx.ellipse(W / 2, H / 2, W * 0.4, H * 0.333, 0, 0, Math.PI * 2); ctx.stroke();
  ctx.fillStyle = "#5d7096"; ctx.font = "10px Segoe UI";
  ctx.fillText("ZW-AGV · WPA3-Enterprise EAP-TLS · fleet manager only", 6, 12);
  for (const a of agvs) {
    const x = (a.x / 100) * W, y = (a.y / 60) * H;
    ctx.fillStyle = a.revoked ? "#ef4444" : (a.state === "driving" ? "#22c55e" : "#f59e0b");
    ctx.beginPath(); ctx.arc(x, y, 6, 0, Math.PI * 2); ctx.fill();
    ctx.fillStyle = "#cbd5e1"; ctx.fillText(a.id.replace("AGV-", ""), x + 7, y + 3);
  }
}

/* ------------------------------------------------------------------ state */
function applyState(st) {
  if (!st) return;
  S.state = st;
  $("pill-clock").textContent = new Date(st.ts * 1000).toLocaleTimeString([], { hour12: false });
  setPill("pill-island", "Island mode: " + (st.island_mode ? "ON" : "off"), st.island_mode ? "warn" : "");
  setPill("pill-threat", "Threat: " + st.zt.threat_level, st.zt.threat_level === "elevated" ? "warn" : "");
  const sum = st.compliance.summary || {};
  if (sum.total) setPill("pill-cm", `CM rules: ${sum.passed}/${sum.total} pass`, sum.passed === sum.total ? "ok" : "bad");
  setPill("pill-chain", `Evidence chain: ${st.audit.valid ? "valid" : "BROKEN"} · ${st.audit.entries} entries`, st.audit.valid ? "ok" : "bad");
  $("btn-island").textContent = st.island_mode ? "Reconnect after ARB checks" : "Declare island mode (PB-3)";
  $("ctl-cfw").value = st.firewalls.cells["CFW-BIW"].mode;
  $("ctl-threat").value = st.zt.threat_level;
  if (st.telemetry) applyTelemetry(st.telemetry);
  (st.alerts || []).forEach(addAlertRow);
  (st.flows || []).forEach(addFlowRow);
  (st.soar_events || []).forEach(addSoarRow);
  memo("scen", [st.scenario, st.scenarios, S.scenarios.length], () => renderScenarios(st));
  memo("tasks", (st.soar.tasks || []).map((t) => t.id), () => renderTasks(st.soar.tasks || []));
  renderZT(st.zt);
  memo("cm", [st.compliance.rules, st.compliance.kpis, st.compliance.kris, st.compliance.exceptions], () => renderCompliance(st.compliance));
  memo("fw", st.firewalls, () => renderFirewalls(st.firewalls));
  memo("ports", st.attachments, () => renderPorts(st.attachments || []));
}

async function loadScenarios() {
  S.scenarios = await (await fetch("/api/scenarios")).json();
  renderScenarios(S.state || { scenarios: {} });
}

function renderScenarios(st) {
  const list = $("scenario-list");
  if (!S.scenarios.length) return;
  const running = st.scenario;
  list.innerHTML = S.scenarios.map((s) => {
    const ss = (st.scenarios || {})[s.id];
    let status = "", cls = "";
    if (ss) {
      const held = ss.steps.filter((x) => x.status === "held").length;
      status = ss.status === "running" ? `running — step ${ss.steps.length}` : `${ss.status} (${held}/${ss.steps.length} held)`;
      cls = ss.status === "running" ? "running" : (ss.status.includes("all controls held") ? "held" : "fail");
    }
    return `<div class="scard ${s.legit ? "legit" : "attack"}"><div class="row1"><div><span class="sid">${esc(s.id)}</span><span class="name">${esc(s.name)}</span></div>
      <button class="btn run" data-run="${esc(s.id)}" ${running ? "disabled" : ""}>Run</button></div>
      <div class="meta">${esc(s.path)} · ${esc(s.attck)}</div><div class="meta">${esc(s.summary)}</div>
      ${status ? `<div class="st ${cls}">${esc(status)}</div>` : ""}</div>`;
  }).join("");
  list.querySelectorAll("[data-run]").forEach((b) => b.onclick = async () => {
    b.disabled = true;
    const lg = $("scenario-log");
    const hdr = document.createElement("div"); hdr.className = "hdr"; hdr.textContent = "▶ " + b.dataset.run + " started";
    lg.prepend(hdr);
    document.querySelector('[data-group="stream"] [data-tab="scenario"]').click();
    await post(`/api/scenarios/${b.dataset.run}/run`);
  });
}

function renderTasks(tasks) {
  const host = $("tasks");
  if (!tasks.length) { host.innerHTML = '<div class="empty">No open decisions</div>'; return; }
  host.innerHTML = tasks.slice().reverse().map((t) => `<div class="task"><div class="head"><span class="tier ${esc(t.tier.charAt(0))}">Tier ${esc(t.tier)}</span>
    <span class="mono">${esc(t.playbook)}</span><span class="mono">${esc(t.id)}</span><span>${esc(t.scenario || "")}</span></div>
    <div class="act">${esc(t.action)}</div><div class="note">target: ${esc(t.target)}${t.note ? " · " + esc(t.note) : ""}</div>
    <div class="btn-row">${t.options.map((o) => `<button class="btn ${o === "approve" ? "ok" : o === "reject" ? "no" : ""}" data-task="${esc(t.id)}" data-dec="${esc(o)}">${esc(o)}</button>`).join("")}</div></div>`).join("");
  host.querySelectorAll("[data-task]").forEach((b) => b.onclick = () => post(`/api/decisions/${b.dataset.task}`, { decision: b.dataset.dec, actor: "dashboard operator" }));
}

function renderZT(zt) {
  const now = Date.now() / 1000;
  const grants = (zt.grants || []).filter((g) => g.status === "active");
  const decs = (zt.decisions || []).slice(-6).reverse();
  let html = "";
  html += grants.length ? grants.map((g) => `<div class="grant"><b>${esc(g.id)}</b> · ${esc(g.user)} → ${esc(g.asset_name)} · ${esc(g.action)}<br>
     <span class="hint">${esc(g.work_order)} · session ${esc(g.session)} (recorded) · expires in ${Math.max(0, Math.round(g.expires - now))} s · B-7 + JIT-${esc(g.id)}</span></div>`).join("")
    : '<div class="empty">No active JIT grants — no standing privileged access (KRI-03 = 0)</div>';
  const locked = Object.entries(zt.locked_users || {});
  if (locked.length) html += `<div class="dec"><b class="deny">Locked identities</b><ul>${locked.map(([u, r]) => `<li class="f">${esc(u)}: ${esc(r)}</li>`).join("")}</ul></div>`;
  html += decs.map((d) => `<div class="dec"><div class="h"><span class="${d.decision === "PERMIT" ? "permit" : "deny"}">${esc(d.decision)}</span>
    <span class="mono">trust ${esc(d.trust_score)}</span></div><div>${esc(d.subject)} · ${esc(d.action)} · ${esc(d.asset_name)} ${d.work_order ? "· " + esc(d.work_order) : ""}</div>
    <ul>${d.checks.map((c) => `<li class="${c.ok ? "p" : "f"}">${c.ok ? "✓" : "✕"} ${esc(c.name)}${c.ok ? "" : " — " + esc(c.detail)}</li>`).join("")}</ul></div>`).join("");
  $("zt").innerHTML = html;
}

function renderCompliance(c) {
  $("cm-grid").innerHTML = (c.rules || []).map((r) => `<div class="cm ${r.status}"><div class="h"><span>${esc(r.id)}</span>
    <span class="${r.status === "pass" ? "okc" : "badc"}">${r.status.toUpperCase()}</span></div><div class="t">${esc(r.title)}</div>
    <div class="d">${esc(r.detail)}</div><div class="r">${esc(r.requirements)} · threshold ${esc(r.threshold)}</div></div>`).join("");
  $("tb-kpi").innerHTML = (c.kpis || []).map((k) => `<tr><td class="mono">${esc(k.id)}</td><td>${esc(k.name)}</td><td class="mono ${k.ok ? "okc" : "badc"}">${esc(k.value)}</td><td class="hint">target ${esc(k.target)}</td></tr>`).join("");
  $("tb-kri").innerHTML = (c.kris || []).map((k) => `<tr><td><span class="rag ${esc(k.rag)}"></span></td><td class="mono">${esc(k.id)}</td><td>${esc(k.name)}</td><td class="mono">${esc(k.value)}</td><td class="hint">${esc(k.note || "")}</td></tr>`).join("");
  $("tb-lx").innerHTML = (c.exceptions || []).map((x) => `<tr><td class="mono">${esc(x.id)}</td><td>${esc(x.asset)}</td><td>${esc(x.requirement)}</td><td>${esc(x.class)}</td>
    <td>${esc(x.inherent)}</td><td>${esc(x.residual)}</td><td>${esc(x.expires)}</td>
    <td class="${x.healthy ? "okc" : "badc"}">${x.healthy ? "all verified healthy" : "FAILING: " + esc(x.failed_controls.join("; "))}</td></tr>`).join("");
}

function renderFirewalls(f) {
  const rules = (fw) => `<h3>${esc(fw.label)}</h3><table class="grid"><thead><tr><th>Rule</th><th>Initiator → responder</th><th>Service</th><th>Action</th><th>Conduit</th><th>Hits</th></tr></thead><tbody>
    ${fw.rules.map((r) => `<tr><td class="mono">${esc(r.id)}${r.dynamic ? " (JIT)" : ""}</td><td>${esc(r.description)}</td><td class="mono">${esc(r.services.join(", "))}</td>
    <td class="act ${r.action}">${esc(r.action)}</td><td class="mono">${esc(r.conduit)}</td><td class="mono">${esc(r.hits)}</td></tr>`).join("")}</tbody></table>`;
  const cells = Object.values(f.cells).map((c) => `<div class="dec"><div class="h"><b>${esc(c.id)}</b><span class="${c.mode === "enforce" ? "permit" : "deny"}">${esc(c.mode.toUpperCase())}</span></div>
    <div class="hint">${esc(c.area)} → ${esc(c.cells.join(", "))} · allowed ${c.counters.allowed} · denied ${c.counters.denied} · would-deny ${c.counters.would_deny} · virtual-patch hits ${c.counters.vp_hits} · rate drops ${c.counters.rate_drops}</div>
    <ul>${c.policy.map((p) => `<li class="p">${esc(p.id)}: ${esc(p.description)}</li>`).join("")}
    ${c.dynamic.map((d) => `<li class="p">${esc(d.id)}: ${esc(d.src)} → ${esc(d.dst)} ${esc(d.functions.join(","))} for ${esc(d.work_order)}</li>`).join("")}
    ${c.virtual_patches.map((v) => `<li>${esc(v.id)}: ${esc(v.description)} · ${esc(v.attck)}</li>`).join("")}</ul></div>`).join("");
  $("fw-tables").innerHTML = `<div>${rules(f.A)}${rules(f.B)}</div><div><h3>Cell firewalls (deep-packet inspection of Modbus/TCP)</h3>${cells}</div>`;
}

function renderPorts(list) {
  $("tb-ports").innerHTML = list.map((a) => `<tr><td>${esc(a.label)}</td><td class="mono">${esc(a.ip)}</td><td class="mono">127.0.0.1:${esc(a.port)}</td>
    <td class="mono">python tools/modbus_probe.py --port ${esc(a.port)} --unit 1 --write-register 0 1950</td></tr>`).join("");
}

async function refreshAudit() {
  if (!$("pane-audit").classList.contains("active")) return;
  const a = await (await fetch("/api/audit?limit=80")).json();
  $("tb-audit").innerHTML = a.entries.slice().reverse().map((e) => `<tr><td class="mono">${e.seq}</td><td class="mono">${tm(e.ts)}</td><td>${esc(e.category)}</td>
    <td>${esc(e.action)}</td><td>${esc(e.actor)}</td><td>${esc(e.outcome)}</td><td class="mono">${esc(e.controls.join(","))}</td>
    <td class="mono">${esc(e.cm_rules.join(","))}</td><td class="mono">${esc(e.evidence_class)}</td><td class="mono" title="prev ${esc(e.prev_hash)}">${esc(e.hash.slice(0, 12))}…</td></tr>`).join("");
}

/* ------------------------------------------------------------------ wiring */
function wireTabs() {
  document.querySelectorAll(".tabs").forEach((tabs) => {
    const grp = tabs.parentElement;
    tabs.querySelectorAll(".tab").forEach((t) => t.onclick = () => {
      tabs.querySelectorAll(".tab").forEach((x) => x.classList.remove("active"));
      grp.querySelectorAll(":scope > .tabpane").forEach((p) => p.classList.remove("active"));
      t.classList.add("active");
      $("pane-" + t.dataset.tab).classList.add("active");
      if (t.dataset.tab === "audit") refreshAudit();
    });
  });
}

function wireControls() {
  $("ctl-cfw").onchange = (e) => post("/api/controls/cell-firewall-mode", { firewall: "CFW-BIW", mode: e.target.value, reference: "" });
  $("ctl-threat").onchange = (e) => post("/api/controls/threat-level", { level: e.target.value });
  $("btn-island").onclick = () => post("/api/controls/island-mode", { enabled: !(S.state && S.state.island_mode) });
  $("btn-baseline").onclick = () => post("/api/controls/baseline");
  $("btn-reset").onclick = async () => {
    if (!confirm("Rebuild the whole range (new PKI, fresh evidence log)?")) return;
    await post("/api/demo/reset");
    ["tb-alerts", "tb-flows", "tb-soar"].forEach((id) => $(id).innerHTML = "");
    $("scenario-log").innerHTML = ""; S.seen.clear(); S.hist = {};
  };
  $("btn-verify").onclick = async () => {
    const v = await (await fetch("/api/audit/verify")).json();
    $("verify-out").textContent = v.valid ? `chain valid: ${v.entries} entries, head ${v.head.slice(0, 16)}…` : `BROKEN at #${v.broken_at}: ${v.reason}`;
    $("verify-out").className = "mono " + (v.valid ? "okc" : "badc");
  };
}

wireTabs();
wireControls();
loadScenarios();
connect();
setInterval(refreshAudit, 3000);
