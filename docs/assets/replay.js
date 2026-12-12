/* Recorded-replay adapter for the cyber range dashboard.
 *
 * The dashboard (assets/app.js) is the unmodified client of the real program. On GitHub Pages there is
 * no Python server, so this file replaces the two things the dashboard talks to - the WebSocket stream
 * and the REST API - with a recording of a real session (replay/*.js, made with scripts/record_replay.py).
 * Clicking "Run" on a scenario plays the recorded stream of that scenario; operator controls and
 * human-decision buttons are disabled because nothing is executed here.
 * Timestamps are shifted to the viewer's clock so countdowns and times read naturally.
 */
(function () {
  "use strict";
  const realFetch = window.fetch.bind(window);
  const SEG = (window.REPLAY_SEGMENTS = window.REPLAY_SEGMENTS || {});
  let sock = null, current = null, timers = [], lastState = null, playStart = 0, playOffset = 0;

  function loadScript(src) {
    return new Promise((ok, fail) => {
      const s = document.createElement("script");
      s.src = src; s.onload = ok; s.onerror = () => fail(new Error("cannot load " + src));
      document.head.appendChild(s);
    });
  }
  async function segment(id) {
    if (!SEG[id]) {
      const meta = window.REPLAY_INDEX.segments.find((s) => s.id === id);
      await loadScript("replay/" + meta.file);
    }
    return SEG[id];
  }
  function shifted(obj, d) {
    const o = JSON.parse(JSON.stringify(obj));
    (function walk(x) {
      if (Array.isArray(x)) { x.forEach(walk); return; }
      if (x && typeof x === "object") {
        for (const k of Object.keys(x)) {
          if ((k === "ts" || k === "expires") && typeof x[k] === "number") x[k] += d;
          else if (x[k] && typeof x[k] === "object") walk(x[k]);
        }
      }
    })(o);
    return o;
  }
  function deliver(msg) {
    if (msg.kind === "state") lastState = msg.state;
    if (msg.kind === "hello") lastState = msg.state;
    if (sock && sock.onmessage) sock.onmessage({ data: JSON.stringify(msg) });
  }
  function stop() { timers.forEach(clearTimeout); timers = []; }
  function nowS() { return Date.now() / 1000; }

  /* Play a recorded segment from its start, then keep the plant "alive" by looping the last
   * seconds of telemetry and state (no events), which is what the program shows at rest. */
  async function play(id, asHello) {
    stop();
    const seg = await segment(id);
    current = seg;
    playStart = nowS();
    playOffset = playStart - seg.start;
    const init = shifted(seg.initial_state, playOffset);
    if (asHello) deliver({ kind: "hello", topology: window.REPLAY_INDEX.topology, state: init });
    else deliver({ kind: "state", state: init });
    for (const [t, m] of seg.messages) {
      timers.push(setTimeout(() => deliver(shifted(m, playOffset)), t * 1000));
    }
    const dur = seg.end - seg.start;
    timers.push(setTimeout(() => idle(seg, dur), dur * 1000 + 50));
    setBanner(id === "REST" ? null : id);
  }
  function idle(seg, dur) {
    const tailFrom = Math.max(0, dur - 4);
    const tail = seg.messages.filter(([t, m]) => t >= tailFrom && (m.kind === "telemetry" || m.kind === "state"));
    if (!tail.length) return;
    const loopStart = nowS();
    const off = loopStart - (seg.start + tailFrom);
    for (const [t, m] of tail) timers.push(setTimeout(() => deliver(shifted(m, off)), (t - tailFrom) * 1000));
    timers.push(setTimeout(() => idle(seg, dur), (dur - tailFrom) * 1000));
    setBanner(null);
  }

  /* ---------------------------------------------------------------- fake WebSocket */
  function FakeSocket() {
    sock = this;
    this.readyState = 1;
    setTimeout(async () => {
      await loadScript("replay/index.js");
      if (this.onopen) this.onopen({});
      play("REST", true);
    }, 0);
  }
  FakeSocket.prototype.send = function () {};
  FakeSocket.prototype.close = function () {};
  window.WebSocket = FakeSocket;

  /* ---------------------------------------------------------------- fake REST API */
  function json(obj) { return Promise.resolve(new Response(JSON.stringify(obj), { status: 200, headers: { "Content-Type": "application/json" } })); }
  async function waitIndex() { while (!window.REPLAY_INDEX) await new Promise((r) => setTimeout(r, 50)); }

  window.fetch = async function (url, opts) {
    const u = typeof url === "string" ? url : url.url;
    if (!u.startsWith("/api/")) return realFetch(url, opts);
    await waitIndex();
    const method = (opts && opts.method) || "GET";
    if (u === "/api/scenarios") return json(window.REPLAY_INDEX.scenarios);
    if (u.startsWith("/api/audit/verify")) {
      const a = (lastState && lastState.audit) || { valid: true, entries: 0, head: "" };
      return json({ valid: a.valid, entries: a.entries, head: a.head });
    }
    if (u.startsWith("/api/audit")) {
      if (!current) return json({ entries: [] });
      const tRec = current.start + (nowS() - playStart);
      const entries = current.audit.entries.filter((e) => e.ts <= tRec).map((e) => shifted(e, playOffset));
      return json({ verify: current.verify, entries });
    }
    const run = u.match(/^\/api\/scenarios\/([^/]+)\/run$/);
    if (run && method === "POST") { play(decodeURIComponent(run[1]), false); return json({ started: run[1] }); }
    if (u === "/api/demo/reset") { play("REST", false); return json({ ok: true }); }
    if (method === "POST") { toast("Recorded replay: operator controls and decisions are disabled here. Run the program locally to use them."); return json({ ok: true }); }
    return json({});
  };
  window.confirm = () => true;

  /* ---------------------------------------------------------------- small UI additions */
  function toast(text) {
    let t = document.getElementById("replay-toast");
    if (!t) { t = document.createElement("div"); t.id = "replay-toast"; document.body.appendChild(t); }
    t.textContent = text; t.classList.add("show");
    clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove("show"), 3500);
  }
  function setBanner(id) {
    const el = document.getElementById("replay-state");
    if (el) el.textContent = id ? `playing recorded scenario ${id}` : "plant at rest (recorded loop)";
  }
  document.addEventListener("DOMContentLoaded", () => {
    const ex = document.getElementById("btn-export");
    if (ex) ex.onclick = (e) => {
      e.preventDefault();
      if (!current) return;
      const blob = new Blob([JSON.stringify({ note: "Evidence entries from a recorded replay of the cyber range", segment: current.id, verify: current.verify, entries: current.audit.entries }, null, 1)], { type: "application/json" });
      const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = `evidence_${current.id}.json`; a.click();
    };
  });
})();
