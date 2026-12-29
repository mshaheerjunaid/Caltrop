"use strict";
// Tiltyard. There is no animation library, only a small tween engine on
// requestAnimationFrame, a critically damped spring for numbers and rules,
// and path drawing by stroke offset. With reduced motion requested, every
// animation jumps to its end state.

const SVGNS = "http://www.w3.org/2000/svg";
const calm = matchMedia("(prefers-reduced-motion: reduce)");
const $ = (s, r = document) => r.querySelector(s);

// ---- the session token: read once from the launch URL's fragment --------
const TOKEN_KEY = "tiltyard-token";
function takeToken() {
  const h = location.hash.slice(1);
  if (!/^[0-9a-f]{64}$/.test(h)) return false;
  sessionStorage.setItem(TOKEN_KEY, h);
  history.replaceState(null, "", location.pathname + "#lists");
  return true;
}
takeToken();

async function api(path, body) {
  const opts = { headers: { "x-tiltyard-token": sessionStorage.getItem(TOKEN_KEY) || "" } };
  if (body !== undefined) {
    opts.method = "POST";
    if (typeof body === "string") {
      opts.headers["content-type"] = "text/plain";
      opts.body = body;
    } else {
      opts.headers["content-type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
  }
  const r = await fetch(path, opts);
  if (r.status === 401) throw new Error("This window's session token is missing or no longer valid. Start Tiltyard again and use the window it opens.");
  const type = r.headers.get("content-type") || "";
  const data = type.includes("json") ? await r.json() : await r.text();
  if (!r.ok) throw new Error((data && data.error) || "The engine refused the request.");
  return data;
}

// ---- small DOM helpers --------------------------------------------------
function el(tag, attrs = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === false || v == null) continue;
    if (k === "text") n.textContent = v;
    else if (k === "class") n.className = v;
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat()) if (k != null) n.append(k.nodeType ? k : document.createTextNode(k));
  return n;
}
function sv(tag, attrs = {}, parent) {
  const n = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "text") n.textContent = v;
    else n.setAttribute(k, v);
  }
  if (parent) parent.append(n);
  return n;
}
// What stands in for a run that cannot be shown: its file is too large to
// read here, or there is none yet.
const unread = (run, none) => (run && run.error ? `${run.file} is ${run.error}.` : none);
// A table that scrolls sideways inside its plate when the window is narrow.
function sheet(head, body) {
  return el("div", { class: "sheet" },
    el("table", {}, el("thead", {}, el("tr", {}, ...head.map((h) => el("th", { scope: "col", text: h })))), body));
}
const fmt = (n, digits = 0) =>
  Number(n).toLocaleString("en-GB", { minimumFractionDigits: digits, maximumFractionDigits: digits });
const msText = (micros) => (micros >= 10000 ? `${(micros / 1000).toFixed(0)} ms` : `${(micros / 1000).toFixed(1)} ms`);

// ---- motion ---------------------------------------------------------------
const ease = {
  out: (t) => 1 - Math.pow(1 - t, 4),
  inOut: (t) => (t < 0.5 ? 8 * t * t * t * t : 1 - Math.pow(-2 * t + 2, 4) / 2),
  lance: (t) => (t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2),
};
function tween(duration, step, curve = ease.out) {
  return new Promise((done) => {
    if (calm.matches || duration <= 0) {
      step(1);
      return done();
    }
    const t0 = performance.now();
    const frame = (now) => {
      // A frame's timestamp can precede t0 by part of a frame; clamp it.
      const t = Math.min(1, Math.max(0, (now - t0) / duration));
      step(curve(t));
      if (t < 1) requestAnimationFrame(frame);
      else done();
    };
    requestAnimationFrame(frame);
  });
}
const wait = (delay) => new Promise((r) => setTimeout(r, calm.matches ? 0 : delay));

// A critically damped spring, for numbers and the tab rule. It settles
// without overshoot, which suits an instrument.
function spring(from, to, onValue, stiffness = 170) {
  return new Promise((done) => {
    if (calm.matches) {
      onValue(to);
      return done();
    }
    const w = Math.sqrt(stiffness);
    let x = from - to;
    let v = 0;
    let last = performance.now();
    const frame = (now) => {
      const dt = Math.min(0.032, Math.max(0, (now - last) / 1000));
      last = now;
      const a = -stiffness * x - 2 * w * v;
      v += a * dt;
      x += v * dt;
      onValue(to + x);
      if (Math.abs(x) > 0.002 * Math.max(1, Math.abs(to)) || Math.abs(v) > 0.01) requestAnimationFrame(frame);
      else {
        onValue(to);
        done();
      }
    };
    requestAnimationFrame(frame);
  });
}

// ---- engine lamp and loader ------------------------------------------------
const engine = $("#engine");
function lamp(state, text, detail = "") {
  engine.className = `engine ${state}`;
  $(".engine-text", engine).textContent = text;
  engine.title = detail || text;
}
const READY = "Engine Ready";
let busyCount = 0;
function busy(on) {
  busyCount += on ? 1 : -1;
  $("#loader").classList.toggle("on", busyCount > 0);
}

// ---- tabs ----------------------------------------------------------------------
const views = ["lists", "break", "frontier", "results", "networks", "ledger", "primer"];
const onShow = {};
let ruleX = 0;
let ruleW = 40;
function moveRule(btn) {
  const rule = $(".tab-rule");
  const nav = $(".tabs").getBoundingClientRect();
  const b = btn.getBoundingClientRect();
  const x = b.left - nav.left + 12;
  const w = b.width - 24;
  const fromX = ruleX;
  const fromW = ruleW;
  ruleX = x;
  ruleW = w;
  spring(0, 1, (p) => {
    rule.style.transform = `translateX(${fromX + (x - fromX) * p}px)`;
    rule.style.width = `${fromW + (w - fromW) * p}px`;
  }, 220);
}
function show(name, focus = false) {
  if (!views.includes(name)) name = "lists";
  for (const v of views) {
    const tab = $(`#tab-${v}`);
    const panel = $(`#view-${v}`);
    const on = v === name;
    tab.setAttribute("aria-selected", String(on));
    tab.tabIndex = on ? 0 : -1;
    panel.hidden = !on;
    if (on) {
      moveRule(tab);
      if (focus) tab.focus();
    }
  }
  if (location.hash.slice(1) !== name) history.replaceState(null, "", `#${name}`);
  onShow[name]?.();
}
$(".tabs").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-view]");
  if (b) show(b.dataset.view);
});
$(".tabs").addEventListener("keydown", (e) => {
  const i = views.indexOf(location.hash.slice(1));
  const keys = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: views.length - 1 };
  if (e.key in keys) {
    e.preventDefault();
    show(views[(keys[e.key] + views.length) % views.length], true);
  }
});
// Both seals link to the lists. A new session address pasted into the same
// tab changes the fragment only, so its token is taken here.
addEventListener("hashchange", () => {
  if (takeToken()) location.reload();
  else show(location.hash.slice(1));
});
addEventListener("resize", () => {
  const cur = $(`#tab-${location.hash.slice(1)}`) || $("#tab-lists");
  moveRule(cur);
});

// ---- masthead -------------------------------------------------------------------
// The seal lands the way a caltrop does: it falls turning, strikes, rocks once
// on its spikes and settles point up. That needs a spring that overshoots,
// unlike the instrument spring above, so this one is underdamped on purpose.
function settle(onValue, { stiffness = 190, damping = 0.42, from = 1 } = {}) {
  return new Promise((done) => {
    if (calm.matches) {
      onValue(0);
      return done();
    }
    const w = Math.sqrt(stiffness);
    let x = from;
    let v = 0;
    let last = performance.now();
    const frame = (now) => {
      const dt = Math.min(0.032, Math.max(0, (now - last) / 1000));
      last = now;
      v += (-stiffness * x - 2 * damping * w * v) * dt;
      x += v * dt;
      onValue(x);
      if (Math.abs(x) > 0.0015 || Math.abs(v) > 0.01) requestAnimationFrame(frame);
      else {
        onValue(0);
        done();
      }
    };
    requestAnimationFrame(frame);
  });
}

const emblem = $("#seal");
const wordmark = $("#wordmark");
const masthead = $("#masthead");
const topBar = $("#bar");
let sealTilt = 0;
let sealDrop = 0;
let scrollTurn = 0;
function placeSeal() {
  emblem.style.transform =
    `translateY(${sealDrop.toFixed(2)}px) rotate(${(sealTilt + scrollTurn).toFixed(2)}deg)`;
}

(function landSeal() {
  // The letters are split for the entrance; the link's label carries the name.
  wordmark.setAttribute("aria-hidden", "true");
  const letters = [...wordmark.textContent].map((c) => el("span", { class: "ch", text: c }));
  wordmark.replaceChildren(...letters);
  if (calm.matches) return;
  emblem.style.opacity = "0";
  for (const ch of letters) ch.style.opacity = "0";
  requestAnimationFrame(async () => {
    // A short fall with a quarter turn, eased in like something dropped.
    await tween(360, (p) => {
      emblem.style.opacity = String(Math.min(1, p * 2.4));
      sealDrop = -34 * (1 - p);
      sealTilt = -96 * (1 - p);
      placeSeal();
    }, (t) => t * t);
    // The strike: what is left of the spin rings out as a damped rock.
    settle((x) => {
      sealTilt = 14 * x;
      sealDrop = -3 * Math.abs(x);
      placeSeal();
    });
    // The name follows the seal down, one letter after another.
    letters.forEach((ch, i) => {
      setTimeout(() => {
        tween(520, (p) => {
          ch.style.opacity = String(p);
          ch.style.transform = `translateY(${(1 - p) * 9}px)`;
        });
      }, 140 + i * 46);
    });
  });
})();

// Scrolling turns the seal a little, as if the page were rolling it, and once
// the masthead has gone the small seal in the bar takes over.
(function followScroll() {
  let queued = false;
  const update = () => {
    queued = false;
    const h = masthead.offsetHeight || 1;
    const p = Math.min(1, Math.max(0, scrollY / h));
    scrollTurn = calm.matches ? 0 : 60 * p;
    masthead.style.opacity = String(1 - 0.85 * p);
    placeSeal();
  };
  addEventListener("scroll", () => {
    if (!queued) {
      queued = true;
      requestAnimationFrame(update);
    }
  }, { passive: true });
  new IntersectionObserver(([e]) => topBar.classList.toggle("stuck", !e.isIntersecting), {
    rootMargin: "-8px 0px 0px 0px",
  }).observe(masthead);
})();

// ---- shared registry ----------------------------------------------------------
let REG = null;
const FAMILY_TITLE = {
  LAT: "Module lattices", COD: "Codes", HSH: "Hashes", ECC: "Elliptic curves",
  LWE: "Plain LWE", MVQ: "Multivariate", ISO: "Isogenies", AES: "AES",
};
const tierById = (id) => REG.tiers.find((t) => t.id === id);

// =================================================================================
// The lists
// =================================================================================
let chosen = "3";
let running = false;

function buildTierPick() {
  const pick = $("#tier-pick");
  pick.replaceChildren();
  for (const t of REG.tiers) {
    const b = el("button", {
      class: "tier-chip", role: "radio", "aria-checked": String(t.id === chosen),
      tabindex: t.id === chosen ? "0" : "-1", "data-tier": t.id, "aria-label": `Tier ${t.id}`, text: t.id,
    });
    pick.append(b);
  }
  pick.onclick = (e) => {
    const b = e.target.closest("[data-tier]");
    if (b) choose(b.dataset.tier);
  };
  pick.onkeydown = (e) => {
    const ids = REG.tiers.map((t) => t.id);
    const i = ids.indexOf(chosen);
    const d = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    if (d) {
      e.preventDefault();
      choose(ids[(i + d + ids.length) % ids.length]);
      $(`[data-tier="${chosen}"]`, pick).focus();
    }
  };
  describeTier();
}
function choose(id) {
  chosen = id;
  for (const b of $("#tier-pick").children) {
    const on = b.dataset.tier === id;
    b.setAttribute("aria-checked", String(on));
    b.tabIndex = on ? 0 : -1;
  }
  describeTier();
  if (!running) drawIdle();
}
// Builds "A, B and C" as nodes, keeping each algorithm name on one line.
function nameList(names) {
  const out = [];
  names.forEach((n, i) => {
    if (i) out.push(i === names.length - 1 ? " and " : ", ");
    out.push(el("span", { class: "nb", text: n }));
  });
  return out;
}
// ML-DSA and SLH-DSA are read letter by letter, SQIsign as a word.
const article = (name) => (/^(ML|SLH)-/.test(name) ? "an " : "a ");
function describeTier() {
  const t = tierById(chosen);
  const proof = [];
  if (t.leaf) proof.push([article(t.leaf), el("span", { class: "nb", text: t.leaf }), " signature"]);
  if (t.static.length) proof.push(["static ", ...nameList(t.static), " keys"]);
  const proofNodes = proof.flatMap((p, i) => (i ? [" and ", ...p] : p));
  const binding = t.landmark.length
    ? [`a landmark ${t.landmark.length > 1 ? "co-signed" : "signed"} by `, ...nameList(t.landmark)]
    : [article(t.chain), el("span", { class: "nb", text: t.chain }), " certificate chain"];
  $("#tier-note").replaceChildren(
    `Tier ${t.id} agrees keys with `, ...nameList(t.ephemeral),
    ", proves the server with ", ...proofNodes, ", and binds it with ", ...binding, ".");
}

$("#rtt").addEventListener("input", (e) => {
  $("#rtt-out").textContent = `${e.target.value} ms`;
});

const GATE_L = 150;
const GATE_R = 850;

function arenaFrame() {
  const svg = $("#arena");
  svg.replaceChildren(sv("title", { id: "arena-title", text: "Handshake flights between client and server" }));
  const frame = sv("g", {}, svg);
  for (const [x, name, sub] of [[GATE_L, "Client", "your machine"], [GATE_R, "Server", "caltrop.test"]]) {
    sv("path", { class: "banner", d: `M${x - 52} 22H${x + 52}V62L${x} 76L${x - 52} 62Z` }, frame);
    sv("text", { class: "gate-name", x, y: 51, "text-anchor": "middle", text: name }, frame);
    sv("text", { class: "gate-sub", x, y: 96, "text-anchor": "middle", text: sub }, frame);
    sv("line", { class: "post", x1: x, y1: 108, x2: x, y2: 112 }, frame);
    sv("line", { class: "post-dash", x1: x, y1: 112, x2: x, y2: 508 }, frame);
  }
  // The tilt: the barrier down the middle of the lists, here the network. Its
  // mask leaves a gap wherever a flight's label crosses it.
  const gaps = sv("mask", { id: "tilt-gaps", maskUnits: "userSpaceOnUse", x: 490, y: 100, width: 20, height: 412 }, frame);
  sv("rect", { class: "keep", x: 490, y: 100, width: 20, height: 412 }, gaps);
  const tilt = sv("g", { mask: "url(#tilt-gaps)" }, frame);
  sv("line", { class: "tilt", x1: 500, y1: 104, x2: 500, y2: 508 }, tilt);
  for (let y = 120; y <= 500; y += 38) sv("rect", { class: "tilt-post", x: 497, y, width: 6, height: 2 }, tilt);
  sv("text", { class: "tilt-label", x: 500, y: 96, "text-anchor": "middle", text: "the path" }, frame);
  return svg;
}
function drawIdle() {
  const svg = arenaFrame();
  sv("text", {
    class: "idle", x: 500, y: 300, "text-anchor": "middle",
    text: `Tier ${chosen} is at the gates. Run the handshake to send its first flight.`,
  }, svg);
  buildLadder(tierById(chosen), true);
  $("#transcript").textContent = "";
}

const RUNGS = [
  ["eph", "Ephemeral exchange", "combiner over every key share"],
  ["hs", "Handshake keys", "protect the certificate and the proof"],
  ["stat", "Static exchange", "the client encapsulates to the server"],
  ["app", "Application keys", "both directions installed"],
  ["confirm", "Server confirmed", "Finished verified by the client"],
];
function buildLadder(t, reset) {
  const ol = $("#ladder");
  if (reset) ol.replaceChildren();
  const kem = t.static.length > 0;
  for (const [id, name, sub] of RUNGS) {
    let li = $(`[data-rung="${id}"]`, ol);
    if (!li) {
      li = el("li", { class: "rung", "data-rung": id }, name, el("small", { text: sub }));
      ol.append(li);
    }
    li.classList.toggle("skip", id === "stat" && !kem);
    if (id === "stat" && !kem) $("small", li).textContent = "not used: this tier signs instead";
  }
}
function lightRung(id) {
  const r = $(`[data-rung="${id}"]`);
  if (r && !r.classList.contains("lit")) r.classList.add("lit");
}

const LEVELS = { initial: "in Initial packets", handshake: "under handshake keys", application: "under application keys" };
// How a flight is protected. The server's first one changes keys midway.
function protection(sent) {
  return [...new Set(sent.map((m) => LEVELS[m.level]))].join(", then ");
}

async function runHandshake() {
  if (running) return;
  running = true;
  const btn = $("#run");
  btn.disabled = true;
  btn.textContent = "Running";
  busy(true);
  lamp("busy", `Running Tier ${chosen}`);
  let trace;
  try {
    trace = await api("/api/handshake", { tier: chosen });
    lamp("live", READY);
  } catch (e) {
    lamp("down", e.message);
    running = false;
    btn.disabled = false;
    btn.textContent = "Run handshake";
    busy(false);
    return;
  }
  busy(false);
  try {
    await animateTrace(trace);
  } finally {
    running = false;
    btn.disabled = false;
    btn.textContent = "Run again";
  }
}
$("#run").addEventListener("click", runHandshake);

async function animateTrace(trace) {
  const t = tierById(trace.tier);
  const svg = arenaFrame();
  buildLadder(t, true);
  $("#transcript").textContent = "";
  const rtt = Number($("#rtt").value);
  const travel = 34 + Math.min(rtt, 300) * 0.16;
  const steps = trace.steps;

  // Lay out every step first, so the whole run fits the arena.
  let y = 120;
  const plan = [];
  for (const s of steps) {
    const think = 8 + Math.min(52, Math.log10(1 + s.micros) * 9);
    const p = { s, thinkY: y, think, flightY: y + think };
    y += think;
    if (s.sent.length) {
      p.toY = y + travel;
      y = p.toY + 26;
    }
    plan.push(p);
  }
  const scale = Math.min(1, 380 / (y - 120));
  const Y = (v) => 120 + (v - 120) * scale;

  for (const p of plan) {
    const fromX = p.s.side === "client" ? GATE_L : GATE_R;
    const toX = p.s.side === "client" ? GATE_R : GATE_L;
    // Computing time on the sender's post.
    const bar = sv("rect", { class: "think", x: fromX - 4, y: Y(p.thinkY), width: 8, height: 0 }, svg);
    const label = sv("text", {
      class: "think-label", x: fromX + (p.s.side === "client" ? -14 : 14), y: Y(p.thinkY) + 12,
      "text-anchor": p.s.side === "client" ? "end" : "start", opacity: 0, text: msText(p.s.micros),
    }, svg);
    await tween(240 + Math.min(600, p.s.micros / 60), (k) => {
      bar.setAttribute("height", String(p.think * scale * k));
      label.setAttribute("opacity", String(k));
    });
    for (const key of p.s.keys) {
      if (key === "handshake keys") { lightRung("eph"); await wait(120); lightRung("hs"); }
      if (key === "application keys") lightRung("app");
      if (key === "complete" && p.s.side === "client") lightRung("confirm");
    }
    if (!p.s.sent.length) continue;
    if (p.s.sent.some((m) => m.name === "KemEncapsulation")) lightRung("stat");

    const level = p.s.sent[p.s.sent.length - 1].level;
    const g = sv("g", { class: `flight level-${level}` }, svg);
    const y0 = Y(p.flightY);
    const y1 = Y(p.toY);
    const track = sv("path", { class: "track", d: `M${fromX} ${y0}L${toX} ${y1}`, "marker-end": "url(#tip)" }, g);
    const len = track.getTotalLength();
    track.setAttribute("stroke-dasharray", String(len));
    track.setAttribute("stroke-dashoffset", String(len));
    const total = p.s.sent.reduce((a, m) => a + m.total, 0);
    const crypto = p.s.sent.reduce((a, m) => a + m.crypto, 0);
    const midX = (fromX + toX) / 2;
    const midY = (y0 + y1) / 2;
    const names = sv("text", {
      x: midX, "text-anchor": "middle", opacity: 0, text: p.s.sent.map((m) => m.name).join(", "),
    }, g);
    // A long list of names rises with the slope, clear of the track.
    const rise = (names.getComputedTextLength() / 2) * Math.abs((y1 - y0) / (toX - fromX));
    const above = midY - Math.max(12, 8 + rise);
    const below = midY + 22;
    names.setAttribute("y", String(above));
    const bytes = sv("text", { class: "bytes", x: midX, y: below, "text-anchor": "middle", text: "" }, g);
    for (const base of [above, below]) {
      sv("rect", { class: "gap", x: 490, y: base - 13, width: 20, height: 18 }, $("#tilt-gaps"));
    }
    const lvl = sv("text", {
      class: "level", x: toX + (toX > fromX ? -10 : 10), y: y1 + 18, "text-anchor": toX > fromX ? "end" : "start",
      opacity: 0, text: protection(p.s.sent),
    }, g);
    const tip = sv("circle", { class: "lance", r: 3.6, cx: fromX, cy: y0 }, g);
    await tween(620 + rtt * 2.2, (k) => {
      track.setAttribute("stroke-dashoffset", String(len * (1 - k)));
      const pt = track.getPointAtLength(len * k);
      tip.setAttribute("cx", String(pt.x));
      tip.setAttribute("cy", String(pt.y));
      names.setAttribute("opacity", String(Math.min(1, k * 2.4)));
      bytes.textContent = `${fmt(total * k)} bytes`;
      lvl.setAttribute("opacity", String(Math.max(0, k * 2 - 1)));
    }, ease.lance);
    bytes.textContent = `${fmt(total)} bytes, ${crypto ? `${fmt(crypto)} of them cryptographic` : "a single MAC"}`;
    tip.remove();
  }
  if (!t.static.length) lightRung("confirm");
  $("#transcript").textContent = trace.agree
    ? `Both sides agree on every secret and on the transcript, which begins ${trace.transcript}.`
    : "The two sides disagree, which should never happen between honest parties.";
  renderTally(trace);
}

function renderTally(trace) {
  const tally = $("#tally");
  tally.replaceChildren();
  const sum = (side) => trace.steps.filter((s) => s.side === side).flatMap((s) => s.sent).reduce((a, m) => a + m.total, 0);
  const time = (side) => trace.steps.filter((s) => s.side === side).reduce((a, s) => a + s.micros, 0);
  const flights = trace.steps.filter((s) => s.sent.length);
  const cells = [
    [sum("client"), "bytes sent by the client", true],
    [sum("server"), "bytes sent by the server", true],
    [time("client") / 1000, "milliseconds of client computing", false],
    [time("server") / 1000, "milliseconds of server computing", false],
  ];
  for (const [v, what, whole] of cells) {
    const big = el("span", { class: "big", text: "0" });
    tally.append(el("div", {}, big, el("span", { class: "what", text: what })));
    spring(0, v, (x) => { big.textContent = whole ? fmt(x) : x.toFixed(1); }, 90);
  }
  const bars = el("div", { class: "bars" });
  const max = Math.max(...flights.map((s) => s.sent.reduce((a, m) => a + m.total, 0)));
  flights.forEach((s, i) => {
    const total = s.sent.reduce((a, m) => a + m.total, 0);
    const crypto = s.sent.reduce((a, m) => a + m.crypto, 0);
    const frame = el("span", { class: "bar-frame" });
    const fill = el("span", { class: "bar-fill" });
    const row = el("div", { class: "bar-row" },
      el("span", { text: `Flight ${i + 1}, ${s.side === "client" ? "client" : "server"}` }),
      el("span", { class: "bar-track" }, frame, fill),
      el("span", { class: "n", text: `${fmt(crypto)} of ${fmt(total)} B` }));
    bars.append(row);
    const fw = (total / max) * 100;
    const cw = (crypto / max) * 100;
    tween(900 + i * 140, (k) => {
      frame.style.width = `${fw * k}%`;
      fill.style.width = `${cw * k}%`;
    });
  });
  bars.append(el("p", { class: "gloss", text: "Gold is keys, ciphertexts, signatures and proofs; grey is framing, nonces and MACs." }));
  tally.append(bars);
}

// =================================================================================
// Break lab
// =================================================================================
const broken = new Set();
let drillRun = 0;

function shieldSvg(tag) {
  const s = sv("svg", { viewBox: "0 0 64 72", "aria-hidden": "true" });
  sv("use", { href: "#shield", class: "ground" }, s);
  sv("use", { href: "#shield", class: "charge", fill: `url(#pat-${tag})` }, s);
  sv("use", { href: "#shield", class: "rim" }, s);
  // A crack that runs from the chief to the base, drawn when the family falls.
  sv("path", { class: "crack", d: "M24 6L30 20L25 29L35 41L29 52L34 66" }, s);
  return s;
}
function buildArmoury() {
  const a = $("#armoury");
  a.replaceChildren();
  for (const f of REG.families) {
    const b = el("button", { class: "arm", "aria-pressed": "false", "data-tag": f.tag, title: f.schemes.join(", ") },
      shieldSvg(f.tag),
      el("span", { class: "tag", text: FAMILY_TITLE[f.tag] }),
      el("span", { class: "schemes" }, ...unbroken(f.schemes.join(", "))));
    a.append(b);
  }
  a.onclick = (e) => {
    const b = e.target.closest(".arm");
    if (!b) return;
    const tag = b.dataset.tag;
    if (broken.has(tag)) broken.delete(tag);
    else broken.add(tag);
    syncArmoury();
  };
  buildBoard();
  syncArmoury();
}
document.querySelector(".presets").addEventListener("click", (e) => {
  const b = e.target.closest("[data-preset]");
  if (!b) return;
  broken.clear();
  for (const t of b.dataset.preset.split(" ").filter(Boolean)) broken.add(t);
  syncArmoury();
});

const CHECK = "M2 6.5L5 9.5L10 3";
const CROSS = "M3 3L9 9M9 3L3 9";
function medal() {
  const m = el("span", { class: "medal" });
  for (const [cls, d] of [["holds", CHECK], ["falls", CROSS]]) {
    const i = el("i", { class: cls });
    const s = sv("svg", { viewBox: "0 0 12 12" });
    sv("path", { d }, s);
    i.append(s);
    m.append(i);
  }
  return m;
}
function buildBoard() {
  const tb = $("#board tbody");
  tb.replaceChildren();
  for (const t of REG.tiers) {
    const tr = el("tr", { "data-tier": t.id }, el("td", { class: "tier", text: t.id }));
    for (const k of ["authentication", "activeSecrecy", "laterSecrecy"]) {
      tr.append(el("td", {}, el("span", { class: "verdict", "data-k": k }, medal(), el("span", { class: "word", text: "holds" }))));
    }
    tr.append(el("td", { class: "drill-cell", text: "Not run" }));
    tb.append(tr);
  }
}
async function syncArmoury() {
  drillRun += 1;
  for (const b of $("#armoury").children) b.setAttribute("aria-pressed", String(broken.has(b.dataset.tag)));
  let res;
  try {
    res = await api("/api/expect", { broken: [...broken] });
  } catch (e) {
    lamp("down", e.message);
    return;
  }
  const implied = new Set(res.implied);
  for (const b of $("#armoury").children) b.classList.toggle("implied", implied.has(b.dataset.tag));
  $("#fallen").textContent = implied.size
    ? "Plain LWE falling takes module lattices with it, so they count as broken too."
    : broken.size
      ? `${broken.size} ${broken.size === 1 ? "family is" : "families are"} broken.`
      : "Every family is standing.";
  let row = 0;
  for (const t of res.tiers) {
    const tr = $(`#board tr[data-tier="${t.id}"]`);
    const delay = row++ * 45;
    for (const k of ["authentication", "activeSecrecy", "laterSecrecy"]) {
      const v = $(`.verdict[data-k="${k}"]`, tr);
      const fall = !t[k];
      if (v.classList.contains("fall") !== fall) {
        setTimeout(() => {
          v.classList.toggle("fall", fall);
          $(".word", v).textContent = fall ? "falls" : "holds";
        }, calm.matches ? 0 : delay);
      }
    }
    const cell = $(".drill-cell", tr);
    cell.className = "drill-cell";
    cell.textContent = "Not run";
  }
  $("#drill-note").textContent = "Not run for this scenario yet.";
}

async function runDrills() {
  const ticket = ++drillRun;
  const btn = $("#drill");
  btn.disabled = true;
  busy(true);
  let agreed = 0;
  let millis = 0;
  for (const t of REG.tiers) {
    if (ticket !== drillRun) break;
    const cell = $(`#board tr[data-tier="${t.id}"] .drill-cell`);
    cell.className = "drill-cell";
    cell.textContent = "Attacking with the broken families' keys";
    lamp("busy", `Drilling Tier ${t.id}`);
    let r;
    try {
      r = await api("/api/drill", { tier: t.id, broken: [...broken] });
    } catch (e) {
      cell.textContent = e.message;
      continue;
    }
    if (ticket !== drillRun) break;
    millis += r.millis;
    agreed += r.agrees ? 1 : 0;
    cell.className = `drill-cell ${r.agrees ? "agree" : "disagree"}`;
    const head = r.agrees ? "Agrees with the analysis." : "Disagrees with the analysis.";
    const imp = r.impersonated ? "the attacker passed as the server" : "every impersonation was refused";
    const rec = r.recording.succeeded ? "the recorded traffic was decrypted" : "the recorded traffic stayed secret";
    const list = el("ul", {}, ...r.routes.concat([r.recording]).map((a) =>
      el("li", { text: `${a.route}: ${a.attempted ? a.detail : `not possible, ${a.detail}`}.` })));
    cell.replaceChildren(
      el("span", { text: `${head} In the drill ${imp} and ${rec}.` }),
      el("details", {}, el("summary", { text: "What the attacker tried" }), list));
  }
  if (ticket === drillRun) {
    $("#drill-note").textContent =
      `${agreed} of ${REG.tiers.length} tiers agree, after ${(millis / 1000).toFixed(1)} s of real attacks on the engine.`;
  }
  lamp("live", READY);
  busy(false);
  btn.disabled = false;
}
$("#drill").addEventListener("click", runDrills);

// =================================================================================
// Frontier
// =================================================================================
let frontierDrawn = false;
async function drawFrontier() {
  if (frontierDrawn || !REG) return;
  frontierDrawn = true;
  const svg = $("#frontier");
  svg.replaceChildren(sv("title", { id: "frontier-title", text: "Handshake bytes against scenarios survived, per tier" }));
  const L = 74, R = 860, T = 28, B = 404;
  const pts = REG.tiers.map((t) => ({
    t, x: t.raw.clientFirst + t.raw.serverFirst + t.raw.clientLater,
    all: t.coverage.allHold, rec: t.coverage.recorded, n: t.coverage.scenarios,
  }));
  const xmax = Math.ceil((Math.max(...pts.map((p) => p.x)) * 1.08) / 5000) * 5000;
  const X = (v) => L + (v / xmax) * (R - L);
  const Yv = (v) => B - (v / 29) * (B - T);
  for (let v = 0; v <= 29; v += 5) {
    sv("line", { class: "grid", x1: L, x2: R, y1: Yv(v), y2: Yv(v) }, svg);
    sv("text", { class: "tick", x: L - 10, y: Yv(v) + 4, "text-anchor": "end", text: String(v) }, svg);
  }
  for (let v = 0; v <= xmax; v += 10000) {
    sv("text", { class: "tick", x: X(v), y: B + 20, "text-anchor": "middle", text: v === 0 ? "0" : `${v / 1000}k` }, svg);
  }
  sv("line", { class: "axis", x1: L, x2: R, y1: B, y2: B }, svg);
  sv("line", { class: "axis", x1: L, x2: L, y1: T, y2: B }, svg);
  sv("text", { class: "axis-title", x: (L + R) / 2, y: B + 46, "text-anchor": "middle", text: "Cryptographic bytes per handshake, both directions" }, svg);
  sv("text", { class: "axis-title", x: 18, y: (T + B) / 2, "text-anchor": "middle", transform: `rotate(-90 18 ${(T + B) / 2})`, text: "Scenarios survived, of 29" }, svg);

  // The frontier: walk the tiers by cost and keep each one that beats every
  // cheaper tier on coverage.
  const sorted = [...pts].sort((a, b) => a.x - b.x);
  const hull = [];
  let best = -1;
  for (const p of sorted) if (p.all > best) { hull.push(p); best = p.all; }
  const hullPath = sv("path", { class: "hull", d: hull.map((p, i) => `${i ? "L" : "M"}${X(p.x)} ${Yv(p.all)}`).join("") }, svg);
  const hl = hullPath.getTotalLength();
  hullPath.setAttribute("stroke-dasharray", String(hl));
  hullPath.setAttribute("stroke-dashoffset", String(hl));

  // Every dot's final position, so labels can step around them.
  const dots = pts.flatMap((p) => [[X(p.x), Yv(p.all)], [X(p.x), Yv(p.rec)]]);
  const taken = [];
  const clear = (x, y) => dots.every(([dx, dy]) => Math.hypot(dx - x, dy - y) > 15)
    && taken.every(([tx, ty]) => Math.abs(tx - x) > 22 || Math.abs(ty - y) > 16);
  const groups = pts.map((p, i) => {
    const g = sv("g", { class: "pt", tabindex: "0", role: "img",
      "aria-label": `Tier ${p.t.id}: ${fmt(p.x)} bytes, every guarantee in ${p.all} of ${p.n} scenarios, recorded traffic safe in ${p.rec}` }, svg);
    const stem = sv("line", { class: "stem", x1: X(p.x), x2: X(p.x), y1: B, y2: B }, g);
    const rec = sv("circle", { class: "dot-rec", r: 7, cx: X(p.x), cy: B }, g);
    const all = sv("circle", { class: "dot-all", r: 6, cx: X(p.x), cy: B }, g);
    // Try above, then beside and a little below, and take the first free spot.
    const cx = X(p.x);
    const cy = Yv(p.all);
    const spots = [[cx, cy - 14, "middle"], [cx + 11, cy + 20, "start"], [cx - 11, cy + 20, "end"], [cx, cy - 30, "middle"]];
    const [lx, ly, anchor] = spots.find(([x, y, a]) => clear(a === "start" ? x + 8 : a === "end" ? x - 8 : x, y - 5)) || spots[0];
    taken.push([anchor === "start" ? lx + 8 : anchor === "end" ? lx - 8 : lx, ly - 5]);
    const label = sv("text", { class: "label", x: lx, y: ly, "text-anchor": anchor, opacity: 0, text: p.t.id }, g);
    return { p, i, stem, rec, all, label };
  });
  await Promise.all(groups.map(({ p, i, stem, rec, all, label }) => wait(i * 90).then(() =>
    spring(0, 1, (k) => {
      all.setAttribute("cy", String(B + (Yv(p.all) - B) * k));
      rec.setAttribute("cy", String(B + (Yv(p.rec) - B) * k));
      stem.setAttribute("y1", String(B + (Math.min(Yv(p.all), Yv(p.rec)) - B) * k));
      label.setAttribute("opacity", String(Math.min(1, k * 1.4)));
    }, 140))));
  await tween(1100, (k) => hullPath.setAttribute("stroke-dashoffset", String(hl * (1 - k))), ease.inOut);
  loadField();
}
async function loadField() {
  const box = $("#field");
  box.replaceChildren(el("h2", { text: "Measured in the field" }));
  let res;
  try {
    res = await api("/api/field");
  } catch (e) {
    box.append(el("p", { class: "empty", text: e.message }));
    return;
  }
  const run = res.run;
  if (!run || !run.tiers) {
    box.append(el("p", { class: "empty", text: unread(run,
      "No field run in data/field yet. The page docs/measuring.md shows how to make one, and its medians then appear here.") }));
    return;
  }
  box.append(el("p", { class: "lede", text: `Latest run from ${run.vantage} to ${run.server}, file ${run.file}.` }));
  const tb = el("tbody");
  for (const arm of inOrder(run.tiers.map((t) => t.tier), ARM_ORDER)) {
    const t = run.tiers.find((x) => x.tier === arm);
    const rt = t.connectMs && t.rttMs ? (t.connectMs / t.rttMs).toFixed(1) : "";
    tb.append(el("tr", {},
      el("td", { text: armName(arm) }), el("td", { text: `${fmt(t.ok)} of ${fmt(t.n)}` }),
      el("td", { text: t.connectMs == null ? "" : `${fmt(t.connectMs, 1)} ms` }),
      el("td", { text: t.rttMs == null ? "" : `${fmt(t.rttMs, 1)} ms` }),
      el("td", { text: rt })));
  }
  box.append(sheet(["Tier", "Completed", "Median connect", "Median round trip", "Connect in round trips"], tb));
  box.append(el("p", { class: "caption", text: "On a short path computing time dominates, so the last column counts round trips only when the path is long." }));
}

// =================================================================================
// Results
// =================================================================================
// One sealed benchmark run at a time, as the files in data/benchmarks hold
// it: provenance and checks first, then capacity, handshakes and algorithms.
// The same content leaves as Markdown for a README or as a standalone page.
let results = null;
let chosenRun = "";
const BATCHED = "Tier 4 with batch signing";
// Figure words take capitals, as figures in the paper do.
const titleCase = (s) => s.replace(/(^|\s)([a-z])/g, (m, sp, c) => sp + c.toUpperCase());

function num(v, unit) {
  if (v == null) return "";
  if (unit === "ratio") return v.toFixed(3);
  if (unit === "B" || v >= 100) return fmt(v);
  if (v >= 10) return v.toFixed(1);
  if (v >= 1) return v.toFixed(2);
  return v.toFixed(3);
}
// A run's date and time, read from the stamp in its file name.
function runLabel(file) {
  const m = /^(?:bench_|pageloads-)(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})\d{2}Z/.exec(file || "");
  if (!m) return file;
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  return `${Number(m[3])} ${months[Number(m[2]) - 1]} ${m[1]}, ${m[4]}:${m[5]} UTC`;
}
function tick(ok, text) {
  const cls = ok === true ? "good" : ok === false ? "bad" : "unknown";
  const s = sv("svg", { viewBox: "0 0 12 12", class: "mark", "aria-hidden": "true" });
  sv("path", { d: ok === false ? CROSS : ok === true ? CHECK : "M3 6H9" }, s);
  return el("li", { class: cls }, s, el("span", { text }));
}
function sealChecks(run) {
  const seal = run.seal || {};
  const out = [];
  out.push(seal.valid
    ? tick(true, `The ledger's hash chain and its ML-DSA-87 seal verify, with seal key ${seal.key}; it should match the fingerprint published after the run.`)
    : tick(false, `The seal does not verify: ${seal.error || "no ledger"}.`));
  if (seal.valid) {
    out.push(seal.rowsMatch
      ? tick(true, "Every summary row on this screen is one the seal covers.")
      : tick(false, "The summary CSV differs from what the ledger sealed, so treat these numbers as edited."));
  }
  const smp = run.samples;
  if (smp) {
    out.push(smp.intact === true
      ? tick(true, `All ${fmt(smp.rows || 0)} raw samples still match the hash the seal fixed.`)
      : smp.intact === false
        ? tick(false, "The raw-samples file no longer matches its sealed hash.")
        : tick(null, "The raw-samples file is missing or too large to check here."));
  }
  return out;
}
function provenance(run, claims) {
  const plate = el("div", { class: "plate results-plate" },
    el("h2", { text: `Benchmark run of ${runLabel(run.file)}` }),
    ...[run.machine, run.build, run.plan].filter(Boolean).map((t) => el("p", { class: "machine", text: t })));
  const list = el("ul", { class: "checks" }, ...sealChecks(run));
  if (claims && claims.suites) {
    const good = claims.failed === 0 && claims.passed > 0;
    list.append(tick(good, `${fmt(claims.passed)} tests passed and ${fmt(claims.failed)} failed across ${claims.suites} suites in ${claims.file}.`));
  } else {
    list.append(tick(null, unread(claims,
      "No log of the tests in data/benchmarks yet. On Windows scripts/windows/claims.bat runs them all and writes one.")));
  }
  plate.append(list);
  if (claims && claims.drills && claims.drills.length) {
    plate.append(el("ul", { class: "drills" }, ...claims.drills.map((d) => el("li", { text: d }))));
  }
  return plate;
}
function capacityChart(rows) {
  const W = 900, left = 250, right = 110, rowH = 40, top = 54;
  const H = top + rows.length * rowH + 44;
  const svg = sv("svg", { viewBox: `0 0 ${W} ${H}`, class: "capacity", role: "img", "aria-labelledby": "cap-title" });
  const at = (rows[0].measure.match(/with (\d+) at once/) || [])[1] || "many";
  const title = `Server Handshakes Per Second With ${at} Arriving At Once`;
  sv("title", { id: "cap-title", text: title }, svg);
  sv("text", { x: 0, y: 22, class: "cap-title", text: `${title}, Logarithmic Scale` }, svg);
  const lowest = Math.min(...rows.map((r) => r.low ?? r.median));
  const highest = Math.max(...rows.map((r) => r.high ?? r.median));
  const lo = Math.pow(10, Math.floor(Math.log10(Math.max(lowest, 1e-3))));
  const hi = Math.pow(10, Math.ceil(Math.log10(Math.max(highest, lo * 10))));
  const x = (v) => left + ((Math.log10(Math.max(v, lo)) - Math.log10(lo)) / (Math.log10(hi) - Math.log10(lo))) * (W - left - right);
  const floor = top + rows.length * rowH;
  for (let v = lo; v <= hi * 1.0001; v *= 10) {
    sv("line", { x1: x(v), x2: x(v), y1: top - 6, y2: floor, class: "cap-grid" }, svg);
    sv("text", { x: x(v), y: floor + 22, "text-anchor": "middle", class: "cap-tick", text: fmt(v) }, svg);
  }
  rows.forEach((r, i) => {
    const y = top + i * rowH + rowH / 2;
    const kind = r.subject === BATCHED ? "batched" : r.subject === "Tier 4" ? "slow" : "";
    sv("text", { x: left - 16, y: y + 5, "text-anchor": "end", class: `cap-name ${kind}`, text: titleCase(r.subject) }, svg);
    sv("rect", { x: left, y: y - 11, height: 22, width: 0, class: `cap-bar ${kind}`, "data-w": String(x(r.median) - left) }, svg);
    if (r.low != null && r.high != null) {
      const g = sv("g", { class: "cap-whisker" }, svg);
      sv("line", { x1: x(r.low), x2: x(r.high), y1: y, y2: y }, g);
      sv("line", { x1: x(r.low), x2: x(r.low), y1: y - 6, y2: y + 6 }, g);
      sv("line", { x1: x(r.high), x2: x(r.high), y1: y - 6, y2: y + 6 }, g);
    }
    sv("text", { x: x(Math.max(r.median, r.high ?? r.median)) + 10, y: y + 5, class: `cap-value ${kind}`, text: num(r.median, r.unit) }, svg);
  });
  return svg;
}
function capacityPlate(run) {
  const rows = run.rows.filter((r) => r.group === "capacity" && r.unit === "per s");
  if (!rows.length) return null;
  const ratio = run.rows.find((r) => r.group === "capacity" && r.unit === "ratio");
  const t4 = rows.find((r) => r.subject === "Tier 4");
  const t4b = rows.find((r) => r.subject === BATCHED);
  const at = (rows[0].measure.match(/with (\d+) at once/) || [])[1];
  const plate = el("div", { class: "plate results-plate" }, el("h2", { text: "Server capacity" }));
  if (t4 && t4b) {
    plate.append(el("p", { class: "finding",
      text: `With batch signing one server completes ${num(t4b.median)} Tier 4 handshakes a second instead of ${num(t4.median)}, ${(t4b.median / t4.median).toFixed(1)} times as many, when ${at} arrive at once.` }));
  }
  plate.append(capacityChart(rows));
  plate.append(el("p", { class: "caption",
    text: `Each bar is the median over the run's capacity windows, and its whisker the 95% bootstrap interval. Only server computing is timed, through the same lane a QUIC server uses.${ratio ? ` With batching each Tier 4 handshake needed ${num(ratio.median, "ratio")} SQIsign-V signatures on average.` : ""}` }));
  return plate;
}
function valueCell(r) {
  if (!r) return el("td");
  return el("td", { class: "num" }, `${num(r.median, r.unit)} ${r.unit}`,
    el("small", { text: `${num(r.low, r.unit)} to ${num(r.high, r.unit)}` }));
}
function handshakePlate(run) {
  const rows = run.rows.filter((r) => r.group === "handshake");
  if (!rows.length) return null;
  const get = (t, m) => rows.find((r) => r.subject === t && r.measure === m);
  const head = ["Tier", "Client computing", "Server computing", "Client to server", "Server to client"];
  const tb = el("tbody");
  for (const t of [...new Set(rows.map((r) => r.subject))]) {
    const up = get(t, "client to server bytes");
    const down = get(t, "server to client bytes");
    tb.append(el("tr", {}, el("td", { text: t }),
      valueCell(get(t, "client computing in all")), valueCell(get(t, "server computing in all")),
      el("td", { class: "num", text: up ? `${fmt(up.median)} B` : "" }),
      el("td", { class: "num", text: down ? `${fmt(down.median)} B` : "" })));
  }
  return el("div", { class: "plate results-plate" },
    el("h2", { text: "Computing per handshake" }),
    sheet(head, tb),
    el("p", { class: "caption", text: "Medians of one in-memory handshake per tier per round, each with its 95% interval beneath. Bytes are what crossed in each direction, framing included." }));
}
function algorithmPlate(run) {
  const rows = run.rows.filter((r) => r.group === "algorithm");
  if (!rows.length) return null;
  const get = (a, ...names) => rows.find((r) => r.subject === a && names.includes(r.measure));
  const tb = el("tbody");
  for (const a of [...new Set(rows.map((r) => r.subject))]) {
    tb.append(el("tr", {}, el("td", { text: a }),
      valueCell(get(a, "key generation")),
      valueCell(get(a, "encapsulation", "signing")),
      valueCell(get(a, "decapsulation", "verification"))));
  }
  const head = ["Algorithm", "Key generation", "Encapsulate or sign", "Decapsulate or verify"];
  return el("div", { class: "plate results-plate" },
    el("h2", { text: "Algorithms at their strongest parameter sets" }), sheet(head, tb));
}
function growBars(box) {
  box.querySelectorAll(".cap-bar").forEach((b, i) => {
    const w = Number(b.dataset.w);
    wait(i * 70).then(() => tween(900, (k) => b.setAttribute("width", String(w * k)), ease.out));
  });
}
async function loadResults() {
  const box = $("#results");
  let res;
  try {
    res = await api(chosenRun ? `/api/results?run=${encodeURIComponent(chosenRun)}` : "/api/results");
  } catch (e) {
    box.replaceChildren(el("div", { class: "plate results-empty" }, el("p", { class: "empty", text: e.message })));
    return;
  }
  results = res;
  const pick = $("#run-pick");
  pick.replaceChildren(...res.runs.map((r) => el("option", { value: r, text: runLabel(r), selected: res.run && r === res.run.file })));
  pick.disabled = !res.runs.length;
  $("#copy-md").disabled = !res.run;
  $("#export").disabled = !res.run;
  if (!res.run) {
    box.replaceChildren(el("div", { class: "plate results-empty" },
      el("h2", { text: "No benchmark runs yet" }),
      el("p", { class: "lede", text: "Run caltrop-bench as docs/measuring.md describes, then open this screen again, and the run appears here." })));
    return;
  }
  box.replaceChildren(provenance(res.run, res.claims),
    ...[capacityPlate(res.run), handshakePlate(res.run), algorithmPlate(res.run)].filter(Boolean));
  growBars(box);
}
function markdown(res) {
  const run = res.run;
  const seal = run.seal || {};
  const L = [`## Caltrop results, ${runLabel(run.file)}`, ""];
  for (const line of [run.machine, run.build, run.plan]) if (line) L.push(line, "");
  L.push(seal.valid
    ? `Sealed with ML-DSA-87, seal key ${seal.key}; ${seal.rowsMatch ? "every row below matches the seal" : "the summary CSV differs from what the seal covers"}.`
    : `The seal did not verify: ${seal.error || "no ledger"}.`);
  if (run.samples && run.samples.intact) L.push(`All ${run.samples.rows} raw samples match their sealed hash (${run.samples.file}).`);
  if (res.claims && res.claims.suites) L.push(`Tests: ${res.claims.passed} passed, ${res.claims.failed} failed across ${res.claims.suites} suites (${res.claims.file}).`);
  const median = (r) => (r.unit === "ratio" ? num(r.median, r.unit) : `${num(r.median, r.unit)} ${r.unit}`);
  const interval = (r) => `${num(r.low, r.unit)} to ${num(r.high, r.unit)}`;
  const group = (g) => run.rows.filter((r) => r.group === g);
  const cap = group("capacity");
  if (cap.length) {
    L.push("", "### Server Capacity", "", "| Subject | Measure | Median | 95% interval |", "|---|---|---|---|");
    for (const r of cap) L.push(`| ${r.subject} | ${r.measure} | ${median(r)} | ${interval(r)} |`);
  }
  const hs = group("handshake");
  if (hs.length) {
    L.push("", "### Computing Per Handshake", "", "| Tier | Measure | Median | 95% interval |", "|---|---|---|---|");
    for (const r of hs) L.push(`| ${r.subject} | ${r.measure} | ${median(r)} | ${interval(r)} |`);
  }
  const al = group("algorithm");
  if (al.length) {
    L.push("", "### Algorithms", "", "| Algorithm | Operation | Median | 95% interval |", "|---|---|---|---|");
    for (const r of al) L.push(`| ${r.subject} | ${r.measure} | ${median(r)} | ${interval(r)} |`);
  }
  L.push("", "Medians with 95% percentile-bootstrap intervals, from the sealed files in data/benchmarks.");
  return L.join("\n");
}
function flash(btn, text) {
  const was = btn.textContent;
  btn.textContent = text;
  setTimeout(() => (btn.textContent = was), 1600);
}
$("#run-pick").addEventListener("change", (e) => {
  chosenRun = e.target.value;
  loadResults();
});
$("#copy-md").addEventListener("click", async (e) => {
  // The event's currentTarget is cleared once the handler awaits, so the
  // button is kept before the clipboard call.
  const btn = e.currentTarget;
  if (!results || !results.run) return;
  try {
    await navigator.clipboard.writeText(markdown(results));
    flash(btn, "Copied");
  } catch {
    flash(btn, "Copy failed");
  }
});
$("#export").addEventListener("click", async () => {
  if (!results || !results.run) return;
  const run = results.run;
  // The page's own fonts travel inside the file, so the report looks the
  // same offline as it does here.
  let css = await (await fetch("/app.css")).text();
  for (const ref of new Set(css.match(/\/fonts\/[\w.-]+\.woff2/g) || [])) {
    const blob = await (await fetch(ref)).blob();
    const dataUrl = await new Promise((done) => {
      const r = new FileReader();
      r.onload = () => done(r.result);
      r.readAsDataURL(blob);
    });
    css = css.split(ref).join(dataUrl);
  }
  const body = $("#results").cloneNode(true);
  body.querySelectorAll(".cap-bar").forEach((b) => b.setAttribute("width", b.dataset.w));
  const data = JSON.stringify(results).replace(/</g, "\\u003c");
  const page = `<!DOCTYPE html>
<html lang="en-GB"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Caltrop results, ${runLabel(run.file)}</title><style>${css}</style></head>
<body><main class="report"><header class="report-head"><h1>Caltrop results</h1>
<p class="lede">Exported from Tiltyard. The JSON at the end of this file holds every number shown.</p></header>
${body.outerHTML}</main>
<script type="application/json" id="caltrop-results">${data}</script></body></html>`;
  const url = URL.createObjectURL(new Blob([page], { type: "text/html" }));
  const a = el("a", { href: url, download: `caltrop-results-${run.file.replace(/\.csv$/, "")}.html` });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
});

// =================================================================================
// Networks
// =================================================================================
// Page loads first, since they answer the paper's question about real
// pages; then handshakes over the emulated profiles; then the emulator's
// own check, which is what makes the two above trustworthy.
let networks = null;
let chosenPage = "";
let chosenSite = "";
const METRICS = {
  lcp: "Largest Contentful Paint",
  load: "Onload",
  fcp: "First Contentful Paint",
  ttfb: "Time to First Byte",
};
const ARM_NAMES = { tls: "TLS 1.3 X25519MLKEM768", "tls-classic": "TLS 1.3 X25519" };
function armName(label) {
  return ARM_NAMES[label] || `Tier ${label}`;
}
function profileName(run, key) {
  return (run && run.profiles && run.profiles[key]) || key;
}
const ARM_ORDER = ["0", "0m", "1", "2", "3", "4", "tls", "tls-classic"];
const PROFILE_ORDER = ["lab", "broadband", "mobile", "transcontinental", "lossy", "unshaped"];
// Sorts keys into a known order, with anything unknown after it in the order met.
function inOrder(keys, order) {
  const rank = (k) => (order.includes(k) ? order.indexOf(k) : order.length);
  return [...keys].map((k, i) => [k, i]).sort((a, b) => rank(a[0]) - rank(b[0]) || a[1] - b[1]).map((x) => x[0]);
}
const msDigits = (v) => (v >= 100 ? 0 : 1);
function ms(v) {
  return v == null || v === "" ? "" : `${fmt(v, msDigits(v))} ms`;
}
function pageChecks(run) {
  const seal = run.seal || {};
  const out = [];
  out.push(seal.valid
    ? tick(true, `The ledger's hash chain and its ML-DSA-87 seal verify, with seal key ${seal.key}.`)
    : tick(false, `The seal does not verify: ${seal.error || "no ledger"}.`));
  if (seal.valid) {
    out.push(seal.loadsIntact === true
      ? tick(true, `All ${fmt(run.loads.total)} loads on file still match the hash the seal fixed.`)
      : tick(false, "The per-load CSV differs from what the ledger sealed."));
    out.push(seal.summaryIntact === true
      ? tick(true, "Every summary row on this screen is one the seal covers.")
      : tick(false, "The summary CSV differs from what the ledger sealed, so treat these numbers as edited."));
  }
  const shots = run.shots || [];
  if (shots.length) {
    const good = shots.filter((s) => s.intact === true).length;
    out.push(tick(good === shots.length, `${good} of ${shots.length} screenshots match their sealed hashes.`));
  }
  const L = run.loads;
  out.push(tick(L.failed === 0 ? true : null,
    `${fmt(L.counted)} counted loads, ${fmt(L.failed)} failed; ${fmt(L.misses)} of ${fmt(L.requests)} requests were missing from the archive.`));
  return out;
}
function groupedChart(run, rows, metric) {
  const profiles = [...new Set(rows.map((r) => r.profile))];
  const arms = [...new Set(rows.map((r) => r.tier))];
  const W = 900, left = 250, right = 120, barH = 18, gap = 6, groupGap = 22, top = 56;
  const groupH = arms.length * (barH + gap) - gap;
  const H = top + profiles.length * (groupH + groupGap) + 30;
  const svg = sv("svg", { viewBox: `0 0 ${W} ${H}`, class: "capacity", role: "img", "aria-labelledby": "net-title" });
  const title = `Median ${titleCase(METRICS[metric])} By Network Profile And Arm`;
  sv("title", { id: "net-title", text: title }, svg);
  sv("text", { x: 0, y: 22, class: "cap-title", text: `${title}, Milliseconds` }, svg);
  const val = (r, k) => r[`${metric}_${k}`];
  const highest = Math.max(1, ...rows.map((r) => Number(val(r, "high95")) || Number(val(r, "median_ms")) || 0));
  const step = Math.pow(10, Math.floor(Math.log10(highest)));
  const top10 = Math.ceil(highest / step) * step;
  const x = (v) => left + (Math.max(0, v) / top10) * (W - left - right);
  const floor = H - 30;
  const ticks = 5;
  for (let i = 0; i <= ticks; i++) {
    const v = (top10 * i) / ticks;
    sv("line", { x1: x(v), x2: x(v), y1: top - 6, y2: floor, class: "cap-grid" }, svg);
    sv("text", { x: x(v), y: floor + 20, "text-anchor": "middle", class: "cap-tick", text: fmt(v) }, svg);
  }
  profiles.forEach((p, gi) => {
    const y0 = top + gi * (groupH + groupGap);
    sv("text", { x: 0, y: y0 + 13, class: "net-group", text: titleCase(profileName(run, p)) }, svg);
    arms.forEach((a, ai) => {
      const r = rows.find((q) => q.profile === p && q.tier === a);
      const y = y0 + ai * (barH + gap) + barH / 2;
      const kind = a.startsWith("tls") ? "baseline" : a === "4" ? "slow" : "";
      sv("text", { x: left - 14, y: y + 5, "text-anchor": "end", class: `cap-name net-arm ${kind}`, text: titleCase(armName(a)) }, svg);
      const med = r ? Number(val(r, "median_ms")) : NaN;
      if (!r || !Number.isFinite(med)) return;
      sv("rect", { x: left, y: y - barH / 2, height: barH, width: 0, class: `cap-bar ${kind}`, "data-w": String(x(med) - left) }, svg);
      const lo = Number(val(r, "low95")), hi = Number(val(r, "high95"));
      if (Number.isFinite(lo) && Number.isFinite(hi) && val(r, "low95") !== "") {
        const g = sv("g", { class: "cap-whisker" }, svg);
        sv("line", { x1: x(lo), x2: x(hi), y1: y, y2: y }, g);
        sv("line", { x1: x(lo), x2: x(lo), y1: y - 5, y2: y + 5 }, g);
        sv("line", { x1: x(hi), x2: x(hi), y1: y - 5, y2: y + 5 }, g);
      }
      sv("text", { x: x(Math.max(med, Number.isFinite(hi) ? hi : med)) + 8, y: y + 5, class: `cap-value ${kind}`, text: fmt(med) }, svg);
    });
  });
  return svg;
}
function finding(run, rows, metric) {
  const col = `${metric}_median_ms`;
  let best = null;
  for (const p of new Set(rows.map((r) => r.profile))) {
    const base = rows.find((r) => r.profile === p && r.tier === "tls");
    const t4 = rows.find((r) => r.profile === p && r.tier === "4");
    if (base && t4 && Number.isFinite(base[col]) && Number.isFinite(t4[col])) {
      const d = t4[col] - base[col];
      if (!best || Math.abs(d) > Math.abs(best.d)) best = { p, d, base: base[col], t4: t4[col] };
    }
  }
  if (!best) return null;
  return el("p", { class: "finding",
    text: `The widest gap is on the ${profileName(run, best.p)} profile, where Tier 4 reaches ${METRICS[metric].toLowerCase()} at ${ms(best.t4)} against ${ms(best.base)} for TLS 1.3 X25519MLKEM768, ${best.d >= 0 ? `${ms(best.d)} later` : `${ms(-best.d)} sooner`} at the median.` });
}
function pagePlate(run, metric) {
  const plate = el("div", { class: "plate results-plate" },
    el("h2", { text: `Page loads of ${runLabel(run.file)}` }),
    el("p", { class: "machine", text: run.browser ? `${run.browser}, every load in a fresh browser context, every origin a fresh connection across the emulated link.` : "" }));
  plate.append(el("ul", { class: "checks" }, ...pageChecks(run)));
  const rows = run.rows.filter((r) => r.site === chosenSite);
  if (!rows.length) {
    plate.append(el("p", { class: "empty", text: "No counted loads for this site." }));
    return plate;
  }
  const f = finding(run, rows, metric);
  if (f) plate.append(f);
  plate.append(groupedChart(run, rows, metric));
  plate.append(el("p", { class: "caption",
    text: "Each bar is the median over the run's counted loads of this site, and its whisker the 95% percentile bootstrap interval. Only the secure transport differs between bars of a group: browser, content and link are the same." }));
  const head = ["Profile", "Arm", "Loads", "TTFB", "FCP", "LCP", "Onload", "Origins"];
  const tb = el("tbody");
  for (const r of rows) {
    const cell = (k) => {
      const [mid, low, high] = [r[`${k}_median_ms`], r[`${k}_low95`], r[`${k}_high95`]];
      return el("td", { class: "num" }, ms(mid),
        low == null || low === "" ? null : el("small", { text: `${fmt(low, msDigits(mid))} to ${fmt(high, msDigits(mid))}` }));
    };
    tb.append(el("tr", {}, el("td", { text: profileName(run, r.profile) }), el("td", { text: armName(r.tier) }),
      el("td", { class: "num", text: `${fmt(r.ok)} of ${fmt(r.n)}` }),
      cell("ttfb"), cell("fcp"), cell("lcp"), cell("load"),
      el("td", { class: "num", text: r.origins_median == null ? "" : String(r.origins_median) })));
  }
  plate.append(sheet(head, tb));
  return plate;
}
function shotsPlate(run) {
  const shots = run.shots || [];
  if (!shots.length) return null;
  const pick = el("select", { id: "shot-pick" }, ...shots.map((s) => el("option", { value: s.file, text: s.file.replace(/\.jpg$/, "").replace(/_/g, "  ") })));
  const img = el("img", { class: "shot", alt: "Screenshot of the page at the end of the load" });
  const refresh = async () => {
    try {
      const r = await api(`/api/shot?run=${encodeURIComponent(run.file)}&file=${encodeURIComponent(pick.value)}`);
      img.src = r.data;
    } catch (e) {
      img.removeAttribute("src");
    }
  };
  pick.addEventListener("change", refresh);
  refresh();
  return el("div", { class: "plate results-plate" },
    el("h2", { text: "What Chrome showed" }),
    el("div", { class: "results-bar" }, el("span", { class: "pick" }, el("label", { for: "shot-pick", text: "Screenshot" }), pick)),
    img,
    el("p", { class: "caption", text: "One screenshot per site, profile and arm, taken at the end of the first counted load. Pages should look the same in every arm; a difference means content, not transport, changed." }));
}
function emulatedPlate(em) {
  if (!em || !em.cells || !em.cells.length) {
    return el("div", { class: "plate results-plate" }, el("h2", { text: "Handshakes over emulated links" }),
      el("p", { class: "empty", text: unread(em,
        "No emulated run in data/emulated yet. The page docs/measuring.md shows how to make one, and its medians then appear here.") }));
  }
  const profiles = inOrder(new Set(em.cells.map((c) => c.profile)), PROFILE_ORDER);
  const arms = inOrder(new Set(em.cells.map((c) => c.tier)), ARM_ORDER);
  const tb = el("tbody");
  for (const a of arms) {
    tb.append(el("tr", {}, el("td", { text: armName(a) }), ...profiles.map((p) => {
      const c = em.cells.find((q) => q.profile === p && q.tier === a);
      return el("td", { class: "num" }, c && c.connectMs != null ? ms(c.connectMs) : "",
        c ? el("small", { text: `${c.ok} of ${c.n}` }) : null);
    })));
  }
  return el("div", { class: "plate results-plate" },
    el("h2", { text: "Handshakes over emulated links" }),
    el("p", { class: "machine", text: `Median time to a completed handshake in ${em.file}${em.sealed === true ? ", sealed and verified" : em.sealed === false ? ", whose seal does not verify" : ""}.` }),
    sheet(["Arm", ...profiles.map((p) => profileName(em, p))], tb));
}
function checkPlate(check) {
  if (!check || !check.rows) {
    return el("div", { class: "plate results-plate" }, el("h2", { text: "The emulator's check" }),
      el("p", { class: "empty", text: unread(check,
        "No check in data/netem yet. Run caltrop-netem check once on the machine that will run the experiments.") }));
  }
  const head = ["Profile", "Round trip", "Spread", "Loss", "Down", "Up", "MTU", "Release p99", "Result"];
  const tb = el("tbody");
  const pair = (a, b, unit) => el("td", { class: "num" }, a == null || a === "" ? "" : `${fmt(a, 1)}${unit}`,
    el("small", { text: b == null || b === "" ? "no cap" : `measured ${fmt(b, 2)}${unit}` }));
  for (const r of check.rows) {
    const pass = r.passed === "true";
    tb.append(el("tr", {}, el("td", { text: r.name || r.profile }),
      pair(r.rtt_set_ms, r.rtt_median_ms, " ms"), pair(r.spread_set_ms, r.spread_measured_ms, " ms"),
      pair(r.loss_set * 100, r.loss_measured * 100, "%"),
      r.down_set_mbit ? pair(r.down_set_mbit, r.down_measured_mbit, " Mbit/s") : el("td", { text: "no cap" }),
      r.up_set_mbit ? pair(r.up_set_mbit, r.up_measured_mbit, " Mbit/s") : el("td", { text: "no cap" }),
      el("td", { text: r.mtu_enforced === "true" ? "enforced" : r.mtu_enforced === "false" ? "wrong" : "" }),
      el("td", { class: "num", text: `${fmt(r.late_p99_us)} µs` }),
      el("td", { class: pass ? "pass" : "off", text: pass ? "Pass" : "Off" })));
  }
  return el("div", { class: "plate results-plate" },
    el("h2", { text: "The emulator's check" }),
    el("ul", { class: "checks" },
      tick(check.sealed && check.intact !== false, check.sealed ? `${check.file} is sealed${check.intact ? " and still matches its sealed hash" : ""}.` : `${check.file} has no verifiable seal.`)),
    sheet(head, tb),
    el("p", { class: "caption", text: "Configured figures above, measured ones beneath, from a test peer behind the emulator on the machine that ran the experiments. The Unshaped row is what the relay itself adds to a round trip." }));
}
async function loadNetworks() {
  const box = $("#networks");
  let res;
  try {
    res = await api(chosenPage ? `/api/networks?run=${encodeURIComponent(chosenPage)}` : "/api/networks");
  } catch (e) {
    box.replaceChildren(el("div", { class: "plate results-empty" }, el("p", { class: "empty", text: e.message })));
    return;
  }
  networks = res;
  const pick = $("#page-pick");
  pick.replaceChildren(...res.pageRuns.map((r) => el("option", { value: r, text: runLabel(r), selected: res.pageRun && r === res.pageRun.file })));
  pick.disabled = !res.pageRuns.length;
  const sites = res.pageRun ? [...new Set(res.pageRun.rows.map((r) => r.site))] : [];
  if (!sites.includes(chosenSite)) chosenSite = sites[0] || "";
  const sp = $("#site-pick");
  sp.replaceChildren(...sites.map((s) => el("option", { value: s, text: s, selected: s === chosenSite })));
  sp.disabled = sites.length < 2;
  $("#net-md").disabled = !res.pageRun && !(res.emulated && res.emulated.cells && res.emulated.cells.length) && !(res.check && res.check.rows);
  const metric = $("#metric-pick").value;
  const plates = [];
  if (res.pageRun) {
    plates.push(pagePlate(res.pageRun, metric));
    const s = shotsPlate(res.pageRun);
    if (s) plates.push(s);
  } else {
    plates.push(el("div", { class: "plate results-plate" },
      el("h2", { text: "No page-load runs yet" }),
      el("p", { class: "lede", text: "Record a set of pages and load them as docs/measuring.md describes, then open this screen again, and the run appears here." })));
  }
  plates.push(emulatedPlate(res.emulated), checkPlate(res.check));
  box.replaceChildren(...plates);
  growBars(box);
}
function networksMarkdown(res) {
  const L = [];
  const run = res.pageRun;
  if (run) {
    const metric = $("#metric-pick").value;
    L.push(`## Caltrop page loads, ${runLabel(run.file)}`, "", run.browser, "");
    const seal = run.seal || {};
    L.push(seal.valid ? `Sealed with ML-DSA-87, seal key ${seal.key}; loads ${seal.loadsIntact ? "match" : "differ from"} the seal, summary ${seal.summaryIntact ? "matches" : "differs from"} the seal.` : `The seal did not verify: ${seal.error || "no ledger"}.`);
    for (const site of new Set(run.rows.map((r) => r.site))) {
      L.push("", `### ${site}`, "", "| Profile | Arm | Loads | TTFB ms | FCP ms | LCP ms | 95% interval | Onload ms | 95% interval |", "|---|---|---|---|---|---|---|---|---|");
      for (const r of run.rows.filter((q) => q.site === site)) {
        L.push(`| ${profileName(run, r.profile)} | ${armName(r.tier)} | ${r.ok} of ${r.n} | ${r.ttfb_median_ms} | ${r.fcp_median_ms} | ${r.lcp_median_ms} | ${r.lcp_low95} to ${r.lcp_high95} | ${r.load_median_ms} | ${r.load_low95} to ${r.load_high95} |`);
      }
    }
    L.push("", `Medians with 95% percentile-bootstrap intervals, from the sealed files in data/pageloads. Chart measure: ${METRICS[metric]}.`);
  }
  const em = res.emulated;
  if (em && em.cells && em.cells.length) {
    const profiles = inOrder(new Set(em.cells.map((c) => c.profile)), PROFILE_ORDER);
    const arms = inOrder(new Set(em.cells.map((c) => c.tier)), ARM_ORDER);
    L.push("", `## Handshakes over emulated links, ${em.file}`, "",
      `| Arm | ${profiles.map((p) => profileName(em, p)).join(" | ")} |`,
      `|---|${profiles.map(() => "---").join("|")}|`);
    for (const a of arms) {
      L.push(`| ${armName(a)} | ${profiles.map((p) => {
        const c = em.cells.find((q) => q.profile === p && q.tier === a);
        return c && c.connectMs != null ? `${ms(c.connectMs)}, ${c.ok} of ${c.n}` : "";
      }).join(" | ")} |`);
    }
    L.push("", `Median time to a completed handshake${em.sealed === true ? ", from a run whose seal verifies" : ""}.`);
  }
  const check = res.check;
  if (check && check.rows) {
    const two = (a, b) => `${a === "" || a == null ? "" : Number(a).toFixed(2)} / ${b === "" || b == null ? "no cap" : Number(b).toFixed(2)}`;
    L.push("", `## The emulator's check, ${check.file}`, "",
      "| Profile | Round trip ms, set / measured | Spread ms, set / measured | Loss %, set / measured | Down Mbit/s, set / measured | Up Mbit/s, set / measured | MTU | Release p99 µs | Result |",
      "|---|---|---|---|---|---|---|---|---|");
    for (const r of check.rows) {
      L.push(`| ${r.name || r.profile} | ${two(r.rtt_set_ms, r.rtt_median_ms)} | ${two(r.spread_set_ms, r.spread_measured_ms)} | ${two(r.loss_set * 100, r.loss_measured * 100)} | ${r.down_set_mbit ? two(r.down_set_mbit, r.down_measured_mbit) : "no cap"} | ${r.up_set_mbit ? two(r.up_set_mbit, r.up_measured_mbit) : "no cap"} | ${r.mtu_enforced === "true" ? "enforced" : r.mtu_enforced === "false" ? "wrong" : ""} | ${fmt(r.late_p99_us)} | ${r.passed === "true" ? "Pass" : "Off"} |`);
    }
    L.push("", "Measured by a test peer behind the emulator on the machine that ran the experiments.");
  }
  return L.join("\n").trim();
}
$("#page-pick").addEventListener("change", (e) => {
  chosenPage = e.target.value;
  loadNetworks();
});
$("#site-pick").addEventListener("change", (e) => {
  chosenSite = e.target.value;
  loadNetworks();
});
$("#metric-pick").addEventListener("change", () => loadNetworks());
$("#net-md").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  if (!networks) return;
  const md = networksMarkdown(networks);
  if (!md) return;
  try {
    await navigator.clipboard.writeText(md);
    flash(btn, "Copied");
  } catch {
    flash(btn, "Copy failed");
  }
});

// =================================================================================
// Ledger
// =================================================================================
async function loadShelf() {
  const ul = $("#shelf");
  ul.replaceChildren();
  let res;
  try {
    res = await api("/api/ledgers");
  } catch (e) {
    ul.append(el("li", { text: e.message }));
    return;
  }
  if (!res.files.length) {
    ul.append(el("li", { class: "empty", text: "No sealed runs in data yet. Run a benchmark, a field test, an emulated run or a page-load run first." }));
    return;
  }
  for (const f of res.files) {
    const b = el("button", { "data-dir": f.dir, "data-name": f.name },
      f.name, el("small", { text: `${f.dir}, ${fmt(f.bytes / 1024)} KB` }));
    ul.append(el("li", {}, b));
  }
  ul.onclick = async (e) => {
    const b = e.target.closest("button[data-name]");
    if (!b) return;
    for (const x of ul.querySelectorAll("button")) x.removeAttribute("aria-current");
    b.setAttribute("aria-current", "true");
    busy(true);
    try {
      renderChain(await api(`/api/ledgers/${encodeURIComponent(b.dataset.dir)}/${encodeURIComponent(b.dataset.name)}`), b.dataset.name);
    } catch (err) {
      chainFailed(b.dataset.name, err.message);
    }
    busy(false);
  };
}
$("#ledger-file").addEventListener("change", async (e) => {
  const f = e.target.files[0];
  if (!f) return;
  if (f.size > 8 * 1024 * 1024) {
    chainFailed(f.name, "the file is larger than the 8 MB this screen accepts");
    return;
  }
  busy(true);
  try {
    renderChain(await api("/api/ledger/verify", await f.text()), f.name);
  } catch (err) {
    chainFailed(f.name, err.message);
  }
  busy(false);
});
// The check itself did not run, which says nothing about the file.
function chainFailed(name, why) {
  $("#chain").replaceChildren(
    el("div", { class: "verdict-line" }, el("h2", { text: "This file was not checked" })),
    el("p", { class: "meta", text: `${name}: ${why.replace(/\.$/, "")}.` }));
}
function renderChain(r, name) {
  const box = $("#chain");
  box.replaceChildren();
  if (!r.valid) {
    const where = r.firstBadLine > 1
      ? ` The first ${fmt(r.firstBadLine - 1)} of its ${fmt(r.lines)} lines still check out, and line ${fmt(r.firstBadLine)} is where it goes wrong.`
      : " It goes wrong at its very first line.";
    box.append(el("div", { class: "verdict-line bad" }, el("h2", { text: "This ledger does not verify" })),
      el("p", { class: "meta", text: `${name}: ${r.error}.${where} Do not use results from this file.` }));
    return;
  }
  const sealed = Boolean(r.seal);
  box.append(el("div", { class: `verdict-line ${sealed ? "good" : "bad"}` },
    el("h2", { text: sealed ? "Sealed and intact" : "Intact, but nobody sealed it" })));
  const alarms = r.entries.filter((x) => x.kind.startsWith("alarm.")).length;
  box.append(el("p", { class: "meta", text:
    `${name} holds ${fmt(r.entries.length)} entries ending at ${r.head}` +
    (sealed ? `, sealed by ${r.seal.alg} key ${r.seal.key}.` : ".") +
    (alarms ? ` It records ${alarms} alarm${alarms === 1 ? "" : "s"}; read them before using the results.` : "") }));
  const ul = el("ul", { class: "links" });
  const shown = r.entries.slice(0, 160);
  for (const x of shown) {
    ul.append(el("li", { class: x.kind.startsWith("alarm.") ? "alarm" : "" },
      el("span", { class: "k", text: `${x.seq}. ${x.kind}` }),
      el("span", { class: "d", text: x.data }),
      el("span", { class: "h", text: `${new Date(x.time).toISOString().replace("T", " ").slice(0, 19)} UTC, hash ${x.hash}` })));
  }
  box.append(ul);
  if (r.entries.length > shown.length) box.append(el("p", { class: "meta", text: `${fmt(r.entries.length - shown.length)} further entries are not drawn here.` }));
  [...ul.children].forEach((li, i) => setTimeout(() => li.classList.add("shown"), calm.matches ? 0 : Math.min(i, 40) * 28));
}

// =================================================================================
// Primer: a small, safe Markdown reader (no HTML from the text is ever parsed)
// =================================================================================
// Names such as ML-KEM-1024 stay on one line.
const unbroken = (text) => text.split(/(\w*[A-Z\d]\w*(?:-\w+)+)/)
  .map((part, i) => (i % 2 ? el("span", { class: "whole", text: part }) : part));
function inline(text) {
  const out = [];
  const re = /(`[^`]+`)|\*\*([^*]+)\*\*|\[([^\]]+)\]\((https:\/\/[^)\s]+)\)|(https:\/\/[^\s)]+)/g;
  let last = 0;
  let m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(...unbroken(text.slice(last, m.index)));
    if (m[1]) out.push(el("code", { text: m[1].slice(1, -1) }));
    else if (m[2]) out.push(el("strong", { text: m[2] }));
    else if (m[3]) out.push(el("a", { href: m[4], rel: "noreferrer noopener", target: "_blank", text: m[3] }));
    else if (m[5]) out.push(el("a", { href: m[5], rel: "noreferrer noopener", target: "_blank", text: m[5] }));
    last = re.lastIndex;
  }
  if (last < text.length) out.push(...unbroken(text.slice(last)));
  return out;
}
const slugify = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
function renderMarkdown(md) {
  const nodes = [];
  const lines = md.split(/\r?\n/);
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i++; continue; }
    // The guide's pictures are drawn here, so they follow the theme.
    const fig = line.match(/^!\[[^\]]*\]\(figures\/([a-z]+)\.png\)$/);
    if (fig) { nodes.push(figure(fig[1])); i++; continue; }
    const h = line.match(/^(#{1,2}) (.+)$/);
    if (h) {
      nodes.push(el(h[1].length === 1 ? "h1" : "h2", { id: slugify(h[2]), text: h[2] }));
      i++;
      continue;
    }
    if (line.startsWith("|")) {
      const rows = [];
      while (i < lines.length && lines[i].startsWith("|")) rows.push(lines[i++]);
      const cells = (r) => r.slice(1, -1).split("|").map((c) => c.trim());
      const table = el("table", {}, el("thead", {}, el("tr", {}, ...cells(rows[0]).map((c) => el("th", {}, ...inline(c))))));
      const tb = el("tbody");
      for (const r of rows.slice(2)) tb.append(el("tr", {}, ...cells(r).map((c) => el("td", {}, ...inline(c)))));
      table.append(tb);
      nodes.push(table);
      continue;
    }
    if (line.startsWith("- ")) {
      const ul = el("ul");
      while (i < lines.length && lines[i].startsWith("- ")) ul.append(el("li", {}, ...inline(lines[i++].slice(2))));
      nodes.push(ul);
      continue;
    }
    const para = [];
    while (i < lines.length && lines[i].trim() && !/^(#|\||- |!\[)/.test(lines[i])) para.push(lines[i++]);
    nodes.push(el("p", {}, ...inline(para.join(" "))));
  }
  return nodes;
}

function shieldAt(parent, x, y, w, tag) {
  const inner = sv("svg", { x, y, width: w, height: (w * 72) / 64, viewBox: "0 0 64 72" }, parent);
  sv("use", { href: "#shield", fill: `url(#pat-${tag})` }, inner);
  sv("use", { href: "#shield", fill: "none", stroke: "#b08d57", "stroke-width": "2" }, inner);
  return inner;
}
function figBox(g, x, y, w, h, title, sub, cls = "box") {
  sv("rect", { class: cls, x, y, width: w, height: h, rx: 2 }, g);
  sv("text", { x: x + w / 2, y: y + h / 2 + (sub ? -4 : 4), "text-anchor": "middle", text: title }, g);
  if (sub) sv("text", { class: "sub", x: x + w / 2, y: y + h / 2 + 12, "text-anchor": "middle", text: sub }, g);
}
function wire(g, d, cls = "wire draw") {
  const p = sv("path", { class: cls, d }, g);
  return p;
}
function figure(kind) {
  const f = el("figure", {});
  const s = sv("svg", { viewBox: "0 0 680 240", class: "fig", role: "img" });
  const cap = el("figcaption");
  if (kind === "combiner") {
    s.setAttribute("aria-label", "Four KEM outputs feeding one SHA3-512 combiner");
    const parts = [["X448", "ECC"], ["ML-KEM-1024", "LAT"], ["HQC-5", "COD"], ["eFrodoKEM-1344", "LWE"]];
    parts.forEach(([n, tag], i) => {
      const y = 22 + i * 52;
      shieldAt(s, 16, y + 2, 30, tag);
      figBox(s, 54, y, 170, 38, n, "secret, ciphertext, key");
      wire(s, `M224 ${y + 19}C300 ${y + 19} 300 120 372 120`);
    });
    figBox(s, 372, 92, 150, 56, "SHA3-512", "label and lengths", "box-hi");
    wire(s, "M522 120H600");
    figBox(s, 600, 96, 66, 48, "secret", "");
    cap.textContent = "Every component feeds the combiner with its ciphertext and public key, so the output stays secret while any one family holds.";
  } else if (kind === "landmark") {
    s.setAttribute("aria-label", "A Merkle tree whose root is co-signed by five families");
    // Each row of the tree: boxes, first x, step, y, height and the box on the
    // server's way to the root. The box beside that one is a hash of the proof.
    const rows = [[8, 24, 58, 190, 30, 5], [4, 53, 116, 128, 26, 2], [2, 111, 232, 70, 26, 1], [1, 229, 0, 14, 30, 0]];
    const edges = [];
    rows.slice(0, 3).forEach(([n, x, step, y, , on], k) => {
      const [, px, pstep, py, ph] = rows[k + 1];
      for (let i = 0; i < n; i++) edges.push([i === on, `M${x + 24 + i * step} ${y}L${px + 24 + (i >> 1) * pstep} ${py + ph}`]);
    });
    for (const [on, d] of edges) if (!on) wire(s, d, "wire-faint");
    for (const [on, d] of edges) if (on) wire(s, d);
    rows.slice(0, 3).forEach(([n, x, step, y, h, on], k) => {
      for (let i = 0; i < n; i++) {
        const sent = i === (on ^ 1);
        figBox(s, x + i * step, y, 48, h, sent ? "hash" : i === on && k === 0 ? "server" : "", "", sent ? "hl" : i === on ? "box-hi" : "box");
      }
    });
    figBox(s, 218, 14, 70, 30, "root", "", "box-hi");
    ["LAT", "HSH", "MVQ", "AES", "ISO"].forEach((tag, i) => {
      shieldAt(s, i < 3 ? 510 + i * 52 : 536 + (i - 3) * 52, i < 3 ? 24 : 86, 40, tag);
    });
    sv("text", { class: "sub", x: 582, y: 160, "text-anchor": "middle", text: "five co-signatures on the root," }, s);
    sv("text", { class: "sub", x: 582, y: 176, "text-anchor": "middle", text: "delivered ahead of time" }, s);
    cap.textContent = "The server sends its certificate and the three marked hashes, from which the client works out the root. The signatures on the root never cross the handshake.";
  } else if (kind === "quinn") {
    s.setAttribute("aria-label", "Where Caltrop plugs into quinn");
    figBox(s, 30, 16, 620, 40, "Page loads and the field test", "");
    figBox(s, 30, 70, 620, 50, "quinn: packets, acknowledgements, loss recovery, congestion control", "");
    figBox(s, 30, 134, 300, 52, "Caltrop session", "crypto::Session, keys per level", "box-hi");
    figBox(s, 350, 134, 300, 52, "Packet protection", "AES-128-GCM Initial, ChaCha20 after", "box-hi");
    figBox(s, 30, 198, 620, 32, "UDP", "");
    wire(s, "M180 120V134");
    wire(s, "M500 120V134");
    cap.textContent = "Quinn keeps the transport; Caltrop supplies the handshake bytes and every packet key through quinn's crypto traits.";
  }
  f.append(s, cap);
  const io = new IntersectionObserver((entries) => {
    for (const e of entries) if (e.isIntersecting) {
      for (const p of s.querySelectorAll(".draw")) p.style.setProperty("--len", String(Math.ceil(p.getTotalLength())));
      s.classList.add("inked");
      io.disconnect();
    }
  }, { threshold: 0.4 });
  io.observe(f);
  return f;
}

let primerLoaded = false;
async function loadPrimer() {
  if (primerLoaded) return;
  primerLoaded = true;
  const art = $("#reading");
  let md;
  try {
    md = await api("/api/primer");
  } catch (e) {
    art.append(el("p", { text: e.message }));
    primerLoaded = false;
    return;
  }
  art.replaceChildren(...renderMarkdown(md));
  const toc = $("#toc");
  toc.replaceChildren();
  const heads = [...art.querySelectorAll("h2")];
  for (const h of heads) {
    toc.append(el("a", { href: `#${h.id}`, "data-for": h.id, text: h.textContent }));
  }
  toc.onclick = (e) => {
    const a = e.target.closest("a[data-for]");
    if (!a) return;
    e.preventDefault();
    document.getElementById(a.dataset.for).scrollIntoView({ behavior: calm.matches ? "auto" : "smooth" });
  };
  const spy = new IntersectionObserver((entries) => {
    for (const e of entries) if (e.isIntersecting) {
      for (const a of toc.children) a.toggleAttribute("aria-current", a.dataset.for === e.target.id);
      const cur = toc.querySelector(`[data-for="${e.target.id}"]`);
      if (cur) cur.setAttribute("aria-current", "true");
    }
  }, { rootMargin: "-8% 0px -78% 0px" });
  heads.forEach((h) => spy.observe(h));
}

// ---- start --------------------------------------------------------------------
onShow.frontier = drawFrontier;
onShow.results = loadResults;
onShow.networks = loadNetworks;
onShow.ledger = loadShelf;
onShow.primer = loadPrimer;

(async function start() {
  busy(true);
  try {
    REG = await api("/api/registry");
    lamp("live", READY, `${REG.tiers.length} tiers and ${REG.families.length} families loaded`);
  } catch (e) {
    lamp("down", e.message);
    busy(false);
    return;
  }
  busy(false);
  buildTierPick();
  buildArmoury();
  drawIdle();
  show(location.hash.slice(1) || "lists");
  document.fonts.ready.then(() => moveRule($(`#tab-${location.hash.slice(1)}`) || $("#tab-lists")));
})();
