#!/usr/bin/env node
// Latency and overload probe for a deployed relay. Run by hand, not by deploy.sh.
//
//   latency run, echo host and phone in this process (or --pair P against a `host` run elsewhere):
//     node scripts/probe.mjs latency --url wss://relay.example.com --token-fd 3 3<token-file \
//       [--count 300] [--interval 100] [--size 300] [--pair HEX16] [--wait 10000]
//   overload run, the host sends --count frames to the phone at --rate per second:
//     node scripts/probe.mjs overload --url wss://relay.example.com --token-fd 3 3<token-file \
//       [--count 300] [--rate 200] [--size 300] [--wait 5000]
//   echo host only, for a latency run from another network:
//     node scripts/probe.mjs host --url wss://relay.example.com --token-fd 3 3<token-file [--pair HEX16]
//   every mode: [--label TEXT], printed first on the result line instead of the mode name.
//   ws:// (no TLS) is accepted only for a loopback host, for tests.
//
// The relay credential is read from the given file descriptor (0 for stdin),
// never from argv or the environment. Nothing printed contains the credential,
// the URL or connection ids: an error that is not one of the probe's own is
// reported by its kind only. Probe frames are not sealed: they carry only a
// counter and padding.
//
// A latency run exits 1 unless every frame came back and no error frame was
// seen. Reorder displacement: how far a frame arrives behind the highest
// counter already received (the clients reorder within a window of 256).
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";

const CREDENTIAL = /^[A-Za-z0-9_-]{43}$/;
const LOOPBACK = new Set(["127.0.0.1", "localhost", "[::1]"]);

// The probe's own errors: their messages carry no URL, credential or id.
class ProbeError extends Error {}

/** wss:// to any host, ws:// only to a loopback host. */
export function acceptableUrl(text) {
  let url;
  try {
    url = new URL(text);
  } catch {
    return false;
  }
  return url.protocol === "wss:" || (url.protocol === "ws:" && LOOPBACK.has(url.hostname));
}
const WARM_UP = 5;

/** Nearest-rank percentile of an ascending array; undefined when empty. */
export function percentile(sorted, p) {
  if (sorted.length === 0) return undefined;
  const rank = Math.min(sorted.length, Math.max(1, Math.ceil((p / 100) * sorted.length)));
  return sorted[rank - 1];
}

/** Tracks the arrival order of numbered frames. */
export class Reorder {
  #seen = new Set();
  highest = -1;
  maxDisplacement = 0;
  late = 0;
  duplicates = 0;

  get received() {
    return this.#seen.size;
  }

  see(i) {
    if (this.#seen.has(i)) {
      this.duplicates++;
      return;
    }
    this.#seen.add(i);
    if (i < this.highest) {
      this.late++;
      this.maxDisplacement = Math.max(this.maxDisplacement, this.highest - i);
    } else {
      this.highest = i;
    }
  }
}

function usage(msg) {
  console.error(`probe: ${msg}`);
  console.error("usage: probe.mjs latency|overload|host --url URL --token-fd N [options]; see the header of probe.mjs");
  process.exit(2);
}

function options() {
  let parsed;
  try {
    parsed = parseArgs({
      allowPositionals: true,
      strict: true,
      options: {
        url: { type: "string" },
        "token-fd": { type: "string" },
        pair: { type: "string" },
        count: { type: "string", default: "300" },
        interval: { type: "string", default: "100" },
        rate: { type: "string", default: "200" },
        size: { type: "string", default: "300" },
        wait: { type: "string" },
        label: { type: "string" },
      },
    });
  } catch (err) {
    usage(err.message);
  }
  const { positionals, values } = parsed;
  const mode = positionals[0];
  if (!["latency", "overload", "host"].includes(mode) || positionals.length !== 1) usage("pick latency, overload or host");
  if (!values.url || !acceptableUrl(values.url)) usage("--url must be a wss:// URL (ws:// only for a loopback host)");
  const int = (name, min) => {
    const v = values[name];
    if (!/^\d+$/.test(v) || Number(v) < min) usage(`--${name} must be an integer >= ${min}`);
    return Number(v);
  };
  if (values.wait === undefined) values.wait = mode === "overload" ? "5000" : "10000";
  if (values.pair !== undefined && !/^[0-9a-f]{16}$/.test(values.pair)) usage("--pair must be 16 lowercase hex digits");
  if (values.pair !== undefined && mode === "overload") usage("--pair: an overload run starts its own host");
  const fd = values["token-fd"];
  if (fd === undefined) usage("--token-fd is required (the relay credential is read from it)");
  if (!/^\d+$/.test(fd) || (Number(fd) > 0 && Number(fd) < 3)) usage("--token-fd must be 0 or a number >= 3");
  let token;
  try {
    token = readFileSync(Number(fd), "utf8").trim();
  } catch (err) {
    usage(`cannot read --token-fd (${err.code ?? "error"})`);
  }
  if (!CREDENTIAL.test(token)) usage("--token-fd does not hold a 43-character base64url credential");
  return {
    mode,
    url: values.url,
    token,
    pair: values.pair,
    count: int("count", 1),
    interval: int("interval", 0),
    rate: int("rate", 1),
    size: int("size", 0),
    wait: int("wait", 0),
    label: values.label ?? mode,
  };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Opens a socket, joins `role` and resolves once the relay answers $joined.
// `errors` counts $error frames and API Gateway's own answers ({"message": ...});
// `kinds` tallies them by error code or by API Gateway's fixed message text.
function open(o, role, pair) {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const ws = new WebSocket(o.url, { headers: { Authorization: `Bearer ${o.token}` } });
    const sock = { ws, role, peerOnline: false, errors: 0, kinds: new Map(), onProbe: () => {}, connectMs: 0, joinMs: 0 };
    let tOpen = 0;
    let joined = false;
    const timer = setTimeout(() => reject(new ProbeError(`${role}: no $joined within 15 s`)), 15000);
    ws.onopen = () => {
      tOpen = performance.now();
      ws.send(JSON.stringify({ t: "join", role, pair }));
    };
    ws.onerror = () => {
      if (!joined) {
        clearTimeout(timer);
        reject(new ProbeError(`${role}: connection refused or failed`));
      }
    };
    ws.onclose = (e) => {
      if (!joined) {
        clearTimeout(timer);
        reject(new ProbeError(`${role}: closed ${Number(e.code)} before joining`));
      } else if (!sock.closing) {
        console.error(`${role} socket closed ${e.code}`);
      }
    };
    ws.onmessage = (ev) => {
      let m;
      try {
        m = JSON.parse(ev.data);
      } catch {
        countError(sock, "not json");
        return;
      }
      if (m.t === "probe") return sock.onProbe(m, ev.data);
      if (m.t === "$peer") sock.peerOnline = m.online;
      else if (m.t === "$error" && !joined) {
        clearTimeout(timer);
        reject(new ProbeError(`${role}: the relay refused the join (${errorKind(`$error ${m.code}`)})`));
      } else if (m.t === "$error") countError(sock, `$error ${m.code}`);
      else if (m.t === undefined && "message" in m) countError(sock, m.message);
      else if (m.t === "$joined" && !joined) {
        joined = true;
        clearTimeout(timer);
        sock.connectMs = tOpen - t0;
        sock.joinMs = performance.now() - tOpen;
        resolve(sock);
      }
    };
  });
}

// Only short plain-text kinds are kept, so an unexpected answer cannot carry an id into the output.
function errorKind(kind) {
  return typeof kind === "string" && /^[$A-Za-z -]{1,40}$/.test(kind) ? kind : "other";
}

function countError(sock, kind) {
  const k = errorKind(kind);
  sock.errors++;
  sock.kinds.set(k, (sock.kinds.get(k) ?? 0) + 1);
}

function kinds(...socks) {
  const all = new Map();
  for (const s of socks) for (const [k, n] of s?.kinds ?? []) all.set(k, (all.get(k) ?? 0) + n);
  return all.size ? ` (${[...all].map(([k, n]) => `${k}: ${n}`).join(", ")})` : "";
}

function keepalive(...socks) {
  return setInterval(() => {
    for (const s of socks) if (s.ws.readyState === 1) s.ws.send('{"t":"ping"}');
  }, 30000);
}

async function waitFor(pred, ms) {
  const end = performance.now() + ms;
  while (!pred() && performance.now() < end) await sleep(10);
  return pred();
}

function closeAll(...socks) {
  for (const s of socks) {
    if (!s) continue;
    s.closing = true;
    s.ws.close(1000);
  }
}

function padFor(o) {
  return "x".repeat(Math.max(0, o.size - 40));
}

// Echo host: sends every probe frame back and records the order they arrived in.
async function echoHost(o, pair) {
  const host = await open(o, "host", pair);
  host.order = new Reorder();
  host.onProbe = (m, raw) => {
    if (m.i >= 0) host.order.see(m.i);
    host.ws.send(raw);
  };
  return host;
}

async function runLatency(o) {
  const pair = o.pair ?? randomBytes(8).toString("hex");
  const host = o.pair ? undefined : await echoHost(o, pair);
  const phone = await open(o, "phone", pair);
  const timer = keepalive(...[host, phone].filter(Boolean));
  if (!(await waitFor(() => phone.peerOnline, 10000))) throw new ProbeError("the echo host is not online for this pair");

  const pad = padFor(o);
  const sent = new Map();
  const rtts = [];
  const order = new Reorder();
  phone.onProbe = (m) => {
    if (!sent.has(m.i)) return;
    rtts.push(performance.now() - sent.get(m.i));
    sent.delete(m.i);
    order.see(m.i);
  };
  // Warm-up frames, not counted: the first invocations may be cold.
  for (let i = -WARM_UP; i < 0; i++) {
    phone.ws.send(JSON.stringify({ t: "probe", i, pad }));
    await sleep(o.interval);
  }
  for (let i = 0; i < o.count; i++) {
    sent.set(i, performance.now());
    phone.ws.send(JSON.stringify({ t: "probe", i, pad }));
    await sleep(o.interval);
  }
  await waitFor(() => rtts.length === o.count, o.wait);
  clearInterval(timer);
  closeAll(host, phone);

  const s = rtts.sort((a, b) => a - b);
  const f = (x) => (x === undefined ? "-" : x.toFixed(1));
  const lost = o.count - rtts.length;
  const errors = phone.errors + (host?.errors ?? 0);
  console.log(
    [
      o.label,
      `connect ${phone.connectMs.toFixed(0)}ms`,
      `join ${phone.joinMs.toFixed(0)}ms`,
      `rtt p50 ${f(percentile(s, 50))} p95 ${f(percentile(s, 95))} p99 ${f(percentile(s, 99))} max ${f(s.at(-1))} ms`,
      `lost ${lost}/${o.count}`,
      `reorder max displacement phone->host ${host ? host.order.maxDisplacement : "-"}, round trip ${order.maxDisplacement}`,
      `late frames ${order.late}`,
      `error answers ${errors}${kinds(phone, host)}`,
    ].join(" | "),
  );
  return lost === 0 && errors === 0 ? 0 : 1;
}

async function runOverload(o) {
  const pair = randomBytes(8).toString("hex");
  const host = await open(o, "host", pair);
  const phone = await open(o, "phone", pair);
  if (!(await waitFor(() => host.peerOnline, 10000))) throw new ProbeError("the phone did not come online");

  const pad = padFor(o);
  const order = new Reorder();
  phone.onProbe = (m) => order.see(m.i);
  const start = new Date();
  const t0 = performance.now();
  let i = 0;
  while (i < o.count) {
    const due = Math.min(o.count, Math.floor(((performance.now() - t0) * o.rate) / 1000) + 1);
    for (; i < due; i++) host.ws.send(JSON.stringify({ t: "probe", i, pad }));
    if (i < o.count) await sleep(1);
  }
  const sendMs = performance.now() - t0;
  await waitFor(() => order.received === o.count, o.wait);
  const end = new Date();
  closeAll(host, phone);

  console.log(
    [
      o.label,
      `sent ${o.count}`,
      `received ${order.received}`,
      `lost ${o.count - order.received}`,
      `host error answers ${host.errors}${kinds(host)}`,
      `phone error answers ${phone.errors}${kinds(phone)}`,
      `reorder max displacement ${order.maxDisplacement}`,
      `send time ${sendMs.toFixed(0)}ms`,
      `window ${start.toISOString()} .. ${end.toISOString()}`,
    ].join(" | "),
  );
  console.error("Read the relay function's Lambda Throttles (Sum) and ConcurrentExecutions (Maximum) for that window.");
  return 0;
}

async function runHost(o) {
  const pair = o.pair ?? randomBytes(8).toString("hex");
  const host = await echoHost(o, pair);
  console.error(`host joined, pair ${pair}; echoing until Ctrl-C`);
  keepalive(host);
  return new Promise((resolve) => host.ws.addEventListener("close", () => resolve(1)));
}

if (import.meta.main) {
  // An error thrown in a socket callback is reported by its kind too, never by its message or stack.
  for (const event of ["uncaughtException", "unhandledRejection"]) {
    process.on(event, (err) => {
      console.error(`probe: failed (${errorKind(err?.name)})`);
      process.exit(1);
    });
  }
  const o = options();
  try {
    const run = { latency: runLatency, overload: runOverload, host: runHost }[o.mode];
    process.exit(await run(o));
  } catch (err) {
    console.error(err instanceof ProbeError ? `probe: ${err.message}` : `probe: failed (${errorKind(err?.name)})`);
    process.exit(1);
  }
}
