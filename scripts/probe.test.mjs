// probe.mjs: the statistics helpers, and whole runs against a small local
// relay (node:net) that speaks the join / $joined / $peer / forward subset of
// the protocol and can reorder or drop forwarded frames.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { percentile, Reorder } from "./probe.mjs";

const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), "probe.mjs");
const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

test("percentile_is_nearest_rank", () => {
  const s = Array.from({ length: 100 }, (_, i) => i + 1);
  assert.equal(percentile(s, 50), 50);
  assert.equal(percentile(s, 95), 95);
  assert.equal(percentile(s, 99), 99);
  assert.equal(percentile(s, 100), 100);
  assert.equal(percentile([7], 50), 7);
  assert.equal(percentile([1, 2, 3, 4], 50), 2);
  assert.equal(percentile([1, 2, 3, 4], 95), 4);
  assert.equal(percentile([], 50), undefined);
});

test("reorder_counts_how_far_a_frame_arrives_behind_the_highest_seen", () => {
  const r = new Reorder();
  for (const i of [0, 1, 2, 3]) r.see(i);
  assert.equal(r.maxDisplacement, 0);
  assert.equal(r.late, 0);

  const s = new Reorder();
  for (const i of [0, 3, 1, 2, 6, 4, 5, 2]) s.see(i);
  // 1 arrives behind 3 (2), 2 behind 3 (1), 4 behind 6 (2), 5 behind 6 (1); the second 2 is a duplicate.
  assert.equal(s.maxDisplacement, 2);
  assert.equal(s.late, 4);
  assert.equal(s.duplicates, 1);
  assert.equal(s.received, 7);

  const gap = new Reorder();
  for (const i of [0, 1, 5, 6]) gap.see(i); // a gap is loss, not reordering
  assert.equal(gap.maxDisplacement, 0);
  assert.equal(gap.received, 4);
});

function frame(opcode, payload) {
  const len = payload.length;
  const head = len < 126 ? Buffer.alloc(2) : Buffer.alloc(4);
  head[0] = 0x80 | opcode;
  if (len < 126) head[1] = len;
  else {
    head[1] = 126;
    head.writeUInt16BE(len, 2);
  }
  return Buffer.concat([head, payload]);
}

// A relay for one pair: checks "Bearer <token>", answers join with $joined and
// $peer, forwards everything else to the other seat. `shuffle` holds back every
// third forwarded frame by 30 ms (out of order); `dropEvery` drops every n-th
// forwarded frame and answers the sender as API Gateway does when it throttles.
function relay(token, { shuffle = false, dropEvery = 0 } = {}) {
  const seats = {};
  let forwarded = 0;
  const send = (sock, obj) => sock.writable && sock.write(frame(1, Buffer.from(JSON.stringify(obj))));
  const srv = createServer((sock) => {
    let buf = Buffer.alloc(0);
    let upgraded = false;
    let role;
    sock.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (!upgraded) {
        const end = buf.indexOf("\r\n\r\n");
        if (end < 0) return;
        const lines = buf.subarray(0, end).toString().split("\r\n");
        buf = buf.subarray(end + 4);
        const headers = Object.fromEntries(
          lines.slice(1).map((l) => [l.slice(0, l.indexOf(":")).toLowerCase(), l.slice(l.indexOf(":") + 1).trim()]),
        );
        if (headers.authorization !== `Bearer ${token}`) {
          sock.end("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
          return;
        }
        const accept = createHash("sha1").update(headers["sec-websocket-key"] + GUID).digest("base64");
        sock.write(
          `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
        );
        upgraded = true;
      }
      for (;;) {
        if (buf.length < 2) return;
        const opcode = buf[0] & 0x0f;
        let len = buf[1] & 0x7f;
        let off = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          off = 4;
        } else if (len === 127) {
          if (buf.length < 10) return;
          len = Number(buf.readBigUInt64BE(2));
          off = 10;
        }
        const mask = buf.subarray(off, off + 4);
        off += 4;
        if (buf.length < off + len) return;
        const payload = Buffer.from(buf.subarray(off, off + len));
        for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
        buf = buf.subarray(off + len);
        if (opcode === 8) {
          sock.end(frame(8, payload.subarray(0, 2)));
          return;
        }
        if (opcode !== 1) continue;
        const text = payload.toString();
        const m = JSON.parse(text);
        if (m.t === "join") {
          role = m.role;
          seats[role] = sock;
          send(sock, { t: "$joined" });
          const other = seats[role === "host" ? "phone" : "host"];
          if (other && !other.destroyed) {
            send(other, { t: "$peer", online: true });
            send(sock, { t: "$peer", online: true });
          }
        } else if (m.t === "ping") {
          send(sock, { t: "$pong" });
        } else {
          const n = ++forwarded;
          const peer = seats[role === "host" ? "phone" : "host"];
          if (dropEvery && n % dropEvery === 0) {
            send(sock, { message: "Too Many Requests", connectionId: "c", requestId: "r" });
            continue;
          }
          const out = frame(1, Buffer.from(text));
          if (shuffle && n % 3 === 0) setTimeout(() => peer.writable && peer.write(out), 30);
          else peer.write(out);
        }
      }
    });
    sock.on("error", () => {});
  });
  return new Promise((resolve) => {
    srv.listen(0, "127.0.0.1", () => resolve({ srv, url: `ws://127.0.0.1:${srv.address().port}/` }));
  });
}

function run(args, fd3) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [SCRIPT, ...args], { stdio: ["ignore", "pipe", "pipe", "pipe"] });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    // The probe may exit on a usage error before it reads fd 3.
    child.stdio[3].on("error", () => {});
    if (fd3 !== undefined) child.stdio[3].end(fd3);
    child.on("close", (code) => resolve({ code, out }));
  });
}

async function withRelay(opts, fn) {
  const token = randomBytes(32).toString("base64url");
  const { srv, url } = await relay(token, opts);
  try {
    await fn({ token, url });
  } finally {
    srv.close();
  }
}

test("latency_run_reports_percentiles_and_displacement", async () => {
  await withRelay({ shuffle: true }, async ({ token, url }) => {
    const r = await run(["latency", "--url", url, "--token-fd", "3", "--count", "30", "--interval", "5"], token);
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /rtt p50 [\d.]+ p95 [\d.]+ p99 [\d.]+ max [\d.]+ ms/);
    assert.match(r.out, /lost 0\/30/);
    const d = /reorder max displacement phone->host (\d+), round trip (\d+)/.exec(r.out);
    assert.ok(d, r.out);
    assert.ok(Number(d[1]) > 0 && Number(d[2]) > 0, "the shuffling relay reorders frames");
    assert.ok(!r.out.includes(token), "credential printed");
    assert.ok(!r.out.includes(url), "URL printed");
  });
});

test("latency_run_with_loss_fails", async () => {
  await withRelay({ dropEvery: 7 }, async ({ token, url }) => {
    const r = await run(
      ["latency", "--url", url, "--token-fd", "3", "--count", "20", "--interval", "5", "--wait", "500"],
      token,
    );
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, /lost [1-9]\d*\/20/);
    assert.match(r.out, /error answers [1-9]\d* \(Too Many Requests: [1-9]\d*\)/);
    assert.ok(!r.out.includes(token));
  });
});

test("overload_run_reports_sent_and_received", async () => {
  await withRelay({ dropEvery: 4 }, async ({ token, url }) => {
    const r = await run(
      ["overload", "--url", url, "--token-fd", "3", "--count", "40", "--rate", "400", "--wait", "500"],
      token,
    );
    assert.equal(r.code, 0, r.out);
    // No warm-up in an overload run: every 4th of the 40 frames is dropped.
    assert.match(r.out, /sent 40 \| received 30 \| lost 10 \| host error answers 10 \(Too Many Requests: 10\) \| phone error answers 0 \|/);
    assert.match(r.out, /window \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z \.\. \d{4}-\d\d-\d\dT/);
    assert.ok(!r.out.includes(token));
  });
});

test("wrong_credential_and_bad_arguments_are_refused", async () => {
  await withRelay({}, async ({ url }) => {
    const other = randomBytes(32).toString("base64url");
    const r = await run(["latency", "--url", url, "--token-fd", "3", "--count", "3"], other);
    assert.equal(r.code, 1, r.out);
    assert.ok(!r.out.includes(other));

    const noFd = await run(["latency", "--url", url]);
    assert.equal(noFd.code, 2);
    assert.match(noFd.out, /--token-fd/);

    const junk = await run(["latency", "--url", url, "--token-fd", "3"], "not a credential\n");
    assert.equal(junk.code, 2);
    assert.ok(!junk.out.includes("not a credential"));

    const mode = await run(["flood", "--url", url, "--token-fd", "3"], other);
    assert.equal(mode.code, 2);
  });
});

test("plain_ws_is_accepted_only_for_loopback_hosts", async () => {
  const token = randomBytes(32).toString("base64url");
  for (const url of ["ws://relay.example.com/", "ws://10.0.0.1:8080/", "wss://bad host/"]) {
    const r = await run(["latency", "--url", url, "--token-fd", "3"], token);
    assert.equal(r.code, 2, `${url}: ${r.out}`);
    assert.match(r.out, /--url must be/);
    assert.ok(!r.out.includes(url), "URL printed");
  }
  // Loopback over ws:// gets past the argument checks (nothing listens on port 9).
  for (const url of ["ws://127.0.0.1:9/", "ws://localhost:9/", "ws://[::1]:9/"]) {
    const r = await run(["latency", "--url", url, "--token-fd", "3", "--count", "1"], token);
    assert.equal(r.code, 1, `${url}: ${r.out}`);
    assert.match(r.out, /phone|host/);
  }
});

test("unexpected_errors_print_a_fixed_kind_not_their_message", async () => {
  const token = randomBytes(32).toString("base64url");
  // The WebSocket constructor refuses a URL with a fragment: not one of the probe's own errors.
  const r = await run(["latency", "--url", "ws://127.0.0.1:9/path-marker#frag-marker", "--token-fd", "3"], token);
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /probe: failed \(SyntaxError\)/);
  assert.ok(!r.out.includes("marker"), r.out);
  assert.ok(!r.out.includes(token));
});
