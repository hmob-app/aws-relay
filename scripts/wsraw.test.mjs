// wsraw against a local WebSocket server built on node:net, which records the
// frames it receives so the tests can see how a message was split.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:net";
import { connect, HandshakeError } from "./wsraw.mjs";

const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function frame(opcode, payload, fin = true) {
  const len = payload.length;
  const head = len < 126 ? Buffer.alloc(2) : len < 65536 ? Buffer.alloc(4) : Buffer.alloc(10);
  head[0] = (fin ? 0x80 : 0) | opcode;
  if (len < 126) head[1] = len;
  else if (len < 65536) {
    head[1] = 126;
    head.writeUInt16BE(len, 2);
  } else {
    head[1] = 127;
    head.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([head, payload]);
}

// Echoes every text message back in 16 KB frames. "close <code>" makes it close
// with that code. A request without "x-test: ok" is refused with 403.
function server() {
  const frames = [];
  const srv = createServer((sock) => {
    let buf = Buffer.alloc(0);
    let upgraded = false;
    let parts = [];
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
        if (headers["x-test"] !== "ok") {
          sock.end("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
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
        const fin = (buf[0] & 0x80) !== 0;
        const opcode = buf[0] & 0x0f;
        const masked = (buf[1] & 0x80) !== 0;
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
        const mask = masked ? buf.subarray(off, off + 4) : null;
        if (masked) off += 4;
        if (buf.length < off + len) return;
        const payload = Buffer.from(buf.subarray(off, off + len));
        if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
        buf = buf.subarray(off + len);
        frames.push({ fin, opcode, masked, length: len });
        if (opcode === 8) {
          sock.end(frame(8, payload.subarray(0, 2)));
          return;
        }
        if (opcode === 1 || opcode === 0) {
          parts.push(payload);
          if (!fin) continue;
          const text = Buffer.concat(parts).toString();
          parts = [];
          const m = /^close (\d+)$/.exec(text);
          if (m) {
            const body = Buffer.alloc(2);
            body.writeUInt16BE(Number(m[1]));
            sock.end(frame(8, Buffer.concat([body, Buffer.from("bye")])));
            return;
          }
          const data = Buffer.from(text);
          for (let i = 0; i < data.length; i += 16384) {
            const last = i + 16384 >= data.length;
            sock.write(frame(i === 0 ? 1 : 0, data.subarray(i, i + 16384), last));
          }
        }
      }
    });
    sock.on("error", () => {});
  });
  return new Promise((resolve) => {
    srv.listen(0, "127.0.0.1", () => resolve({ srv, frames, url: `ws://127.0.0.1:${srv.address().port}/` }));
  });
}

test("sends_fragmented_message", async () => {
  const { srv, frames, url } = await server();
  try {
    const ws = await connect(url, { headers: { "x-test": "ok" } });
    const text = JSON.stringify({ t: "data", x: randomBytes(50 * 1024).toString("hex") });
    assert.ok(text.length > 100 * 1024);
    ws.send(text, { frameSize: 16384 });
    assert.equal(await ws.next(), text);

    const data = frames.filter((f) => f.opcode !== 8);
    assert.equal(data.length, Math.ceil(text.length / 16384));
    assert.ok(data.every((f) => f.masked), "client frames are masked");
    assert.ok(data.every((f) => f.length <= 16384));
    assert.equal(data[0].opcode, 1);
    assert.ok(data.slice(1).every((f) => f.opcode === 0), "continuation frames");
    assert.ok(data.slice(0, -1).every((f) => !f.fin) && data.at(-1).fin);

    ws.send("short");
    assert.equal(await ws.next(), "short");
    ws.close();
    assert.equal((await ws.closed).code, 1000);
  } finally {
    srv.close();
  }
});

test("reports_close_code", async () => {
  const { srv, url } = await server();
  try {
    const ws = await connect(url, { headers: { "x-test": "ok" } });
    ws.send("close 1008");
    assert.deepEqual(await ws.closed, { code: 1008, reason: "bye" });
    await assert.rejects(ws.next(), /closed/);
  } finally {
    srv.close();
  }
});

test("reports_refused_upgrade_status", async () => {
  const { srv, url } = await server();
  try {
    await assert.rejects(connect(url), (err) => err instanceof HandshakeError && err.status === 403);
  } finally {
    srv.close();
  }
});
