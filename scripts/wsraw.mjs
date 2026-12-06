// A minimal WebSocket client over node:tls (wss://) or node:net (ws://), for
// the smoke test and the probe. Unlike the built-in WebSocket it can split a
// text message into frames of a chosen size, reports the HTTP status of a
// refused upgrade, and reports the close code the server sent.
//
// It never prints anything; errors carry the status line, never the request,
// so a credential passed in `headers` cannot end up in a message.
import { createHash, randomBytes } from "node:crypto";
import { connect as netConnect } from "node:net";
import { connect as tlsConnect } from "node:tls";

const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HEAD = 16384;

/** The server answered the upgrade with something other than 101. */
export class HandshakeError extends Error {
  constructor(status, message) {
    super(message);
    this.name = "HandshakeError";
    this.status = status;
  }
}

/**
 * Opens a WebSocket. Resolves once the server accepted the upgrade; rejects
 * with HandshakeError (with `.status`) when it refused, or a plain Error on a
 * network failure or timeout.
 */
export function connect(url, { headers = {}, timeoutMs = 10000 } = {}) {
  const u = new URL(url);
  const secure = u.protocol === "wss:";
  if (!secure && u.protocol !== "ws:") throw new Error(`not a WebSocket URL scheme: ${u.protocol}`);
  const host = u.hostname;
  const port = Number(u.port || (secure ? 443 : 80));
  const key = randomBytes(16).toString("base64");

  return new Promise((resolve, reject) => {
    const sock = secure
      ? tlsConnect({ host, port, servername: host, ALPNProtocols: ["http/1.1"] })
      : netConnect({ host, port });
    let head = Buffer.alloc(0);
    let settled = false;
    const fail = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.destroy();
      reject(err);
    };
    const timer = setTimeout(() => fail(new Error(`upgrade timed out after ${timeoutMs} ms`)), timeoutMs);

    sock.once(secure ? "secureConnect" : "connect", () => {
      const lines = [
        `GET ${u.pathname}${u.search} HTTP/1.1`,
        `Host: ${u.host}`,
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Key: ${key}`,
        "Sec-WebSocket-Version: 13",
        ...Object.entries(headers).map(([name, value]) => `${name}: ${value}`),
      ];
      sock.write(lines.join("\r\n") + "\r\n\r\n");
    });
    sock.on("error", (err) => fail(new Error(`connection failed: ${err.code ?? err.message}`)));
    sock.on("close", () => fail(new HandshakeError(0, "closed during the upgrade")));

    const onData = (chunk) => {
      head = Buffer.concat([head, chunk]);
      const end = head.indexOf("\r\n\r\n");
      if (end < 0) {
        if (head.length > MAX_HEAD) fail(new Error("upgrade response too long"));
        return;
      }
      sock.off("data", onData);
      const lines = head.subarray(0, end).toString("latin1").split("\r\n");
      const rest = head.subarray(end + 4);
      const status = Number(/^HTTP\/1\.[01] (\d{3})/.exec(lines[0])?.[1] ?? 0);
      if (status !== 101) return fail(new HandshakeError(status, `upgrade refused: ${lines[0].slice(0, 80)}`));
      const accept = lines
        .slice(1)
        .find((l) => l.toLowerCase().startsWith("sec-websocket-accept:"))
        ?.slice(21)
        .trim();
      const expected = createHash("sha1").update(key + GUID).digest("base64");
      if (accept !== expected) return fail(new HandshakeError(status, "bad Sec-WebSocket-Accept"));
      settled = true;
      clearTimeout(timer);
      sock.removeAllListeners("close");
      sock.removeAllListeners("error");
      resolve(new RawSocket(sock, rest));
    };
    sock.on("data", onData);
  });
}

function encode(opcode, payload, fin) {
  const len = payload.length;
  const ext = len < 126 ? 0 : len < 65536 ? 2 : 8;
  const out = Buffer.alloc(2 + ext + 4 + len);
  out[0] = (fin ? 0x80 : 0) | opcode;
  if (ext === 0) out[1] = 0x80 | len;
  else if (ext === 2) {
    out[1] = 0x80 | 126;
    out.writeUInt16BE(len, 2);
  } else {
    out[1] = 0x80 | 127;
    out.writeBigUInt64BE(BigInt(len), 2);
  }
  const mask = randomBytes(4);
  mask.copy(out, 2 + ext);
  const at = 2 + ext + 4;
  for (let i = 0; i < len; i++) out[at + i] = payload[i] ^ mask[i & 3];
  return out;
}

class RawSocket {
  #sock;
  #buf;
  #parts = [];
  #partOpcode = 0;
  #queue = [];
  #waiters = [];
  #closed = null;
  #closeSent = false;
  #resolveClosed;
  /** Resolves with `{ code, reason }` once the socket is closed (code 1006 when no close frame came). */
  closed;

  constructor(sock, rest) {
    this.#sock = sock;
    this.#buf = Buffer.alloc(0);
    this.closed = new Promise((resolve) => (this.#resolveClosed = resolve));
    sock.on("data", (chunk) => this.#onData(chunk));
    sock.on("error", () => this.#finish(1006, ""));
    sock.on("close", () => this.#finish(1006, ""));
    if (rest.length) this.#onData(rest);
  }

  /** Sends one text message, split into frames of at most `frameSize` bytes when given. */
  send(text, { frameSize } = {}) {
    if (this.#closed || this.#closeSent) throw new Error("socket closed");
    const data = Buffer.from(text, "utf8");
    const size = frameSize && frameSize > 0 ? frameSize : Math.max(data.length, 1);
    const frames = [];
    for (let i = 0; i === 0 || i < data.length; i += size) {
      frames.push(encode(i === 0 ? 1 : 0, data.subarray(i, i + size), i + size >= data.length));
    }
    this.#sock.write(Buffer.concat(frames));
  }

  /** The next text message. Rejects when the socket closes first or after `timeoutMs`. */
  next(timeoutMs = 10000) {
    if (this.#queue.length) return Promise.resolve(this.#queue.shift());
    if (this.#closed) return Promise.reject(new Error(`socket closed (${this.#closed.code})`));
    return new Promise((resolve, reject) => {
      const waiter = { resolve, reject };
      waiter.timer = setTimeout(() => {
        this.#waiters.splice(this.#waiters.indexOf(waiter), 1);
        reject(new Error(`no message within ${timeoutMs} ms`));
      }, timeoutMs);
      this.#waiters.push(waiter);
    });
  }

  /** Starts a normal close; `closed` resolves when the server answers or the socket ends. */
  close(code = 1000) {
    if (this.#closed || this.#closeSent) return;
    this.#closeSent = true;
    const body = Buffer.alloc(2);
    body.writeUInt16BE(code);
    this.#sock.write(encode(8, body, true));
    setTimeout(() => this.#sock.destroy(), 3000).unref();
  }

  #onData(chunk) {
    this.#buf = Buffer.concat([this.#buf, chunk]);
    for (;;) {
      const b = this.#buf;
      if (b.length < 2) return;
      const fin = (b[0] & 0x80) !== 0;
      const opcode = b[0] & 0x0f;
      let len = b[1] & 0x7f;
      let off = 2;
      if (len === 126) {
        if (b.length < 4) return;
        len = b.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (b.length < 10) return;
        len = Number(b.readBigUInt64BE(2));
        off = 10;
      }
      if ((b[1] & 0x80) !== 0) off += 4; // a server must not mask; skip the key if it did
      if (b.length < off + len) return;
      const payload = b.subarray(off, off + len);
      this.#buf = b.subarray(off + len);
      this.#onFrame(fin, opcode, Buffer.from(payload));
    }
  }

  #onFrame(fin, opcode, payload) {
    if (opcode === 8) {
      const code = payload.length >= 2 ? payload.readUInt16BE(0) : 1005;
      const reason = payload.subarray(2).toString("utf8");
      if (!this.#closeSent) {
        this.#closeSent = true;
        this.#sock.write(encode(8, payload.subarray(0, 2), true));
      }
      this.#finish(code, reason);
      this.#sock.end();
      return;
    }
    if (opcode === 9) {
      if (!this.#closeSent) this.#sock.write(encode(10, payload, true));
      return;
    }
    if (opcode === 10) return;
    if (opcode !== 0) this.#partOpcode = opcode;
    this.#parts.push(payload);
    if (!fin) return;
    const data = Buffer.concat(this.#parts);
    this.#parts = [];
    if (this.#partOpcode !== 1) return; // binary: not used by the relay
    const text = data.toString("utf8");
    const waiter = this.#waiters.shift();
    if (waiter) {
      clearTimeout(waiter.timer);
      waiter.resolve(text);
    } else this.#queue.push(text);
  }

  #finish(code, reason) {
    if (this.#closed) return;
    this.#closed = { code, reason };
    for (const waiter of this.#waiters.splice(0)) {
      clearTimeout(waiter.timer);
      waiter.reject(new Error(`socket closed (${code})`));
    }
    this.#resolveClosed(this.#closed);
  }
}
