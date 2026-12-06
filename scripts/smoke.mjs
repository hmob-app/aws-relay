#!/usr/bin/env node
// Post-deploy smoke test of a relay. Prints one line per check and exits
// non-zero when any check fails.
//
//   node scripts/smoke.mjs --url wss://<relay> --direct-url wss://<api>.execute-api.<region>.amazonaws.com/$default \
//     [--token-fd 3] [--old-token-fd 4] [--old-origin-fd 5]
//
// The negative checks always run. The positive ones need the plaintext
// credential, read from the given file descriptor (never argv or the
// environment); without it they are skipped with a notice. --old-token-fd
// adds the check that a rotated-out credential is refused, --old-origin-fd
// (with the credential) the check that a rotated-out origin value is refused.
//
// Nothing here prints a credential: check lines carry only names, statuses,
// close codes and protocol message types.
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { connect, HandshakeError } from "./wsraw.mjs";

const TIMEOUT_MS = 15000;
const FRAME = 16 * 1024;
const BIG = 100 * 1024;
const CREDENTIAL = /^[A-Za-z0-9_-]{43}$/;

function usage(msg) {
  console.error(`smoke: ${msg}`);
  console.error("usage: smoke.mjs --url URL --direct-url URL [--token-fd N] [--old-token-fd N] [--old-origin-fd N]");
  process.exit(2);
}

function readCredential(fdText, name, what = "credential") {
  if (fdText === undefined) return undefined;
  if (!/^\d+$/.test(fdText) || Number(fdText) < 3) usage(`${name} must be a file descriptor number >= 3`);
  let text;
  try {
    text = readFileSync(Number(fdText), "utf8").trim();
  } catch (err) {
    usage(`cannot read ${name} (${err.code ?? "error"})`);
  }
  if (!CREDENTIAL.test(text)) usage(`${name} does not hold a 43-character base64url ${what}`);
  return text;
}

let args;
try {
  args = parseArgs({
    options: {
      url: { type: "string" },
      "direct-url": { type: "string" },
      "token-fd": { type: "string" },
      "old-token-fd": { type: "string" },
      "old-origin-fd": { type: "string" },
    },
    strict: true,
    allowPositionals: false,
  }).values;
} catch (err) {
  usage(err.message);
}
for (const name of ["url", "direct-url"]) {
  if (!args[name]) usage(`--${name} is required`);
  if (!/^wss?:\/\//.test(args[name])) usage(`--${name} must be a ws:// or wss:// URL`);
}
const url = args.url;
const directUrl = args["direct-url"];
const token = readCredential(args["token-fd"], "--token-fd");
const oldToken = readCredential(args["old-token-fd"], "--old-token-fd");
const oldOrigin = readCredential(args["old-origin-fd"], "--old-origin-fd", "origin value");
if (token && oldToken && token === oldToken) usage("--old-token-fd holds the current credential");

const results = { pass: 0, fail: 0, skip: 0 };

async function check(name, fn) {
  try {
    const note = await fn();
    results.pass++;
    console.log(`PASS ${name}${note ? ` (${note})` : ""}`);
    return true;
  } catch (err) {
    results.fail++;
    console.log(`FAIL ${name}: ${err.message}`);
    return false;
  }
}

function skip(name, why) {
  results.skip++;
  console.log(`SKIP ${name}: ${why}`);
}

const fakeCredential = () => randomBytes(32).toString("base64url");
const bearer = (credential) => ({ Authorization: `Bearer ${credential}` });

/** The upgrade must be refused with 401 or 403. */
async function refused(target, headers) {
  let ws;
  try {
    ws = await connect(target, { headers, timeoutMs: TIMEOUT_MS });
  } catch (err) {
    if (err instanceof HandshakeError && (err.status === 401 || err.status === 403)) return `status ${err.status}`;
    throw new Error(err instanceof HandshakeError ? `expected 401/403, got status ${err.status}` : err.message);
  }
  ws.close();
  throw new Error("the upgrade was accepted");
}

async function open(headers) {
  try {
    return await connect(url, { headers, timeoutMs: TIMEOUT_MS });
  } catch (err) {
    throw new Error(err instanceof HandshakeError ? `upgrade refused with status ${err.status}` : err.message);
  }
}

// Short, credential-free description of a received message.
function describe(text) {
  try {
    const msg = JSON.parse(text);
    return msg && typeof msg.t === "string" ? `${msg.t}${msg.code ? ` ${msg.code}` : ""}` : "non-protocol message";
  } catch {
    return "non-JSON message";
  }
}

/** Reads until `wanted` arrives verbatim, skipping presence messages unless they are what is wanted. */
async function expect(ws, wanted, label) {
  for (;;) {
    let text;
    try {
      text = await ws.next(TIMEOUT_MS);
    } catch (err) {
      throw new Error(`waiting for ${label}: ${err.message}`);
    }
    if (text === wanted) return;
    const kind = describe(text);
    if (kind === "$peer" && !wanted.startsWith('{"t":"$peer"')) continue;
    throw new Error(`waiting for ${label}: got ${kind}${text.length > 200 ? ` of ${text.length} bytes` : ""}`);
  }
}

const JOINED = '{"t":"$joined"}';
const ONLINE = '{"t":"$peer","online":true}';
const join = (role, pair) => JSON.stringify({ t: "join", role, pair });
const data = (size) => JSON.stringify({ t: "smoke", x: randomBytes(Math.ceil(size / 2)).toString("hex").slice(0, size) });

// --- Always: refused without the right credential and origin.
await check("no credential is refused", () => refused(url, {}));
await check("wrong credential is refused", () => refused(url, bearer(fakeCredential())));
await check("wrong scheme is refused", () => refused(url, { Authorization: `Basic ${token ?? fakeCredential()}` }));
// Without the real credential a refusal would not show that the origin header is what is checked.
await check(`execute-api without the origin header is refused${token ? "" : " (random credential)"}`, () =>
  refused(directUrl, bearer(token ?? fakeCredential())),
);
if (token) {
  await check("execute-api with a forged origin header is refused", () =>
    refused(directUrl, { ...bearer(token), "x-hmob-origin": fakeCredential() }),
  );
} else {
  skip("execute-api with a forged origin header is refused", "needs the credential (--token-fd)");
}
if (oldToken) await check("the previous credential is refused", () => refused(url, bearer(oldToken)));
if (oldOrigin && token) {
  await check("execute-api with the previous origin value is refused", () =>
    refused(directUrl, { ...bearer(token), "x-hmob-origin": oldOrigin }),
  );
} else if (oldOrigin) {
  skip("execute-api with the previous origin value is refused", "needs the credential (--token-fd)");
}

// --- With the credential: the relay works end to end.
if (!token) {
  skip("positive checks", "no credential given (--token-fd); only the negative checks ran");
} else {
  const pair = randomBytes(8).toString("hex");
  const sockets = [];
  const track = (ws) => (sockets.push(ws), ws);
  let host, phone, phone2;
  try {
    const joined = await check("host joins through the relay URL", async () => {
      host = track(await open(bearer(token)));
      host.send(join("host", pair));
      await expect(host, JOINED, "$joined");
    });
    await check("header names in lower case are accepted", async () => {
      const ws = track(await open({ authorization: `Bearer ${token}` }));
      ws.send('{"t":"ping"}');
      await expect(ws, '{"t":"$pong"}', "$pong");
      ws.close();
    });
    const paired =
      joined &&
      (await check("phone joins and both sides see $peer online", async () => {
        phone = track(await open(bearer(token)));
        phone.send(join("phone", pair));
        await expect(phone, JOINED, "$joined");
        await expect(phone, ONLINE, "$peer online at the phone");
        await expect(host, ONLINE, "$peer online at the host");
      }));
    if (paired) {
      await check("echo round trip host -> phone -> host", async () => {
        const out = data(64);
        host.send(out);
        await expect(phone, out, "the host's message");
        const back = data(64);
        phone.send(back);
        await expect(host, back, "the phone's message");
      });
      await check(`${BIG / 1024} KB message in ${FRAME / 1024} KB frames, host -> phone`, async () => {
        const big = data(BIG);
        host.send(big, { frameSize: FRAME });
        await expect(phone, big, "the large message");
        return `${Math.ceil(big.length / FRAME)} frames`;
      });
      await check(`${BIG / 1024} KB message in ${FRAME / 1024} KB frames, phone -> host`, async () => {
        const big = data(BIG);
        phone.send(big, { frameSize: FRAME });
        await expect(host, big, "the large message");
        return `${Math.ceil(big.length / FRAME)} frames`;
      });
      await check("a second phone takes the seat and the first is closed", async () => {
        phone2 = track(await open(bearer(token)));
        phone2.send(join("phone", pair));
        await expect(phone2, JOINED, "$joined");
        const closed = await Promise.race([
          phone.closed,
          new Promise((_, reject) => setTimeout(() => reject(new Error("the first phone stayed open")), TIMEOUT_MS)),
        ]);
        // API Gateway closes a socket removed with DeleteConnection with 1000.
        if (closed.code !== 1000) throw new Error(`the first phone closed with ${closed.code}, expected 1000`);
        const out = data(64);
        host.send(out);
        await expect(phone2, out, "the host's message at the second phone");
        return "first phone closed with 1000";
      });
    } else {
      skip("message checks", "the phone did not pair");
    }
  } finally {
    for (const ws of sockets) ws.close();
    await Promise.race([
      Promise.all(sockets.map((ws) => ws.closed)),
      new Promise((resolve) => setTimeout(resolve, 3000)),
    ]);
  }
}

console.log(`smoke: ${results.pass} passed, ${results.fail} failed, ${results.skip} skipped`);
process.exit(results.fail ? 1 : 0);
