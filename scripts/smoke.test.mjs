// smoke.mjs against a local server that refuses every upgrade: the negative
// checks pass, the positive ones fail, and the credential never shows up in
// the output.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createServer } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), "smoke.mjs");

function refusingServer() {
  const srv = createServer((sock) => {
    sock.on("data", () => sock.end("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"));
    sock.on("error", () => {});
  });
  return new Promise((resolve) => srv.listen(0, "127.0.0.1", () => resolve(srv)));
}

function run(args, fd3) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [SCRIPT, ...args], { stdio: ["ignore", "pipe", "pipe", "pipe"] });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    if (fd3 !== undefined) child.stdio[3].end(fd3);
    child.on("close", (code) => resolve({ code, out }));
  });
}

test("negative_checks_pass_positive_fail_and_no_credential_printed", async () => {
  const srv = await refusingServer();
  try {
    const url = `ws://127.0.0.1:${srv.address().port}/`;
    const token = randomBytes(32).toString("base64url");
    const { code, out } = await run(["--url", url, "--direct-url", url, "--token-fd", "3"], token + "\n");
    assert.equal(code, 1);
    assert.match(out, /PASS no credential is refused \(status 403\)/);
    assert.match(out, /PASS execute-api without the origin header is refused/);
    assert.match(out, /FAIL host joins through the relay URL: upgrade refused with status 403/);
    assert.ok(!out.includes(token), "the credential is not printed");
  } finally {
    srv.close();
  }
});

test("without_a_credential_positive_checks_are_skipped", async () => {
  const srv = await refusingServer();
  try {
    const url = `ws://127.0.0.1:${srv.address().port}/`;
    const { code, out } = await run(["--url", url, "--direct-url", url]);
    assert.equal(code, 0);
    assert.match(out, /SKIP positive checks: no credential given/);
    // Without the real credential a refusal proves nothing about the origin header.
    assert.match(out, /PASS execute-api without the origin header is refused \(random credential\)/);
    assert.match(out, /SKIP execute-api with a forged origin header is refused: needs the credential/);
    assert.match(out, /smoke: 4 passed, 0 failed, 2 skipped/);
  } finally {
    srv.close();
  }
});

test("a malformed credential is refused without echoing it", async () => {
  const { code, out } = await run(["--url", "wss://x.invalid", "--direct-url", "wss://x.invalid", "--token-fd", "3"], "not-a-credential");
  assert.equal(code, 2);
  assert.ok(!out.includes("not-a-credential"));
});

function runFds(args, fds) {
  return new Promise((resolve) => {
    const stdio = ["ignore", "pipe", "pipe", "pipe", "pipe", "pipe"];
    const child = spawn(process.execPath, [SCRIPT, ...args], { stdio });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    for (const [fd, text] of Object.entries(fds)) child.stdio[fd].end(text);
    child.on("close", (code) => resolve({ code, out }));
  });
}

test("old_origin_value_is_checked_with_the_credential", async () => {
  const srv = await refusingServer();
  try {
    const url = `ws://127.0.0.1:${srv.address().port}/`;
    const token = randomBytes(32).toString("base64url");
    const origin = randomBytes(32).toString("base64url");
    const withToken = await runFds(["--url", url, "--direct-url", url, "--token-fd", "3", "--old-origin-fd", "5"], { 3: token, 5: origin });
    assert.match(withToken.out, /PASS execute-api with the previous origin value is refused \(status 403\)/);
    assert.ok(!withToken.out.includes(origin), "the origin value is not printed");
    const without = await runFds(["--url", url, "--direct-url", url, "--old-origin-fd", "5"], { 5: origin });
    assert.equal(without.code, 0);
    assert.match(without.out, /SKIP execute-api with the previous origin value is refused: needs the credential/);
  } finally {
    srv.close();
  }
});
