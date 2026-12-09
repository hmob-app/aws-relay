// deploy.sh against stand-ins for `npx sst`, `aws`, `hmob`, the smoke test and
// the build tools: what it deploys, what it hands to hmob, which account-wide
// changes it makes, and that the credential, the origin value and their digests
// never show up in a command line or in the output.
//
// The script runs from a copy of the repository layout in a temporary directory
// (scripts/deploy.sh, scripts/sweep.mjs, a stand-in scripts/smoke.mjs), with a
// PATH holding only the stand-ins, node and the system directories: no real AWS
// CLI, SST or cargo is reachable.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ACCOUNT = "111122223333";
const CREDENTIAL = /^[A-Za-z0-9_-]{43}$/;
const digestOf = (credential) => createHash("sha256").update(`Bearer ${credential}`).digest("hex");
const DEFAULTS = JSON.parse(readFileSync(join(HERE, "..", "defaults.json"), "utf8"));
const WAF_ARN = `arn:aws:wafv2:us-east-1:${ACCOUNT}:global/webacl/relay-acl/0123abcd-0123-4567-89ab-0123456789ab`;
const WAF_OK = JSON.stringify([{ Field: { FieldType: "SINGLE_HEADER", FieldKeys: ["authorization"] }, Action: "SUBSTITUTION" }]);
// The settings deploy.sh hands sst.config.ts, from one deploy's environment.
const settingsEnv = (env) => Object.fromEntries(Object.entries(env).filter(([k]) => k.startsWith("HMOB_")));

// `npx --no-install sst ...`: a secret store per stage, a "live" copy of what the
// last deploy applied, and the outputs file the real `sst deploy` writes.
const FAKE_NPX = `#!/usr/bin/env node
const fs = require("node:fs");
const S = process.env.FAKE_STATE;
let args = process.argv.slice(2);
fs.appendFileSync(S + "/argv.log", "npx " + args.join(" ") + "\\n");
if (args[0] === "--no-install") args.shift();
if (args.shift() !== "sst") { console.error("unexpected npx call"); process.exit(9); }
const stage = args.includes("--stage") ? args[args.indexOf("--stage") + 1] : "(none)";
const storeFile = S + "/secrets-" + stage + ".json";
const read = (f, d) => (fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, "utf8")) : d);
const store = read(storeFile, {});
const cmd = args.slice(0, 2).join(" ");
if (cmd === "secret list") {
  if (process.env.FAKE_LIST_FAIL === "network") {
    console.error("✕  aws: operation error SSM: GetParameter, https response error StatusCode: 400, api error ThrottlingException: Rate exceeded");
    process.exit(1);
  }
  if (process.env.FAKE_LIST_FAIL === "garbage") { console.log("Something went wrong (not a list)"); process.exit(0); }
  if (!Object.keys(store).length) { console.log("✕  No secrets found"); process.exit(1); }
  console.log("# hmob-aws-relay/" + stage);
  for (const k of Object.keys(store).sort()) console.log(k + "=" + store[k]);
} else if (cmd === "secret load") {
  const file = args[2];
  const mode = fs.statSync(file).mode & 0o777;
  fs.appendFileSync(S + "/loads.log", JSON.stringify({ file, mode }) + "\\n");
  const loadNo = fs.readFileSync(S + "/loads.log", "utf8").split("\\n").filter(Boolean).length;
  fs.writeFileSync(S + "/loading-" + loadNo, "");
  if (Number(process.env.FAKE_LOAD_SLEEP_AT || 0) === loadNo) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1500);
  if (Number(process.env.FAKE_LOAD_FAIL_AT || 0) === loadNo) { console.error("✕  Failed to load secrets"); process.exit(1); }
  for (const line of fs.readFileSync(file, "utf8").split("\\n")) {
    const m = /^([A-Za-z]+)=(.*)$/.exec(line);
    if (m) store[m[1]] = m[2];
  }
  fs.writeFileSync(storeFile, JSON.stringify(store));
} else if (cmd === "secret remove") {
  delete store[args[2]];
  fs.writeFileSync(storeFile, JSON.stringify(store));
} else if (args[0] === "deploy") {
  if (process.env.HMOB_RELAY_TOKEN) { console.error("the credential reached sst's environment"); process.exit(9); }
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.startsWith("HMOB_") || k === "AWS_REGION" || k === "PATH"));
  fs.appendFileSync(S + "/env.log", JSON.stringify(env) + "\\n");
  const failAt = Number(process.env.FAKE_DEPLOY_FAIL_AT || 0);
  const n = (read(S + "/deploy-count.json", 0)) + 1;
  fs.writeFileSync(S + "/deploy-count.json", JSON.stringify(n));
  fs.writeFileSync(S + "/deploying-" + n, "");
  if (process.env.FAKE_DEPLOY_SLEEP) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Number(process.env.FAKE_DEPLOY_SLEEP));
  if (failAt === n) { console.error("✕  Failed: something broke"); process.exit(1); }
  // The checks sst.config.ts makes.
  const values = (store.OriginAccept || "").split(",");
  if (!/^[0-9a-f]{64}$/.test(store.TokenDigest || "") || !/^[A-Za-z0-9_-]{43}$/.test(store.OriginValue || "") ||
      !values.every((v) => /^[A-Za-z0-9_-]{43}$/.test(v)) || !values.includes(store.OriginValue)) {
    console.error("✕  bad secrets"); process.exit(1);
  }
  const live = read(S + "/live.json", {});
  live[stage] = { ...store };
  fs.writeFileSync(S + "/live.json", JSON.stringify(live));
  // The two functions with the reservations sst.config.ts gives them.
  const functions = read(S + "/functions.json", {});
  functions[stage] = [
    { FunctionName: "hmob-aws-relay-" + stage + "-RelayFunction-abc", LoggingConfig: { LogGroup: "/aws/lambda/hmob-aws-relay-" + stage + "-relay" },
      reserved: Number(process.env.HMOB_CONCURRENCY) },
    { FunctionName: "hmob-aws-relay-" + stage + "-AuthorizerFunction-abc", LoggingConfig: { LogGroup: "/aws/lambda/hmob-aws-relay-" + stage + "-authorizer" },
      reserved: Number(process.env.HMOB_AUTH_CONCURRENCY) },
  ];
  fs.writeFileSync(S + "/functions.json", JSON.stringify(functions));
  const outputs = {
    distributionId: "E1EXAMPLE",
    edgeUrl: "wss://d0example.cloudfront.net",
    executeApiUrl: "wss://api0example.execute-api.ap-northeast-1.amazonaws.com/$default",
    gen: store.TokenDigest.slice(0, 16),
    mgmtEndpoint: "https://api0example.execute-api.ap-northeast-1.amazonaws.com/$default",
    table: "hmob-aws-relay-" + stage + "-TableTable-abc",
    url: process.env.HMOB_DOMAIN ? "wss://" + process.env.HMOB_DOMAIN : "wss://d0example.cloudfront.net",
  };
  fs.mkdirSync(".sst", { recursive: true });
  if (process.env.FAKE_BAD_OUTPUTS) delete outputs.url;
  fs.writeFileSync(".sst/outputs.json", JSON.stringify(outputs));
  console.log("✓  Complete");
  for (const [k, v] of Object.entries(outputs)) console.log("   " + k + ": " + v);
} else if (args[0] === "remove") {
  const live = read(S + "/live.json", {});
  delete live[stage];
  fs.writeFileSync(S + "/live.json", JSON.stringify(live));
  const functions = read(S + "/functions.json", {});
  delete functions[stage];
  fs.writeFileSync(S + "/functions.json", JSON.stringify(functions));
  console.log("✓  Removed");
} else {
  console.error("unexpected sst call: " + args.join(" ")); process.exit(9);
}
`;

// `aws ...`: only the calls deploy.sh and sweep.mjs make, always --output json.
const FAKE_AWS = `#!/usr/bin/env node
const fs = require("node:fs");
const S = process.env.FAKE_STATE;
const args = process.argv.slice(2);
fs.appendFileSync(S + "/argv.log", "aws " + args.join(" ") + "\\n");
const opt = (name) => (args.includes(name) ? args[args.indexOf(name) + 1] : undefined);
const read = (f, d) => (fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, "utf8")) : d);
const out = (v) => console.log(JSON.stringify(v));
const fail = (msg, code = 254) => { console.error(msg); process.exit(code); };
switch (args[0] + " " + args[1]) {
  case "sts get-caller-identity":
    if (process.env.FAKE_STS_FAIL) fail("Unable to locate credentials. You can configure credentials by running \\"aws configure\\".", 253);
    out({ UserId: "AROAEXAMPLE:me", Account: "${ACCOUNT}",
      Arn: process.env.FAKE_CALLER === "user" ? "arn:aws:iam::${ACCOUNT}:user/alice" : "arn:aws:sts::${ACCOUNT}:assumed-role/Deployer/me" });
    break;
  case "apigateway get-account": {
    const arn = fs.existsSync(S + "/cwrole") ? fs.readFileSync(S + "/cwrole", "utf8") : undefined;
    out(arn ? { cloudwatchRoleArn: arn, throttleSettings: {} } : { throttleSettings: {} });
    break;
  }
  case "apigateway update-account": {
    const mode = process.env.FAKE_UPDATE_ACCOUNT || "";
    if (mode === "denied") fail("An error occurred (AccessDeniedException) when calling the UpdateAccount operation: not authorized");
    if (mode.startsWith("propagation:")) {
      const tries = read(S + "/update-tries.json", 0) + 1;
      fs.writeFileSync(S + "/update-tries.json", JSON.stringify(tries));
      if (tries <= Number(mode.split(":")[1])) fail("An error occurred (BadRequestException) when calling the UpdateAccount operation: The role ARN does not have required permissions set to API Gateway");
    }
    const m = /value=([^,]+)$/.exec(opt("--patch-operations"));
    fs.writeFileSync(S + "/cwrole", m[1]);
    out({ cloudwatchRoleArn: m[1] });
    break;
  }
  case "iam get-role": {
    const role = read(S + "/iam-role.json");
    if (!role) fail("An error occurred (NoSuchEntity) when calling the GetRole operation: The role with name " + opt("--role-name") + " cannot be found.");
    out({ Role: role });
    break;
  }
  case "iam create-role": {
    const trust = JSON.parse(fs.readFileSync(opt("--assume-role-policy-document").replace(/^file:\\/\\//, ""), "utf8"));
    const role = { RoleName: opt("--role-name"), Arn: "arn:aws:iam::${ACCOUNT}:role/" + opt("--role-name"), AssumeRolePolicyDocument: trust, Tags: [Object.fromEntries(opt("--tags").split(",").map((kv) => kv.split("=")).map(([k, v]) => [k, v]))].map((t) => ({ Key: t.Key, Value: t.Value })) };
    fs.writeFileSync(S + "/iam-role.json", JSON.stringify(role));
    out({ Role: role });
    break;
  }
  case "iam attach-role-policy":
    fs.appendFileSync(S + "/attached.log", opt("--policy-arn") + "\\n");
    break;
  case "lambda list-functions":
    out({ Functions: Object.values(read(S + "/functions.json", {})).flat().map(({ reserved, ...f }) => f) });
    break;
  case "lambda get-function-concurrency": {
    const f = Object.values(read(S + "/functions.json", {})).flat().find((x) => x.FunctionName === opt("--function-name"));
    out(f && f.reserved ? { ReservedConcurrentExecutions: f.reserved } : {});
    break;
  }
  case "lambda get-account-settings":
    out({ AccountLimit: { ConcurrentExecutions: 1000, UnreservedConcurrentExecutions: Number(process.env.FAKE_UNRESERVED || 1000) } });
    break;
  case "wafv2 get-web-acl":
    out({ WebACL: { Name: opt("--name"), Id: opt("--id"), DataProtectionConfig: { DataProtections: JSON.parse(process.env.FAKE_WAF_PROTECTIONS || "[]") } }, LockToken: "x" });
    break;
  case "route53 list-hosted-zones-by-name":
    out({ HostedZones: JSON.parse(process.env.FAKE_ZONES || '[{"Id":"/hostedzone/Z1","Name":"example.com.","Config":{"PrivateZone":false}}]') });
    break;
  case "chatbot describe-slack-workspaces":
    out({ SlackWorkspaces: JSON.parse(process.env.FAKE_SLACK_WORKSPACES || '[{"SlackTeamId":"T0123ABCD","SlackTeamName":"Example","State":"ENABLED"}]') });
    break;
  case "cloudfront wait":
    break;
  case "dynamodb scan": {
    const gen = JSON.parse(opt("--expression-attribute-values"))[":gen"].S;
    const conns = read(S + "/conns.json", []);
    out({ Items: conns.filter((c) => c.gen !== gen && !fs.existsSync(S + "/closed-" + encodeURIComponent(c.id))).map((c) => ({ pk: { S: "conn#" + c.id }, gen: { S: c.gen } })), Count: 0, ScannedCount: conns.length });
    break;
  }
  case "apigatewaymanagementapi delete-connection": {
    const id = opt("--connection-id");
    // One file per closed connection: the sweep closes several at once.
    if (!(process.env.FAKE_STUCK || "").split(",").includes(id)) fs.writeFileSync(S + "/closed-" + encodeURIComponent(id), "");
    if ((process.env.FAKE_STUCK || "").split(",").includes(id)) fail("An error occurred (LimitExceededException) when calling the DeleteConnection operation: Rate exceeded");
    if ((process.env.FAKE_GONE || "").split(",").includes(id)) fail("An error occurred (GoneException) when calling the DeleteConnection operation: ");
    break;
  }
  default:
    fail("unexpected aws call: " + args.join(" "), 9);
}
`;

// hmob: \`relay configure\` stores the url and the token from the environment.
const FAKE_HMOB = `#!/usr/bin/env bash
set -eu
S="$FAKE_STATE"
printf 'hmob %s\\n' "$*" >> "$S/argv.log"
case "$1 $2" in
  "relay configure")
    url="$4"
    token="\${HMOB_RELAY_TOKEN:-$(cat "$S/hmob-token" 2>/dev/null || true)}"
    [ -n "$token" ] || { echo "pass --token or set HMOB_RELAY_TOKEN" >&2; exit 2; }
    printf '%s' "$url" > "$S/hmob-url"; printf '%s' "$token" > "$S/hmob-token"
    echo "relay configured: $url" ;;
  "relay status")
    echo "relay url:   $(cat "$S/hmob-url" 2>/dev/null || echo '(not configured)')"
    echo "relay token: set" ;;
  *) exit 9 ;;
esac
`;

// The smoke test: records its arguments and the credentials it was handed.
const FAKE_SMOKE = `import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
const S = process.env.FAKE_STATE;
const args = process.argv.slice(2);
appendFileSync(S + "/argv.log", "smoke " + args.join(" ") + "\\n");
const n = Number(readFileSync(S + "/smoke-count", { encoding: "utf8", flag: "a+" }) || 0) + 1;
writeFileSync(S + "/smoke-count", String(n));
for (const name of ["--token-fd", "--old-token-fd", "--old-origin-fd"]) {
  const i = args.indexOf(name);
  if (i >= 0) writeFileSync(S + "/smoke" + name.slice(1, -3), readFileSync(Number(args[i + 1]), "utf8"));
}
if (!args.includes("--token-fd")) console.log("SKIP positive checks: no credential given (--token-fd); only the negative checks ran");
console.log("smoke: 5 passed, 0 failed, 0 skipped");
process.exit(process.env.FAKE_SMOKE_FAIL ? 1 : 0);
`;

const RECORD = (name) => `#!/usr/bin/env bash\nprintf '${name} %s\\n' "$*" >> "$FAKE_STATE/argv.log"\n`;

function fixture() {
  const dir = mkdtempSync(join(tmpdir(), "hmob-aws-deploy-"));
  const bin = join(dir, "bin");
  const repo = join(dir, "repo");
  const state = join(dir, "state");
  const home = join(dir, "home");
  for (const d of [bin, join(repo, "scripts"), join(repo, "node_modules", "sst"), state, home]) mkdirSync(d, { recursive: true });
  copyFileSync(join(HERE, "deploy.sh"), join(repo, "scripts", "deploy.sh"));
  copyFileSync(join(HERE, "sweep.mjs"), join(repo, "scripts", "sweep.mjs"));
  copyFileSync(join(HERE, "deploy-lib.mjs"), join(repo, "scripts", "deploy-lib.mjs"));
  copyFileSync(join(HERE, "..", "defaults.json"), join(repo, "defaults.json"));
  writeFileSync(join(repo, "scripts", "smoke.mjs"), FAKE_SMOKE);
  const fakes = {
    npx: FAKE_NPX,
    aws: FAKE_AWS,
    hmob: FAKE_HMOB,
    cargo: RECORD("cargo"),
    "cargo-lambda": RECORD("cargo-lambda"),
    zig: RECORD("zig"),
    sleep: RECORD("sleep"),
  };
  for (const [name, body] of Object.entries(fakes)) {
    writeFileSync(join(bin, name), body);
    chmodSync(join(bin, name), 0o755);
  }
  // By default the account already has an API Gateway CloudWatch role (most do).
  writeFileSync(join(state, "cwrole"), `arn:aws:iam::${ACCOUNT}:role/someone-elses-apigw-logs`);

  const tmp = join(dir, "tmp");
  mkdirSync(tmp);
  const envOf = (extra) => ({
    PATH: `${bin}:${dirname(process.execPath)}:/usr/bin:/bin`,
    HOME: home,
    TMPDIR: tmp,
    FAKE_STATE: state,
    AWS_REGION: "ap-northeast-1",
    ...extra,
  });
  const script = join(repo, "scripts", "deploy.sh");
  const run = (args, extra = {}, { bash = [] } = {}) => {
    const r = spawnSync("bash", [...bash, script, ...args], { cwd: dir, env: envOf(extra), encoding: "utf8" });
    return { code: r.status, out: r.stdout + r.stderr };
  };
  // Runs the script in the background; `onDeploy(child)` is called once the
  // stand-in sst deploy number `deployNumber` has started, then each
  // `[marker, fn]` of `more` once that state file exists, in turn.
  // With `{ group: true }` the script leads its own process group, so a test can
  // signal the whole group as a terminal's Ctrl-C does (`process.kill(-child.pid)`).
  const runAsync = (args, extra, deployNumber, onDeploy, more = [], { group = false } = {}) =>
    new Promise((resolve) => {
      const child = spawn("bash", [script, ...args], { cwd: dir, env: envOf(extra), detached: group });
      let out = "";
      child.stdout.on("data", (d) => (out += d));
      child.stderr.on("data", (d) => (out += d));
      const steps = [[`deploying-${deployNumber}`, onDeploy], ...more];
      const poll = setInterval(() => {
        if (steps.length && existsSync(join(state, steps[0][0]))) steps.shift()[1](child);
        if (!steps.length) clearInterval(poll);
      }, 20);
      child.on("close", (code, signal) => {
        clearInterval(poll);
        resolve({ code, signal, out });
      });
    });
  const pendingFiles = () => readdirSync(tmp).filter((n) => n.startsWith("hmob-relay-credential."));
  const read = (name) => (existsSync(join(state, name)) ? readFileSync(join(state, name), "utf8") : "");
  const lines = (name) => read(name).split("\n").filter(Boolean);
  const store = (stage = "prod") => JSON.parse(read(`secrets-${stage}.json`) || "{}");
  const settings = (stage = "prod") => JSON.parse(store(stage).Settings || "{}");
  const live = (stage = "prod") => JSON.parse(read("live.json") || "{}")[stage];
  const deploys = () => lines("argv.log").filter((l) => /^npx --no-install sst deploy /.test(l));
  const envs = () => lines("env.log").map((l) => JSON.parse(l));
  // Every value that must never appear in argv or output.
  const secrets = (...extra) => {
    const s = store();
    return [s.TokenDigest, s.OriginValue, ...(s.OriginAccept || "").split(","), read("hmob-token"), ...pendingFiles().map((n) => readFileSync(join(tmp, n), "utf8")), ...extra].filter(Boolean);
  };
  const assertClean = (r, ...extra) => {
    for (const v of secrets(...extra)) {
      assert.ok(!read("argv.log").includes(v), "a secret value appeared in a command line");
      assert.ok(!r.out.includes(v), "a secret value was printed");
    }
  };
  return { dir, state, home, tmp, run, runAsync, pendingFiles, read, lines, store, settings, live, deploys, envs, assertClean, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

function withFixture(fn) {
  return () => {
    const f = fixture();
    try {
      fn(f);
    } finally {
      f.cleanup();
    }
  };
}

function tokenFile(f, credential) {
  const p = join(f.home, "relay-token");
  if (credential !== undefined) {
    writeFileSync(p, credential, { mode: 0o600 });
    chmodSync(p, 0o600);
  }
  return p;
}

test("first_deploy_generates_credential_and_configures_hmob", withFixture((f) => {
  const r = f.run([]);
  assert.equal(r.code, 0, r.out);
  const token = f.read("hmob-token");
  assert.match(token, CREDENTIAL);
  assert.equal(f.read("hmob-url"), "wss://d0example.cloudfront.net");
  const s = f.store();
  assert.equal(s.TokenDigest, digestOf(token));
  assert.match(s.OriginValue, CREDENTIAL);
  assert.notEqual(s.OriginValue, token);
  assert.equal(s.OriginAccept, s.OriginValue);
  assert.deepEqual(f.live(), s, "the deploy ran with the loaded secrets");
  // hmob got the credential through its environment only.
  assert.ok(f.lines("argv.log").some((l) => l === "hmob relay configure --url wss://d0example.cloudfront.net"));
  f.assertClean(r);
  // The secrets went in from a mode-600 file that is gone afterwards.
  for (const { file, mode } of f.lines("loads.log").map((l) => JSON.parse(l))) {
    assert.equal(mode, 0o600);
    assert.ok(!existsSync(file), "a secrets file was left behind");
  }
  // Smoke ran with the new credential, after CloudFront finished deploying.
  assert.equal(f.read("smoke-token"), token);
  const log = f.lines("argv.log");
  const wait = log.findIndex((l) => l.startsWith("aws cloudfront wait distribution-deployed --id E1EXAMPLE"));
  const smoke = log.findIndex((l) => l.startsWith("smoke "));
  assert.ok(wait >= 0 && smoke > wait, "smoke must run after the distribution is deployed");
  assert.match(log[smoke], /--url wss:\/\/d0example\.cloudfront\.net --direct-url wss:\/\/api0example\.execute-api\.ap-northeast-1\.amazonaws\.com\/\$default --token-fd 3/);
  assert.match(r.out, /account 111122223333, region ap-northeast-1/);
  assert.match(r.out, /hmob add "My phone"/);
}));

test("account_and_region_are_printed_before_anything_changes", withFixture((f) => {
  const r = f.run([]);
  assert.equal(r.code, 0, r.out);
  const log = f.lines("argv.log");
  assert.ok(log[0].startsWith("aws sts get-caller-identity"), log[0]);
  assert.ok(r.out.indexOf("account 111122223333") < r.out.indexOf("Complete"));
}));

test("redeploy_keeps_credential", withFixture((f) => {
  assert.equal(f.run([]).code, 0);
  const before = f.store();
  const token = f.read("hmob-token");
  const r = f.run([]);
  assert.equal(r.code, 0, r.out);
  assert.equal(f.deploys().length, 2);
  assert.equal(f.lines("loads.log").length, 1, "a plain re-deploy loaded secrets again");
  assert.deepEqual(f.store(), before);
  assert.equal(f.read("hmob-token"), token);
  assert.equal(f.lines("argv.log").filter((l) => l.startsWith("hmob relay configure")).length, 1);
  assert.match(r.out, /this host's configuration is unchanged/);
  f.assertClean(r);
}));

test("transient_aws_failure_never_rotates", withFixture((f) => {
  assert.equal(f.run([]).code, 0);
  const before = f.store();
  for (const failure of ["network", "garbage"]) {
    const r = f.run([], { FAKE_LIST_FAIL: failure });
    assert.equal(r.code, 1, failure + "\n" + r.out);
    assert.match(r.out, /could not read the stage's secrets/);
    assert.equal(f.deploys().length, 1, "deployed after a failed secret check");
    assert.equal(f.lines("loads.log").length, 1, "loaded secrets after a failed secret check");
    assert.deepEqual(f.store(), before);
  }
}));

test("credentials_failure_stops_before_any_change", withFixture((f) => {
  const r = f.run([], { FAKE_STS_FAIL: "1" });
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /no AWS credentials/);
  assert.equal(f.deploys().length, 0);
  assert.equal(f.lines("argv.log").filter((l) => l.startsWith("npx")).length, 0);
}));

test("iam_user_access_keys_refused", withFixture((f) => {
  const r = f.run([], { FAKE_CALLER: "user" });
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /temporary credentials/);
  assert.equal(f.deploys().length, 0);
}));

test("refuses_host_configured_for_other_relay", withFixture((f) => {
  // A plain re-deploy: the stored credential belongs to the other relay.
  assert.equal(f.run([]).code, 0);
  writeFileSync(join(f.state, "hmob-url"), "wss://other-relay.example.com");
  let r = f.run([]);
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /--rotate/);
  assert.equal(f.read("hmob-url"), "wss://other-relay.example.com");
  f.assertClean(r);
  // A first deploy of another stage is refused before anything is deployed.
  const deploysBefore = f.deploys().length;
  r = f.run(["--stage", "second"]);
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /configured for wss:\/\/other-relay\.example\.com/);
  assert.equal(f.deploys().length, deploysBefore);
  assert.deepEqual(f.store("second"), {});
  assert.equal(f.read("hmob-url"), "wss://other-relay.example.com");
  // --rotate switches it, as the user asked.
  r = f.run(["--rotate"]);
  assert.equal(r.code, 0, r.out);
  assert.equal(f.read("hmob-url"), "wss://d0example.cloudfront.net");
  assert.equal(digestOf(f.read("hmob-token")), f.store().TokenDigest);
}));

test("skip_hmob_with_token_file_writes_credential_mode_600", withFixture((f) => {
  const path = tokenFile(f);
  const r = f.run(["--skip-hmob", "--token-file", path]);
  assert.equal(r.code, 0, r.out);
  const token = readFileSync(path, "utf8");
  assert.match(token, CREDENTIAL);
  assert.equal(statSync(path).mode & 0o777, 0o600);
  assert.equal(digestOf(token), f.store().TokenDigest);
  assert.equal(f.lines("argv.log").filter((l) => l.startsWith("hmob")).length, 0, "hmob was invoked");
  assert.equal(f.read("smoke-token"), token);
  assert.match(r.out, /wss:\/\/d0example\.cloudfront\.net/);
  f.assertClean(r, token);
  // A re-deploy reads it back for the full smoke test, and keeps it.
  const again = f.run(["--skip-hmob", "--token-file", path, "--require-full-smoke"]);
  assert.equal(again.code, 0, again.out);
  assert.equal(readFileSync(path, "utf8"), token);
  assert.equal(f.lines("loads.log").length, 1);
  assert.equal(f.lines("argv.log").filter((l) => l.startsWith("smoke ") && l.includes("--token-fd 3")).length, 2);
}));

test("token_file_checks", withFixture((f) => {
  const path = tokenFile(f);
  assert.equal(f.run(["--skip-hmob", "--token-file", path]).code, 0);
  const token = readFileSync(path, "utf8");
  // Readable by others: refused before anything changes.
  chmodSync(path, 0o644);
  let r = f.run(["--skip-hmob", "--token-file", path]);
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /mode 600/);
  chmodSync(path, 0o600);
  // Another relay's credential: refused, nothing deployed or loaded.
  const other = tokenFile(f, randomBytes(32).toString("base64url"));
  r = f.run(["--skip-hmob", "--token-file", other]);
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /not this relay's credential/);
  assert.equal(f.deploys().length, 1);
  f.assertClean(r, token, readFileSync(other, "utf8"));
  // Not a credential at all.
  writeFileSync(other, "not a credential");
  r = f.run(["--skip-hmob", "--token-file", other]);
  assert.equal(r.code, 1, r.out);
  assert.ok(!r.out.includes("not a credential"));
}));

test("rotate_with_skip_hmob_needs_token_file", withFixture((f) => {
  const r = f.run(["--rotate", "--skip-hmob"]);
  assert.equal(r.code, 2, r.out);
  assert.match(r.out, /--token-file/);
  assert.equal(f.read("argv.log"), "");
}));

test("no_credential_runs_negative_smoke_and_says_so", withFixture((f) => {
  assert.equal(f.run([]).code, 0);
  // Another machine: same stage, no hmob configuration, no token file.
  rmSync(join(f.state, "hmob-url"));
  rmSync(join(f.state, "hmob-token"));
  const before = f.store();
  const r = f.run(["--skip-hmob"]);
  assert.equal(r.code, 0, r.out);
  assert.deepEqual(f.store(), before, "a deploy without the credential rotated it");
  assert.equal(f.lines("loads.log").length, 1);
  const smoke = f.lines("argv.log").filter((l) => l.startsWith("smoke "));
  assert.equal(smoke.length, 2);
  assert.ok(!smoke[1].includes("--token-fd"));
  assert.match(r.out, /positive smoke checks skipped/);
}));

test("require_full_smoke_without_credential_fails", withFixture((f) => {
  assert.equal(f.run([]).code, 0);
  const r = f.run(["--skip-hmob", "--require-full-smoke"]);
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /--require-full-smoke/);
  assert.equal(f.deploys().length, 1, "deployed although the full smoke test could not run");
}));

test("smoke_failure_fails_the_deploy_but_keeps_the_credential", withFixture((f) => {
  const r = f.run([], { FAKE_SMOKE_FAIL: "1" });
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /smoke test failed/);
  assert.equal(digestOf(f.read("hmob-token")), f.store().TokenDigest);
}));

test("existing_cloudwatch_role_is_not_overwritten", withFixture((f) => {
  const r = f.run([]);
  assert.equal(r.code, 0, r.out);
  assert.equal(f.read("cwrole"), `arn:aws:iam::${ACCOUNT}:role/someone-elses-apigw-logs`);
  const log = f.read("argv.log");
  assert.doesNotMatch(log, /^aws iam /m);
  assert.doesNotMatch(log, /update-account/);
}));

test("missing_cloudwatch_role_is_created_once", withFixture((f) => {
  rmSync(join(f.state, "cwrole"));
  let r = f.run([]);
  assert.equal(r.code, 0, r.out);
  const role = JSON.parse(f.read("iam-role.json"));
  assert.equal(role.RoleName, "hmob-relay-apigateway-logs");
  assert.deepEqual(role.AssumeRolePolicyDocument, {
    Version: "2012-10-17",
    Statement: [
      {
        Effect: "Allow",
        Principal: { Service: "apigateway.amazonaws.com" },
        Action: "sts:AssumeRole",
        Condition: { StringEquals: { "aws:SourceAccount": ACCOUNT } },
      },
    ],
  });
  assert.deepEqual(role.Tags, [{ Key: "hmob:relay", Value: "apigateway-logs" }]);
  assert.equal(f.read("attached.log"), "arn:aws:iam::aws:policy/service-role/AmazonAPIGatewayPushToCloudWatchLogs\n");
  assert.equal(f.read("cwrole"), `arn:aws:iam::${ACCOUNT}:role/hmob-relay-apigateway-logs`);
  // Set before the stack is deployed (sst.config.ts refuses to create its own).
  const log = f.lines("argv.log");
  assert.ok(log.findIndex((l) => l.includes("update-account")) < log.findIndex((l) => l.includes("sst deploy")));
  r = f.run([]);
  assert.equal(r.code, 0, r.out);
  assert.equal(f.lines("argv.log").filter((l) => l.startsWith("aws iam create-role")).length, 1);
  assert.equal(f.lines("argv.log").filter((l) => l.includes("update-account")).length, 1);
}));

test("missing_cloudwatch_role_reuses_own_role_from_another_region", withFixture((f) => {
  rmSync(join(f.state, "cwrole"));
  writeFileSync(join(f.state, "iam-role.json"), JSON.stringify({ RoleName: "hmob-relay-apigateway-logs", Arn: `arn:aws:iam::${ACCOUNT}:role/hmob-relay-apigateway-logs`, Tags: [{ Key: "hmob:relay", Value: "apigateway-logs" }] }));
  const r = f.run([]);
  assert.equal(r.code, 0, r.out);
  assert.doesNotMatch(f.read("argv.log"), /create-role/);
  // Re-attaching the policy (idempotent) repairs a role left without it.
  assert.equal(f.read("attached.log"), "arn:aws:iam::aws:policy/service-role/AmazonAPIGatewayPushToCloudWatchLogs\n");
  assert.equal(f.read("cwrole"), `arn:aws:iam::${ACCOUNT}:role/hmob-relay-apigateway-logs`);
  // A role of that name that this script did not create is not used.
  rmSync(join(f.state, "cwrole"));
  writeFileSync(join(f.state, "iam-role.json"), JSON.stringify({ RoleName: "hmob-relay-apigateway-logs", Arn: `arn:aws:iam::${ACCOUNT}:role/hmob-relay-apigateway-logs` }));
  const other = f.run(["--stage", "two", "--skip-hmob", "--token-file", join(f.home, "two-token")]);
  assert.equal(other.code, 1, other.out);
  assert.match(other.out, /not tagged hmob:relay/);
  assert.equal(f.read("cwrole"), "");
}));

test("low_concurrency_quota_skips_reservation", withFixture((f) => {
  let r = f.run([], { FAKE_UNRESERVED: "150" });
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /reserved concurrency/);
  assert.equal(f.envs()[0].HMOB_CONCURRENCY, "0");
  assert.equal(f.envs()[0].HMOB_AUTH_CONCURRENCY, "0");
  // The stage keeps the reservation it asked for; only this run went without.
  assert.equal(f.settings().concurrency, DEFAULTS.concurrency);
  r = f.run([], { FAKE_UNRESERVED: "1000" });
  assert.equal(r.code, 0, r.out);
  assert.equal(f.envs()[1].HMOB_CONCURRENCY, String(DEFAULTS.concurrency));
  assert.equal(f.envs()[1].HMOB_AUTH_CONCURRENCY, String(DEFAULTS.authConcurrency));
}));

test("concurrency_below_burst_rejected", withFixture((f) => {
  for (const args of [["--burst", "50", "--concurrency", "59"], ["--concurrency", "20"], ["--burst", String(DEFAULTS.concurrency)]]) {
    const r = f.run(args);
    assert.equal(r.code, 2, args.join(" ") + "\n" + r.out);
    assert.match(r.out, /--concurrency/);
  }
  // Checked against the stage's stored settings, before anything changes.
  assert.equal(f.deploys().length, 0);
  assert.equal(f.lines("loads.log").length, 0);
  const r = f.run(["--rate", "80", "--burst", "100", "--concurrency", "110", "--warm", "2"]);
  assert.equal(r.code, 0, r.out);
  const env = f.envs()[0];
  assert.equal(env.HMOB_RATE, "80");
  assert.equal(env.HMOB_BURST, "100");
  assert.equal(env.HMOB_CONCURRENCY, "110");
  assert.equal(env.HMOB_WARM, "2");
  assert.equal(f.run(["--concurrency", "0"]).code, 0);
}));

test("waf_without_authorization_protection_refused", withFixture((f) => {
  const arn = `arn:aws:wafv2:us-east-1:${ACCOUNT}:global/webacl/relay-acl/0123abcd-0123-4567-89ab-0123456789ab`;
  const header = (key, action, extra = {}) => JSON.stringify([{ Field: { FieldType: "SINGLE_HEADER", FieldKeys: [key] }, Action: action, ...extra }]);
  for (const protections of ["[]", header("x-other", "SUBSTITUTION"), header("authorization", "SUBSTITUTION", { ExcludeRuleMatchDetails: true })]) {
    const r = f.run(["--waf-arn", arn], { FAKE_WAF_PROTECTIONS: protections });
    assert.equal(r.code, 1, protections + "\n" + r.out);
    assert.match(r.out, /authorization/);
    assert.equal(f.deploys().length, 0);
  }
  assert.match(f.read("argv.log"), /aws wafv2 get-web-acl --scope CLOUDFRONT --region us-east-1 --name relay-acl --id 0123abcd-0123-4567-89ab-0123456789ab/);
  for (const [i, protections] of [header("Authorization", "HASH"), header("authorization", "SUBSTITUTION")].entries()) {
    const r = f.run(["--waf-arn", arn], { FAKE_WAF_PROTECTIONS: protections });
    assert.equal(r.code, 0, r.out);
    assert.equal(f.envs()[i].HMOB_WAF_ARN, arn);
  }
}));

test("domain_needs_a_public_zone", withFixture((f) => {
  let r = f.run(["--domain", "relay.example.com"], { FAKE_ZONES: '[{"Id":"/hostedzone/Z2","Name":"example.com.","Config":{"PrivateZone":true}}]' });
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /public Route 53 hosted zone example\.com/);
  assert.equal(f.deploys().length, 0);
  r = f.run(["--domain", "relay.example.com"]);
  assert.equal(r.code, 0, r.out);
  assert.equal(f.envs()[0].HMOB_DOMAIN, "relay.example.com");
  assert.equal(f.read("hmob-url"), "wss://relay.example.com");
}));

test("alert_and_budget_email_map_to_env", withFixture((f) => {
  const r = f.run(["--alert-email", "ops@example.com", "--budget-email", "billing@example.com"]);
  assert.equal(r.code, 0, r.out);
  assert.equal(f.envs()[0].HMOB_ALERT_EMAIL, "ops@example.com");
  assert.equal(f.envs()[0].HMOB_BUDGET_EMAIL, "billing@example.com");
  // Not passed again: the stage's own settings, never the caller's environment.
  const again = f.run([], { HMOB_ALERT_EMAIL: "stale@example.com", HMOB_RATE: "3" });
  assert.equal(again.code, 0, again.out);
  assert.equal(f.envs()[1].HMOB_ALERT_EMAIL, "ops@example.com");
  assert.equal(f.envs()[1].HMOB_BUDGET_EMAIL, "billing@example.com");
  assert.equal(f.envs()[1].HMOB_RATE, String(DEFAULTS.rate));
  for (const bad of ["ops", "ops@", "a b@example.com", "ops@example"]) {
    assert.equal(f.run(["--alert-email", bad]).code, 2, bad);
  }
  assert.match(f.run(["--help"]).out, /--alert-email ADDR/);
}));

test("slack_maps_to_env_once_the_workspace_is_authorized", withFixture((f) => {
  // A workspace the account has not authorized: refused before anything is deployed or stored.
  let r = f.run(["--slack", "T0456OTHER/C0456EFGH"]);
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /has not authorized Slack workspace T0456OTHER/);
  assert.match(r.out, /invite @Amazon Q/);
  assert.equal(f.deploys().length, 0);
  assert.match(f.read("argv.log"), /aws chatbot describe-slack-workspaces --region us-east-2/);
  r = f.run(["--slack", "T0123ABCD/C0456EFGH"]);
  assert.equal(r.code, 0, r.out);
  assert.equal(f.envs()[0].HMOB_SLACK, "T0123ABCD/C0456EFGH");
  assert.equal(f.settings().slack, "T0123ABCD/C0456EFGH");
  // Kept, and checked again, on a plain re-deploy; the caller's environment never counts.
  r = f.run([], { HMOB_SLACK: "T0999OLD/C0999OLD" });
  assert.equal(r.code, 0, r.out);
  assert.equal(f.envs()[1].HMOB_SLACK, "T0123ABCD/C0456EFGH");
  assert.equal(f.lines("argv.log").filter((l) => l.startsWith("aws chatbot")).length, 3);
  // A workspace authorization that was removed later stops the deploy.
  r = f.run([], { FAKE_SLACK_WORKSPACES: "[]" });
  assert.equal(r.code, 1, r.out);
  assert.equal(f.deploys().length, 2);
  r = f.run(["--no-slack"], { FAKE_SLACK_WORKSPACES: "[]" });
  assert.equal(r.code, 0, r.out);
  assert.equal(f.envs()[2].HMOB_SLACK, "");
  assert.equal(f.settings().slack, undefined);
  for (const bad of ["C0456EFGH", "T0123ABCD/", "https://example.slack.com/archives/C0456EFGH"]) {
    assert.equal(f.run(["--slack", bad]).code, 2, bad);
  }
  assert.match(f.run(["--help"]).out, /--slack TEAM\/CHANNEL/);
}));

test("stage_name_validated", withFixture((f) => {
  for (const stage of ["dev_1", "dev.1", "", "a/b", "dév"]) {
    const r = f.run(["--stage", stage]);
    assert.equal(r.code, 2, JSON.stringify(stage) + "\n" + r.out);
  }
  assert.equal(f.read("argv.log"), "");
  const r = f.run(["--stage", "Dev-2"]);
  assert.equal(r.code, 0, r.out);
  assert.match(f.deploys()[0], /--stage Dev-2$/);
}));

test("rotate_sweeps_twice", withFixture((f) => {
  const path = tokenFile(f);
  assert.equal(f.run(["--skip-hmob", "--token-file", path]).code, 0);
  const old = readFileSync(path, "utf8");
  const oldGen = digestOf(old).slice(0, 16);
  // Two sockets opened with the old credential; one of them is already gone.
  writeFileSync(join(f.state, "conns.json"), JSON.stringify([{ id: "A1=", gen: oldGen }, { id: "B2=", gen: oldGen }]));
  const r = f.run(["--rotate", "--skip-hmob", "--token-file", path], { FAKE_GONE: "B2=" });
  assert.equal(r.code, 0, r.out);
  const token = readFileSync(path, "utf8");
  assert.match(token, CREDENTIAL);
  assert.notEqual(token, old);
  assert.equal(statSync(path).mode & 0o777, 0o600);
  assert.equal(f.store().TokenDigest, digestOf(token));
  assert.equal(f.live().TokenDigest, digestOf(token));
  const log = f.lines("argv.log");
  const deploy = log.lastIndexOf(f.deploys()[1]);
  const scans = log.map((l, i) => (l.startsWith("aws dynamodb scan") ? i : -1)).filter((i) => i >= 0);
  const pause = log.findIndex((l) => l === "sleep 60");
  assert.equal(scans.length, 2, "two sweeps");
  assert.ok(deploy < scans[0] && scans[0] < pause && pause < scans[1], "sweep, wait 60 s, sweep");
  assert.match(log[scans[0]], /--table-name hmob-aws-relay-prod-TableTable-abc --consistent-read/);
  assert.equal(log.filter((l) => l.startsWith("aws apigatewaymanagementapi delete-connection")).length, 2);
  assert.match(log.find((l) => l.includes("delete-connection")), /--endpoint-url https:\/\/api0example\.execute-api\.ap-northeast-1\.amazonaws\.com\/\$default/);
  assert.match(r.out, /2 old-generation connections: 1 closed, 1 already gone/);
  // Smoke: the new credential works and the old one is refused.
  assert.equal(f.read("smoke-token"), token);
  assert.equal(f.read("smoke-old-token"), old);
  assert.match(log.find((l) => l.startsWith("smoke ") && l.includes("--old-token-fd")), /--token-fd 3 --old-token-fd 4/);
  f.assertClean(r, old, token);
  assert.match(r.out, /pair every phone again/);
}));

test("rotate_without_old_credential_skips_old_checks", withFixture((f) => {
  assert.equal(f.run([]).code, 0);
  const old = f.read("hmob-token");
  const r = f.run(["--rotate"]);
  assert.equal(r.code, 0, r.out);
  assert.notEqual(f.read("hmob-token"), old);
  assert.equal(digestOf(f.read("hmob-token")), f.store().TokenDigest);
  assert.match(r.out, /old-credential checks skipped/);
  assert.ok(!f.lines("argv.log").some((l) => l.includes("--old-token-fd")));
  assert.equal(f.lines("argv.log").filter((l) => l.startsWith("aws dynamodb scan")).length, 2);
}));

test("rotate_origin_runs_three_deploys", withFixture((f) => {
  const path = tokenFile(f);
  assert.equal(f.run(["--skip-hmob", "--token-file", path]).code, 0);
  const token = readFileSync(path, "utf8");
  const old = f.store().OriginValue;
  const r = f.run(["--rotate-origin", "--skip-hmob", "--token-file", path]);
  assert.equal(r.code, 0, r.out);
  assert.equal(f.deploys().length, 4);
  const loads = f.lines("loads.log").length;
  assert.equal(loads, 4, "one secret load per rotation step");
  const s = f.store();
  assert.notEqual(s.OriginValue, old);
  assert.match(s.OriginValue, CREDENTIAL);
  assert.equal(s.OriginAccept, s.OriginValue, "the old value is no longer accepted");
  assert.equal(s.TokenDigest, digestOf(token), "the credential is unchanged");
  assert.equal(readFileSync(path, "utf8"), token);
  const log = f.lines("argv.log");
  const d = log.map((l, i) => (l.startsWith("npx --no-install sst deploy") ? i : -1)).filter((i) => i >= 0);
  const waits = log.map((l, i) => (l.startsWith("aws cloudfront wait") ? i : -1)).filter((i) => i >= 0);
  assert.ok(waits.some((w) => w > d[2] && w < d[3]), "CloudFront deployed the new value before the old one is dropped");
  assert.equal(f.read("smoke-old-origin"), old);
  assert.match(log.filter((l) => l.startsWith("smoke ")).at(-1), /--old-origin-fd 5/);
  f.assertClean(r, old, token);
}));

test("rotate_origin_steps_accept_both_values_in_between", withFixture((f) => {
  const path = tokenFile(f);
  assert.equal(f.run(["--skip-hmob", "--token-file", path]).code, 0);
  const old = f.store().OriginValue;
  // Fail the third rotation deploy (deploy 4 overall): the stage must still accept both values.
  const r = f.run(["--rotate-origin", "--skip-hmob", "--token-file", path], { FAKE_DEPLOY_FAIL_AT: "4" });
  assert.equal(r.code, 1, r.out);
  const s = f.store();
  assert.notEqual(s.OriginValue, old);
  assert.deepEqual(s.OriginAccept.split(",").sort(), [old, s.OriginValue].sort());
  assert.deepEqual(f.live(), s, "the secret store matches what the stage runs with");
}));

test("deploy_failure_restores_the_secret_store", withFixture((f) => {
  // First deploy fails: the secret store is emptied again, so the next run is a first deploy.
  let r = f.run([], { FAKE_DEPLOY_FAIL_AT: "1" });
  assert.equal(r.code, 1, r.out);
  assert.deepEqual(f.store(), {});
  assert.equal(f.read("hmob-token"), "");
  assert.equal(f.lines("loads.log").length, 1, "nothing to load back after a failed first deploy, only secrets to remove");
  assert.match(r.out, /put back as they were/);
  // A failed deploy may have applied part of the stack, the authorizer's digest
  // included: the credential is kept, never deleted.
  let kept = keptCredential(r);
  assert.ok(kept, r.out);
  assert.equal(kept.mode, 0o600);
  f.assertClean(r, kept.token);
  // A rotation that fails puts the old digest back in the store, and keeps the new credential.
  assert.equal(f.run([]).code, 0);
  const before = f.store();
  r = f.run(["--rotate"], { FAKE_DEPLOY_FAIL_AT: "3" });
  assert.equal(r.code, 1, r.out);
  assert.deepEqual(f.store(), before);
  assert.equal(digestOf(f.read("hmob-token")), before.TokenDigest);
  kept = keptCredential(r);
  assert.ok(kept, r.out);
  assert.notEqual(digestOf(kept.token), before.TokenDigest);
  f.assertClean(r, kept.token);
  // The same with a token file: it keeps the new credential, the old one is copied beside it.
  const path = tokenFile(f);
  assert.equal(f.run(["--stage", "tf", "--skip-hmob", "--token-file", path]).code, 0);
  const old = readFileSync(path, "utf8");
  const tfBefore = f.store("tf");
  r = f.run(["--stage", "tf", "--rotate", "--skip-hmob", "--token-file", path], { FAKE_DEPLOY_FAIL_AT: "5" });
  assert.equal(r.code, 1, r.out);
  assert.deepEqual(f.store("tf"), tfBefore);
  assert.notEqual(readFileSync(path, "utf8"), old);
  assert.equal(readFileSync(`${path}.old`, "utf8"), old);
  assert.equal(statSync(`${path}.old`).mode & 0o777, 0o600);
  assert.ok(r.out.includes(`${path}.old`), r.out);
  f.assertClean(r, old, readFileSync(path, "utf8"));
}));

test("invalid_arguments_rejected", withFixture((f) => {
  for (const args of [
    ["--domain", "https://relay.example.com"],
    ["--domain", "relay.example.com/p"],
    ["--domain", "Relay.Example.com"],
    ["--domain", "example.com"],
    ["--rate", "0"],
    ["--rate", "x"],
    ["--burst", "-1"],
    ["--warm", "1.5"],
    ["--region", "tokyo"],
    ["--waf-arn", "arn:aws:wafv2:ap-northeast-1:111122223333:regional/webacl/a/0123abcd-0123-4567-89ab-0123456789ab"],
    ["--token-file", ""],
    ["--rotate", "--rotate-origin"],
    ["--delete", "--rotate"],
    ["--delete", "--yes", "--domain", "relay.example.com"],
    ["--yes"],
    ["--domain", "relay.example.com", "--no-domain"],
    ["--no-waf", "--waf-arn", "arn:aws:wafv2:us-east-1:111122223333:global/webacl/a/0123abcd-0123-4567-89ab-0123456789ab"],
    ["--no-domain", "x"],
    ["--stage"],
    ["--bogus"],
  ]) {
    const r = f.run(args);
    assert.equal(r.code, 2, args.join(" ") + "\n" + r.out);
  }
  assert.equal(f.read("argv.log"), "", "an invalid argument reached a tool");
}));

test("missing_prerequisites_are_reported", withFixture((f) => {
  rmSync(join(f.dir, "bin", "cargo-lambda"));
  const r = f.run([]);
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /cargo-lambda/);
  assert.equal(f.deploys().length, 0);
}));

test("zig_from_cargo_lambdas_own_environment_is_accepted", withFixture((f) => {
  // No zig on PATH: refused.
  rmSync(join(f.dir, "bin", "zig"));
  let r = f.run([]);
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /zig/);
  assert.equal(f.deploys().length, 0);
  // cargo-lambda installed as a uv or pipx tool: a link to its environment, whose
  // python3 has the ziglang package.
  const tool = join(f.dir, "tool", "bin");
  mkdirSync(tool, { recursive: true });
  renameSync(join(f.dir, "bin", "cargo-lambda"), join(tool, "cargo-lambda"));
  symlinkSync(join(tool, "cargo-lambda"), join(f.dir, "bin", "cargo-lambda"));
  writeFileSync(join(tool, "python3"), '#!/bin/sh\n[ "$1" = -c ] && [ "$2" = "import ziglang" ]\n');
  chmodSync(join(tool, "python3"), 0o755);
  r = f.run([]);
  assert.equal(r.code, 0, r.out);
  assert.equal(f.deploys().length, 1);
  // The build runs with that environment first on PATH: cargo-lambda's `python3 -m
  // ziglang` takes the python3 on PATH, which must be the one with the package.
  assert.equal(f.envs()[0].PATH.split(":")[0], tool);
}));

test("bash_x_does_not_trace_secrets", withFixture((f) => {
  const r = f.run([], {}, { bash: ["-x"] });
  assert.equal(r.code, 0, r.out);
  f.assertClean(r);
}));

test("delete_keeps_cloudwatch_role", withFixture((f) => {
  rmSync(join(f.state, "cwrole"));
  assert.equal(f.run([]).code, 0);
  const role = f.read("cwrole");
  const before = f.lines("argv.log").length;
  const r = f.run(["--delete", "--yes"]);
  assert.equal(r.code, 0, r.out);
  const log = f.lines("argv.log").slice(before);
  assert.ok(log.includes("npx --no-install sst remove --stage prod"), log.join("\n"));
  assert.ok(!log.some((l) => / iam |update-account/.test(l)), "the delete touched the CloudWatch role");
  assert.equal(f.read("cwrole"), role);
  assert.equal(f.live(), undefined);
  assert.deepEqual(f.store(), {}, "the stage's secrets are removed with it");
  assert.match(r.out, /CloudWatch role/);
}));

test("sweep_retries_and_fails_the_rotation_when_a_socket_stays_open", withFixture((f) => {
  const path = tokenFile(f);
  assert.equal(f.run(["--skip-hmob", "--token-file", path]).code, 0);
  const oldGen = digestOf(readFileSync(path, "utf8")).slice(0, 16);
  writeFileSync(join(f.state, "conns.json"), JSON.stringify([{ id: "C3=", gen: oldGen }]));
  const r = f.run(["--rotate", "--skip-hmob", "--token-file", path], { FAKE_STUCK: "C3=" });
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /LimitExceededException/);
  assert.match(r.out, /the sweep failed/);
  assert.equal(f.lines("argv.log").filter((l) => l.includes("delete-connection --connection-id C3=")).length, 4);
  // The new credential is live and kept.
  assert.equal(digestOf(readFileSync(path, "utf8")), f.store().TokenDigest);
}));

// A credential whose digest may be live must survive every exit.
function keptCredential(r) {
  const m = /is kept in (\S+) \(mode 600\)/.exec(r.out);
  return m && existsSync(m[1]) ? { path: m[1], token: readFileSync(m[1], "utf8"), mode: statSync(m[1]).mode & 0o777 } : undefined;
}

test("rotate_keeps_credential_when_outputs_fail", withFixture((f) => {
  // hmob configured, no token file: the new credential waits in a mode-600 file.
  assert.equal(f.run([]).code, 0);
  const old = f.read("hmob-token");
  let r = f.run(["--rotate"], { FAKE_BAD_OUTPUTS: "1" });
  assert.equal(r.code, 1, r.out);
  const s = f.store();
  const kept = keptCredential(r);
  const restored = s.TokenDigest === digestOf(old);
  assert.ok(restored || (kept && digestOf(kept.token) === s.TokenDigest), "the store holds a digest nobody has the credential for");
  if (kept) assert.equal(kept.mode, 0o600);
  assert.equal(f.read("hmob-token"), old, "hmob changed although the run failed before configuring it");
  f.assertClean(r, kept?.token);
  // With a token file: it holds the credential the store's digest belongs to.
  const path = tokenFile(f);
  assert.equal(f.run(["--stage", "tf", "--skip-hmob", "--token-file", path]).code, 0);
  r = f.run(["--stage", "tf", "--rotate", "--skip-hmob", "--token-file", path], { FAKE_BAD_OUTPUTS: "1" });
  assert.equal(r.code, 1, r.out);
  assert.equal(digestOf(readFileSync(path, "utf8")), f.store("tf").TokenDigest);
  assert.equal(statSync(path).mode & 0o777, 0o600);
}));

test("interrupted_rotate_restores_store", async () => {
  const f = fixture();
  try {
    assert.equal(f.run([]).code, 0);
    const before = f.store();
    const old = f.read("hmob-token");
    const r = await f.runAsync(["--rotate"], { FAKE_DEPLOY_SLEEP: "1500" }, 2, (child) => child.kill("SIGTERM"));
    assert.equal(r.code, 143, r.out);
    assert.match(r.out, /putting them back/);
    assert.deepEqual(f.store(), before, "the secret store was left with the interrupted run's digest");
    assert.equal(f.read("hmob-token"), old);
    // The deploy had started (here it even finished): the stage may run the new digest.
    const kept = keptCredential(r);
    assert.ok(kept, r.out);
    assert.equal(digestOf(kept.token), f.live().TokenDigest);
    f.assertClean(r, kept.token);
  } finally {
    f.cleanup();
  }
});

test("interrupted_first_deploy_with_failed_restore_keeps_credential", async () => {
  const f = fixture();
  try {
    // The restore cannot reach the secret store: the credential must stay on disk.
    const r = await f.runAsync([], { FAKE_DEPLOY_SLEEP: "1500" }, 1, (child) => {
      writeFileSync(join(f.state, "secrets-prod.json"), JSON.stringify(f.store()));
      chmodSync(join(f.state, "secrets-prod.json"), 0o444);
      child.kill("SIGTERM");
    });
    assert.notEqual(r.code, 0, r.out);
    const kept = keptCredential(r);
    assert.ok(kept, r.out);
    assert.equal(kept.mode, 0o600);
    assert.equal(digestOf(kept.token), f.store().TokenDigest);
    assert.ok(!r.out.includes(kept.token));
  } finally {
    f.cleanup();
  }
});

test("redeploy_keeps_reservation_near_quota", withFixture((f) => {
  assert.equal(f.run([], { FAKE_UNRESERVED: "1000" }).code, 0);
  // After the first deploy the account figure already excludes the stage's own two reservations.
  const r = f.run([], { FAKE_UNRESERVED: "150" });
  assert.equal(r.code, 0, r.out);
  assert.equal(f.envs()[1].HMOB_CONCURRENCY, String(DEFAULTS.concurrency), "the stage's own reservation was counted twice");
  assert.doesNotMatch(r.out, /without\s+reserved concurrency/);
  assert.equal(f.lines("argv.log").filter((l) => l.startsWith("aws lambda get-function-concurrency")).length, 2);
}));

test("update_account_retries_only_propagation_errors", withFixture((f) => {
  rmSync(join(f.state, "cwrole"));
  let r = f.run([], { FAKE_UPDATE_ACCOUNT: "propagation:2" });
  assert.equal(r.code, 0, r.out);
  assert.equal(f.lines("argv.log").filter((l) => l.includes("update-account")).length, 3);
  assert.equal(f.lines("argv.log").filter((l) => l === "sleep 6").length, 2);
  rmSync(join(f.state, "cwrole"));
  const before = f.lines("argv.log").filter((l) => l.includes("update-account")).length;
  r = f.run([], { FAKE_UPDATE_ACCOUNT: "denied" });
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /AccessDenied/);
  assert.equal(f.lines("argv.log").filter((l) => l.includes("update-account")).length, before + 1, "AccessDenied was retried");
}));

test("second_machine_without_relay_config_exits_0", withFixture((f) => {
  const path = tokenFile(f);
  assert.equal(f.run(["--skip-hmob", "--token-file", path]).code, 0);
  const token = readFileSync(path, "utf8");
  // hmob installed, no relay configured, no credential at hand.
  let r = f.run([]);
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /read -rs HMOB_RELAY_TOKEN/);
  assert.match(r.out, /--token-file FILE/);
  assert.doesNotMatch(r.out, /--rotate/);
  assert.equal(f.read("hmob-url"), "");
  // With the credential in a token file, hmob gets it.
  r = f.run(["--token-file", path]);
  assert.equal(r.code, 0, r.out);
  assert.equal(f.read("hmob-url"), "wss://d0example.cloudfront.net");
  assert.equal(f.read("hmob-token"), token);
  assert.ok(f.lines("argv.log").includes("hmob relay configure --url wss://d0example.cloudfront.net"));
  f.assertClean(r, token);
}));

test("rotate_always_issues_a_new_credential", withFixture((f) => {
  const other = randomBytes(32).toString("base64url");
  const path = tokenFile(f, other);
  const r = f.run(["--rotate", "--skip-hmob", "--token-file", path]);
  assert.equal(r.code, 0, r.out);
  const token = readFileSync(path, "utf8");
  assert.notEqual(token, other, "--rotate adopted the token file instead of issuing a credential");
  assert.equal(f.store().TokenDigest, digestOf(token));
  f.assertClean(r, other, token);
}));

test("missing_token_file_on_redeploy_is_named_in_the_skip_notice", withFixture((f) => {
  assert.equal(f.run([]).code, 0);
  const missing = join(f.home, "no-such-token");
  const r = f.run(["--skip-hmob", "--token-file", missing]);
  assert.equal(r.code, 0, r.out);
  assert.ok(r.out.includes(`positive smoke checks skipped: ${missing} does not exist`), r.out);
  assert.ok(!existsSync(missing), "a plain deploy created the token file");
}));

test("new_credential_with_skip_hmob_needs_token_file", withFixture((f) => {
  const r = f.run(["--skip-hmob"]);
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /--token-file PATH/);
  assert.equal(f.deploys().length, 0);
  assert.deepEqual(f.store(), {});
}));

// --- Settings kept between deploys (the stage's SST secret `Settings`).

const ALL_OPTIONS = ["--domain", "relay.example.com", "--waf-arn", WAF_ARN, "--rate", "80", "--burst", "100",
  "--concurrency", "110", "--warm", "1", "--alert-email", "ops@example.com", "--slack", "T0123ABCD/C0456EFGH", "--budget-email", "billing@example.com"];

test("redeploy_keeps_domain_and_options", withFixture((f) => {
  let r = f.run(ALL_OPTIONS, { FAKE_WAF_PROTECTIONS: WAF_OK });
  assert.equal(r.code, 0, r.out);
  const first = settingsEnv(f.envs()[0]);
  assert.deepEqual(first, {
    HMOB_DOMAIN: "relay.example.com", HMOB_WAF_ARN: WAF_ARN, HMOB_RATE: "80", HMOB_BURST: "100",
    HMOB_CONCURRENCY: "110", HMOB_AUTH_CONCURRENCY: String(DEFAULTS.authConcurrency), HMOB_WARM: "1",
    HMOB_ALERT_EMAIL: "ops@example.com", HMOB_SLACK: "T0123ABCD/C0456EFGH", HMOB_BUDGET_EMAIL: "billing@example.com",
  });
  // A plain re-deploy: the same settings, the same address, nothing loaded again.
  r = f.run([], { FAKE_WAF_PROTECTIONS: WAF_OK });
  assert.equal(r.code, 0, r.out);
  assert.deepEqual(settingsEnv(f.envs()[1]), first);
  assert.equal(f.read("hmob-url"), "wss://relay.example.com");
  assert.equal(f.lines("loads.log").length, 1, "unchanged settings were loaded again");
  // The stored WAF is still checked on every deploy.
  assert.equal(f.lines("argv.log").filter((l) => l.startsWith("aws wafv2 get-web-acl")).length, 2);
  f.assertClean(r);
}));

test("explicit_flag_overrides_one_setting", withFixture((f) => {
  assert.equal(f.run(ALL_OPTIONS, { FAKE_WAF_PROTECTIONS: WAF_OK }).code, 0);
  const first = settingsEnv(f.envs()[0]);
  let r = f.run(["--warm", "0"], { FAKE_WAF_PROTECTIONS: WAF_OK });
  assert.equal(r.code, 0, r.out);
  assert.deepEqual(settingsEnv(f.envs()[1]), { ...first, HMOB_WARM: "0" });
  assert.equal(f.lines("loads.log").length, 2, "the changed setting was not stored");
  // And it stays changed.
  r = f.run([], { FAKE_WAF_PROTECTIONS: WAF_OK });
  assert.equal(r.code, 0, r.out);
  assert.deepEqual(settingsEnv(f.envs()[2]), { ...first, HMOB_WARM: "0" });
  assert.equal(f.settings().warm, 0);
  // A flag that makes the stored ones inconsistent is refused before anything changes.
  r = f.run(["--concurrency", "60"], { FAKE_WAF_PROTECTIONS: WAF_OK });
  assert.equal(r.code, 2, r.out);
  assert.match(r.out, /burst \+ 10 \(110\)/);
  assert.equal(f.deploys().length, 3);
}));

test("no_domain_removes_it", withFixture((f) => {
  assert.equal(f.run(ALL_OPTIONS, { FAKE_WAF_PROTECTIONS: WAF_OK }).code, 0);
  assert.equal(f.read("hmob-url"), "wss://relay.example.com");
  let r = f.run(["--no-domain", "--no-waf", "--no-alert-email", "--no-slack", "--no-budget-email"]);
  assert.equal(r.code, 0, r.out);
  const env = f.envs()[1];
  for (const k of ["HMOB_DOMAIN", "HMOB_WAF_ARN", "HMOB_ALERT_EMAIL", "HMOB_SLACK", "HMOB_BUDGET_EMAIL"]) assert.equal(env[k], "", k);
  assert.equal(env.HMOB_RATE, "80", "a removal flag changed another setting");
  assert.deepEqual(Object.keys(f.settings()).sort(), ["authConcurrency", "burst", "concurrency", "rate", "warm"]);
  // This host followed the relay from its former address to the CloudFront one.
  assert.equal(f.read("hmob-url"), "wss://d0example.cloudfront.net");
  // A later plain deploy does not bring them back.
  r = f.run([]);
  assert.equal(r.code, 0, r.out);
  assert.equal(f.envs()[2].HMOB_DOMAIN, "");
  assert.equal(f.lines("argv.log").filter((l) => l.startsWith("aws wafv2")).length, 1);
  // Adding a domain moves this host from the CloudFront address to it.
  r = f.run(["--domain", "relay.example.com"]);
  assert.equal(r.code, 0, r.out);
  assert.equal(f.read("hmob-url"), "wss://relay.example.com");
}));

test("settings_printed_before_changes", withFixture((f) => {
  rmSync(join(f.state, "cwrole"));
  const r = f.run(["--rate", "80", "--alert-email", "ops@example.com"]);
  assert.equal(r.code, 0, r.out);
  const at = r.out.indexOf("settings for stage prod");
  assert.ok(at >= 0, r.out);
  for (const later of ["creating hmob-relay-apigateway-logs", "→ deploying stage prod"]) {
    assert.ok(r.out.indexOf(later) > at, `${later} came before the settings`);
  }
  const block = r.out.slice(at, r.out.indexOf("→", at + 1));
  assert.match(block, new RegExp(`rate / burst +80 / ${DEFAULTS.burst}`));
  assert.match(block, /alert email +ops@example\.com/);
  assert.match(block, /domain +\(none/);
  f.assertClean(r);
}));

test("delete_needs_yes", withFixture((f) => {
  assert.equal(f.run([]).code, 0);
  const before = f.lines("argv.log").length;
  const r = f.run(["--delete", "--stage", "prod"]);
  assert.equal(r.code, 2, r.out);
  assert.match(r.out, /--yes/);
  assert.equal(f.lines("argv.log").length, before, "a tool ran before --delete was confirmed");
  assert.ok(f.live(), "the stage was removed");
}));

// --- The new credential across failures and interrupts.

test("second_signal_during_restore_is_ignored", async () => {
  const f = fixture();
  try {
    assert.equal(f.run([]).code, 0);
    const before = f.store();
    // Signal once while sst deploys, and again while the store is put back (load 3).
    const r = await f.runAsync(["--rotate"], { FAKE_DEPLOY_SLEEP: "1000", FAKE_LOAD_SLEEP_AT: "3" }, 2,
      (child) => child.kill("SIGTERM"), [["loading-3", (child) => child.kill("SIGTERM")]]);
    assert.equal(r.code, 143, `${r.signal}\n${r.out}`);
    assert.match(r.out, /put back as they were/);
    assert.deepEqual(f.store(), before);
    const kept = keptCredential(r);
    assert.ok(kept, r.out);
    f.assertClean(r, kept.token);
  } finally {
    f.cleanup();
  }
});

test("ctrl_c_to_the_process_group_during_restore_does_not_stop_it", async () => {
  const f = fixture();
  try {
    assert.equal(f.run([]).code, 0);
    const before = f.store();
    // As a terminal's second Ctrl-C: SIGINT to every process of the group, the
    // restore's `sst secret load` (load 3) included.
    const r = await f.runAsync(["--rotate"], { FAKE_DEPLOY_SLEEP: "1000", FAKE_LOAD_SLEEP_AT: "3" }, 2,
      (child) => child.kill("SIGTERM"), [["loading-3", (child) => process.kill(-child.pid, "SIGINT")]], { group: true });
    assert.equal(r.code, 143, `${r.signal}\n${r.out}`);
    assert.match(r.out, /put back as they were/);
    assert.deepEqual(f.store(), before);
    const kept = keptCredential(r);
    assert.ok(kept, r.out);
    f.assertClean(r, kept.token);
  } finally {
    f.cleanup();
  }
});

test("failed_rotate_before_deploy_removes_token_file_it_created", withFixture((f) => {
  const path = tokenFile(f);
  assert.equal(f.run(["--skip-hmob", "--token-file", path]).code, 0);
  const old = readFileSync(path, "utf8");
  // --rotate with a new token file that did not exist: the load fails, nothing went live.
  const fresh = join(f.home, "fresh-token");
  let r = f.run(["--rotate", "--skip-hmob", "--token-file", fresh], { FAKE_LOAD_FAIL_AT: "2" });
  assert.equal(r.code, 1, r.out);
  assert.equal(digestOf(old), f.store().TokenDigest);
  assert.ok(!existsSync(fresh), "a credential that never reached AWS was left in a new token file");
  assert.doesNotMatch(r.out, /adopts it/);
  assert.deepEqual(f.pendingFiles(), []);
  // A token file that held something else gets it back, also on a first deploy.
  const other = randomBytes(32).toString("base64url");
  const held = tokenFile(f, other);
  const next = String(f.lines("loads.log").length + 1);
  r = f.run(["--stage", "new", "--rotate", "--skip-hmob", "--token-file", held], { FAKE_LOAD_FAIL_AT: next });
  assert.equal(r.code, 1, r.out);
  assert.equal(readFileSync(held, "utf8"), other);
  f.assertClean(r, other, old);
}));

test("verified_credential_configures_hmob_even_if_url_unchanged", withFixture((f) => {
  const path = tokenFile(f);
  assert.equal(f.run(["--skip-hmob", "--token-file", path]).code, 0);
  const token = readFileSync(path, "utf8");
  // This host points at the relay, with a stale credential.
  writeFileSync(join(f.state, "hmob-url"), "wss://d0example.cloudfront.net");
  writeFileSync(join(f.state, "hmob-token"), randomBytes(32).toString("base64url"));
  const r = f.run(["--token-file", path]);
  assert.equal(r.code, 0, r.out);
  assert.equal(f.read("hmob-token"), token);
  assert.ok(f.lines("argv.log").includes("hmob relay configure --url wss://d0example.cloudfront.net"));
  f.assertClean(r, token);
}));

test("outputs_failure_after_rotate_names_hmob_and_sweep", withFixture((f) => {
  assert.equal(f.run([]).code, 0);
  const r = f.run(["--rotate"], { FAKE_BAD_OUTPUTS: "1" });
  assert.equal(r.code, 1, r.out);
  const kept = keptCredential(r);
  assert.ok(kept, r.out);
  assert.equal(digestOf(kept.token), f.store().TokenDigest);
  assert.match(r.out, /hmob relay configure --url/);
  assert.match(r.out, /scripts\/sweep\.mjs/);
  assert.doesNotMatch(r.out, /deploy again with --token-file/i);
  f.assertClean(r, kept.token);
  // With a token file and hmob: the hint hands hmob the credential from the file, never on argv.
  const path = tokenFile(f);
  assert.equal(f.run(["--stage", "tf", "--skip-hmob", "--token-file", path]).code, 0);
  const tr = f.run(["--stage", "tf", "--rotate", "--token-file", path], { FAKE_BAD_OUTPUTS: "1" });
  assert.equal(tr.code, 1, tr.out);
  assert.equal(digestOf(readFileSync(path, "utf8")), f.store("tf").TokenDigest);
  assert.ok(tr.out.includes(`HMOB_RELAY_TOKEN="$(cat ${path})" hmob relay configure --url`), tr.out);
  assert.match(tr.out, /scripts\/sweep\.mjs/);
  f.assertClean(tr, readFileSync(path, "utf8"));
}));

test("warm_switch_waits_for_new_invoke_permissions", withFixture((f) => {
  const waitsBeforeSmoke = () => {
    const log = f.lines("argv.log");
    const smoke = log.findLastIndex((l) => l.startsWith("smoke "));
    const deploy = log.findLastIndex((l) => l.startsWith("npx --no-install sst deploy"));
    return log.slice(deploy, smoke).includes("sleep 60");
  };
  assert.equal(f.run([]).code, 0);
  assert.equal(waitsBeforeSmoke(), false);
  // The routes move to the published version, and back: new invoke permissions each time.
  let r = f.run(["--warm", "1"]);
  assert.equal(r.code, 0, r.out);
  assert.equal(waitsBeforeSmoke(), true);
  assert.match(r.out, /invoke permissions/);
  r = f.run(["--warm", "2"]);
  assert.equal(r.code, 0, r.out);
  assert.equal(waitsBeforeSmoke(), false, "waited although the routes kept their target");
  r = f.run(["--warm", "0"]);
  assert.equal(r.code, 0, r.out);
  assert.equal(waitsBeforeSmoke(), true);
}));
