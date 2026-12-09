// deploy-lib.mjs: the settings a stage keeps between deploys, the secret-list
// parser, and the readers of AWS CLI answers deploy.sh relies on.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  KEYS,
  UsageError,
  aws,
  describe,
  digestOf,
  effectiveSettings,
  loadDefaults,
  parseFlags,
  parseSecretList,
  parseStored,
  readOutputs,
  settingsLines,
} from "./deploy-lib.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const LIB = join(HERE, "deploy-lib.mjs");
const DEFAULTS = JSON.parse(readFileSync(join(HERE, "..", "defaults.json"), "utf8"));
const ARN = "arn:aws:wafv2:us-east-1:111122223333:global/webacl/relay-acl/0123abcd-0123-4567-89ab-0123456789ab";

const lib = (args, input) => {
  const r = spawnSync(process.execPath, [LIB, ...args], { input, encoding: "utf8" });
  return { code: r.status, out: r.stdout, err: r.stderr };
};

test("defaults_come_from_defaults_json", () => {
  assert.deepEqual(loadDefaults(), DEFAULTS);
  for (const key of ["rate", "burst", "concurrency", "authConcurrency", "warm"]) assert.ok(Number.isInteger(DEFAULTS[key]), key);
  // The relay's reservation leaves room above the burst, as deploy.sh requires.
  assert.ok(DEFAULTS.concurrency === 0 || DEFAULTS.concurrency >= DEFAULTS.burst + 10);
});

test("flags_parse_and_validate", () => {
  assert.deepEqual(parseFlags(["--domain", "relay.example.com", "--rate", "80", "--no-waf", "--no-alert-email"]), {
    domain: "relay.example.com",
    rate: 80,
    wafArn: null,
    alertEmail: null,
  });
  assert.deepEqual(parseFlags(["--waf-arn", ARN, "--budget-email", "billing@example.com", "--warm", "0"]), {
    wafArn: ARN,
    budgetEmail: "billing@example.com",
    warm: 0,
  });
  assert.deepEqual(parseFlags(["--slack", "T0123ABCD/C0456EFGH"]), { slack: "T0123ABCD/C0456EFGH" });
  assert.deepEqual(parseFlags(["--no-slack"]), { slack: null });
  for (const bad of [
    ["--domain", "Relay.example.com"],
    ["--domain", "example.com"],
    ["--domain", "https://relay.example.com"],
    ["--rate", "0"],
    ["--burst", "x"],
    ["--warm", "1.5"],
    ["--concurrency", "-1"],
    ["--waf-arn", "arn:aws:wafv2:ap-northeast-1:111122223333:regional/webacl/a/0123abcd-0123-4567-89ab-0123456789ab"],
    ["--alert-email", "ops@example"],
    ["--slack", "C0456EFGH"],
    ["--slack", "T0123ABCD/"],
    ["--slack", "t0123abcd/C0456EFGH"],
    ["--slack", "T0123ABCD/C0456EFGH/x"],
    ["--slack", "https://example.slack.com/archives/C0456EFGH"],
    ["--slack", "T0123ABCD/C0456EFGH", "--no-slack"],
    ["--domain", "relay.example.com", "--no-domain"],
    ["--no-budget-email", "--budget-email", "billing@example.com"],
    ["--rate"],
    ["--token-file", "x"],
  ]) {
    assert.throws(() => parseFlags(bad), UsageError, bad.join(" "));
  }
});

test("effective_settings_reuse_stored_and_apply_flags", () => {
  const stored = { domain: "relay.example.com", wafArn: ARN, rate: 80, burst: 100, concurrency: 110, authConcurrency: 2, warm: 1, alertEmail: "ops@example.com" };
  // Nothing given: the stored settings, as they were.
  assert.deepEqual(effectiveSettings(DEFAULTS, stored, {}), stored);
  // One flag changes one setting.
  assert.deepEqual(effectiveSettings(DEFAULTS, stored, { warm: 0 }), { ...stored, warm: 0 });
  // A removal flag drops an optional setting.
  const { domain, ...rest } = stored;
  assert.equal(domain, "relay.example.com");
  assert.deepEqual(effectiveSettings(DEFAULTS, stored, { domain: null }), rest);
  // Nothing stored (a first deploy, or a stage from before settings were kept): the defaults.
  assert.deepEqual(effectiveSettings(DEFAULTS, {}, {}), DEFAULTS);
  // Keys in a fixed order, so equal settings serialise to equal bytes.
  const shuffled = Object.fromEntries(Object.entries(stored).reverse());
  assert.equal(JSON.stringify(effectiveSettings(DEFAULTS, shuffled, {})), JSON.stringify(stored));
  assert.deepEqual(Object.keys(effectiveSettings(DEFAULTS, stored, {})), KEYS.filter((k) => k in stored));
});

test("effective_settings_checked_together", () => {
  const stored = { ...DEFAULTS, burst: 100, concurrency: 110 };
  // A stored burst counts against a new concurrency, and the other way round.
  assert.throws(() => effectiveSettings(DEFAULTS, stored, { concurrency: 60 }), /--concurrency must be 0 or at least the burst \+ 10 \(110\)/);
  assert.throws(() => effectiveSettings(DEFAULTS, DEFAULTS, { burst: DEFAULTS.concurrency }), /--concurrency/);
  assert.throws(() => effectiveSettings(DEFAULTS, DEFAULTS, { warm: DEFAULTS.concurrency + 1 }), /--warm must not exceed/);
  assert.equal(effectiveSettings(DEFAULTS, stored, { concurrency: 0, warm: 500 }).warm, 500);
});

test("stored_settings_are_validated", () => {
  assert.deepEqual(parseStored('{"rate":80}'), { rate: 80 });
  for (const bad of ["", "[]", "null", '{"rate":"80"}', '{"rate":0}', '{"domain":"Relay.example.com"}', '{"color":"red"}', "{bad"]) {
    assert.throws(() => parseStored(bad), Error, bad);
  }
});

test("settings_lines_and_description_carry_every_setting", () => {
  const s = effectiveSettings(DEFAULTS, {}, { domain: "relay.example.com", alertEmail: "ops@example.com", slack: "T0123ABCD/C0456EFGH" });
  const lines = settingsLines(s).split("\n");
  assert.deepEqual(lines.map((l) => l.split("=")[0]), KEYS);
  assert.ok(lines.includes("domain=relay.example.com"));
  assert.ok(lines.includes("wafArn="));
  assert.ok(lines.includes(`rate=${DEFAULTS.rate}`));
  const text = describe(s);
  assert.match(text, /domain +relay\.example\.com/);
  assert.match(text, /WAF web ACL +\(none\)/);
  assert.match(text, new RegExp(`rate / burst +${DEFAULTS.rate} / ${DEFAULTS.burst}`));
  assert.match(text, /alert email +ops@example\.com/);
  assert.match(text, /alert Slack +T0123ABCD\/C0456EFGH/);
  assert.match(describe(effectiveSettings(DEFAULTS, {}, {})), /alert Slack +\(none\)/);
  assert.match(describe(effectiveSettings(DEFAULTS, {}, {})), /domain +\(none: the CloudFront address\)/);
});

test("secret_list_parsed_without_quoting_lines", () => {
  const digest = "a".repeat(64);
  const origin = "B".repeat(43);
  const settings = JSON.stringify(effectiveSettings(DEFAULTS, {}, {}));
  const found = parseSecretList(`# hmob-aws-relay/dev\nOriginAccept=${origin}\nOriginValue=${origin}\nSettings=${settings}\nTokenDigest=${digest}\nOther=x\n`);
  assert.deepEqual(found, { OriginAccept: origin, OriginValue: origin, Settings: settings, TokenDigest: digest });
  for (const [text, why] of [
    [`TokenDigest=${digest}\n`, /no stage header/],
    [`# a/b\nnot a line\n`, /unexpected/],
    [`# a/b\nTokenDigest=${digest.slice(1)}\n`, /TokenDigest has an unexpected format/],
    [`# a/b\nSettings={"rate":0}\n`, /Settings has an unexpected format/],
  ]) {
    assert.throws(() => parseSecretList(text), why);
    try {
      parseSecretList(text);
    } catch (err) {
      assert.ok(!err.message.includes(digest.slice(1)), "a secret value was quoted");
    }
  }
});

test("outputs_checked", () => {
  const o = { url: "wss://relay.example.com", edgeUrl: "wss://d0example.cloudfront.net", executeApiUrl: "wss://x.execute-api.ap-northeast-1.amazonaws.com/$default", table: "t-1", mgmtEndpoint: "https://x", distributionId: "E1EXAMPLE", gen: "0123456789abcdef" };
  assert.deepEqual(readOutputs(o), [o.url, o.edgeUrl, o.executeApiUrl, o.table, o.mgmtEndpoint, o.distributionId, o.gen]);
  assert.throws(() => readOutputs({ ...o, url: undefined }), /unexpected sst output url/);
  assert.throws(() => readOutputs({ ...o, gen: "xyz" }), /unexpected sst output gen/);
});

test("aws_answers_read", () => {
  assert.deepEqual(aws.identity({ Account: "111122223333", Arn: "arn:aws:sts::111122223333:assumed-role/R/me" }), ["111122223333", "arn:aws:sts::111122223333:assumed-role/R/me"]);
  const protection = (key, action, extra = {}) => ({ WebACL: { DataProtectionConfig: { DataProtections: [{ Field: { FieldType: "SINGLE_HEADER", FieldKeys: [key] }, Action: action, ...extra }] } } });
  assert.equal(aws.wafProtected(protection("Authorization", "HASH")), true);
  assert.equal(aws.wafProtected(protection("authorization", "SUBSTITUTION", { ExcludeRuleMatchDetails: true })), false);
  assert.equal(aws.wafProtected({ WebACL: {} }), false);
  // A zone name with quotes or code in it is only ever compared, never run.
  const zones = { HostedZones: [{ Name: "example.com.", Config: { PrivateZone: false } }, { Name: "private.example.", Config: { PrivateZone: true } }] };
  assert.equal(aws.publicZone(zones, "example.com"), true);
  assert.equal(aws.publicZone(zones, "private.example"), false);
  assert.equal(aws.publicZone(zones, "'); process.exit(3); ('"), false);
  const workspaces = { SlackWorkspaces: [{ SlackTeamId: "T0123ABCD", State: "ENABLED" }, { SlackTeamId: "T0999OLD", State: "DISABLED" }] };
  assert.equal(aws.slackWorkspace(workspaces, "T0123ABCD"), true);
  assert.equal(aws.slackWorkspace(workspaces, "T0999OLD"), false);
  assert.equal(aws.slackWorkspace(workspaces, "T0456OTHER"), false);
  assert.equal(aws.slackWorkspace({}, "T0123ABCD"), false);
  const fns = { Functions: [
    { FunctionName: "relay-dev", LoggingConfig: { LogGroup: "/aws/lambda/app-dev-relay" } },
    { FunctionName: "auth-dev", LoggingConfig: { LogGroup: "/aws/lambda/app-dev-authorizer" } },
    { FunctionName: "relay-dev-2", LoggingConfig: { LogGroup: "/aws/lambda/app-dev-2-relay" } },
  ] };
  assert.deepEqual(aws.ownFunctions(fns, "app", "dev"), ["relay-dev", "auth-dev"]);
  assert.equal(aws.reserved({}), 0);
  assert.equal(aws.cloudwatchRole({}), "");
  assert.equal(aws.roleTagged({ Role: { Tags: [{ Key: "hmob:relay", Value: "x" }] } }), true);
  assert.equal(aws.roleTagged({ Role: {} }), false);
});

test("command_line", () => {
  const dir = mkdtempSync(join(tmpdir(), "hmob-deploy-lib-"));
  try {
    // settings: stored file + flags → JSON file (mode 600) and KEY=VALUE lines.
    const stored = join(dir, "stored");
    writeFileSync(stored, JSON.stringify({ ...DEFAULTS, domain: "relay.example.com" }));
    let r = lib(["settings", stored, join(dir, "out"), "--warm", "1"]);
    assert.equal(r.code, 0, r.err);
    assert.ok(r.out.split("\n").includes("domain=relay.example.com"));
    assert.ok(r.out.split("\n").includes("warm=1"));
    assert.equal(statSync(join(dir, "out")).mode & 0o777, 0o600);
    assert.equal(JSON.parse(readFileSync(join(dir, "out"), "utf8")).warm, 1);
    r = lib(["describe", join(dir, "out")]);
    assert.match(r.out, /warm +1/);
    assert.equal(lib(["setting", stored, "domain"]).out, "relay.example.com\n");
    assert.equal(lib(["setting", stored, "wafArn"]).out, "");
    assert.equal(lib(["setting", join(dir, "missing"), "domain"]).out, "");
    assert.equal(lib(["setting", stored, "color"]).code, 2);
    // No stored file: the defaults.
    r = lib(["settings", join(dir, "missing"), join(dir, "out2")]);
    assert.equal(r.code, 0, r.err);
    assert.deepEqual(JSON.parse(readFileSync(join(dir, "out2"), "utf8")), DEFAULTS);
    // Bad flags and inconsistent settings are usage errors (exit 2).
    assert.equal(lib(["flags", "--rate", "0"]).code, 2);
    assert.equal(lib(["flags", "--rate", "5", "--no-domain"]).code, 0);
    assert.equal(lib(["settings", stored, join(dir, "out3"), "--burst", "1000"]).code, 2);
    // secrets: one mode-600 file per known secret; yes/no for the digest.
    const list = join(dir, "list");
    writeFileSync(list, `# a/b\nTokenDigest=${"c".repeat(64)}\n`);
    r = lib(["secrets", list, dir]);
    assert.equal(r.out, "yes\n");
    assert.equal(statSync(join(dir, "TokenDigest")).mode & 0o777, 0o600);
    // digest, token-file, new-secret.
    const cred = join(dir, "cred");
    assert.equal(lib(["new-secret", cred]).code, 0);
    assert.equal(statSync(cred).mode & 0o777, 0o600);
    assert.equal(lib(["new-secret", cred]).code, 1, "new-secret overwrote a file");
    lib(["digest", cred, join(dir, "digest")]);
    assert.equal(readFileSync(join(dir, "digest"), "utf8"), digestOf(readFileSync(cred, "utf8")));
    assert.equal(lib(["token-file", cred, join(dir, "copy")]).code, 0);
    assert.equal(readFileSync(join(dir, "copy"), "utf8"), readFileSync(cred, "utf8"));
    // stdin readers.
    assert.equal(lib(["public-zone", "example.com"], '{"HostedZones":[{"Name":"example.com.","Config":{"PrivateZone":false}}]}').out, "yes\n");
    assert.equal(lib(["waf-parts", ARN]).out, "relay-acl\n0123abcd-0123-4567-89ab-0123456789ab\n");
    assert.equal(lib(["cloudwatch-role"], "{}").out, "");
    assert.equal(lib(["bogus"]).code, 2);
    // Run through a symlinked checkout, the commands still run.
    symlinkSync(HERE, join(dir, "linked"));
    const linked = spawnSync(process.execPath, [join(dir, "linked", "deploy-lib.mjs"), "waf-parts", ARN], { encoding: "utf8" });
    assert.equal(linked.stdout, "relay-acl\n0123abcd-0123-4567-89ab-0123456789ab\n");
    assert.equal(spawnSync(process.execPath, [join(dir, "linked", "deploy-lib.mjs"), "flags", "--rate", "0"]).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
