#!/usr/bin/env node
// The parsing and checking deploy.sh needs, as named subcommands, so the shell
// script holds no JavaScript. Every value arrives as an argument (never a
// secret: those are passed as file paths) or as JSON on stdin (AWS CLI output),
// and is never evaluated as code.
//
//   node scripts/deploy-lib.mjs <command> [args...]
//
//   flags [setting flags...]           check the setting flags' formats (exit 2 if bad)
//   settings STORED OUT [flags...]     effective settings: the stored ones (file STORED, may
//                                      not exist) changed by the flags; writes their JSON to OUT
//                                      and prints them as KEY=VALUE lines (exit 2 if inconsistent)
//   describe FILE                      the settings in FILE, for people
//   setting FILE KEY                   one stored setting, or nothing (FILE may not exist)
//   secrets LIST DIR                   reads `sst secret list` output: one mode-600 file per
//                                      known secret in DIR; prints yes/no (is there a TokenDigest)
//   new-secret FILE                    32 random bytes, base64url, to the new mode-600 FILE
//   digest CREDENTIAL OUT              hex SHA-256 of "Bearer " + the credential in CREDENTIAL
//   token-file PATH OUT                checks a token file (regular, mode 600, a credential), copies it
//   outputs FILE                       the sst outputs deploy.sh uses, one per line
//   identity                           account and caller ARN       (stdin: sts get-caller-identity)
//   waf-protected                      yes/no                       (stdin: wafv2 get-web-acl)
//   waf-parts ARN                      the web ACL's name and id
//   public-zone NAME                   yes/no                       (stdin: route53 list-hosted-zones-by-name)
//   slack-workspace TEAM               yes/no, authorized           (stdin: chatbot describe-slack-workspaces)
//   unreserved                         unreserved concurrency       (stdin: lambda get-account-settings)
//   own-functions APP STAGE            the stage's two function names (stdin: lambda list-functions)
//   reserved                           reserved concurrency or 0    (stdin: lambda get-function-concurrency)
//   cloudwatch-role                    the role ARN, or nothing     (stdin: apigateway get-account)
//   role-tagged                        yes/no, tagged hmob:relay    (stdin: iam get-role)
//   role-arn                           the role's ARN               (stdin: iam get-role / create-role)
import { createHash, randomBytes } from "node:crypto";
import { lstatSync, readFileSync, realpathSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

/** The defaults sst.config.ts uses too (defaults.json at the repository root). */
export function loadDefaults(path = join(ROOT, "defaults.json")) {
  const d = JSON.parse(readFileSync(path, "utf8"));
  for (const key of INT_KEYS) {
    if (!Number.isInteger(d[key]) || d[key] < INT_MIN[key]) throw new Error(`defaults.json: ${key} must be an integer >= ${INT_MIN[key]}`);
  }
  return d;
}

// --- Settings: what a stage was deployed with, kept in its SST secret `Settings`.

/** In this order in the stored JSON, so equal settings are equal bytes. */
export const KEYS = ["domain", "wafArn", "rate", "burst", "concurrency", "authConcurrency", "warm", "alertEmail", "slack", "budgetEmail"];
const INT_KEYS = ["rate", "burst", "concurrency", "authConcurrency", "warm"];
const INT_MIN = { rate: 1, burst: 1, concurrency: 0, authConcurrency: 0, warm: 0 };
const INT = /^(0|[1-9][0-9]{0,5})$/;
const HOST = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.){2,}[a-z]{2,63}$/;
export const WAF_ARN = /^arn:aws(-[a-z]+)*:wafv2:us-east-1:[0-9]{12}:global\/webacl\/([A-Za-z0-9_-]{1,128})\/([0-9a-f-]{36})$/;
const EMAIL = /^[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,63}$/;
// Slack workspace ID / channel ID, as the Slack channel configuration API takes them.
export const SLACK = /^[A-Z0-9]{2,32}\/[A-Za-z0-9]{2,32}$/;

const WHAT = {
  domain: "a lower-case host name with a parent zone, such as relay.example.com",
  wafArn: "the ARN of a CLOUDFRONT-scope web ACL (arn:aws:wafv2:us-east-1:<account>:global/webacl/<name>/<id>)",
  alertEmail: "an email address",
  slack: "a Slack workspace ID and channel ID, WORKSPACE/CHANNEL (such as T0123ABCD/C0456EFGH)",
  budgetEmail: "an email address",
};

/** Whether `value` is a valid setting `key`. */
export function validSetting(key, value) {
  if (INT_KEYS.includes(key)) return Number.isInteger(value) && value >= INT_MIN[key] && INT.test(String(value));
  if (typeof value !== "string") return false;
  if (key === "domain") return value.length <= 253 && HOST.test(value);
  if (key === "wafArn") return WAF_ARN.test(value);
  if (key === "alertEmail" || key === "budgetEmail") return EMAIL.test(value);
  if (key === "slack") return SLACK.test(value);
  return false;
}

// Flag → [key, takes a value]; a value of null removes the setting.
const FLAGS = {
  "--domain": ["domain", true],
  "--no-domain": ["domain", false],
  "--waf-arn": ["wafArn", true],
  "--no-waf": ["wafArn", false],
  "--rate": ["rate", true],
  "--burst": ["burst", true],
  "--concurrency": ["concurrency", true],
  "--warm": ["warm", true],
  "--alert-email": ["alertEmail", true],
  "--no-alert-email": ["alertEmail", false],
  "--slack": ["slack", true],
  "--no-slack": ["slack", false],
  "--budget-email": ["budgetEmail", true],
  "--no-budget-email": ["budgetEmail", false],
};

export class UsageError extends Error {}

/** The changes the flags ask for: { key: value, or null to remove }. Throws UsageError. */
export function parseFlags(argv) {
  const changes = {};
  const given = {};
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (!(flag in FLAGS)) throw new UsageError(`unknown setting flag: ${flag}`);
    const [key, takesValue] = FLAGS[flag];
    if (key in given && given[key] !== flag) throw new UsageError(`${given[key]} and ${flag}: one or the other`);
    given[key] = flag;
    if (!takesValue) {
      changes[key] = null;
      continue;
    }
    const raw = argv[++i];
    if (raw === undefined) throw new UsageError(`${flag} needs a value`);
    if (INT_KEYS.includes(key)) {
      if (!INT.test(raw) || Number(raw) < INT_MIN[key]) throw new UsageError(`invalid ${flag} '${raw}': an integer >= ${INT_MIN[key]}`);
      changes[key] = Number(raw);
    } else {
      if (!validSetting(key, raw)) throw new UsageError(`invalid ${flag} '${raw}': ${WHAT[key]}`);
      changes[key] = raw;
    }
  }
  return changes;
}

/** Parses a stored Settings value; throws on anything but a valid settings object. */
export function parseStored(text) {
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error("Settings is not JSON");
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error("Settings is not an object");
  for (const [key, v] of Object.entries(value)) {
    if (!KEYS.includes(key)) throw new Error(`Settings has an unknown key ${key}`);
    if (!validSetting(key, v)) throw new Error(`Settings has an invalid ${key}`);
  }
  return value;
}

/**
 * The settings this deploy uses: the defaults, then what the stage was
 * deployed with (`stored`, may be empty), then the flags' changes. Throws
 * UsageError when the result is inconsistent.
 */
export function effectiveSettings(defaults, stored, changes) {
  const merged = { ...Object.fromEntries(INT_KEYS.map((k) => [k, defaults[k]])), ...stored };
  for (const [key, value] of Object.entries(changes)) {
    if (value === null) delete merged[key];
    else merged[key] = value;
  }
  const { burst, concurrency, warm } = merged;
  if (concurrency > 0 && concurrency < burst + 10) {
    throw new UsageError(`--concurrency must be 0 or at least the burst + 10 (${burst + 10}); it is ${concurrency}`);
  }
  if (concurrency > 0 && warm > concurrency) throw new UsageError(`--warm must not exceed --concurrency (${concurrency}); it is ${warm}`);
  // Fixed key order, no whitespace: SST's dotenv loader reads it as one plain value.
  return Object.fromEntries(KEYS.filter((k) => k in merged).map((k) => [k, merged[k]]));
}

/** The effective settings as KEY=VALUE lines, every key, empty when unset. */
export function settingsLines(settings) {
  return KEYS.map((k) => `${k}=${settings[k] ?? ""}`).join("\n");
}

/** The settings for people: no secret is among them. */
export function describe(settings) {
  const none = (v, what) => v ?? `(none${what ? `: ${what}` : ""})`;
  return [
    `  domain          ${none(settings.domain, "the CloudFront address")}`,
    `  WAF web ACL     ${none(settings.wafArn)}`,
    `  rate / burst    ${settings.rate} / ${settings.burst} messages per second`,
    `  concurrency     relay ${settings.concurrency}, authorizer ${settings.authConcurrency} reserved (0 = none)`,
    `  warm            ${settings.warm} provisioned relay instance(s)`,
    `  alert email     ${none(settings.alertEmail)}`,
    `  alert Slack     ${none(settings.slack)}`,
    `  budget email    ${none(settings.budgetEmail)}`,
  ].join("\n");
}

// --- The stage's SST secrets.

const SECRET_FORMATS = {
  TokenDigest: (v) => /^[0-9a-f]{64}$/.test(v),
  OriginValue: (v) => /^[A-Za-z0-9_-]{43}$/.test(v),
  OriginAccept: (v) => /^[A-Za-z0-9_-]{43}(,[A-Za-z0-9_-]{43})*$/.test(v),
  Settings: (v) => {
    try {
      parseStored(v);
      return true;
    } catch {
      return false;
    }
  },
};

/**
 * Reads `sst secret list` output: { found: { name: value } } for the known
 * secrets. Throws without quoting any line, which may hold a secret.
 */
export function parseSecretList(text) {
  let header = false;
  const found = {};
  for (const line of text.split(/\r?\n/)) {
    if (line.trim() === "") continue;
    if (/^# \S+\/\S+$/.test(line)) {
      header = true;
      continue;
    }
    const m = /^([A-Za-z][A-Za-z0-9_]*)=(.*)$/.exec(line);
    if (!m) throw new Error("sst secret list printed something unexpected");
    if (!(m[1] in SECRET_FORMATS)) continue;
    if (!SECRET_FORMATS[m[1]](m[2])) throw new Error(`${m[1]} has an unexpected format`);
    found[m[1]] = m[2];
  }
  if (!header) throw new Error("sst secret list printed no stage header");
  return found;
}

export const digestOf = (credential) => createHash("sha256").update(`Bearer ${credential}`).digest("hex");

/** Checks a token file; returns the credential it holds. Throws a message naming only the path. */
export function readTokenFile(path) {
  const st = lstatSync(path);
  if (!st.isFile()) throw new Error(`${path} must be a regular file`);
  if (st.mode & 0o077) throw new Error(`${path} must be mode 600 (chmod 600 ${path})`);
  const credential = readFileSync(path, "utf8").trim();
  if (!/^[A-Za-z0-9_-]{43}$/.test(credential)) throw new Error(`${path} does not hold a relay credential (43 base64url characters)`);
  return credential;
}

const OUTPUTS = {
  url: /^wss:\/\/[A-Za-z0-9.-]+$/,
  // The CloudFront address, also when the relay is served at a domain.
  edgeUrl: /^wss:\/\/[A-Za-z0-9.-]+$/,
  executeApiUrl: /^wss:\/\/\S+$/,
  table: /^[A-Za-z0-9_.-]{3,255}$/,
  mgmtEndpoint: /^https:\/\/\S+$/,
  distributionId: /^[A-Z0-9]+$/,
  gen: /^[0-9a-f]{16}$/,
};

/** The sst outputs deploy.sh uses, in OUTPUTS order. */
export function readOutputs(o) {
  return Object.entries(OUTPUTS).map(([k, re]) => {
    if (typeof o[k] !== "string" || !re.test(o[k])) throw new Error(`unexpected sst output ${k}`);
    return o[k];
  });
}

// --- AWS CLI answers (JSON).

export const aws = {
  identity: (j) => [j.Account, j.Arn],
  // Sampled requests keep their headers for up to 3 hours; log redaction does not cover them.
  wafProtected: (j) =>
    (j.WebACL?.DataProtectionConfig?.DataProtections ?? []).some(
      (p) =>
        p.Field?.FieldType === "SINGLE_HEADER" &&
        (p.Field.FieldKeys ?? []).some((k) => k.toLowerCase() === "authorization") &&
        ["SUBSTITUTION", "HASH"].includes(p.Action) &&
        !p.ExcludeRuleMatchDetails &&
        !p.ExcludeRateBasedDetails,
    ),
  publicZone: (j, name) => (j.HostedZones ?? []).some((z) => z.Name === `${name}.` && !z.Config?.PrivateZone),
  // chatbot describe-slack-workspaces: the account has authorized this Slack workspace.
  slackWorkspace: (j, team) => (j.SlackWorkspaces ?? []).some((w) => w.SlackTeamId === team && w.State !== "DISABLED"),
  unreserved: (j) => j.AccountLimit?.UnreservedConcurrentExecutions,
  // Matched exactly on the log group: a name prefix would mix up stages `dev` and `dev-2`.
  ownFunctions: (j, app, stage) => {
    const groups = [`/aws/lambda/${app}-${stage}-relay`, `/aws/lambda/${app}-${stage}-authorizer`];
    return (j.Functions ?? []).filter((f) => groups.includes(f.LoggingConfig?.LogGroup)).map((f) => f.FunctionName);
  },
  reserved: (j) => j.ReservedConcurrentExecutions ?? 0,
  cloudwatchRole: (j) => j.cloudwatchRoleArn ?? "",
  roleTagged: (j) => (j.Role?.Tags ?? []).some((t) => t.Key === "hmob:relay"),
  roleArn: (j) => j.Role?.Arn,
};

// --- Command line.

const stdinJson = () => JSON.parse(readFileSync(0, "utf8"));
const yesNo = (b) => (b ? "yes" : "no");

function main([command, ...args]) {
  switch (command) {
    case "flags":
      parseFlags(args);
      return;
    case "settings": {
      const [storedPath, out, ...flags] = args;
      const stored = existsSync(storedPath) ? parseStored(readFileSync(storedPath, "utf8")) : {};
      const settings = effectiveSettings(loadDefaults(), stored, parseFlags(flags));
      writeFileSync(out, JSON.stringify(settings), { flag: "wx", mode: 0o600 });
      return settingsLines(settings);
    }
    case "describe":
      return describe(JSON.parse(readFileSync(args[0], "utf8")));
    case "setting": {
      const [path, key] = args;
      if (!KEYS.includes(key)) throw new UsageError(`unknown setting ${key}`);
      return existsSync(path) ? String(parseStored(readFileSync(path, "utf8"))[key] ?? "") : "";
    }
    case "secrets": {
      const [list, dir] = args;
      const found = parseSecretList(readFileSync(list, "utf8"));
      for (const [name, value] of Object.entries(found)) writeFileSync(join(dir, name), value, { mode: 0o600 });
      return yesNo(found.TokenDigest);
    }
    case "new-secret":
      writeFileSync(args[0], randomBytes(32).toString("base64url"), { flag: "wx", mode: 0o600 });
      return;
    case "digest":
      writeFileSync(args[1], digestOf(readFileSync(args[0], "utf8")), { mode: 0o600 });
      return;
    case "token-file":
      writeFileSync(args[1], readTokenFile(args[0]), { flag: "wx", mode: 0o600 });
      return;
    case "outputs":
      return readOutputs(JSON.parse(readFileSync(args[0], "utf8"))).join("\n");
    case "identity":
      return aws.identity(stdinJson()).join("\n");
    case "waf-protected":
      return yesNo(aws.wafProtected(stdinJson()));
    case "waf-parts": {
      const m = WAF_ARN.exec(args[0] ?? "");
      if (!m) throw new UsageError(`invalid web ACL ARN: ${WHAT.wafArn}`);
      return `${m[2]}\n${m[3]}`;
    }
    case "public-zone":
      return yesNo(aws.publicZone(stdinJson(), args[0]));
    case "slack-workspace":
      return yesNo(aws.slackWorkspace(stdinJson(), args[0]));
    case "unreserved":
      return String(aws.unreserved(stdinJson()) ?? "");
    case "own-functions":
      return aws.ownFunctions(stdinJson(), args[0], args[1]).join(" ");
    case "reserved":
      return String(aws.reserved(stdinJson()));
    case "cloudwatch-role":
      return aws.cloudwatchRole(stdinJson());
    case "role-tagged":
      return yesNo(aws.roleTagged(stdinJson()));
    case "role-arn":
      return String(aws.roleArn(stdinJson()) ?? "");
    default:
      throw new UsageError(`unknown command: ${command}`);
  }
}

// Node resolves the main module through symlinks, so compare real paths: run from
// a symlinked checkout, argv[1] is the link's path.
const isMain = () => {
  try {
    return Boolean(process.argv[1]) && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url);
  } catch {
    return false;
  }
};

if (isMain()) {
  try {
    const out = main(process.argv.slice(2));
    if (out !== undefined && out !== "") process.stdout.write(`${out}\n`);
  } catch (err) {
    console.error(err.message);
    process.exit(err instanceof UsageError ? 2 : 1);
  }
}
