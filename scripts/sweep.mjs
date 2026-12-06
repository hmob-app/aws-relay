#!/usr/bin/env node
// Closes every relay connection admitted with an older credential generation.
// Run by deploy.sh after a --rotate deploy, and again 60 s later.
//
//   node scripts/sweep.mjs --region R --table TABLE --endpoint https://<api>.execute-api.<region>.amazonaws.com/$default --gen GEN
//
// Scans the table (strongly consistent; the AWS CLI follows every page) for
// connection items whose `gen` is not GEN, and calls DeleteConnection on each:
// Gone counts as done, other errors are retried. Exits non-zero when any
// connection could not be closed. Uses the caller's AWS CLI credentials; prints
// only counts.
import { execFile } from "node:child_process";
import { parseArgs, promisify } from "node:util";

const run = promisify(execFile);
const ATTEMPTS = 4;
const PARALLEL = 8;

function usage(msg) {
  console.error(`sweep: ${msg}`);
  console.error("usage: sweep.mjs --region R --table TABLE --endpoint URL --gen GEN");
  process.exit(2);
}

let args;
try {
  args = parseArgs({
    options: {
      region: { type: "string" },
      table: { type: "string" },
      endpoint: { type: "string" },
      gen: { type: "string" },
    },
    strict: true,
    allowPositionals: false,
  }).values;
} catch (err) {
  usage(err.message);
}
if (!/^[a-z]{2}(-[a-z]+)+-\d+$/.test(args.region ?? "")) usage("--region must be an AWS region name");
if (!/^[A-Za-z0-9_.-]{3,255}$/.test(args.table ?? "")) usage("--table must be a DynamoDB table name");
if (!/^https:\/\/[A-Za-z0-9.-]+(\/\S*)?$/.test(args.endpoint ?? "")) usage("--endpoint must be the https:// management endpoint");
if (!/^[0-9a-f]{16}$/.test(args.gen ?? "")) usage("--gen must be 16 hex digits");

const aws = (argv) =>
  run("aws", [...argv, "--region", args.region, "--output", "json"], { maxBuffer: 256 * 1024 * 1024 });

async function oldConnections() {
  const { stdout } = await aws([
    "dynamodb",
    "scan",
    "--table-name",
    args.table,
    "--consistent-read",
    "--projection-expression",
    "#pk, #gen",
    "--filter-expression",
    "begins_with(#pk, :conn) AND (attribute_not_exists(#gen) OR #gen <> :gen)",
    "--expression-attribute-names",
    JSON.stringify({ "#pk": "pk", "#gen": "gen" }),
    "--expression-attribute-values",
    JSON.stringify({ ":conn": { S: "conn#" }, ":gen": { S: args.gen } }),
  ]);
  const items = JSON.parse(stdout).Items ?? [];
  return items.map((item) => item.pk?.S?.slice("conn#".length)).filter(Boolean);
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** "closed", "gone" or "failed". */
async function close(id) {
  for (let attempt = 1; ; attempt++) {
    try {
      await aws(["apigatewaymanagementapi", "delete-connection", "--connection-id", id, "--endpoint-url", args.endpoint]);
      return "closed";
    } catch (err) {
      if (/GoneException/.test(err.stderr ?? "")) return "gone";
      if (attempt === ATTEMPTS) {
        // The CLI's message names the error code; it carries no secret.
        console.error(`sweep: DeleteConnection failed: ${String(err.stderr ?? err.message).trim().split("\n").at(-1)}`);
        return "failed";
      }
      await sleep(500 * 2 ** (attempt - 1));
    }
  }
}

let ids;
try {
  ids = await oldConnections();
} catch (err) {
  console.error(`sweep: could not scan ${args.table}: ${String(err.stderr ?? err.message).trim()}`);
  process.exit(1);
}
const counts = { closed: 0, gone: 0, failed: 0 };
for (let i = 0; i < ids.length; i += PARALLEL) {
  for (const result of await Promise.all(ids.slice(i, i + PARALLEL).map(close))) counts[result]++;
}
console.log(
  `sweep: ${ids.length} old-generation connection${ids.length === 1 ? "" : "s"}: ` +
    `${counts.closed} closed, ${counts.gone} already gone${counts.failed ? `, ${counts.failed} could not be closed` : ""}`,
);
process.exit(counts.failed ? 1 : 0);
