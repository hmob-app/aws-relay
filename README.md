# hmob relay for AWS

A relay for [hmob](https://hmob.app/) that you deploy to your own AWS account in
one command. With it your host needs no open port, no VPN and no Tailscale: the
host and the phone both dial out to the relay, and the relay passes their messages
along. Use it when you want your keystrokes on AWS's network, for example when
Cloudflare's path from your network is slow.

```
phone ──wss──► CloudFront ──wss──► API Gateway WebSocket ──► Lambda "relay" (Rust)
host  ──wss──►  (any edge)          (one region)              │   in-memory caches
                  adds the origin       │ $connect            ▼
                  header                ▼                  DynamoDB table
                                   Lambda "authorizer" (Rust)
```

The relay only ever handles ciphertext. Every terminal frame is sealed end to end
by the phone and the host with a key from the pairing QR code, which never reaches
the relay. It speaks the same protocol as
[cloudflare-relay](https://github.com/hmob-app/cloudflare-relay): the same message
types, error codes, `retryable` flags and size limits, so the app and the host work
with either one unchanged. Switching relays is a matter of re-running
`hmob relay configure`.

Both functions are written in Rust (arm64, `provided.al2023`), a deliberate choice
for latency: the forwarding function's warm duration is about 11 ms, against 38 ms
for an earlier Python version, which halved the round trip. CloudFront terminates
TLS at an edge near you and carries the frames over AWS's network to the region.
The warm forwarding path makes no database call.

## What it costs

About **$10 a month** for one person's use, at Tokyo prices. Per million forwarded
frames:

| Item | Cost |
|---|---|
| API Gateway: each frame is one inbound message and one `PostToConnection`, $1.26 per million messages | $2.52 |
| Lambda arm64: 1 M requests + ~12 ms at 128 MB | ≈ $0.22 |
| DynamoDB: none on the warm path | ≈ $0 |
| CloudWatch Logs: access log lines | ≈ $0.15 |
| **Total** | **≈ $2.9** |

- At an average of ~4 frames per second, 8 active hours a day, that is ~3.5 M frames,
  about $10 a month. An idle host costs a few cents a month in connection minutes
  and keep-alives.
- CloudFront adds nothing at this volume: transfer from the origin to CloudFront is
  free, and its always-free 1 TB and 10 M requests a month cover the rest.
- Throttling, not concurrency, bounds message volume and therefore cost. Someone
  with the credential flooding at the default 100 messages per second for a month
  would cost about $650 with small messages and up to about $2,600 with 128 KB
  messages (billed in 32 KB units), plus connection minutes. Throttling and reserved
  concurrency limit the damage; they are not a bill cap. `--budget-email` adds an
  AWS Budgets alert.
- `--warm N` (provisioned concurrency, off by default) costs roughly $1 a month per
  instance.

## Deploy

You need:

- Node.js 24, the AWS CLI, and hmob installed on the host;
- Rust through [rustup](https://rustup.rs), which installs the exact release
  `rust-toolchain.toml` pins (CI uses the same one, with cargo-lambda 1.9.2 and
  cargo-audit 0.23.0), [cargo-lambda](https://www.cargo-lambda.info) and zig (on `PATH`, or
  the `ziglang` Python package that cargo-lambda can use; `uv tool install cargo-lambda`
  and `pipx install cargo-lambda` bring it along): `sst deploy` builds both
  binaries with `cargo lambda build --release --arm64`;
- temporary AWS credentials for the target account in your shell (IAM Identity
  Center or a role). Long-term access keys of an IAM user, and the root user, are
  refused.

```sh
git clone https://github.com/hmob-app/aws-relay.git && cd aws-relay
npm ci
scripts/deploy.sh --region ap-northeast-1    # pick the region nearest your host
                                            # add --domain relay.example.com for your own hostname
                                            # add --alert-email you@example.com to hear about denied connects
hmob add "My phone"                         # scan the QR with the app
```

`hmob add` shows the QR and, the first time, installs the relay bridge as a service
that starts at boot. Run it again for each phone or iPad. `hmob devices` lists them
and `hmob devices --revoke <id>` unpairs one.

`deploy.sh` checks every argument and prerequisite before it changes anything, then
prints the AWS account, region, stage and caller it is about to use, and the stage's
settings. On the first
deploy it generates the relay credential (32 random bytes) and the CloudFront
origin-verify value. A new credential is written to the `--token-file`, if one was
given, before `sst deploy` loads its digest; otherwise it is handed to the host's
hmob configuration right after `sst deploy` succeeds, before anything else can
fail. On `--rotate` the old connections are then closed. Only then does it wait until the CloudFront
distribution is deployed and run the smoke test (`scripts/smoke.mjs`); a failed smoke
test fails the run but keeps the stored credential. The credential never
reaches AWS (see [Credentials](#credentials)), is never printed and never appears on
a command line: hmob receives it through the environment of
`hmob relay configure`.

| Option | Effect |
|---|---|
| `--region R` | AWS region. Default: `$AWS_REGION`, then `$AWS_DEFAULT_REGION`. |
| `--stage S` | SST stage, default `prod`. Letters, digits and hyphens only (at most 40): the name is part of resource names and of the access-log format. Stages are independent relays with their own credentials. |
| `--domain HOST` | Serve the relay at `wss://HOST` instead of `wss://<id>.cloudfront.net`. A public Route 53 hosted zone for the parent (`example.com` for `relay.example.com`) must exist in the account; the stack never creates a zone and never overwrites an existing record. It creates an ACM certificate in us-east-1, validated by DNS, and A/AAAA alias records. Only with a domain is TLS 1.2 the minimum for viewers. Recommended. |
| `--waf-arn ARN` | Attach an existing CLOUDFRONT-scope AWS WAF web ACL. Refused unless the ACL has a data protection for the single header `authorization` (any case) with action `SUBSTITUTION` or `HASH`, and that protection sets neither `ExcludeRuleMatchDetails` nor `ExcludeRateBasedDetails`: WAF keeps sampled requests with their headers for up to 3 hours, and log redaction alone does not cover them. |
| `--no-domain` | Serve the relay at its CloudFront address again (removes the certificate, the alias and its records). |
| `--no-waf` | Detach the web ACL. |
| `--rate N`, `--burst N` | API Gateway stage throttle in messages per second, default 100 / 100. |
| `--concurrency N` | Relay reserved concurrency, default 120; 0 for none, otherwise at least the burst + 10. That margin does not prevent Lambda throttles in a burst on cold instances (measured, see [Measured](#measured)). |
| `--warm N` | Relay provisioned concurrency, default 0 (off), at most `--concurrency`. Avoids cold starts; billed per hour. Turning it on or off moves the routes to another Lambda target, so `deploy.sh` waits 60 s for the new invoke permissions before the smoke test (API Gateway answered 500 for about 25 s without the wait). Verified on a development stage, on and off again. |
| `--alert-email ADDR` | Subscribe ADDR to the alarm on repeated denied connects (below). Verified by tests; the first live use sends AWS's confirmation email, which must be confirmed. |
| `--no-alert-email` | Remove that subscription. |
| `--slack TEAM/CHANNEL` | Also post that alarm, and its return to OK, to a Slack channel, through Amazon Q Developer in chat applications (formerly AWS Chatbot; no charge). TEAM is the Slack workspace ID (listed in that console once the workspace is authorized), CHANNEL the channel ID (the last part of the channel's link). Once per AWS account and Slack workspace, in a browser: open the [console](https://us-east-2.console.aws.amazon.com/chatbot/home) (region us-east-2), choose **Configure new client**, **Slack**, and allow the workspace; then invite `@Amazon Q` to the channel. `deploy.sh` refuses a workspace the account has not authorized. The stack creates the channel configuration in us-east-2; its role and its channel guardrail allow only reading CloudWatch (for the alarm's graph), so nobody in the channel can run anything else through the bot. |
| `--no-slack` | Stop posting there. |
| `--budget-email ADDR` | Create a monthly AWS Budgets cost alert of $20 to ADDR: at 80 % of actual and 100 % of forecast cost. The budget covers the **whole account**, not only this relay, and is separate from the denied-connects alarm. |
| `--no-budget-email` | Remove that budget. |
| `--rotate` | Issue a new credential and close every connection made with the old one. Every host needs the new credential, and every phone must be paired again with `hmob add`. |
| `--rotate-origin` | Replace the CloudFront origin-verify value, in three deploys (accept old and new, send new, accept only new). Paired devices are not affected. |
| `--token-file PATH` | A mode-600 file holding the relay credential. Read when it exists (so the smoke test can run its positive checks), written when a credential is issued. |
| `--require-full-smoke` | Fail unless the positive smoke checks can run, i.e. this run has the credential. For accounts whose rules require positive security tests on every deployment. |
| `--skip-hmob` | Do not touch the local hmob configuration. A deploy that issues a credential (the first deploy, or `--rotate`) then needs `--token-file`, or the credential would be stored nowhere. |
| `--delete --yes` | Remove the stage: its stack, table and the DNS records it created, **and its SST secrets**. A later deploy of the stage is a first deploy and issues a new credential. Refused without `--yes`; takes only `--region` and `--stage` besides. |

Run `scripts/deploy.sh` again after pulling a new version: it updates the code and
keeps the credential.

**Settings are kept per stage.** The domain, web ACL, throttle, concurrency, warm
instances, alert email, Slack channel and budget address a stage was deployed with are stored in its
SST secret `Settings` (none of them is a secret), and `deploy.sh` prints them before
it changes anything. A plain re-deploy reuses them; an option changes that one
setting and is kept from then on; `--no-domain`, `--no-waf`, `--no-alert-email`,
`--no-slack` and `--no-budget-email` remove one. The defaults are in `defaults.json`; a stage keeps
the values it was deployed with when the defaults change later. A host whose hmob
still uses the relay's former address (after `--domain` or `--no-domain`) is pointed
at the new one and keeps its credential.

**Account-wide settings.** Access logging needs API Gateway's CloudWatch role, a
setting for the whole account and region. If none is set, `deploy.sh` creates a role
`hmob-relay-apigateway-logs` (tagged, assumable only by API Gateway for this
account) and sets it, outside the stack. It never overwrites an existing setting,
and `--delete` leaves it in place. This branch is verified by tests only: the
account used for development already had a role, which is not removed to test it. Reserved concurrency needs 100 unreserved Lambda
executions left in the account and region; if there are fewer (new accounts can
start at 10), `deploy.sh` deploys without reservations and says so.

**Every stage is removable.** The SST app uses `removal: "remove"` for every stage,
`prod` included: `--delete` (or `sst remove`) deletes the table with the stack. It
holds only connection state that is gone within 3 hours anyway.

**Re-deploying from another machine.** The plaintext credential lives only in the
hmob configuration of the hosts that use it (and in a `--token-file`). A plain
re-deploy from a machine without it does not rotate anything: it reads the stage's
digests back from the SST secrets, deploys, runs only the negative smoke checks and
says that the positive ones were skipped. Pass `--token-file` with the credential
for the full smoke test, or `--require-full-smoke` to make a missing credential an
error. If the host's hmob has no relay configured yet, `deploy.sh` tells you how to
hand it the credential (from stdin, or with `--token-file`).

**Several hosts.** Your own hosts can share one relay: it keeps every paired device
in its own room. Configure the other hosts with the same address and credential,
passed through the environment or stdin, never on the command line:

```sh
read -rs HMOB_RELAY_TOKEN && HMOB_RELAY_TOKEN="$HMOB_RELAY_TOKEN" hmob relay configure --url wss://relay.example.com
```

Do not share a relay with other people: anyone with the credential who learns a
pair id can take that seat and cut its device off. They still cannot read or forge
a frame. Each person deploys their own, or one person deploys several stages.

## Credentials

- **The relay credential is never stored in AWS.** The authorizer holds only the
  SHA-256 digest of `"Bearer " + credential`, which cannot be turned back into a
  256-bit random credential; it reaches the stack through `sst secret load` from a
  mode-600 file. The first 16 hex digits of the digest name the credential
  generation, so a connect admitted by an authorizer instance still on an old digest
  during a rotation is refused, and `--rotate` closes every connection of an older
  generation right after the deploy and again 60 seconds later.
- **The origin-verify value** is what CloudFront sends in `x-hmob-origin`. It is
  necessarily plaintext in the distribution's configuration and in the SST state
  (stored as an encrypted SST secret); the authorizer holds only its digest.
  Someone who can read the distribution or the state can bypass CloudFront (and its
  WAF, if any), but still needs the relay credential to connect. During an
  `sst deploy` or `sst diff` run, Pulumi's debug log under `.sst/pulumi/` holds the
  origin value in plaintext until the run ends; do not copy `.sst/` while a run is
  in progress.
- **Connects without both headers never reach any code of the relay.** API Gateway
  answers a connect missing `Authorization` or `x-hmob-origin` with 401 without
  invoking the authorizer (measured). That includes anyone connecting straight to
  the execute-api URL, past CloudFront. A connect that carries both headers but a
  wrong credential or origin value is denied by the authorizer with 403. Header
  names match in any letter case.

## What the relay can and cannot see

| The relay sees | The relay never sees |
|---|---|
| a pair id: 16 hex digits of a one-way hash of the pairing key | keystrokes and terminal output |
| whether a socket is the host or the phone | session, workspace and agent names |
| when sockets connect and disconnect, and message sizes | anything hmob reads from or writes to herdr |
| | the pairing key |

What it keeps:

- **DynamoDB**: one item per seat (pair id, role, connection id, connect time) and
  per connection (credential generation, seat once joined). Every item expires 3
  hours after its connect; items are deleted on disconnect.
- **API Gateway access log** (14 days), one JSON line per connect, message and
  disconnect: `requestTime`, `requestId`, `connectionId`, `eventType`, `routeKey`,
  `status`, `authorizerStatus`, `error` and the stage name
  (`stage`). No headers, no source IP (it would be a CloudFront edge anyway) and no
  message bodies. `error` is `$context.error.message` placed inside quotes, on the
  assumption that API Gateway's error messages contain no double quotes.
  Execution logging and data tracing are off.
- **Lambda logs** (14 days, JSON, system log level WARN, so no per-invocation
  START/END/REPORT lines): one line per event such as a refused connect, a join, a
  leave, a seat taken over, a stale seat released, a dropped frame or a failed
  table or management API call, with the role and the first 4 hex digits of the
  pair id. Never a message
  body, a header, the credential, the origin value or a full pair id. The
  authorizer never logs its event.

**Denied-connects alarm.** A CloudWatch metric `hmob-relay/DeniedConnects`
(dimension `Stage`) counts connects answered 401 or 403 in the access log, and an
alarm fires at 20 or more in 5 minutes. It publishes to an SNS topic that only this
alarm may publish to. **Without `--alert-email` or `--slack`, the alarm changes state but
notifies nobody.**

The relay credential only keeps strangers from using your relay. Someone who has it
can connect but cannot read or forge a single frame. The pairing QR is what grants
access to your terminal: treat it like a password.

## Known differences from cloudflare-relay

Each is a property of API Gateway, and the hmob host and app already handle each one:

- **Close codes.** A socket closed by the relay (a seat taken over, a rotation)
  gets 1000 (measured), where cloudflare-relay sends 1001 or 1008. The host only
  logs close codes.
- **2-hour connection lifetime.** API Gateway ends every socket after 2 hours; the
  clients reconnect and re-join, and the peer sees `$peer` offline, then online.
- **Frames over 32 KB close the socket (1009).** The clients already send at most
  16 KB per frame. Messages stay limited to 128 KB: a 100 KB message sent as 16 KB
  frames passes CloudFront and API Gateway intact in both directions and is
  delivered whole (measured).
- **Ordering and loss.** Messages from one socket run in concurrent Lambda
  invocations and can arrive out of order, and a frame can be dropped (see
  [Limits](#limits)). The hmob host and app never skip a frame: they hold frames
  that arrive early, up to about 256 frames ahead of the last one delivered, and
  deliver them in sequence once the gap fills. A loss is noticed only when a later
  frame arrives behind the hole: a frame more than about 256 ahead shows the loss
  at once, and so does a hole that a held frame has waited on for 3 seconds
  (checked once a second, also when the session is quiet). The side that notices
  drops the connection, reconnects and sets up the encrypted channel afresh; the
  app shows that it is reconnecting, and gives up with a message that the relay
  lost a frame only after repeated failed attempts. A dropped **last** frame of a
  burst, which throttling is most likely to hit, has no later frame behind it: its
  output stays missing until the next frame arrives, and then costs the reconnect.
  The host does not act on API Gateway's error answers to a dropped message.
  Measured displacements are under [Measured](#measured).
- **No 64-socket cap.** Stage throttling and reserved concurrency bound abuse
  instead.
- **A socket may not change seats.** A second join for the same seat is answered as
  the first; a join for a different seat gets `bad-join` (not retryable).
  cloudflare-relay allows the move. The host and the app join once per socket.
- **Unauthorized connects** get 401 (a header missing) or 403 (denied by the
  authorizer); cloudflare-relay sends 401. The host treats both as a refused
  upgrade.
- **Binary frames** are refused by API Gateway itself (close 1003) instead of being
  answered with `not-json`. The clients send only JSON text.
- **Minimum TLS on the default domain.** With the default `*.cloudfront.net`
  certificate CloudFront applies its own TLSv1 policy; TLS 1.2 as a minimum needs
  `--domain`.
- **No message length in the access log.** WebSocket access logs have no response
  length variable; the format logs the authorizer status instead.

## Limits

- **No lock-screen push.** Push belongs to the app developer's push service, which
  the host calls directly. The relay answers `push-register` with
  `{"t":"$push","enabled":false}` and drops `push-wake`, as cloudflare-relay does.
- **Latency floor.** Every frame is a Lambda invocation: from a host in the same
  region the round trip is about 50 ms at the median, where Cloudflare measured
  26–30 ms from a host in the same city. From a network where Cloudflare's path was
  slow, the CloudFront path measured faster and steadier than both Cloudflare and
  API Gateway without CloudFront.
- **Cold starts.** A new Lambda instance takes 70–100 ms to start and has an empty
  cache. Bursts start new instances, which shows up as an occasional slow frame
  and, in large bursts, as reordering (see [Measured](#measured)). `--warm N` keeps
  N instances ready.
- **Sized for one person.** The defaults (100 messages per second, burst 100, 120
  reserved executions) are meant for one person's traffic: about 4 messages per
  second on average and 7 while an agent works; 10 frames per second each way and a
  sustained 50 per second one way lost nothing in measurement. Bursts on cold
  instances lose a few frames (see [Measured](#measured)), and each loss costs a
  reconnect once a later frame shows it (see Ordering and loss above). Frames are
  lost in three ways:
  - messages over the stage throttle are answered `Too Many Requests` by API
    Gateway and dropped;
  - when every reserved execution is busy, Lambda throttles the invocation and API
    Gateway answers the sender `{"message": "Internal server error", ...}` instead
    of forwarding: 2 such answers for 2 Lambda throttles in a 200/s burst on cold
    instances, although the reservation exceeds the burst by 20;
  - a `PostToConnection` that API Gateway refuses as over its limit is retried once
    after 20 ms, then dropped (none at the current defaults; about 3 % of a
    sustained 50/s stream at the earlier 50 / 50 / 60).

  After a few days of real use, read the per-minute maximum of API Gateway
  `MessageCount` and Lambda `ConcurrentExecutions` and tune `--rate`, `--burst` and
  `--concurrency`.
- **A credential holder can run up the bill** up to the throttle (see the cost
  section). If the credential leaks, run `scripts/deploy.sh --rotate`.
- **Restarts.** A deploy replaces the functions; open connections stay open, and the
  new code serves their next frames.

## Measured

`scripts/probe.mjs` against a stage with the defaults (100 / 100 / 120), run from a
host in the same region (ap-northeast-1), 2026-12-06. Frames of 300 bytes.

**Latency run** (`latency`, 300 frames at 10 per second from the phone, each echoed
by the host, after 5 uncounted warm-up frames), three runs:

| | p50 | p95 | p99 | max | lost | max displacement, phone → host / round trip |
|---|---|---|---|---|---|---|
| run 1 | 50.5 ms | 77.6 ms | 130.9 ms | 177.5 ms | 0 / 300 | 1 / 1 |
| run 2 | 47.4 ms | 74.0 ms | 125.8 ms | 149.0 ms | 0 / 300 | 1 / 1 |
| run 3 | 49.9 ms | 71.2 ms | 141.5 ms | 160.2 ms | 0 / 300 | 0 / 1 |

Connect 56–91 ms, join 37–45 ms; at most 3 concurrent executions.

**Overload runs** (`overload`, the host sends 300 frames to the phone, no echo; the
probe tallies every answer the host gets by kind; Lambda metrics of the relay
function for the minute of the run):

| | received | answers to the host | `PostToConnection` limit | max displacement | Lambda `Throttles` | max `ConcurrentExecutions` |
|---|---|---|---|---|---|---|
| 200/s, right after a deploy (instances cold) | 298 / 300 | 2 `Internal server error` | 0 dropped | 218 | **2** | 120 |
| 200/s, 2 minutes later | 300 / 300 | none | 0 dropped | 27 | 0 | 20 ¹ |
| 50/s | 300 / 300 | none | 0 dropped | 5 | 0 | 20 ¹ |

¹ The two runs share a minute of Lambda metrics.

What this shows:

- At 10 frames per second in each direction, at 50/s one way, and in a 200/s burst
  on warm instances nothing was lost, and reordering stayed inside the clients'
  window of about 256.
- No frame was answered `Too Many Requests`: 300 frames sent in 1.5 s stay under a
  stage throttle of 100 / 100 (it admitted 258–272 of 300 at 50 / 50).
- With cold instances, a 200/s burst fans out to the full reservation of 120, and
  Lambda throttles a few invocations, although the reservation exceeds the burst by
  20: the margin does not prevent cold-burst throttles. Each throttle is one
  `Internal server error` answer to the sender (API Gateway counted them as
  `ExecutionError`), and that frame is lost. Reordering in the cold burst (218)
  comes close to the clients' window of about 256; beyond it a client reconnects.
- The earlier defaults (50 / 50 / 60) lost far more in the same runs: 240 of 300
  received in the cold 200/s burst (17 Lambda throttles), 256 of 300 two minutes
  later, and 292 of 300 at 50/s (`PostToConnection` limit).

Real use is far below these rates (about 4 messages per second on average, 7 while
an agent works; the host coalesces terminal output into messages of at most 22 KiB).

## Development

```sh
npm ci
npm test                                   # cargo test in relay/, then the script tests
cd relay && cargo fmt --check && cargo clippy --all-targets -- -D warnings
cargo lambda build --release --arm64       # in relay/: the two bootstraps SST uploads
```

The relay is one Cargo package with a library and two binaries, `relay` and
`authorizer` (SST's Rust support looks for `target/` next to the nearest
`Cargo.toml`, so there is no workspace). The protocol and the relay state machine
live in the library with no AWS dependency, behind traits for the table and the sender, so
their tests run against in-memory fakes. They cover what cloudflare-relay's tests
cover (error codes and their `retryable` flag, presence, seat takeover, reserved
types, push answers) plus the AWS paths: takeover refused for an older connection,
a dead peer still seated or replaced, a stale peer at join, throttled posts, a
refused seat change, a stale credential generation, overlapping takeovers, a frame
that overtakes its join, a join racing its own disconnect, and a late `offline`
followed by the corrective `online`. The authorizer's tests cover missing headers,
the wrong scheme, the wrong credential, the wrong origin and the previous origin
during a rotation, with header names in any case.

`deploy.sh` is tested against stand-ins for `sst`, `aws`, `hmob` and the build
tools that record every argument, so the tests can check that no credential, origin
value or digest reaches a command line or the output; `deploy-lib.mjs` has its own
unit tests.

After a deploy, check a stage by hand (the credential on a file descriptor, never
in argv):

```sh
node scripts/smoke.mjs --url wss://relay.example.com \
  --direct-url 'wss://<api-id>.execute-api.<region>.amazonaws.com/$default' --token-fd 3 3<token-file
node scripts/probe.mjs latency  --url wss://relay.example.com --token-fd 3 3<token-file
node scripts/probe.mjs overload --url wss://relay.example.com --token-fd 3 3<token-file   # short: 300 frames
```

The overload run prints its time window; read the relay function's Lambda
`Throttles` and `ConcurrentExecutions` for it. `probe.mjs host --pair <16 hex>` runs
just the echo host, so that `latency --pair` can measure from another network.

CI builds and tests only (format, lint, tests, `cargo audit`, the arm64 build of
both binaries, the script tests); it never deploys to AWS.

| File | Role |
|---|---|
| `sst.config.ts` | The stack: CloudFront, API Gateway WebSocket, both functions, table, alarm, optional domain, WAF, alert email, Slack channel and budget |
| `relay/src/protocol.rs` | Message types, error codes and limits shared with the clients |
| `relay/src/relay.rs` | The relay state machine: joins, presence, forwarding, takeover |
| `relay/src/auth.rs` | Credential and origin checks of the authorizer |
| `relay/src/store.rs` | What the relay needs, as traits: the table, the sender and a clock |
| `relay/src/dynamo.rs` | The table in DynamoDB |
| `relay/src/apigw.rs` | The sender: `PostToConnection` and `DeleteConnection` |
| `relay/src/fake.rs`, `relay/src/relay_tests.rs`, `relay/src/relay_race_tests.rs` | In-memory fakes; the relay tests (cloudflare-relay parity, then races, takeovers and failure paths) |
| `relay/src/bin/relay.rs`, `relay/src/bin/authorizer.rs` | The Lambda entry points |
| `scripts/deploy.sh` | Deploy, rotate, delete; configures the local hmob |
| `scripts/deploy-lib.mjs` | What `deploy.sh` parses and checks: settings, secret lists, AWS CLI answers |
| `defaults.json` | The default throttle, concurrency and warm instances (read by `sst.config.ts`, `deploy.sh` and the tests) |
| `scripts/sweep.mjs` | Closes connections of an older credential generation after `--rotate` |
| `scripts/smoke.mjs`, `scripts/wsraw.mjs` | Post-deploy smoke test; a small WebSocket client that can fragment messages |
| `scripts/probe.mjs` | Latency and overload probe |
| `docs/superpowers/` | Design and implementation plan |

## License

[MIT](LICENSE). This repository holds only the relay; hmob itself is not open source.
