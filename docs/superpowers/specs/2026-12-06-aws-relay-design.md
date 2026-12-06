# AWS relay for hmob: design

Status: draft for review, 2026-12-06. Revised after a design review by an
independent builder and a seven-model panel.

## Why

hmob pairs a phone with a terminal host. When the host has no reachable
address, both ends dial out to a relay that passes sealed frames between them.
There is a Cloudflare relay (`hmob-app/cloudflare-relay`), but from some
networks Cloudflare's path is slow. This repository is the same relay on AWS,
for someone who wants their keystrokes to take AWS's path instead, deployed to
their own account in one command.

Measured from a laptop on the owner's network, through three relays
(CloudFront + API Gateway, API Gateway alone, Cloudflare): the CloudFront path
had the best latency and the least jitter. From a host in Tokyo with every
component in Tokyo, round trips were: Cloudflare 26–30 ms p50, Rust on API
Gateway 48–54 ms p50, CloudFront in front of it +0–5 ms, an earlier Python
Lambda relay 86–93 ms p50.

## Goals

- Protocol-compatible with what the hmob host and app already speak
  (`src/protocol.ts` in cloudflare-relay is the reference): same message types,
  error codes, `retryable` flags and size limits. Neither client changes, and a
  user switches relays by re-running `hmob relay configure`.
- Lowest latency AWS can give a serverless relay: Rust on Lambda (arm64),
  CloudFront at the edge, no database call on the warm forwarding path.
- One-command deploy to the user's own AWS account with SST, which builds the
  Rust binaries and uploads them.
- AWS security best practice: least-privilege roles, the credential never
  stored in AWS and never on a command line, connects without the expected
  headers refused before any code runs, the origin usable only through
  CloudFront, audit logs without secrets or message content, positive and
  negative tests.
- Low cost for one person's use (see Cost).

## Non-goals

- Push notifications. Push belongs to the developer-run push service, which the
  host calls directly whether it runs direct or through a relay. This relay
  answers `push-register` with `{"t":"$push","enabled":false}` and drops
  `push-wake`, exactly like cloudflare-relay. No SNS, no APNs key.
- A multi-tenant or hosted relay. One deployment serves one person's hosts and
  devices.
- A direct (no-CloudFront) mode. API Gateway alone was slower and less stable
  in measurement and cannot carry AWS WAF; one topology keeps the test matrix
  and the security story small.
- Beating Cloudflare's latency from every network. Per-frame Lambda has a floor
  of roughly 40 ms round trip inside one region.
- CI that deploys to AWS. The repository is public; CI builds and tests only.

## Anti-goals

- A client-visible difference that a client acts on: message types, error
  codes, `retryable`, presence messages, size limits.
- The relay seeing or logging plaintext, message bodies, the credential, or
  full pair ids.
- A deploy that silently rotates the credential (locking out paired phones),
  overwrites account-wide settings, or takes over a DNS record it did not
  create.

## Known differences from cloudflare-relay

Each is a property of API Gateway, the same as on the earlier AWS relay the
clients were built against, and none is acted on by the clients (the host only
logs close codes; the iOS and Android transports do not branch on them):

- **Close codes.** API Gateway closes a socket removed with `DeleteConnection`
  with 1000 "Connection Closed Normally" (measured), where cloudflare-relay
  sends 1001 on takeover and 1008 after rotation. No code can be chosen.
- **2-hour connection lifetime.** API Gateway ends every socket after 2 hours;
  the clients reconnect and re-join, and the peer sees `$peer offline` then
  `online`.
- **Frames over 32 KB close the socket (1009).** The clients already respect
  it: the host fragments every outgoing message into 16 KB frames and seals at
  most 22 KiB of terminal output per message (30 KB on the wire); the phone
  uploads long text in pieces. Messages stay limited to 128 KB.
- **Ordering.** Messages from one socket run in concurrent Lambda invocations
  and can arrive out of order. The clients reorder data frames by sequence
  number (window 256), as they do on the earlier AWS relay. The burst test
  measures the maximum displacement.
- **No 64-socket cap.** API Gateway stage throttling and Lambda reserved
  concurrency bound abuse instead; see Cost.
- **A socket may not change seats.** The host and app send exactly one join per
  socket. A second join for the same seat is answered as the first; a join for
  a different seat gets `bad-join` (non-retryable). cloudflare-relay allows the
  move. This keeps every instance's caches valid without cross-instance
  invalidation.
- **Unauthorized connects** get 401 or 403 (403 when the authorizer denies, as
  on the earlier AWS relay; cloudflare-relay sends 401). The host treats both as
  a refused upgrade.
- **Binary frames** are refused by API Gateway itself (close 1003) instead of
  being answered with `not-json`. The clients send only JSON text.
- **Minimum TLS on the default domain.** With the default `*.cloudfront.net`
  certificate CloudFront applies its own TLSv1 policy; TLS 1.2 as a minimum is
  enforced only with `--domain`. The README recommends a custom domain.

## Constraints

- API Gateway WebSocket APIs accept only Regional custom domains: no
  edge-optimized endpoint exists for them, so global acceleration means
  CloudFront in front.
- AWS WAF cannot attach to a WebSocket API, only to CloudFront.
- Lambda authorizers run only on `$connect`; their context map is available to
  the `$connect` integration.
- API Gateway limits: 128 KB per message, 32 KB per frame, 10-minute idle
  timeout, 2-hour connection lifetime. CloudFront's WebSocket idle timeout is
  also 10 minutes; clients ping every 30 s.
- CloudFront needs its certificate in us-east-1.
- SnapStart does not support custom runtimes; Rust runs on `provided.al2023`.
- SST 4.x's Rust runtime is community-supported. `sst deploy` runs
  `cargo lambda build --release --arm64` in the directory of the nearest
  `Cargo.toml` above the handler path and copies
  `target/lambda/<bin>/bootstrap`; the handler is `"<crate dir>.<bin name>"`.
  The build machine needs Rust, cargo-lambda and zig. Pin the SST version.
  Because SST looks for `target/` next to the nearest `Cargo.toml`, the Rust
  code is **one package** (no workspace) with a library and two binaries,
  `relay` and `authorizer`; the handlers are `"<dir>.relay"` and
  `"<dir>.authorizer"`.
- **Lambda runtime exception.** The owner's AWS baseline names Node.js as the
  default Lambda runtime. Rust is a recorded exception, owner-approved on
  2026-12-06, no expiry. Reason: the forwarding function's warm duration fell
  from 38 ms (Python) to 10.7 ms and the round trip by half. Scope: this
  relay's two Lambda functions. Compensating controls: pinned toolchain and
  dependencies (`Cargo.lock`, `rust-toolchain.toml`), `cargo audit` in CI,
  arm64 build reproduced in CI.

## Approaches considered

1. **AppSync Events.** No connection management, but no connect/disconnect
   events (presence would need a workaround), a 25 publish/s per-connection
   limit, and 3–4× the cost for large frames. Rejected.
2. **API Gateway WebSocket + Lambda, CloudFront in front (chosen).** Managed
   sockets, per-frame Lambda in Rust, TLS terminated at an edge near the user,
   AWS's backbone to the region. Measured best on the owner's network.
3. **API Gateway WebSocket + Lambda, direct.** One hop fewer, same cost
   structure, no WAF, measured slower and noisier from the owner's network.
   Not offered.
4. **A resident Rust process (Lightsail/Fargate).** Sub-millisecond forwarding,
   no cold starts, real close codes, but a machine to patch and run. Out of
   scope; revisit if Lambda's ~40 ms floor matters.
5. **CloudFront Functions / Lambda@Edge forwarding frames.** Not possible: they
   see only the HTTP upgrade request, never WebSocket frames.

## Architecture

```
phone ──wss──► CloudFront ──wss──► API Gateway WebSocket ──► Lambda "relay" (Rust)
host  ──wss──►  (any edge)          (one region)              │   in-memory caches
                  adds origin           │ $connect            ▼
                  header                ▼                  DynamoDB table
                                   Lambda "authorizer" (Rust)
```

- **CloudFront** distribution: `PriceClass_All`; caching disabled (TTL 0, no
  cache key parameters); an origin request policy forwarding all viewer
  headers except `Host`, no cookies, no query strings; origin = the API's
  execute-api hostname with `originPath` = `/$default` (the API stage SST
  creates; `--stage` names only the SST stage); HTTPS only, TLS 1.2,
  origin read and keep-alive timeouts 60 s; viewer TLS 1.2_2021; IPv6 on;
  compression off. It sets an origin custom header `x-hmob-origin` (CloudFront
  replaces any viewer-sent header of that name). Optional `--waf-arn` attaches
  an existing CLOUDFRONT-scope web ACL.
- **Custom domain, optional** (`--domain relay.example.com`): ACM certificate in
  us-east-1, DNS-validated in an existing public Route 53 hosted zone of the
  account, alias A/AAAA records to CloudFront. Never creates a hosted zone.
  Without it the relay URL is `wss://<id>.cloudfront.net`.
- **API Gateway WebSocket API**, one stage, route selection expression
  `$request.body.action` (no client sends `action`, so every message reaches
  `$default`). Stage default route throttling: rate 100/s, burst 100 (deploy
  parameters; the defaults are in `defaults.json`). Access
  logs: request time, request id, connection id, event type, route, status,
  authorizer status, error message and the stage name — never headers or
  bodies. WebSocket access logs have no message length variable. Execution logging off, data trace off,
  log retention 14 days. Access logging needs the account-and-region-wide API
  Gateway CloudWatch role. It is **not** a stack resource: if none is set,
  `deploy.sh` creates a tagged role and sets it once, outside the stack;
  it never overwrites an existing setting and `--delete` never removes it.
- **Authorizer Lambda** (Rust, arm64, 128 MB, timeout 3 s) on `$connect`,
  REQUEST type, identity sources `route.request.header.Authorization` and
  `route.request.header.x-hmob-origin`. Whether API Gateway refuses a connect
  missing either header without invoking the authorizer (caching is off) is
  verified in the first implementation task; the authorizer also denies a
  missing header itself. It returns Allow only
  when SHA-256 of the full `Authorization` value equals SHA-256 of
  `"Bearer " + credential` (stored as that digest), and SHA-256 of
  `x-hmob-origin` equals one of the accepted origin digests (current, and
  previous during an origin rotation). Constant-time comparison over digests.
  Deny otherwise (403). Authorizer caching off. The context carries
  `gen` = the first 16 hex digits of the credential digest. It never logs its
  event.
- **Relay Lambda** (Rust, arm64, 128 MB, timeout 5 s) on `$connect`,
  `$disconnect` and `$default`. It never returns an error to API Gateway
  (an error makes API Gateway send its own `{"message": "Internal server
  error"}` frame to the client). Lambda log format JSON with system log level
  WARN, so no START/END/REPORT lines per frame; the application logs JSON
  too.
- **DynamoDB** table, on-demand, AWS-owned key, string partition key `pk`, no
  sort key, numeric TTL attribute `exp`:
  - seat item `pk = "seat#<pair>#<role>"`: `conn`, `at` (connect time, ms),
    `exp`;
  - connection item `pk = "conn#<connectionId>"`: `gen`, optional `pair` and
    `role` once joined, `exp`.
  `exp` is connect time + 3 hours (a connection cannot outlive 2). TTL deletion
  lags, so readers treat an item past `exp` as absent. No GSI: every lookup is
  a strongly consistent `GetItem`.

Both functions are binaries (`relay`, `authorizer`) of one Cargo package, not
a workspace (see Constraints). The protocol and the relay state machine live
in its library target with no AWS dependency, behind two traits (store,
sender), so the behaviour is unit-tested with in-memory fakes.

## Credentials

- `scripts/deploy.sh` generates a 256-bit relay credential (base64url, 43
  characters) into a mode-600 temporary file, and on first deploy a separate
  256-bit origin-verify value.
- **AWS never stores the relay credential**, only the SHA-256 digest of
  `"Bearer " + credential`. The digest of a 256-bit random value cannot be
  turned back into a credential, so it is configuration, not a secret, and may
  live in the authorizer's environment. The authorizer then needs no secret
  store call on cold start.
- **The origin-verify value** is necessarily plaintext in the CloudFront origin
  configuration and in the SST state (stored as an SST secret, encrypted). The
  authorizer holds only its digest. Someone who can read the distribution or
  the state can bypass CloudFront (and its WAF, if any), but still needs the
  relay credential to connect.
- **Plain re-deploys** read the existing digests and origin value back through
  SST secrets; a deploy from another machine therefore never rotates silently.
  The plaintext credential exists only in the hmob configuration of the hosts
  that use it. A new host is configured with the credential copied from an
  existing host's configuration through stdin or a mode-600 file, or by
  `--rotate`. `deploy.sh` has the plaintext only on first deploy, on
  `--rotate`, or when given `--token-file PATH` (mode 600); otherwise the smoke
  test runs its negative checks only and says so. `--require-full-smoke`
  turns that into an error, for accounts whose baseline requires positive
  security tests on every deployment.
- Between the new `gen` taking effect and the sweep, an old-credential socket
  can still exchange frames for a few seconds; the sweep, not a per-frame
  check, ends it, keeping the warm path free of database reads.
- hmob receives the credential only through the environment of the
  `hmob relay configure` process that `deploy.sh` starts. It never appears in
  argv, shell history, logs or deploy output.
- **Rotation** (`--rotate`):
  1. Deploy the new credential digest (and the new `gen`).
  2. The relay's `$connect` handler compares the authorizer's `gen` with its
     own and refuses (403) a connect admitted by an authorizer instance still
     on the old digest, and records `gen` in the connection item.
  3. After the deploy, `deploy.sh` scans the table (paginated, strongly
     consistent) for connection items with an older `gen` and calls
     `DeleteConnection` on each (Gone counts as done, others are retried). It
     sweeps again 60 s later, for connects that an old function instance
     admitted while the update propagated.
  Old sockets are closed at once, not lazily on their next frame.
- The origin value is rotated only with `--rotate-origin`, in one run: deploy
  the authorizer accepting old and new digests; then update CloudFront to send
  the new value and wait until the distribution is Deployed; then deploy again
  without the old digest, and check that the old value is refused.

## Relay behaviour

Same as cloudflare-relay `src/relay.ts`, apart from the known differences
above, with these AWS mechanics:

- **$connect**: refuse a stale `gen` (see Rotation); write the connection item
  `{gen, exp}`.
- **join**: validate role and pair (`^[0-9a-f]{16}$`), else `bad-join`
  (non-retryable). If the connection already holds a seat: the same seat is
  answered as a first join; a different seat is `bad-join`. Otherwise:
  1. Update the connection item with `pair`, `role`, conditioned on
     `attribute_exists(pk) AND attribute_not_exists(#pair)` (the connection is
     still open and not yet seated; this also stops a join racing its own
     `$disconnect` from re-creating the item).
  2. `PutItem` the seat `{conn: me, at: my connect time, exp}` with condition
     `attribute_not_exists(pk) OR #at <= :mine` and `ReturnValues=ALL_OLD`
     (attribute names aliased: `at`, `role` and `pair` are DynamoDB reserved
     words). A failed condition means a newer connection holds the seat: this
     socket is displaced, gets no `$joined`, and is closed with
     `DeleteConnection`, as cloudflare-relay retires a displaced socket.
  3. If `ALL_OLD` returned a previous holder other than this connection (a
     retried put can return itself), `DeleteConnection` exactly that
     connection (retry on throttle; Gone counts as done). Two overlapping
     takeovers each close their own predecessor, so no displaced socket stays
     open. A displaced socket's `$disconnect` finds the seat no longer its own
     and announces nothing.
  4. Send `$joined`. If that post returns Gone, delete the seat conditionally
     (`conn = me`) and stop.
  5. Read the other seat. If held, post `$peer online` to the holder first; on
     Gone, delete that stale seat conditionally and treat it as empty. If it
     was delivered, send `$peer online` to the joiner.
- **forward** (any other non-`$` type, and only from a joined connection): the
  sender's seat comes from the instance cache, else a consistent `GetItem` of
  its connection item; if the item has no seat yet, read once more after
  30 ms (a frame can overtake its own join, since one socket's messages run
  concurrently), then answer `not-joined` (retryable). The clients wait for
  `$joined` before sending data, so this is a backstop. The peer's connection id comes from the cache, else a
  consistent `GetItem` of the other seat. Then `PostToConnection`:
  - delivered → done;
  - `GoneException` → drop the cache entry and re-read the seat. If another
    connection now holds it, post there once. If the dead connection still
    holds it, delete the seat conditionally (`conn = dead`); only if that
    delete succeeded, or the seat was already empty, send `$peer offline` to
    the sender, then re-read the seat and send a corrective `$peer online` if a
    new holder appeared meanwhile (the same rule as `$disconnect`).
  - throttled / `LimitExceededException` → retry once after 20 ms, then drop
    the frame and log a counter (the clients' sequence numbers detect the
    gap, as on the earlier AWS relay);
  - any other error → drop and log; it is not evidence of a dead peer.
- **ping** → `$pong`. **`$`-prefixed type** → `reserved-type`. **Non-JSON or
  not an object** → `not-json`. **push-register / push-wake** → the same
  checks, codes and answers as cloudflare-relay.
- **$disconnect**: delete the connection item; delete the seat conditionally
  (`conn = me`). Only if that delete succeeded, send `$peer offline` to the
  other seat's holder, then read this seat again: if a new connection has
  taken it meanwhile, send `$peer online` to the other holder, so a late
  `offline` cannot be the last word. A failed condition means a newer
  connection took the seat, and nothing is announced.
- **Caches** (per Lambda instance): connection id → seat, never invalidated
  (a connection's seat never changes); seat → connection id of the peer,
  dropped on Gone, overwritten on a fresh read. Missed `$disconnect` events
  leave seat items that the Gone paths above clean up; `exp` bounds the rest.
- **Logs**: one JSON line per connect refusal, join, leave and dropped frame,
  with a 4-hex pair prefix and the role. No bodies, headers, credentials or
  full pair ids.

## Cost and capacity

Tokyo prices, per million forwarded frames:

| Item | Cost |
|---|---|
| API Gateway: each frame is one inbound message and one `PostToConnection`, $1.26 per million messages | $2.52 |
| Lambda arm64: 1 M requests + ~12 ms at 128 MB | ≈ $0.22 |
| DynamoDB: none on the warm path | ≈ $0 |
| CloudWatch Logs: access log lines | ≈ $0.15 |
| **Total** | **≈ $2.9** |

- At the owner's measured average of ~4 frames/s, 8 active hours a day, that is
  ~3.5 M frames, about **$10 a month**. An idle host costs a few cents a month
  in connection minutes and keep-alives.
- CloudFront adds nothing at this volume: origin-to-CloudFront transfer is
  free, and its always-free 1 TB and 10 M requests a month cover the rest.
- **Sized for one person.** Measured traffic is ~4 messages/s on average and
  ~7/s while an agent works; the host coalesces terminal output into frames of
  at most 22 KiB, so a full redraw is one or two frames. Defaults, all deploy
  parameters (`--rate`, `--burst`, `--concurrency`):
  - stage throttle 100 messages/s, burst 100: absorbs an output burst; a frame
    over the limit is dropped by API Gateway and the phone sees a sequence gap,
    so the burst must not be tight;
  - relay reserved concurrency 120: a burst on cold instances fans out (300
    frames at 200/s reached ~100 instances in the spike, and the full 120 on
    the deployed stage), and a Lambda throttle makes API Gateway answer the
    sender `Internal server error` instead of forwarding, so the cap must cover
    the burst plus connects and disconnects. `deploy.sh` rejects
    `--concurrency` below `--burst` + 10; that margin does not prevent
    cold-burst throttles (measured: 2 of 300 frames in a cold 200/s burst at
    these defaults, 17 at the earlier 50 / 50 / 60; none on warm instances);
  - authorizer reserved concurrency 2.
  The defaults were raised from 50 / 50 / 60 by the owner after the first
  measurements. The throttle, not concurrency, bounds message volume and
  therefore cost: a credential holder flooding at 100/s for a month would cost
  about $650 with small messages and up to about $2,600 with 128 KB messages
  (billed in 32 KB units), plus connection minutes for every socket held open; `--budget-email`
  alerts on it. After a few days of real use, read the per-minute
  maximum of API Gateway `MessageCount` and Lambda `ConcurrentExecutions` and
  tune the defaults.
  Reserved concurrency needs 100 unreserved executions left in the account:
  the deploy reads the account limit and, if it is too low (new accounts can
  start at 10), skips it with a warning. The authorizer's reservation, under
  the same check, keeps junk connects from starving the relay.
  Throttling and reserved concurrency limit damage; they are not a bill cap.
  `--budget-email ADDR` (optional) creates an AWS Budgets alert.
- **Bursts** start new instances (cold start ~75–95 ms, empty cache), seen as
  p90 ~670 ms in a 300-frame burst test. Provisioned concurrency is opt-in
  (`--warm N`, roughly $1 a month per instance at 128 MB, on an alias), off by
  default.

## Deploy UX

```
scripts/deploy.sh [--region R] [--stage S] [--domain HOST] [--waf-arn ARN]
                  [--rate N] [--burst N] [--concurrency N]
                  [--warm N] [--budget-email ADDR]
                  [--rotate] [--rotate-origin] [--token-file PATH]
                  [--require-full-smoke] [--skip-hmob]
scripts/deploy.sh --delete --yes [--region R] [--stage S]
```

A stage keeps its settings (domain, web ACL, throttle, concurrency, warm
instances, alert and budget addresses) in its SST secret `Settings`: a plain
re-deploy reuses them, an option changes one, `--no-domain`, `--no-waf`,
`--no-alert-email` and `--no-budget-email` remove one.

Mirrors cloudflare-relay's script: validates every argument; uses the caller's
own temporary AWS credentials (SSO or a role, never access keys) and prints
the target account and region before changing anything; keeps the credential
across plain re-deploys and issues one only on first deploy or `--rotate`;
refuses to point a host configured for a different relay URL at this one
unless `--rotate`; configures the local hmob through the environment; waits
for the CloudFront distribution to be deployed, then runs the smoke test;
prints the next step (`hmob add "My phone"`). With `--waf-arn`, it refuses a
web ACL unless the ACL's data protection configuration substitutes or hashes
the `authorization` header: log redaction alone does not cover sampled
requests, which WAF keeps for up to 3 hours with headers intact. `--delete` removes the stack
(`removal: "remove"`; the table holds nothing worth keeping) and only the DNS
records it created.

Prerequisites checked up front: Node 24, Rust stable, cargo-lambda, zig on
PATH, AWS credentials for the target account, and for `--domain` a public
hosted zone containing HOST.

## IAM

- Relay role: `dynamodb:GetItem`, `PutItem`, `UpdateItem`, `DeleteItem` on the
  table; `execute-api:ManageConnections` on
  `arn:aws:execute-api:<region>:<account>:<api-id>/$default/POST/@connections/*`
  and `…/DELETE/@connections/*` (the API stage, `$default`, not the SST stage);
  its own log group.
- Authorizer role: its own log group only.
- Invoke permissions for API Gateway scoped with `SourceArn` to this API.
- Deploy: the operator's own role; nothing in the stack trusts another
  account or principal.

## Testing

- **Library unit tests** (`cargo test`), against in-memory fakes: every case
  cloudflare-relay's `test/relay.test.ts` covers (error codes and `retryable`,
  presence, seat takeover, reserved types, push answers, not-joined), plus the
  AWS paths: takeover by an older connection refused, disconnect of a displaced
  socket announces nothing, Gone with the dead holder still seated, Gone with a
  new holder, stale peer at join, throttled post, seat change refused, stale
  `gen` refused, two overlapping takeovers close both predecessors, a frame
  that overtakes its join, a join racing its own disconnect, a late `offline`
  followed by the corrective `online`.
- **Authorizer tests**: missing header, wrong scheme, wrong credential, right
  credential with wrong origin, right credential and origin, previous origin
  digest during rotation.
- **deploy.sh tests** with stand-ins for `sst`, `aws` and `hmob` that record
  every argument, asserting the credential never reaches argv or output.
- **Post-deploy smoke test** (`scripts/smoke.mjs`, run by deploy.sh,
  blocking). Always: no credential → refused (401/403); wrong credential →
  refused; straight to execute-api without the origin header → refused. With
  the plaintext credential (see Credentials): through the relay URL →
  `$joined`; host/phone echo round trip; a second phone takes the seat and the
  first is closed; a ~100 KB message sent as 16 KB fragments arrives intact in
  each direction (a small raw WebSocket writer over `node:tls`, because the
  built-in `WebSocket` cannot fragment); on `--rotate`, a socket opened with
  the old credential before the deploy is closed and the old credential is
  then refused — run only when `--token-file` supplies the old credential,
  otherwise skipped with a printed notice (the sweep is still checked by
  scanning for old-`gen` items). `--rotate-origin` likewise needs
  `--token-file` for its positive checks.
- **Probe** (manual, `scripts/probe.mjs`): a latency run within the limits
  reports percentiles and the maximum reorder displacement with zero loss; a
  separate overload run reports sent versus received and Lambda `Throttles`.
- **CI** (GitHub Actions, first-party actions only, pinned by SHA): fmt,
  clippy, tests, `cargo audit`, `cargo lambda build --arm64` for both binaries
  checking the `bootstrap` paths SST expects, script tests. No AWS credentials;
  fork PRs get no secrets.

## Proven in the spike

A throwaway spike (not part of this repository) established:
- SST 4.17.2 builds and uploads the Rust binary with `runtime: "rust"`,
  `handler: "<dir>.<bin>"`, `architecture: "arm64"`; zig must be on PATH
  (a `uv tool install cargo-lambda` puts it in that tool's venv `bin`).
- A raw `aws.cloudfront.Distribution` with the settings above carries the
  upgrade, `Authorization` and frames; `originPath: "/$default"` maps the root
  URL to SST's `$default` stage.
- A Regional custom domain on the WebSocket API takes several minutes after
  creation before it serves its certificate.
- `DeleteConnection` closes the client with 1000.
- Node 24's built-in `WebSocket` (with a `headers` option) drives the smoke
  test without dependencies.
- Rust warm duration p50 10.7 ms, max memory 27 MB, init 70–100 ms.

## Decided by the owner

- Rust on Lambda, infrastructure in SST, built and uploaded by `sst deploy`.
- CloudFront in front of API Gateway.
- Custom domain optional at deploy time.
- Push is not the relay's job.
- Public repository `hmob-app/aws-relay`, MIT, modelled on cloudflare-relay.
- The earlier Python relay stays as it is; retiring it is separate work after
  this relay has run in daily use.

## Calls made for the owner to check

- No direct mode; CloudFront is the only topology.
- The credential is never stored in AWS; its digest is in the authorizer
  environment rather than Secrets Manager.
- The known differences listed above are accepted because the clients do not
  act on them.
- Throttle 100/s burst 100, reserved concurrency 120 (relay) and 2 (authorizer),
  provisioned concurrency off, no WAF and no budget alert unless asked for.
- No AWS deploy from CI.

## Left to the builder

- Module layout inside the package, error types, logging library.
- Exact SST resource wiring.
- How the smoke test and probe drive WebSockets.
- README structure, following cloudflare-relay's.
