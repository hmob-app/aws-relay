#!/usr/bin/env bash
# Deploy the hmob relay to your own AWS account with SST, then point this
# host's hmob at it.
#
#   scripts/deploy.sh [--region R] [--stage S] [setting options]
#                     [--rotate | --rotate-origin] [--token-file PATH]
#                     [--require-full-smoke] [--skip-hmob]
#   scripts/deploy.sh --delete --yes [--region R] [--stage S]
#
#   --region R            AWS region (default: $AWS_REGION, then $AWS_DEFAULT_REGION)
#   --stage S             SST stage, letters, digits and hyphens (default prod)
#   --rotate              issue a new relay credential and close every connection made
#                         with the old one; every phone must scan a new QR
#   --rotate-origin       replace the CloudFront origin-verify value (three deploys)
#   --token-file PATH     a mode-600 file with the relay credential: read if it exists
#                         (for the full smoke test), written when a credential is issued
#   --require-full-smoke  fail unless the positive smoke checks can run
#   --skip-hmob           do not touch the local hmob configuration; a deploy that issues
#                         a credential (the first one, or --rotate) then needs --token-file
#   --delete --yes        remove the stage (stack, table, the DNS records it created)
#                         and its SST secrets: a later deploy issues a new credential
#
# Setting options. A stage keeps its settings between deploys (in its SST secret
# Settings): a plain re-deploy reuses them, an option changes that one setting.
# The defaults are in defaults.json.
#   --domain HOST         serve the relay at HOST (e.g. relay.example.com); a public
#                         Route 53 hosted zone for its parent (example.com) must exist
#   --no-domain           serve it at its CloudFront address again
#   --waf-arn ARN         attach an existing CLOUDFRONT-scope web ACL; refused unless
#                         its data protection substitutes or hashes the authorization header
#   --no-waf              detach it
#   --rate N, --burst N   API Gateway throttle, messages per second
#   --concurrency N       relay reserved concurrency (0 = none; else >= burst + 10)
#   --warm N              relay provisioned concurrency (0 = off; billed per hour)
#   --alert-email ADDR    subscribe ADDR to the alarm on repeated denied connects
#   --no-alert-email      remove that subscription
#   --slack TEAM/CHANNEL  also post that alarm to a Slack channel (workspace ID /
#                         channel ID) through Amazon Q Developer in chat applications.
#                         Once per account and workspace, in a browser: authorize the
#                         workspace in its console (region us-east-2), and invite
#                         @Amazon Q to the channel
#   --no-slack            stop posting there
#   --budget-email ADDR   monthly AWS Budgets cost alert to ADDR (account-wide)
#   --no-budget-email     remove that budget
#
# Uses the AWS credentials of this shell, which must be temporary (IAM Identity
# Center or a role). The relay credential is generated here and never reaches
# AWS: only its SHA-256 digest is deployed, through `sst secret load` from a
# mode-600 file. hmob receives it through the environment. It never appears in
# argv or in any output.

set -euo pipefail
# This script handles the relay credential: never trace it.
{ set +x; } 2>/dev/null
umask 077
# Byte-wise character classes in the argument checks below.
LC_ALL=C

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
LIB=(node "$HERE/scripts/deploy-lib.mjs")
REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-}}"
STAGE="prod"
SETTING_FLAGS=() # the setting options as given; deploy-lib checks and applies them
TOKEN_FILE=""
TOKEN_FILE_SET=false
ROTATE=false
ROTATE_ORIGIN=false
REQUIRE_FULL_SMOKE=false
SKIP_HMOB=false
DELETE=false
YES=false
DEPLOY_OPTIONS=false
ROLE_NAME="hmob-relay-apigateway-logs"
# The SST app name in sst.config.ts; its function log groups are /aws/lambda/<app>-<stage>-{relay,authorizer}.
APP="hmob-aws-relay"

usage() { sed -n '2,/^$/p' "$0" | sed '$d; s/^# \{0,1\}//'; }
bad() { echo "$*" >&2; exit 2; }
die() { echo "$*" >&2; exit 1; }
need_value() { [ $# -ge 2 ] || bad "$1 needs a value"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --region) need_value "$@"; REGION="$2"; shift 2 ;;
    --stage) need_value "$@"; STAGE="$2"; shift 2 ;;
    --domain|--waf-arn|--rate|--burst|--concurrency|--warm|--budget-email|--alert-email|--slack)
      need_value "$@"; SETTING_FLAGS+=("$1" "$2"); DEPLOY_OPTIONS=true; shift 2 ;;
    --no-domain|--no-waf|--no-alert-email|--no-slack|--no-budget-email)
      SETTING_FLAGS+=("$1"); DEPLOY_OPTIONS=true; shift ;;
    --token-file) need_value "$@"; TOKEN_FILE="$2"; TOKEN_FILE_SET=true; DEPLOY_OPTIONS=true; shift 2 ;;
    --rotate) ROTATE=true; DEPLOY_OPTIONS=true; shift ;;
    --rotate-origin) ROTATE_ORIGIN=true; DEPLOY_OPTIONS=true; shift ;;
    --require-full-smoke) REQUIRE_FULL_SMOKE=true; DEPLOY_OPTIONS=true; shift ;;
    --skip-hmob) SKIP_HMOB=true; DEPLOY_OPTIONS=true; shift ;;
    --delete) DELETE=true; shift ;;
    --yes) YES=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

# --- Arguments: all checked before any tool runs.
if [ -z "$REGION" ]; then bad "no region: pass --region (or set AWS_REGION)"; fi
[[ "$REGION" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]+$ ]] || bad "invalid --region '$REGION': an AWS region name such as eu-west-1"
# The stage name is embedded in resource names and the access-log format.
[[ "$STAGE" =~ ^[A-Za-z0-9-]{1,40}$ ]] || bad "invalid --stage '$STAGE': letters, digits and hyphens, at most 40"
if [ "$DELETE" = true ] && [ "$DEPLOY_OPTIONS" = true ]; then bad "--delete takes only --yes, --region and --stage"; fi
if [ "$DELETE" = true ] && [ "$YES" = false ]; then
  bad "--delete removes stage $STAGE in $REGION, its table and its credential, for good: pass --yes to confirm"
fi
if [ "$YES" = true ] && [ "$DELETE" = false ]; then bad "--yes confirms --delete, and goes only with it"; fi
if [ "$TOKEN_FILE_SET" = true ] && [ -z "$TOKEN_FILE" ]; then bad "--token-file needs a path"; fi
if [ "$ROTATE" = true ] && [ "$ROTATE_ORIGIN" = true ]; then bad "--rotate and --rotate-origin: one at a time"; fi
if [ "$ROTATE" = true ] && [ "$SKIP_HMOB" = true ] && [ -z "$TOKEN_FILE" ]; then
  bad "--rotate --skip-hmob needs --token-file PATH, or the new credential would be stored nowhere"
fi
command -v node >/dev/null 2>&1 || die "missing prerequisites: Node.js 24 or later (node)"
# The setting options' formats (their combination is checked once the stage's settings are read).
"${LIB[@]}" flags ${SETTING_FLAGS[@]+"${SETTING_FLAGS[@]}"} || exit 2

cd "$HERE"
SST=(npx --no-install sst)

# --- Prerequisites.
missing=()
# Sets CARGO_LAMBDA_ENV to the bin directory of cargo-lambda's own environment when that
# environment's python3 has the ziglang package (`uv tool install`, `pipx install`).
CARGO_LAMBDA_ENV=""
zig_beside_cargo_lambda() {
  local cl real
  cl="$(command -v cargo-lambda)" || return 1
  real="$(node -e 'process.stdout.write(require("fs").realpathSync(process.argv[1]))' "$cl")" || return 1
  [ -x "${real%/*}/python3" ] && "${real%/*}/python3" -c 'import ziglang' >/dev/null 2>&1 || return 1
  CARGO_LAMBDA_ENV="${real%/*}"
}
NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
[ "$NODE_MAJOR" -ge 24 ] || missing+=("Node.js 24 or later (found ${NODE_MAJOR})")
command -v aws >/dev/null 2>&1 || missing+=("the AWS CLI (aws)")
if [ "$DELETE" = false ]; then
  command -v cargo >/dev/null 2>&1 || missing+=("Rust (cargo) through rustup, see https://rustup.rs")
  command -v cargo-lambda >/dev/null 2>&1 || missing+=("cargo-lambda, see https://www.cargo-lambda.info")
  # cargo-lambda links with zig: a zig binary, or the ziglang Python package it can use,
  # which `uv tool install` and `pipx install` put in cargo-lambda's own environment.
  if ! command -v zig >/dev/null 2>&1 && ! python3 -c 'import ziglang' >/dev/null 2>&1; then
    if zig_beside_cargo_lambda; then
      # cargo-lambda runs `python3 -m ziglang` with the python3 on PATH, not with its own
      # environment's, so the build would not find the package: put that environment first.
      PATH="$CARGO_LAMBDA_ENV:$PATH"
      export PATH
    else
      missing+=("zig (on PATH, or the ziglang Python package)")
    fi
  fi
fi
if [ "${#missing[@]}" -gt 0 ]; then
  echo "missing prerequisites:" >&2
  printf '  %s\n' "${missing[@]}" >&2
  exit 1
fi

WORK="$(mktemp -d)"
DEPLOYED="$WORK/prev"     # the secrets the stage last ran with
LOADED=""                 # the secrets last loaded into the stage's secret store
STORE_DIRTY=false         # the secret store may hold values the stage does not run with
DEPLOY_STARTED=false      # an `sst deploy` has run: whatever was loaded may be live
NEW_TOKEN=false           # this run issues a credential (first deploy, or --rotate)
OLD_TOKEN=""              # a file with the credential --rotate replaces, for the smoke test
TOKEN_BACKUP=""           # a file with what --token-file held before this run overwrote it
TOKEN_FILE_REPLACED=false # --token-file now holds this run's new credential
PENDING=""                # a new credential for hmob, kept outside $WORK until hmob has it
SWEEP_TRIED=false         # --rotate got as far as closing the old connections
TOKEN_STATE=""

# On any exit, if the stage's secret store may differ from what the stage runs
# with, it is put back. Then a credential this run issued is handled by what it
# may be by now (`--token-file` and the pending file hold it):
#
#   live      the deploy with its digest succeeded      keep it; on failure say where it is
#   maybe     a deploy with its digest started, or the  keep it, the previous one beside it
#             store could not be put back               (PATH.old); say what to run
#   unused    neither: it never reached the stage       put the token file back as it was
#                                                       (or remove it), delete the pending file
finish() {
  local rc=$? store_ok=true state=""
  # A second Ctrl-C must not cut the restore short.
  trap '' INT TERM HUP
  SHIELD=true
  trap - EXIT
  if [ "$STORE_DIRTY" = true ]; then
    echo "The run stopped after the stage's secrets were changed; putting them back." >&2
    restore_secrets "$DEPLOYED" "$LOADED" || store_ok=false
  fi
  if [ "$NEW_TOKEN" = true ]; then
    if [ -f "$DEPLOYED/TokenDigest" ] && cmp -s "$DEPLOYED/TokenDigest" "$WORK/next/TokenDigest"; then
      state=live
    elif [ "$DEPLOY_STARTED" = true ] || [ "$store_ok" = false ]; then
      state=maybe
    else
      state=unused
    fi
  fi
  case "$state" in
    unused) drop_new_credential ;;
    live) if [ "$rc" -ne 0 ]; then say_live_credential; fi ;;
    maybe) say_maybe_credential "$store_ok" ;;
  esac
  rm -rf "$WORK"
  exit "$rc"
}

drop_new_credential() {
  if [ "$TOKEN_FILE_REPLACED" = true ]; then
    if [ -n "$TOKEN_BACKUP" ]; then
      if put_token_file "$TOKEN_BACKUP"; then
        echo "$TOKEN_FILE holds what it held before this run again." >&2
      else
        echo "Could not put back what $TOKEN_FILE held before; it holds a credential that never reached the stage." >&2
      fi
    elif rm -f "$TOKEN_FILE"; then
      echo "$TOKEN_FILE was removed: the credential written to it never reached the stage." >&2
    fi
  fi
  if [ -n "$PENDING" ]; then rm -f "$PENDING"; fi
}

say_live_credential() {
  if [ -n "$PENDING" ]; then
    echo "The new relay credential is live: the stage runs with its digest. It is kept in $PENDING (mode 600)." >&2
    echo "Store it in hmob, then delete the file:" >&2
    echo "  HMOB_RELAY_TOKEN=\"\$(cat $PENDING)\" hmob relay configure --url ${URL:-<relay url>}" >&2
  elif [ "$TOKEN_FILE_REPLACED" = true ]; then
    echo "The new relay credential is live and kept in $TOKEN_FILE (mode 600)." >&2
    if [ "$SKIP_HMOB" = false ]; then
      echo "Store it in hmob:" >&2
      echo "  HMOB_RELAY_TOKEN=\"\$(cat $TOKEN_FILE)\" hmob relay configure --url ${URL:-<relay url>}" >&2
    fi
  fi
  if [ "$ROTATE" = true ] && [ "$TOKEN_STATE" = yes ] && [ "$SWEEP_TRIED" = false ]; then
    echo "Then close the connections made with the old credential:" >&2
    echo "  node scripts/sweep.mjs --region $REGION --table ${TABLE:-<table>} --endpoint ${MGMT_ENDPOINT:-<mgmtEndpoint>} --gen ${GEN:-<gen>}" >&2
    if [ -z "$TABLE" ]; then echo "  (the values are among the outputs sst deploy printed above)" >&2; fi
  fi
}

say_maybe_credential() { # STORE_OK
  local old=""
  if [ "$1" = true ]; then
    echo "A deploy with the new relay credential's digest started, so the stage may run with it or with the previous one." >&2
  else
    echo "The stage's secret store could not be put back: the stage may run with the new relay credential or the previous one." >&2
  fi
  if [ "$TOKEN_FILE_REPLACED" = true ]; then
    if [ -n "$TOKEN_BACKUP" ] && cp "$TOKEN_BACKUP" "$TOKEN_FILE.old"; then old="$TOKEN_FILE.old"; fi
    echo "$TOKEN_FILE keeps the new credential (mode 600)${old:+; what it held before is in $old (mode 600)}." >&2
    echo "Deploy again with --token-file $TOKEN_FILE once AWS is reachable. If it is refused as not this relay's" >&2
    echo "credential, the secret store holds the previous digest: deploy with ${old:+--token-file $old, or }no --token-file." >&2
  fi
  if [ -n "$PENDING" ]; then
    echo "The new relay credential is kept in $PENDING (mode 600)." >&2
    echo "Deploy again with --token-file $PENDING once AWS is reachable. If it is refused as not this relay's" >&2
    echo "credential, the secret store holds the previous digest: a plain deploy applies it again. Then delete $PENDING." >&2
  fi
}

trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# --- Who and where, before anything changes.
if ! IDENTITY="$(aws sts get-caller-identity --output json 2>&1)"; then
  printf '%s\n' "$IDENTITY" >&2
  die "no AWS credentials for this shell; sign in first (aws sso login, or assume a role)."
fi
{ read -r ACCOUNT; read -r CALLER; } < <(printf '%s' "$IDENTITY" | "${LIB[@]}" identity)
[ -n "$ACCOUNT" ] && [ -n "$CALLER" ] || die "could not read the caller's identity"
PARTITION="$(printf '%s' "$CALLER" | cut -d: -f2)"
case "$CALLER" in
  *:user/*|*:root) die "the AWS credentials of this shell belong to an IAM user ($CALLER). Use temporary credentials: IAM Identity Center (aws sso login) or a role." ;;
esac
echo "→ AWS account $ACCOUNT, region $REGION, stage $STAGE (caller $CALLER)"

export AWS_REGION="$REGION"
# The credential never reaches sst.config.ts; the settings are exported below, every one.
unset HMOB_DOMAIN HMOB_RATE HMOB_BURST HMOB_CONCURRENCY HMOB_AUTH_CONCURRENCY HMOB_WARM \
  HMOB_WAF_ARN HMOB_BUDGET_EMAIL HMOB_ALERT_EMAIL HMOB_SLACK HMOB_RELAY_TOKEN

if [ ! -d node_modules/sst ]; then
  echo "→ installing dependencies"
  npm ci --no-audit --no-fund
fi

CREDENTIAL_SECRETS=(TokenDigest OriginValue OriginAccept)
SECRET_NAMES=("${CREDENTIAL_SECRETS[@]}" Settings)

# Reads the stage's secrets into $WORK/prev (one file per secret) and prints
# "yes" or "no" (is there a credential digest), or "missing" (no secrets at all:
# a first deploy), or fails. Only "missing" and "no" may lead to a new
# credential: any other failure (signed out, throttled, output it cannot read)
# must stop the caller, or a transient error would rotate the credential and
# lock out every paired phone.
token_state() {
  local rc=0
  rm -rf "$WORK/prev"
  mkdir "$WORK/prev"
  "${SST[@]}" secret list --stage "$STAGE" >"$WORK/list" 2>&1 || rc=$?
  if [ "$rc" -ne 0 ]; then
    if grep -q 'No secrets found' "$WORK/list"; then
      echo missing
      return 0
    fi
    grep -vE '^[A-Za-z][A-Za-z0-9_]*=' "$WORK/list" >&2 || true
    echo "could not read the stage's secrets (sst secret list failed); nothing was changed." >&2
    return 1
  fi
  # Prints no line of the list, which holds secrets.
  if ! "${LIB[@]}" secrets "$WORK/list" "$WORK/prev"; then
    echo "could not read the stage's secrets; nothing was changed." >&2
    return 1
  fi
}

# Writes 32 random bytes, base64url, to the new file $1.
new_secret() { "${LIB[@]}" new-secret "$1"; }

# Writes the digest the authorizer checks, hex SHA-256 of "Bearer " + the credential in $1, to $2.
write_digest() { "${LIB[@]}" digest "$1" "$2"; }

# Do the secrets in directories $1 and $2 match?
same_secrets() {
  local name
  for name in "${SECRET_NAMES[@]}"; do
    if [ -f "$1/$name" ] || [ -f "$2/$name" ]; then
      cmp -s "$1/$name" "$2/$name" || return 1
    fi
  done
}

# Runs `sst` on the secret store. While finish() restores the store, the script
# ignores INT, TERM and HUP, but node resets them: a second Ctrl-C reaches the whole
# process group and would stop `sst secret load` halfway. So the restore runs the
# command in its own session, out of the terminal's reach.
SHIELD=false
sst_store() {
  if [ "$SHIELD" = false ]; then "${SST[@]}" "$@"; return; fi
  local pid
  if command -v setsid >/dev/null 2>&1; then
    setsid "${SST[@]}" "$@" </dev/null &
    pid=$!
  else
    set -m
    "${SST[@]}" "$@" </dev/null &
    pid=$!
    set +m
  fi
  wait "$pid"
}

# Loads the secrets in directory $1 into the stage's secret store, from a mode-600 file.
load_secrets() {
  local name
  : >"$WORK/load.env"
  for name in "${SECRET_NAMES[@]}"; do
    if [ -f "$1/$name" ]; then
      { printf '%s=' "$name"; cat "$1/$name"; printf '\n'; } >>"$WORK/load.env"
    fi
  done
  if ! sst_store secret load "$WORK/load.env" --stage "$STAGE" >"$WORK/load.out" 2>&1; then
    rm -f "$WORK/load.env"
    grep -vE '^[A-Za-z][A-Za-z0-9_]*=' "$WORK/load.out" >&2 || true
    return 1
  fi
  rm -f "$WORK/load.env"
}

# After a failed deploy: put the secret store back to what the stage last ran
# with ($1), removing what only the failed attempt ($2) had.
restore_secrets() {
  local name ok=true
  # A first deploy has nothing to put back, only secrets to remove.
  if [ -n "$(ls -A "$1" 2>/dev/null)" ]; then load_secrets "$1" || ok=false; fi
  for name in "${SECRET_NAMES[@]}"; do
    if [ -f "$2/$name" ] && [ ! -f "$1/$name" ]; then
      sst_store secret remove "$name" --stage "$STAGE" >/dev/null 2>&1 || ok=false
    fi
  done
  if [ "$ok" = true ]; then
    echo "The stage's secrets were put back as they were; run the deploy again." >&2
    return 0
  fi
  echo "Could not put the stage's secrets back: the secret store may now hold a credential" >&2
  echo "digest, origin value or settings the stage does not run with." >&2
  return 1
}

# Replaces --token-file with the credential in $1, atomically, mode 600.
put_token_file() {
  local tmp
  tmp="$(mktemp "$(dirname "$TOKEN_FILE")/.hmob-relay-token.XXXXXX")" || return 1
  if cat "$1" >"$tmp" && mv -f "$tmp" "$TOKEN_FILE"; then return 0; fi
  rm -f "$tmp"
  return 1
}

URL=""
EDGE_URL=""
DIRECT_URL=""
TABLE=""
MGMT_ENDPOINT=""
DISTRIBUTION_ID=""
GEN=""
read_outputs() {
  [ -f .sst/outputs.json ] || die "sst deploy wrote no .sst/outputs.json"
  local values
  values="$("${LIB[@]}" outputs .sst/outputs.json)" || die "sst deploy's outputs are not what this script expects"
  { read -r URL; read -r EDGE_URL; read -r DIRECT_URL; read -r TABLE; read -r MGMT_ENDPOINT; read -r DISTRIBUTION_ID; read -r GEN; } <<<"$values"
}

# Deploys with the secrets in directory $1 (loading them first if they changed).
# On any failure before the deploy succeeded, `finish` puts the secret store back.
deploy_with() {
  local dir="$1"
  if ! same_secrets "$dir" "$DEPLOYED"; then
    LOADED="$dir"
    STORE_DIRTY=true
    load_secrets "$dir" || die "could not load the stage's secrets (sst secret load failed)."
  fi
  rm -f .sst/outputs.json
  # From here on, a deploy that fails or is interrupted may have applied part of the stack.
  DEPLOY_STARTED=true
  "${SST[@]}" deploy --stage "$STAGE" || die "The deploy of stage $STAGE failed."
  # The stage runs with these secrets now.
  DEPLOYED="$dir"
  STORE_DIRTY=false
  read_outputs
}

# The relay's generation is the start of the digest just deployed ($1).
check_gen() {
  if [ "$(head -c 16 "$1/TokenDigest")" != "$GEN" ]; then
    echo "Stage $STAGE reports another credential generation than the digest just deployed." >&2
    die "Its secret store holds that digest, and any credential this run issued is stored; a plain deploy applies it again."
  fi
}

if [ "$DELETE" = true ]; then
  echo "→ removing stage $STAGE: its stack, table and the DNS records it created"
  "${SST[@]}" remove --stage "$STAGE"
  for name in "${SECRET_NAMES[@]}"; do
    "${SST[@]}" secret remove "$name" --stage "$STAGE" >/dev/null 2>&1 || true
  done
  if [ "$(token_state 2>/dev/null || echo unknown)" != missing ]; then
    echo "The stage is removed, but some of its SST secrets may remain (sst secret list --stage $STAGE)." >&2
  fi
  echo "Done. Phones paired through this relay can no longer connect; run hmob pair --direct, or deploy again."
  echo "API Gateway's CloudWatch role (an account-wide setting) is left in place."
  exit 0
fi

# hmob is needed after the deploy; find it before anything changes remotely.
HMOB_CMD=""
hmob_url() {
  local url
  url="$("$HMOB_CMD" relay status 2>/dev/null | sed -n 's/^relay url: *//p' | head -n1)"
  [ "$url" = "(not configured)" ] && url=""
  printf '%s' "$url"
}
if [ "$SKIP_HMOB" = false ]; then
  HMOB_CMD="${HMOB:-$(command -v hmob || echo "$HOME/.local/bin/hmob")}"
  [ -x "$HMOB_CMD" ] || die "no hmob found (set HMOB=/path/to/hmob, or pass --skip-hmob)."
fi

# --- The token file, if any: read now, written only once the deploy is under way.
TOKEN_FILE_EXISTS=false
if [ -n "$TOKEN_FILE" ]; then
  if [ -e "$TOKEN_FILE" ] || [ -L "$TOKEN_FILE" ]; then
    "${LIB[@]}" token-file "$TOKEN_FILE" "$WORK/file-token" || exit 1
    TOKEN_FILE_EXISTS=true
  else
    TOKEN_DIR="$(dirname "$TOKEN_FILE")"
    [ -d "$TOKEN_DIR" ] && [ -w "$TOKEN_DIR" ] || die "cannot create $TOKEN_FILE: $TOKEN_DIR is not a writable directory"
  fi
fi

# --- What this run deploys. A plain deploy updates the code and keeps the credential.
TOKEN_STATE="$(token_state)"
mkdir "$WORK/next"
for name in "${CREDENTIAL_SECRETS[@]}"; do
  if [ -f "$WORK/prev/$name" ]; then cp "$WORK/prev/$name" "$WORK/next/$name"; fi
done

# The settings: the stage's stored ones (or the defaults), changed by this run's options.
"${LIB[@]}" settings "$WORK/prev/Settings" "$WORK/next/Settings" ${SETTING_FLAGS[@]+"${SETTING_FLAGS[@]}"} >"$WORK/settings" || exit $?
DOMAIN="" WAF_ARN="" RATE="" BURST="" CONCURRENCY="" AUTH_CONCURRENCY="" WARM="" ALERT_EMAIL="" SLACK="" BUDGET_EMAIL=""
while IFS='=' read -r key value; do
  case "$key" in
    domain) DOMAIN="$value" ;;
    wafArn) WAF_ARN="$value" ;;
    rate) RATE="$value" ;;
    burst) BURST="$value" ;;
    concurrency) CONCURRENCY="$value" ;;
    authConcurrency) AUTH_CONCURRENCY="$value" ;;
    warm) WARM="$value" ;;
    alertEmail) ALERT_EMAIL="$value" ;;
    slack) SLACK="$value" ;;
    budgetEmail) BUDGET_EMAIL="$value" ;;
  esac
done <"$WORK/settings"
# The address the stage had, for a host that still uses it, and whether it had warm instances.
PREV_DOMAIN="$("${LIB[@]}" setting "$WORK/prev/Settings" domain)"
PREV_WARM="$("${LIB[@]}" setting "$WORK/prev/Settings" warm)"
echo "→ settings for stage $STAGE (kept for later deploys; an option changes one):"
"${LIB[@]}" describe "$WORK/next/Settings"

WRITE_TOKEN_FILE=false
TOKEN_SRC=""  # a file with the plaintext credential the stage runs with after this run, if this run has it
if [ "$TOKEN_STATE" = yes ]; then
  if [ "$TOKEN_FILE_EXISTS" = true ]; then
    write_digest "$WORK/file-token" "$WORK/file-digest"
    if ! cmp -s "$WORK/file-digest" "$WORK/prev/TokenDigest"; then
      die "$TOKEN_FILE holds a credential, but not this relay's credential (stage $STAGE); nothing was changed."
    fi
    if [ "$ROTATE" = true ]; then OLD_TOKEN="$WORK/file-token"; else TOKEN_SRC="$WORK/file-token"; fi
  fi
  if [ "$ROTATE" = true ]; then NEW_TOKEN=true; fi
else
  # No credential yet: a first deploy (or a stage whose secrets were removed).
  NEW_TOKEN=true
  # An existing token file is adopted, so hosts that hold it keep working; --rotate always issues a new one.
  if [ "$TOKEN_FILE_EXISTS" = true ] && [ "$ROTATE" = false ]; then TOKEN_SRC="$WORK/file-token"; fi
fi
if [ "$NEW_TOKEN" = true ] && [ -z "$TOKEN_SRC" ]; then
  new_secret "$WORK/new-token"
  TOKEN_SRC="$WORK/new-token"
  if [ -n "$TOKEN_FILE" ]; then
    WRITE_TOKEN_FILE=true
    # What the file held is put back if the new credential never reaches the stage.
    if [ "$TOKEN_FILE_EXISTS" = true ]; then TOKEN_BACKUP="$WORK/file-token"; fi
  fi
fi
if [ "$NEW_TOKEN" = true ]; then write_digest "$TOKEN_SRC" "$WORK/next/TokenDigest"; fi

OLD_ORIGIN=""
if [ ! -f "$WORK/next/OriginValue" ]; then
  [ "$ROTATE_ORIGIN" = true ] && die "--rotate-origin: stage $STAGE has no origin value yet; deploy it first."
  new_secret "$WORK/next/OriginValue"
  cp "$WORK/next/OriginValue" "$WORK/next/OriginAccept"
elif [ ! -f "$WORK/next/OriginAccept" ]; then
  cp "$WORK/next/OriginValue" "$WORK/next/OriginAccept"
fi

if [ "$NEW_TOKEN" = true ] && [ "$SKIP_HMOB" = true ] && [ -z "$TOKEN_FILE" ]; then
  die "this deploy issues a new credential for stage $STAGE; with --skip-hmob pass --token-file PATH to keep it. Nothing was changed."
fi
if [ "$REQUIRE_FULL_SMOKE" = true ] && [ -z "$TOKEN_SRC" ]; then
  die "--require-full-smoke: this run does not have the relay credential, so the positive smoke checks cannot run. Pass --token-file PATH holding it (or --rotate). Nothing was changed."
fi

# A new credential would replace the one this host holds for another relay.
if [ "$SKIP_HMOB" = false ] && [ "$NEW_TOKEN" = true ] && [ "$ROTATE" = false ]; then
  CURRENT="$(hmob_url)"
  if [ -n "$CURRENT" ] && { [ -z "$DOMAIN" ] || [ "$CURRENT" != "wss://$DOMAIN" ]; }; then
    echo "This host is configured for $CURRENT, and this deploy issues a new credential for stage $STAGE." >&2
    echo "Pass --rotate to switch this host to the new relay, or --skip-hmob --token-file PATH to keep" >&2
    echo "the credential elsewhere. Nothing was changed." >&2
    exit 1
  fi
fi

# --- Account checks (read only).
if [ -n "$WAF_ARN" ]; then
  { read -r WAF_NAME; read -r WAF_ID; } < <("${LIB[@]}" waf-parts "$WAF_ARN")
  if ! WAF="$(aws wafv2 get-web-acl --scope CLOUDFRONT --region us-east-1 --name "$WAF_NAME" --id "$WAF_ID" --output json 2>&1)"; then
    printf '%s\n' "$WAF" >&2
    die "could not read the web ACL $WAF_ARN"
  fi
  if [ "$(printf '%s' "$WAF" | "${LIB[@]}" waf-protected)" != yes ]; then
    echo "The web ACL $WAF_NAME does not protect the authorization header: WAF keeps sampled requests" >&2
    echo "with their headers for up to 3 hours. Add a data protection for SINGLE_HEADER authorization" >&2
    echo "with action SUBSTITUTION or HASH (without ExcludeRuleMatchDetails or ExcludeRateBasedDetails)." >&2
    exit 1
  fi
fi
if [ -n "$DOMAIN" ]; then
  PARENT="${DOMAIN#*.}"
  ZONES="$(aws route53 list-hosted-zones-by-name --dns-name "$PARENT." --max-items 20 --output json)"
  [ "$(printf '%s' "$ZONES" | "${LIB[@]}" public-zone "$PARENT")" = yes ] ||
    die "--domain $DOMAIN needs a public Route 53 hosted zone $PARENT in this account."
fi
if [ -n "$SLACK" ]; then
  # The service's API is in a few regions only; the console and its configurations use us-east-2.
  WORKSPACES="$(aws chatbot describe-slack-workspaces --region us-east-2 --output json)" ||
    die "could not read the Slack workspaces of Amazon Q Developer in chat applications"
  [ "$(printf '%s' "$WORKSPACES" | "${LIB[@]}" slack-workspace "${SLACK%%/*}")" = yes ] || {
    echo "--slack: this account has not authorized Slack workspace ${SLACK%%/*}. Once, in a browser:" >&2
    echo "open https://us-east-2.console.aws.amazon.com/chatbot/home, choose Configure new client," >&2
    echo "Slack, and allow the workspace; then invite @Amazon Q to the channel, and deploy again." >&2
    exit 1
  }
fi
UNRESERVED="$(aws lambda get-account-settings --output json | "${LIB[@]}" unreserved)"
[[ "$UNRESERVED" =~ ^[0-9]+$ ]] || die "could not read the account's Lambda concurrency"
# A re-deploy replaces the stage's own reservations, which the account figure already subtracts.
OWN_RESERVED=0
OWN_FUNCTIONS="$(aws lambda list-functions --output json | "${LIB[@]}" own-functions "$APP" "$STAGE")"
for fn in $OWN_FUNCTIONS; do
  reserved="$(aws lambda get-function-concurrency --function-name "$fn" --output json | "${LIB[@]}" reserved)"
  [[ "$reserved" =~ ^[0-9]+$ ]] || die "could not read the reserved concurrency of $fn"
  OWN_RESERVED=$((OWN_RESERVED + reserved))
done
NO_RESERVATION=false
# Lambda keeps at least 100 unreserved concurrent executions per account and region.
if [ $((UNRESERVED + OWN_RESERVED - CONCURRENCY - AUTH_CONCURRENCY)) -lt 100 ]; then
  NO_RESERVATION=true
  echo "→ only $UNRESERVED unreserved concurrent Lambda executions in $REGION: deploying without"
  echo "  reserved concurrency, so the relay is not capped. A higher Lambda concurrency quota lets it be capped."
fi
CW_ROLE="$(aws apigateway get-account --output json | "${LIB[@]}" cloudwatch-role)"

# --- Changes start here.

# API Gateway writes access logs through one account-wide role per region. Set
# it only when none is set: never overwrite another one, never delete it.
if [ -z "$CW_ROLE" ]; then
  if ROLE="$(aws iam get-role --role-name "$ROLE_NAME" --output json 2>&1)"; then
    # IAM is global: this script may have created it for another region.
    if [ "$(printf '%s' "$ROLE" | "${LIB[@]}" role-tagged)" != yes ]; then
      die "an IAM role $ROLE_NAME exists but is not tagged hmob:relay, so it was not created here and is not used. Set API Gateway's CloudWatch role in $REGION yourself (aws apigateway update-account), then run again."
    fi
    echo "→ API Gateway has no CloudWatch role in $REGION: using the existing role $ROLE_NAME"
  elif printf '%s' "$ROLE" | grep -q NoSuchEntity; then
    echo "→ API Gateway has no CloudWatch role in $REGION: creating $ROLE_NAME (assumable by API Gateway for account $ACCOUNT only)"
    cat >"$WORK/trust.json" <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"apigateway.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":"$ACCOUNT"}}}]}
EOF
    ROLE="$(aws iam create-role --role-name "$ROLE_NAME" --assume-role-policy-document "file://$WORK/trust.json" \
      --description "API Gateway access logs to CloudWatch (account setting, set by hmob relay deploy.sh)" \
      --tags Key=hmob:relay,Value=apigateway-logs --output json)"
  else
    printf '%s\n' "$ROLE" >&2
    die "could not look up the IAM role $ROLE_NAME"
  fi
  ROLE_ARN="$(printf '%s' "$ROLE" | "${LIB[@]}" role-arn)"
  # Idempotent: also repairs a role of ours left without its policy.
  aws iam attach-role-policy --role-name "$ROLE_NAME" \
    --policy-arn "arn:$PARTITION:iam::aws:policy/service-role/AmazonAPIGatewayPushToCloudWatchLogs"
  # A new role takes a few seconds before API Gateway accepts it; only that error is retried.
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if aws apigateway update-account --patch-operations "op=replace,path=/cloudwatchRoleArn,value=$ROLE_ARN" \
      --output json >/dev/null 2>"$WORK/update-account.err"; then
      break
    fi
    if [ "$attempt" = 10 ] || ! grep -q 'does not have required permissions' "$WORK/update-account.err"; then
      cat "$WORK/update-account.err" >&2
      die "could not set API Gateway's CloudWatch role"
    fi
    sleep 6
  done
fi

# Every setting, explicitly: sst.config.ts falls back to defaults.json only when run without this script.
export HMOB_DOMAIN="$DOMAIN" HMOB_WAF_ARN="$WAF_ARN" HMOB_RATE="$RATE" HMOB_BURST="$BURST" \
  HMOB_CONCURRENCY="$CONCURRENCY" HMOB_AUTH_CONCURRENCY="$AUTH_CONCURRENCY" HMOB_WARM="$WARM" \
  HMOB_ALERT_EMAIL="$ALERT_EMAIL" HMOB_SLACK="$SLACK" HMOB_BUDGET_EMAIL="$BUDGET_EMAIL"
# This run only: the stage keeps asking for its reservation.
if [ "$NO_RESERVATION" = true ]; then export HMOB_CONCURRENCY=0 HMOB_AUTH_CONCURRENCY=0; fi

# A credential generated here is stored before its digest reaches the secret store:
# in --token-file, or (for hmob, which gets it once the relay URL is known) in a
# mode-600 file outside the work directory.
if [ "$WRITE_TOKEN_FILE" = true ]; then
  put_token_file "$TOKEN_SRC" || die "could not write $TOKEN_FILE; nothing was changed."
  TOKEN_FILE_REPLACED=true
  echo "→ new credential written to $TOKEN_FILE (mode 600)"
elif [ "$NEW_TOKEN" = true ] && [ "$TOKEN_SRC" = "$WORK/new-token" ]; then
  PENDING="$(mktemp "${TMPDIR:-/tmp}/hmob-relay-credential.XXXXXX")"
  cat "$TOKEN_SRC" >"$PENDING"
fi

if [ "$ROTATE_ORIGIN" = true ]; then
  # 1. The authorizer accepts the old and the new value; CloudFront still sends the old one.
  # 2. CloudFront sends the new value, deployed to every edge.
  # 3. The authorizer accepts only the new value.
  OLD_ORIGIN="$WORK/prev/OriginValue"
  new_secret "$WORK/new-origin"
  for step in 1 2 3; do
    mkdir "$WORK/origin-$step"
    cp "$WORK/next/TokenDigest" "$WORK/next/Settings" "$WORK/origin-$step/"
  done
  cp "$OLD_ORIGIN" "$WORK/origin-1/OriginValue"
  cp "$WORK/new-origin" "$WORK/origin-2/OriginValue"
  cp "$WORK/new-origin" "$WORK/origin-3/OriginValue"
  { cat "$OLD_ORIGIN"; printf ','; cat "$WORK/new-origin"; } >"$WORK/origin-1/OriginAccept"
  cp "$WORK/origin-1/OriginAccept" "$WORK/origin-2/OriginAccept"
  cp "$WORK/new-origin" "$WORK/origin-3/OriginAccept"
  echo "→ origin rotation 1/3: accept the old and the new origin value"
  deploy_with "$WORK/origin-1"
  check_gen "$WORK/origin-1"
  echo "→ origin rotation 2/3: CloudFront sends the new value"
  deploy_with "$WORK/origin-2"
  check_gen "$WORK/origin-2"
  echo "→ waiting for CloudFront to deploy the new value to every edge"
  aws cloudfront wait distribution-deployed --id "$DISTRIBUTION_ID"
  echo "→ origin rotation 3/3: stop accepting the old value"
  deploy_with "$WORK/origin-3"
  check_gen "$WORK/origin-3"
else
  echo "→ deploying stage $STAGE"
  deploy_with "$WORK/next"
fi

# A new credential is live: hand it to hmob before anything else can fail.
if [ "$NEW_TOKEN" = true ] && [ "$SKIP_HMOB" = false ]; then
  echo "→ storing the endpoint and credential in the local hmob config"
  if ! HMOB_RELAY_TOKEN="$(cat "$TOKEN_SRC")" "$HMOB_CMD" relay configure --url "$URL"; then
    die "the new credential is live, but hmob relay configure failed."
  fi
  if [ -n "$PENDING" ]; then rm -f "$PENDING"; PENDING=""; fi
fi
if [ "$ROTATE_ORIGIN" = false ]; then check_gen "$WORK/next"; fi

if [ "$ROTATE" = true ] && [ "$TOKEN_STATE" = yes ]; then
  echo "→ closing connections made with the old credential"
  SWEEP_TRIED=true
  SWEEP=(node "$HERE/scripts/sweep.mjs" --region "$REGION" --table "$TABLE" --endpoint "$MGMT_ENDPOINT" --gen "$GEN")
  "${SWEEP[@]}" || die "the sweep failed: connections made with the old credential may still be open; run it again: ${SWEEP[*]}"
  echo "→ waiting 60 s for connects that a function instance on the old credential admitted during the update"
  sleep 60
  "${SWEEP[@]}" || die "the second sweep failed; run it again: ${SWEEP[*]}"
fi

echo "→ waiting for the CloudFront distribution to be deployed"
aws cloudfront wait distribution-deployed --id "$DISTRIBUTION_ID"

# Warm instances on or off moves the routes between the function and its published
# version, each with its own invoke permissions; API Gateway answers 500 until the new
# ones have propagated (about 25 s, measured).
if [ $(( ${PREV_WARM:-0} > 0 )) != $(( WARM > 0 )) ]; then
  echo "→ the routes now invoke another Lambda target: waiting 60 s for its new invoke permissions"
  sleep 60
fi

# --- Smoke test: blocking. Credentials go in through file descriptors.
SMOKE=(--url "$URL" --direct-url "$DIRECT_URL")
if [ -n "$TOKEN_SRC" ]; then
  exec 3<"$TOKEN_SRC"
  SMOKE+=(--token-fd 3)
else
  if [ -n "$TOKEN_FILE" ]; then
    echo "→ positive smoke checks skipped: $TOKEN_FILE does not exist, so this run does not have the relay credential"
  else
    echo "→ positive smoke checks skipped: this run does not have the relay credential (pass --token-file PATH holding it)"
  fi
fi
if [ -n "$OLD_TOKEN" ]; then
  exec 4<"$OLD_TOKEN"
  SMOKE+=(--old-token-fd 4)
elif [ "$ROTATE" = true ] && [ "$TOKEN_STATE" = yes ]; then
  echo "→ old-credential checks skipped: pass --token-file holding the old credential to check that it is refused"
fi
if [ -n "$OLD_ORIGIN" ]; then
  exec 5<"$OLD_ORIGIN"
  SMOKE+=(--old-origin-fd 5)
fi
echo "→ smoke test"
SMOKE_OK=true
node "$HERE/scripts/smoke.mjs" "${SMOKE[@]}" || SMOKE_OK=false
exec 3<&- 4<&- 5<&-
[ "$SMOKE_OK" = true ] || die "the smoke test failed: stage $STAGE is deployed at $URL but did not pass its checks."

if [ "$SKIP_HMOB" = true ]; then
  echo
  echo "relay: $URL"
  if [ "$ROTATE" = true ]; then
    echo
    echo "The credential changed: connections made with the old one are closed. Give every host the"
    echo "new credential, kept in $TOKEN_FILE, through the environment:"
    echo "  HMOB_RELAY_TOKEN=\"\$(cat $TOKEN_FILE)\" hmob relay configure --url $URL"
    echo "then restart its relay service, and pair every phone again with hmob add."
  fi
  exit 0
fi

if [ "$NEW_TOKEN" = false ]; then
  CURRENT="$(hmob_url)"
  if [ -n "$TOKEN_SRC" ]; then
    # The credential from --token-file is this relay's (checked against its digest).
    echo "→ storing the endpoint and the credential from $TOKEN_FILE in the local hmob config"
    HMOB_RELAY_TOKEN="$(cat "$TOKEN_SRC")" "$HMOB_CMD" relay configure --url "$URL" || die "hmob relay configure failed."
  elif [ -z "$CURRENT" ]; then
    # Another machine, or a host not set up yet: the relay is updated, the credential is elsewhere.
    echo
    echo "relay: $URL (updated)"
    echo "This host's hmob has no relay configured, and this run does not have the relay's credential."
    echo "To use the relay here, take the credential from a host that has it (its hmob configuration) and"
    echo "either paste it on stdin (not echoed):"
    echo "  read -rs HMOB_RELAY_TOKEN && HMOB_RELAY_TOKEN=\"\$HMOB_RELAY_TOKEN\" hmob relay configure --url $URL"
    echo "or put it in a mode-600 file and run this script again with --token-file FILE."
    exit 0
  elif [ "$CURRENT" = "$URL" ]; then
    echo "→ relay updated; this host's configuration is unchanged"
  elif [ "$CURRENT" = "$EDGE_URL" ] || { [ -n "$PREV_DOMAIN" ] && [ "$CURRENT" = "wss://$PREV_DOMAIN" ]; }; then
    # This relay under the address it had before (a domain added or removed). hmob
    # keeps the stored credential when only the address is given.
    echo "→ this host used the relay's former address $CURRENT: pointing hmob at $URL"
    "$HMOB_CMD" relay configure --url "$URL" || die "hmob relay configure failed."
  else
    echo "This host is configured for $CURRENT, and its credential is not known to be this relay's." >&2
    echo "Run again with --token-file PATH holding this relay's credential, or with --rotate to issue a" >&2
    echo "new credential (phones paired through $URL need a new QR)." >&2
    exit 1
  fi
fi

cat <<EOF

Next:
  hmob add "My phone"             # shows the QR and starts the relay service at boot
EOF
if [ "$ROTATE" = true ]; then
  echo
  echo "The credential changed: connections made with the old one are closed. Restart"
  echo "the relay service with hmob install-service --relay (or restart hmob relay run),"
  echo "and pair every phone again with hmob add."
fi
