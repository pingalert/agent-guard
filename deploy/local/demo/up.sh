#!/usr/bin/env bash
# Start the local demo stack and inject the demo story (docs/operator/local-demo.md).
#
#   up.sh                 start the stack (the `make up` path with COMPOSE_PROFILES=demo); seed only
#                         when the marker row demo_seed.state is absent; then make the tool calls the
#                         Policy Advisor needs (only those missing) and run the advisor once; then
#                         archive the audit log once (the audit archive job)
#   up.sh --seed          start, then force a seed pass (idempotent: creates nothing twice)
#   up.sh --no-seed       start without the demo story (scripts/seed_dev.sh still runs)
#   up.sh --clean --yes   stop the stack, remove this worktree's Postgres and Temporal volumes and the stack's
#                         anonymous volumes by exact name (never prune), then start and seed
#   up.sh --rebuild SERVICE  rebuild and recreate one running service alone (no dependency, nothing else restarts);
#                         for a UI or Go change: up.sh --rebuild ui   (services: see REBUILD_SERVICES in scripts/local_compose.py)
#   up.sh --down          stop the stack; keeps the Postgres and Temporal volumes (seed and workflows survive)
#   up.sh --status        URLs, seeded users, the UI login buttons, the kill record ids, direct links by id, and the marker
#   up.sh --ui-as USER    run the UI's own `pnpm dev` (http://127.0.0.1:3210) as a seeded user
#
# Behind a public hostname (docs/operator/local-demo.md): DEMO_PUBLIC_URL and DEMO_OIDC_PUBLIC_URL, from
# the environment or deploy/local/.env.demo, set the browser-facing UI origin and OIDC mock origin.
#
# Reuses scripts/local_compose.py (init-env, load-minio, ensure-images, up, rebuild, down, ps, exec) and
# scripts/seed_dev.sh exactly as `make up` / `make seed-dev` do. Compose talks to the Docker of
# the current DOCKER_HOST; no other wrapper is needed (CI runs `make up` the same way).
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../../.." && pwd)
seed=(python3 "$here/seed/seed.py")
compose=(python3 "$root/scripts/local_compose.py")
toolcall=(python3 "$here/toolcall.py")
case ",${COMPOSE_PROFILES:-}," in *,demo,*) ;; *) export COMPOSE_PROFILES="demo${COMPOSE_PROFILES:+,$COMPOSE_PROFILES}";; esac
UP_TIMEOUT=${DEMO_UP_TIMEOUT:-1800}
HEALTH_TIMEOUT=${DEMO_HEALTH_TIMEOUT:-180}
MINIO_ARCHIVE=deploy/local/generated/minio/oci-layout.tar
# The demo LangGraph agent's local control endpoint, and the generated file its ids are recorded in.
AGENT_URL=http://127.0.0.1:18445
AGENT_IDS=deploy/local/.env.demo-agent

usage() {
  sed -n '2,19p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

die() { printf 'demo: %s\n' "$*" >&2; exit 1; }
say() { printf '==> %s\n' "$*"; }

mode=start seed_mode=auto yes=0 ui_user= rebuild_service=
while (($#)); do
  case "$1" in
    --seed) [[ $seed_mode == none ]] && die '--seed and --no-seed exclude each other'; seed_mode=force;;
    --no-seed) [[ $seed_mode == force ]] && die '--seed and --no-seed exclude each other'; seed_mode=none;;
    --clean) [[ $mode == start ]] || die "--clean cannot be combined with --$mode"; mode=clean;;
    --yes) yes=1;;
    --rebuild) [[ $mode == start ]] || die "--rebuild cannot be combined with --$mode"; mode=rebuild; rebuild_service=${2:-}; shift || true
      [[ -n $rebuild_service ]] || die '--rebuild needs a service name (control-api, ui, worker-temporal, tool-gw, demo-agent, ...)';;
    --down) [[ $mode == start ]] || die "--down cannot be combined with --$mode"; mode=down;;
    --status) [[ $mode == start ]] || die "--status cannot be combined with --$mode"; mode=status;;
    --ui-as) [[ $mode == start ]] || die "--ui-as cannot be combined with --$mode"; mode=ui; ui_user=${2:-}; shift || true
      [[ -n $ui_user ]] || die '--ui-as needs a user key (avery, priya, olivia, sam, jordan, morgan, taylor)';;
    -h|--help) usage; exit 0;;
    *) printf 'demo: unknown option %s\n\n' "$1" >&2; usage >&2; exit 2;;
  esac
  shift
done
if [[ $mode == clean && $yes != 1 ]]; then
  die '--clean deletes the demo database volume; repeat with --clean --yes'
fi
if [[ $mode =~ ^(down|status|ui|rebuild)$ && $seed_mode != auto ]]; then
  die "--seed/--no-seed only apply when starting"
fi

# Masks anything credential-shaped from container logs before they reach the terminal.
mask() { sed -E 's#(postgres(ql)?|redis|s3|https?)://[^ @/]*:[^ @/]*@#\1://[REDACTED]@#g; s#([A-Za-z_]*(PASSWORD|SECRET|TOKEN|KEY)[A-Za-z_]*=)[^ ]+#\1[REDACTED]#g'; }

docker_ok() { command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; }

# scripts/local_compose.py runs `go run ./scripts/local/demokeys` (init-env) and `./scripts/local/ensurebucket`
# (load-minio), so starting needs Go. When `go` is not on PATH, source the env file named by DEMO_ENV_FILE
# (the pinned toolchain, DOCKER_HOST) before giving up. Unset or empty: never source.
ENV_FILE=${DEMO_ENV_FILE-}
load_env() {
  command -v go >/dev/null 2>&1 && return 0
  [[ -n $ENV_FILE && -f $ENV_FILE ]] || return 0
  say "go is not on PATH; sourcing $ENV_FILE"
  set +u; . "$ENV_FILE"; set -u
}
ensure_go() {
  load_env
  command -v go >/dev/null 2>&1 || die "Go is required (scripts/local_compose.py runs go run ./scripts/local/demokeys and ensurebucket) but 'go' is not on PATH: install Go 1.27.5 with bash scripts/provision_toolchain.sh --only go (README, Quickstart) and add \$VERSION_CHECK_HOME/go/bin to PATH, or set DEMO_ENV_FILE to an env file that does (looked for ${ENV_FILE:-nothing})"
}
project() { "${compose[@]}" project-name; }
running_services() { "${compose[@]}" ps --status running --services 2>/dev/null || true; }
stack_up() { docker_ok && [[ -f $root/deploy/local/.env ]] && grep -qx postgres <<<"$(running_services)"; }

# with_timeout SECONDS CMD...: run CMD as the leader of its own process group and, after SECONDS,
# stop the whole group (the python wrapper and the docker-compose it started); 124 on timeout.
with_timeout() {
  local secs=$1 pid t=0; shift
  python3 -c 'import os, sys; os.setpgrp(); os.execvp(sys.argv[1], sys.argv[1:])' "$@" & pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    if ((t >= secs)); then
      kill -TERM -- "-$pid" 2>/dev/null; sleep 5; kill -KILL -- "-$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
      return 124
    fi
    sleep 1; t=$((t + 1))
  done
  wait "$pid"
}

last_logs() {
  local p service
  p=$(project)
  for service in "$@"; do
    printf -- '--- last log lines of %s ---\n' "$service" >&2
    docker logs --tail 40 "$p-$service-1" 2>&1 | mask >&2 || true
  done
  "${compose[@]}" ps -a >&2 || true
}

# The anonymous volumes this project's containers mount (the one-shots run the postgres image,
# which declares VOLUME /var/lib/postgresql). Only 64-hex names; the named volume is separate.
anonymous_volumes() {
  local p ids
  p=$(project)
  ids=$(docker ps -aq --filter "label=com.docker.compose.project=$p")
  [[ -n $ids ]] || return 0
  # shellcheck disable=SC2086
  docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}}{{"\n"}}{{end}}{{end}}' $ids | grep -E '^[0-9a-f]{64}$' | sort -u || true
}

remove_volumes() {
  local v
  for v in "$@"; do
    if docker volume inspect "$v" >/dev/null 2>&1; then
      docker volume rm "$v" >/dev/null && printf '    removed volume %s\n' "$v"
    fi
  done
}

stop_stack() {
  local keep_db=$1 anon
  load_env
  docker_ok || die "Docker is not reachable (DOCKER_HOST=${DOCKER_HOST:-unset})"
  anon=$(anonymous_volumes)
  if [[ -f $root/deploy/local/.env ]]; then
    # an .env generated by an older checkout holds fewer credentials than local_compose.py now
    # requires and every compose action (down included) refuses it: init-env keeps the existing
    # values and adds the missing ones (never regenerates), so run it before stopping
    "${compose[@]}" init-env >/dev/null
    say "stopping the stack (project $(project))"
    "${compose[@]}" down
  else
    # local_compose.py refuses every compose action without the generated .env; no stack of this
    # checkout can be running then, so only the volume steps below apply.
    say "no deploy/local/.env yet (init-env never ran here): nothing to stop"
  fi
  # shellcheck disable=SC2086
  remove_volumes $anon
  if [[ $keep_db == 0 ]]; then
    remove_volumes "$(project)_postgres_data" "$(project)_temporal_data"
  elif docker volume inspect "$(project)_postgres_data" >/dev/null 2>&1; then
    printf '    kept volume %s (the seed survives; --clean --yes removes it)\n' "$(project)_postgres_data"
  fi
  if [[ $keep_db != 0 ]] && docker volume inspect "$(project)_temporal_data" >/dev/null 2>&1; then
    printf '    kept volume %s (Temporal workflows survive; --clean --yes removes it)\n' "$(project)_temporal_data"
  fi
}

ensure_minio_archive() {
  [[ -f $root/$MINIO_ARCHIVE ]] && return 0
  local common main
  common=$(git -C "$root" rev-parse --path-format=absolute --git-common-dir)
  main=$(dirname "$common")
  if [[ $main != "$root" && -f $main/$MINIO_ARCHIVE ]]; then
    say "hard-linking the MinIO fixture archive from $main (gitignored, never committed)"
    mkdir -p "$(dirname "$root/$MINIO_ARCHIVE")"
    ln "$main/$MINIO_ARCHIVE" "$root/$MINIO_ARCHIVE"
    return 0
  fi
  die "MinIO fixture archive missing: build it with python3 scripts/local_compose.py build-minio (docs/beta/BETA.md, step 1)"
}

# wait_urls "SERVICES whose logs to show on failure" URL...: each URL must answer 200 within HEALTH_TIMEOUT in all.
wait_urls() {
  local deadline=$((SECONDS + HEALTH_TIMEOUT)) services=$1 url ok
  shift
  for url in "$@"; do
    ok=0
    while ((SECONDS < deadline)); do
      if [[ $(curl --noproxy '*' -s -o /dev/null -m 3 -w '%{http_code}' "$url" || true) == 200 ]]; then ok=1; break; fi
      sleep 2
    done
    if [[ $ok != 1 ]]; then
      printf 'demo: %s did not answer 200 within %ss\n' "$url" "$HEALTH_TIMEOUT" >&2
      # shellcheck disable=SC2086
      last_logs $services
      exit 1
    fi
    printf '    %s 200\n' "$url"
  done
}

wait_healthy() {
  say "waiting for health (at most ${HEALTH_TIMEOUT}s)"
  wait_urls 'control-api worker-temporal tool-gw ui' http://127.0.0.1:18080/healthz http://127.0.0.1:18080/readyz http://127.0.0.1:18081/readyz \
    http://127.0.0.1:18443/readyz http://localhost:3000/login
}

start_stack() {
  ensure_go
  docker_ok || die "Docker is not reachable (DOCKER_HOST=${DOCKER_HOST:-unset})"
  say "preparing credentials (scripts/local_compose.py init-env)"
  "${compose[@]}" init-env
  ensure_minio_archive
  say "loading the MinIO fixture image"
  "${compose[@]}" load-minio
  say "checking that every image the stack starts from is present (loads or pulls what is missing, retried)"
  "${compose[@]}" ensure-images
  public_note
  say "starting the stack with COMPOSE_PROFILES=$COMPOSE_PROFILES (builds on first run)"
  local rc=0
  with_timeout "$UP_TIMEOUT" "${compose[@]}" up || rc=$?
  if ((rc)); then
    ((rc == 124)) && printf 'demo: compose up did not finish within %ss; stopped it (containers it started remain: up.sh --down)\n' "$UP_TIMEOUT" >&2
    last_logs postgres control-api worker-temporal tool-gw ui
    exit 1
  fi
  wait_healthy
  say "base tenant and bucket (scripts/seed_dev.sh)"
  "$root/scripts/seed_dev.sh"
}

run_seed() {
  case "$seed_mode" in
    none) say "demo story not seeded (--no-seed)";;
    force) say "seeding the demo story (forced pass)"; "${seed[@]}" apply --force;;
    auto) say "demo story"; "${seed[@]}" apply;;
  esac
}

# Noah's sign-in button. Northwind's tenant id is minted by the server when the story is seeded, so the static
# login page (deploy/local/oidc-mock/login.html, the seven Acme buttons) cannot carry it. `seed.py login-page` writes
# the page the mock serves (the gitignored login.generated.html, which init-env seeded with the static copy) from the
# seeder ledger: the static page plus Noah. The mock reads its login page at start, so it is restarted, and only
# when the page was written (the first start, or after --clean); an unchanged page restarts nothing. A page written
# means Northwind was created after control-api booted, and control-api seeds role-map.json only into the tenants that
# exist at boot, so control-api is restarted with it (Noah, an operator, has no role in Northwind until then), and
# the start waits for its readiness as wait_healthy does:
# a control-api that does not answer /readyz after the restart fails the start, with its logs.
# A page problem or a restart command that fails is a warning naming what to run; the stack stays up. The status
# summary always names the control-api restart, so a first start interrupted after the page was written is recoverable.
northwind_login() {
  if [[ $seed_mode == none ]]; then
    say "Northwind sign-in page not made (--no-seed)"
    return 0
  fi
  say "Northwind sign-in page (seed.py login-page: the static login page plus Noah, once Northwind's id is known)"
  local line
  if ! line=$("${seed[@]}" login-page); then
    printf 'demo: warning: the Northwind sign-in page was not made (see above); the stack is up. Make it with: python3 %s/seed/seed.py login-page && docker restart %s-oidc-mock-1\n' "$here" "$(project)" >&2
    return 0
  fi
  printf '    %s\n' "$line"
  if [[ $line == written* ]]; then
    say "restarting the OIDC mock so it serves the new page, and control-api so it seeds Northwind's role mapping"
    docker restart "$(project)-oidc-mock-1" >/dev/null ||
      printf 'demo: warning: the OIDC mock was not restarted; Noah'"'"'s button appears after: docker restart %s-oidc-mock-1\n' "$(project)" >&2
    if docker restart "$(project)-control-api-1" >/dev/null; then
      wait_urls control-api http://127.0.0.1:18080/readyz
    else
      printf 'demo: warning: control-api was not restarted; Noah has a role in Northwind after: docker restart %s-control-api-1\n' "$(project)" >&2
    fi
  fi
}

# The demo LangGraph agent (service demo-agent and its two identity sidecars, demo-agent-identity for the
# Tool Gateway's audience and demo-agent-control-identity for control-api's). Its agent id is minted by
# control-api when the story is seeded, so the three containers cannot start with the rest of the stack: resolve the
# ids now (toolcall.py agent-ids: the tenant, the agent, its version ids, the grantor it acts for; none is a
# secret), record them (scripts/local_compose.py set-agent-ids writes the gitignored deploy/local/.env.demo-agent)
# and run `up` once more: with recorded ids it also starts the agent, and changes nothing else.
start_agent() {
  local ids why recorded rc=0
  # stdout only is the ids; stderr (the driver's one-line reason) goes to a scratch file, never into the value.
  why=$(mktemp) || die "could not create a scratch file"
  if ! ids=$("${toolcall[@]}" agent-ids 2>"$why"); then
    local reason; reason=$(<"$why"); rm -f "$why"
    [[ $seed_mode == none ]] || die "the demo agent's ids could not be resolved: ${reason##*setup error: }"
    say "demo agent not started (--no-seed: ${reason##*setup error: })"
    return 0
  fi
  rm -f "$why"
  # A command substitution inside an argument would not stop the script: assign it first.
  recorded=$("${compose[@]}" set-agent-ids <<<"$ids") || die "the demo agent's ids could not be recorded (scripts/local_compose.py set-agent-ids refused them; see above)"
  say "demo agent: recording its ids ($recorded)"
  say "starting the demo agent and its two identity sidecars (builds the Python image on first run)"
  with_timeout "$UP_TIMEOUT" "${compose[@]}" up || rc=$?
  if ((rc)); then
    ((rc == 124)) && printf 'demo: compose up did not finish within %ss; stopped it (containers it started remain: up.sh --down)\n' "$UP_TIMEOUT" >&2
    last_logs demo-agent-identity demo-agent-control-identity demo-agent tool-gw
    exit 1
  fi
  wait_urls 'demo-agent-identity demo-agent-control-identity demo-agent' "$AGENT_URL/healthz"
}

# The Policy Advisor reads the Tool Gateway's decision log, and a fresh stack has decided nothing. Once the
# agent runs, `toolcall.py traffic` makes the calls the advisor's rules need through the real gateway (five holds of
# billing.lookup, each approved by Avery and resumed by the worker; five refusals each of two capabilities) and runs
# the advisor once, so its page has proposals on first open. It also makes three calls as Code Review Bot with that
# agent's own token, so that agent has an evidence trail too. It counts what the decision log already holds in the
# advisor's window and makes only what is missing: a second up.sh calls nothing. It never fails the start: the stack
# is up either way, and the message says what to run again.
seed_traffic() {
  if [[ $seed_mode == none ]]; then
    say "decision traffic for the Policy Advisor not made (--no-seed)"
    return 0
  fi
  say "decision traffic for the Policy Advisor (toolcall.py traffic: only what is missing, then one advisor run)"
  "${toolcall[@]}" traffic ||
    printf 'demo: warning: the Policy Advisor traffic is incomplete (see above); the stack is up. Run it again with: python3 %s/toolcall.py traffic\n' "$here" >&2
}

# The audit archive. An agent's evidence trail names the archive segments that hold its events, and a stack
# that never ran the archive job has none. After the demo's calls are made, `seed.py archive` runs the job once
# (scripts/local_compose.py run audit-archive export, as the story's service principal): the tenant's audit events
# become write-once segments in the demo bucket, indexed in Postgres. It runs only while the tenant has no segment, so
# a second up.sh archives nothing. It never fails the start: the stack is up either way, and the message says what to
# run again.
archive_audit() {
  if [[ $seed_mode == none ]]; then
    say "audit archive not made (--no-seed)"
    return 0
  fi
  say "audit archive (seed.py archive: the tenant's audit events as write-once segments, once)"
  "${seed[@]}" archive ||
    printf 'demo: warning: the audit archive was not made (see above); the stack is up. Run it again with: python3 %s/seed/seed.py archive\n' "$here" >&2
}

# DEMO_PUBLIC_URL and DEMO_OIDC_PUBLIC_URL as scripts/local_compose.py resolves them for Compose
# (environment, else deploy/local/.env.demo, else the local defaults); sets public_ui and public_issuer.
public_ui= public_issuer= public_source=default
resolve_public_urls() {
  local out line name value
  out=$("${compose[@]}" public-urls) || die "DEMO_PUBLIC_URL / DEMO_OIDC_PUBLIC_URL refused (see above)"
  while IFS= read -r line; do
    name=${line%%=*} value=${line#*=}
    case "$name" in
      CONTROL_API_PUBLIC_BASE_URL) public_ui=$value;;
      CONTROL_API_OIDC_ISSUER) public_issuer=$value;;
      DEMO_PUBLIC_URL|DEMO_OIDC_PUBLIC_URL) [[ $value == *' (default)' ]] || public_source=${value##* (}; public_source=${public_source%)};;
    esac
  done <<<"$out"
}
public_note() {
  resolve_public_urls
  [[ $public_source == default ]] && return 0
  say "public hostname mode ($public_source): UI $public_ui, OIDC issuer $public_issuer"
  case "$public_ui" in http://localhost:*|http://127.0.0.1:*) ;; *)
    case "$public_issuer" in http://oidc.localhost:*)
      printf 'demo: warning: DEMO_PUBLIC_URL is public but DEMO_OIDC_PUBLIC_URL is unset; a remote browser cannot reach %s\n' "$public_issuer" >&2;;
    esac;;
  esac
}

print_status() {
  resolve_public_urls
  printf 'Demo URLs\n'
  if [[ $public_source == default ]]; then
    printf '  %-55s %s\n' 'UI (Sign in, then pick a seeded user; see Log in as)' "$public_ui"
  else
    printf '  %-55s %s\n' "UI, public hostname ($public_source; Sign in here)" "$public_ui" \
      'UI on this machine (Sign in returns to the public UI)' 'http://localhost:3000'
  fi
  cat <<EOF
  UI in local mode (up.sh --ui-as <user>, role admin)     http://127.0.0.1:3210
  Control API (status page /status)                       http://127.0.0.1:18080
  Worker readiness                                        http://127.0.0.1:18081/readyz
  Tool Gateway (bearer: an agent JWT-SVID; local-demo.md) http://127.0.0.1:18443
  Demo agent control (no login; toolcall.py agent ...)    $AGENT_URL
  OIDC mock issuer                                        $public_issuer
  MinIO S3 API (bucket agent-guard-local)                 http://127.0.0.1:19000
  Temporal frontend (gRPC)                                127.0.0.1:17233

Seeded users (API: send the three X-Ent-Local-* headers; docs/operator/local-demo.md)
EOF
  "${seed[@]}" users
  if stack_up; then
    printf '\nTenants\n'
    "${seed[@]}" tenants
    printf '\nNoah has no role in Northwind? docker restart %s-control-api-1\n' "$(project)"
    printf '\nDemo seed marker: %s\n' "$("${seed[@]}" marker)"
    printf '\nKill records (key, scope, status, id; the console lists them, GET /v1/kill)\n'
    "${seed[@]}" kills || printf '  (could not read the kill records)\n'
    printf '\nDirect links and ids (a convenience: only a listing that is not approved has no list; page, what, state, link or id)\n'
    "${seed[@]}" links --base "$public_ui" || printf '  (could not read the ids)\n'
  else
    printf '\nDemo seed marker: unknown (the stack is not running)\n'
  fi
}

run_ui() {
  command -v pnpm >/dev/null 2>&1 || die 'pnpm is not on PATH'
  stack_up || die 'the stack is not running; start it first with up.sh'
  [[ -d $root/ui/node_modules ]] || die "ui/node_modules missing: run  pnpm --dir '$root/ui' install --frozen-lockfile  first"
  local principal tenant
  principal=$(python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); print(next(u["principal"] for u in s["users"] if u["key"]==sys.argv[2]))' "$here/seed/story.json" "$ui_user" 2>/dev/null) ||
    die "unknown user $ui_user (avery, priya, olivia, sam, jordan, morgan, taylor)"
  tenant=018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d
  # `next dev` writes ui/AGENTS.md and ui/CLAUDE.md (Next's agentRules, only switchable in
  # ui/next.config.ts, which this script does not edit); remove the ones this run created.
  local generated='' f
  for f in AGENTS.md CLAUDE.md; do [[ -e $root/ui/$f ]] || generated="$generated $root/ui/$f"; done
  # shellcheck disable=SC2064,SC2086
  trap "rm -f $generated" EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  say "UI as $ui_user ($principal) in Acme Research at http://127.0.0.1:3210 (Ctrl-C stops it)"
  say "the UI's own API proxy sends role admin for every page in local mode; the principal is $ui_user's"
  (cd "$root/ui" && APP_MODE=local APP_MOCK_AUTH=enabled APP_AUTH_MODE=local APP_LOCAL_TENANT_ID=$tenant \
    APP_LOCAL_PRINCIPAL_ID=$principal CONTROL_API_ORIGIN=http://127.0.0.1:18080 pnpm dev)
}

# One service rebuilt and recreated alone, with the environment `up` uses (scripts/local_compose.py rebuild
# refuses a service outside its list). The stack must be running; the seed, the recorded agent ids and the volumes are untouched.
rebuild_one() {
  ensure_go
  stack_up || die 'the stack is not running; start it first with up.sh'
  say "rebuilding $rebuild_service alone (no dependency is restarted)"
  with_timeout "$UP_TIMEOUT" "${compose[@]}" rebuild "$rebuild_service" || { last_logs "$rebuild_service"; exit 1; }
}

case "$mode" in
  rebuild) rebuild_one;;
  status) print_status;;
  down) stop_stack 1;;
  ui) run_ui;;
  clean)
    stop_stack 0
    # the recorded agent ids belong to the database that was just removed
    rm -f "$root/$AGENT_IDS"
    start_stack
    run_seed
    northwind_login
    start_agent
    seed_traffic
    archive_audit
    print_status;;
  start)
    start_stack
    run_seed
    northwind_login
    start_agent
    seed_traffic
    archive_audit
    print_status;;
esac
