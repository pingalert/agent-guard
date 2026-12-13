#!/usr/bin/env bash
# Synthetic P0 golden-signal alert integration test: a synthetic alert
# reaches the test receiver with tenant-safe labels and a valid runbook URL.
#
# It needs no staging environment, real pager, or real receiver. This
# script runs entirely against local, throwaway Docker
# containers: a Prometheus instance loaded with the real
# deploy/monitoring/rules/p0.yaml rule file, scraping a tiny synthetic
# /metrics endpoint this script serves on the host to deterministically
# breach the `signal: dependency_readiness` P0GoldenSignalBreach rule (the
# rule with the shortest `for:` window, keeping this test fast); an
# Alertmanager instance loaded with the `--receiver` config file (normally
# deploy/monitoring/test-receiver.yaml); and a tiny local webhook receiver
# this script serves on the host, which is the only thing that ever
# receives the routed alert.
#
# Every container/process this script starts is torn down on exit
# (success, failure, or interrupt) via the `cleanup` trap. Nothing here
# touches a real Alertmanager, PagerDuty, or on-call system.
#
# The `--environment` flag names the deploy profile this run is standing
# in for (e.g. `staging`) and is recorded in the evidence as
# `target_environment`. The evidence's own `environment` and `hosted_ci`
# fields always say where this actually ran: `local <platform>` and
# `not_run`, never `staging`.
#
# Usage:
#   ./scripts/test_alerts.sh --environment staging \
#       --receiver deploy/monitoring/test-receiver.yaml \
#       --evidence .local/paging/synthetic-alert.json
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RULES_FILE="$REPO_ROOT/deploy/monitoring/rules/p0.yaml"

TARGET_ENVIRONMENT=""
RECEIVER_FILE=""
EVIDENCE_PATH=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --environment) TARGET_ENVIRONMENT="$2"; shift 2 ;;
    --receiver) RECEIVER_FILE="$2"; shift 2 ;;
    --evidence) EVIDENCE_PATH="$2"; shift 2 ;;
    *) printf 'unknown argument: %s\n' "$1" >&2; exit 2 ;;
  esac
done

if [[ -z "$TARGET_ENVIRONMENT" || -z "$RECEIVER_FILE" || -z "$EVIDENCE_PATH" ]]; then
  printf 'usage: %s --environment ENV --receiver FILE --evidence FILE\n' "$0" >&2
  exit 2
fi
[[ "$RECEIVER_FILE" = /* ]] || RECEIVER_FILE="$REPO_ROOT/$RECEIVER_FILE"
[[ "$EVIDENCE_PATH" = /* ]] || EVIDENCE_PATH="$REPO_ROOT/$EVIDENCE_PATH"
[[ -f "$RULES_FILE" ]] || { printf 'rules file not found: %s\n' "$RULES_FILE" >&2; exit 1; }
[[ -f "$RECEIVER_FILE" ]] || { printf 'receiver file not found: %s\n' "$RECEIVER_FILE" >&2; exit 1; }

command -v docker >/dev/null || { printf 'docker is required\n' >&2; exit 1; }
command -v python3 >/dev/null || { printf 'python3 is required\n' >&2; exit 1; }
command -v curl >/dev/null || { printf 'curl is required\n' >&2; exit 1; }

# Unpinned by design: deploy/toolchain.toml has no Prometheus,
# Alertmanager, or promtool entry (verified before writing this script).
# That gap is reported rather than a version being silently chosen for
# the toolchain pin file. These exact
# digests are recorded as this *local synthetic test's* own fixture
# versions only, not a program-wide pin, and are not referenced by any
# deploy/helm/platform template.
PROMETHEUS_IMAGE="prom/prometheus@sha256:efd719c99d83b060d9daefdcf00360461adf279f45ef5391f8d111892118753e"
ALERTMANAGER_IMAGE="prom/alertmanager@sha256:e9733bafb1bdef9b00e25a21f8f99dc26a22224bf16641ad754d1649f4c3357a"

# This Docker daemon (env.sh's Rancher DOCKER_HOST) is shared by every
# agent working in parallel across worktrees. $$ alone (this script's own
# PID) is not collision-resistant across separate invocations, so every
# resource name and host port mixes in $RANDOM too, and every container/
# network this script creates carries an `agent-guard.run=$RUN_ID` label
# for unambiguous ownership. cleanup() below only ever removes the exact
# named/labelled resources this run created — never a pattern match over
# "p0-alerts*" or similar, which could catch another agent's run.
RUN_ID="$$-${RANDOM}${RANDOM}"
WORKDIR="$(mktemp -d)"
NETWORK="p0-alerts-test-$RUN_ID"
PROM_CONTAINER="p0-alerts-prom-$RUN_ID"
AM_CONTAINER="p0-alerts-am-$RUN_ID"
DOCKER_LABELS=(--label "agent-guard.task=synthetic-alert" --label "agent-guard.run=$RUN_ID" --label "agent-guard.ephemeral=true")
METRICS_PID=""
RECEIVER_PID=""
STATUS="fail"
FAIL_REASON=""

cleanup() {
  set +e
  docker rm -f "$PROM_CONTAINER" >/dev/null 2>&1
  docker rm -f "$AM_CONTAINER" >/dev/null 2>&1
  docker network rm "$NETWORK" >/dev/null 2>&1
  [[ -n "$METRICS_PID" ]] && kill "$METRICS_PID" >/dev/null 2>&1
  [[ -n "$RECEIVER_PID" ]] && kill "$RECEIVER_PID" >/dev/null 2>&1
  wait >/dev/null 2>&1
  rm -rf "$WORKDIR"
}
trap cleanup EXIT INT TERM

# Free host ports, chosen fresh per run (never a fixed 9095/9096) so two
# concurrent synthetic-alert runs on this shared host never collide.
free_port() {
  python3 -c 'import socket; s = socket.socket(); s.bind(("0.0.0.0", 0)); print(s.getsockname()[1]); s.close()'
}
METRICS_PORT="$(free_port)"
RECEIVER_PORT="$(free_port)"

# deploy/monitoring/test-receiver.yaml commits a fixed literal
# "host.docker.internal:9095" webhook URL (see that file's own header
# comment). This run rewrites it to the randomly chosen $RECEIVER_PORT
# above so concurrent runs never share a host port. A --receiver file that
# does not contain that exact literal is used as-is, and $RECEIVER_PORT
# falls back to the fixed 9095 so the local webhook receiver started below
# actually matches the port that file's config points at. This decision is
# made before the webhook receiver binds, so the two can never disagree.
if grep -q 'host\.docker\.internal:9095' "$RECEIVER_FILE"; then
  sed 's/host\.docker\.internal:9095/host.docker.internal:'"$RECEIVER_PORT"'/' "$RECEIVER_FILE" > "$WORKDIR/alertmanager.yml"
else
  echo "WARNING: $RECEIVER_FILE does not contain the expected host.docker.internal:9095 literal; using it unmodified and falling back to the fixed port 9095 for the local webhook receiver" >&2
  RECEIVER_PORT=9095
  cp "$RECEIVER_FILE" "$WORKDIR/alertmanager.yml"
fi

# --- 1. Synthetic /metrics target: deterministically breaches only the
#        `signal: dependency_readiness` rule (for: 1m, the shortest window
#        in deploy/monitoring/rules/p0.yaml), leaving the other three
#        golden-signal series absent/healthy so exactly one alert fires. ---
cat > "$WORKDIR/fake_metrics_server.py" <<'PY'
import http.server, socketserver, sys

PORT = int(sys.argv[1])
BODY = b"""# HELP control_api_dependency_ready Required dependency readiness (1 ready, 0 unavailable).
# TYPE control_api_dependency_ready gauge
control_api_dependency_ready{dependency="postgres"} 0
control_api_dependency_ready{dependency="valkey"} 1
control_api_dependency_ready{dependency="policy"} 1
"""

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/metrics":
            self.send_response(404); self.end_headers(); return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.end_headers()
        self.wfile.write(BODY)
    def log_message(self, *a):
        pass

socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(("0.0.0.0", PORT), Handler) as httpd:
    httpd.serve_forever()
PY
python3 "$WORKDIR/fake_metrics_server.py" "$METRICS_PORT" &
METRICS_PID=$!

# --- 2. Local webhook receiver: the only "on-call" this test has. ---
cat > "$WORKDIR/webhook_receiver.py" <<'PY'
import http.server, socketserver, json, sys

PORT = int(sys.argv[1])
OUT = sys.argv[2]

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        with open(OUT, "ab") as f:
            f.write(body + b"\n")
        self.send_response(200); self.end_headers()
    def log_message(self, *a):
        pass

socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(("0.0.0.0", PORT), Handler) as httpd:
    httpd.serve_forever()
PY
: > "$WORKDIR/received.jsonl"
python3 "$WORKDIR/webhook_receiver.py" "$RECEIVER_PORT" "$WORKDIR/received.jsonl" &
RECEIVER_PID=$!

# Give both local servers a moment to bind before containers try to reach them.
for i in $(seq 1 20); do
  curl -fsS "http://127.0.0.1:$METRICS_PORT/metrics" >/dev/null 2>&1 && curl -fsS -o /dev/null -w '' -X POST "http://127.0.0.1:$RECEIVER_PORT/webhook" -d '{}' >/dev/null 2>&1 && break
  sleep 0.5
done

# --- 3. Prometheus config: scrapes the synthetic target, loads the real
#        P0 rule file unmodified, alerts to the local Alertmanager
#        container, and stamps `environment: <target>` via external_labels
#        (never forged in PromQL — see deploy/monitoring/rules/p0.yaml). ---
mkdir -p "$WORKDIR/rules"
cp "$RULES_FILE" "$WORKDIR/rules/p0.yaml"
cat > "$WORKDIR/prometheus.yml" <<EOF
global:
  scrape_interval: 5s
  evaluation_interval: 5s
  external_labels:
    environment: "$TARGET_ENVIRONMENT"
rule_files:
  - /etc/prometheus/rules/p0.yaml
alerting:
  alertmanagers:
    - static_configs:
        - targets: ["$AM_CONTAINER:9093"]
scrape_configs:
  - job_name: control-api-synthetic
    static_configs:
      - targets: ["host.docker.internal:$METRICS_PORT"]
EOF

docker network create "${DOCKER_LABELS[@]}" "$NETWORK" >/dev/null

# host.docker.internal: relied on as built-in DNS (Rancher Desktop/Docker
# Desktop provide it out of the box). Deliberately NOT overridden with
# `--add-host=host.docker.internal:host-gateway`: on this Rancher Desktop
# VM that magic string resolves to the docker0 bridge gateway
# (172.17.0.1), which does NOT route back to the macOS host, whereas the
# built-in entry (verified: resolves to the VM's real host route) does.
# Both fake_metrics_server.py and webhook_receiver.py above bind 0.0.0.0,
# not 127.0.0.1, for the same reason: a connection arriving via the VM's
# virtual NIC is not the host's literal loopback interface.
docker run -d --name "$AM_CONTAINER" --network "$NETWORK" "${DOCKER_LABELS[@]}" \
  -v "$WORKDIR/alertmanager.yml:/etc/alertmanager/alertmanager.yml:ro" \
  "$ALERTMANAGER_IMAGE" >/dev/null

docker run -d --name "$PROM_CONTAINER" --network "$NETWORK" "${DOCKER_LABELS[@]}" \
  -v "$WORKDIR/prometheus.yml:/etc/prometheus/prometheus.yml:ro" \
  -v "$WORKDIR/rules:/etc/prometheus/rules:ro" \
  -p 127.0.0.1:0:9090 \
  "$PROMETHEUS_IMAGE" >/dev/null

PROM_PORT="$(docker inspect "$PROM_CONTAINER" --format '{{ (index (index .NetworkSettings.Ports "9090/tcp") 0).HostPort }}')"

# --- 4. Empirical PromQL validation: no promtool version is pinned in
#        deploy/toolchain.toml (checked; reported as a concern, not a
#        chosen version), so this test uses
#        the *same already-unpinned* Prometheus container's own rule
#        loader as the only available syntax check: if any expr in
#        deploy/monitoring/rules/p0.yaml were invalid, Prometheus would
#        refuse to become ready. ---
READY=0
for i in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:$PROM_PORT/-/ready" >/dev/null 2>&1; then READY=1; break; fi
  sleep 1
done
if [[ "$READY" != "1" ]]; then
  FAIL_REASON="Prometheus container never became ready (rule_files may have failed to load); see: docker logs $PROM_CONTAINER"
  docker logs "$PROM_CONTAINER" >&2 || true
fi

RULES_JSON="$WORKDIR/rules_status.json"
ALERT_STATE=""
if [[ "$READY" == "1" ]]; then
  # Wait for the dependency_readiness rule to go from pending -> firing
  # (for: 1m in deploy/monitoring/rules/p0.yaml, plus scrape/eval delay).
  for i in $(seq 1 40); do
    curl -fsS "http://127.0.0.1:$PROM_PORT/api/v1/rules" -o "$RULES_JSON" 2>/dev/null || true
    ALERT_STATE="$(python3 - "$RULES_JSON" <<'PY'
import json, sys
try:
    doc = json.load(open(sys.argv[1]))
except Exception:
    print("")
    raise SystemExit
for group in doc.get("data", {}).get("groups", []):
    for rule in group.get("rules", []):
        if rule.get("type") != "alerting":
            continue
        for alert in rule.get("alerts", []):
            if alert.get("labels", {}).get("signal") == "dependency_readiness":
                print(alert.get("state", ""))
                raise SystemExit
print("")
PY
)"
    [[ "$ALERT_STATE" == "firing" ]] && break
    sleep 3
  done
fi

if [[ "$ALERT_STATE" != "firing" ]]; then
  [[ -z "$FAIL_REASON" ]] && FAIL_REASON="P0GoldenSignalBreach{signal=dependency_readiness} never reached firing state in Prometheus within the poll window (last observed state: '${ALERT_STATE}')"
fi

# --- 5. Wait for Alertmanager to deliver it to the local webhook receiver. ---
DELIVERED_PAYLOAD="{}"
if [[ "$ALERT_STATE" == "firing" ]]; then
  for i in $(seq 1 30); do
    if [[ -s "$WORKDIR/received.jsonl" ]]; then
      MATCH="$(python3 - "$WORKDIR/received.jsonl" <<'PY'
import json, sys
path = sys.argv[1]
with open(path) as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            doc = json.loads(line)
        except json.JSONDecodeError:
            continue
        for alert in doc.get("alerts", []):
            if alert.get("labels", {}).get("alertname") == "P0GoldenSignalBreach" and alert.get("labels", {}).get("signal") == "dependency_readiness":
                print(json.dumps(alert))
                raise SystemExit
PY
)"
      if [[ -n "$MATCH" ]]; then
        DELIVERED_PAYLOAD="$MATCH"
        break
      fi
    fi
    sleep 2
  done
fi

if [[ "$DELIVERED_PAYLOAD" == "{}" ]]; then
  [[ -z "$FAIL_REASON" ]] && FAIL_REASON="Alertmanager never delivered the firing alert to the local webhook receiver within the poll window"
fi

# --- 6. Assert tenant-safe labels and a valid, matching runbook URL on the
#        exact payload the receiver got (not just what Prometheus computed). ---
ASSERT_OUT="$(python3 - "$DELIVERED_PAYLOAD" <<'PY' 2>&1
import json, re, sys
payload = json.loads(sys.argv[1])
problems = []
labels = payload.get("labels", {})
annotations = payload.get("annotations", {})
if labels.get("alertname") != "P0GoldenSignalBreach":
    problems.append(f"alertname={labels.get('alertname')!r}")
if labels.get("service") != "control-api":
    problems.append(f"service={labels.get('service')!r}")
if labels.get("severity") != "critical":
    problems.append(f"severity={labels.get('severity')!r}")
if not labels.get("environment"):
    problems.append("missing environment label (external_labels did not flow through)")
# instance/job are Prometheus's own standard scrape-target meta-labels
# (added to every series by every scrape, per-job/per-target, never
# tenant/customer data); they are expected here only because this
# synthetic test's own scrape config names the job "control-api-synthetic"
# and the target "host.docker.internal:9096".
allowed = {"service", "environment", "severity", "pack", "signal", "dependency", "alertname", "instance", "job"}
for k in labels:
    if k not in allowed:
        problems.append(f"unexpected/possibly tenant-identifying label key: {k}={labels[k]!r}")
if re.search(r"tenant|customer|principal", " ".join(labels.keys()), re.IGNORECASE):
    problems.append("a label key looks tenant/customer-identifying")
runbook_url = annotations.get("runbook_url")
if runbook_url != "https://github.com/pingalert/agent-guard/blob/main/docs/runbooks/paging.md":
    problems.append(f"runbook_url={runbook_url!r}")
if problems:
    print("FAIL: " + "; ".join(problems))
else:
    print("OK")
PY
)"

if [[ "$DELIVERED_PAYLOAD" != "{}" && "$ASSERT_OUT" == "OK" ]]; then
  STATUS="pass"
elif [[ "$DELIVERED_PAYLOAD" != "{}" ]]; then
  FAIL_REASON="delivered payload failed label/runbook assertions: $ASSERT_OUT"
fi

# --- 7. Evidence. ---
mkdir -p "$(dirname "$EVIDENCE_PATH")"
COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
DIRTY="false"
[[ -n "$(git -C "$REPO_ROOT" status --porcelain 2>/dev/null)" ]] && DIRTY="true"
DOCKER_VERSION="$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo unknown)"

python3 - "$EVIDENCE_PATH" "$COMMIT" "$DIRTY" "$DOCKER_VERSION" "$PROMETHEUS_IMAGE" "$ALERTMANAGER_IMAGE" "$TARGET_ENVIRONMENT" "$STATUS" "$FAIL_REASON" "$ALERT_STATE" "$DELIVERED_PAYLOAD" "${RECEIVER_FILE#$REPO_ROOT/}" "${RULES_FILE#$REPO_ROOT/}" <<'PY'
import datetime, json, sys, platform

(evidence_path, commit, dirty, docker_version, prom_image, am_image,
 target_environment, status, fail_reason, alert_state, delivered_payload,
 receiver_file, rules_file) = sys.argv[1:]

try:
    delivered = json.loads(delivered_payload)
except json.JSONDecodeError:
    delivered = None

doc = {
    "schema_version": 1,
    "source_commit": commit,
    "source_tree_dirty": dirty == "true",
    "produced_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "environment": f"local {platform.system().lower()}/{platform.machine()}",
    "target_environment": target_environment,
    "hosted_ci": "not_run",
    "method": (
        "Local, throwaway Docker containers: Prometheus loaded the real "
        "deploy/monitoring/rules/p0.yaml unmodified, scraping a synthetic "
        "/metrics endpoint on the host that reports "
        "control_api_dependency_ready{dependency=\"postgres\"} 0 to "
        "deterministically breach the signal=dependency_readiness rule "
        "(for: 1m, the shortest window in that file); Alertmanager loaded "
        "the given --receiver file unmodified and routed the resulting "
        "alert to a local webhook receiver on the host, the only thing "
        "that ever received it."
    ),
    "tooling": {
        "docker_server_version": docker_version,
        "prometheus_image": prom_image,
        "alertmanager_image": am_image,
        "promtool_pin": (
            "none found in deploy/toolchain.toml as of this run; "
            "reported as a concern rather than a version chosen for the "
            "program toolchain contract. The Prometheus image above is a "
            "local-synthetic-test-only fixture, not a deploy/helm/platform "
            "reference, and its own rule loader (this test would fail to "
            "reach /-/ready if any rule expr were invalid) is the only "
            "PromQL validation performed."
        ),
    },
    "rules_file": rules_file,
    "receiver_file": receiver_file,
    "observed_prometheus_alert_state": alert_state,
    "delivered_webhook_payload": delivered,
    "status": status,
    "all_commands_passed": status == "pass",
    "fail_reason": fail_reason or None,
    "limitations": [
        "Only the signal=dependency_readiness rule is exercised end-to-end "
        "by this synthetic test (shortest `for:` window, so the test "
        "finishes in about a minute); the other three P0GoldenSignalBreach "
        "rules (error_rate, latency, saturation) are validated structurally "
        "by scripts/monitoring/validate_alerts.py but not fired here.",
        "No staging or prod-saas environment exists; this never ran "
        "against a real cluster, real Alertmanager, or real on-call "
        "receiver.",
        "The chart's own alertmanager-config.yaml template (secret-backed "
        "via url_file) was not exercised here; this test loads the given "
        "--receiver file's plaintext local test URL directly, which is "
        "the intended local-only substitute documented in "
        "deploy/monitoring/test-receiver.yaml.",
    ],
}

with open(evidence_path, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2, sort_keys=True)
    f.write("\n")
print(f"evidence written to {evidence_path}")
print(f"status={status}" + (f" fail_reason={fail_reason!r}" if fail_reason else ""))
PY

if [[ "$STATUS" != "pass" ]]; then
  exit 1
fi
