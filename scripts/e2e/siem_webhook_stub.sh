#!/usr/bin/env bash
# Staging fixture: a local TLS SIEM stub that proves signed HTTPS export,
# Splunk HEC-shaped delivery, bad-signature rejection, replay/idempotency, tenant isolation
# and export audit, then writes commit-bound evidence.
#
#   scripts/e2e/siem_webhook_stub.sh --signed-https --splunk-hec --reject-bad-signature \
#     --replay-twice --assert-cross-tenant-rejected --assert-export-audited \
#     --evidence .local/siem/siem-export.json
#
# Everything secret (TLS key, HMAC key, HEC token) is generated per run in a private temp
# directory and deleted on exit; nothing is committed. No real SIEM or Splunk is contacted:
# the stub listens on 127.0.0.1 only. The exporter side is driven by the Go integration
# test TestSIEMWebhookStubDriver (Postgres 18.6 via Testcontainers).
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/../.." && pwd)
want_https=0 want_hec=0 want_badsig=0 want_replay=0 want_cross=0 want_audit=0 evidence=""
while [ $# -gt 0 ]; do
  case "$1" in
    --signed-https) want_https=1 ;;
    --splunk-hec) want_hec=1 ;;
    --reject-bad-signature) want_badsig=1 ;;
    --replay-twice) want_replay=1 ;;
    --assert-cross-tenant-rejected) want_cross=1 ;;
    --assert-export-audited) want_audit=1 ;;
    --evidence) shift; evidence=${1:-} ;;
    *) echo "unknown argument: $1" >&2; exit 64 ;;
  esac
  shift
done
[ -n "$evidence" ] || { echo "--evidence PATH is required" >&2; exit 64; }
for tool in go python3 openssl curl docker; do
  command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 69; }
done

work=$(mktemp -d "${TMPDIR:-/tmp}/siem-stub.XXXXXX")
chmod 700 "$work"
stub_pid=""
cleanup() {
  if [ -n "$stub_pid" ]; then
    kill "$stub_pid" 2>/dev/null || true
    wait "$stub_pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

umask 077
# Per-run TLS identity (self-signed, 127.0.0.1 only), HMAC key and HEC token.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj "/CN=siem-webhook-stub" -addext "subjectAltName=IP:127.0.0.1" \
  -keyout "$work/tls.key" -out "$work/tls.crt" >/dev/null 2>&1
openssl rand -hex 32 >"$work/hmac.key"
openssl rand -hex 16 >"$work/hec.token"
: >"$work/stub.log"

cat >"$work/stub.py" <<'PY'
import hashlib, hmac, http.server, json, re, ssl, sys, threading, time
work = sys.argv[1]
secret = open(work + "/hmac.key").read().strip().encode()
hec_token = open(work + "/hec.token").read().strip()
nonces, keys, lock = set(), {}, threading.Lock()
NONCE, SIG = re.compile(r"^[0-9a-f]{32}$"), re.compile(r"^v1=[0-9a-f]{64}$")

def log(entry):
    with open(work + "/stub.log", "a") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        key = self.headers.get("Idempotency-Key", "")
        entry = {"path": self.path, "idempotency_key": key, "export_id": self.headers.get("X-Ent-Export-Id", ""),
                 "body_sha256": hashlib.sha256(body).hexdigest(), "received_at": time.time()}
        if self.path not in ("/webhook", "/services/collector/event"):
            entry["result"] = "unknown_path"; log(entry); return self.reply(404, {"error": "not found"})
        ts, nonce, sig = (self.headers.get(h, "") for h in ("X-Ent-Timestamp", "X-Ent-Nonce", "X-Ent-Signature"))
        expected = "v1=" + hmac.new(secret, (ts + "." + nonce + ".").encode() + body, hashlib.sha256).hexdigest()
        with lock:
            fresh = ts.isdigit() and abs(time.time() - int(ts)) <= 300
            if not (NONCE.match(nonce) and SIG.match(sig) and fresh and nonce not in nonces and hmac.compare_digest(sig, expected)):
                entry["result"] = "bad_signature"; log(entry); return self.reply(401, {"error": "bad signature"})
            nonces.add(nonce)
            if self.path == "/services/collector/event":
                if self.headers.get("Authorization", "") != "Splunk " + hec_token:
                    entry["result"] = "unauthorized"; log(entry); return self.reply(401, {"text": "Invalid token", "code": 4})
                try:
                    events = [json.loads(line) for line in body.decode().splitlines() if line.strip()]
                    ok = events and all(e.get("sourcetype") == "agent_guard:agent_trail" and isinstance(e.get("time"), (int, float))
                                        and e.get("index") and isinstance(e.get("event"), dict) and e["event"].get("event_hash") for e in events)
                except ValueError:
                    ok = False
                if not ok:
                    entry["result"] = "bad_shape"; log(entry); return self.reply(400, {"text": "Invalid data format", "code": 6})
                entry["events"] = len(events)
                entry["sourcetypes"] = sorted({e["sourcetype"] for e in events})
            else:
                try:
                    doc = json.loads(body)
                    ok = doc.get("format") == "ent-harness/agent-trail-export/v1" and isinstance(doc.get("events"), list)
                except ValueError:
                    ok = False
                if not ok:
                    entry["result"] = "bad_shape"; log(entry); return self.reply(400, {"error": "bad shape"})
                entry["events"] = len(doc["events"])
            if key in keys:
                entry["result"] = "duplicate"; log(entry); return self.reply(200, {"duplicate": True})
            keys[key] = entry["body_sha256"]
            entry["result"] = "accepted"; log(entry)
        return self.reply(202 if self.path == "/webhook" else 200, {"text": "Success", "code": 0})

server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.load_cert_chain(work + "/tls.crt", work + "/tls.key")
server.socket = ctx.wrap_socket(server.socket, server_side=True)
open(work + "/port", "w").write(str(server.server_address[1]))
server.serve_forever()
PY

python3 "$work/stub.py" "$work" &
stub_pid=$!
for _ in $(seq 1 100); do [ -s "$work/port" ] && break; sleep 0.1; done
[ -s "$work/port" ] || { echo "stub did not start" >&2; exit 1; }
base="https://127.0.0.1:$(cat "$work/port")"
echo "siem stub listening on $base"

# Independent of the exporter: an unsigned and a mis-signed request must both be refused.
raw_unsigned=$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$work/tls.crt" -X POST -H 'Content-Type: application/json' \
  --data '{"format":"ent-harness/agent-trail-export/v1","events":[]}' "$base/webhook")
raw_badsig=$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$work/tls.crt" -X POST -H 'Content-Type: application/json' \
  -H "X-Ent-Timestamp: $(date +%s)" -H "X-Ent-Nonce: $(openssl rand -hex 16)" -H "X-Ent-Signature: v1=$(openssl rand -hex 32)" \
  --data '{"format":"ent-harness/agent-trail-export/v1","events":[]}' "$base/webhook")

driver_status=0
(cd "$repo_root" && SIEM_STUB_BASE="$base" SIEM_STUB_CA_FILE="$work/tls.crt" SIEM_STUB_HMAC_FILE="$work/hmac.key" \
  SIEM_STUB_HEC_TOKEN_FILE="$work/hec.token" SIEM_STUB_RESULT_FILE="$work/driver.json" \
  go test -tags=integration ./internal/shared/audit/archive -run '^TestSIEMWebhookStubDriver$' -count=1 -v) >"$work/driver.log" 2>&1 || driver_status=$?
grep -E '^(=== RUN|--- |PASS|FAIL|ok)' "$work/driver.log" || true

python3 - "$work" "$repo_root" "$evidence" "$driver_status" "$raw_unsigned" "$raw_badsig" \
  "$want_https" "$want_hec" "$want_badsig" "$want_replay" "$want_cross" "$want_audit" <<'PY'
import datetime, hashlib, json, os, platform, subprocess, sys
work, root, evidence, driver_status, raw_unsigned, raw_badsig = sys.argv[1:7]
wants = dict(zip(["signed_https", "splunk_hec", "reject_bad_signature", "replay_twice", "cross_tenant_rejected", "export_audited"], map(int, sys.argv[7:13])))
log = [json.loads(l) for l in open(work + "/stub.log") if l.strip()]
try:
    driver = json.load(open(work + "/driver.json"))
except (OSError, ValueError):
    driver = {"steps": [], "export_audit": []}
steps = {s["name"]: s for s in driver.get("steps", [])}
def at(key, path=None):
    return [e for e in log if e["idempotency_key"] == key and (path is None or e["path"] == path)]
def run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, cwd=root, timeout=60).stdout.strip()
    except Exception:
        return ""
checks = {}
s = steps.get("signed_https", {})
acc = [e for e in at("stub-https-1", "/webhook") if e["result"] == "accepted"]
checks["signed_https"] = {"pass": s.get("result") == "delivered" and len(acc) == 1 and acc[0]["body_sha256"] == s.get("body_sha256") and acc[0]["export_id"] == s.get("export_id") and acc[0]["events"] == driver.get("trail_items"),
                          "detail": {"exporter": s, "stub_accepted": acc}}
s = steps.get("splunk_hec", {})
acc = [e for e in at("stub-hec-1", "/services/collector/event") if e["result"] == "accepted"]
checks["splunk_hec"] = {"pass": s.get("result") == "delivered" and len(acc) == 1 and acc[0]["body_sha256"] == s.get("body_sha256") and acc[0].get("sourcetypes") == ["agent_guard:agent_trail"] and acc[0]["events"] == driver.get("trail_items"),
                        "detail": {"exporter": s, "stub_accepted": acc}}
s = steps.get("bad_signature", {})
bad = at("stub-bad-signature")
checks["reject_bad_signature"] = {"pass": s.get("result") == "rejected" and s.get("status_code") == 401 and bad and all(e["result"] == "bad_signature" for e in bad) and raw_unsigned == "401" and raw_badsig == "401",
                                  "detail": {"exporter": s, "stub_records": bad, "raw_unsigned_status": raw_unsigned, "raw_bad_signature_status": raw_badsig}}
r1, r2 = steps.get("replay_1", {}), steps.get("replay_2", {})
checks["replay_twice"] = {"pass": r1.get("replayed") is True and r2.get("replayed") is True and r1.get("export_id") == steps.get("signed_https", {}).get("export_id") and len(at("stub-https-1")) == 1,
                          "detail": {"replay_1": r1, "replay_2": r2, "stub_records_for_key": len(at("stub-https-1"))}}
c = steps.get("cross_tenant_export", {})
checks["cross_tenant_rejected"] = {"pass": c.get("error") == "not found" and driver.get("cross_tenant_trail_error") == "not found" and not at("stub-cross-tenant"),
                                   "detail": {"export": c, "trail_error": driver.get("cross_tenant_trail_error"), "stub_records": len(at("stub-cross-tenant"))}}
audit = driver.get("export_audit", [])
outcomes = sorted(a["outcome"] for a in audit)
fields = {"export_id", "destination_kind", "body_digest", "result", "retry_count", "http_status"}
checks["export_audited"] = {"pass": outcomes == ["delivered", "delivered", "rejected", "replayed", "replayed"] and all(set(a["payload"]) == fields and a["tenant_id"] == driver.get("tenant_id") for a in audit),
                            "detail": {"outcomes": outcomes, "rows": audit}}
selected = {k: v for k, v in checks.items() if wants[k]}
ok = int(driver_status) == 0 and all(v["pass"] for v in selected.values()) and all(wants.values())
fixtures = ["internal/shared/audit/archive/testdata/" + f for f in ("trail-30d.json", "mutated-segment.json", "missing-segment.json", "siem-https-batch.json")]
doc = {
    "schema_version": 1, "artifact": "siem-export",
    "source_binding": "commit_bound", "implementation_commit": run("git", "rev-parse", "HEAD"),
    "tree_clean_at_run": run("git", "status", "--porcelain", "--", ".", ":(exclude)" + os.path.dirname(evidence)) == "",
    "tree_clean_scope": "whole repository except this evidence file's directory", "hosted_ci": "not_run",
    "environment": "local " + platform.system().lower() + "/" + platform.machine() + " development; TLS stub on 127.0.0.1; Postgres 18.6 via Testcontainers (behavioral targets staging, prod-saas not exercised)",
    "produced_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "toolchain": {"go": run("go", "env", "GOVERSION"), "python": platform.python_version(), "openssl": run("openssl", "version"),
                  "curl": run("curl", "--version").split("\n")[0], "docker_server": run("docker", "version", "--format", "{{.Server.Version}}"),
                  "postgres_image": "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"},
    "fixture_sha256": {f: hashlib.sha256(open(os.path.join(root, f), "rb").read()).hexdigest() for f in fixtures},
    "command": "./scripts/e2e/siem_webhook_stub.sh --signed-https --splunk-hec --reject-bad-signature --replay-twice --assert-cross-tenant-rejected --assert-export-audited --evidence " + evidence,
    "driver": {"test": "TestSIEMWebhookStubDriver", "exit_status": int(driver_status)},
    "assertions": selected, "result": "pass" if ok else "fail",
    "secrets": "TLS key, HMAC key and HEC token generated per run in a 0700 temp dir and deleted on exit; none recorded here",
    "limitations": ["No real Splunk or SIEM contacted; HEC-shaped delivery is proven against the local stub only",
                    "Self-signed per-run TLS certificate trusted explicitly by the exporter client",
                    "hosted CI not run (no git remote); staging and prod-saas not exercised"],
}
path = os.path.join(root, evidence)
os.makedirs(os.path.dirname(path), exist_ok=True)
with open(path, "w") as f:
    json.dump(doc, f, indent=2, sort_keys=False)
    f.write("\n")
for k, v in selected.items():
    print(("PASS " if v["pass"] else "FAIL ") + k)
print("evidence:", evidence, "result:", doc["result"])
sys.exit(0 if ok else 1)
PY
