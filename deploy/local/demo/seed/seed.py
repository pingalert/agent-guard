#!/usr/bin/env python3
"""Demo seeder for the local compose stack (Python 3 standard library only).

    seed.py apply [--force]   seed the story in story.json; without --force it does nothing when the
                              marker row (demo_seed.state) for this story version is present
    seed.py restore           re-upload the object-store fixtures (approval invocations, the demo agent's
                              prompt) and re-pin the UI login principals; MinIO and Valkey have no
                              volume, so `down` loses both
    seed.py marker            print "present <applied_at>" or "absent"; exit 0 either way
    seed.py counts            print the seeded row counts per tenant as JSON
    seed.py kills             print the seeded kill records (key, scope, status, id)
    seed.py links [--base U]  print direct links and ids (kills, pending listings, the pending risk proposal)
    seed.py archive [--force] archive the demo tenant's audit events as write-once segments (the audit archive job,
                              scripts/local_compose.py run audit-archive export); once, unless --force
    seed.py validate          validate story.json without any stack
    seed.py login-page        write deploy/local/oidc-mock/login.generated.html, the OIDC mock's login page: the static
                              login.html plus Noah's button once Northwind's server-minted id is in the seeder ledger
    seed.py injection-policy [--restore]
                              publish the tenant's tool-injection version (the version in force plus the injection check),
                              made by two people; --restore republishes, by a maker-checker rollback, the version that was
                              in force before it. up.sh never runs it

Every write goes through the public control API with the local mock identity headers
(X-Ent-Local-Tenant/-Principal/-Role), except the SQL fallbacks named in FALLBACKS below, which run
as the superuser through `scripts/local_compose.py exec -T postgres psql` (the channel
scripts/seed_dev.sh uses). Approvals go through the product whenever the stack can create them
(MinIO with a KMS key); the route is probed once per pass (a 503) and falls back to SQL for an
older stack. Idempotency: every entity has a stable name or id; each step first looks for what it
would create (API list or SQL by natural key) and skips it when present, creates it with a stable
Idempotency-Key otherwise, and records non-replayable steps (kills, runs, proposals, co-approvals)
in the seeder-owned ledger demo_seed.steps, so a second pass creates no row twice.

The story is the governance story: agents, runs, approvals, maker-checker, kills, tools,
delegations, peer calls, the marketplace, the Policy Studio and the audit archive. The data plane
(datasets, review queues, evaluations, qualifications, campaigns) left agent-guard, and with it
every seed step that called a data route.
"""

import argparse
import base64
import copy
import datetime
import hashlib
import html
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from clients import ROOT, Api, ApiError, Psql, S3, Valkey, mask, read_minio_secret, sql_literal  # noqa: E402

SCHEMA = "demo_seed"
# How long the seeder waits for worker-temporal to publish an approved policy change (the
# maker-checker workflow's execute step signs and inserts the version; a second or two when the
# worker is up) before it reports the flow as left out.
POLICY_PUBLISH_WAIT = 90
# How far back the story may date the one grant the seeder inserts itself (FALLBACKS): older than the Policy
# Advisor's default window of 7 days, and within the delegation service's longest lifetime.
BACKDATED_GRANT_DAYS = (8, 180)
# What the Policy Studio accepts as a test case name and as an expected outcome of the tool-access
# template (internal/modules/governance/sod/policystudio; the template never asks for approval).
POLICY_CASE_NAME = re.compile(r"[A-Za-z0-9 ._,:/()+-]{1,80}")
POLICY_OUTCOMES = ("allow", "deny")
POLICY_RISK_LEVELS = ("RISK_LEVEL_V1_LOW", "RISK_LEVEL_V1_MEDIUM", "RISK_LEVEL_V1_HIGH")
# Why a publish was refused (the draft's publish_failure), in words for the seeder's message.
POLICY_REFUSALS = {
    "signing_unavailable": "it has no usable signing key (WORKER_POLICY_SIGNING_KEY_FILE)",
    "base_changed": "another policy version was published after this change was proposed",
    "template_changed": "the template changed after the change was proposed",
    "draft_changed": "the draft changed after the change was proposed",
    "test_run_missing": "the draft has no passing test run of its content",
}

# Where the API cannot do it in the compose stack, and why.
# Approvals are a fallback only on a stack whose MinIO has no KMS key.
FALLBACKS = {
    "demo_seed.state / demo_seed.steps": "the seeder's own marker and ledger (schema demo_seed); never a product migration",
    "hitl_approval_requests (approvals)":
        "only when POST /v1/approvals answers 503 (an older stack: MinIO without a KMS key cannot store the "
        "invocation object the product writes with x-amz-server-side-encryption: AES256); the seeder then uploads the "
        "invocation object and inserts the rows, and no HITL Temporal wait is started. With a KMS key every approval is created "
        "through the API (the denied one is then denied through POST /v1/approvals/{id}/deny), with server-assigned ids",
    "Valkey session:opaque:principal:<sha256(issuer, subject)> (not a table)":
        "the OIDC mock's login page (deploy/local/oidc-mock/login.html) signs each seeded user in with the user's "
        "principal id as the subject, but control-api mints a random principal id for a new subject on first login into "
        "Valkey, which has no volume; the seeder pins every story user's subject to that user's own principal id on every "
        "start, so each login is the seeded person who holds the story's approvals, change requests and audit history",
}

FALLBACKS["delegations (one backdated grant, story key support_copilot_refund_pilot)"] = (
    "DEMO ONLY. The Policy Advisor's 'unused permission' rule proposes narrowing a grant only when the grant is older than "
    "its window (7 days), and POST /v1/delegations stamps created_at with the server's clock, so a freshly seeded stack "
    "could not show that rule for a week. The seeder inserts the one grant the story marks with granted_days_ago itself: "
    "the columns delegation.insertDelegation writes (a root grant, chain depth 1, state active), with created_at and "
    "not_before that many days back and expires_at `days` after that. It is an INSERT: no row is updated, the guard "
    "trigger (which refuses every change but a revocation) is not touched, and every table constraint applies. No audit "
    "or outbox row, so the grant has no agp.delegation event. A re-run finds the grant through GET /v1/delegations")

FALLBACKS["principals (one row per story user)"] = (
    "DEMO ONLY. The governance pickers (maker-checker checkers, approval co-approvers, the people lists) read GET "
    "/v1/principals, which lists the rows of `principals`, but that table is written only by SCIM and the OIDC mock "
    "sign-in mints no row, so no seeded persona would be listed. SCIM cannot be used: it assigns the id, and each "
    "persona's principal id is fixed by the story. The seeder inserts one active user row per story user, in the user's "
    "first tenant (the id is the table's primary key, so a persona is one row), with the story name as display_name; an "
    "INSERT ... ON CONFLICT DO NOTHING after a lookup, so a re-run writes nothing. No audit or outbox row")

FALLBACKS["event_deliveries (the three deliveries of the demo's event subscription)"] = (
    "DEMO ONLY. Only outbox-publisher writes the delivery log, and no publisher runs locally, so the log of a freshly seeded "
    "subscription would stay empty. The seeder writes one delivered, one waiting for its retry and one dead, in one transaction "
    "as the application role bound to the tenant: each row is inserted pending and untried, the only form the table admits, and "
    "then moved to its outcome through the columns that role may update, so every trigger, constraint, grant and tenant policy "
    "applies. The deliveries name no stored event, nothing was sent, and the dead one has no dead-letter audit row. A re-run "
    "finds the rows by id and writes nothing")

# The one marketplace listing the story has approved. Approval needs an SBOM and a signature over the listing
# statement that verifies under the key control-api trusts (CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE, the public half
# of the demo publisher's pair, deploy/local/.env.marketplace-verifier.pem). The private half never leaves its 0600
# file: the seeder hands the statement to `go run ./scripts/local/demokeys sign-listing --dir deploy/local` on standard
# input and gets the signature back on standard output; the key is never an argument, an environment value or output.
LISTING_SIGNER = ("go", "run", "./scripts/local/demokeys", "sign-listing", "--dir")
LISTING_SIGNATURE = re.compile(r"[A-Za-z0-9+/]{16,1020}={0,2}")
LISTING_KEY_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
# What the marketplace accepts as an SBOM (internal/modules/governance/marketplace/sbom.go ParseSBOM): SPDX 2.3 JSON
# whose creators name exactly one Syft tool, the pinned version (model.go SyftVersion), and at least one package.
SBOM_SYFT_CREATOR = "Tool: syft-1.52.0"
SBOM_MAX_BYTES = 512 << 10
# Who may list and approve: marketplace routes ask for agent.manage (internal/shared/rbac).
LISTING_ROLES = ("admin", "operator", "agent-owner")

# The audit archive job (cmd/audit-archive, Compose service audit-archive) as the seeder starts it: one export
# for the demo tenant, as the service principal the story names. It takes no secret on its command line (the job reads
# its database URL and object-store keys from its own secret files), and prints a summary of ids, object keys and
# hashes.
ARCHIVE_COMMAND = ("python3", str(ROOT / "scripts/local_compose.py"), "run", "audit-archive", "export")

# The kinds of maker-checker change request the demo seeds (internal/modules/governance/sod/matrix.go
# has more; the benchmark and qualification kinds name data-plane objects, and no break-glass
# request is seeded: its grant only ever bypassed the qualification gate this build no longer composes).
# tool_classification clears the hold on each story tool whose version 1 is below high and
# irreversible; without it those tools read high and irreversible at the gateway. The one version pinned to an MCP
# server's definition keeps its request pending, for a change approver to decide live.
CHANGE_KINDS = ("policy_change", "entitlement_prod", "kill_recovery", "audit_admin", "tool_classification", "trusted_issuer")

# What the publisher records for one attempt, by state: the statuses and reasons a seeded delivery may show.
DELIVERY_OUTCOMES = {"delivered": lambda status, reason: 200 <= status <= 299 and reason == "",
                     "pending": lambda status, reason: status in (408, 429, *range(500, 600)) and reason == "receiver_unavailable",
                     "dead": lambda status, reason: 400 <= status <= 499 and status not in (408, 429) and reason == "receiver_rejected"}

# The six governance roles of the RBAC matrix, one story user each at least. reviewer and adjudicator stay
# in the matrix and in deploy/local/role-map.json with no persona: they served only the data plane.
ROLE_CAPS = {"admin", "operator", "agent-owner", "auditor", "security-lead", "change-approver"}


# ----------------------------------------------------------------------------------------------
# Story and users (pure)

def load_json(name):
    return json.loads((HERE / name).read_text(encoding="utf-8"))


def load_story():
    return load_json("story.json")


def derived_id(*parts):
    """A stable, canonical UUIDv7-shaped id derived from a name (the seeder's own ids)."""
    h = hashlib.sha256("/".join(("demo-seed",) + parts).encode()).hexdigest()
    return f"018f6b2a-7c3e-7{h[0:3]}-{'89ab'[int(h[3], 16) % 4]}{h[4:7]}-{h[7:19]}"


# The injection demo's policy version. tool-injection's overlay takes only these keys besides `injection`
# (policies/templates/tool-injection/overlay.schema.json, additionalProperties false); the check denies at score 70.
INJECTION_TEMPLATE = "tool-injection"
INJECTION_OVERLAY_KEYS = ("capabilities", "deny_capabilities", "deny_agent_capabilities", "pre_approvals")
INJECTION_CHECK = {"enabled": True, "threshold": 70, "outcome": "deny"}
INJECTION_STEP = "policy.injection"
INJECTION_PRIOR = "policy.injection.prior"
INJECTION_CYCLES_MAX = 50


def injection_overlay(base):
    """The tool-injection overlay over `base`: the keys the template allows, then the injection check."""
    overlay = {k: copy.deepcopy(base[k]) for k in INJECTION_OVERLAY_KEYS if k in base}
    overlay["injection"] = dict(INJECTION_CHECK)
    return overlay


def injection_enabled(version):
    """Whether a version in force (GET /v1/policy/versions/current's `version`) is tool-injection with the check on."""
    if not isinstance(version, dict) or version.get("template_id") != INJECTION_TEMPLATE:
        return False
    injection = (version.get("overlay") or {}).get("injection")
    return isinstance(injection, dict) and injection.get("enabled") is True


# Quarantine reasons the stack causes (trust.ReasonScannerUnavailable, ReasonClassificationPolicyError): worth a new attempt.
class FlowSkipped(Exception):
    """A flow cannot run because an earlier step it depends on did not produce its input (not an API refusal)."""


def in_days(days, now=None):
    """RFC 3339 UTC, whole seconds, `days` from now (the maker-checker windows cap at 7 days)."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return (now + datetime.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def alive(item, now):
    """True while an API item with an RFC 3339 expires_at has not expired (delegations, peer calls)."""
    at = datetime.datetime.fromisoformat(item["expires_at"].replace("Z", "+00:00"))
    return at > now


def change_subject(kind, p):
    """The subject sod.validatePayload derives for a change request (how a re-run finds it again)."""
    if kind == "policy_change":
        return f"tool:{p['tool_name']}@{p['tool_version']}"
    if kind == "audit_admin":
        return f"audit:{p['action']}:{p['target']}"
    if kind == "entitlement_prod":
        return f"entitlement:{p['pack']}@{p['environment']}"
    if kind == "kill_recovery":
        return f"kill:{p['kill_id']}"
    if kind == "tool_classification":
        return f"tool-class:{p['tool_name']}@{p['tool_version']}"
    if kind == "trusted_issuer":
        return f"trusted-issuer:{p['name']}"
    raise ValueError(f"the seeder does not know change kind {kind}")


AGENT_PROMPT_REF = re.compile(r"demo/agent/[a-z0-9][a-z0-9.-]*")


def run_archive(story, sql, force=False, run=subprocess.run, log=print):
    """`seed.py archive`: archive the demo tenant's audit log once. The evidence trail of an agent names the archive
    segments that hold its events, and a stack that never ran the archive job has none ("No archive segment yet.").
    When the tenant has no segment, or with force, this runs the job (ARCHIVE_COMMAND) and says what it archived; when
    it has segments it only says so, so a second `up.sh` archives nothing. Returns the exit status: 0 archived or
    already archived, 1 the job failed (its last line is printed; the job prints no secret).

    The job itself writes one audit row for each segment it makes, so every run finds something new: that is why it is
    not run on every start. MinIO has no volume: after `down` the segment objects are gone while the index rows stay,
    and `audit-archive verify` then reports the missing segments; a clean start archives again from the first event."""
    spec = story["audit_archive"]
    tenant = next(t["id"] for t in story["tenants"] if t["key"] == spec["tenant"])
    rows = sql.run(f"SELECT count(*), coalesce(sum(event_count), 0) FROM audit_archive_segments WHERE tenant_id = {sql_literal(tenant)};")
    segments, events = (int(rows[0][0]), int(rows[0][1])) if rows else (0, 0)
    if segments and not force:
        log(f"audit archive: {segments} segments hold {events} audit events already; nothing was archived "
            f"(`seed.py archive --force` archives what was recorded since)")
        return 0
    command = [*ARCHIVE_COMMAND, "--tenant", tenant, "--principal", spec["principal"], "--environment", spec["environment"]]
    try:
        done = run(command, capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.SubprocessError) as err:
        log(f"audit archive: the job could not be started ({type(err).__name__})")
        return 1
    if done.returncode:
        detail = (mask(done.stderr).strip().splitlines() or ["no output"])[-1][:300]
        log(f"audit archive: the job failed (exit {done.returncode}): {detail}")
        return 1
    try:
        summary = json.loads(done.stdout)
        made = summary.get("Segments") or []
        archived = int(summary.get("Events") or 0)
        keys = [str(x["ObjectKey"]) for x in made]
    except (ValueError, TypeError, KeyError, AttributeError):
        log("audit archive: the job ended without a readable summary")
        return 1
    if not made:
        log("audit archive: nothing new to archive")
        return 0
    log(f"audit archive: {len(made)} segment{'s' if len(made) != 1 else ''}, {archived} audit events, written once to the demo bucket "
        f"and indexed (segments {made[0]['Index']} to {made[-1]['Index']}; the last object is {keys[-1]})")
    return 0


def listing_sbom(m):
    """The SBOM bytes of a story listing: the story's SPDX document as compact JSON (deterministic, so a second pass
    sends the same bytes and the server's digest of them is the same)."""
    return json.dumps(m["sbom"], separators=(",", ":"), sort_keys=False).encode("ascii")


def sign_listing_statement(statement, root=ROOT, run=subprocess.run):
    """The signature of one listing statement by the demo publisher's key, as the approve route takes it (standard
    base64 of the DER signature). The statement goes to the helper on standard input; the helper reads the key file
    itself and prints the signature and nothing else. A helper that cannot run, refuses, or prints anything that is
    not one signature leaves the flow out; its message is the helper's last line, which never holds key bytes."""
    command = [*LISTING_SIGNER, str(Path(root) / "deploy/local")]
    try:
        done = run(command, input=statement.encode("utf-8"), capture_output=True, cwd=str(root), timeout=900)
    except (OSError, subprocess.SubprocessError):
        raise FlowSkipped("the listing statement could not be signed: `go run ./scripts/local/demokeys sign-listing` did not run "
                          "(Go must be on PATH, as for up.sh)") from None
    signature = done.stdout.decode("ascii", "replace").strip()
    if done.returncode or LISTING_SIGNATURE.fullmatch(signature) is None:
        detail = (done.stderr.decode("utf-8", "replace").strip().splitlines() or ["no output"])[-1][:300]
        raise FlowSkipped(f"the listing statement could not be signed (demokeys sign-listing, exit {done.returncode}): {detail}")
    return signature


# The story sections of the data plane, which left agent-guard; a story that holds one again is refused.
DATA_PLANE_SECTIONS = ("rubrics", "datasets", "queue", "benchmarks", "evaluation_runs", "qualification_states", "live_run",
                       "run_review", "onboarding", "partner_cadence", "support_link", "model_endpoints", "campaigns")


def validate_story(story):
    """Problems with the data definition (empty list when valid)."""
    problems = []

    def unique(kind, values):
        seen = set()
        for v in values:
            if v in seen:
                problems.append(f"duplicate {kind}: {v}")
            seen.add(v)

    for section in DATA_PLANE_SECTIONS:
        if section in story:
            problems.append(f"the story holds the data-plane section {section} (the demo covers governance only)")
    users = story["users"]
    unique("user key", [u["key"] for u in users])
    unique("user name", [u["name"] for u in users])
    unique("principal", [u["principal"] for u in users])
    roles = {u["role"] for u in users}
    for u in users:
        if "extra_roles" in u:
            problems.append(f"user {u['key']} has extra_roles: one login role per user")
    if roles != ROLE_CAPS:
        problems.append(f"roles covered {sorted(roles)} != {sorted(ROLE_CAPS)}")
    if len(users) != 7:
        problems.append("the story has seven users")
    tenants = {t["key"] for t in story["tenants"]}
    unique("tenant key", [t["key"] for t in story["tenants"]])
    unique("agents key", [x["key"] for x in story["agents"]])
    unique("agents name", [(x["tenant"], x["name"]) for x in story["agents"]])
    for x in story["agents"]:
        if x["tenant"] not in tenants:
            problems.append(f"agents {x['key']} names unknown tenant {x['tenant']}")
    unique("approval key", [a["key"] for a in story["approvals"]])
    unique("approval id", [a["id"] for a in story["approvals"]])
    ids = [u["principal"] for u in users] + [a["id"] for a in story["approvals"]] + [a["resource_id"] for a in story["approvals"]]
    nw = story.get("northwind", {}).get("user")
    if nw is not None:
        if nw["principal"] in [u["principal"] for u in users]:
            problems.append("duplicate principal: " + nw["principal"])
        ids.append(nw["principal"])
    v7 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
    for i in ids:
        if not v7.match(i):
            problems.append(f"not a canonical UUIDv7: {i}")
    if sorted(a["state"] for a in story["approvals"]) != ["approved", "denied", "pending", "pending", "pending"]:
        problems.append("approvals: three pending (one with two co-approvals), one approved and one denied")
    runs = {r["key"]: r for r in story.get("agent_runs", [])}
    for a in story["approvals"]:
        run = runs.get(a.get("run"))
        # An approval is filed for a run the seed starts and leaves running (it is decided and resumed later).
        if run is None or run.get("expect") != 201 or not run.get("attached") or "end" in run:
            problems.append(f"approval {a['key']}: run {a.get('run')} must be an attached agent run of the story that starts and stays running")
        if "agent_run_id" in a:
            problems.append(f"approval {a['key']}: names no run id of its own (the seeder gives it its run's)")
    for c in story.get("change_requests", []):
        if c["state"] not in ("pending", "approved", "rejected"):
            problems.append(f"change request {c['key']}: unknown state {c['state']}")
        if c["maker"] == c["checker"]:
            problems.append(f"change request {c['key']}: maker and checker must differ")
        if next((u["role"] for u in users if u["key"] == c["checker"]), None) != "change-approver":
            problems.append(f"change request {c['key']}: the checker must be a change approver of the story")
    unique("change request key", [c["key"] for c in story.get("change_requests", [])])
    kinds = {c["kind"] for c in story.get("change_requests", [])}
    if kinds != set(CHANGE_KINDS):
        problems.append(f"change request kinds {sorted(kinds)} != {sorted(CHANGE_KINDS)}")
    for key in ("tools", "delegations", "peer_calls", "marketplace", "risk_context", "agent_runs", "mcp_servers"):
        unique(f"{key} key", [x.get("key", x.get("name")) for x in story.get(key, [])])
    for t in story.get("tools", []):
        if "mcp_definition" in t and not t.get("mcp_server_ref"):
            problems.append(f"tool {t['name']}: a pinned definition needs mcp_server_ref")
    for section, what in (("event_subscriptions", "event subscription"), ("connectors", "connector")):
        unique(f"{what} key", [x["key"] for x in story.get(section, [])])
        for x in story.get(section, []):
            if next((u["role"] for u in users if u["key"] == x["actor"]), None) != "admin":
                problems.append(f"{what} {x['key']}: an admin of the story creates it (entitlement.manage)")
    for x in story.get("event_subscriptions", []):
        where = f"event subscription {x['key']}"
        if not x.get("note", "").startswith("Demo only"):
            problems.append(f"{where}: seeded deliveries are not real ones, so it must say Demo only in its note")
        found = [d["id"] for d in x["deliveries"]]
        ids.extend(found)
        if found != sorted(set(found)):
            problems.append(f"{where}: delivery ids must rise in story order (the log is read by id)")
        for d in x["deliveries"]:
            if d["event_type"] not in x["event_types"]:
                problems.append(f"{where}: {d['event_type']} is not one of the subscription's event types")
            if d["state"] not in DELIVERY_OUTCOMES or not DELIVERY_OUTCOMES[d["state"]](d["last_status"], d["reason"]):
                problems.append(f"{where}: delivery {d['id']} has a state, status and reason the publisher never records together")
    archive = story.get("audit_archive")
    if archive is not None:
        # The archive job acts as a service principal of exactly one tenant, in the local environment
        if archive.get("tenant") != "acme" or archive.get("environment") != "local":
            problems.append("audit_archive: the job archives the acme tenant in environment local")
        if not isinstance(archive.get("principal"), str) or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", archive["principal"]):
            problems.append("audit_archive: the principal is not a canonical UUIDv7")
        elif archive["principal"] in {u["principal"] for u in users}:
            problems.append("audit_archive: the job is a service principal of its own, not one of the story's people")
    for m in story.get("marketplace", []):
        # A listing is either left pending (no SBOM, nobody approves it) or published with an SBOM, signed and
        # approved by a second person.
        signed = [field for field in ("sbom", "approver", "signing_key_id") if field in m]
        if not signed:
            continue
        where = f"marketplace listing {m['key']}"
        if len(signed) != 3:
            problems.append(f"{where}: sbom, approver and signing_key_id go together (an SBOM-less listing can never be approved)")
            continue
        if m["approver"] == m["actor"]:
            problems.append(f"{where}: the approver must be a second person, not the publisher")
        for field in ("actor", "approver"):
            if next((u["role"] for u in users if u["key"] == m[field]), None) not in LISTING_ROLES:
                problems.append(f"{where}: {field} {m[field]} needs agent.manage (one of {', '.join(LISTING_ROLES)})")
        if not isinstance(m["signing_key_id"], str) or LISTING_KEY_ID.fullmatch(m["signing_key_id"]) is None:
            problems.append(f"{where}: signing_key_id must match ^[a-z0-9][a-z0-9._-]{{0,63}}$")
        doc = m["sbom"]
        creators = doc.get("creationInfo", {}).get("creators") if isinstance(doc, dict) and isinstance(doc.get("creationInfo"), dict) else None
        if (not isinstance(doc, dict) or doc.get("spdxVersion") != "SPDX-2.3" or doc.get("dataLicense") != "CC0-1.0" or doc.get("SPDXID") != "SPDXRef-DOCUMENT"
                or not isinstance(doc.get("packages"), list) or not doc["packages"] or not isinstance(creators, list)
                or [c for c in creators if isinstance(c, str) and c.startswith("Tool: syft-")] != [SBOM_SYFT_CREATOR]):
            problems.append(f"{where}: the sbom must be SPDX 2.3 JSON (CC0-1.0, SPDXRef-DOCUMENT) with packages and exactly the creator {SBOM_SYFT_CREATOR!r}")
            continue
        if "DEMO ONLY" not in str(doc.get("comment", "")):
            problems.append(f"{where}: the sbom's comment must say DEMO ONLY (it is written by hand, not by a Syft scan)")
        try:
            size = len(listing_sbom(m))
        except (TypeError, ValueError):
            size = SBOM_MAX_BYTES + 1
        if size > SBOM_MAX_BYTES:
            problems.append(f"{where}: the sbom must be JSON of at most {SBOM_MAX_BYTES} bytes")
    for d in story.get("delegations", []):
        if "granted_days_ago" not in d:
            continue
        ago = d["granted_days_ago"]
        # Older than the advisor's widest window (31 days is its maximum; the default is 7), and still valid afterwards.
        if isinstance(ago, bool) or not isinstance(ago, int) or not BACKDATED_GRANT_DAYS[0] <= ago <= BACKDATED_GRANT_DAYS[1]:
            problems.append(f"delegation {d['key']}: granted_days_ago must be a whole number from {BACKDATED_GRANT_DAYS[0]} to {BACKDATED_GRANT_DAYS[1]}")
        elif d["days"] <= ago:
            problems.append(f"delegation {d['key']}: a grant made {ago} days ago for {d['days']} days has expired")
        if d.get("revoke"):
            problems.append(f"delegation {d['key']}: a backdated grant is not revoked by the seed")
        if "DEMO ONLY" not in d.get("note", ""):
            problems.append(f"delegation {d['key']}: a backdated grant must say DEMO ONLY in its note")
    ends = sorted(r["end"] for r in story.get("agent_runs", []) if "end" in r)
    for run in story.get("agent_runs", []):
        if "end" in run and (not run.get("attached") or run["end"] not in ("failed", "cancelled") or run.get("expect") != 201):
            problems.append(f"agent run {run['key']}: only an attached run that starts (201) is ended by the seed, as failed or cancelled")
    if story.get("agent_runs") and (ends != ["cancelled", "failed"] or not any(r.get("attached") and "end" not in r for r in story["agent_runs"])):
        problems.append("agent runs: one attached run ended failed, one ended cancelled and one left running are needed")
    for run in story.get("agent_runs", []):
        # No break-glass in the demo: the run-start route left with the qualification gate.
        if "break_glass" in run or run.get("expect") != 201:
            problems.append(f"agent run {run['key']}: every story run starts (201) through POST /v1/agents/{{id}}/runs, never a break-glass run")
    versions = {a["key"]: a["versions"] for a in story["agents"]}
    for run in story.get("agent_runs", []):
        if run["agent_version"] > versions[run["agent"]]:
            problems.append(f"{run['key']}: {run['agent']} has no version {run['agent_version']}")
    studio = story.get("policy_studio")
    if studio:
        roles_of = {u["key"]: u["role"] for u in users}
        # The SoD matrix: an admin or an operator proposes a policy_change, a change approver who is not the maker approves it.
        if roles_of.get(studio["maker"]) not in ("admin", "operator"):
            problems.append("policy studio: the maker must be an admin or an operator of the story")
        if roles_of.get(studio["checker"]) != "change-approver":
            problems.append("policy studio: the checker must be the story's change approver")
        if studio["maker"] == studio["checker"]:
            problems.append("policy studio: maker and checker must differ")
        registered = {t["name"] for t in story.get("tools", [])}
        rules = [r["capability"] for r in studio["overlay"].get("capabilities", [])]
        unique("policy overlay capability rule", rules)
        unique("policy overlay denied capability", studio["overlay"].get("deny_capabilities", []))
        for capability in rules + studio["overlay"].get("deny_capabilities", []):
            if capability not in registered:
                problems.append(f"policy studio: the overlay names {capability}, which is not a tool of the story")
        unique("policy test case name", [c["name"] for c in studio["test_cases"]])
        for c in studio["test_cases"]:
            if not POLICY_CASE_NAME.fullmatch(c["name"]):
                problems.append(f"policy test case {c['name']!r}: 1 to 80 letters, digits, spaces and ._,:/()+-")
            if c["agent"] not in {a["key"] for a in story["agents"]}:
                problems.append(f"policy test case {c['name']!r} names unknown agent {c['agent']}")
            if c["expected_outcome"] not in POLICY_OUTCOMES or c["risk_level"] not in POLICY_RISK_LEVELS or not 0 <= c["risk_score"] <= 100:
                problems.append(f"policy test case {c['name']!r}: unknown outcome, risk level or risk score")
    prompts = story.get("agent_prompts", [])
    unique("agent prompt key", [p["key"] for p in prompts])
    unique("agent prompt ref", [(p["tenant"], p["ref"]) for p in prompts])
    for p in prompts:
        if p["tenant"] not in tenants:
            problems.append(f"agent prompt {p['key']} names unknown tenant {p['tenant']}")
        # A tenant-relative object key under demo/agent/ (the model gateway's prompt_ref, at most 512
        # characters), and a prompt the gateway accepts: not empty, at most 1 MiB.
        if not AGENT_PROMPT_REF.fullmatch(p["ref"]) or len(p["ref"]) > 512:
            problems.append(f"agent prompt {p['key']}: ref must be demo/agent/<name> in lower-case letters, digits, dot and hyphen")
        if not 0 < len(p["text"].encode("utf-8")) <= 1 << 20:
            problems.append(f"agent prompt {p['key']}: the text must hold 1 byte to 1 MiB")
    return problems


# ----------------------------------------------------------------------------------------------
# Skip/upsert decision (pure, unit-tested)

def decide(recorded, found):
    """recorded: the ledger's result for this step (or None); found: what the lookup returned (or None).
    skip   -> both agree the entity exists: do nothing
    adopt  -> it exists but the ledger lacks it (a crash after create, or made by hand): record it
    create -> nothing exists: create it (with a stable Idempotency-Key, so a retry replays)"""
    if found is not None:
        return "skip" if recorded is not None else "adopt"
    return "create"


# ----------------------------------------------------------------------------------------------
# Ledger: the seeder-owned marker and step results

class SqlLedger:
    def __init__(self, sql):
        self.sql = sql
        self.cache = None

    def ensure(self):
        self.sql.run(f"""CREATE SCHEMA IF NOT EXISTS {SCHEMA};
CREATE TABLE IF NOT EXISTS {SCHEMA}.state (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now(), summary jsonb NOT NULL DEFAULT '{{}}');
CREATE TABLE IF NOT EXISTS {SCHEMA}.steps (step text PRIMARY KEY, result jsonb NOT NULL, done_at timestamptz NOT NULL DEFAULT now());""")

    def marker(self, version):
        rows = self.sql.run(f"SELECT to_regclass('{SCHEMA}.state') IS NOT NULL;")
        if not rows or rows[0][0] != "t":
            return None
        rows = self.sql.run(f"SELECT applied_at FROM {SCHEMA}.state WHERE version = {sql_literal(version)};")
        return rows[0][0] if rows else None

    def set_marker(self, version, summary):
        self.sql.run(f"INSERT INTO {SCHEMA}.state (version, summary) VALUES ({sql_literal(version)}, {sql_literal(summary)}::jsonb) "
                     f"ON CONFLICT (version) DO UPDATE SET applied_at = now(), summary = EXCLUDED.summary;")

    def _load(self):
        if self.cache is None:
            self.cache = {row[0]: json.loads(row[1]) for row in self.sql.run(f"SELECT step, result::text FROM {SCHEMA}.steps;")}
        return self.cache

    def get(self, step):
        return self._load().get(step)

    def put(self, step, result):
        self._load()[step] = result
        self.sql.run(f"INSERT INTO {SCHEMA}.steps (step, result) VALUES ({sql_literal(step)}, {sql_literal(result)}::jsonb) "
                     f"ON CONFLICT (step) DO UPDATE SET result = EXCLUDED.result, done_at = now();")


class MemoryLedger:
    def __init__(self):
        self.steps, self.markers = {}, {}

    def ensure(self):
        pass

    def marker(self, version):
        return self.markers.get(version)

    def set_marker(self, version, summary):
        self.markers[version] = "now"

    def get(self, step):
        return self.steps.get(step)

    def put(self, step, result):
        assert isinstance(result, (dict, list)), f"ledger {step}: the jsonb column takes an object or a list, not {type(result).__name__}"
        self.steps[step] = result


# ----------------------------------------------------------------------------------------------
# The seeder

OIDC_ISSUER = "http://oidc.localhost:18090/local"  # deploy/local/docker-compose.yml CONTROL_API_OIDC_ISSUER default
# The default (first) login-page button, Avery Stone. Every button of deploy/local/oidc-mock/login.html posts
# username = the user's principal id, which the mock signs as the ID token "sub".
OIDC_SUBJECT = "018f6b2a-7c3e-7a11-9b4d-9e0f1a2b3c4e"


def oidc_issuer(root=ROOT, environ=None):
    """The issuer control-api is configured with: scripts/local_compose.py public_urls resolves it from
    DEMO_OIDC_PUBLIC_URL (environment, else deploy/local/.env.demo, else OIDC_ISSUER), exactly as it
    passes it to Compose. A different issuer string would hash to different principal keys."""
    spec = importlib.util.spec_from_file_location("local_compose", Path(root) / "scripts/local_compose.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    try:
        return module.public_urls(root, environ)[0]["CONTROL_API_OIDC_ISSUER"]
    except ValueError as err:
        raise RuntimeError(str(err)) from err


def session_principal_key(issuer=OIDC_ISSUER, subject=OIDC_SUBJECT):
    """The Valkey key internal/shared/identity (service.principalID, ValkeyStore namespace "session:") keeps
    the principal id of one OIDC subject under."""
    return "session:opaque:principal:" + hashlib.sha256((issuer + "\x00" + subject).encode()).hexdigest()


class Seeder:
    def __init__(self, story, api, s3, ledger, sql, log=print, valkey=None, sleep=time.sleep,
                 issuer=OIDC_ISSUER, policy_wait=POLICY_PUBLISH_WAIT, sign_listing=None):
        self.story, self.api, self.s3, self.ledger, self.sql, self.log = story, api, s3, ledger, sql, log
        self.valkey, self.issuer, self.policy_wait = valkey, issuer, policy_wait
        self.sign_listing = sign_listing or sign_listing_statement
        # What the stack can do, probed once per pass: None unknown, True the product path, False the SQL fallback.
        self.live = {"approvals": None}
        self.sleep = sleep
        self.users = {u["key"]: u for u in story["users"]}
        nw_user = story.get("northwind", {}).get("user")
        if nw_user:  # Northwind's operator: his sign-in button is generated once the server has minted the tenant id
            self.users[nw_user["key"]] = nw_user
        self.left_out = []
        self.tenant_ids = {t["key"]: t["id"] for t in story["tenants"] if "id" in t}
        self.stats = {"created": 0, "skipped": 0, "adopted": 0}
        self.ids = {}

    # identity ------------------------------------------------------------------------------------
    def who(self, user, tenant="acme"):
        u = self.users[user]
        return {"tenant": self.tenant_ids[tenant], "principal": u["principal"], "role": u["role"]}

    def note(self, outcome, what):
        self.stats[{"skip": "skipped", "adopt": "adopted", "create": "created"}[outcome]] += 1
        self.log(f"  {outcome:6s} {what}")

    def ensure(self, step, find, create, what):
        """The single skip/upsert decision point for API-created entities."""
        recorded = self.ledger.get(step)
        found = find()
        outcome = decide(recorded, found)
        if outcome == "create":
            found = create()
        if outcome != "skip":
            self.ledger.put(step, found)
        self.note(outcome, what)
        return found

    def once(self, step, action, what):
        """For non-replayable actions (kills, runs, proposals, co-approvals): run once, ever."""
        recorded = self.ledger.get(step)
        if recorded is not None:
            self.note("skip", what)
            return recorded
        result = action()
        self.ledger.put(step, result)
        self.note("create", what)
        return result

    # objects -------------------------------------------------------------------------------------
    def put_object(self, tenant_id, relative, body):
        key = f"tenants/{tenant_id}/{relative}"
        if self.s3.head(key) != len(body):
            self.s3.put(key, body)
            return 1
        return 0

    def ensure_objects(self):
        """Approval invocations and the demo agent's prompt objects into MinIO (no volume)."""
        uploaded = 0
        for step, result in sorted(self._ledger_items("approval.")):
            uploaded += self.put_object(result["tenant"], result["args_relative"], result["invocation"].encode())
        # The prompt objects the demo agent's summariser names (the model gateway reads a
        # prompt only from the tenant's object store; there is no upload route).
        for p in self.story.get("agent_prompts", []):
            tenant = self.tenant_id(p["tenant"])
            if tenant is not None:
                uploaded += self.put_object(tenant, p["ref"], p["text"].encode("utf-8"))
        self.log(f"  objects: {uploaded} uploaded, the rest already present")
        return uploaded

    def pin_ui_principals(self):
        """Each story user's login-page subject (its principal id) keeps that principal id (see FALLBACKS).
        One key per user, and one button per user; Noah too, whose button is generated after seeding. A sign-in
        before the pin recorded another id in login_principals, which wins over the key: such a row is removed."""
        if self.valkey is None:
            return []
        pinned = []
        nw = self.story.get("northwind", {}).get("user")
        users = [*self.story["users"], *([nw] if nw else [])]
        if self.sql is not None:
            pairs = [(self.tenant_id(t), u["principal"]) for u in users for t in u.get("tenants", ["northwind"])]
            rows = ", ".join(f"({sql_literal(tenant)}::uuid, {sql_literal(subject)})" for tenant, subject in pairs if tenant)
            if rows:
                self.sql.run(f"DELETE FROM login_principals WHERE issuer = {sql_literal(self.issuer)} "
                             f"AND (tenant_id, subject) IN ({rows}) AND principal_id::text <> subject;")
        for u in users:
            key = session_principal_key(self.issuer, u["principal"])
            if self.valkey.cli("GET", key) == u["principal"]:
                continue
            self.valkey.cli("SET", key, u["principal"], "EX", str(365 * 24 * 3600))
            pinned.append(u["name"])
        total = len(users)
        if pinned:
            self.log(f"  UI login principals pinned for {', '.join(pinned)} ({total - len(pinned)} of {total} already pinned; "
                     f"log out and in again if a UI session was open; issuer {self.issuer})")
        else:
            self.log(f"  UI login principals already pinned for all {total} users (issuer {self.issuer})")
        return pinned

    def restore(self):
        """Ephemeral state lost on `down` (MinIO and Valkey have no volume)."""
        self.ensure_objects()
        self.pin_ui_principals()

    def _ledger_items(self, prefix):
        steps = getattr(self.ledger, "steps", None)
        if steps is None:
            steps = self.ledger._load()
        return [(k, v) for k, v in steps.items() if k.startswith(prefix)]

    def tenant_id(self, key):
        if key not in self.tenant_ids:
            rec = self.ledger.get(f"tenant.{key}")
            if rec:
                self.tenant_ids[key] = rec["id"]
        return self.tenant_ids.get(key)

    def seed_principals(self):
        """SQL fallback, DEMO ONLY (see FALLBACKS): a `principals` user row per story user, so the governance pickers
        (GET /v1/principals) list the seeded personas."""
        if self.sql is None:
            return
        self.log("principals")
        # GET /auth/session reports the tenant's organization name, so the seeded (seed_dev.sh) tenant's
        # organization carries the story's display name; seed_dev.sh creates it as "Demo Organization".
        for t in self.story["tenants"]:
            if "id" in t:
                name = sql_literal(t["display_name"])
                self.sql.run(f"UPDATE organizations o SET name = {name} FROM tenants t "
                             f"WHERE t.organization_id = o.id AND t.id = {sql_literal(t['id'])} AND o.name <> {name};")
        nw = self.story.get("northwind", {}).get("user")
        for u in [*self.story["users"], *([nw] if nw else [])]:
            tenant = self.tenant_id(u["tenants"][0])
            if tenant is None:
                raise RuntimeError(f"principal row for {u['name']}: tenant {u['tenants'][0]} has no id yet (seed_tenants must run first)")
            if self.sql.run(f"SELECT 1 FROM principals WHERE id = {sql_literal(u['principal'])};"):
                self.note("skip", f"principal row for {u['name']}")
                continue
            user_name = u["name"].lower().replace(" ", ".")
            self.sql.run(f"""INSERT INTO principals (id, tenant_id, external_id, kind, user_name, display_name, active)
VALUES ({sql_literal(u['principal'])}, {sql_literal(tenant)}, {sql_literal(u['principal'])}, 'user', {sql_literal(user_name)}, {sql_literal(u['name'])}, true)
ON CONFLICT DO NOTHING;""")
            self.note("create", f"principal row for {u['name']}")

    # tenants -------------------------------------------------------------------------------------
    def seed_tenants(self):
        self.log("tenants")
        for t in self.story["tenants"]:
            if "id" in t:
                self.note("skip", f"tenant {t['display_name']} ({t['id']}, slug {t['slug']}, from seed_dev.sh)")
                continue
            body = {"slug": t["slug"], "organization_name": t["organization_name"]}
            created = self.ensure(
                f"tenant.{t['key']}", lambda: self.ledger.get(f"tenant.{t['key']}"),
                lambda: self.api.request(self.who("avery"), "POST", "/api/v1/tenants", body,
                                         headers={"Idempotency-Key": f"demo-seed.tenant.{t['key']}"})[1],
                f"tenant {t['display_name']}")
            self.tenant_ids[t["key"]] = created["id"]

    def api_unavailable(self, capability, err, why):
        """A 503 from the probed route switches `capability` to its SQL fallback for this pass."""
        if not isinstance(err, ApiError) or err.status != 503:
            raise err
        self.live[capability] = False
        self.log(f"  {why} answered 503: SQL fallback for this pass (see `seed.py fallbacks`)")

    # agents, dataplanes --------------------------------------------------------------------------
    def seed_agents(self):
        self.log("agents")
        taylor = self.who("taylor")
        for a in self.story["agents"]:
            body = {"name": a["name"], "origin": a["origin"], "attachment_mode": a["attachment_mode"], "control_mode": a["control_mode"],
                    "observation_traces": a["observation_traces"], "sponsor_principal_id": self.users[a["sponsor"]]["principal"]}

            def find():
                items = self.api.request(taylor, "GET", "/v1/agents")[1]["items"]
                return next((x for x in items if x["name"] == a["name"]), None)

            got = self.ensure(f"agent.{a['key']}", find,
                              lambda: self.api.request(taylor, "POST", "/v1/agents", body, headers={"Idempotency-Key": "demo-seed.agent." + a["key"]})[1],
                              f"agent {a['name']}")
            self.ids[f"agent.{a['key']}"] = got["id"]
            versions = self.api.request(taylor, "GET", f"/v1/agents/{got['id']}/versions")[1]["items"]
            for ordinal in range(1, a["versions"] + 1):
                have = next((v for v in versions if v["ordinal"] == ordinal), None)
                if have is None:
                    digest = lambda kind: "sha256:" + hashlib.sha256(f"{a['key']}/{ordinal}/{kind}".encode()).hexdigest()
                    have = self.api.request(taylor, "POST", f"/v1/agents/{got['id']}/versions",
                                            {"artifact_digest": digest("artifact"), "config_digest": digest("config"),
                                             "model_digest": digest("model"), "prompt_digest": digest("prompt"),
                                             "tool_digest": digest("tool"), "policy_digest": digest("policy")},
                                            headers={"Idempotency-Key": f"demo-seed.agent.{a['key']}.v{ordinal}"})[1]
                    versions.append(have)
                    self.note("create", f"agent {a['name']} version {ordinal}")
                else:
                    self.note("skip", f"agent {a['name']} version {ordinal}")
                self.ids[f"agent_version.{a['key']}.{ordinal}"] = have["id"]

    def seed_dataplanes(self):
        self.log("hybrid runtimes")
        for p in self.story["dataplanes"]:
            me = self.who("avery", p["tenant"])

            def find():
                items = self.api.request(me, "GET", "/v1/hybrid/dataplanes")[1]["items"]
                return next((x for x in items if x["dataplane_id"] == p["dataplane_id"]), None)

            got = self.ensure(f"dataplane.{p['dataplane_id']}", find,
                              lambda: self.api.request(me, "POST", "/v1/hybrid/dataplanes",
                                                       {"dataplane_id": p["dataplane_id"], "display_name": p["display_name"]},
                                                       headers={"Idempotency-Key": "demo-seed.dataplane." + p["dataplane_id"]})[1],
                              f"hybrid runtime {p['display_name']}")
            if p.get("retire"):
                current = self.api.request(me, "GET", "/v1/hybrid/dataplanes")[1]["items"]
                state = next((x["state"] for x in current if x["dataplane_id"] == p["dataplane_id"]), got.get("state"))
                if state == "retired":
                    self.note("skip", f"hybrid runtime {p['dataplane_id']} retired")
                else:
                    self.api.request(me, "POST", f"/v1/hybrid/dataplanes/{p['dataplane_id']}/retire",
                                     headers={"Idempotency-Key": "demo-seed.dataplane.retire." + p["dataplane_id"]})
                    self.note("create", f"hybrid runtime {p['dataplane_id']} retired")

    # approvals -----------------------------------------------------------------------------------
    def seed_approvals(self):
        self.log("approvals")
        for a in self.story["approvals"]:
            self.seed_approval(a)

    def approval_run(self, a):
        """The agent run an approval is filed for. The create path refuses a run id with no row, so a story approval names
        a run the seed started (a["run"], an agent_runs key, read from the ledger) and never a literal id."""
        run = self.ledger.get(f"agent_run.{a['run']}") or {}
        body = run.get("body")
        if run.get("status") == 201 and isinstance(body, dict) and body.get("id"):
            return body["id"]
        raise FlowSkipped(f"agent run {a['run']} was not started (flow 'agent runs'), so approval {a['key']} has no run to name")

    def seed_approval(self, a):
        """One story approval, filed by its requester for the agent run it names (the id of a run the seed started).
        Skipped when it exists."""
        tenant = self.tenant_id(a["tenant"])
        requester = self.users[a["requester"]]["principal"]
        a = dict(a, agent_run_id=self.approval_run(a))
        if self.sql.run(f"SELECT 1 FROM hitl_approval_requests WHERE id = {sql_literal(a['id'])} "
                        f"OR (tenant_id = {sql_literal(tenant)} AND idempotency_key = {sql_literal('demo-seed.' + a['key'])});"):
            self.note("skip", f"approval {a['capability']} ({a['state']})")
            if self.ledger.get(f"approval.{a['key']}") is None:
                raise RuntimeError(f"approval {a['key']} exists but the ledger lost its invocation; run --clean --yes")
            self.co_approvals(a)
            return
        envelope = {"version": "1", "action_id": derived_id("action", a["key"]), "tenant_id": tenant,
                    "principal": {"id": requester, "type": "PRINCIPAL_TYPE_V1_USER"}, "purpose": a.get("purpose", "support.agent"),
                    "capability": a["capability"], "resource": {"type": a["resource_type"], "id": a["resource_id"]},
                    "environment": a["environment"], "classification": ["internal"],
                    "labels": {"agent_run_id": a["agent_run_id"], "team": a.get("team", "support")},
                    "risk": {"level": "RISK_LEVEL_V1_HIGH", "score": a["risk_score"]},
                    "policy": {"bundle_id": "platform-authz", "version": "platform-authz-v1",
                               "digest": "sha256:" + hashlib.sha256(b"demo-seed/policy").hexdigest()},
                    "trace": {"trace_id": hashlib.sha256(a["key"].encode()).hexdigest()[:32], "span_id": hashlib.sha256(a["key"].encode()).hexdigest()[32:48]},
                    "occurred_at": "2026-10-07T09:30:00Z", "idempotency_key": "demo-seed." + a["key"]}
        breakdown = [{"factor": "base_risk", "points": 12}, {"factor": "environment", "points": 15},
                     {"factor": "reversibility", "points": 25}, {"factor": "labels", "points": a["risk_score"] - 52}]
        if self.live["approvals"] is not False and self.create_approval(a, tenant, envelope, breakdown):
            self.co_approvals(a)
            return
        invocation = json.dumps({"envelope": envelope, "tool_version": 1, "arguments": a["arguments"]}, separators=(",", ":"), sort_keys=True)
        relative = f"hitl/approvals/{a['id']}/invocation.json"
        self.put_object(tenant, relative, invocation.encode())
        decided = a["state"] != "pending"
        decider = self.users[a["decider"]]["principal"] if decided else None
        self.sql.run(f"""INSERT INTO hitl_approval_requests (id, tenant_id, agent_run_id, capability, tool_version, resource_type, resource_id,
environment, args_ref, args_sha256, risk_score, risk_breakdown, state, requester_principal_id, decider_principal_id, created_at, expires_at,
decided_at, idempotency_key, request_sha256, run_bound) VALUES ({sql_literal(a['id'])}, {sql_literal(tenant)}, {sql_literal(a['agent_run_id'])},
{sql_literal(a['capability'])}, 1, {sql_literal(a['resource_type'])}, {sql_literal(a['resource_id'])}, {sql_literal(a['environment'])},
{sql_literal(f'tenants/{tenant}/{relative}')}, {sql_literal(hashlib.sha256(json.dumps(a['arguments'], sort_keys=True, separators=(',', ':')).encode()).hexdigest())},
{a['risk_score']}, {sql_literal(breakdown)}::jsonb, {sql_literal(a['state'])}, {sql_literal(requester)}, {sql_literal(decider)},
now() - interval '2 hours', now() + interval '30 days', {'now() - interval ' + chr(39) + '1 hour' + chr(39) if decided else 'NULL'},
{sql_literal('demo-seed.' + a['key'])}, {sql_literal(hashlib.sha256(invocation.encode()).hexdigest())}, true) ON CONFLICT (id) DO NOTHING;""")
        self.ledger.put(f"approval.{a['key']}", {"tenant": tenant, "args_relative": relative, "invocation": invocation})
        self.note("create", f"approval {a['capability']} ({a['state']}, SQL fallback)")

    def co_approvals(self, a):
        """POST /v1/approvals/{id}/co-approve for each co-approver the story names (a high-consequence call needs two
        distinct approvers, neither the requester nor the agent owner). Only for an approval created through the API."""
        for user in a.get("co_approvers", []):
            rec = self.ledger.get(f"approval.{a['key']}") or {}
            if rec.get("via") != "api":
                self.log(f"  co-approval of {a['capability']} by {self.users[user]['name']} skipped: the approval was written by the SQL fallback")
                continue
            self.once(f"coapproval.{a['key']}.{user}", lambda: self.api.request(
                self.who(user, a["tenant"]), "POST", f"/v1/approvals/{rec['id']}/co-approve",
                headers={"Idempotency-Key": f"demo-seed.coapprove.{a['key']}.{user}"})[1],
                f"approval {a['capability']}: co-approved by {self.users[user]['name']}")

    def create_approval(self, a, tenant, envelope, breakdown):
        """POST /v1/approvals as the requester (starts the HITL wait), then deny it as the decider when the
        story says so. False on a 503 (the SQL fallback runs instead, see FALLBACKS)."""
        requester = self.who(a["requester"], a["tenant"])
        body = {"invocation": {"envelope": envelope, "tool_version": 1, "arguments": a["arguments"]},
                "risk_score": a["risk_score"], "risk_breakdown": breakdown}
        try:
            created = self.api.request(requester, "POST", "/v1/approvals", body, headers={"Idempotency-Key": "demo-seed." + a["key"]})[1]
        except ApiError as err:
            self.api_unavailable("approvals", err, "POST /v1/approvals")
            return False
        self.live["approvals"] = True
        if a["state"] == "denied" and created["state"] == "pending":
            created = self.api.request(self.who(a["decider"], a["tenant"]), "POST", f"/v1/approvals/{created['id']}/deny",
                                       headers={"Idempotency-Key": "demo-seed.deny." + a["key"]})[1]
        if a["state"] == "approved" and created["state"] == "pending":
            # The decision is recorded and signals the wait; with no Tool Gateway in compose the resume ends
            # failed and the token is revoked (shown honestly).
            created = self.api.request(self.who(a["decider"], a["tenant"]), "POST", f"/v1/approvals/{created['id']}/approve",
                                       headers={"Idempotency-Key": "demo-seed.approve." + a["key"]})[1]
        # The product's invocation object, byte for byte (Go json.Marshal of a map: keys sorted, the
        # envelope and arguments as sent), ledgered for restore; its size is checked against MinIO.
        invocation = ('{"arguments":' + json.dumps(a["arguments"], separators=(",", ":")) + ',"envelope":'
                      + json.dumps(envelope, separators=(",", ":")) + ',"tool_version":1}')
        relative = f"hitl/approvals/{created['id']}/invocation.json"
        stored = self.s3.head(f"tenants/{tenant}/{relative}")
        if stored is not None and stored != len(invocation.encode()):
            raise RuntimeError(f"approval {a['key']}: rebuilt invocation differs from the stored object ({stored} bytes)")
        self.ledger.put(f"approval.{a['key']}", {"tenant": tenant, "args_relative": relative, "invocation": invocation,
                                                 "id": created["id"], "via": "api"})
        self.note("create", f"approval {a['capability']} ({created['state']}, through the API)")
        return True

    # persona flows -------------------------------------------------------------------------------
    def flow(self, name, run):
        """Run one persona flow. An API refusal leaves that flow out (logged with the status and body, listed in the
        pass summary) instead of failing the whole seed; the next forced pass tries again."""
        self.log(name)
        try:
            run()
        except (ApiError, FlowSkipped) as err:
            self.left_out.append(name)
            self.log(f"  LEFT OUT {name}: {err}")

    CHANGE_VOLATILE = ("expires_at",)  # fields a re-run recomputes: not part of "the same request"

    def resolve(self, value):
        """A change-request payload value: a literal, an @-reference to something seeded earlier in the pass, or a map of
        them (a trusted issuer's subjects)."""
        if isinstance(value, dict):
            return {k: self.resolve(v) for k, v in value.items()}
        if not isinstance(value, str) or not value.startswith("@"):
            return value
        if value.startswith("@in_days:"):
            return in_days(int(value[len("@in_days:"):]))
        if value == "@tool_gw_audience":  # the audience reserved to the tenant (docs/operator/trusted-issuers.md)
            return "tool-gw:" + self.tenant_ids["acme"]
        kind, _, rest = value[1:].partition(".")
        if kind in ("agent", "agent_version") and f"{kind}.{rest}" in self.ids:
            return self.ids[f"{kind}.{rest}"]
        if kind == "kill":
            rec = self.ledger.get(f"kill.{rest}.engage")
            if rec:
                return rec["id"]
            raise FlowSkipped(f"{value}: that kill was not engaged")
        raise FlowSkipped(f"unresolved reference {value}")

    def seed_change_requests(self):
        """Maker-checker change requests, one or more of every kind, with valid SoD role pairs and every state: a pending
        one stays pending (some wait on a security lead), the others are approved or rejected by their checker. An approved
        tool_classification or trusted_issuer waits for worker-temporal to record it."""
        for c in self.story["change_requests"]:
            maker, checker = self.who(c["maker"]), self.who(c["checker"])
            payload = {k: self.resolve(v) for k, v in c["payload"].items()}
            subject = change_subject(c["kind"], payload)

            def find():
                items = self.api.request(maker, "GET", f"/v1/change-requests?kind={c['kind']}")[1]["items"]
                same = [x for x in items if x["subject"] == subject and all(
                    x["payload"].get(k) == v for k, v in payload.items() if k not in self.CHANGE_VOLATILE)]
                if c["kind"] == "trusted_issuer":  # the list is oldest first: a request filed after a failed one replaces it
                    same.sort(key=lambda x: x.get("execution_state") == "failed")
                return next(iter(same), None)

            if c["kind"] == "tool_classification" and find() is None and not self.classification_open(maker, payload):
                self.note("skip", f"change request {c['key']}: tool {payload['tool_name']} version {payload['tool_version']} is not pending classification")
                continue
            got = self.ensure(f"change.{c['key']}", find,
                              lambda: self.api.request(maker, "POST", "/v1/change-requests", {"kind": c["kind"], "payload": payload},
                                                       headers={"Idempotency-Key": f"demo-seed.change.{c['key']}"})[1],
                              f"change request {c['kind']} {subject} (made by {self.users[c['maker']]['name']}, {c['state']})")
            if c["state"] == "pending":
                continue
            verb = "approve" if c["state"] == "approved" else "reject"
            current = self.api.request(checker, "GET", f"/v1/change-requests/{got['id']}")[1]
            if current["state"] != "pending":
                if c["kind"] == "tool_classification" and current["state"] == "approved":
                    self.wait_classified(checker, got["id"], maker, payload)
                if c["kind"] == "trusted_issuer" and current["state"] == "approved":
                    self.wait_issuer(checker, got["id"], payload)
                self.note("skip", f"change request {c['key']} already {current['state']}")
                continue
            self.api.request(checker, "POST", f"/v1/change-requests/{got['id']}/{verb}", headers={"Idempotency-Key": f"demo-seed.change.{c['key']}.{verb}"})
            if c["kind"] == "tool_classification" and verb == "approve":
                self.wait_classified(checker, got["id"], maker, payload)
            if c["kind"] == "trusted_issuer" and verb == "approve":
                self.wait_issuer(checker, got["id"], payload)
            self.note("create", f"change request {c['key']} {c['state']} by {self.users[c['checker']]['name']}")
        listed = self.api.request(self.who("jordan"), "GET", "/v1/change-requests")[1]["items"]
        by = {}
        for x in listed:
            by.setdefault(x["kind"], []).append(f"{x['state']}/{x.get('execution_state', '?')}")
        self.log("  change requests by kind (state/execution): " + "; ".join(f"{k} {', '.join(v)}" for k, v in sorted(by.items())))

    def classification_open(self, who, payload):
        """Whether the tool version a tool_classification change names still waits for its classification. A
        stack whose versions predate governance 0034 (legacy), or one already approved, files nothing."""
        version = self.api.request(who, "GET", f"/v1/tools/{payload['tool_name']}/versions/{payload['tool_version']}")[1]
        return version.get("classification") == "pending_classification"

    def wait_classified(self, checker, change_id, maker, payload):
        """Wait until worker-temporal executed the approved tool_classification change. A failed execution while the
        version is still pending classification leaves the flow out with the recovery (docs/operator/tool-classification.md)."""
        def classified():
            current = self.api.request(checker, "GET", f"/v1/change-requests/{change_id}")[1]
            if current.get("execution_state") == "failed":
                if self.classification_open(maker, payload):
                    raise FlowSkipped(f"worker-temporal could not record the tool classification {change_id} and tool {payload['tool_name']} "
                                      f"version {payload['tool_version']} is still pending: file a new tool_classification request and approve it "
                                      "(docs/operator/tool-classification.md)")
                return True
            return current.get("execution_state") == "executed"

        self.wait_until(self.policy_wait, classified, f"the execution of the approved tool classification {change_id} by worker-temporal (is it running?)")

    def wait_issuer(self, checker, change_id, payload):
        """Wait until worker-temporal wrote the registration of an approved trusted_issuer change. A change it could not
        apply is recorded failed and never retried."""
        def registered():
            state = self.api.request(checker, "GET", f"/v1/change-requests/{change_id}")[1].get("execution_state")
            if state == "failed":
                raise FlowSkipped(f"worker-temporal could not record the trusted issuer {payload['name']} ({change_id}): file a new trusted_issuer "
                                  "request and approve it (docs/operator/trusted-issuers.md)")
            return state == "executed"

        self.wait_until(self.policy_wait, registered, f"the execution of the approved trusted issuer {change_id} by worker-temporal (is it running?)")

    # policy studio ---------------------------------------------------------------------------------
    def policy_case(self, studio, c):
        """One test case as the studio stores it: the policy input the Tool Gateway builds for such a call (the
        authorization subset of the envelope) and what the tenant expects the policy to answer."""
        agent = self.ids.get(f"agent.{c['agent']}")
        if agent is None:
            raise FlowSkipped(f"policy test case {c['name']!r}: the agent {c['agent']} was not seeded")
        case = {"name": c["name"],
                "input": {"principal": {"id": agent, "type": "PRINCIPAL_TYPE_V1_AGENT"}, "purpose": studio["purpose"], "capability": c["capability"],
                          "resource": {"type": "tool", "id": derived_id("policy-case", c["name"])}, "environment": studio["environment"],
                          "classification": list(studio["classification"]), "risk": {"level": c["risk_level"], "score": c["risk_score"]}},
                "expected_outcome": c["expected_outcome"]}
        if c.get("expected_reason"):
            case["expected_reason"] = c["expected_reason"]
        return case

    def policy_current(self, who, expect_overlay=None):
        """The tenant's policy version in force as the seeder records it, or None while the platform default applies. A
        version control-api cannot verify (or, right after the seed's own publish, another overlay) leaves the flow out."""
        current = self.api.request(who, "GET", "/v1/policy/versions/current")[1]
        if current.get("source") != "tenant":
            return None
        v = current["version"]
        if v.get("signature_status") != "verified":
            raise FlowSkipped(f"policy version {v.get('version')} reads signature_status {v.get('signature_status')}, not verified: control-api's "
                              "CONTROL_API_POLICY_PUBLIC_KEY_FILE must hold the public half of the key worker-temporal signs with")
        if expect_overlay is not None and v.get("overlay") != expect_overlay:
            raise FlowSkipped(f"policy version {v.get('version')} does not hold the overlay the seed proposed")
        return {"version": v["version"], "template_id": v["template_id"], "content_digest": v["content_digest"], "signing_key_id": v["signing_key_id"],
                "signature_status": v["signature_status"], "draft_id": v.get("draft_id"), "change_request_id": v.get("change_request_id"),
                "published_by": v.get("published_by"), "approved_by": v.get("approved_by")}

    def seed_policy_studio(self):
        """The Policy Studio's first signed version, made by two people: the maker creates a draft from the tool-access
        template, saves the overlay equivalent to the local demo policy with four test cases, runs the tests on the server and
        proposes; the change approver approves the change request; worker-temporal publishes and signs version 1. Once the tenant has a
        version in force (this one, or a later one made by hand) a pass reads it and writes nothing."""
        studio = self.story["policy_studio"]
        maker, checker = self.who(studio["maker"]), self.who(studio["checker"])
        people = f"made by {self.users[studio['maker']]['name']}, approved by {self.users[studio['checker']]['name']}"
        got = self.ensure("policy.version", lambda: self.policy_current(maker), lambda: self.publish_policy(studio, maker, checker),
                          f"signed policy version from template {studio['template']} ({people})")
        self.log(f"    -> policy version {got['version']} in force, signature {got['signature_status']}, signing key {got['signing_key_id'][:12]}")

    def publish_policy(self, studio, maker, checker, step="policy"):
        """Take the seed's draft from wherever an earlier pass left it (absent, draft, proposed, published) to a published
        version. Every write depends on the draft's state as the server reports it, and its Idempotency-Key names the draft
        revision it was made at, so a retry replays and a later attempt (after a refused publish) is a new request. `step`
        names the ledger step (`<step>.draft`) and prefixes every Idempotency-Key (`demo-seed.<step>.`), so another flow
        (the injection version) has a draft of its own."""
        overlay = studio["overlay"]
        cases = [self.policy_case(studio, c) for c in studio["test_cases"]]
        maker_name, checker_name = self.users[studio["maker"]]["name"], self.users[studio["checker"]]["name"]
        recorded = self.ledger.get(f"{step}.draft")

        def find():
            if recorded:
                st, d = self.api.request(maker, "GET", f"/v1/policy/drafts/{recorded['id']}", expect=(200, 404))
                return {"id": d["id"]} if st == 200 else None
            items = self.api.request(maker, "GET", "/v1/policy/drafts")[1]["items"]
            mine = next((d for d in items if d["state"] != "published" and d["template_id"] == studio["template"]
                         and d.get("created_by") == maker["principal"] and d.get("overlay") == overlay), None)
            return {"id": mine["id"]} if mine else None

        def create():
            # A draft the ledger names but the server no longer has was deleted by hand: a new request, not a replay.
            key = f"demo-seed.{step}.draft" + (f".replaces.{recorded['id']}" if recorded else "")
            d = self.api.request(maker, "POST", "/v1/policy/drafts", {"source": "template", "template_id": studio["template"]},
                                 headers={"Idempotency-Key": key})[1]
            return {"id": d["id"]}

        ref = self.ensure(f"{step}.draft", find, create, f"policy draft from template {studio['template']} (by {maker_name})")
        path = f"/v1/policy/drafts/{ref['id']}"
        draft = self.api.request(maker, "GET", path)[1]

        def write(action, body=None):
            return self.api.request(maker, "PUT" if action == "save" else "POST", path if action == "save" else f"{path}/{action}", body,
                                    headers={"Idempotency-Key": f"demo-seed.{step}.{action}.r{draft['revision']}"})[1]

        if draft["state"] == "draft":
            if draft.get("publish_failure"):
                self.log(f"    an earlier publish of this draft was refused ({draft['publish_failure']}); proposing it again")
            if draft.get("overlay") != overlay or draft.get("test_cases") != cases:
                draft = write("save", {"revision": draft["revision"], "overlay": overlay, "test_cases": cases})
                self.note("create", f"policy draft saved: {len(overlay.get('capabilities', []))} capability rules, "
                                    f"{len(overlay.get('deny_capabilities', []))} denied, {len(cases)} test cases")
            if not draft.get("can_propose"):
                draft = write("test")
                run = draft.get("test_run") or {}
                if not run.get("passed"):
                    failed = [c["name"] for c in run.get("cases", []) if c.get("status") != "passed"]
                    raise FlowSkipped(f"the policy draft's test run did not pass: {run.get('template_failed', '?')} template test(s) failed; "
                                      f"cases not passed: {', '.join(failed) or 'none'}")
                self.note("create", f"policy draft tested on the server: {len(run.get('template_tests', []))} template tests and "
                                    f"{len(run.get('cases', []))} cases passed")
            draft = write("propose")
            self.note("create", f"policy draft proposed by {maker_name} (change request {draft.get('change_request_id')})")
        if draft["state"] == "proposed":
            change = draft["change_request_id"]
            current = self.api.request(checker, "GET", f"/v1/change-requests/{change}")[1]
            if current["state"] == "pending":
                self.api.request(checker, "POST", f"/v1/change-requests/{change}/approve", headers={"Idempotency-Key": f"demo-seed.{step}.approve.{change}"})
                self.note("create", f"policy change request approved by {checker_name}")
            elif current["state"] != "approved":
                raise FlowSkipped(f"the policy change request {change} is {current['state']}: reopen the draft (POST {path}/reopen) and seed again")

            def published():
                nonlocal draft
                draft = self.api.request(maker, "GET", path)[1]
                if draft["state"] == "draft":  # the publish step refused and reopened the draft itself
                    why = draft.get("publish_failure") or "no reason recorded"
                    raise FlowSkipped(f"worker-temporal refused to publish the approved policy change: {why} ({POLICY_REFUSALS.get(why, 'see docs/operator/policy-studio.md')}); "
                                      "the approval is spent, a forced seed pass proposes the draft again")
                return draft["state"] == "published"

            self.wait_until(self.policy_wait, published, f"the publish of the approved policy change {change} by worker-temporal (is it running, "
                                                         "with WORKER_POLICY_SIGNING_KEY_FILE?)")
        if draft["state"] != "published":
            raise FlowSkipped(f"the policy draft {ref['id']} is in state {draft['state']}")
        version = self.policy_current(maker, expect_overlay=overlay)
        if version is None or version["version"] != draft.get("published_version") or version["draft_id"] != ref["id"]:
            raise FlowSkipped(f"the draft reads published as version {draft.get('published_version')}, but that is not the version in force")
        return version

    # the injection demo -----------------------------------------------------------------------------
    def injection_people(self):
        studio = self.story["policy_studio"]
        return studio, self.who(studio["maker"]), self.who(studio["checker"])

    def tenant_version(self, who):
        """The version in force as GET /v1/policy/versions/current reports it, or None while the platform policy decides."""
        current = self.api.request(who, "GET", "/v1/policy/versions/current")[1]
        return current.get("version") if isinstance(current, dict) and current.get("source") == "tenant" else None

    def injection_step(self, maker):
        """The ledger step of this injection cycle: `policy.injection`, then `policy.injection.c2`, ... A cycle whose draft
        was published is spent (its version was rolled back since, or this would not be asked): the next one drafts anew,
        under keys of its own."""
        for n in range(1, INJECTION_CYCLES_MAX + 1):
            step = INJECTION_STEP if n == 1 else f"{INJECTION_STEP}.c{n}"
            recorded = self.ledger.get(f"{step}.draft")
            if recorded is None:
                return step
            status, draft = self.api.request(maker, "GET", f"/v1/policy/drafts/{recorded['id']}", expect=(200, 404))
            if status != 200 or draft.get("state") != "published":
                return step
        raise FlowSkipped(f"{INJECTION_CYCLES_MAX} injection versions were published on this stack: start a clean one (up.sh --clean --yes)")

    def publish_injection_policy(self):
        """The tenant's tool-injection version, made as the seed made version 1 (Olivia drafts, tests and proposes,
        Morgan approves, worker-temporal publishes). Its overlay is the version in force, keeping only the keys tool-injection
        allows, else the story's overlay, plus the injection check. The version it replaces is recorded
        (`policy.injection.prior`) for `--restore`. When the version in force already denies injection it writes nothing."""
        studio, maker, checker = self.injection_people()
        version = self.tenant_version(maker)
        if injection_enabled(version):
            self.note("skip", f"policy version {version.get('version')} (template {INJECTION_TEMPLATE}) already denies prompt injection: nothing to publish")
            return None
        for c in studio["test_cases"]:  # a live pass starts with no ids: the agents' ids are in the ledger
            if f"agent.{c['agent']}" not in self.ids and self.ledger.get(f"agent.{c['agent']}"):
                self.ids[f"agent.{c['agent']}"] = self.ledger.get(f"agent.{c['agent']}")["id"]
        overlay = injection_overlay(version["overlay"] if version else studio["overlay"])
        self.ledger.put(INJECTION_PRIOR, {"version": version["version"] if version else None, "template_id": version["template_id"] if version else None})
        step = self.injection_step(maker)
        got = self.publish_policy(dict(studio, template=INJECTION_TEMPLATE, overlay=overlay), maker, checker, step=step)
        self.log(f"    -> policy version {got['version']} ({INJECTION_TEMPLATE}, injection check on: deny at score {INJECTION_CHECK['threshold']}) in force, "
                 f"signature {got['signature_status']}; it replaced " + (f"version {version['version']} ({version['template_id']})" if version else "the platform policy")
                 + "; restore it with: python3 deploy/local/demo/seed/seed.py injection-policy --restore")
        return got

    def restore_injection_policy(self):
        """Republish the version that was in force before `injection-policy`, by the maker-checker rollback that
        docs/operator/policy-studio.md describes (POST /v1/policy/versions/{n}/rollback as Olivia, Morgan approves, worker-temporal publishes a new version
        with that version's content). Writes nothing when the version in force is not the injection version."""
        studio, maker, checker = self.injection_people()
        version = self.tenant_version(maker)
        if not injection_enabled(version):
            what = f"version {version.get('version')} ({version.get('template_id')})" if version else "the platform policy"
            self.note("skip", f"the policy in force is {what}, not the injection version: nothing to restore")
            return None
        prior = self.ledger.get(INJECTION_PRIOR)
        if not prior or prior.get("version") is None:
            raise FlowSkipped("no tenant version was in force before the injection version (or none is recorded in the seeder ledger): "
                              "there is nothing to roll back to; publish the version you want (docs/operator/policy-studio.md)")
        n = prior["version"]
        draft = self.api.request(maker, "POST", f"/v1/policy/versions/{n}/rollback",
                                 headers={"Idempotency-Key": f"demo-seed.{INJECTION_STEP}.restore.v{version['version']}"})[1]
        self.note("create", f"rollback to policy version {n} filed by {self.users[studio['maker']]['name']} (change request {draft.get('change_request_id')})")
        change = draft["change_request_id"]
        current = self.api.request(checker, "GET", f"/v1/change-requests/{change}")[1]
        if current["state"] == "pending":
            self.api.request(checker, "POST", f"/v1/change-requests/{change}/approve",
                             headers={"Idempotency-Key": f"demo-seed.{INJECTION_STEP}.restore.approve.{change}"})
            self.note("create", f"rollback change request approved by {self.users[studio['checker']]['name']}")
        elif current["state"] != "approved":
            raise FlowSkipped(f"the rollback change request {change} is {current['state']}")
        path = f"/v1/policy/drafts/{draft['id']}"

        def published():
            nonlocal draft
            draft = self.api.request(maker, "GET", path)[1]
            if draft["state"] == "draft":
                raise FlowSkipped(f"worker-temporal refused to publish the rollback: {draft.get('publish_failure') or 'no reason recorded'}")
            return draft["state"] == "published"

        self.wait_until(self.policy_wait, published, f"the publish of the rollback change {change} by worker-temporal")
        now = self.tenant_version(maker)
        if not now or now.get("version") != draft.get("published_version") or now.get("template_id") != prior["template_id"]:
            raise FlowSkipped(f"the rollback reads published as version {draft.get('published_version')}, but that is not the version in force")
        self.log(f"    -> policy version {now['version']} in force: the content of version {n} ({prior['template_id']}) again; the injection check is off")
        return now

    def seed_kills(self):
        """An engaged, acknowledged and re-enabled kill, so the kill console has history."""
        for k in self.story["kills"]:
            me = self.who(k["operator"])
            kill = self.once(f"kill.{k['key']}.engage", lambda: self.api.request(
                me, "POST", "/v1/kill", {"scope": k["scope"], "scope_id": k["scope_id"], "reason": k["reason"]},
                headers={"Idempotency-Key": f"demo-seed.kill.{k['key']}"})[1], f"kill {k['scope']} {k['scope_id']} engaged by {self.users[k['operator']]['name']}")
            if k.get("acknowledge"):
                self.once(f"kill.{k['key']}.ack", lambda: self.api.request(
                    me, "POST", f"/v1/kill/{kill['id']}/ack", {}, headers={"Idempotency-Key": f"demo-seed.kill.{k['key']}.ack"})[1], "kill acknowledged")
            if k.get("reenable"):
                self.once(f"kill.{k['key']}.reenable", lambda: self.api.request(
                    me, "POST", f"/v1/kill/{kill['id']}/reenable", {"scope": k["scope"], "scope_id": k["scope_id"], "evidence": k["evidence"]},
                    headers={"Idempotency-Key": f"demo-seed.kill.{k['key']}.reenable"})[1], "kill re-enabled")

    def seed_tools(self):
        """MCP server inventory stubs, then registry tools (the capability graph's tool nodes) with one immutable version
        each (every base_risk and reversibility value is present), and the risk preview of each tool."""
        me = self.who("olivia")
        for m in self.story.get("mcp_servers", []):
            actor = self.who(m["actor"])
            self.ensure(f"mcp.{m['name']}",
                        lambda: next((x for x in self.api.request(actor, "GET", "/v1/mcp-servers")[1]["items"] if x["name"] == m["name"]), None),
                        lambda: self.api.request(actor, "POST", "/v1/mcp-servers",
                                                 {"name": m["name"], "endpoint_ref": m["endpoint_ref"], "declared_tools": m["declared_tools"]},
                                                 headers={"Idempotency-Key": f"demo-seed.mcp.{m['name']}"})[1],
                        f"MCP server {m['name']} declaring {', '.join(m['declared_tools'])}")
        for t in self.story["tools"]:
            body = {"name": t["name"], "description": t["description"]}
            if t.get("mcp_server_ref"):
                body["mcp_server_ref"] = t["mcp_server_ref"]
            self.ensure(f"tool.{t['name']}",
                        lambda: next((x for x in self.api.request(me, "GET", "/v1/tools")[1]["items"] if x["name"] == t["name"]), None),
                        lambda: self.api.request(me, "POST", "/v1/tools", body,
                                                 headers={"Idempotency-Key": f"demo-seed.tool.{t['name']}"})[1], f"tool {t['name']}")
            versions = self.api.request(me, "GET", f"/v1/tools/{t['name']}/versions")[1]["items"]
            if versions:
                self.note("skip", f"tool {t['name']} version 1")
                continue
            version = {"base_risk": t["base_risk"], "reversibility": t["reversibility"], "environments": t["environments"]}
            if "mcp_definition" in t:  # pinned to its MCP server's definition, which carries the schema and the description
                version["mcp_definition"] = {**t["mcp_definition"], "description": t["description"], "inputSchema": t["json_schema"]}
            else:
                version["json_schema"] = t["json_schema"]
            self.api.request(me, "POST", f"/v1/tools/{t['name']}/versions", version,
                             headers={"Idempotency-Key": f"demo-seed.tool.{t['name']}.v1"})
            self.note("create", f"tool {t['name']} version 1 (base_risk {t['base_risk']}, {t['reversibility']})")
        for pv in self.story.get("risk_previews", []):
            body = {"tool_name": pv["tool"], "base_risk": pv["base_risk"], "labels": [], "environment": pv["environment"],
                    "blast_radius": pv["blast_radius"], "reversible": pv["reversible"], "trust_score": pv["trust_score"], "chain_depth": pv["chain_depth"]}
            self.once(f"risk.preview.{pv.get('key', pv['tool'])}", lambda: self.api.request(
                me, "POST", "/v1/risk/scores", body, headers={"Idempotency-Key": f"demo-seed.risk.preview.{pv.get('key', pv['tool'])}"})[1],
                f"risk score preview of {pv['tool']} in {pv['environment']}")

    def seed_delegations(self):
        """Delegations: the sponsor hands each agent the tools it may invoke (they are the capability graph's edges)."""
        for d in self.story["delegations"]:
            me = self.who(d["grantor"])
            agent_id = self.ids[f"agent.{d['agent']}"]

            def find():
                items = self.api.request(me, "GET", "/v1/delegations")[1]["items"]
                return next((x for x in items if x["grantee_principal_id"] == agent_id and sorted(x["capabilities"]) == sorted(d["capabilities"])
                             and sorted(x["environments"]) == sorted(d["environments"])
                             and ((x["state"] == "revoked") if d.get("revoke") else (x["state"] == "active" and alive(x, now)))), None)

            now = datetime.datetime.now(datetime.timezone.utc)
            expires = (now + datetime.timedelta(days=d["days"])).strftime("%Y-%m-%dT%H:%M:%SZ")
            if d.get("granted_days_ago"):
                got = self.ensure(f"delegation.{d['key']}", find, lambda: self.backdated_delegation(d, me, agent_id, now),
                                  f"delegation to {d['agent']}: {', '.join(d['capabilities'])}, granted {d['granted_days_ago']} days ago (DEMO ONLY: SQL fallback)")
                self.ids[f"delegation.{d['key']}"] = got["id"]
                continue
            got = self.ensure(f"delegation.{d['key']}", find,
                              lambda: self.api.request(me, "POST", "/v1/delegations",
                                                       {"grantor_principal_id": self.users[d["grantor"]]["principal"], "grantee_principal_id": agent_id,
                                                        "capabilities": d["capabilities"], "environments": d["environments"], "expires_at": expires,
                                                        "sponsor_principal_id": self.users[d["sponsor"]]["principal"]},
                                                       headers={"Idempotency-Key": f"demo-seed.delegation.{d['key']}.{now:%Y%m%d}"})[1],
                              f"delegation to {d['agent']}: {', '.join(d['capabilities'])}")
            self.ids[f"delegation.{d['key']}"] = got["id"]
            if d.get("revoke"):
                state = self.api.request(me, "GET", f"/v1/delegations/{got['id']}")[1]["state"]
                if state == "revoked":
                    self.note("skip", f"delegation {d['key']} revoked")
                else:
                    self.api.request(me, "POST", f"/v1/delegations/{got['id']}/revoke", headers={"Idempotency-Key": f"demo-seed.delegation.{d['key']}.revoke"})
                    self.note("create", f"delegation {d['key']} revoked by {self.users[d['grantor']]['name']}")

    def backdated_delegation(self, d, me, agent_id, now):
        """SQL fallback, DEMO ONLY (see FALLBACKS): insert the one grant the story dates in the past, so the Policy Advisor's
        'unused permission' rule has a grant older than its window on a fresh stack. The row holds what the product's own
        insert writes; only created_at and not_before are in the past. An INSERT only: no update, no trigger disabled. The
        product must then read the row back as an active grant, or the flow is left out."""
        granted = now - datetime.timedelta(days=d["granted_days_ago"])
        stamp = "%Y-%m-%dT%H:%M:%SZ"
        key = f"demo-seed.delegation.{d['key']}.{now:%Y%m%d}"
        row_id = derived_id("delegation", d["key"], f"{now:%Y%m%d}")
        text_array = lambda values: "ARRAY[" + ", ".join(sql_literal(v) for v in values) + "]::text[]"  # noqa: E731
        self.sql.run(f"""INSERT INTO delegations (id, tenant_id, grantor_principal_id, grantee_principal_id, parent_id, capabilities,
environments, not_before, expires_at, chain_depth, sponsor_principal_id, state, created_at, idempotency_key)
VALUES ({sql_literal(row_id)}, {sql_literal(me['tenant'])}, {sql_literal(self.users[d['grantor']]['principal'])}, {sql_literal(agent_id)}, NULL,
{text_array(d['capabilities'])}, {text_array(d['environments'])}, {sql_literal(granted.strftime(stamp))},
{sql_literal((granted + datetime.timedelta(days=d['days'])).strftime(stamp))}, 1, {sql_literal(self.users[d['sponsor']]['principal'])}, 'active',
{sql_literal(granted.strftime(stamp))}, {sql_literal(key)})
ON CONFLICT (tenant_id, idempotency_key) DO NOTHING;""")
        st, view = self.api.request(me, "GET", f"/v1/delegations/{row_id}", expect=(200, 404))
        if st != 200 or view.get("state") != "active" or sorted(view.get("capabilities", [])) != sorted(d["capabilities"]):
            raise FlowSkipped(f"the backdated grant {d['key']} was written but GET /v1/delegations/{row_id} does not return it as an active grant")
        return view

    def seed_peer_calls(self):
        """A2A: one peer hop from the review bot to the support copilot, resting on the review bot's delegation."""
        for c in self.story["peer_calls"]:
            me = self.who(c["actor"])
            caller, callee = self.ids[f"agent.{c['caller']}"], self.ids[f"agent.{c['callee']}"]

            def find():
                items = self.api.request(me, "GET", "/v1/a2a/peer-calls")[1]["items"]
                return next((x for x in items if x["caller_agent_id"] == caller and x["callee_agent_id"] == callee
                             and x["capability"] == c["capability"]
                             and ((x["state"] == "revoked") if c.get("revoke") else (x["state"] == "active" and alive(x, now)))), None)

            now = datetime.datetime.now(datetime.timezone.utc)
            expires = (now + datetime.timedelta(hours=c["hours"])).strftime("%Y-%m-%dT%H:%M:%SZ")

            got = self.ensure(f"peer.{c['key']}", find,
                              lambda: self.api.request(me, "POST", "/v1/a2a/peer-calls",
                                                       {"caller_agent_id": caller, "callee_agent_id": callee, "capability": c["capability"],
                                                        "environment": c["environment"], "trust_tier": c["trust_tier"], "expires_at": expires},
                                                       headers={"Idempotency-Key": f"demo-seed.peer.{c['key']}.{now:%Y%m%d}"})[1],
                              f"peer call {c['caller']} -> {c['callee']} ({c['capability']}, {c['trust_tier']})")
            if c.get("revoke"):
                state = self.api.request(me, "GET", f"/v1/a2a/peer-calls/{got['id']}")[1]["state"]
                if state == "revoked":
                    self.note("skip", f"peer call {c['key']} revoked")
                else:
                    self.api.request(me, "POST", f"/v1/a2a/peer-calls/{got['id']}/revoke", headers={"Idempotency-Key": f"demo-seed.peer.{c['key']}.revoke"})
                    self.note("create", f"peer call {c['key']} revoked by {self.users[c['actor']]['name']}")

    def seed_marketplace(self):
        """Marketplace listings. Two are submitted without an SBOM and stay pending (such a listing can never be approved).
        One is published with an SBOM, signed with the demo publisher's key and approved by a second person, so the
        catalog (GET /v1/marketplace/listings returns approved listings only) is not empty."""
        for m in self.story["marketplace"]:
            me = self.who(m["actor"])
            agent, version = self.ids[f"agent.{m['agent']}"], self.ids[f"agent_version.{m['agent']}.{m['agent_version']}"]
            body = {"agent_id": agent, "agent_version_id": version}
            if "sbom" in m:
                body["sbom"] = base64.b64encode(listing_sbom(m)).decode("ascii")
            got = self.ensure(f"listing.{m['key']}",
                              lambda: self.ledger.get(f"listing.{m['key']}"),  # GET lists approved listings only; the create replays by key
                              lambda: self.api.request(me, "POST", "/v1/marketplace/listings", body,
                                                       headers={"Idempotency-Key": f"demo-seed.listing.{m['key']}"})[1],
                              f"marketplace listing of {m['agent']} v{m['agent_version']} "
                              + ("(with an SBOM, to be signed and approved)" if "approver" in m else "(pending approval)"))
            if "approver" in m:
                self.approve_listing(m, got["id"])

    def approve_listing(self, m, listing_id):
        """Sign the listing's statement with the demo publisher's key and approve it as the story's approver (a
        second person: POST /v1/marketplace/listings/{id}/approve verifies the signature under the key control-api trusts
        and moves the listing pending -> approved). The server is the judge of what is approved: a listing it already
        shows approved is only ledgered. The statement signed is the server's own (`signed_statement`), and only when it
        binds the SBOM this seeder sent."""
        approver = self.who(m["approver"])
        step = f"listing.{m['key']}.approve"
        what = (f"marketplace listing of {m['agent']} v{m['agent_version']}: signed with the publisher's key {m['signing_key_id']}, "
                f"approved by {self.users[m['approver']]['name']}")
        listing = self.api.request(approver, "GET", f"/v1/marketplace/listings/{listing_id}")[1]
        if listing.get("state") == "approved":
            if self.ledger.get(step) is None:
                self.ledger.put(step, {"id": listing_id, "state": "approved", "signing_key_id": listing.get("signing_key_id"), "approved_at": listing.get("approved_at")})
                self.note("adopt", what)
            else:
                self.note("skip", what)
            return
        digest = "sha256:" + hashlib.sha256(listing_sbom(m)).hexdigest()
        statement = listing.get("signed_statement")
        if listing.get("sbom_digest") != digest or not isinstance(statement, str) or digest not in statement:
            raise FlowSkipped(f"listing {listing_id} does not bind the SBOM the seeder sent (sbom_digest {listing.get('sbom_digest')}): nothing was signed")
        signature = self.sign_listing(statement)
        approved = self.api.request(approver, "POST", f"/v1/marketplace/listings/{listing_id}/approve",
                                    {"signature": signature, "signing_key_id": m["signing_key_id"]},
                                    headers={"Idempotency-Key": f"demo-seed.listing.{m['key']}.approve"})[1]
        self.ledger.put(step, {"id": listing_id, "state": approved.get("state"), "signing_key_id": approved.get("signing_key_id"),
                               "approved_at": approved.get("approved_at")})
        self.note("create", what)

    def seed_event_subscriptions(self):
        """The tenant's event subscription, then its delivery log (a SQL fallback, DEMO ONLY: see FALLBACKS)."""
        for x in self.story["event_subscriptions"]:
            me = self.who(x["actor"], x["tenant"])
            body = {k: x[k] for k in ("event_types", "endpoint", "secret_ref", "format")}

            def find():
                items = self.api.request(me, "GET", "/v1/event-subscriptions")[1]["items"]
                return next((s for s in items if s["endpoint"] == x["endpoint"] and sorted(s["event_types"]) == sorted(x["event_types"])), None)

            got = self.ensure(f"event_subscription.{x['key']}", find,
                              lambda: self.api.request(me, "POST", "/v1/event-subscriptions", body,
                                                       headers={"Idempotency-Key": f"demo-seed.event-subscription.{x['key']}"})[1],
                              f"event subscription to {x['endpoint']} (by {self.users[x['actor']]['name']})")
            # A repeated Idempotency-Key answers with the subscription it first made, even one deleted since.
            if got.get("state") != "active":
                raise FlowSkipped(f"the event subscription {x['key']} was deleted by a person: up.sh --clean --yes seeds it again")
            self.seed_deliveries(me, got["id"], x["deliveries"])

    def seed_deliveries(self, me, subscription, deliveries):
        """Each delivery is inserted pending and untried, then moved to its outcome while it is still untried: the table
        admits no other insert and never changes a settled row. The API must return them on every pass, or the flow is
        left out."""
        def shown():
            return {d["id"]: d["state"] for d in self.api.request(me, "GET", f"/v1/event-subscriptions/{subscription}/deliveries")[1]["items"]}

        missing = (f"the seeded deliveries are stored but GET /v1/event-subscriptions/{subscription}/deliveries does not return them")
        ids = ", ".join(sql_literal(d["id"]) for d in deliveries)
        if len(self.sql.run(f"SELECT id FROM event_deliveries WHERE id IN ({ids}) AND tenant_id = {sql_literal(me['tenant'])} "
                            f"AND subscription_id = {sql_literal(subscription)};")) == len(deliveries):
            if not {d["id"] for d in deliveries} <= set(shown()):
                raise FlowSkipped(missing)
            self.note("skip", f"{len(deliveries)} event deliveries (DEMO ONLY: SQL fallback)")
            return
        rows = ",\n".join("(" + ", ".join(sql_literal(v) for v in (d["id"], me["tenant"], subscription, derived_id("event", d["id"]), d["event_type"])) + ")"
                          for d in deliveries)
        settle = "\n".join(
            f"UPDATE event_deliveries SET state = {sql_literal(d['state'])}, attempts = 1, last_status = {d['last_status']}, reason = {sql_literal(d['reason'])}, "
            + ("available_at = now() + interval '30 seconds'" if d["state"] == "pending" else "settled_at = now()")
            + f" WHERE id = {sql_literal(d['id'])} AND state = 'pending' AND attempts = 0;" for d in deliveries)
        self.sql.run(f"""BEGIN;
SET LOCAL ROLE tenancy_app;
SET LOCAL app.tenant_id = {sql_literal(me['tenant'])};
INSERT INTO event_deliveries (id, tenant_id, subscription_id, outbox_id, event_type) VALUES
{rows}
ON CONFLICT (id) DO NOTHING;
{settle}
COMMIT;""")
        states = shown()
        if any(states.get(d["id"]) != d["state"] for d in deliveries):
            raise FlowSkipped(missing)
        self.note("create", f"{len(deliveries)} event deliveries (DEMO ONLY: SQL fallback)")

    def seed_connectors(self):
        """The registry connectors the story records. None is synced: a person does that live."""
        for x in self.story["connectors"]:
            me = self.who(x["actor"], x["tenant"])
            got = self.ensure(f"connector.{x['key']}",
                        lambda: next((i for i in self.api.request(me, "GET", "/v1/shadow/connector-configs")[1]["items"] if i["name"] == x["name"]), None),
                        lambda: self.api.request(me, "POST", "/v1/shadow/connector-configs", {k: x[k] for k in ("kind", "name", "enabled", "config", "auth_ref")},
                                                 headers={"Idempotency-Key": f"demo-seed.connector.{x['key']}"})[1],
                        f"connector {x['name']} ({x['config']['region']}, not synced)")
            if got.get("deleted_at"):  # as for the subscription: the create's key answers with the deleted one
                raise FlowSkipped(f"the connector {x['key']} was deleted by a person: up.sh --clean --yes seeds it again")

    def wait_until(self, seconds, probe, what):
        """Poll `probe` (True when done; it raises FlowSkipped for a failure) every 2 s for up to `seconds` seconds."""
        waited = 0
        while not probe():
            if waited >= seconds:
                raise FlowSkipped(f"{what} did not finish within {seconds} s")
            self.sleep(2)
            waited += 2

    # D5b: governance states ----------------------------------------------------------------------
    def seed_agent_runs(self):
        """Agent runs: one platform run (the POST answers running; compose's script runtime ends it succeeded within
        milliseconds) and attached runs the agent's owner ends failed or cancelled or leaves running (the approvals are
        filed for the running ones). There is no list-runs route the seeder reads, so each outcome is ledgered."""
        for r in self.story["agent_runs"]:
            me = self.who(r["actor"])
            agent, version = self.ids[f"agent.{r['agent']}"], self.ids[f"agent_version.{r['agent']}.{r['agent_version']}"]
            key = "demo-seed.run." + r["key"]
            base = {"agent_version_id": version, "purpose": r["purpose"], "environment": r["environment"]}
            if r.get("attached"):
                # An attached run is driven by the agent's own process, so the platform's runtime does not end it: it stays
                # `running` until someone ends it (POST .../end). That is how the run list gets a running, a failed and a
                # cancelled run through the API, as the agent's owner.
                base["attached"] = True

            def start():
                st, out = self.api.request(me, "POST", f"/v1/agents/{agent}/runs", base, headers={"Idempotency-Key": key}, expect=(201, r["expect"]))
                return {"status": st, "body": out, "note": r["note"]}

            result = self.once(f"agent_run.{r['key']}", start, f"agent run {r['key']} ({self.users[r['actor']]['name']}, "
                               f"{r['agent']} v{r['agent_version']}, {r['purpose']})")
            if result["status"] != 201:
                self.log(f"    -> {result['status']} {json.dumps(result['body'], sort_keys=True) if not isinstance(result['body'], str) else result['body']}")
            elif isinstance(result["body"], dict):
                self.log(f"    -> 201 run {result['body'].get('id')} {result['body'].get('state')}")
                if r.get("end"):
                    self.end_run(r, me, agent, result["body"]["id"])

    def end_run(self, r, me, agent, run_id):
        """End an attached story run in the state the story gives it (failed or cancelled). The server is the judge: ending a
        run that already ended in that state returns it unchanged, so a pass that crashed after the POST only ledgers it."""
        key = f"demo-seed.run.{r['key']}.end"

        def end():
            out = self.api.request(me, "POST", f"/v1/agents/{agent}/runs/{run_id}/end", {"state": r["end"]}, headers={"Idempotency-Key": key})[1]
            return {"id": run_id, "state": out.get("state", r["end"])}

        self.once(f"agent_run.{r['key']}.end", end, f"agent run {r['key']} ended {r['end']}")

    def seed_risk_context(self):
        """Risk-context proposals (two-person changes): an approved trust score, a pending blast radius and a rejected one. Each
        proposal is ledgered (the seeder does not read GET /v1/risk/context/proposals to find them again)."""
        for rc in self.story["risk_context"]:
            proposer = self.who(rc["proposer"])
            if rc["kind"] == "trust":
                subject = self.ids[f"agent.{rc['agent']}"]
            else:
                subject = {"tool_name": rc["tool"], "tool_version": rc["tool_version"]}
            if rc["kind"] == "trust":
                current_path = f"/v1/risk/context/agents/{subject}"
            else:
                current_path = f"/v1/risk/context/tools/{rc['tool']}/versions/{rc['tool_version']}"

            def propose():
                # base_revision is the revision the value was read at: 0 while nothing has been approved for the subject
                st, current = self.api.request(proposer, "GET", current_path, expect=(200, 404))
                body = {"kind": rc["kind"], "subject": subject, "value": rc["value"],
                        "base_revision": current.get("revision", 0) if st == 200 and isinstance(current, dict) else 0}
                _, p = self.api.request(proposer, "POST", "/v1/risk/context/proposals", body, headers={"Idempotency-Key": f"demo-seed.risk.{rc['key']}"})
                if rc["state"] in ("approved", "rejected"):
                    verb = "approve" if rc["state"] == "approved" else "reject"
                    st, decided = self.api.request(self.who(rc["decider"]), "POST", f"/v1/risk/context/proposals/{p['id']}/{verb}",
                                                   headers={"Idempotency-Key": f"demo-seed.risk.{rc['key']}.{verb}"}, expect=(200, 412))
                    if st == 200:
                        p = decided
                return {"id": p["id"], "state": p.get("state", rc["state"])}

            got = self.once(f"risk.{rc['key']}", propose, f"risk-context {rc['kind']} proposal {rc['key']} ({rc['state']})")
            self.ids[f"risk.{rc['key']}"] = got["id"]

    # whole pass ----------------------------------------------------------------------------------
    def apply(self):
        self.ledger.ensure()
        self.seed_tenants()
        self.seed_principals()
        self.seed_agents()
        self.seed_dataplanes()
        self.flow("kill switch (past and engaged)", self.seed_kills)
        self.flow("agent runs", self.seed_agent_runs)
        self.flow("approvals (filed for the runs just started)", self.seed_approvals)
        self.flow("tools and MCP servers", self.seed_tools)
        self.flow("risk context", self.seed_risk_context)
        self.flow("maker-checker change requests", self.seed_change_requests)
        self.flow("policy studio: the first signed policy version", self.seed_policy_studio)
        self.flow("delegations", self.seed_delegations)
        self.flow("A2A peer calls", self.seed_peer_calls)
        self.flow("marketplace", self.seed_marketplace)
        self.flow("event subscription and its delivery log", self.seed_event_subscriptions)
        self.flow("agent registry connector", self.seed_connectors)
        return self.stats


# The seeded row counts per tenant, governance and shared tables only (the data plane's tables left with it).
# json_build_object takes at most 100 arguments (50 pairs).
COUNT_SQL = """SELECT t.slug, json_build_object(
 'agents', (SELECT count(*) FROM agents a WHERE a.tenant_id = t.id),
 'agent_versions', (SELECT count(*) FROM agent_versions v WHERE v.tenant_id = t.id),
 'agent_runs', (SELECT count(*) FROM agent_runs r WHERE r.tenant_id = t.id),
 'agent_runs_succeeded', (SELECT count(*) FROM agent_runs r WHERE r.tenant_id = t.id AND r.state = 'succeeded'),
 'principals', (SELECT count(*) FROM principals p WHERE p.tenant_id = t.id),
 'hybrid_dataplanes', (SELECT count(*) FROM hybrid_dataplanes h WHERE h.tenant_id = t.id),
 'hybrid_dataplanes_retired', (SELECT count(*) FROM hybrid_dataplanes h WHERE h.tenant_id = t.id AND h.state = 'retired'),
 'approvals', (SELECT count(*) FROM hitl_approval_requests h WHERE h.tenant_id = t.id),
 'approvals_pending', (SELECT count(*) FROM hitl_approval_requests h WHERE h.tenant_id = t.id AND h.state = 'pending'),
 'approvals_approved', (SELECT count(*) FROM hitl_approval_requests h WHERE h.tenant_id = t.id AND h.state = 'approved'),
 'approvals_denied', (SELECT count(*) FROM hitl_approval_requests h WHERE h.tenant_id = t.id AND h.state = 'denied'),
 'approval_co_approvals', (SELECT count(*) FROM hitl_approval_co_approvals h WHERE h.tenant_id = t.id),
 'change_requests_pending', (SELECT count(*) FROM sod_change_requests c WHERE c.tenant_id = t.id AND c.state = 'pending'),
 'change_requests_approved', (SELECT count(*) FROM sod_change_requests c WHERE c.tenant_id = t.id AND c.state = 'approved'),
 'change_requests_rejected', (SELECT count(*) FROM sod_change_requests c WHERE c.tenant_id = t.id AND c.state = 'rejected'),
 'change_requests_by_kind', (SELECT coalesce(json_object_agg(k, n), '{}'::json) FROM (SELECT kind AS k, count(*) AS n FROM sod_change_requests c WHERE c.tenant_id = t.id GROUP BY kind) x),
 'change_requests_by_execution', (SELECT coalesce(json_object_agg(k, n), '{}'::json) FROM (SELECT execution_state AS k, count(*) AS n FROM sod_change_requests c WHERE c.tenant_id = t.id GROUP BY execution_state) x),
 'kill_records', (SELECT count(*) FROM kill_records k WHERE k.tenant_id = t.id),
 'mcp_servers', (SELECT count(*) FROM mcp_servers m WHERE m.tenant_id = t.id),
 'tools', (SELECT count(*) FROM tools x WHERE x.tenant_id = t.id AND x.deleted_at IS NULL),
 'tool_versions', (SELECT count(*) FROM tool_versions v WHERE v.tenant_id = t.id),
 'tool_versions_pinned', (SELECT count(*) FROM tool_version_mcp_definitions v WHERE v.tenant_id = t.id),
 'trusted_issuers', (SELECT count(*) FROM trusted_issuers i WHERE i.tenant_id = t.id),
 'event_subscriptions', (SELECT count(*) FROM event_subscriptions e WHERE e.tenant_id = t.id AND e.state = 'active'),
 'event_deliveries_by_state', (SELECT coalesce(json_object_agg(k, n), '{}'::json) FROM (SELECT state AS k, count(*) AS n FROM event_deliveries d WHERE d.tenant_id = t.id GROUP BY state) x),
 'shadow_connectors', (SELECT count(*) FROM shadow_connectors c WHERE c.tenant_id = t.id AND c.deleted_at IS NULL),
 'risk_proposals_by_state', (SELECT coalesce(json_object_agg(k, n), '{}'::json) FROM (SELECT state AS k, count(*) AS n FROM risk_context_proposals r WHERE r.tenant_id = t.id GROUP BY state) x),
 'delegations', (SELECT count(*) FROM delegations d WHERE d.tenant_id = t.id),
 'delegations_revoked', (SELECT count(*) FROM delegations d WHERE d.tenant_id = t.id AND d.state = 'revoked'),
 'a2a_peer_calls', (SELECT count(*) FROM a2a_peer_calls p WHERE p.tenant_id = t.id),
 'a2a_peer_calls_revoked', (SELECT count(*) FROM a2a_peer_calls p WHERE p.tenant_id = t.id AND p.state = 'revoked'),
 'marketplace_listings', (SELECT count(*) FROM marketplace_listings l WHERE l.tenant_id = t.id),
 'marketplace_listings_approved', (SELECT count(*) FROM marketplace_listings l WHERE l.tenant_id = t.id AND l.state = 'approved'),
 'policy_versions', (SELECT count(*) FROM policy_versions x WHERE x.tenant_id = t.id),
 'policy_drafts_by_state', (SELECT coalesce(json_object_agg(k, n), '{}'::json) FROM (SELECT state AS k, count(*) AS n FROM policy_drafts d WHERE d.tenant_id = t.id GROUP BY state) x),
 'audit_archive_segments', (SELECT count(*) FROM audit_archive_segments x WHERE x.tenant_id = t.id),
 'audit_events', (SELECT count(*) FROM audit_events a WHERE a.tenant_id = t.id)
)::text FROM tenants t ORDER BY t.slug;"""


def kill_report(seeder):
    """The seeded kill records: key, scope, id and the live status (GET /v1/kill/{id} as the engaging operator)."""
    rows = []
    for k in seeder.story["kills"]:
        rec = seeder.ledger.get(f"kill.{k['key']}.engage")
        if not rec:
            rows.append((k["key"], k["scope"], k["scope_id"], "not seeded", ""))
            continue
        me = seeder.who(k["operator"])
        status = seeder.api.request(me, "GET", f"/v1/kill/{rec['id']}", headers={"Idempotency-Key": f"demo-seed.kill.read.{k['key']}"})[1].get("status", "?")
        rows.append((k["key"], k["scope"], k["scope_id"], status, rec["id"]))
    return rows


def by_id_links(seeder, base):
    """Direct links and ids, (page, what, state, where). A marketplace listing that is not approved has no list
    route, so its link is the only way to it. Kills and risk-context proposals are listed by their own pages
    (GET /v1/kill, GET /v1/risk/context/proposals); their rows stay as a convenience: the kill link opens the console
    with that kill first, the proposal id serves an API call. Read from the seeder ledger; the kill status is read
    live."""
    rows = []
    for key, scope, scope_id, status, kill_id in kill_report(seeder):
        if kill_id:
            rows.append(("Kill switch", f"{key} ({scope} {scope_id})", status, f"{base}/operator/kill?kill={kill_id}"))
    for m in seeder.story.get("marketplace", []):
        rec = seeder.ledger.get(f"listing.{m['key']}")
        # An approved listing is in the page's own table; only one that is still pending needs its link here.
        if rec and not seeder.ledger.get(f"listing.{m['key']}.approve"):
            rows.append(("Marketplace", f"{m['agent']} v{m['agent_version']}", rec.get("state", "pending"), f"{base}/marketplace?id={rec['id']}"))
    for rc in seeder.story.get("risk_context", []):
        rec = seeder.ledger.get(f"risk.{rc['key']}")
        if rec and rc["state"] == "pending":
            subject = rc.get("agent") or f"{rc['tool']} v{rc['tool_version']}"
            rows.append(("Risk context", f"{rc['kind']} proposal for {subject}, value {rc['value']}", rec.get("state", "pending"),
                         f"{rec['id']} (listed under Decide proposals, {base}/governance/risk-context)"))
    return rows


UUID_V7 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
LOGIN_STATIC = ROOT / "deploy/local/oidc-mock/login.html"
LOGIN_GENERATED = ROOT / "deploy/local/oidc-mock/login.generated.html"
LOGIN_MAIN_END = "  </main>"


def login_buttons(story, northwind_id=None):
    """The buttons of the OIDC mock's login page (deploy/local/oidc-mock/login.html), in story order: one per
    user, with one group, the username (the ID token "sub") and the claims JSON each button posts.
    test_seed checks the committed page against this list. With Northwind's server-minted id, Noah's button
    follows, signing into Northwind; an id that is not a UUIDv7, or is Acme's, is refused."""
    acme = next(t["id"] for t in story["tenants"] if t["key"] == "acme")
    buttons = [{"label": u["name"], "username": u["principal"], "role": u["role"],
                "claims": {"groups": [u["role"]], "tenant_id": acme, "preferred_username": u["name"], "name": u["name"]}}
               for u in story["users"]]
    if northwind_id is None:
        return buttons
    if not isinstance(northwind_id, str) or UUID_V7.fullmatch(northwind_id) is None or northwind_id == acme:
        raise ValueError("Northwind's tenant id must be a canonical UUIDv7 other than Acme's")
    noah = story["northwind"]["user"]
    return buttons + [{"label": noah["name"], "username": noah["principal"], "role": noah["role"],
                       "claims": {"groups": [noah["role"]], "tenant_id": northwind_id, "preferred_username": noah["name"], "name": noah["name"]}}]


def login_form(button, title):
    """One form of the login page, in the static page's markup: the claims as compact JSON with every quote as &quot;."""
    claims = html.escape(json.dumps(button["claims"], separators=(",", ":")), quote=True)
    return ('      <form method="post">\n'
            f'        <input type="hidden" name="username" value="{html.escape(button["username"], quote=True)}">\n'
            f'        <input type="hidden" name="claims" value="{claims}">\n'
            f'        <button type="submit"><span class="name">{html.escape(button["label"])}</span><span class="title">{html.escape(title)}</span>'
            f'<span class="role">{html.escape(button["role"])}</span></button>\n'
            '      </form>\n')


def northwind_login_page(static_text, story, northwind_id):
    """The static login page plus, before its one `  </main>`, a line on Northwind and Noah's form."""
    if static_text.count(LOGIN_MAIN_END) != 1:
        raise ValueError(f"the static login page must hold exactly one {LOGIN_MAIN_END.strip()!r} line")
    noah = login_buttons(story, northwind_id)[-1]
    added = ("    <p>Northwind Labs is a second tenant: its id is one the server mints when the demo is seeded, so this "
             "button is added then.</p>\n" + login_form(noah, story["northwind"]["user"]["title"]))
    at = static_text.index(LOGIN_MAIN_END)
    return static_text[:at] + added + static_text[at:]


def write_login_page(static_path, target, story, northwind_id):
    """Write the login page the mock serves (`target`, mode 0644) through a temporary file in its directory, unless it
    already holds exactly that page. Returns one line: `written ...` or `unchanged ...`, then what the page holds."""
    static_text = Path(static_path).read_text(encoding="utf-8")
    page = static_text if northwind_id is None else northwind_login_page(static_text, story, northwind_id)
    names = [b["label"] for b in login_buttons(story, northwind_id)]
    what = f"{len(names)} sign-in buttons" + (f", {names[-1]} in Northwind Labs {northwind_id}" if northwind_id
                                              else " (Northwind's id is not in the seeder ledger yet: no Noah)")
    target = Path(target)
    data = page.encode("utf-8")
    try:
        if target.is_file() and not target.is_symlink() and target.read_bytes() == data and (target.stat().st_mode & 0o777) == 0o644:
            return f"unchanged {target.name}: {what}"
    except OSError:
        pass
    fd, temporary = tempfile.mkstemp(prefix=".login.", suffix=".tmp", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            os.fchmod(file.fileno(), 0o644)
        os.replace(temporary, target)
    except BaseException:
        if os.path.lexists(temporary):
            os.unlink(temporary)
        raise
    return f"written {target.name}: {what}"


def print_users(story):
    """The seeded users (no Docker needed): who to be, and how."""
    tenants = {t["key"]: t for t in story["tenants"]}
    print(f"  {'user':<13} {'role (header X-Ent-Local-Role)':<32} {'principal (X-Ent-Local-Principal)':<38} tenants")
    for u in story["users"]:
        print(f"  {u['name']:<13} {u['role']:<32} {u['principal']:<38} {', '.join(tenants[t]['display_name'] for t in u['tenants'])}")
        print(f"  {'':<13} {u['title']}")
    for t in story["tenants"]:
        print(f"  tenant {t['display_name']}: " + (t["id"] if "id" in t else "server-minted id (see `seed.py tenants` with the stack up)"))
    print("\nLog in as (http://localhost:3000, Sign in, then one button per user; the role comes from the button's group)")
    for b in login_buttons(story):
        print(f"  {b['label']:<30} {b['role']}")
    nw = story.get("northwind", {}).get("user")
    if nw:
        print(f"  {nw['name']:<30} {nw['role']} (Northwind Labs; button added once the demo is seeded)")


def make_live():
    story = load_story()
    sql = Psql()
    ledger = SqlLedger(sql)
    s3 = S3(read_minio_secret())
    return Seeder(story, Api(), s3, ledger, sql, valkey=Valkey(), issuer=oidc_issuer())


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("command", choices=["apply", "restore", "marker", "counts", "validate", "fallbacks", "users", "tenants", "kills", "links", "archive",
                                       "login-page", "injection-policy"])
    p.add_argument("--force", action="store_true", help="apply: seed even when the marker is present; archive: archive again what was recorded since")
    p.add_argument("--restore", action="store_true", help="injection-policy: roll back to the version in force before it")
    p.add_argument("--base", default="http://localhost:3000", help="links: the UI origin the links start with")
    args = p.parse_args(argv)
    sys.stdout.reconfigure(line_buffering=True)
    story = load_story()
    if args.command == "validate":
        problems = validate_story(story)
        for problem in problems:
            print("invalid: " + problem)
        print("story valid" if not problems else f"{len(problems)} problem(s)")
        return 1 if problems else 0
    if args.command == "users":
        print_users(story)
        return 0
    if args.command == "fallbacks":
        for table, reason in FALLBACKS.items():
            print(f"- {table}: {reason}")
        return 0
    if args.restore and args.command != "injection-policy":
        p.error("--restore applies to injection-policy only")
    if args.command == "archive":
        return run_archive(story, Psql(), force=args.force)
    if args.command == "login-page":
        # Northwind's id from the seeder ledger (the step seed_tenants writes); no API call.
        ledger = SqlLedger(Psql())
        ledger.ensure()
        tenant = ledger.get("tenant.northwind")
        print(write_login_page(LOGIN_STATIC, LOGIN_GENERATED, story, tenant["id"] if tenant else None))
        return 0
    if args.command in ("marker", "counts", "tenants"):
        sql = Psql()
        if args.command == "tenants":
            for row in sql.run("SELECT t.slug, t.id::text, o.name FROM tenants t JOIN organizations o ON o.id = t.organization_id ORDER BY t.slug;"):
                print("  " + "  ".join(row))
        elif args.command == "marker":
            at = SqlLedger(sql).marker(story["version"])
            print(f"present {at}" if at else "absent")
        else:
            print(json.dumps({row[0]: json.loads(row[1]) for row in sql.run(COUNT_SQL)}, indent=1, sort_keys=True))
        return 0
    seeder = make_live()
    if args.command == "kills":
        for key, scope, scope_id, status, kill_id in kill_report(seeder):
            print(f"  {key:<18} {scope} {scope_id:<14} {status:<13} {kill_id}")
        return 0
    if args.command == "links":
        for page, what, state, where in by_id_links(seeder, args.base.rstrip("/")):
            print(f"  {page:<13} {what:<44} {state:<10} {where}")
        return 0
    if args.command == "restore":
        seeder.ledger.ensure()
        seeder.restore()
        return 0
    if args.command == "injection-policy":
        seeder.ledger.ensure()
        print("restoring the policy version in force before the injection version" if args.restore
              else f"publishing the {INJECTION_TEMPLATE} version (the version in force plus the injection check)")
        try:
            (seeder.restore_injection_policy if args.restore else seeder.publish_injection_policy)()
        except FlowSkipped as err:
            print("demo seed: " + str(err), file=sys.stderr)
            return 1
        return 0
    seeder.ledger.ensure()
    at = seeder.ledger.marker(story["version"])
    if at and not args.force:
        print(f"seed present (marker {story['version']} applied {at}), skipped")
        seeder.restore()
        return 0
    print(f"seeding {story['version']}" + (" (forced pass over an existing seed)" if at else ""))
    seeder.pin_ui_principals()
    stats = seeder.apply()
    seeder.ensure_objects()
    seeder.ledger.set_marker(story["version"], stats)
    print(f"seed applied: {stats['created']} created, {stats['skipped']} already present, {stats['adopted']} adopted; "
          f"{seeder.api.calls} API calls")
    if seeder.left_out:
        print("flows left out (an API refused them; see LEFT OUT above): " + "; ".join(seeder.left_out))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ApiError, RuntimeError, OSError) as err:
        print("demo seed failed: " + mask(err), file=sys.stderr)
        raise SystemExit(1)
