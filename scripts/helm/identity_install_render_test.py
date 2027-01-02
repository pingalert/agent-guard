#!/usr/bin/env python3
"""Render tests: install-time identity. The bootstrap admin group (idp.bootstrapAdminGroup) renders into
control-api's CONTROL_API_BOOTSTRAP_ADMIN_GROUP and is required with OIDC outside local and ci; the OIDC discovery
check is a pre-install/pre-upgrade hook Job (and its NetworkPolicy) ahead of the migrate hooks; NOTES.txt prints the
redirect URI, the scope, the claims and the first sign-in; the licence Secret (licence.secretName) mounts into
control-api and the shadow-sync job as PLATFORM_LICENCE_FILE; the operator guide carries the procedures. Run:
  python3 -m unittest scripts/helm/identity_install_render_test.py -v
"""
from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from spire_entries_render_test import to_json  # noqa: E402
from control_api_demo_render_test import (  # noqa: E402
    CHART, ROOT, TOPOLOGIES, RENDERING, api_env, api_pod, env_of, helm_run, mounts_of, objects, render, values_of,
    volumes_of,
)
from install_tenant_render_test import derived_for  # noqa: E402
from shadow_sync_render_test import ON as SHADOW_ON  # noqa: E402

GROUP = "CONTROL_API_BOOTSTRAP_ADMIN_GROUP"
SCOPES = "CONTROL_API_OIDC_EXTRA_SCOPES"
UPGRADE_WARNING = "WARNING: this upgrade sets no tenant.id."
UPGRADE_RECOVERY = ("If this install had a tenant before this upgrade, the new control-api pods stop with \"... already holds\n"
                    "data of another tenant ...\" while the old ones keep serving, and the database migrations have already run.")
PIN_IT = "Pin it: copy this id into tenant.id"
LICENCE = "PLATFORM_LICENCE_FILE"
LICENCE_PATH = "/var/run/secrets/platform-licence/licence.json"
CHECK = "platform-oidc-discovery-check"
HOSTED = ("staging", "prod-saas", "dedicated", "hybrid-control")
MIGRATE = ("--set", "migrations.enabled=true", "--set", "migrations.secretName=platform-migrate",
           "--set-string", "migrations.image=registry.example.invalid/migrate@sha256:" + "a" * 64)
GUIDE = ROOT / "docs" / "operator" / "identity-provider.md"
README = CHART / "README.md"
DOCKERFILE = ROOT / "Dockerfile"
CA_BUNDLE = "COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt"


def staging_render(*extra: str):
    """helm template of values-staging.yaml with extra arguments, the process returned (success or not)."""
    return helm_run(["template", "platform", str(CHART), "-f", str(CHART / "values-staging.yaml"), "--namespace", "platform-staging",
                     *extra])


def hook_weight(obj: dict) -> int:
    return int(obj["metadata"]["annotations"]["helm.sh/hook-weight"])


def hooks(docs: list[dict]) -> dict[tuple[str, str], dict]:
    return {(d["kind"], d["metadata"]["name"]): d for d in docs
            if "helm.sh/hook" in ((d.get("metadata") or {}).get("annotations") or {})}


def check_job(docs: list[dict]) -> dict | None:
    return objects(docs, "Job").get(CHECK)


def check_policy(docs: list[dict]) -> dict | None:
    return objects(docs, "NetworkPolicy").get(CHECK)


def render_without_group(topology: str) -> str:
    """The error of a render of values-<topology>.yaml whose idp block has no bootstrapAdminGroup line."""
    tmp = Path(tempfile.mkdtemp(prefix="identity-install-"))
    try:
        lines = (CHART / f"values-{topology}.yaml").read_text().splitlines(keepends=True)
        kept = [line for line in lines if not line.lstrip().startswith("bootstrapAdminGroup:")]
        if len(kept) != len(lines) - 1:
            raise AssertionError(f"values-{topology}.yaml has {len(lines) - len(kept)} bootstrapAdminGroup lines")
        values = tmp / "values.yaml"
        values.write_text("".join(kept))
        proc = helm_run(["template", "platform", str(CHART), "-f", str(values), "--namespace", f"platform-{topology}"])
        if proc.returncode == 0:
            raise AssertionError(f"render of values-{topology}.yaml without the group succeeded")
        return proc.stderr
    finally:
        shutil.rmtree(tmp)


def notes(topology: str, *extra: str) -> str:
    """The NOTES Helm prints after an install (client-side dry run: no cluster)."""
    proc = helm_run(["install", "platform", str(CHART), "--dry-run=client", "-f", str(CHART / f"values-{topology}.yaml"),
                     "--namespace", f"platform-{topology}", *extra])
    if proc.returncode != 0:
        raise AssertionError(f"dry-run install {topology} {extra} failed: {proc.stderr.strip()}")
    if "\nNOTES:\n" not in proc.stdout:
        raise AssertionError("no NOTES printed")
    return proc.stdout.split("\nNOTES:\n", 1)[1]


def upgrade_notes(topology: str, *extra: str) -> str:
    """NOTES as an upgrade renders them (.Release.IsUpgrade), offline: helm prints NOTES only for a release, so a
    temporary chart copy renders NOTES.txt's text into a ConfigMap under helm template --is-upgrade."""
    tmp = Path(tempfile.mkdtemp(prefix="identity-notes-"))
    try:
        chart = tmp / "platform"
        shutil.copytree(CHART, chart)
        text = (chart / "templates" / "NOTES.txt").read_text()
        (chart / "templates" / "NOTES.txt").unlink()
        (chart / "templates" / "_notes_probe.tpl").write_text('{{- define "probe.notes" -}}\n' + text + "{{- end }}\n")
        (chart / "templates" / "notes-probe.yaml").write_text(
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: notes-probe\ndata:\n"
            '  notes: {{ include "probe.notes" . | quote }}\n')
        proc = helm_run(["template", "platform", str(chart), "--is-upgrade", "-f", str(chart / f"values-{topology}.yaml"),
                         "--namespace", f"platform-{topology}", *extra])
        if proc.returncode != 0:
            raise AssertionError(f"upgrade render {topology} {extra} failed: {proc.stderr.strip()}")
        return objects(to_json(proc.stdout), "ConfigMap")["notes-probe"]["data"]["notes"]
    finally:
        shutil.rmtree(tmp)


class BootstrapGroupRenderTest(unittest.TestCase):
    def test_bootstrap_group_env(self) -> None:
        want = {"local": "admin", **{t: "agent-guard-admins" for t in HOSTED}}
        for topology in RENDERING:
            with self.subTest(topology=topology):
                env = values_of(api_env(render(topology)))
                self.assertEqual(env.get(GROUP), want.get(topology))
                if GROUP in env:
                    self.assertIn("CONTROL_API_OIDC_ISSUER", env, "the group renders only with OIDC")

    def test_bootstrap_group_absent_without_oidc(self) -> None:
        env = values_of(api_env(render("staging", "--set", "idp.protocol=saml")))
        self.assertNotIn(GROUP, env)
        self.assertNotIn("CONTROL_API_OIDC_ISSUER", env)

    def test_staging_render_requires_bootstrap_group(self) -> None:
        for topology in HOSTED:
            with self.subTest(topology=topology):
                err = render_without_group(topology)
                self.assertIn("idp.bootstrapAdminGroup required", err)
                self.assertNotIn("agent-guard-admins", err)

    def test_set_group_is_rendered_verbatim(self) -> None:
        env = values_of(api_env(render("staging", "--set", "idp.bootstrapAdminGroup=Platform Admins")))
        self.assertEqual(env[GROUP], "Platform Admins")
        # Kubernetes expands $(VAR) in env values and turns $$ into $: the pod sees the group exactly as set.
        env = values_of(api_env(render("staging", "--set-string", "idp.bootstrapAdminGroup=$(CONTROL_API_ENVIRONMENT)")))
        self.assertEqual(env[GROUP], "$$(CONTROL_API_ENVIRONMENT)")

    def test_schema_refuses_a_padded_group(self) -> None:
        for bad in (" admins", "admins ", "a" * 257, "a\x01b", "a\x7fb", "a\u0090b"):
            with self.subTest(bad=repr(bad[:12])):
                proc = staging_render("--set-string", f"idp.bootstrapAdminGroup={bad}")
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("bootstrapAdminGroup", proc.stderr)
        proc = staging_render("--set-string", "idp.bootstrapAdminGroup=" + "a" * 256)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_group_over_256_bytes_is_refused(self) -> None:
        # control-api counts bytes (at most 256); the schema counts characters: 129 two-byte characters are 258 bytes.
        proc = staging_render("--set-string", "idp.bootstrapAdminGroup=" + "\u00e9" * 129)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("idp.bootstrapAdminGroup is over 256 bytes", proc.stderr)
        proc = staging_render("--set-string", "idp.bootstrapAdminGroup=" + "\u00e9" * 128)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_empty_group_reaches_the_required_message(self) -> None:
        proc = staging_render("--set-string", "idp.bootstrapAdminGroup=")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("idp.bootstrapAdminGroup required", proc.stderr)
        self.assertNotIn(GROUP, values_of(api_env(render("local", "--set-string", "idp.bootstrapAdminGroup="))))

    def test_hosted_issuer_must_be_https(self) -> None:
        for topology in HOSTED:
            with self.subTest(topology=topology):
                proc = helm_run(["template", "platform", str(CHART), "-f", str(CHART / f"values-{topology}.yaml"),
                                 "--namespace", f"platform-{topology}", "--set", "idp.issuer=http://idp.example.invalid/realms/x"])
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("idp.issuer must be an https URL outside topologies local and ci", proc.stderr)
        self.assertTrue(values_of(api_env(render("local")))["CONTROL_API_OIDC_ISSUER"].startswith("http://"),
                        "local keeps its http test IdP")

    def test_demo_overlays_mark_the_group(self) -> None:
        for topology in ("dedicated", "hybrid-control"):
            with self.subTest(topology=topology):
                text = (CHART / f"values-{topology}.yaml").read_text()
                self.assertRegex(text, r"\n  # demo value: set your own admin group; its members are admin at every sign-in\.\n"
                                       r"  bootstrapAdminGroup: agent-guard-admins\n")


class ExtraScopesRenderTest(unittest.TestCase):
    def test_extra_scopes_env(self) -> None:
        self.assertEqual(values_of(api_env(render("staging", "--set", "idp.extraScopes={groups}"))).get(SCOPES), "groups")
        self.assertEqual(values_of(api_env(render("staging", "--set", "idp.extraScopes={groups,placeholder-scope}"))).get(SCOPES),
                         "groups,placeholder-scope")
        for topology in RENDERING:
            with self.subTest(topology=topology):
                self.assertNotIn(SCOPES, values_of(api_env(render(topology))))
        self.assertNotIn(SCOPES, values_of(api_env(render("staging", "--set", "idp.protocol=saml", "--set", "idp.extraScopes={groups}"))))

    def test_schema_refuses_bad_extra_scopes(self) -> None:
        def refused(*values: str) -> bool:
            proc = helm_run(["template", "platform", str(CHART), "-f", str(CHART / "values-staging.yaml"),
                             "--namespace", "platform-staging", "--set-json", "idp.extraScopes=" + json.dumps(list(values))])
            return proc.returncode != 0 and "extraScopes" in proc.stderr
        for bad in (("$(OBJECT_STORE_BUCKET)",), ("OpenID",), ("profile",), ("EMAIL",), ("a\\b",), ("a b",), ('a"b',), ("a,b",), ("a" * 65,),
                    ("groups", "groups"), tuple(f"s{i}" for i in range(9))):
            with self.subTest(bad=bad[0][:16], n=len(bad)):
                self.assertTrue(refused(*bad))
        for good in (("a" * 64,), tuple(f"s{i}" for i in range(8)), ("openid-extra",)):
            with self.subTest(good=good[0][:16], n=len(good)):
                self.assertFalse(refused(*good))


class DiscoveryHookRenderTest(unittest.TestCase):
    def test_discovery_hook_renders_before_migrate(self) -> None:
        docs = render("staging", *MIGRATE)
        job, policy = check_job(docs), check_policy(docs)
        self.assertIsNotNone(job)
        self.assertIsNotNone(policy)
        for obj in (job, policy):
            self.assertEqual(obj["metadata"]["annotations"]["helm.sh/hook"], "pre-install,pre-upgrade")
        # The Job and its log stay until the next install or upgrade; the policy goes once every hook succeeded.
        self.assertEqual(job["metadata"]["annotations"]["helm.sh/hook-delete-policy"], "before-hook-creation")
        self.assertEqual(policy["metadata"]["annotations"]["helm.sh/hook-delete-policy"], "before-hook-creation,hook-succeeded")
        self.assertEqual((hook_weight(policy), hook_weight(job)), (-31, -30))
        others = [hook_weight(h) for key, h in hooks(docs).items() if key[1] != CHECK]
        self.assertEqual(sorted(others), [-20, -10], "the migrate hooks (NetworkPolicy, Job) render")
        self.assertLess(hook_weight(job), min(others), "the check runs before every other hook")
        spec = job["spec"]
        self.assertEqual((spec["backoffLimit"], spec["activeDeadlineSeconds"]), (0, 180))
        self.assertEqual(spec["template"]["metadata"]["labels"], {"app.kubernetes.io/version": job["metadata"]["labels"]["app.kubernetes.io/version"],
                                                                 "platform.agentguard.pingalert.io/topology": "staging"})
        pod = spec["template"]["spec"]
        self.assertEqual(pod["restartPolicy"], "Never")
        self.assertIs(pod["automountServiceAccountToken"], False)
        self.assertEqual(pod["securityContext"], {"runAsNonRoot": True, "runAsUser": 10001, "seccompProfile": {"type": "RuntimeDefault"}})
        [container] = pod["containers"]
        self.assertEqual(container["image"], api_pod(docs)["containers"][0]["image"])
        self.assertEqual(container["args"], ["--mode=check-oidc-discovery"])
        self.assertEqual(values_of(env_of(container)), {"CONTROL_API_OIDC_ISSUER": "https://idp.staging.example.invalid/local"})
        self.assertNotIn("volumeMounts", container, "the check reads no Secret")
        self.assertEqual(container["resources"], {"requests": {"cpu": "10m", "memory": "32Mi"}, "limits": {"memory": "64Mi"}})
        ctx = container["securityContext"]
        self.assertEqual((ctx["allowPrivilegeEscalation"], ctx["readOnlyRootFilesystem"], ctx["capabilities"]["drop"]),
                         (False, True, ["ALL"]))
        pspec = policy["spec"]
        self.assertEqual(pspec["podSelector"], {"matchLabels": {"batch.kubernetes.io/job-name": CHECK}})
        self.assertEqual(pspec["ingress"], [])
        ports = sorted((p["port"], p.get("protocol")) for rule in pspec["egress"] for p in rule.get("ports") or [])
        self.assertEqual(ports, [(53, "TCP"), (53, "UDP"), (443, "TCP")])

    def test_discovery_hook_port_follows_issuer(self) -> None:
        docs = render("staging", "--set", "idp.issuer=https://idp.example.invalid:8443/realms/x")
        ports = sorted(p["port"] for rule in check_policy(docs)["spec"]["egress"] for p in rule.get("ports") or [])
        self.assertEqual(ports, [53, 53, 8443])
        self.assertEqual(values_of(env_of(check_job(docs)["spec"]["template"]["spec"]["containers"][0])),
                         {"CONTROL_API_OIDC_ISSUER": "https://idp.example.invalid:8443/realms/x"})

    def test_no_discovery_hook_without_oidc(self) -> None:
        cases = [("ci",), ("hybrid-dp",), ("staging", "--set", "idp.protocol=saml"), ("dedicated", "--set", "idp.protocol=saml")]
        for case in cases:
            with self.subTest(case=case):
                docs = render(*case)
                self.assertIsNone(check_job(docs))
                self.assertIsNone(check_policy(docs))

    def test_no_discovery_hook_in_local(self) -> None:
        docs = render("local")
        self.assertIn("CONTROL_API_OIDC_ISSUER", values_of(api_env(docs)), "local renders OIDC")
        self.assertIsNone(check_job(docs))
        self.assertIsNone(check_policy(docs))

    def test_hook_follows_control_api_oidc(self) -> None:
        for topology in RENDERING:
            with self.subTest(topology=topology):
                docs = render(topology)
                oidc_on = "CONTROL_API_OIDC_ISSUER" in values_of(api_env(docs))
                want = oidc_on and topology not in ("local", "ci")
                self.assertEqual(check_job(docs) is not None, want)
                self.assertEqual(check_policy(docs) is not None, want)
        self.assertEqual({t for t in RENDERING if check_job(render(t))}, set(HOSTED))
        self.assertIn("airgap", TOPOLOGIES)


class NotesRenderTest(unittest.TestCase):
    def test_notes_print_redirect_uri_and_scopes(self) -> None:
        text = notes("staging", "--set", "ingress.enabled=true", "--set", "ingress.host=console.example.invalid")
        self.assertIn("Redirect URI:  https://console.example.invalid/auth/callback", text)
        self.assertIn("Sign-out URL:  https://console.example.invalid/", text)
        self.assertIn("Scope:         openid profile email (the ID token itself must carry the claims below)", text)
        self.assertIn("ID token:      groups (matched exactly against idp.bootstrapAdminGroup and the role mapping), and name,", text)
        self.assertNotIn("tenant_id (your", text, "no tenant_id claim is asked for")
        self.assertIn(f"Tenant:        {derived_for('staging')} (this install's one tenant", text)
        self.assertIn(PIN_IT, text)
        self.assertIn("Register agents and SCIM tokens under this tenant id.", text)
        self.assertNotIn(UPGRADE_WARNING, text, "an install is not an upgrade")
        self.assertIn('First sign-in: open https://console.example.invalid/ and sign in as a member of "agent-guard-admins"', text)
        self.assertIn("https://console.example.invalid/auth/setup-status", text)
        self.assertIn("docs/operator/identity-provider.md", text)

    def test_notes_without_ingress_name_the_origin_to_use(self) -> None:
        text = notes("staging", "--set", "ingress.enabled=false")
        self.assertIn("Redirect URI:  https://<your public host>/auth/callback", text)
        self.assertIn("ingress.enabled is false", text)

    def test_notes_local_take_the_tenant_from_the_claim(self) -> None:
        text = notes("local")
        self.assertIn("Tenant:        taken from each ID token's tenant_id claim (topology local without tenant.id)", text)
        self.assertNotIn("Register agents and SCIM tokens under this tenant id.", text)

    def test_notes_print_extra_scopes(self) -> None:
        text = notes("staging", "--set", "idp.extraScopes={groups,placeholder-scope}")
        self.assertIn("Scope:         openid profile email groups placeholder-scope (", text)

    def test_notes_warn_on_upgrade_without_tenant_id(self) -> None:
        # NOTES print after the upgrade is applied: the warning is a recovery aid, and the derived id is not advice to pin.
        text = upgrade_notes("staging")
        self.assertIn(UPGRADE_WARNING, text)
        self.assertIn(UPGRADE_RECOVERY, text)
        self.assertIn("and run helm upgrade again", text)
        self.assertIn("kubectl -n platform-staging logs deploy/control-api", text)
        self.assertIn(f"Tenant:        {derived_for('staging')} (derived because tenant.id is not set:", text)
        self.assertNotIn(PIN_IT, text)
        self.assertNotIn("Register agents and SCIM tokens under this tenant id.", text)
        pinned = upgrade_notes("staging", "--set", "tenant.id=" + derived_for("staging"))
        self.assertNotIn(UPGRADE_WARNING, pinned)
        self.assertIn(f"Tenant:        {derived_for('staging')} (this install's one tenant", pinned)
        self.assertNotIn(UPGRADE_WARNING, upgrade_notes("local"), "local signs in by the claim")

    def test_notes_without_oidc_say_so(self) -> None:
        text = notes("staging", "--set", "idp.protocol=saml")
        self.assertIn("No OIDC identity provider is configured", text)
        self.assertNotIn("Redirect URI", text)


class LicenceRenderTest(unittest.TestCase):
    def test_licence_secret_mounts_into_control_api_and_shadow_sync(self) -> None:
        docs = render("dedicated", *SHADOW_ON, "--set", "licence.secretName=agent-guard-licence")
        spec = api_pod(docs)
        container = spec["containers"][0]
        self.assertEqual(values_of(env_of(container))[LICENCE], LICENCE_PATH)
        mount = mounts_of(container)["platform-licence"]
        self.assertEqual((mount["mountPath"], mount.get("readOnly")), ("/var/run/secrets/platform-licence", True))
        volume = volumes_of(spec)["platform-licence"]["secret"]
        self.assertEqual((volume["secretName"], volume["items"]), ("agent-guard-licence", [{"key": "licence.json", "path": "licence.json"}]))
        cron = objects(docs, "CronJob").get("platform-shadow-sync")
        self.assertIsNotNone(cron)
        job = cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]
        self.assertEqual(values_of(env_of(job["containers"][0]))[LICENCE], LICENCE_PATH)
        self.assertEqual(mounts_of(job["containers"][0])["platform-licence"]["readOnly"], True)
        self.assertEqual(volumes_of(job)["platform-licence"]["secret"],
                         {"secretName": "agent-guard-licence", "items": [{"key": "licence.json", "path": "licence.json"}]})

    def test_no_licence_by_default(self) -> None:
        for topology in RENDERING:
            with self.subTest(topology=topology):
                docs = render(topology)
                self.assertNotIn(LICENCE, values_of(api_env(docs)))
                self.assertNotIn("platform-licence", volumes_of(api_pod(docs)))


class ReleaseImageTest(unittest.TestCase):
    def test_release_image_trusts_public_cas(self) -> None:
        # The hook and sign-in fetch the issuer over https from the release image (FROM scratch): its final stage
        # carries the build image's CA bundle, where Go looks for system roots.
        stages = re.split(r"(?m)^FROM ", DOCKERFILE.read_text())
        self.assertTrue(stages[-1].startswith("scratch"), "the final stage is scratch")
        self.assertIn("\n" + CA_BUNDLE + "\n", stages[-1])


class OperatorGuideTest(unittest.TestCase):
    def setUp(self) -> None:
        self.guide = GUIDE.read_text(encoding="utf-8")

    def assertSays(self, needle: str, text: str) -> None:
        """needle is in text, line breaks and indentation aside (the guide wraps at 120 columns)."""
        flat = " ".join(text.split())
        if " ".join(needle.split()) not in flat:
            self.fail(f"{needle!r} not found in the guide text")

    def section(self, start: str, end: str | None = None) -> str:
        return self.guide[self.guide.index(start):self.guide.index(end) if end else None]

    def test_guide_names_every_install_value(self) -> None:
        for value in ("idp.protocol", "idp.issuer", "idp.clientID", "idp.secretName", "idp.bootstrapAdminGroup",
                      "client-secret", "licence.secretName", "licence.json", "session.idleTTL", "session.absoluteTTL"):
            with self.subTest(value=value):
                self.assertIn(value, self.guide)
        values = self.section("## 3. Install values", "## 4. The discovery check")
        for needle in ("control-api-role-map", "--from-file=role-map.json=", '{"groups":{"agent-guard-auditors":"auditor"}}',
                       "seeds each tenant's first role mapping once",
                       "Never map the bootstrap admin group in it: control-api refuses to start, at every start",
                       "--from-file=client-secret=/dev/stdin", "read -rs", "Never put the client secret on a command line",
                       "an https URL"):
            with self.subTest(needle=needle):
                self.assertSays(needle, values)
        self.assertNotIn("--from-literal", self.guide)

    def test_guide_covers_each_idp_trap(self) -> None:
        for needle in ("### Microsoft Entra ID", "overage", "object ids", "### Okta", "Groups claim filter",
                       "### Google Workspace", "no group membership", "### Keycloak", "**Full group path** on",
                       "`/agent-guard-admins`", "**Default**", "no boundary", "### Other OIDC providers",
                       "`openid profile email`", "grant admin consent", "invalid_scope", "Assignment required",
                       "**Internal**", "Accounts in this organizational directory only",
                       "assign the bootstrap admin group and every mapped group to the enterprise application",
                       "**Matches regex**", "hosted domain", "no automatic account creation", "dedicated realm",
                       "self-registration off alone is not enough"):
            with self.subTest(needle=needle):
                self.assertSays(needle, self.guide)
        admin = self.section("- **The admin group.**", "- **Who may sign in.**")
        for needle in ("only your IdP admins change", "security group", "never a public Microsoft 365 group",
                       "unique across every group source", "Never use a default or everyone group", "Keep it small",
                       "only IdP membership or `helm upgrade` removes"):
            with self.subTest(needle=needle):
                self.assertSays(needle, admin)

    def test_guide_asks_for_no_tenant_claim(self) -> None:
        self.assertIn("Send no `tenant_id` claim.", self.guide)
        self.assertIn("identity.login_tenant_refused", self.guide)
        for gone in ("ID token claim `tenant_id`", "Hardcoded claim", "`tenant_id` as a custom claim", "`tenant_id` as above",
                     "adds `groups` and `tenant_id`"):
            with self.subTest(gone=gone):
                self.assertNotIn(gone, self.guide)

    def test_guide_explains_extra_scopes(self) -> None:
        for needle in ("a claim that grants a role or names a tenant must come from a mapper that is always in the ID token, "
                       "or from a scope listed in `idp.extraScopes`; never from an Optional scope the install does not request",
                       "sign in with a test user and check the role it gets before you close the change",
                       "Do not list `offline_access`", "Never put anything sensitive in a scope name",
                       "or remove the scope you added to `idp.extraScopes` and run `helm upgrade`"):
            with self.subTest(needle=needle[:40]):
                self.assertSays(needle.lower(), self.guide.lower())
        self.assertNotIn("never tie", self.guide.lower())
        comment = (CHART / "values.yaml").read_text()
        self.assertSays("never from an Optional scope the install does not request", comment)

    def test_guide_upgrade_steps(self) -> None:
        section = self.guide[self.guide.index("## 9. Upgrading"):]
        checklist = ["1. **Grant `profile` and `email`**", "2. **Set `idp.bootstrapAdminGroup`**", "3. **Set `tenant.id`**",
                     "4. **Preview**", "5. **Migrate first if `migrations.enabled` is `false`**", "6. **Upgrade**",
                     "7. **Sign in**", "8. **With SCIM, look for what earlier deactivations left**"]
        positions = [section.index(n) for n in checklist]
        self.assertEqual(positions, sorted(positions))
        for needle in ("set `tenant.id` to that tenant's id", "`GET /auth/session`", "SELECT id, slug FROM tenants",
                       "sets `tenant.id` to that claim's value", "already holds data of another tenant",
                       "remove the bootstrap admin group from the `control-api-role-map` Secret",
                       "**Before** `helm upgrade`", "--dry-run=server", "helm get notes <release>",
                       "helm upgrade <release> <chart> -n <namespace> -f <your values file>", "--rollback-on-failure",
                       "`--atomic`", "kubectl -n <namespace> logs deploy/control-api", "the database migrations have already run",
                       "identity.oidc.callback_error", "`helm rollback`"):
            with self.subTest(needle=needle):
                self.assertSays(needle, section)
        self.assertNotIn("--reuse-values", self.guide)
        self.assertSays("kubectl -n <namespace> logs deploy/control-api", self.section("## 5. First sign-in", "## 6. The licence"))
        values = self.guide[self.guide.index("## 3. Install values"):self.guide.index("## 4. The discovery check")]
        for value in ("`tenant.id`", "`tenant.organizationName`", "`idp.extraScopes`", "Pin it"):
            self.assertIn(value, values)

    def test_guide_ends_live_sessions_after_lowering_ttls(self) -> None:
        self.assertIn("**After lowering either value, live sessions keep part of the old lifetime:**", self.guide)
        self.assertIn("applies to each live session at its next request", self.guide)
        self.assertIn("applies only to sessions signed in after the upgrade", self.guide)
        self.assertIn("POST /auth/sessions/revoke-all", self.guide)
        self.assertIn("POST /v1/principals/{id}/sessions/revoke", self.guide)
        self.assertIn('--scan --pattern "session:session:*"', self.guide)
        self.assertIn("Never delete `session:opaque:*`", self.guide)

    def test_guide_ends_one_persons_sessions_during_an_audit_outage(self) -> None:
        section = self.guide[self.guide.index("## 8. End one person's sessions while the audit database is down"):]
        order = ["1. **Block the person in the IdP first**", "2. **If the person is provisioned by SCIM**",
                 "3. **Delete their sessions from Valkey.**", "end-sessions.lua"]
        positions = [section.index(n) for n in order]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("This is not audited", section)
        self.assertSays("Session ids and session keys are live credentials: never copy one into a ticket or change log", section)
        self.assertSays("record the principal id, the tenant and the count", section)
        for script in ("find-principal.lua", "end-sessions.lua"):
            self.assertIn(f"-x SCRIPT LOAD' < {script}", section)
        self.assertIn('redis.call("DEL", base .. "set:" .. person)', section)
        self.assertIn("return ended", section)
        # Nothing in the procedure prints a session record or id on the operator's screen.
        for line in section.splitlines():
            if "valkey-cli" in line:
                self.assertNotRegex(line, r"\b(GET|SMEMBERS)\b.*session:session", line)
        self.assertNotIn("`GET` each", section)
        # Step c checks without the scripts: a count of the person's index keys and the size of their set.
        self.assertSays("c. Check without the scripts. Both commands must print `0`", section)
        self.assertIn('--scan --pattern "session:session:t/<tenant>/p/<principal>/*"', section)
        self.assertIn("SCARD session:session:set:t/<tenant>/p/<principal>'", section)
        scans = [line for line in section.splitlines() if "--scan" in line]
        self.assertEqual(len(scans), 1, scans)
        self.assertTrue(scans[0].endswith("| wc -l'"), f"the scan prints key names: {scans[0]}")

    def test_guide_explains_the_licence_as_install_config(self) -> None:
        section = self.guide[self.guide.index("## 6. The licence"):self.guide.index("## 7. Session lifetime")]
        for needle in ("like the IdP values", "--from-file=licence.json=", "licence:\n     secretName: agent-guard-licence-2027",
                       "-f <your values file>", "read once, at start", "GET /v1/edition", "ContainerCreating",
                       "the old pods keep serving", "`client-secret`"):
            with self.subTest(needle=needle):
                self.assertSays(needle, section)

    def test_guide_and_notes_agree_on_the_redirect_uri(self) -> None:
        self.assertIn("`https://<your origin>/auth/callback`", self.guide)
        self.assertIn("/auth/callback", (CHART / "templates" / "NOTES.txt").read_text())

    def test_chart_readme_links_the_guide(self) -> None:
        readme = README.read_text(encoding="utf-8")
        self.assertIn("(../../../docs/operator/identity-provider.md)", readme)
        for value in ("idp.bootstrapAdminGroup", "licence.secretName", "`https://<ingress.host>/auth/callback`",
                      "`https://<ingress.host>/`"):
            self.assertIn(value, readme)

    def test_guide_discovery_check_rows(self) -> None:
        section = self.section("## 4. The discovery check", "## 5. First sign-in")
        for needle in ("an IdP whose certificate is signed by a private CA is not supported yet",
                       "egress only through an HTTP proxy", "helm uninstall <release>", "helm upgrade --install",
                       "`BackoffLimitExceeded` or `DeadlineExceeded`",
                       "kubectl -n <namespace> describe job/platform-oidc-discovery-check",
                       "kubectl -n <namespace> describe pod -l batch.kubernetes.io/job-name=platform-oidc-discovery-check",
                       "only on an upgrade", "Never use `--no-hooks`", "skips the database migrations",
                       "Re-run `helm upgrade` once it answers", "idp.issuer must be an https URL outside topologies local and ci",
                       "within 3 minutes"):
            with self.subTest(needle=needle):
                self.assertSays(needle, section)

    def test_guide_first_sign_in_wording(self) -> None:
        section = self.section("## 5. First sign-in", "## 6. The licence")
        self.assertSays("an unmapped group's members have a session with no role; every role-gated page and API refuses them",
                      section)


if __name__ == "__main__":
    unittest.main()
