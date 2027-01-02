#!/usr/bin/env python3
"""Install tenant render tests: a self-hosted install owns one tenant. tenant.id (else an id derived from the release
namespace and name and the IdP app's issuer and client id) renders CONTROL_API_INSTALL_TENANT_ID wherever control-api renders OIDC outside local and ci;
tenant.organizationName renders CONTROL_API_INSTALL_ORGANIZATION_NAME. Run:
  python3 -m unittest scripts/helm/install_tenant_render_test.py -v
"""
from __future__ import annotations

import hashlib
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from control_api_demo_render_test import (CHART, api_env, helm_run, render, render_error, schema_refused, to_json,  # noqa: E402
                                         values_of)

TENANT, ORG = "CONTROL_API_INSTALL_TENANT_ID", "CONTROL_API_INSTALL_ORGANIZATION_NAME"
UUIDV7 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
EXPLICIT = "018f6b2a-7c3e-7a11-8b4d-00000000a001"
INSTALL_TOPOLOGIES = ("staging", "prod-saas", "dedicated", "hybrid-control")


# The IdP app of each overlay that renders OIDC (values-<topology>.yaml idp.issuer and idp.clientID).
APPS = {
    "staging": ("https://idp.staging.example.invalid/local", "agent-guard-staging"),
    "prod-saas": ("https://idp.prod-saas.example.invalid/local", "agent-guard-prod-saas"),
    "dedicated": ("https://idp.dedicated-customer.example.invalid", "agent-guard"),
    "hybrid-control": ("https://idp.hybrid-customer.example.invalid", "agent-guard"),
}


def derived(namespace: str, release: str, issuer: str, client: str) -> str:
    """The chart's platform.installTenantID for an empty tenant.id."""
    seed = f"agent-guard/install-tenant/v1:{namespace}/{release}/{issuer.rstrip('/')}/{client}"
    h = hashlib.sha256(seed.encode()).hexdigest()
    return f"{h[0:8]}-{h[8:12]}-7{h[12:15]}-8{h[15:18]}-{h[18:30]}"


def derived_for(topology: str, release: str = "platform") -> str:
    return derived(f"platform-{topology}", release, *APPS[topology])


def install_env(topology: str, *extra: str) -> dict[str, str | None]:
    env = values_of(api_env(render(topology, *extra)))
    return {k: v for k, v in env.items() if k in (TENANT, ORG)}


def release_env(release: str, topology: str) -> dict[str, str | None]:
    """install_env for another release name in the same namespace."""
    proc = helm_run(["template", release, str(CHART), "-f", str(CHART / f"values-{topology}.yaml"),
                     "--namespace", f"platform-{topology}"])
    if proc.returncode != 0:
        raise AssertionError(f"render of release {release} failed: {proc.stderr.strip()}")
    env = values_of(api_env(to_json(proc.stdout)))
    return {k: v for k, v in env.items() if k in (TENANT, ORG)}


class InstallTenantRenderTest(unittest.TestCase):
    def test_install_tenant_renders_outside_local_and_ci(self) -> None:
        for topology in INSTALL_TOPOLOGIES:
            with self.subTest(topology=topology):
                env = values_of(api_env(render(topology)))
                self.assertEqual(APPS[topology], (env["CONTROL_API_OIDC_ISSUER"], env["CONTROL_API_OIDC_CLIENT_ID"]))
                want = derived_for(topology)
                self.assertRegex(want, UUIDV7)
                self.assertEqual(install_env(topology), {TENANT: want})

    def test_derived_id_is_stable_and_per_release(self) -> None:
        first = install_env("staging")[TENANT]
        self.assertEqual(first, derived_for("staging"))
        self.assertEqual(install_env("staging", "--set", "tenant.organizationName=Acme Research")[TENANT], first)
        self.assertEqual(install_env("staging", "--set", "ingress.enabled=true")[TENANT], first)
        issuer, client = APPS["staging"]
        self.assertEqual(install_env("staging", "--set", f"idp.issuer={issuer}/")[TENANT], first)
        ids = {first}
        for case, want, got in (
            ("namespace", derived("platform-other", "platform", issuer, client),
             install_env("staging", "--namespace", "platform-other")[TENANT]),
            ("release", derived_for("staging", "other"), release_env("other", "staging")[TENANT]),
            ("issuer", derived("platform-staging", "platform", "https://idp.other.example.invalid/local", client),
             install_env("staging", "--set", "idp.issuer=https://idp.other.example.invalid/local")[TENANT]),
            ("client", derived("platform-staging", "platform", issuer, "agent-guard-other"),
             install_env("staging", "--set", "idp.clientID=agent-guard-other")[TENANT]),
        ):
            with self.subTest(changed=case):
                self.assertEqual(got, want)
                self.assertNotIn(got, ids)
                ids.add(got)

    def test_explicit_id_wins(self) -> None:
        self.assertEqual(install_env("staging", "--set", f"tenant.id={EXPLICIT}"), {TENANT: EXPLICIT})

    def test_organization_name_renders_when_set(self) -> None:
        env = install_env("prod-saas", "--set", "tenant.organizationName=Acme Research")
        self.assertEqual(env, {TENANT: derived_for("prod-saas"), ORG: "Acme Research"})

    def test_local_and_ci_keep_the_claim_unless_id_is_set(self) -> None:
        for topology in ("local", "ci"):
            with self.subTest(topology=topology):
                self.assertEqual(install_env(topology), {})
        self.assertEqual(install_env("local", "--set", f"tenant.id={EXPLICIT}"), {TENANT: EXPLICIT})

    def test_no_install_tenant_without_oidc(self) -> None:
        self.assertEqual(install_env("hybrid-dp"), {})
        self.assertEqual(install_env("staging", "--set", "idp.protocol=saml"), {})
        self.assertEqual(install_env("ci", "--set", f"tenant.id={EXPLICIT}"), {})

    def test_schema_refuses_bad_values(self) -> None:
        for flag, pointer in (
            ("tenant.id=default", "/tenant/id"),
            (f"tenant.id={EXPLICIT.upper()}", "/tenant/id"),
            ("tenant.id=018f6b2a-7c3e-4a11-8b4d-00000000a001", "/tenant/id"),
            ("tenant.organizationName= Acme", "/tenant/organizationName"),
            ("tenant.organizationName=Acme\tResearch", "/tenant/organizationName"),
            ("tenant.organizationName=Acme\nResearch", "/tenant/organizationName"),
            ("tenant.organizationName=Acme\u202eResearch", "/tenant/organizationName"),
            ("tenant.organizationName=Acme\u00a0Research", "/tenant/organizationName"),
            ("tenant.organizationName=" + "a" * 257, "/tenant/organizationName"),
            ("tenant.zzUnknown=x", "/tenant"),
        ):
            with self.subTest(flag=flag[:40]):
                self.assertTrue(schema_refused(render_error("staging", "--set", flag), pointer), flag[:40])
        self.assertEqual(install_env("staging", "--set", "tenant.organizationName=" + "a" * 256)[ORG], "a" * 256)


if __name__ == "__main__":
    unittest.main()
