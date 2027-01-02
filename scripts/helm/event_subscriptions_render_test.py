#!/usr/bin/env python3
"""Render tests: tenant event subscriptions (controlApi.eventSubscriptions, outboxPublisher.webhooks) and the Tool
Gateway's trusted issuers (agp.tools.gateway.trustedIssuers).

All three are off in every committed values file. One list, controlApi.eventSubscriptions.allowedHosts, reaches both
control-api (which hosts a tenant may subscribe) and the publisher (which hosts it may send to). Renders use the pinned
helm on PATH and --kube-version 1.37.0; a missing helm fails the suite, never skips it. Run:
  python3 -B scripts/helm/event_subscriptions_render_test.py
"""
from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import platform_toolgw_render_test as toolgw  # noqa: E402
from shadow_sync_render_test import CHART, ROOT, TOPOLOGIES, control_api, docs, helm_template, one, values_args  # noqa: E402

IMAGE = "registry.example.invalid/outbox-publisher@sha256:" + "a" * 64
TENANT = "018f6b2a-7c3e-7a11-8b4d-000000000001"
HOSTS = ["hooks.example.com:443", "events.example.org:8443", "siem.example.net:8443"]
TOKEN_HOST = "login.microsoftonline.com:443"
SECRET_DIR = "/var/run/secrets/outbox-webhooks"
NEW_NAMES = ("CONTROL_API_EVENT_SUBSCRIPTION_ALLOWED_HOSTS", "OUTBOX_WEBHOOK", "TOOLGW_TRUSTED_ISSUERS", "outbox-webhooks")
ALLOWED = ["--set", "controlApi.eventSubscriptions.allowedHosts={" + ",".join(HOSTS) + "}"]
PUBLISHER = ["--set", "outboxPublisher.enabled=true", "--set-string", f"outboxPublisher.image={IMAGE}", "--set", "outboxPublisher.secretName=outbox",
             "--set", "outboxPublisher.sinkURL=https://sink.example.invalid/events", "--set", "outboxPublisher.sinkAllowedHost=sink.example.invalid"]
WEBHOOKS = ["--set", "outboxPublisher.webhooks.enabled=true", "--set", "outboxPublisher.webhooks.secretName=event-signing"]
PINNED_TENANT = ["--set", f"tenant.id={TENANT}"]
PUBLIC_PEER = [{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16"]}}]


def publisher(objects: list[dict]) -> tuple[dict, dict, dict, list[dict]]:
    """The publisher's container env, volumes by name, mounts by name and NetworkPolicy egress rules."""
    pod = one(objects, "Deployment", "outbox-publisher")["spec"]["template"]["spec"]
    (container,) = pod["containers"]
    return ({e["name"]: e.get("value") for e in container["env"]}, {v["name"]: v for v in pod["volumes"]},
            {m["name"]: m for m in container["volumeMounts"]}, one(objects, "NetworkPolicy", "outbox-publisher")["spec"]["egress"])


def comparable(objects: list[dict]) -> list[dict]:
    """The rendered objects without the Secrets (local and ci generate their passwords at each render) and without the
    ConfigMap that carries the values fragments' own text."""
    return [o for o in objects if o["kind"] != "Secret" and (o["kind"], o["metadata"]["name"]) != ("ConfigMap", "platform-p3-values")]


class EventSubscriptionsRenderTest(unittest.TestCase):
    def render_ok(self, args: list[str]) -> list[dict]:
        result = helm_template(args)
        self.assertEqual(result.returncode, 0, f"helm template {args} failed: {result.stderr}")
        return docs(result)

    def assert_refused(self, args: list[str], message: str) -> None:
        result = helm_template(args)
        self.assertNotEqual(result.returncode, 0, f"helm template rendered; expected {message!r}")
        self.assertIn(message, result.stderr)

    def test_defaults_render_unchanged(self) -> None:
        defaults = yaml.safe_load((CHART / "values.yaml").read_text())
        self.assertEqual(defaults["controlApi"]["eventSubscriptions"], {"allowedHosts": []})
        self.assertEqual(defaults["outboxPublisher"]["webhooks"], {"enabled": False, "secretName": "", "tokenHosts": []})
        gateway = yaml.safe_load((CHART / "values-fragments" / "agp-tools.yaml").read_text())["agp"]["tools"]["gateway"]
        self.assertEqual(gateway["trustedIssuers"], {"enabled": False, "egressPorts": [443]})
        # Settings that go with a switch change nothing while the switch is off.
        idle = ["--set", "outboxPublisher.webhooks.secretName=event-signing", "--set", "outboxPublisher.webhooks.tokenHosts={" + TOKEN_HOST + "}",
                "--set", "agp.tools.enabled=false", "--set", "agp.tools.gateway.trustedIssuers.egressPorts={8443}"]
        for topology in TOPOLOGIES:
            for extra in ([], [] if topology == "airgap" else PUBLISHER):
                with self.subTest(topology=topology, publisher=bool(extra)):
                    plain = comparable(self.render_ok(values_args(topology) + extra))
                    text = json.dumps(plain)
                    self.assertEqual([name for name in NEW_NAMES if name in text], [], "a default render names a new setting")
                    self.assertEqual(comparable(self.render_ok(values_args(topology) + extra + idle)), plain)

    def test_allowed_hosts_reach_both_workloads(self) -> None:
        joined = ",".join(HOSTS)
        objects = self.render_ok(values_args("dedicated") + ALLOWED + PUBLISHER + WEBHOOKS)
        env, _, _, egress = control_api(objects)
        self.assertEqual(env.get("CONTROL_API_EVENT_SUBSCRIPTION_ALLOWED_HOSTS"), joined)
        sender, _, _, _ = publisher(objects)
        self.assertEqual((sender.get("OUTBOX_WEBHOOKS_ENABLED"), sender.get("OUTBOX_WEBHOOK_ALLOWED_HOSTS")), ("true", joined))
        # Creating a subscription never touches the network: control-api gets no new egress.
        self.assertEqual(egress, control_api(self.render_ok(values_args("dedicated")))[3])
        # control-api alone may have the list; the publisher then keeps delivery off.
        objects = self.render_ok(values_args("dedicated") + ALLOWED + PUBLISHER)
        self.assertEqual(control_api(objects)[0].get("CONTROL_API_EVENT_SUBSCRIPTION_ALLOWED_HOSTS"), joined)
        self.assertEqual([name for name in publisher(objects)[0] if "WEBHOOK" in name], [])
        # A vendor's token host goes on the publisher's list only: on control-api's a tenant could name it as an endpoint.
        objects = self.render_ok(values_args("dedicated") + ALLOWED + PUBLISHER + WEBHOOKS + ["--set", "outboxPublisher.webhooks.tokenHosts={" + TOKEN_HOST + "}"])
        self.assertEqual(control_api(objects)[0]["CONTROL_API_EVENT_SUBSCRIPTION_ALLOWED_HOSTS"], joined, "a token host reached control-api's list")
        self.assertEqual(publisher(objects)[0]["OUTBOX_WEBHOOK_ALLOWED_HOSTS"], joined + "," + TOKEN_HOST)

    def test_webhooks_need_hosts_and_secret(self) -> None:
        base = values_args("dedicated")
        self.assert_refused(base + PUBLISHER + WEBHOOKS, "outboxPublisher.webhooks.enabled requires controlApi.eventSubscriptions.allowedHosts")
        self.assert_refused(base + ALLOWED + PUBLISHER + WEBHOOKS[:2], "outboxPublisher.webhooks.enabled requires outboxPublisher.webhooks.secretName")
        self.assert_refused(base + ALLOWED + WEBHOOKS, "outboxPublisher.webhooks.enabled requires outboxPublisher.enabled")
        # Without an identity provider control-api has no install tenant (hybrid-dp and ci as shipped), whatever tenant.id says.
        for topology in ("ci", "hybrid-dp"):
            for tenant_args in ([], PINNED_TENANT):
                with self.subTest(topology=topology, tenant=bool(tenant_args)):
                    self.assert_refused(values_args(topology) + ALLOWED + PUBLISHER + WEBHOOKS + tenant_args, "outboxPublisher.webhooks.enabled requires an install tenant")
        # A tenant can name any key of the signing Secret, so it is never one another setting uses.
        siem = ["--set", "controlApi.siemExport.secretName=event-signing"]
        for used, extra in (("outbox", []), ("control-api-credentials", []), ("event-signing", siem)):
            with self.subTest(secret=used):
                self.assert_refused(base + ALLOWED + PUBLISHER + WEBHOOKS + extra + ["--set", f"outboxPublisher.webhooks.secretName={used}"], "is a Secret another setting uses")
        for bad in ("hooks.example.com", "Hooks.example.com:443", "https://hooks.example.com:443", "hooks.example.com:0443", "hooks.example.com:65536"):
            with self.subTest(entry=bad):
                self.assert_refused(base + ["--set", "controlApi.eventSubscriptions.allowedHosts={" + bad + "}"], "allowedHosts")
        self.assert_refused(base + ["--set", "outboxPublisher.webhooks.tokenHosts={hooks.example.com:443}"], "tokenHosts")

    def test_allowed_hosts_are_public_names(self) -> None:
        """An entry a binary refuses at start would stop control-api and, with delivery on, the publisher and its sink."""
        base = values_args("dedicated")
        entry = lambda host: ["--set-json", "controlApi.eventSubscriptions.allowedHosts=" + json.dumps([host])]  # noqa: E731
        for host in ("10.0.0.1:443", "169.254.169.254:80", "8.8.8.8:443", "1.2:443", "hooks.example.123:443", "0x7f.1.example.com:443", "hooks.0xzz:443",
                     "localhost:443", "a.localhost:443", "metadata:443", "instance-data:443", "hooks.local:443", "local:443", "x.default.svc.cluster.local:443",
                     "hooks.internal:443", "siem.corp.internal:443", "hooks.localdomain:443", "hooks.home.arpa:443", "a" * 64 + ".example.com:443",
                     ".".join(["a" * 63] * 4) + ":443"):
            with self.subTest(host=host):
                self.assert_refused(base + entry(host), "is not a public DNS name")
        for host in ("login.microsoftonline.com:443", "oauth2.googleapis.com:443"):
            with self.subTest(host=host):
                self.assert_refused(base + entry(host), "is a vendor token host")
        for host in ("local.example.com:443", "internal.example.com:8443", "metadata.example.com:443", "1.example.com:443", "0xyz.example.com:443", "arpa.example.com:443"):
            with self.subTest(host=host):
                self.assertEqual(control_api(self.render_ok(base + entry(host)))[0]["CONTROL_API_EVENT_SUBSCRIPTION_ALLOWED_HOSTS"], host)

    def test_webhook_secret_paths_and_egress(self) -> None:
        plain = publisher(self.render_ok(values_args("dedicated") + PUBLISHER))
        for label, tenant_args in (("pinned", PINNED_TENANT), ("derived", [])):
            with self.subTest(tenant=label):
                objects = self.render_ok(values_args("dedicated") + ALLOWED + PUBLISHER + WEBHOOKS + tenant_args)
                env, volumes, mounts, egress = publisher(objects)
                tenant = control_api(objects)[0]["CONTROL_API_INSTALL_TENANT_ID"]
                self.assertRegex(tenant, re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"))
                if tenant_args:
                    self.assertEqual(tenant, TENANT)
                self.assertEqual(env["OUTBOX_WEBHOOK_SECRET_DIR"], SECRET_DIR)
                self.assertEqual(volumes["outbox-webhooks"], {"name": "outbox-webhooks", "secret": {"secretName": "event-signing", "optional": True}},
                                 "a missing Secret must not stop the publisher and its sink")
                self.assertEqual(mounts["outbox-webhooks"], {"name": "outbox-webhooks", "readOnly": True,
                                                             "mountPath": f"{SECRET_DIR}/tenants/{tenant}/event-subscriptions"})
                # One new rule, holding each listed port once.
                self.assertEqual([rule for rule in egress if rule not in plain[3]],
                                 [{"to": PUBLIC_PEER, "ports": [{"port": 443, "protocol": "TCP"}, {"port": 8443, "protocol": "TCP"}]}])
                self.assertEqual(len(egress), len(plain[3]) + 1)
                self.assertEqual({k: volumes[k] for k in plain[1]}, plain[1])

    def test_trusted_issuer_switch_needs_packs(self) -> None:
        on = ("--set", "agp.tools.enabled=true", "--set", "agp.tools.gateway.trustedIssuers.enabled=true")
        message = "agp.tools.gateway.trustedIssuers.enabled requires "
        # The shipped chart has the tools pack off: the switch would be ignored in silence, so the render says so.
        self.assert_refused(values_args("dedicated") + ["--set", "agp.tools.enabled=false", *on[2:]], message + "agp.tools.enabled")
        copy = toolgw.ChartCopy()
        self.addCleanup(copy.close)
        for topology, extra in (("local", ()), ("hybrid-control", ()), ("dedicated", ("--set", "modules.governance.enabled=false"))):
            with self.subTest(topology=topology, extra=extra), self.assertRaisesRegex(toolgw.RenderError, re.escape(message + "agp.tools.enabled")):
                toolgw.render(copy.path, topology, on + extra)
        self.assertEqual(toolgw.env_value(toolgw.render(copy.path, "dedicated", on), "TOOLGW_TRUSTED_ISSUERS"), "true")
        copy.edit("values-fragments/agp-identity.yaml", "    enabled: true", "    enabled: false")
        with self.assertRaisesRegex(toolgw.RenderError, re.escape("agp.tools requires agp.identity.enabled")):
            toolgw.render(copy.path, "dedicated", on)

    def test_guides_describe_the_chart(self) -> None:
        for name, keys in (("event-subscriptions.md", ("controlApi.eventSubscriptions.allowedHosts", "outboxPublisher.webhooks.enabled",
                                                       "outboxPublisher.webhooks.secretName", "outboxPublisher.webhooks.tokenHosts",
                                                       "a Secret of its own", "sends the backlog", "rollout restart deployment/outbox-publisher")),
                           ("trusted-issuers.md", ("agp.tools.gateway.trustedIssuers.enabled", "agp.tools.gateway.trustedIssuers.egressPorts",
                                                   "does not set `TOOLGW_REPLAY_GUARD`"))):
            with self.subTest(guide=name):
                text = (ROOT / "docs" / "operator" / name).read_text(encoding="utf-8")
                self.assertEqual([key for key in keys if key not in text], [], "a chart value the guide leaves out")
                self.assertNotRegex(text, r"Helm chart does not")


if __name__ == "__main__":
    unittest.main(verbosity=2)
