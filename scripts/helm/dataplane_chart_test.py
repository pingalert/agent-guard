#!/usr/bin/env python3
""" render tests for the hybrid data-plane chart (deploy/helm/dataplane).

With agp.hybrid on, the chart gives tool-gw the bundle loader env (TOOLGW_BUNDLE_*), the mTLS
client identity (HYBRID_TENANT_ID, HYBRID_MTLS_*), the kill switch env (TOOLGW_KILL_*) and,
only with spire.enabled, the workload-identity env and the risk map; it mounts the bundle
cache, the key Secrets and the kill fallback; and it renders a default-deny NetworkPolicy over
every data-plane workload. Missing key settings, unknown or open egress, and a SPIRE server
outside the control-plane CIDRs fail the render.

Rendered streams are converted to JSON by Helm itself (the scripts/test_helm.sh technique), so
no YAML library is needed. Run: python3 scripts/helm/dataplane_chart_test.py
"""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy" / "helm" / "dataplane"
TENANT = "01999999-0000-7000-8000-000000000001"
BASE = ["--set", f"hybrid.tenantID={TENANT}", "--set", "hybrid.dataplaneID=dp-1", "--set", "mtls.localInsecureSelfSigned=true"]
WORKLOADS = {"tool-gw", "context-fw", "hybrid-workers", "hybrid-temporal", "hybrid-spire-agent"}
SPIRE_ON = {"spire": {"enabled": True, "serverAddress": "198.51.100.7", "jwtIssuer": "https://oidc.hybrid.example.invalid"}}
IDENTITY_ENV = {"AGP_IDENTITY_ENABLED", "TOOLGW_ENVIRONMENT", "TOOLGW_TLS", "TOOLGW_SPIFFE_TRUST_DOMAIN", "TOOLGW_SPIFFE_JWT_ISSUER",
                "TOOLGW_SPIFFE_ENDPOINT_SOCKET", "TOOLGW_RISK_MAP_FILE", "AGP_RISK_CONTEXT"}


class RenderError(Exception):
    pass


def helm(*args: str) -> str:
    proc = subprocess.run(["helm", *args], capture_output=True, text=True)
    if proc.returncode != 0:
        raise RenderError(proc.stderr.strip() or proc.stdout.strip())
    return proc.stdout


_TOJSON_TEMPLATE = """{{- $out := list }}
{{- range regexSplit "(?m)^---[ \\t]*$" (.Files.Get "render.yaml") -1 }}
{{- $doc := fromYaml . }}
{{- if hasKey $doc "Error" }}{{ fail (printf "unparseable manifest: %s" $doc.Error) }}{{ end }}
{{- if $doc }}{{ $out = append $out $doc }}{{ end }}
{{- end }}
# {{ toJson $out }}
"""


def to_json(stream: str) -> list[dict]:
    with tempfile.TemporaryDirectory(prefix="c4-tojson-") as tmp:
        chart = Path(tmp)
        (chart / "templates").mkdir()
        (chart / "Chart.yaml").write_text("apiVersion: v2\nname: render-json\nversion: 0.0.0\n")
        (chart / "templates" / "out.yaml").write_text(_TOJSON_TEMPLATE)
        (chart / "render.yaml").write_text(stream)
        out = helm("template", "render-json", str(chart))
    for line in out.splitlines():
        if line.startswith("# ["):
            return json.loads(line[2:])
    raise RenderError("could not convert the render to JSON")


def render(*overrides: dict) -> list[dict]:
    """Render the chart with BASE plus each override as a values file (JSON is YAML)."""
    with tempfile.TemporaryDirectory(prefix="c4-values-") as tmp:
        args = ["template", "dp", str(CHART), "--namespace", "hybrid-dp", *BASE]
        for i, override in enumerate(overrides):
            path = Path(tmp) / f"v{i}.json"
            path.write_text(json.dumps(override))
            args += ["-f", str(path)]
        return to_json(helm(*args))


def find(docs: list[dict], kind: str, name: str) -> dict:
    for d in docs:
        if d.get("kind") == kind and d.get("metadata", {}).get("name") == name:
            return d
    raise AssertionError(f"{kind}/{name} not rendered")


def toolgw(docs: list[dict]) -> tuple[dict, dict[str, dict], dict[str, dict], dict[str, dict]]:
    """tool-gw container, env by name, volume mounts by name, volumes by name."""
    pod = find(docs, "Deployment", "tool-gw")["spec"]["template"]["spec"]
    container = pod["containers"][0]
    env = {e["name"]: e for e in container.get("env", [])}
    mounts = {m["name"]: m for m in container.get("volumeMounts", [])}
    volumes = {v["name"]: v for v in pod.get("volumes", [])}
    return container, env, mounts, volumes


class DataplaneChartTest(unittest.TestCase):
    def assert_fails(self, needle: str, *overrides: dict) -> None:
        with self.assertRaises(RenderError) as ctx:
            render(*overrides)
        self.assertIn(needle, str(ctx.exception))

    def test_render_requires_keys(self) -> None:
        """Pack on with a key Secret, kill.keyId, bundles.bundleId or another required
        loader setting missing or invalid: the render fails. Pack off renders no workload."""
        render()  # the shipped defaults render
        cases = {
            "bundles.publicKeySecretName": {"bundles": {"publicKeySecretName": ""}},
            "kill.publicKeySecretName": {"kill": {"publicKeySecretName": ""}},
            "kill.keyId": {"kill": {"keyId": ""}},
            "bundles.bundleId": {"bundles": {"bundleId": ""}},
            "bundles.bundleId is required": {"bundles": {"bundleId": "01999999-0000-4000-8000-00000000b001"}},
            "bundles.publicKeyItems": {"bundles": {"publicKeyItems": []}},
            "bundles.publicKeyItems must": {"bundles": {"publicKeyItems": ["a", "b", "c", "d", "e"]}},
            "bundles.publicKeyItems entries": {"bundles": {"publicKeyItems": ["../cosign.pub"]}},
            "kill.publicKeyItem": {"kill": {"publicKeyItem": ""}},
            "kill.valkeySecretName": {"kill": {"valkeySecretName": ""}},
            "kill.ttlSeconds": {"kill": {"ttlSeconds": 31}},
            "kill.skewSeconds": {"kill": {"skewSeconds": 0}},
            "bundles.maxValidity": {"bundles": {"maxValidity": "forever"}},
            "bundles.refresh": {"bundles": {"refresh": "2h"}},
            "hybrid.controlEndpoint": {"hybrid": {"controlEndpoint": "http://control.example.invalid:8443"}},
        }
        for needle, override in cases.items():
            with self.subTest(needle):
                self.assert_fails(needle.split(" ")[0], override)
        # --set yields int64 where a values file yields float64: both forms are integers.
        helm("template", "dp", str(CHART), *BASE, "--set", "kill.ttlSeconds=2", "--set", "kill.skewSeconds=1",
             "--set", "networkPolicy.egress.postgres.ports[0].port=5433")
        with self.assertRaises(RenderError):
            helm("template", "dp", str(CHART), *BASE, "--set", "kill.ttlSeconds=1.5")
        off = render({"agp": {"hybrid": {"enabled": False}}, "bundles": {"publicKeySecretName": ""}, "kill": {"keyId": ""}})
        self.assertFalse([d for d in off if d.get("kind") in ("Deployment", "DaemonSet", "NetworkPolicy")])

    def test_bundle_mounts(self) -> None:
        """The integration requirement "helm render of the data-plane chart with bundle mounts":
        every TOOLGW_BUNDLE_*/TOOLGW_KILL_*/HYBRID_* path resolves to a mounted volume."""
        docs = render({"bundles": {"publicKeyItems": ["cosign.pub", "cosign-next.pub"]}})
        container, env, mounts, volumes = toolgw(docs)
        value = lambda k: env[k].get("value")
        self.assertEqual(value("AGP_HYBRID_ENABLED"), "true")
        self.assertEqual(value("AGP_TOOLS_ENABLED"), "true")
        self.assertEqual(value("TOOLGW_BUNDLE_DIR"), "/var/lib/agent-guard/bundles")
        self.assertEqual(mounts["bundles"]["mountPath"], value("TOOLGW_BUNDLE_DIR"))
        self.assertEqual(volumes["bundles"]["emptyDir"], {"sizeLimit": "64Mi"})
        self.assertEqual(value("TOOLGW_BUNDLE_PUBLIC_KEY_FILES"),
                         "/etc/agent-guard/bundle-keys/cosign.pub,/etc/agent-guard/bundle-keys/cosign-next.pub")
        self.assertTrue(mounts["bundle-keys"]["readOnly"])
        self.assertEqual(mounts["bundle-keys"]["mountPath"], "/etc/agent-guard/bundle-keys")
        self.assertEqual(volumes["bundle-keys"]["secret"]["secretName"], "policy-bundle-verify-keys")
        self.assertEqual([i["path"] for i in volumes["bundle-keys"]["secret"]["items"]], ["cosign.pub", "cosign-next.pub"])
        control = "https://control-api.hybrid-control.svc.cluster.local:8443"
        self.assertEqual(value("TOOLGW_BUNDLE_SOURCE_URL"), control)
        self.assertEqual(value("TOOLGW_KILL_SOURCE_URL"), control)
        self.assertEqual(value("TOOLGW_BUNDLE_ID"), "01999999-0000-7000-8000-00000000b001")
        self.assertEqual((value("TOOLGW_BUNDLE_MAX_VALIDITY"), value("TOOLGW_BUNDLE_REFRESH")), ("72h", "60s"))
        self.assertEqual(value("HYBRID_TENANT_ID"), TENANT)
        for name, file in (("HYBRID_MTLS_CA_FILE", "ca.crt"), ("HYBRID_MTLS_CERT_FILE", "tls.crt"), ("HYBRID_MTLS_KEY_FILE", "tls.key")):
            self.assertEqual(value(name), "/etc/agent-guard/mtls/" + file)
        self.assertTrue(mounts["mtls"]["readOnly"])
        self.assertEqual(mounts["mtls"]["mountPath"], "/etc/agent-guard/mtls")
        self.assertEqual(volumes["mtls"]["secret"]["secretName"], "hybrid-dp-client-cert")
        self.assertEqual(value("TOOLGW_KILL_VALKEY_ADDR"), "cache.customer-dp.example.invalid:6379")
        self.assertEqual(env["TOOLGW_KILL_VALKEY_PASSWORD"]["valueFrom"]["secretKeyRef"], {"name": "valkey-credentials", "key": "password"})
        self.assertEqual(value("TOOLGW_KILL_KEY_ID"), "kill-snapshot-v1")
        self.assertEqual(value("TOOLGW_KILL_PUBLIC_KEY_FILE"), "/etc/agent-guard/kill-key/kill.pub")
        self.assertEqual(volumes["kill-key"]["secret"]["secretName"], "kill-snapshot-verify-key")
        self.assertEqual(value("TOOLGW_KILL_FALLBACK_DIR"), "/var/lib/agent-guard/kill")
        self.assertEqual(mounts["kill-fallback"]["mountPath"], value("TOOLGW_KILL_FALLBACK_DIR"))
        self.assertIn("emptyDir", volumes["kill-fallback"])
        self.assertEqual((value("TOOLGW_KILL_TTL_SECONDS"), value("TOOLGW_KILL_SKEW_SECONDS")), ("30", "5"))
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])
        # Every key path is inside a read-only Secret mount.
        for path in value("TOOLGW_BUNDLE_PUBLIC_KEY_FILES").split(",") + [value("TOOLGW_KILL_PUBLIC_KEY_FILE")]:
            self.assertTrue(any(path.startswith(m["mountPath"] + "/") and m.get("readOnly") for m in mounts.values()), path)

    def test_unknown_egress_key_fails(self) -> None:
        """networkPolicy.egress accepts exactly the four matrix destinations, each with
        non-empty CIDRs (never /0) and valid ports."""
        self.assert_fails("networkPolicy.egress.telemetry-backend is not a hybrid-dp destination",
                          {"networkPolicy": {"egress": {"telemetry-backend": {"cidrs": ["192.0.2.20/32"], "ports": [{"port": 443}]}}}})
        self.assert_fails("networkPolicy.egress.internet is not", {"networkPolicy": {"egress": {"internet": {"cidrs": ["0.0.0.0/0"], "ports": [{"port": 443}]}}}})
        for dest in ("postgres", "valkey", "object-store", "control-plane"):
            with self.subTest(missing=dest):
                self.assert_fails(f"networkPolicy.egress.{dest} is required", {"networkPolicy": {"egress": {dest: None}}})
        bad = {
            "cidrs must be a non-empty list": {"cidrs": [], "ports": [{"port": 5432}]},
            "is not a CIDR": {"cidrs": ["db.customer-dp.example.invalid"], "ports": [{"port": 5432}]},
            "allows any destination": {"cidrs": ["0.0.0.0/0"], "ports": [{"port": 5432}]},
            "allows any destination ": {"cidrs": ["::/0"], "ports": [{"port": 5432}]},
            "ports must be a non-empty list": {"cidrs": ["192.0.2.10/32"], "ports": []},
            "ports entries need": {"cidrs": ["192.0.2.10/32"], "ports": [{"port": 70000}]},
            "ports entries need ": {"cidrs": ["192.0.2.10/32"], "ports": [{"port": 5432, "protocol": "SCTP"}]},
            "is not a known key": {"cidrs": ["192.0.2.10/32"], "ports": [{"port": 5432}], "hosts": ["db"]},
        }
        for needle, value in bad.items():
            with self.subTest(needle):
                self.assert_fails(needle.strip(), {"networkPolicy": {"egress": {"postgres": value}}})

    def test_spire_server_via_control_plane(self) -> None:
        """With SPIRE, the server must be an IPv4 literal inside the control-plane CIDRs and its
        port among control-plane's ports; a hostname fails the render."""
        render(SPIRE_ON)
        self.assert_fails("must fall inside", SPIRE_ON, {"spire": {"serverAddress": "198.51.101.7"}})
        self.assert_fails("must fall inside", SPIRE_ON, {"spire": {"serverAddress": "192.0.2.10"}})
        self.assert_fails("must be an IPv4 or IPv6 literal inside networkPolicy.egress.control-plane.cidrs (a hostname cannot be checked at render time)",
                          SPIRE_ON, {"spire": {"serverAddress": "spire.control.example.invalid"}})
        # an IPv6 literal with only IPv4 control-plane CIDRs is outside (F8); IPv6 acceptance is test_spire_server_ipv6
        self.assert_fails("must fall inside", SPIRE_ON, {"spire": {"serverAddress": "2001:db8::7"}})
        self.assert_fails("spire.serverAddress is required", SPIRE_ON, {"spire": {"serverAddress": ""}})
        self.assert_fails("must include spire.serverPort", SPIRE_ON, {"spire": {"serverPort": 9081}})
        # Boundaries of the /24 and a /32 control-plane block.
        render(SPIRE_ON, {"spire": {"serverAddress": "198.51.100.0"}})
        render(SPIRE_ON, {"spire": {"serverAddress": "198.51.100.255"}})
        cp = {"cidrs": ["203.0.113.9/32"], "ports": [{"port": 8443}, {"port": 8081}]}
        render(SPIRE_ON, {"spire": {"serverAddress": "203.0.113.9"}}, {"networkPolicy": {"egress": {"control-plane": cp}}})
        self.assert_fails("must fall inside", SPIRE_ON, {"spire": {"serverAddress": "203.0.113.10"}},
                          {"networkPolicy": {"egress": {"control-plane": cp}}})

    def test_spire_server_ipv6(self) -> None:
        """F5, F6, F8, F10: an IPv6 spire.serverAddress inside an IPv6 control-plane CIDR renders (the
        rendered server_address keeps the operator's value); outside, or with only IPv4 CIDRs, fails."""
        def cp(*cidrs: str) -> dict:
            return {"networkPolicy": {"egress": {"control-plane": {"cidrs": list(cidrs), "ports": [{"port": 8443}, {"port": 8081}]}}}}

        def addr(a: str) -> dict:
            return {"spire": {"serverAddress": a}}

        def server_address(docs: list[dict]) -> str:
            conf = find(docs, "ConfigMap", "hybrid-spire-agent-config")["data"]["agent.conf"]
            return [l.split("=", 1)[1].strip().strip('"') for l in conf.splitlines() if l.strip().startswith("server_address")][0]

        inside = {
            "/48 compressed": ("2001:db8:100::/48", "2001:db8:100::7"),
            "/48 upper case": ("2001:db8:100::/48", "2001:DB8:100:FFFF:FFFF:FFFF:FFFF:FFFF"),
            "/48 network address": ("2001:db8:100::/48", "2001:db8:100::"),
            "/48 full form": ("2001:db8:100::/48", "2001:0db8:0100:0000:0000:0000:0000:0007"),
            "/52 last": ("2001:db8:100:1000::/52", "2001:db8:100:1fff::1"),
            "/52 first": ("2001:db8:100:1000::/52", "2001:db8:100:1000::"),
            "/64": ("2001:db8:100:7::/64", "2001:db8:100:7::9"),
            "/128 exact": ("2001:db8:100::7/128", "2001:db8:100::7"),
        }
        for name, (cidr, a) in inside.items():
            with self.subTest(inside=name):
                docs = render(SPIRE_ON, addr(a), cp(cidr))
                self.assertEqual(server_address(docs), a, "server_address keeps the operator's value")
        outside = {
            "/48 other prefix": ("2001:db8:100::/48", "2001:db8:101::7"),
            "/48 below": ("2001:db8:100::/48", "2001:db8:ff:ffff::1"),
            "/52 partial group": ("2001:db8:100:1000::/52", "2001:db8:100:2000::1"),
            "/52 below": ("2001:db8:100:1000::/52", "2001:db8:100:fff::1"),
            "/64 next": ("2001:db8:100:7::/64", "2001:db8:100:8::1"),
            "/128 neighbour": ("2001:db8:100::7/128", "2001:db8:100::8"),
            "/128 last group": ("2001:db8:100::7/128", "2001:db8:100::6"),
        }
        for name, (cidr, a) in outside.items():
            with self.subTest(outside=name):
                self.assert_fails("must fall inside networkPolicy.egress.control-plane.cidrs", SPIRE_ON, addr(a), cp(cidr))
        # an IPv4 CIDR never contains an IPv6 address, and an IPv6 CIDR never an IPv4 one (F8)
        self.assert_fails("must fall inside", SPIRE_ON, addr("2001:db8:100::7"), cp("198.51.100.0/24"))
        self.assert_fails("must fall inside", SPIRE_ON, addr("198.51.100.7"), cp("2001:db8:100::/48"))
        # a mixed list: either family may match
        render(SPIRE_ON, addr("2001:db8:100::7"), cp("198.51.100.0/24", "2001:db8:100::/48"))
        render(SPIRE_ON, addr("198.51.100.7"), cp("2001:db8:100::/48", "198.51.100.0/24"))
        # the port check applies to IPv6 too (F10)
        self.assert_fails("must include spire.serverPort", SPIRE_ON, addr("2001:db8:100::7"), cp("2001:db8:100::/48"), {"spire": {"serverPort": 9081}})

    def test_spire_server_ipv6_hex_digit_boundaries(self) -> None:
        """the hex table in networkpolicy.yaml hex table is checked digit by digit. For every hex digit d, a
        /124 over the last group's low nibble and a /52 over the fourth group's high nibble admit the
        top of the block (d then f) and refuse the block on either side, so a digit mapped to a
        neighbour's value, or to a value outside 0..15, changes a verdict."""
        def cp(cidr: str) -> dict:
            return {"networkPolicy": {"egress": {"control-plane": {"cidrs": [cidr], "ports": [{"port": 8443}, {"port": 8081}]}}}}

        def addr(a: str) -> dict:
            return {"spire": {"serverAddress": a}}

        digits = "0123456789abcdef"
        for i, d in enumerate(digits):
            nxt, prev = digits[(i + 1) % 16], digits[(i - 1) % 16]
            # /124: the last group is "<d>0", the free nibble is its low digit
            net = f"2001:db8:100::{d}0/124"
            for name, a, want in (("top", f"2001:db8:100::{d}f", True), ("bottom", f"2001:db8:100::{d}0", True),
                                  ("low digit", f"2001:db8:100::{d}{d}", True),
                                  ("next block", f"2001:db8:100::{nxt}0", False), ("previous block", f"2001:db8:100::{prev}f", False)):
                with self.subTest(prefix=124, digit=d, case=name):
                    if want:
                        render(SPIRE_ON, addr(a), cp(net))
                    else:
                        self.assert_fails("must fall inside networkPolicy.egress.control-plane.cidrs", SPIRE_ON, addr(a), cp(net))
            # /52: the fourth group is "<d>000", the free bits are its low 12
            net = f"2001:db8:100:{d}000::/52"
            for name, a, want in (("top", f"2001:db8:100:{d}fff::1", True), ("bottom", f"2001:db8:100:{d}000::", True),
                                   ("next block", f"2001:db8:100:{nxt}000::", False), ("previous block", f"2001:db8:100:{prev}fff::1", False)):
                with self.subTest(prefix=52, digit=d, case=name):
                    if want:
                        render(SPIRE_ON, addr(a), cp(net))
                    else:
                        self.assert_fails("must fall inside networkPolicy.egress.control-plane.cidrs", SPIRE_ON, addr(a), cp(net))

    def test_spire_server_ipv6_malformed(self) -> None:
        """F7, F9: malformed IPv6 literals fail as not a literal; an IPv6 CIDR the check cannot evaluate
        fails the render rather than being skipped."""
        literal = "must be an IPv4 or IPv6 literal"
        cp = {"networkPolicy": {"egress": {"control-plane": {"cidrs": ["2001:db8:100::/48"], "ports": [{"port": 8443}, {"port": 8081}]}}}}
        for bad in ("2001:db8::7::1", "2001:db8:::7", "12345::1", "::ffff:198.51.100.7", "fe80::1%eth0", "[2001:db8:100::7]",
                    "1:2:3:4:5:6:7:8:9", "2001:db8:100:1:2:3:4:5:6", "1:2:3:4:5:6:7::8", ":2001:db8:100::7", "2001:db8:100::7:", "2001:db8:100::g"):
            with self.subTest(bad=bad):
                self.assert_fails(literal, SPIRE_ON, {"spire": {"serverAddress": bad}}, cp)
        # a valid address with an IPv6 CIDR the containment check cannot evaluate (dotted tail)
        unparsable = {"networkPolicy": {"egress": {"control-plane": {"cidrs": ["::ffff:198.51.100.0/120", "2001:db8:100::/48"],
                                                                      "ports": [{"port": 8443}, {"port": 8081}]}}}}
        self.assert_fails("is not an IPv6 CIDR the containment check can evaluate", SPIRE_ON, {"spire": {"serverAddress": "2001:db8:100::7"}}, unparsable)
        # an IPv4 address ignores IPv6 CIDRs, parsable or not
        both = {"networkPolicy": {"egress": {"control-plane": {"cidrs": ["198.51.100.0/24", "::ffff:198.51.100.0/120"],
                                                               "ports": [{"port": 8443}, {"port": 8081}]}}}}
        render(SPIRE_ON, both)
        # ... and never compares it as IPv4 arithmetic: 0.0.0.7 is not inside ::ffff:0.0.0.0/8
        dotted = {"networkPolicy": {"egress": {"control-plane": {"cidrs": ["::ffff:0.0.0.0/8"], "ports": [{"port": 8443}, {"port": 8081}]}}}}
        self.assert_fails("must fall inside", SPIRE_ON, {"spire": {"serverAddress": "0.0.0.7"}}, dotted)

    def test_spire_agent_socket_hostpath(self) -> None:
        """F1: the agent's sockets volume is the node directory every workload mounts, created if absent,
        mounted read-write; agent.conf keeps its socket path."""
        docs = render(SPIRE_ON)
        pod = find(docs, "DaemonSet", "hybrid-spire-agent")["spec"]["template"]["spec"]
        volumes = {v["name"]: v for v in pod["volumes"]}
        self.assertEqual(volumes["sockets"], {"name": "sockets", "hostPath": {"path": "/run/spire/sockets", "type": "DirectoryOrCreate"}})
        self.assertEqual(volumes["data"], {"name": "data", "emptyDir": {}})
        mounts = {m["name"]: m for m in pod["containers"][0]["volumeMounts"]}
        self.assertEqual(mounts["sockets"], {"name": "sockets", "mountPath": "/run/spire/sockets"})
        conf = find(docs, "ConfigMap", "hybrid-spire-agent-config")["data"]["agent.conf"]
        self.assertIn('socket_path = "/run/spire/sockets/agent.sock"', conf)

    def test_spire_agent_server_port(self) -> None:
        """agent.conf dials spire.serverPort, not a hard-coded 8081 (default 8081 unchanged)."""
        def port(docs: list[dict]) -> str:
            conf = find(docs, "ConfigMap", "hybrid-spire-agent-config")["data"]["agent.conf"]
            return [l.split("=", 1)[1].strip().strip('"') for l in conf.splitlines() if l.strip().startswith("server_port")][0]
        self.assertEqual(port(render(SPIRE_ON)), "8081")
        cp = {"cidrs": ["198.51.100.0/24"], "ports": [{"port": 8443}, {"port": 9081}]}
        docs = render(SPIRE_ON, {"spire": {"serverPort": 9081}}, {"networkPolicy": {"egress": {"control-plane": cp}}})
        self.assertEqual(port(docs), "9081")

    def test_spire_agent_security_context(self) -> None:
        """F2: UID 0 without capabilities so it can create the socket in the kubelet-made root directory."""
        pod = find(render(SPIRE_ON), "DaemonSet", "hybrid-spire-agent")["spec"]["template"]["spec"]
        self.assertEqual(pod["securityContext"], {"seccompProfile": {"type": "RuntimeDefault"}})
        self.assertIs(pod["hostPID"], False)
        self.assertIs(pod["hostNetwork"], False)
        self.assertEqual(pod["containers"][0]["securityContext"], {
            "runAsUser": 0, "runAsNonRoot": False, "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]}})

    def test_networkpolicy_shape(self) -> None:
        """One default-deny policy selects every data-plane workload (including the optional
        Temporal and SPIRE agent); egress is only DNS, same-namespace and the declared CIDRs;
        tool-gw ingress comes only from same-namespace pods and the declared agent namespaces."""
        docs = render(SPIRE_ON, {"temporal": {"enabled": True}, "executor": {"enabled": True}})
        rendered = {d["spec"]["template"]["metadata"]["labels"]["app"] for d in docs if d.get("kind") in ("Deployment", "DaemonSet", "StatefulSet")}
        self.assertEqual(rendered, WORKLOADS)
        policies = [d for d in docs if d.get("kind") == "NetworkPolicy"]
        self.assertEqual({p["metadata"]["name"] for p in policies}, {"hybrid-dp-default-deny", "hybrid-dp-tool-gw-ingress"})
        deny = find(docs, "NetworkPolicy", "hybrid-dp-default-deny")["spec"]
        self.assertEqual(deny["podSelector"], {"matchExpressions": [{"key": "app", "operator": "In", "values": sorted(WORKLOADS, key=list(
            ["tool-gw", "context-fw", "hybrid-workers", "hybrid-temporal", "hybrid-spire-agent"]).index)}]})
        self.assertEqual(sorted(deny["policyTypes"]), ["Egress", "Ingress"])
        self.assertEqual(deny["ingress"], [{"from": [{"podSelector": {}}]}])
        egress = deny["egress"]
        self.assertEqual(egress[0], {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                                            "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
                                     "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]})
        self.assertEqual(egress[1], {"to": [{"podSelector": {}}]})
        blocks = {}
        for rule in egress[2:]:
            self.assertTrue(rule.get("to") and rule.get("ports"), rule)
            for peer in rule["to"]:
                self.assertEqual(list(peer), ["ipBlock"], peer)
                self.assertNotIn(peer["ipBlock"]["cidr"], ("0.0.0.0/0", "::/0"))
                blocks[peer["ipBlock"]["cidr"]] = sorted(p["port"] for p in rule["ports"])
        self.assertEqual(blocks, {"192.0.2.10/32": [5432], "192.0.2.11/32": [6379], "192.0.2.12/32": [443], "198.51.100.0/24": [8081, 8443]})
        ingress = find(docs, "NetworkPolicy", "hybrid-dp-tool-gw-ingress")["spec"]
        self.assertEqual(ingress["podSelector"], {"matchLabels": {"app": "tool-gw"}})
        self.assertEqual(ingress["policyTypes"], ["Ingress"])
        self.assertEqual(ingress["ingress"], [{"from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "agents"}}}],
                                               "ports": [{"protocol": "TCP", "port": 8080}]}])
        self.assertNotIn("egress", ingress)
        # No agent namespaces declared: only the default-deny policy (same-namespace ingress).
        none = render({"networkPolicy": {"toolGwIngress": {"namespaceSelectors": []}}})
        self.assertEqual([d["metadata"]["name"] for d in none if d.get("kind") == "NetworkPolicy"], ["hybrid-dp-default-deny"])

    def test_identity_env_conditional(self) -> None:
        """The identity env, TOOLGW_RISK_MAP_FILE, the risk_map.rego projection item and the
        agent socket mount exist only with spire.enabled (R4-A); with SPIRE off tool-gw stays
        RejectAll."""
        _, env, mounts, volumes = toolgw(render())
        self.assertFalse(IDENTITY_ENV & set(env), IDENTITY_ENV & set(env))
        self.assertEqual([i["key"] for i in volumes["policy"]["configMap"]["items"]], ["authz.rego"])
        self.assertNotIn("spire-agent-socket", mounts)
        _, env, mounts, volumes = toolgw(render(SPIRE_ON))
        self.assertEqual({k: env[k]["value"] for k in IDENTITY_ENV}, {
            "AGP_IDENTITY_ENABLED": "true", "TOOLGW_ENVIRONMENT": "hybrid-dp", "TOOLGW_TLS": "spiffe",
            "TOOLGW_SPIFFE_TRUST_DOMAIN": "hybrid.agent-guard.invalid", "TOOLGW_SPIFFE_JWT_ISSUER": "https://oidc.hybrid.example.invalid",
            "TOOLGW_SPIFFE_ENDPOINT_SOCKET": "unix:///run/spire/sockets/agent.sock",
            "TOOLGW_RISK_MAP_FILE": "/etc/agent-guard/policy/risk_map.rego", "AGP_RISK_CONTEXT": "enabled"})
        self.assertEqual([(i["key"], i["path"]) for i in volumes["policy"]["configMap"]["items"]],
                         [("authz.rego", "authz.rego"), ("risk_map.rego", "risk_map.rego")])
        self.assertTrue(mounts["spire-agent-socket"]["readOnly"])
        self.assertEqual(mounts["spire-agent-socket"]["mountPath"], "/run/spire/sockets")
        self.assertEqual(volumes["spire-agent-socket"]["hostPath"], {"path": "/run/spire/sockets", "type": "Directory"})
        self.assert_fails("spire.trustDomain and spire.jwtIssuer are required", SPIRE_ON, {"spire": {"jwtIssuer": ""}})


    def test_dataplane_valkey_tls_env(self) -> None:
        """ F27: nothing new renders by default; with valkey.tls on, hybrid-dp's tool-gw gets
        TOOLGW_VALKEY_TLS=enabled, the CA file resolving to ca.crt of the read-only valkey-tls-ca Secret volume, the
        server name and the ACL user; TLS without valkey.tls.caSecretName fails the render. (This chart has no
        schema: an unknown valkey.tls key is not refused here.)"""
        new = {"TOOLGW_VALKEY_USERNAME", "TOOLGW_VALKEY_TLS", "TOOLGW_VALKEY_TLS_CA_FILE", "TOOLGW_VALKEY_TLS_SERVER_NAME",
               "TOOLGW_VALKEY_POOL_SIZE"}
        _, env, mounts, volumes = toolgw(render())
        self.assertEqual(new & set(env), set())
        self.assertNotIn("valkey-tls-ca", mounts)
        self.assertNotIn("valkey-tls-ca", volumes)
        on = {"valkey": {"username": "dp-tool-gw", "tls": {"enabled": True, "caSecretName": "valkey-ca", "serverName": "valkey.dp.example.invalid"}}}
        _, env, mounts, volumes = toolgw(render(on))
        self.assertEqual({k: env[k].get("value") for k in new if k in env}, {
            "TOOLGW_VALKEY_USERNAME": "dp-tool-gw", "TOOLGW_VALKEY_TLS": "enabled",
            "TOOLGW_VALKEY_TLS_CA_FILE": "/var/run/secrets/valkey-tls-ca/ca.crt", "TOOLGW_VALKEY_TLS_SERVER_NAME": "valkey.dp.example.invalid"})
        self.assertEqual(volumes["valkey-tls-ca"], {"name": "valkey-tls-ca", "secret": {"secretName": "valkey-ca", "items": [{"key": "ca.crt", "path": "ca.crt"}]}})
        self.assertEqual(mounts["valkey-tls-ca"], {"name": "valkey-tls-ca", "mountPath": "/var/run/secrets/valkey-tls-ca", "readOnly": True})
        self.assertTrue(env["TOOLGW_VALKEY_TLS_CA_FILE"]["value"].startswith(mounts["valkey-tls-ca"]["mountPath"] + "/"))
        self.assert_fails("valkey.tls.caSecretName", {"valkey": {"tls": {"enabled": True}}})


if __name__ == "__main__":
    unittest.main(verbosity=2)
