#!/usr/bin/env python3
""" render tests: the platform chart's control-api hybrid wiring (spec §1-§4, F1-F13).

The real chart is rendered with each committed topology values file without governance (so the
outcome does not depend on the identity default) and converted to JSON by Helm itself
(spire_entries_render_test.to_json). Template refusals are checked with --skip-schema-validation so
the template guards, not the schema, are what refuses. Run:
  python3 -m unittest scripts/helm/control_api_hybrid_render_test.py -v
"""
from __future__ import annotations

import re
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import schema_check  # noqa: E402
from spire_entries_render_test import helm, to_json  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy" / "helm" / "platform"
TOPOLOGIES = ("local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp")
SECRET = "hybrid-cursor-secret"
HYBRID_ENV = ("CONTROL_API_HYBRID_CURSOR_KEY_FILE", "HYBRID_HEARTBEAT_MIN_INTERVAL", "HYBRID_STALE_AFTER",
              "HYBRID_WORK_RETENTION", "HYBRID_RETENTION_INTERVAL", "HYBRID_RETENTION_TASK_QUEUE")
KEY_PATH = "/etc/control-api/hybrid-cursor-key/cursor-key"
DEFAULTS = {"HYBRID_HEARTBEAT_MIN_INTERVAL": "10s", "HYBRID_STALE_AFTER": "60s", "HYBRID_WORK_RETENTION": "168h",
            "HYBRID_RETENTION_INTERVAL": "1h", "HYBRID_RETENTION_TASK_QUEUE": "platform-workflows"}
_CACHE: dict[tuple, object] = {}


def template_args(topology: str, extra: tuple[str, ...]) -> list[str]:
    return ["template", "platform", str(CHART), "-f", str(CHART / f"values-{topology}.yaml"),
            "--namespace", f"platform-{topology}", "--set", "modules.governance.enabled=false", *extra]


def render(topology: str, *extra: str) -> list[dict]:
    key = ("ok", topology, extra)
    if key not in _CACHE:
        proc = subprocess.run(["helm", *template_args(topology, extra)], capture_output=True, text=True)
        if proc.returncode != 0:
            raise AssertionError(f"render {topology} {extra} failed: {proc.stderr.strip()}")
        _CACHE[key] = to_json(proc.stdout)
    return _CACHE[key]  # type: ignore[return-value]


def render_error(topology: str, *extra: str) -> str:
    """The error of a render that must fail (template guards: schema validation skipped)."""
    key = ("err", topology, extra)
    if key not in _CACHE:
        proc = subprocess.run(["helm", *template_args(topology, ("--skip-schema-validation", *extra))],
                              capture_output=True, text=True)
        if proc.returncode == 0:
            raise AssertionError(f"render {topology} {extra} unexpectedly succeeded")
        _CACHE[key] = proc.stderr
    return _CACHE[key]  # type: ignore[return-value]


def api_pod(docs: list[dict]) -> dict:
    for d in docs:
        if d.get("kind") == "Deployment" and d["metadata"]["name"] == "control-api":
            return d["spec"]["template"]["spec"]
    raise AssertionError("control-api Deployment not rendered")


def api_env(docs: list[dict]) -> dict[str, str | None]:
    return {e["name"]: e.get("value") for e in api_pod(docs)["containers"][0].get("env") or []}


def hc_set(**kv: str) -> tuple[str, ...]:
    out = ["--set-string", f"hybridControl.cursorKeySecretName={SECRET}"]
    for k, v in kv.items():
        out += ["--set-string", f"hybridControl.{k}={v}"]
    return tuple(out)


def hybrid_env(docs: list[dict]) -> dict[str, str | None]:
    return {k: v for k, v in api_env(docs).items() if k.startswith("HYBRID_") or k.startswith("CONTROL_API_HYBRID_")}


def values_file(topology: str) -> dict:
    docs = to_json((CHART / f"values-{topology}.yaml").read_text())
    return docs[0] if docs else {}


def rendered_with(topology: str, **kv: str) -> dict[str, str | None]:
    return hybrid_env(render(topology, *hc_set(**kv)))


class ControlApiHybridRenderTest(unittest.TestCase):
    maxDiff = None

    def test_hybrid_env_only_on_hybrid_control(self) -> None:
        """F2/F1: six variables on hybrid-control; none, and no volume or mount, anywhere else."""
        for topology in TOPOLOGIES:
            for extra in ((), hc_set()):  # a hybridControl node elsewhere changes nothing
                docs = render(topology, *extra)
                spec = api_pod(docs)
                vols = {v["name"] for v in spec.get("volumes") or []}
                mounts = {m["name"] for m in spec["containers"][0].get("volumeMounts") or []}
                env = hybrid_env(docs)
                if topology == "hybrid-control":
                    self.assertEqual(set(env), set(HYBRID_ENV), topology)
                    self.assertIn("hybrid-cursor-key", vols)
                    self.assertIn("hybrid-cursor-key", mounts)
                else:
                    self.assertEqual(env, {}, f"{topology}: hybrid env rendered")
                    self.assertNotIn("hybrid-cursor-key", vols, topology)
                    self.assertNotIn("hybrid-cursor-key", mounts, topology)

    def test_cursor_key_mount(self) -> None:
        """F1: the Secret, the single item, read-only, fail closed (optional false)."""
        docs = render("hybrid-control")
        spec = api_pod(docs)
        self.assertEqual(api_env(docs)["CONTROL_API_HYBRID_CURSOR_KEY_FILE"], KEY_PATH)
        vol = {v["name"]: v for v in spec["volumes"]}["hybrid-cursor-key"]
        self.assertEqual(vol, {"name": "hybrid-cursor-key", "secret": {
            "secretName": "control-api-hybrid-cursor-key", "optional": False,
            "items": [{"key": "cursor-key", "path": "cursor-key"}]}})
        mount = {m["name"]: m for m in spec["containers"][0]["volumeMounts"]}["hybrid-cursor-key"]
        self.assertEqual(mount, {"name": "hybrid-cursor-key", "mountPath": "/etc/control-api/hybrid-cursor-key", "readOnly": True})
        self.assertEqual(KEY_PATH, mount["mountPath"] + "/" + vol["secret"]["items"][0]["path"])

    def test_shipped_values_render_hybrid_env_with_governance_on(self) -> None:
        """values-hybrid-control.yaml as shipped (modules.governance.enabled true, no overrides)
        renders the six HYBRID_* variables, the cursor-key volume and its read-only mount; the other
        tests render with governance forced off and would not see a template that drops them when on."""
        self.assertTrue(values_file("hybrid-control")["modules"]["governance"]["enabled"])
        proc = subprocess.run(["helm", "template", "platform", str(CHART), "-f", str(CHART / "values-hybrid-control.yaml"),
                               "--namespace", "platform-hybrid-control"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        docs = to_json(proc.stdout)
        self.assertEqual(set(hybrid_env(docs)), set(HYBRID_ENV))
        self.assertEqual(api_env(docs)["CONTROL_API_HYBRID_CURSOR_KEY_FILE"], KEY_PATH)
        spec = api_pod(docs)
        vol = {v["name"]: v for v in spec["volumes"]}["hybrid-cursor-key"]
        self.assertEqual(vol["secret"]["secretName"], "control-api-hybrid-cursor-key")
        self.assertIs(vol["secret"]["optional"], False)
        mount = {m["name"]: m for m in spec["containers"][0]["volumeMounts"]}["hybrid-cursor-key"]
        self.assertEqual(mount, {"name": "hybrid-cursor-key", "mountPath": "/etc/control-api/hybrid-cursor-key", "readOnly": True})

    def test_hybrid_defaults(self) -> None:
        """F9: the defaults equal the binary's (see test_env_names_and_bounds_match_binary)."""
        env = hybrid_env(render("hybrid-control"))
        self.assertEqual(env, {**DEFAULTS, "CONTROL_API_HYBRID_CURSOR_KEY_FILE": KEY_PATH})

    def test_hybrid_settings_follow_values(self) -> None:
        """F10: every value reaches the env or the volume."""
        docs = render("hybrid-control", *hc_set(cursorKeyItem="my.key_1", heartbeatMinInterval="30s", staleAfter="5m",
                                                workRetention="720h", retentionInterval="30m", retentionTaskQueue="hybrid-q"))
        self.assertEqual(hybrid_env(docs), {
            "CONTROL_API_HYBRID_CURSOR_KEY_FILE": KEY_PATH, "HYBRID_HEARTBEAT_MIN_INTERVAL": "30s", "HYBRID_STALE_AFTER": "5m",
            "HYBRID_WORK_RETENTION": "720h", "HYBRID_RETENTION_INTERVAL": "30m", "HYBRID_RETENTION_TASK_QUEUE": "hybrid-q"})
        secret = {v["name"]: v for v in api_pod(docs)["volumes"]}["hybrid-cursor-key"]["secret"]
        self.assertEqual(secret["secretName"], SECRET)
        self.assertEqual(secret["items"], [{"key": "my.key_1", "path": "cursor-key"}])

    def test_hybrid_refuses_without_secret_name(self) -> None:
        """F3: absent, empty (schema skipped) and the shipped values without the node."""
        want = "hybridControl.cursorKeySecretName is required in topology hybrid-control"
        self.assertIn(want, render_error("hybrid-control", "--set-string", "hybridControl.cursorKeySecretName="))
        self.assertIn(want, render_error("hybrid-control", "--set-string", "hybridControl.heartbeatMinInterval=10s",
                                         "--set-string", "hybridControl.cursorKeySecretName="))
        # the node deleted outright: a copy of the topology file without it
        import tempfile
        with tempfile.TemporaryDirectory(prefix="hybrid-values-") as tmp:
            text = (CHART / "values-hybrid-control.yaml").read_text()
            stripped = re.sub(r"(?m)^hybridControl:\n(?:  .*\n)+", "", text)
            self.assertNotEqual(stripped, text, "hybridControl node not found in values-hybrid-control.yaml")
            f = Path(tmp) / "v.yaml"
            f.write_text(stripped)
            proc = subprocess.run(["helm", "template", "platform", str(CHART), "-f", str(f), "--set", "modules.governance.enabled=false"],
                                  capture_output=True, text=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(want, proc.stderr)

    def test_hybrid_refuses_empty_key_item(self) -> None:
        """F4: the template refuses what the schema would have."""
        err = render_error("hybrid-control", "--set-string", f"hybridControl.cursorKeySecretName={SECRET}",
                           "--set-string", "hybridControl.cursorKeyItem=")
        self.assertIn("hybridControl.cursorKeyItem must be a non-empty Secret key name", err)

    def test_hybrid_duration_bounds(self) -> None:
        """F5-F7: accept and refuse tables of the plan, each refusal with the field's message."""
        msgs = {
            "heartbeatMinInterval": "hybridControl.heartbeatMinInterval must be between 1s and 1h",
            "staleAfter": "hybridControl.staleAfter must be between 1s and 24h and greater than heartbeatMinInterval",
            "workRetention": "hybridControl.workRetention must be between 24h and 8760h",
            "retentionInterval": "hybridControl.retentionInterval must be between 5m and 24h",
        }
        envname = {"heartbeatMinInterval": "HYBRID_HEARTBEAT_MIN_INTERVAL", "staleAfter": "HYBRID_STALE_AFTER",
                   "workRetention": "HYBRID_WORK_RETENTION", "retentionInterval": "HYBRID_RETENTION_INTERVAL"}
        accept = [("heartbeatMinInterval", "1s", {"staleAfter": "2s"}), ("heartbeatMinInterval", "1h", {"staleAfter": "2h"}),
                  ("staleAfter", "11s", {}), ("staleAfter", "24h", {}),
                  ("workRetention", "24h", {}), ("workRetention", "8760h", {}),
                  ("retentionInterval", "5m", {}), ("retentionInterval", "24h", {})]
        for field, value, more in accept:
            env = rendered_with("hybrid-control", **{field: value}, **more)
            self.assertEqual(env[envname[field]], value, f"{field}={value}")
        refuse = [("heartbeatMinInterval", "3601s", {}), ("heartbeatMinInterval", "61m", {}), ("heartbeatMinInterval", "0s", {}),
                  ("staleAfter", "10s", {}), ("staleAfter", "1441m", {}), ("staleAfter", "25h", {}),
                  ("workRetention", "23h", {}), ("workRetention", "8761h", {}), ("workRetention", "1380m", {}),
                  ("retentionInterval", "4m", {}), ("retentionInterval", "25h", {}), ("retentionInterval", "299s", {})]
        for field, value, more in refuse:
            err = render_error("hybrid-control", *hc_set(**{field: value}, **more))
            self.assertIn(msgs[field], err, f"{field}={value}")
        # F6: stale must exceed the heartbeat interval, whatever the order of the values
        err = render_error("hybrid-control", *hc_set(heartbeatMinInterval="20s", staleAfter="20s"))
        self.assertIn(msgs["staleAfter"], err)
        err = render_error("hybrid-control", *hc_set(heartbeatMinInterval="2m"))  # default stale 60s
        self.assertIn(msgs["staleAfter"], err)
        # grammar: <N>s, <N>m or <N>h only
        for field in msgs:
            for bad in ("1.5h", "90", "10ms", "1h30m", "-1s", "", "1d", "1000000s"):
                if bad == "":
                    continue  # an empty string selects the default for no field except the Secret (covered above)
                err = render_error("hybrid-control", *hc_set(**{field: bad}))
                self.assertIn(f"hybridControl.{field} must be <N>s, <N>m or <N>h", err, f"{field}={bad}")
        # seconds convert exactly: 61m is above 1h, 60m is the ceiling
        self.assertEqual(rendered_with("hybrid-control", heartbeatMinInterval="60m", staleAfter="90m")["HYBRID_HEARTBEAT_MIN_INTERVAL"], "60m")

    def test_hybrid_task_queue(self) -> None:
        """F8/F10: explicit queue, fallback to temporal.worker.taskQueue, grammar."""
        self.assertEqual(rendered_with("hybrid-control", retentionTaskQueue="q.one-2_x")["HYBRID_RETENTION_TASK_QUEUE"], "q.one-2_x")
        env = hybrid_env(render("hybrid-control", *hc_set(), "--set-string", "temporal.worker.taskQueue=fallback-q"))
        self.assertEqual(env["HYBRID_RETENTION_TASK_QUEUE"], "fallback-q")
        env = hybrid_env(render("hybrid-control", *hc_set(retentionTaskQueue=""), "--set-string", "temporal.worker.taskQueue=fallback-q"))
        self.assertEqual(env["HYBRID_RETENTION_TASK_QUEUE"], "fallback-q")
        env = hybrid_env(render("hybrid-control", *hc_set(retentionTaskQueue="own-q"), "--set-string", "temporal.worker.taskQueue=fallback-q"))
        self.assertEqual(env["HYBRID_RETENTION_TASK_QUEUE"], "own-q")
        for bad in ("Bad", "9abc", "has space", "-x", "a" * 129, "UPPER"):
            err = render_error("hybrid-control", *hc_set(retentionTaskQueue=bad))
            self.assertIn("hybridControl.retentionTaskQueue must match ^[a-z][a-z0-9._-]{0,127}$", err, bad)

    def test_hybrid_schema_refusals(self) -> None:
        """F11: the closed hybridControl node."""
        schema = schema_check.load_schema(CHART)
        node = schema["properties"]["hybridControl"]
        self.assertIs(node.get("additionalProperties"), False)

        def errs(doc: dict) -> list[str]:
            return schema_check.errors(node, doc, root=schema, path="hybridControl")

        ok = {"cursorKeySecretName": SECRET, "cursorKeyItem": "cursor-key", "heartbeatMinInterval": "10s", "staleAfter": "60s",
              "workRetention": "168h", "retentionInterval": "1h", "retentionTaskQueue": "platform-workflows"}
        self.assertEqual(errs(ok), [])
        self.assertEqual(errs({}), [])
        self.assertEqual(errs({"retentionTaskQueue": ""}), [])
        bad = [{"extra": "x"}, {"cursorKeySecretName": 5}, {"cursorKeySecretName": "Bad_Name"}, {"cursorKeyItem": ""},
               {"cursorKeyItem": "a b"}, {"cursorKeyItem": "k" * 254}, {"cursorKeyItem": 1}, {"heartbeatMinInterval": "0s"},
               {"heartbeatMinInterval": "1.5h"}, {"staleAfter": "90"}, {"workRetention": "7d"}, {"retentionInterval": "10ms"},
               {"retentionInterval": 3600}, {"retentionTaskQueue": "Bad Queue"}, {"retentionTaskQueue": 7}]
        for doc in bad:
            found = errs(doc)
            self.assertTrue(found, f"accepted {doc}")
            key = next(iter(doc))
            self.assertTrue(any(e.startswith(f"hybridControl.{key}") for e in found), f"{doc}: {found}")
        # and through helm, the dotted path is named
        proc = subprocess.run(["helm", *template_args("hybrid-control", ("--set-string", "hybridControl.cursorKeyItem=a b"))],
                              capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("hybridControl", proc.stderr)
        proc = subprocess.run(["helm", *template_args("hybrid-control", ("--set-string", "hybridControl.nope=x"))],
                              capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("hybridControl", proc.stderr)

    def test_env_names_and_bounds_match_binary(self) -> None:
        """F12: names, defaults and bounds are the binary's, read from its source lines."""
        model = (ROOT / "internal/modules/governance/hybrid/model.go").read_text()
        sched = (ROOT / "internal/exec/temporal/hybridretention/schedule.go").read_text()
        retention = (ROOT / "cmd/control-api/hybrid_retention.go").read_text()
        # every variable the chart renders is read by the binary
        binary_names = set(re.findall(r'"((?:CONTROL_API_)?HYBRID_[A-Z_]+)"', model + retention))
        self.assertEqual(set(HYBRID_ENV), set(HYBRID_ENV) & binary_names, "chart env names the binary does not read")
        rendered = set(hybrid_env(render("hybrid-control")))
        self.assertTrue(rendered <= binary_names, f"rendered names not read by the binary: {rendered - binary_names}")
        # bounds: the chart range sits inside the binary's range, and equals it where the spec says so
        rows = {m.group(1): m.groups()[1:] for m in re.finditer(
            r'\{"(HYBRID_[A-Z_]+)", &c\.\w+, ([^,]+), ([^}]+)\}', model)}
        self.assertEqual(rows["HYBRID_HEARTBEAT_MIN_INTERVAL"], ("time.Second", "time.Hour"))
        self.assertEqual(rows["HYBRID_STALE_AFTER"], ("time.Second", "24 * time.Hour"))
        self.assertEqual(rows["HYBRID_WORK_RETENTION"], ("time.Hour", "365 * 24 * time.Hour"))  # chart: 24h..8760h = 365d
        self.assertIn("MinWorkLease", model)
        self.assertRegex(model, r"DefaultWorkLease\s*=\s*24 \* time\.Hour")  # why the chart floor is 24h
        self.assertRegex(model, r"DefaultHeartbeatMinInterval\s*=\s*10 \* time\.Second")
        self.assertRegex(model, r"DefaultStaleAfter\s*=\s*60 \* time\.Second")
        self.assertRegex(model, r"DefaultWorkRetention\s*=\s*7 \* 24 \* time\.Hour")  # 168h
        self.assertRegex(sched, r"DefaultInterval\s*=\s*time\.Hour")
        self.assertRegex(sched, r"MinInterval\s*=\s*5 \* time\.Minute")
        self.assertRegex(sched, r"MaxInterval\s*=\s*24 \* time\.Hour")
        self.assertIn('defaultHybridTaskQueue = "platform-workflows"', retention)
        self.assertIn(r"^[a-z][a-z0-9._-]{0,127}$", sched)
        self.assertIn("MinCursorKeyBytes = 32", model)
        self.assertEqual(DEFAULTS["HYBRID_RETENTION_TASK_QUEUE"], "platform-workflows")

    def test_values_hybrid_control_names_secret(self) -> None:
        """F13: the shipped hybrid-control values name the operator Secret; no other file does."""
        self.assertEqual(values_file("hybrid-control").get("hybridControl"), {"cursorKeySecretName": "control-api-hybrid-cursor-key"})
        for topology in TOPOLOGIES:
            if topology != "hybrid-control":
                self.assertNotIn("hybridControl", values_file(topology), topology)
        self.assertNotIn("hybridControl", (CHART / "values.yaml").read_text())


if __name__ == "__main__":
    unittest.main()
