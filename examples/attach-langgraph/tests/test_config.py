"""The agent's configuration (demo_agent/config.py)."""

import contextlib
import io
import json
import os
import re
import unittest
from unittest import mock

import tests  # noqa: F401 -- puts the in-repo SDK on the path
from demo_agent import config
from image_tests import fakes
from tests import ROOT

GOOD = {
    "DEMO_AGENT_ENVIRONMENT": "local", "DEMO_AGENT_ADDR": "0.0.0.0:8445",
    "DEMO_AGENT_TOOL_GATEWAY_URL": "http://tool-gw:8443", "DEMO_AGENT_CONTROL_PLANE_URL": "http://control-api:8080",
    "DEMO_AGENT_TOKEN_FILE": "/run/demo-agent-token/token", "DEMO_AGENT_CONTROL_TOKEN_FILE": "/run/demo-agent-token/control-api-token",
    "DEMO_AGENT_POLICY_FILE": "/etc/demo-agent/policy/authz_demo.rego",
    "DEMO_AGENT_TENANT_ID": fakes.TENANT, "DEMO_AGENT_ID": fakes.AGENT,
    "DEMO_AGENT_VERSION_IDS": fakes.VERSION_NEW + "," + fakes.VERSION_OLD, "DEMO_AGENT_GRANTOR_ID": fakes.GRANTOR,
}


class ConfigTests(unittest.TestCase):
    def test_loads_the_compose_environment(self):
        loaded = config.load(GOOD)
        self.assertEqual(loaded, config.Config(
            host="0.0.0.0", port=8445, tool_gateway_url="http://tool-gw:8443", control_api_url="http://control-api:8080",
            token_file="/run/demo-agent-token/token", control_token_file="/run/demo-agent-token/control-api-token",
            policy_file="/etc/demo-agent/policy/authz_demo.rego", tenant_id=fakes.TENANT,
            agent_id=fakes.AGENT, version_ids=(fakes.VERSION_NEW, fakes.VERSION_OLD), grantor_id=fakes.GRANTOR,
            loop_seconds=4.0, approval_wait_seconds=1800, approval_poll_seconds=2.0, model="mock-echo",
            prompt_ref="demo/agent/support-copilot-summary.txt"))
        self.assertEqual(config.load(dict(GOOD, DEMO_AGENT_APPROVAL_WAIT_SECONDS="45")).approval_wait_seconds, 45)
        self.assertEqual(config.load(dict(GOOD, DEMO_AGENT_APPROVAL_WAIT_SECONDS="86400")).approval_wait_seconds, 86400)
        self.assertEqual(config.load(dict(GOOD, DEMO_AGENT_LOOP_SECONDS="0.5")).loop_seconds, 0.5)
        self.assertEqual(config.load(dict(GOOD, DEMO_AGENT_VERSION_IDS=fakes.VERSION_OLD)).version_ids, (fakes.VERSION_OLD,))

    def test_every_variable_is_required_and_the_error_names_it_without_its_value(self):
        for name in GOOD:
            for value in (None, ""):
                environ = {k: v for k, v in GOOD.items() if k != name}
                if value is not None:
                    environ[name] = value
                with self.assertRaises(config.ConfigError) as raised:
                    config.load(environ)
                self.assertIn(name, str(raised.exception))

    def test_refuses_the_all_zero_placeholder_id(self):
        # scripts/local_compose.py hands Compose this well-formed UUIDv7 for services it does not start.
        placeholder = "00000000-0000-7000-8000-000000000000"
        self.assertEqual(config.PLACEHOLDER_ID, placeholder)
        for name in ("DEMO_AGENT_TENANT_ID", "DEMO_AGENT_ID", "DEMO_AGENT_VERSION_IDS", "DEMO_AGENT_GRANTOR_ID"):
            for value in (placeholder, fakes.VERSION_NEW + "," + placeholder) if name == "DEMO_AGENT_VERSION_IDS" else (placeholder,):
                with self.assertRaises(config.ConfigError) as raised:
                    config.load(dict(GOOD, **{name: value}))
                self.assertIn(name, str(raised.exception))
                self.assertIn("all-zero placeholder", str(raised.exception))

    def test_main_exits_non_zero_on_the_placeholder_id(self):
        from demo_agent import __main__ as entry
        stderr = io.StringIO()
        with mock.patch.dict(os.environ, dict(GOOD, DEMO_AGENT_ID="00000000-0000-7000-8000-000000000000"), clear=True), contextlib.redirect_stderr(stderr):
            self.assertEqual(entry.main(), 2)
        self.assertIn("DEMO_AGENT_ID is the all-zero placeholder id", stderr.getvalue())

    def test_refuses_any_environment_but_local(self):
        for value in ("staging", "prod-saas", "Local", "local ", "ci"):
            with self.assertRaises(config.ConfigError) as raised:
                config.load(dict(GOOD, DEMO_AGENT_ENVIRONMENT=value))
            self.assertIn("DEMO_AGENT_ENVIRONMENT must be exactly local", str(raised.exception))

    def test_malformed_values_are_refused_without_being_echoed(self):
        bad = {
            "DEMO_AGENT_ADDR": ["8445", "localhost:8445", "0.0.0.0:0", "0.0.0.0:70000", "0.0.0.0:8445 "],
            "DEMO_AGENT_TOOL_GATEWAY_URL": ["https://tool-gw:8443", "http://tool-gw", "http://user:pw@tool-gw:8443", "http://tool-gw:8443/v1", "tool-gw:8443"],
            "DEMO_AGENT_CONTROL_PLANE_URL": ["http://control-api:8080/", "http://Control-Api:8080", "ftp://control-api:8080"],
            "DEMO_AGENT_TOKEN_FILE": ["token", "./token", "/run/../etc/passwd"],
            # One token has one audience: the same file for both would send the Tool Gateway's token to control-api.
            "DEMO_AGENT_CONTROL_TOKEN_FILE": ["control-api-token", "/run/../etc/passwd", GOOD["DEMO_AGENT_TOKEN_FILE"]],
            "DEMO_AGENT_APPROVAL_WAIT_SECONDS": ["-0", "-5", "86401", "100000", "1.5", "soon", "30 ", "030"],
            "DEMO_AGENT_POLICY_FILE": ["authz_demo.rego", "/etc/demo-agent/../shadow"],
            "DEMO_AGENT_TENANT_ID": ["not-a-uuid", fakes.TENANT.upper(), "018f6b2a-7c3e-4a11-8b4d-9e0f1a2b3c4d", fakes.TENANT + "\n"],
            "DEMO_AGENT_ID": ["00000000-0000-0000-0000-000000000000"],
            "DEMO_AGENT_GRANTOR_ID": ["taylor"],
            "DEMO_AGENT_VERSION_IDS": [fakes.VERSION_NEW + ",", "," + fakes.VERSION_NEW, fakes.VERSION_NEW + "," + fakes.VERSION_NEW,
                                       fakes.VERSION_NEW + ", " + fakes.VERSION_OLD, ",".join([fakes.VERSION_NEW[:-1] + str(i) for i in range(9)])],
            "DEMO_AGENT_LOOP_SECONDS": ["-1", "11", "soon", "nan", "inf"],
        }
        for name, values in bad.items():
            for value in values:
                with self.assertRaises(config.ConfigError, msg=(name, value)) as raised:
                    config.load(dict(GOOD, **{name: value}))
                self.assertIn(name, str(raised.exception))
                self.assertNotIn(value.strip() or "\0", str(raised.exception))

    def test_every_setting_is_a_demo_agent_variable(self):
        # The compose file passes exactly these names (scripts/test_local_compose.py pins them).
        source = (ROOT / "examples/attach-langgraph/demo_agent/config.py").read_text(encoding="utf-8")
        self.assertEqual(sorted(set(re.findall(r'"(DEMO_AGENT_[A-Z_]+)"', source))),
                         sorted([*GOOD, "DEMO_AGENT_LOOP_SECONDS", "DEMO_AGENT_APPROVAL_WAIT_SECONDS"]))


class AgreementTests(unittest.TestCase):
    """What the agent assumes about the rest of the repository."""

    def test_the_model_is_the_local_mock_and_the_request_fits_the_model_gateway(self):
        self.assertIn('mockModelName         = "mock-echo"', (ROOT / "cmd/control-api/modelgw_compose.go").read_text(encoding="utf-8"))
        self.assertEqual(config.MODEL, "mock-echo")
        proxy = (ROOT / "internal/exec/modelgw/proxy.go").read_text(encoding="utf-8")
        token = re.compile(re.search(r"token\s+= regexp\.MustCompile\(`([^`]+)`\)", proxy)[1])
        idempotency = re.compile(re.search(r"idempotencyKey = regexp\.MustCompile\(`([^`]+)`\)", proxy)[1])
        # What graph.py sends: the purpose, a lower-case classification, and "demo-agent." + run id.
        self.assertIsNotNone(token.fullmatch("support.agent"))
        self.assertIsNotNone(token.fullmatch("internal"))
        self.assertIsNone(token.fullmatch("INTERNAL"))  # the SDK's envelope default would be refused here
        self.assertIsNotNone(idempotency.fullmatch("demo-agent." + fakes.RUN))
        self.assertIsNone(idempotency.fullmatch(config.PROMPT_REF))  # the SDK's default key (the prompt ref) would be refused
        graph = (ROOT / "examples/attach-langgraph/demo_agent/graph.py").read_text(encoding="utf-8")
        self.assertIn('classification=["internal"]', graph)
        self.assertIn('idempotency_key="demo-agent." + context.run_id', graph)

    def test_the_prompt_object_is_the_one_the_demo_story_seeds(self):
        story = json.loads((ROOT / "deploy/local/demo/seed/story.json").read_text(encoding="utf-8"))
        prompts = {p["ref"]: p for p in story["agent_prompts"]}
        self.assertIn(config.PROMPT_REF, prompts)
        self.assertEqual(prompts[config.PROMPT_REF]["tenant"], "acme")
        self.assertEqual(fakes.TENANT, next(t["id"] for t in story["tenants"] if t["key"] == "acme"))

    def test_the_planned_tools_are_seeded_for_the_local_environment(self):
        from demo_agent import plan
        story = json.loads((ROOT / "deploy/local/demo/seed/story.json").read_text(encoding="utf-8"))
        tools = {t["name"]: t for t in story["tools"]}
        for scenario in plan.SCENARIOS.values():
            for call in scenario.calls:
                self.assertIn("local", tools[call.capability]["environments"], call.capability)
                required = tools[call.capability]["json_schema"].get("required", [])
                self.assertEqual(sorted(call.arguments), sorted(required), call.capability)


if __name__ == "__main__":
    unittest.main()
