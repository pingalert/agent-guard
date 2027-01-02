#!/usr/bin/env python3
"""Console P0-1 render tests: the session lifetime is install config (session.idleTTL, session.absoluteTTL),
rendered into control-api's CONTROL_API_SESSION_IDLE_TTL and CONTROL_API_SESSION_ABSOLUTE_TTL. Run:
  python3 -m unittest scripts/helm/session_ttl_render_test.py -v
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from control_api_demo_render_test import CHART, RENDERING, api_env, helm_run, render, values_of  # noqa: E402
from spire_entries_render_test import to_json  # noqa: E402

IDLE, ABSOLUTE = "CONTROL_API_SESSION_IDLE_TTL", "CONTROL_API_SESSION_ABSOLUTE_TTL"


def ttls(docs: list[dict]) -> tuple[str | None, str | None]:
    env = values_of(api_env(docs))
    return env.get(IDLE), env.get(ABSOLUTE)


def render_default(*extra: str) -> list[dict]:
    """helm template of the chart with values.yaml only (schema validation on)."""
    proc = helm_run(["template", "platform", str(CHART), "--namespace", "platform", *extra])
    if proc.returncode != 0:
        raise AssertionError(f"render {extra} failed: {proc.stderr.strip()}")
    return to_json(proc.stdout)


class SessionTTLRenderTest(unittest.TestCase):
    def test_default_values_render_30m_and_12h(self) -> None:
        self.assertEqual(ttls(render_default()), ("30m", "12h"))

    def test_set_overrides_each_ttl(self) -> None:
        for flag, want in (("session.idleTTL=15m", ("15m", "12h")), ("session.absoluteTTL=8h", ("30m", "8h"))):
            with self.subTest(flag):
                self.assertEqual(ttls(render_default("--set", flag)), want)

    def test_every_topology_renders_the_install_ttls(self) -> None:
        for topology in RENDERING:
            with self.subTest(topology=topology):
                self.assertEqual(ttls(render(topology)), ("30m", "12h"))


if __name__ == "__main__":
    unittest.main()
