#!/usr/bin/env python3
"""test_image_admission.sh cleans up only what it owns.

A fake docker on PATH records every call. --case static and --case unit must not touch Docker at all;
the integration case may remove its own registry container (named for the process) and the exact image
references it recorded, never a repository prefix swept from `docker image ls`.
Run: python3 -m unittest scripts/security/test_image_admission_cleanup_test.py -v
"""
from __future__ import annotations

import http.server
import os
import stat
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "security" / "test_image_admission.sh"
TESTS = "deploy/policies/image-admission/tests"
TAGS = ("signed", "unsigned", "critical-cve", "sign-only", "wrong-key")

FAKE_DOCKER = """#!/bin/sh
printf '%s\\n' "$*" >> "$FAKE_DOCKER_LOG"
case "$1" in
  run) [ "$FAKE_DOCKER_RUN_FAILS" = 1 ] && exit 1; echo fakeid; exit 0 ;;
  port) echo "0.0.0.0:$FAKE_DOCKER_PORT"; exit 0 ;;
  *) exit 1 ;;
esac
"""


class _Ok(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args: object) -> None:
        pass


class ImageAdmissionCleanupTest(unittest.TestCase):
    def run_script(self, case: str, run_fails: bool = False, port: int = 1) -> list[str]:
        with tempfile.TemporaryDirectory(prefix="ia-cleanup-") as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            fake = bin_dir / "docker"
            fake.write_text(FAKE_DOCKER)
            fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
            log = Path(tmp) / "docker.log"
            log.write_text("")
            env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", FAKE_DOCKER_LOG=str(log), TMPDIR=tmp,
                       FAKE_DOCKER_RUN_FAILS="1" if run_fails else "0", FAKE_DOCKER_PORT=str(port))
            subprocess.run(["bash", str(SCRIPT), "--environment", "staging", "--signed-fixture", f"{TESTS}/signed-pod.yaml",
                            "--unsigned-fixture", f"{TESTS}/unsigned-pod.yaml", "--case", case],
                           cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
            return [l for l in log.read_text().splitlines() if l]

    def test_static_and_unit_never_touch_docker(self) -> None:
        for case in ("static", "unit"):
            with self.subTest(case=case):
                self.assertEqual(self.run_script(case), [])

    def test_integration_without_a_registry_removes_only_its_container(self) -> None:
        calls = self.run_script("integration", run_fails=True)
        self.assertEqual(len(calls), 2, calls)
        self.assertTrue(calls[0].startswith("run -d --name eh-image-admission-"), calls)
        name = calls[0].split()[3]
        self.assertEqual(calls[1], f"rm -f {name}")

    def test_integration_removes_exact_recorded_images_not_a_prefix(self) -> None:
        server = http.server.HTTPServer(("127.0.0.1", 0), _Ok)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]
        calls = self.run_script("integration", port=port)
        self.assertFalse([c for c in calls if c.startswith("image ")], f"no image listing/sweep: {calls}")
        name = calls[0].split()[3]
        self.assertIn(f"rm -f {name}", calls)
        removed = [c for c in calls if c.startswith("rmi ")]
        self.assertEqual(removed, [f"rmi -f 127.0.0.1:{port}/agent-guard-admission/control-api:{t}" for t in TAGS])


if __name__ == "__main__":
    unittest.main()
