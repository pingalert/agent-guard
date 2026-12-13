"""The renamed run-time names agree across the files that must change together.

Each test reads the files as text and pins one lockstep: the session cookies that identity sets and control-api, the
console, the API contract and the local smoke read; the variables the coding-agent hook reads and its guide; and the
event source and dataschema literals of the Go emitters (every URN literal is this product's, a kept one or a
standard's). The old forms are built by concatenation, so that no old name is written here. Standard library only; nothing is built or run.
"""
from __future__ import annotations

import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOOK = "cmd/agent-guard-hook"
OLD_ENV = "E" + "H_"
OLD_COOKIES = ("eh" + "_session", "eh" + "_csrf")


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def tracked(*patterns: str) -> list[str]:
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "--", *patterns], check=True, capture_output=True,
                         text=True).stdout
    return [line for line in out.splitlines() if line]


class CookieNameTests(unittest.TestCase):
    def test_every_reader_names_the_cookies_identity_sets(self):
        identity = read("internal/shared/identity/http.go")
        session = re.search(r'^\s*sessionCookie\s*=\s*"([^"]+)"', identity, re.M)[1]
        csrf = re.search(r'^\s*csrfCookie\s*=\s*"([^"]+)"', identity, re.M)[1]
        self.assertEqual((session, csrf), ("ag_session", "ag_csrf"))
        control = read("cmd/control-api/identity.go")
        self.assertEqual(re.search(r'^\s*sessionCookie\s*=\s*"([^"]+)"', control, re.M)[1], session)
        self.assertEqual(re.search(r'^const csrfCookie = "([^"]+)"', control, re.M)[1], csrf)
        console = read("ui/lib/api/transport.ts")
        self.assertIn(f"export const SESSION_COOKIE = '{session}';", console)
        self.assertIn(f"export const CSRF_COOKIE = '{csrf}';", console)
        self.assertRegex(read("api/openapi/platform-v1.yaml"),
                         rf"sessionCookie:\n\s+type: apiKey\n\s+in: cookie\n\s+name: {session}\n")
        self.assertIn(f"'^set-cookie: *{session}='", read("scripts/smoke_local.sh"))

    def test_no_reader_names_an_old_cookie(self):
        files = ["internal/shared/identity/http.go", "cmd/control-api/identity.go", "ui/lib/api/transport.ts",
                 "api/openapi/platform-v1.yaml", "scripts/smoke_local.sh"]
        left = [(rel, old) for rel in files for old in OLD_COOKIES if old in read(rel)]
        self.assertEqual(left, [])


class HookEnvironmentTests(unittest.TestCase):
    def test_the_guide_documents_every_variable_the_hook_reads(self):
        source = "".join(read(rel) for rel in tracked(f"{HOOK}/*.go") if not rel.endswith("_test.go"))
        reads = set(re.findall(r'getenv\("([A-Z_]+)"\)', source)) - {"HOME", "XDG_STATE_HOME"}
        self.assertTrue(reads and all(name.startswith("AGENT_GUARD_") for name in reads), sorted(reads))
        guide = read("docs/operator/coding-agent-hooks.md")
        self.assertEqual(sorted(name for name in reads if name not in guide), [])
        self.assertNotRegex(source + guide, rf"(?<![A-Za-z0-9]){OLD_ENV}")


class EventNameTests(unittest.TestCase):
    OLD_URN = "urn:" + "ent-" + "harness:"
    # Kept old URNs (D-6): the qualification attestation issuer and reference (O-3) and the policy-template
    # overlay schema ids (O-4).
    KEPT = {OLD_URN + "dep:qualification", OLD_URN + "dep:attestation:", OLD_URN + "policy-template:"}
    # The registered URN namespaces of the standards the product speaks, not its own names: OAuth and SCIM
    # (urn:ietf:params:) and SAML (urn:oasis:names:tc:SAML:).
    STANDARD = ("urn:ietf:params:", "urn:oasis:names:tc:SAML:")

    def test_go_emitters_use_the_renamed_source_and_dataschema(self):
        urns, schemas = set(), set()
        for rel in tracked("internal/*.go", "cmd/*.go", "ee/*.go"):
            if rel.endswith("_test.go"):
                continue
            text = read(rel)
            urns.update(re.findall(r'"(urn:[^"]*)"', text))
            schemas.update(re.findall(r'"(https?://schemas\.(?:agentguard\.pingalert\.io|' + self.OLD_URN[4:-1]
                                      + r'\.example)/[^"]*)"', text))
        self.assertIn("urn:pingalert:agentguard:agp:agents", urns)
        self.assertIn("urn:pingalert:agentguard:platform:events:quarantine", urns)
        self.assertEqual(sorted(u for u in urns if not u.startswith("urn:pingalert:agentguard:") and u not in self.KEPT
                                and not u.startswith(self.STANDARD)), [])
        self.assertTrue(schemas)
        self.assertEqual(sorted(s for s in schemas if not s.startswith("https://schemas.agentguard.pingalert.io/v1/")),
                         [])
        for rel in ("internal/shared/identity/service.go", "internal/shared/identity/scim/service.go"):
            self.assertIn('"source": "urn:pingalert:agentguard:identity"', read(rel), rel)


if __name__ == "__main__":
    unittest.main()
