"""Unit tests for the demo seeder and up.sh (no Docker, no network).

    python3 -m unittest discover -s deploy/local/demo/seed -p 'test_*.py' -v
"""

import base64
import copy
import datetime
import hashlib
import html.parser
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import seed

HERE = Path(__file__).resolve().parent
UP = HERE.parent / "up.sh"
LOGIN_PAGE = HERE.parents[3] / "deploy/local/oidc-mock/login.html"
BASH = shutil.which("bash")
# An ID of the internal work register: none may reach what a customer reads (story prose, problems, CLI help).
INTERNAL_REFERENCE = re.compile(r"(?<![\w-])(?:D\d{1,2}(?:-[a-z])?|F-\d{4}|R\d{3,4}|AH-\d{4}|AR-\d{3}[a-z]?|KF-\d+"
                                r"|G-[HCP]\d+)(?![\w-])")



STORY_APPROVAL_RUN = "018f6b2a-7c3e-7a11-8b4d-0000000000e1"
# The running pull-request review the review-comment approval is filed for (it was the related-gold run before).
REVIEW_APPROVAL_RUN = "018f6b2a-7c3e-7a11-8b4d-0000000000f7"
APPROVAL_RUNS = {"bot_v1_approvals_running": STORY_APPROVAL_RUN, "bot_v1_pr_review_running": REVIEW_APPROVAL_RUN}


def start_approval_run(ledger):
    """the story's approvals name an agent run the seed started (agent_run.<key> in the ledger)."""
    for key, run_id in APPROVAL_RUNS.items():
        ledger.put(f"agent_run.{key}", {"status": 201, "body": {"id": run_id, "state": "running"}, "note": "an attached run"})


class StoryTests(unittest.TestCase):
    def setUp(self):
        self.story = seed.load_story()

    def test_story_validates(self):
        self.assertEqual(seed.validate_story(self.story), [])

    def test_counts_and_shape(self):
        self.assertEqual(len(self.story["users"]), 7)
        # The wire approval's deciding approver (Priya) is a second Acme admin besides Avery.
        self.assertEqual([u["key"] for u in self.story["users"] if u["role"] == "admin" and "acme" in u["tenants"]], ["avery", "priya"])
        self.assertEqual({t["display_name"] for t in self.story["tenants"]}, {"Acme Research", "Northwind Labs"})
        self.assertEqual({u["role"] for u in self.story["users"]}, seed.ROLE_CAPS)
        self.assertEqual(len(self.story["agents"]), 3)
        self.assertEqual(sorted(a["state"] for a in self.story["approvals"]), ["approved", "denied", "pending", "pending", "pending"])
        self.assertEqual([p.get("retire", False) for p in self.story["dataplanes"]], [False, True], "one active and one retired data plane")

    def test_story_prose_carries_no_internal_reference(self):
        def strings(value, where):
            if isinstance(value, str):
                yield where, value
            elif isinstance(value, dict):
                for key, item in value.items():
                    yield from strings(item, f"{where}.{key}")
            elif isinstance(value, list):
                for index, item in enumerate(value):
                    yield from strings(item, f"{where}[{index}]")
        for where, text in strings(self.story, "story"):
            with self.subTest(where=where):
                self.assertIsNone(INTERNAL_REFERENCE.search(text), text[:80])
                self.assertNotIn("superpowers", text)
                self.assertNotIn("README", text)

    def test_story_problems_name_no_internal_reference(self):
        data_plane = copy.deepcopy(self.story)
        data_plane[seed.DATA_PLANE_SECTIONS[0]] = []
        roles = copy.deepcopy(self.story)
        roles["users"][0]["extra_roles"] = ["security-lead"]
        for story in (data_plane, roles):
            problems = seed.validate_story(story)
            self.assertTrue(problems)
            for problem in problems:
                self.assertIsNone(INTERNAL_REFERENCE.search(problem), problem)

    def test_one_login_role_per_user(self):
        # seven people, the six governance roles, one role and one sign-in button each.
        self.assertEqual({u["key"]: u["role"] for u in self.story["users"]},
                         {"avery": "admin", "priya": "admin", "olivia": "operator", "sam": "security-lead", "jordan": "auditor",
                          "morgan": "change-approver", "taylor": "agent-owner"})
        self.assertEqual(seed.ROLE_CAPS, {"admin", "operator", "agent-owner", "auditor", "security-lead", "change-approver"})
        for user in self.story["users"]:
            self.assertNotIn("extra_roles", user, user["key"])
            bad = copy.deepcopy(self.story)
            next(u for u in bad["users"] if u["key"] == user["key"])["extra_roles"] = ["security-lead"]
            self.assertIn(f"user {user['key']} has extra_roles: one login role per user", seed.validate_story(bad))

    def test_the_story_is_the_governance_story(self):
        # the story keeps its governance sections and drops every data-plane one.
        self.assertEqual(self.story["version"], "demo-seed.v11")
        self.assertEqual(list(self.story), ["version", "description", "tenants", "users", "agents", "agent_runs", "dataplanes", "approvals",
                                            "audit_archive", "change_requests", "kills", "tools", "mcp_servers", "risk_context", "risk_previews",
                                            "delegations", "peer_calls", "marketplace", "event_subscriptions", "connectors", "northwind", "policy_studio", "agent_prompts"])
        self.assertFalse(set(seed.DATA_PLANE_SECTIONS) & set(self.story))
        for section in seed.DATA_PLANE_SECTIONS:
            bad = copy.deepcopy(self.story)
            bad[section] = []
            self.assertIn(f"the story holds the data-plane section {section}", "\n".join(seed.validate_story(bad)))
        self.assertFalse((HERE / "payloads.json").exists(), "only dataset and campaign payloads read it")
        # Northwind keeps its tenant and Noah, with no data.
        self.assertEqual(list(self.story["northwind"]), ["user"])
        self.assertEqual(self.story["northwind"]["user"]["key"], "noah")

    def test_agent_prompt_is_one_valid_object_of_the_demo_tenant(self):
        # the prompt object the demo LangGraph agent's summariser asks the model gateway to complete.
        [prompt] = self.story["agent_prompts"]
        self.assertEqual((prompt["key"], prompt["tenant"], prompt["ref"]), ("support_copilot_summary", "acme", "demo/agent/support-copilot-summary.txt"))
        self.assertIn("resetting a password", prompt["text"])
        agent = (seed.ROOT / "examples/attach-langgraph/demo_agent/config.py").read_text(encoding="utf-8")
        self.assertIn('PROMPT_REF = "' + prompt["ref"] + '"', agent)
        for change, problem in (
                ({"ref": "/demo/agent/x.txt"}, "ref must be demo/agent/<name>"), ({"ref": "demo/agent/../x"}, "ref must be demo/agent/<name>"),
                ({"ref": "demo/agent/Upper.txt"}, "ref must be demo/agent/<name>"), ({"ref": "demo/other/x.txt"}, "ref must be demo/agent/<name>"),
                ({"ref": "demo/agent/a/b.txt"}, "ref must be demo/agent/<name>"), ({"ref": "demo/agent/" + "x" * 510}, "ref must be demo/agent/<name>"),
                ({"text": ""}, "the text must hold 1 byte to 1 MiB"), ({"text": "x" * ((1 << 20) + 1)}, "the text must hold 1 byte to 1 MiB"),
                ({"tenant": "nobody"}, "names unknown tenant nobody")):
            bad = copy.deepcopy(self.story)
            bad["agent_prompts"][0].update(change)
            self.assertTrue(any(problem in p for p in seed.validate_story(bad)), change)
        bad = copy.deepcopy(self.story)
        bad["agent_prompts"].append(dict(prompt))
        problems = seed.validate_story(bad)
        self.assertIn("duplicate agent prompt key: support_copilot_summary", problems)
        self.assertTrue(any(p.startswith("duplicate agent prompt ref: ") for p in problems))
        without = copy.deepcopy(self.story)
        del without["agent_prompts"]
        self.assertEqual(seed.validate_story(without), [])

    def test_duplicates_and_bad_ids_are_reported(self):
        bad = copy.deepcopy(self.story)
        bad["users"][1]["principal"] = bad["users"][0]["principal"]
        bad["agents"][1]["name"] = bad["agents"][0]["name"]
        bad["approvals"][0]["id"] = "not-a-uuid"
        bad["approvals"][2]["key"] = bad["approvals"][1]["key"]
        problems = "\n".join(seed.validate_story(bad))
        self.assertIn("duplicate principal", problems)
        self.assertIn("duplicate agents name", problems)
        self.assertIn("not a canonical UUIDv7: not-a-uuid", problems)
        self.assertIn("duplicate approval key", problems)

    def test_missing_state_is_reported(self):
        bad = copy.deepcopy(self.story)
        bad["approvals"] = [a for a in bad["approvals"] if a["state"] != "denied"]
        problems = "\n".join(seed.validate_story(bad))
        self.assertIn("approvals: three pending (one with two co-approvals), one approved and one denied", problems)
        # An approval is filed for an attached run that starts and stays running.
        for run in ("bot_v1_demo", "bot_v1_pr_review_failed", "no_such_run"):
            bad = copy.deepcopy(self.story)
            bad["approvals"][0]["run"] = run
            self.assertIn(f"approval refund_pending: run {run} must be an attached agent run of the story that starts and stays running",
                          seed.validate_story(bad))

    def test_derived_ids_are_stable_uuidv7(self):
        a, b = seed.derived_id("version", "x", "v1"), seed.derived_id("version", "x", "v1")
        self.assertEqual(a, b)
        self.assertRegex(a, r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        self.assertNotEqual(a, seed.derived_id("version", "x", "v2"))

    def test_session_principal_key(self):
        digest = hashlib.sha256(b"http://oidc.localhost:18090/local\x00018f6b2a-7c3e-7a11-9b4d-9e0f1a2b3c4e").hexdigest()
        self.assertEqual(seed.session_principal_key(), "session:opaque:principal:" + digest)



class FakeValkey:
    """GET/SET on an in-memory dict, the two valkey-cli commands the seeder sends."""

    def __init__(self):
        self.data, self.sets = {}, []

    def cli(self, *args):
        if args[0] == "GET":
            return self.data.get(args[1], "")
        if args[0] == "SET":
            self.data[args[1]] = args[2]
            self.sets.append(args)
            return "OK"
        raise AssertionError(args)


class LoginPrincipalTests(unittest.TestCase):
    ISSUER = "http://oidc.localhost:18090/local"

    def setUp(self):
        self.story = seed.load_story()

    def seeder(self, valkey, logs=None):
        return seed.Seeder(self.story, None, None, seed.MemoryLedger(), None,
                           log=(logs.append if logs is not None else (lambda *_: None)), valkey=valkey)

    def test_key_derivation_for_any_subject(self):
        sam = "018f6b2a-7c3e-7a11-9b4d-00000000d0a4"
        digest = hashlib.sha256((self.ISSUER + "\x00" + sam).encode()).hexdigest()
        self.assertEqual(seed.session_principal_key(subject=sam), "session:opaque:principal:" + digest)
        self.assertNotEqual(seed.session_principal_key(subject=sam), seed.session_principal_key())

    def everyone(self):
        """The seven Acme users and Noah (he signs in with the generated button, and is pinned like the seven)."""
        return [*self.story["users"], self.story["northwind"]["user"]]

    def test_every_user_is_pinned_to_its_own_principal(self):
        valkey = FakeValkey()
        pinned = self.seeder(valkey).pin_ui_principals()
        self.assertEqual(pinned, [u["name"] for u in self.everyone()])
        self.assertEqual(pinned[-1], "Noah Lindqvist")
        expected = {seed.session_principal_key(subject=u["principal"]): u["principal"] for u in self.everyone()}
        self.assertEqual(valkey.data, expected)
        self.assertEqual(len(expected), 8)
        for args in valkey.sets:
            self.assertEqual(args[3:], ("EX", str(365 * 24 * 3600)))

    def test_second_pass_pins_nothing_and_repairs_a_lost_key(self):
        valkey, logs = FakeValkey(), []
        self.seeder(valkey).pin_ui_principals()
        self.assertEqual(self.seeder(valkey, logs).pin_ui_principals(), [])
        self.assertIn("already pinned for all 8 users", logs[-1])
        sam = next(u for u in self.story["users"] if u["key"] == "sam")
        valkey.data[seed.session_principal_key(subject=sam["principal"])] = "018f6b2a-7c3e-7a11-9b4d-ffffffffffff"
        self.assertEqual(self.seeder(valkey).pin_ui_principals(), ["Sam Okafor"])
        self.assertEqual(valkey.data[seed.session_principal_key(subject=sam["principal"])], sam["principal"])

    def test_a_sign_in_before_the_pin_is_forgotten(self):
        class Statements:
            def __init__(self):
                self.ran = []

            def run(self, statement):
                self.ran.append(statement)
                return []

        def statement(northwind):
            sql, ledger = Statements(), seed.MemoryLedger()
            seeder = seed.Seeder(self.story, None, None, ledger, sql, log=lambda *_: None, valkey=FakeValkey())
            if northwind:
                seeder.tenant_ids["northwind"] = northwind
            seeder.pin_ui_principals()
            self.assertEqual(len(sql.ran), 1)
            return sql.ran[0]

        acme = next(t["id"] for t in self.story["tenants"] if t["key"] == "acme")
        northwind = "018f6b2a-7c3e-7a11-9b4d-00000000d0ff"
        noah, avery = self.story["northwind"]["user"]["principal"], self.story["users"][0]["principal"]
        rows = [(acme, u["principal"]) for u in self.story["users"]]
        for tenant, more in ((None, []), (northwind, [(northwind, avery), (northwind, noah)])):
            ran = statement(tenant)
            # Only this issuer's records, and each person's only in the tenants they are seeded in.
            self.assertTrue(ran.startswith(f"DELETE FROM login_principals WHERE issuer = '{self.ISSUER}' AND (tenant_id, subject) IN ("), ran)
            self.assertTrue(ran.endswith(") AND principal_id::text <> subject;"), ran)
            self.assertEqual(sorted(re.findall(r"\('([^']*)'::uuid, '([^']*)'\)", ran)), sorted(rows + more))

    PUBLIC_ISSUER = "https://oidc.demo.example.com/local"

    def scratch_root(self, env_demo=None):
        """A root holding only scripts/local_compose.py (the resolver) and, optionally, deploy/local/.env.demo."""
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        (root / "scripts").mkdir()
        (root / "deploy/local").mkdir(parents=True)
        shutil.copy(seed.ROOT / "scripts/local_compose.py", root / "scripts/local_compose.py")
        if env_demo is not None:
            (root / "deploy/local/.env.demo").write_text(env_demo)
        return root

    def test_issuer_follows_control_api_configuration(self):
        # demo-public-url: the seeder resolves the issuer exactly as scripts/local_compose.py hands it to
        # control-api (CONTROL_API_OIDC_ISSUER): the default, DEMO_OIDC_PUBLIC_URL + /local from the
        # environment, or from deploy/local/.env.demo (the environment wins).
        self.assertEqual(seed.oidc_issuer(self.scratch_root(), {}), seed.OIDC_ISSUER)
        self.assertEqual(seed.oidc_issuer(self.scratch_root(), {"DEMO_PUBLIC_URL": "https://demo.example.com"}), seed.OIDC_ISSUER)
        self.assertEqual(seed.oidc_issuer(self.scratch_root(), {"DEMO_OIDC_PUBLIC_URL": "https://oidc.demo.example.com"}), self.PUBLIC_ISSUER)
        stored = self.scratch_root("DEMO_OIDC_PUBLIC_URL=https://oidc.demo.example.com/\n")
        self.assertEqual(seed.oidc_issuer(stored, {}), self.PUBLIC_ISSUER)
        self.assertEqual(seed.oidc_issuer(stored, {"DEMO_OIDC_PUBLIC_URL": "https://other.example"}), "https://other.example/local")
        with self.assertRaisesRegex(RuntimeError, "DEMO_OIDC_PUBLIC_URL must use https"):
            seed.oidc_issuer(self.scratch_root(), {"DEMO_OIDC_PUBLIC_URL": "http://oidc.demo.example.com"})

    def test_pins_use_the_public_issuer(self):
        valkey, logs = FakeValkey(), []
        s = seed.Seeder(self.story, None, None, seed.MemoryLedger(), None, log=logs.append, valkey=valkey,
                        issuer=self.PUBLIC_ISSUER)
        s.pin_ui_principals()
        expected = {"session:opaque:principal:" + hashlib.sha256((self.PUBLIC_ISSUER + "\x00" + u["principal"]).encode()).hexdigest(): u["principal"]
                    for u in self.everyone()}
        self.assertEqual(valkey.data, expected)
        self.assertFalse(set(valkey.data) & {seed.session_principal_key(subject=u["principal"]) for u in self.everyone()})
        self.assertIn("issuer " + self.PUBLIC_ISSUER, logs[-1])

    def test_make_live_pins_under_the_resolved_issuer(self):
        calls = []
        originals = {name: getattr(seed, name) for name in ("Psql", "SqlLedger", "S3", "read_minio_secret", "Api", "Valkey", "oidc_issuer")}
        try:
            seed.Psql = seed.Api = seed.Valkey = lambda *a, **k: None
            seed.SqlLedger = lambda sql: seed.MemoryLedger()
            seed.S3 = lambda secret: None
            seed.read_minio_secret = lambda: "x"
            seed.oidc_issuer = lambda *a, **k: calls.append(a) or self.PUBLIC_ISSUER
            self.assertEqual(seed.make_live().issuer, self.PUBLIC_ISSUER)
        finally:
            for name, value in originals.items():
                setattr(seed, name, value)
        self.assertEqual(calls, [()])

    def test_one_button_per_user(self):
        # one button per user, one group each; Sam Okafor signs in as the security lead.
        buttons = seed.login_buttons(self.story)
        self.assertEqual([(b["label"], b["username"]) for b in buttons], [(u["name"], u["principal"]) for u in self.story["users"]])
        self.assertEqual([b["claims"]["groups"] for b in buttons], [[u["role"]] for u in self.story["users"]])
        sam = next(b for b in buttons if b["label"] == "Sam Okafor")
        self.assertEqual((sam["username"], sam["claims"]["groups"]), ("018f6b2a-7c3e-7a11-9b4d-00000000d0a4", ["security-lead"]))

    def test_login_page_matches_the_story(self):
        forms = login_forms(LOGIN_PAGE.read_text(encoding="utf-8"))
        got = [{"label": f["label"], "username": f["username"], "claims": json.loads(f["claims"])} for f in forms]
        want = [{k: b[k] for k in ("label", "username", "claims")} for b in seed.login_buttons(self.story)]
        self.assertEqual(got, want)
        self.assertEqual([(f["method"], f["action"]) for f in forms], [("post", None)] * 7)
        acme = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d"
        self.assertEqual(got[3], {"label": "Sam Okafor", "username": "018f6b2a-7c3e-7a11-9b4d-00000000d0a4",
                                  "claims": {"groups": ["security-lead"], "tenant_id": acme, "preferred_username": "Sam Okafor",
                                             "name": "Sam Okafor"}})
    # Noah signs in with a button generated once Northwind's server-minted id is known.
    NORTHWIND = "018f6b2a-7c3e-7a11-8b4d-0000000000e2"
    ACME = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d"

    def test_northwind_button_carries_the_minted_id(self):
        noah = self.story["northwind"]["user"]
        buttons = seed.login_buttons(self.story, self.NORTHWIND)
        self.assertEqual(buttons[:7], seed.login_buttons(self.story), "the seven Acme buttons first, as they are")
        self.assertEqual(buttons[7], {"label": "Noah Lindqvist", "username": noah["principal"], "role": "operator",
                                      "claims": {"groups": ["operator"], "tenant_id": self.NORTHWIND, "preferred_username": "Noah Lindqvist",
                                                 "name": "Noah Lindqvist"}})
        self.assertNotIn(self.ACME, json.dumps(buttons[7]), "never the Acme id")
        other = "018f6b2a-7c3e-7a11-8b4d-0000000000e3"
        self.assertEqual(seed.login_buttons(self.story, other)[7]["claims"]["tenant_id"], other, "the id passed in, whatever it is")
        for bad in (self.ACME, "", "northwind", self.NORTHWIND.upper(), "018f6b2a-7c3e-4a11-8b4d-0000000000e2",
                    "018f6b2a-7c3e-7a11-cb4d-0000000000e2", self.NORTHWIND + "\n", 7):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                seed.login_buttons(self.story, bad)

    def test_generated_page_is_the_static_page_plus_noah(self):
        static = LOGIN_PAGE.read_text(encoding="utf-8")
        page = seed.northwind_login_page(static, self.story, self.NORTHWIND)
        at = static.index("  </main>")
        self.assertEqual(page[:at], static[:at], "the bytes before the insertion point are the static page's")
        self.assertTrue(page.endswith(static[at:]), "and so are the bytes after it")
        forms = login_forms(page)
        self.assertEqual(forms[:7], login_forms(static))
        noah = forms[7]
        self.assertEqual((noah["method"], noah["action"], noah["label"], noah["username"]),
                         ("post", None, "Noah Lindqvist", self.story["northwind"]["user"]["principal"]))
        self.assertEqual(json.loads(noah["claims"]), seed.login_buttons(self.story, self.NORTHWIND)[7]["claims"])
        self.assertEqual(noah["title"], self.story["northwind"]["user"]["title"])
        added = page[at:len(page) - len(static) + at]
        self.assertEqual(added.count("<p>"), 1)
        self.assertIn("Northwind Labs is a second tenant", added)
        self.assertIn("server mints when the demo is seeded", added)
        # The claims are escaped exactly as the static forms are: compact JSON, quotes as &quot;.
        self.assertIn('value="{&quot;groups&quot;:[&quot;operator&quot;],&quot;tenant_id&quot;:&quot;' + self.NORTHWIND + '&quot;', added)
        self.assertEqual(added.count('<form method="post">'), 1)
        for broken in (static.replace("  </main>", ""), static.replace("  </main>", "  </main>\n  </main>")):
            with self.assertRaisesRegex(ValueError, "exactly one"):
                seed.northwind_login_page(broken, self.story, self.NORTHWIND)
        with self.assertRaises(ValueError):
            seed.northwind_login_page(static, self.story, self.ACME)

    def test_login_page_is_written_once_and_left_alone_when_unchanged(self):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        target = folder / "login.generated.html"
        static = LOGIN_PAGE.read_text(encoding="utf-8")
        line = seed.write_login_page(LOGIN_PAGE, target, self.story, None)
        self.assertTrue(line.startswith("written "), line)
        self.assertIn("7 sign-in buttons", line)
        self.assertEqual(target.read_text(encoding="utf-8"), static, "without the id: the static page alone")
        self.assertEqual(stat_mode(target), 0o644)
        line = seed.write_login_page(LOGIN_PAGE, target, self.story, self.NORTHWIND)
        self.assertTrue(line.startswith("written "), line)
        self.assertIn("8 sign-in buttons", line)
        self.assertIn("Noah Lindqvist", line)
        written = target.stat()
        self.assertEqual(target.read_text(encoding="utf-8"), seed.northwind_login_page(static, self.story, self.NORTHWIND))
        line = seed.write_login_page(LOGIN_PAGE, target, self.story, self.NORTHWIND)
        self.assertTrue(line.startswith("unchanged "), line)
        self.assertEqual((target.stat().st_ino, target.stat().st_mtime_ns), (written.st_ino, written.st_mtime_ns), "an identical file is left alone")
        self.assertEqual(sorted(p.name for p in folder.iterdir()), ["login.generated.html"], "no temporary file left behind")
        self.assertEqual(stat_mode(target), 0o644)


def stat_mode(path):
    return os.stat(path).st_mode & 0o777


def login_forms(text):
    """The forms of an OIDC mock login page: method, action, the hidden fields, and the button's name and title."""
    class Forms(html.parser.HTMLParser):
        def __init__(self):
            super().__init__()
            self.forms, self.span = [], None

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "form":
                self.forms.append({"method": attrs.get("method"), "action": attrs.get("action")})
            elif tag == "input" and attrs.get("type") == "hidden":
                self.forms[-1][attrs["name"]] = attrs["value"]
            elif tag == "span" and attrs.get("class") in ("name", "title"):
                self.span = {"name": "label", "title": "title"}[attrs["class"]]
            elif tag == "script":
                raise AssertionError("the login page needs no script")
            elif tag in ("link", "img") or (tag == "button" and attrs.get("type") != "submit"):
                raise AssertionError("no external assets; every button submits its own form")

        def handle_data(self, data):
            if self.span:
                self.forms[-1][self.span], self.span = data, None

    parser = Forms()
    parser.feed(text)
    parser.close()
    return parser.forms


class DecisionTests(unittest.TestCase):
    def test_truth_table(self):
        self.assertEqual(seed.decide(None, None), "create")
        self.assertEqual(seed.decide({"id": 1}, None), "create")  # recorded but gone (e.g. a wiped table): recreate
        self.assertEqual(seed.decide(None, {"id": 1}), "adopt")
        self.assertEqual(seed.decide({"id": 1}, {"id": 1}), "skip")


class FakeApi:
    """The public routes the API-only steps call, with the server's replay semantics."""

    def __init__(self):
        self.calls, self.posts = 0, []
        self.agents, self.versions, self.dataplanes = {}, {}, {}
        self.tenants, self.replays, self.next_id = {}, {}, 0

    def _id(self):
        self.next_id += 1
        return f"018f6b2a-7c3e-7a11-8b4d-{self.next_id:012x}"

    def request(self, who, method, path, body=None, headers=None, expect=(200, 201, 202, 204)):
        self.calls += 1
        key = (headers or {}).get("Idempotency-Key")
        if method == "POST":
            self.posts.append(path)
            if key and (path, key) in self.replays:
                return 200, self.replays[(path, key)]
        tenant = who["tenant"]
        if (method, path) == ("POST", "/api/v1/tenants"):
            out = {"id": self._id(), "slug": body["slug"]}
            self.tenants[out["id"]] = out
        elif (method, path) == ("GET", "/v1/agents"):
            return 200, {"items": list(self.agents.values())}
        elif (method, path) == ("POST", "/v1/agents"):
            out = {"id": self._id(), "name": body["name"]}
            self.agents[out["id"]] = out
            self.versions[out["id"]] = []
        elif method == "GET" and path.startswith("/v1/agents/") and path.endswith("/versions"):
            return 200, {"items": list(self.versions[path.split("/")[3]])}
        elif method == "POST" and path.startswith("/v1/agents/") and path.endswith("/versions"):
            vs = self.versions[path.split("/")[3]]
            out = {"id": self._id(), "ordinal": len(vs) + 1}
            vs.append(out)
        elif (method, path) == ("GET", "/v1/hybrid/dataplanes"):
            return 200, {"items": list(self.dataplanes.values())}
        elif (method, path) == ("POST", "/v1/hybrid/dataplanes"):
            out = dict(body, state="active")
            self.dataplanes[body["dataplane_id"]] = out
        elif method == "POST" and path.startswith("/v1/hybrid/dataplanes/") and path.endswith("/retire"):
            out = self.dataplanes[path.split("/")[4]]
            out["state"] = "retired"
        else:
            raise AssertionError(f"unexpected {method} {path}")
        if key:
            self.replays[(path, key)] = out
        return 201, out


class FakeS3:
    def __init__(self):
        self.objects, self.puts = {}, 0

    def head(self, key):
        return len(self.objects[key]) if key in self.objects else None

    def put(self, key, body):
        self.puts += 1
        self.objects[key] = body


class IdempotencyTests(unittest.TestCase):
    """Two passes over the API-only steps against a fake API: the second creates nothing."""

    def make(self, api, s3, ledger):
        story = seed.load_story()
        return seed.Seeder(story, api, s3, ledger, sql=None, log=lambda *_: None)

    def run_pass(self, seeder):
        seeder.seed_tenants()
        seeder.seed_agents()
        seeder.seed_dataplanes()
        return seeder.stats

    def test_second_pass_creates_nothing(self):
        api, s3, ledger = FakeApi(), FakeS3(), seed.MemoryLedger()
        first = self.run_pass(self.make(api, s3, ledger))
        snapshot = (len(api.agents), sum(map(len, api.versions.values())), len(api.dataplanes), len(api.tenants), s3.puts)
        self.assertGreater(first["created"], 0)
        second = self.run_pass(self.make(api, s3, ledger))
        self.assertEqual(second["created"], 0, second)
        self.assertEqual(snapshot, (len(api.agents), sum(map(len, api.versions.values())), len(api.dataplanes), len(api.tenants), s3.puts))

    def test_lost_ledger_adopts_instead_of_duplicating(self):
        api, s3 = FakeApi(), FakeS3()
        self.run_pass(self.make(api, s3, seed.MemoryLedger()))
        before = (len(api.agents), len(api.dataplanes), len(api.tenants))
        again = self.run_pass(self.make(api, s3, seed.MemoryLedger()))  # a fresh, empty ledger
        self.assertGreater(again["adopted"], 0)
        self.assertEqual(before, (len(api.agents), len(api.dataplanes), len(api.tenants)))

    def test_once_runs_an_action_once(self):
        ledger, calls = seed.MemoryLedger(), []
        s = seed.Seeder({"users": [], "tenants": []}, None, None, ledger, None, log=lambda *_: None)
        for _ in range(3):
            s.once("kill.drill.engage", lambda: calls.append(1) or {"id": "x"}, "kill")
        self.assertEqual(len(calls), 1)
        self.assertEqual(s.stats["skipped"], 2)

    def test_restore_reuploads_only_missing_objects(self):
        api, s3, ledger = FakeApi(), FakeS3(), seed.MemoryLedger()
        seeder = self.make(api, s3, ledger)
        self.run_pass(seeder)
        # the demo agent's prompt object is no step's by-product; only ensure_objects writes it.
        prompt = f"tenants/{seeder.tenant_id('acme')}/demo/agent/support-copilot-summary.txt"
        self.assertNotIn(prompt, s3.objects)
        self.assertEqual(seeder.ensure_objects(), 1)
        self.assertIn(prompt, s3.objects)
        self.assertEqual(seeder.ensure_objects(), 0)
        s3.objects.pop(next(iter(s3.objects)))  # MinIO lost one object (no volume)
        self.assertEqual(seeder.ensure_objects(), 1)

    def test_agent_prompt_object_is_written_under_its_tenant_and_restored(self):
        # the prompt the demo agent's summariser names (the model gateway reads tenants/<tenant>/<prompt_ref>).
        s3 = FakeS3()
        seeder = self.make(FakeApi(), s3, seed.MemoryLedger())
        [prompt] = seeder.story["agent_prompts"]
        # A prompt of a tenant whose id is not known yet (Northwind is created by the seeder) is left for a later pass.
        seeder.story["agent_prompts"].append(dict(prompt, key="later", tenant="northwind"))
        self.assertIsNone(seeder.tenant_id("northwind"))
        self.assertEqual(seeder.ensure_objects(), 1)
        key = "tenants/018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d/demo/agent/support-copilot-summary.txt"
        self.assertEqual(s3.objects, {key: prompt["text"].encode("utf-8")})
        self.assertEqual((seeder.ensure_objects(), s3.puts), (0, 1))  # a second pass writes nothing
        s3.objects.clear()  # `down`: MinIO has no volume
        seeder.restore()
        self.assertEqual(s3.objects, {key: prompt["text"].encode("utf-8")})
        prompt["text"] += " Changed."  # an edited prompt has another size and is written again
        self.assertEqual(seeder.ensure_objects(), 1)
        self.assertTrue(s3.objects[key].endswith(b" Changed."))


class FakePsql:
    """A fake psql connection for the SQL steps: answers the seeder's lookups from in-memory state
    and records every write, so a second pass can be shown to write nothing."""

    def __init__(self):
        self.approvals, self.principals = set(), set()
        self.writes, self.queries = [], []

    def run(self, sql):
        self.queries.append(sql)
        if sql.startswith("SELECT 1 FROM principals"):
            return [["1"]] if re.search(r"id = '([^']+)'", sql).group(1) in self.principals else []
        if sql.startswith("SELECT 1 FROM hitl_approval_requests"):
            found = re.search(r"id = '([^']+)'", sql).group(1) in self.approvals
            key = re.search(r"idempotency_key = '([^']+)'", sql)
            return [["1"]] if found or (key and key.group(1) in self.approvals) else []
        # Everything else is a write.
        self.writes.append(sql)
        if "INSERT INTO principals" in sql:
            self.principals.add(re.search(r"VALUES \('([^']+)'", sql).group(1))
        if "INSERT INTO hitl_approval_requests" in sql:
            self.approvals.add(re.search(r"VALUES \('([^']+)'", sql).group(1))
        return []


class SqlStepIdempotencyTests(unittest.TestCase):
    """The SQL fallback steps decide skip-or-write from natural keys; a second pass writes nothing."""

    def make(self, sql, ledger, s3):
        story = seed.load_story()
        s = seed.Seeder(story, None, s3, ledger, sql, log=lambda *_: None)
        s.tenant_ids["acme"] = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d"
        # A stack from before: the approvals route was probed and is unavailable.
        s.live.update(approvals=False)
        return s

    def test_principals_one_row_per_story_user_and_idempotent(self):
        sql, ledger, s3 = FakePsql(), seed.MemoryLedger(), FakeS3()
        s = self.make(sql, ledger, s3)
        s.tenant_ids["northwind"] = "018f6b2a-7c3e-7a11-8b4d-0000000000e2"
        s.seed_principals()
        users = [*s.story["users"], s.story["northwind"]["user"]]
        inserts = [w for w in sql.writes if "INSERT INTO principals" in w]
        self.assertEqual(len(inserts), len(users))
        self.assertIn("'Sam Okafor'", "".join(inserts))
        noah = next(w for w in inserts if "'Noah Lindqvist'" in w)
        self.assertIn("'018f6b2a-7c3e-7a11-8b4d-0000000000e2'", noah)
        self.assertTrue(all("'user'" in w and "ON CONFLICT DO NOTHING" in w for w in inserts))
        again = self.make(sql, ledger, s3)
        again.tenant_ids["northwind"] = "018f6b2a-7c3e-7a11-8b4d-0000000000e2"
        again.seed_principals()
        self.assertEqual(len([w for w in sql.writes if "INSERT INTO principals" in w]), len(users))
        with self.assertRaises(RuntimeError):  # an unknown tenant is a failure, not a silent skip
            self.make(FakePsql(), ledger, s3).seed_principals()
        self.assertEqual(len([w for w in sql.writes if "INSERT INTO principals" in w]), len(users))  # second pass writes nothing

    def test_seeded_tenant_organization_takes_the_story_name(self):
        sql = FakePsql()
        s = self.make(sql, seed.MemoryLedger(), FakeS3())
        s.tenant_ids["northwind"] = "018f6b2a-7c3e-7a11-8b4d-0000000000e2"
        s.seed_principals()
        renames = [w for w in sql.writes if "UPDATE organizations" in w]
        self.assertEqual(len(renames), 1)  # only the tenant seed_dev.sh made; Northwind is created with its name
        self.assertIn("SET name = 'Acme Research'", renames[0])
        self.assertIn("t.id = '018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d'", renames[0])
        self.assertIn("o.name <> 'Acme Research'", renames[0])  # a second pass changes nothing

    def test_approvals_twice_write_once(self):
        sql, ledger, s3 = FakePsql(), seed.MemoryLedger(), FakeS3()
        start_approval_run(ledger)
        self.make(sql, ledger, s3).seed_approvals()
        approvals = len(seed.load_story()["approvals"])
        self.assertEqual(len(sql.writes), approvals)  # the co-approvals of the wire approval are API-only: skipped on the SQL path
        self.make(sql, ledger, s3).seed_approvals()
        self.assertEqual((len(sql.writes), s3.puts), (approvals, approvals))


class ProductApi:
    """The product route the seeder probes: approvals (create, deny, approve, co-approve).
    `unavailable` answers 503 (a stack from before)."""

    def __init__(self, sql=None, unavailable=False):
        self.sql, self.unavailable, self.calls, self.next_id = sql, unavailable, [], 0

    def request(self, who, method, path, body=None, headers=None, expect=(200, 201, 202, 204)):
        self.calls.append((who, method, path, body, dict(headers or {})))
        if self.unavailable:
            raise seed.ApiError(503, '{"code":"ERROR_CODE_V1_UNAVAILABLE"}', method, path)
        self.next_id += 1
        new_id = f"018f6b2a-7c3e-7a11-8b4d-{0xa0000 + self.next_id:012x}"
        if path == "/v1/approvals":
            self.sql.approvals.update({new_id, headers["Idempotency-Key"]})
            return 201, {"id": new_id, "state": "pending"}
        if path.endswith("/deny"):
            return 200, {"id": path.split("/")[3], "state": "denied"}
        if path.endswith("/approve"):
            return 200, {"id": path.split("/")[3], "state": "approved"}
        if path.endswith("/co-approve"):
            return 200, {"id": path.split("/")[3], "state": "pending"}
        raise AssertionError(f"unexpected {method} {path}")


class ProductProbeTests(unittest.TestCase):
    """approvals go through the product when the stack can create them; one probe per pass (a 503) keeps the
    SQL fallback."""

    def make(self, sql, api, ledger=None, s3=None, **kwargs):
        story = seed.load_story()
        s = seed.Seeder(story, api, s3 or FakeS3(), ledger or seed.MemoryLedger(), sql, log=lambda *_: None, **kwargs)
        s.tenant_ids["acme"] = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d"
        return s

    def test_other_api_errors_are_not_a_fallback(self):
        sql = FakePsql()
        api = ProductApi(sql)
        api.request = lambda *a, **k: (_ for _ in ()).throw(seed.ApiError(409, "conflict", "POST", "/x"))
        s = self.make(sql, api)
        start_approval_run(s.ledger)
        with self.assertRaises(seed.ApiError):
            s.seed_approvals()
        self.assertFalse(sql.writes)
        self.assertIsNone(s.live["approvals"])

    def test_approvals_go_through_the_api_and_the_denied_one_is_denied(self):
        sql, ledger = FakePsql(), seed.MemoryLedger()
        api = ProductApi(sql)
        s = self.make(sql, api, ledger)
        start_approval_run(ledger)
        s.seed_approvals()
        self.assertFalse([w for w in sql.writes if "hitl_approval_requests" in w])
        # every approval is filed for the run the seed started that it names, never for an id with no row
        runs = {"demo-seed." + a["key"]: APPROVAL_RUNS[a["run"]] for a in s.story["approvals"]}
        for call in api.calls:
            if call[2] == "/v1/approvals":
                self.assertEqual(call[3]["invocation"]["envelope"]["labels"]["agent_run_id"], runs[call[4]["Idempotency-Key"]])
        self.assertEqual(sorted(runs.values()), sorted([STORY_APPROVAL_RUN] * 4 + [REVIEW_APPROVAL_RUN]))
        routes = [(c[0]["role"], c[2]) for c in api.calls]
        self.assertEqual([r for r in routes if r[1] == "/v1/approvals"], [("agent-owner", "/v1/approvals")] * 5)
        # The review-comment approval (it moved from the removed run-review section) is a plain pending one.
        review = next(c for c in api.calls if c[2] == "/v1/approvals" and c[4]["Idempotency-Key"] == "demo-seed.review_comment_pending")
        self.assertEqual((review[3]["invocation"]["envelope"]["capability"], review[3]["invocation"]["envelope"]["purpose"],
                          review[3]["risk_score"]), ("repo.post_review_comment", "pr.review", 78))
        self.assertEqual(ledger.get("approval.review_comment_pending")["via"], "api")
        # D5b: the high-consequence wire approval gets two co-approvals (Avery, then Olivia), once each.
        co = [c for c in api.calls if c[2].endswith("/co-approve")]
        self.assertEqual([(c[0]["role"], c[0]["principal"], c[4]["Idempotency-Key"]) for c in co],
                         [("admin", s.users["avery"]["principal"], "demo-seed.coapprove.wire_coapprove.avery"),
                          ("operator", s.users["olivia"]["principal"], "demo-seed.coapprove.wire_coapprove.olivia")])
        self.assertEqual(co[0][2], f"/v1/approvals/{ledger.get('approval.wire_coapprove')['id']}/co-approve")
        denies = [c for c in api.calls if c[2].endswith("/deny")]
        self.assertEqual(len(denies), 1)
        self.assertEqual((denies[0][0]["role"], denies[0][3]), ("admin", None))
        # D5b: the approved call is approved by Avery (not the requester, Taylor) through the API.
        approves = [c for c in api.calls if c[2].endswith("/approve")]
        self.assertEqual([(c[0]["principal"], c[4]["Idempotency-Key"]) for c in approves],
                         [(s.users["avery"]["principal"], "demo-seed.approve.refund_approved")])
        self.assertNotEqual(approves[0][0]["principal"], s.users["taylor"]["principal"])
        for a in s.story["approvals"]:
            rec = ledger.get(f"approval.{a['key']}")
            self.assertEqual(rec["via"], "api")
            self.assertEqual(rec["args_relative"], f"hitl/approvals/{rec['id']}/invocation.json")
            self.assertEqual(json.loads(rec["invocation"])["arguments"], a["arguments"])
            post = next(c for c in api.calls if c[2] == "/v1/approvals" and c[4]["Idempotency-Key"] == "demo-seed." + a["key"])
            self.assertEqual(post[3]["invocation"]["envelope"]["principal"]["id"], s.users[a["requester"]]["principal"])
        before = len(api.calls)
        s.seed_approvals()  # second pass: found by idempotency key, nothing created, no second co-approval
        self.assertEqual(len(api.calls), before)

    def test_approvals_503_keeps_the_sql_fallback(self):
        sql = FakePsql()
        api = ProductApi(sql, unavailable=True)
        s = self.make(sql, api)
        start_approval_run(s.ledger)
        s.seed_approvals()
        self.assertEqual(len([c for c in api.calls if c[2] == "/v1/approvals"]), 1, "probed once")
        inserts = [w for w in sql.writes if "INSERT INTO hitl_approval_requests" in w]
        self.assertEqual(len(inserts), 5)
        self.assertEqual(sum(STORY_APPROVAL_RUN in w for w in inserts), 4)
        self.assertEqual(sum(REVIEW_APPROVAL_RUN in w for w in inserts), 1)
        self.assertTrue(all(", true) ON CONFLICT (id) DO NOTHING" in w for w in inserts), "bound to the run, which has a row")

    def test_an_approval_without_a_started_run_is_left_out_not_filed_for_a_run_with_no_row(self):
        # the create path refuses a run id with no row, so the seed files nothing when the run was not started
        sql = FakePsql()
        api = ProductApi(sql)
        s = self.make(sql, api)
        with self.assertRaises(seed.FlowSkipped) as skipped:
            s.seed_approvals()
        self.assertIn("bot_v1_approvals_running", str(skipped.exception))
        self.assertFalse([c for c in api.calls if c[2] == "/v1/approvals"])
        self.assertFalse([w for w in sql.writes if "hitl_approval_requests" in w])
        s.ledger.put("agent_run.bot_v1_approvals_running", {"status": 412, "body": "refused", "note": "n"})
        with self.assertRaises(seed.FlowSkipped):
            s.seed_approvals()
        story = json.loads((HERE / "story.json").read_text(encoding="utf-8"))
        keys = {r["key"] for r in story["agent_runs"] if r.get("expect") == 201}
        for a in story["approvals"]:
            self.assertNotIn("agent_run_id", a, "a literal run id has no row")
            self.assertIn(a["run"], keys, "a story approval names a run the story starts (expect 201)")


class GrantSql:
    """psql for the one backdated grant: the INSERT lands in the fake API's delegation list, once per
    idempotency key, as the table's unique key and ON CONFLICT DO NOTHING make it."""

    def __init__(self, api):
        self.api = api
        self.writes = api.sql_writes = []

    def run(self, sql):
        self.writes.append(sql)
        values = re.fullmatch(r"INSERT INTO delegations \(([a-z_,\s]+)\)\nVALUES \((.*)\)\nON CONFLICT \(tenant_id, idempotency_key\) DO NOTHING;", sql, re.S)
        assert values, sql
        columns = [c.strip() for c in values.group(1).split(",")]
        assert columns == ["id", "tenant_id", "grantor_principal_id", "grantee_principal_id", "parent_id", "capabilities", "environments", "not_before",
                           "expires_at", "chain_depth", "sponsor_principal_id", "state", "created_at", "idempotency_key"], "the columns the product's insert writes"
        parts = re.findall(r"ARRAY\[[^\]]*\]::text\[\]|'(?:[^']|'')*'|NULL|\d+", values.group(2))
        assert len(parts) == len(columns), parts
        row = {}
        for column, part in zip(columns, parts):
            row[column] = re.findall(r"'([^']*)'", part) if part.startswith("ARRAY") else None if part == "NULL" else part.strip("'")
        if not any(x.get("idempotency_key") == row["idempotency_key"] for x in self.api.delegations):
            self.api.delegations.append(row)
        return []


DELIVERY_MIGRATION = HERE.parents[3] / "migrations/modules/governance/0044_event_deliveries.up.sql"


class DeliverySql:
    """psql for the seeded deliveries: one transaction as tenancy_app, bound to the tenant, applied to the fake API's
    delivery log under the rules of the event_deliveries migration (its vocabulary and grants are read from the file)."""

    def __init__(self, api):
        self.api = api
        self.writes, self.statements = [], []
        text = DELIVERY_MIGRATION.read_text(encoding="utf-8")
        listed = lambda pattern: re.findall(r"'([a-z_]*)'", re.search(pattern, text, re.S).group(1))  # noqa: E731
        self.states, self.reasons = listed(r"CHECK \(state IN \((.*?)\)"), listed(r"CHECK \(reason IN \((.*?)\)\)")
        self.updatable = re.search(r"GRANT UPDATE \(([a-z_, ]+)\) ON event_deliveries TO tenancy_app", text).group(1).split(", ")

    @staticmethod
    def literals(text):
        """The values of a comma-separated SQL list: quoted strings, numbers and now() expressions."""
        return [v.strip("'") for v in re.findall(r"'[^']*'(?= *(?:,|$))|\d+|now\(\)(?: \+ interval '[^']*')?", text)]

    def run(self, sql):
        self.statements.append(sql)
        if sql.startswith("SELECT id FROM event_deliveries WHERE id IN ("):
            lookup = re.fullmatch(r"SELECT id FROM event_deliveries WHERE id IN \((.*)\) AND tenant_id = '([^']+)' AND subscription_id = '([^']+)';", sql)
            assert lookup, "the lookup names the tenant and the subscription"
            return [[d["id"]] for d in self.api.deliveries if d["id"] in self.literals(lookup.group(1))
                    and (d["tenant_id"], d["subscription_id"]) == lookup.group(2, 3)]
        self.writes.append(sql)
        lines = [x.strip() for x in sql.split(";") if x.strip()]
        assert (lines[0], lines[1], lines[-1]) == ("BEGIN", "SET LOCAL ROLE tenancy_app", "COMMIT"), "one transaction, as the application role"
        tenant = re.fullmatch(r"SET LOCAL app\.tenant_id = '([^']+)'", lines[2]).group(1)
        rows = {d["id"]: dict(d) for d in self.api.deliveries}
        for statement in lines[3:-1]:
            insert = re.fullmatch(r"INSERT INTO event_deliveries \(([a-z_, ]+)\) VALUES\n(.*)\nON CONFLICT \(id\) DO NOTHING", statement, re.S)
            if insert:
                columns = insert.group(1).split(", ")
                assert not {"state", "attempts", "last_status", "reason", "settled_at"} & set(columns), "invalid event delivery: a delivery is born pending"
                for values in re.findall(r"\(([^()]*)\)", insert.group(2)):
                    row = dict(zip(columns, self.literals(values), strict=True))
                    assert row["tenant_id"] == tenant, "row-level security"
                    assert row["subscription_id"] in {x["id"] for x in self.api.subscriptions}, "event delivery subscription not in tenant"
                    rows.setdefault(row["id"], dict(row, state="pending", attempts="0", last_status="0", reason="", settled_at=None))
                continue
            update = re.fullmatch(r"UPDATE event_deliveries SET (.*) WHERE id = '([^']+)' AND state = 'pending' AND attempts = 0", statement, re.S)
            assert update, statement
            change = dict(re.findall(r"([a-z_]+) = ('[^']*'|\d+|now\(\)(?: \+ interval '[^']*')?)", update.group(1)))
            assert set(change) <= set(self.updatable), "permission denied for a column"
            row = rows[update.group(2)]
            if (row["state"], row["attempts"]) != ("pending", "0"):
                continue
            row.update({k: v.strip("'") for k, v in change.items()})
            assert row["state"] in self.states and row["reason"] in self.reasons, "a check constraint"
            assert (row["state"] == "pending") == (row["settled_at"] is None), "a settled delivery has its time"
        assert len({(d["subscription_id"], d["outbox_id"]) for d in rows.values()}) == len(rows), "one first delivery per subscription and event"
        self.api.deliveries[:] = rows.values()
        return []


def ledger_ids(seeder):
    return {k.split(".")[1] for k, _ in seeder._ledger_items("kill.") if k.endswith(".engage")}


LISTING_KEY_ID = "local-marketplace-1"


def fake_signature(statement):
    """What the tests' signer returns for a statement (the real one is `demokeys sign-listing`, tested in Go): a value
    the fake marketplace can check, in the shape the approve route takes (standard base64)."""
    return base64.b64encode(hashlib.sha256(b"signed with the demo publisher's key\x00" + statement.encode()).digest()).decode("ascii")


class FlowApi:
    """The persona-flow routes with the server's replay-by-key behaviour and the rules the demo relies on
    (a maker cannot approve their own change). Every call is recorded as (who, method, path, body, headers); a route
    it does not know (every data-plane route) is an AssertionError."""

    def __init__(self, refuse=None):
        self.calls, self.n, self.replays, self.refuse = [], 0, {}, refuse or {}
        self.changes, self.tools, self.versions = {}, {}, {}
        self.delegations, self.peers, self.kills = [], [], {}
        self.mcp, self.previews, self.listings = {}, [], []
        self.catalog, self.trusted_key = {}, LISTING_KEY_ID   # the listings by id, and the one key id the verifier trusts
        # worker-temporal's execution of an approved tool_classification ("executed", "failed", or "never"), the
        # classification every version reads (None: the story's class decides) and the versions approved so far.
        self.execute, self.classification, self.classified = "executed", None, set()
        self.issuers, self.subscriptions, self.deliveries, self.connectors = {}, [], [], []
        self.story_tools = {t["name"]: t for t in seed.load_story()["tools"]}

    def tool_version(self, name, ordinal):
        """GET /v1/tools/{name}/versions/{n}: pending_classification for a story version below high and irreversible
        (until its approval executes), declared otherwise."""
        tool = self.story_tools[name]
        if self.classification is not None:
            classification = self.classification
        elif (name, ordinal) in self.classified:
            classification = "approved"
        elif (tool["base_risk"], tool["reversibility"]) != ("high", "irreversible"):
            classification = "pending_classification"
        else:
            classification = "declared"
        return {"name": name, "ordinal": ordinal, "base_risk": tool["base_risk"], "reversibility": tool["reversibility"],
                "classification": classification}

    def listing_view(self, listing):
        """A listing as the marketplace presents it: the statement a publisher signs binds the pin and the SBOM digest."""
        statement = json.dumps({"_type": "https://ent-harness.example/marketplace/listing/v1", "artifact_digest": listing["artifact_digest"],
                                "config_digest": listing["config_digest"], "sbom_digest": listing["sbom_digest"] or "", "components": []}, separators=(",", ":"))
        return dict(listing, signed_statement=statement)

    def _id(self):
        self.n += 1
        return f"018f6b2a-7c3e-7a11-8b4d-{0xc0000 + self.n:012x}"

    def request(self, who, method, path, body=None, headers=None, expect=(200, 201, 202, 204)):
        headers = dict(headers or {})
        self.calls.append((who, method, path, body, headers))
        for prefix, status in self.refuse.items():
            if path.startswith(prefix):
                raise seed.ApiError(status, '{"code":"ERROR_CODE_V1_UNAVAILABLE"}', method, path)
        key = headers.get("Idempotency-Key")
        if method == "POST" and key and (path, key) in self.replays:
            return 200, self.replays[(path, key)]   # the row as it is now: one deleted since comes back deleted
        status, out = self.route(who, method, path.split("?")[0], body, key)
        if method == "POST" and key:
            self.replays[(path, key)] = out
        return status, out

    def route(self, who, method, path, body, key):
        tail = path.split("/")
        if (method, path) == ("GET", "/v1/change-requests"):
            return 200, {"items": list(self.changes.values())}
        if (method, path) == ("POST", "/v1/change-requests"):
            out = {"id": self._id(), "kind": body["kind"], "state": "pending", "execution_state": "waiting", "maker_principal_id": who["principal"],
                   "maker_role": who["role"], "subject": seed.change_subject(body["kind"], body["payload"]), "payload": body["payload"]}
            if body["kind"] == "tool_classification":
                version = self.tool_version(body["payload"]["tool_name"], body["payload"]["tool_version"])
                if version["classification"] != "pending_classification":
                    raise seed.ApiError(412, "classification_not_pending", method, path)
            self.changes[out["id"]] = out
            return 201, out
        if tail[1:3] == ["v1", "change-requests"]:
            c = self.changes[tail[3]]
            if method == "POST":
                if c["maker_principal_id"] == who["principal"]:
                    raise seed.ApiError(403, "self_approval", method, path)
                c["state"] = "approved" if tail[4] == "approve" else "rejected"
                if c["kind"] == "trusted_issuer" and tail[4] == "approve" and self.execute != "never":
                    c["execution_state"] = self.execute   # worker-temporal writes the registration
                    if self.execute == "executed":
                        self.issuers[c["payload"]["name"]] = c["payload"]
                if c["kind"] == "tool_classification" and tail[4] == "approve" and self.execute != "never":
                    # worker-temporal's execute step; a failed one spends the request and leaves the version pending
                    c["execution_state"] = self.execute
                    if self.execute == "executed":
                        self.classified.add((c["payload"]["tool_name"], c["payload"]["tool_version"]))
            return 200, dict(c)
        if (method, path) == ("POST", "/v1/kill"):
            out = dict(body, id=self._id())
            self.kills[out["id"]] = out
            return 201, out
        if tail[1:3] == ["v1", "kill"]:
            k = self.kills[tail[3]]
            if len(tail) == 4:
                return 200, dict(k, status=k.get("status", "engaged"))
            if tail[4] == "reenable":
                assert (body["scope"], body["scope_id"]) == (k["scope"], k["scope_id"]) and body["evidence"]
            k["status"] = {"ack": "acknowledged", "reenable": "reenabled"}[tail[4]]
            return 200, dict(k)
        if (method, path) == ("GET", "/v1/tools"):
            return 200, {"items": list(self.tools.values())}
        if (method, path) == ("POST", "/v1/tools"):
            out = dict(body, version=1)
            self.tools[body["name"]] = out
            return 201, out
        if (method, path) == ("GET", "/v1/mcp-servers"):
            return 200, {"items": list(self.mcp.values())}
        if (method, path) == ("POST", "/v1/mcp-servers"):
            self.mcp[body["name"]] = dict(body)
            return 201, dict(body)
        if (method, path) == ("POST", "/v1/risk/scores"):
            self.previews.append(body)
            return 200, {"score": 40, "breakdown": [], "decision": "allow"}
        if tail[1:3] == ["v1", "tools"] and len(tail) == 6 and tail[4] == "versions" and method == "GET":
            return 200, self.tool_version(tail[3], int(tail[5]))
        if tail[1:3] == ["v1", "tools"] and tail[4] == "versions":
            if method == "GET":
                return 200, {"items": self.versions.get(tail[3], [])}
            if "mcp_definition" in body:   # what the registry asks of a pinned version
                assert not {"json_schema", "description"} & set(body), "the definition carries both"
                assert self.tools[tail[3]].get("mcp_server_ref") in self.mcp, "a definition is pinned on a tool bound to a server"
                assert {"name", "inputSchema"} <= set(body["mcp_definition"]) <= {"name", "title", "description", "inputSchema", "outputSchema", "annotations"}
            self.versions.setdefault(tail[3], []).append(body)
            return 201, dict(body, ordinal=1)
        if (method, path) == ("GET", "/v1/delegations"):
            return 200, {"items": list(self.delegations)}
        if (method, path) == ("POST", "/v1/delegations"):
            assert who["principal"] == body["grantor_principal_id"], "only the grantor may delegate"
            out = dict(body, id=self._id(), state="active")
            self.delegations.append(out)
            return 201, out
        for kind, rows in (("delegations", self.delegations), ("a2a/peer-calls", self.peers)):
            if path.startswith(f"/v1/{kind}/"):
                row = next(x for x in rows if x["id"] == tail[-1 if method == "GET" else -2])
                if method == "POST":
                    assert path.endswith("/revoke") and row["state"] == "active"
                    row["state"] = "revoked"
                return 200, dict(row)
        if (method, path) == ("GET", "/v1/a2a/peer-calls"):
            return 200, {"items": list(self.peers)}
        if (method, path) == ("POST", "/v1/a2a/peer-calls"):
            out = dict(body, id=self._id(), state="active")
            self.peers.append(out)
            return 201, out
        if (method, path) == ("POST", "/v1/marketplace/listings"):
            assert who["role"] in ("admin", "operator", "agent-owner"), "agent.manage"
            assert set(body) <= {"agent_id", "agent_version_id", "sbom"}, "the route refuses an unknown field"
            assert key, "a listing is submitted with an Idempotency-Key (request() replays a repeated one)"
            self.listings.append(body)
            digest = None
            if "sbom" in body:
                raw = base64.b64decode(body["sbom"], validate=True)
                doc = json.loads(raw)   # what ParseSBOM requires
                assert (doc["spdxVersion"], doc["dataLicense"], doc["SPDXID"]) == ("SPDX-2.3", "CC0-1.0", "SPDXRef-DOCUMENT") and doc["packages"]
                assert [c for c in doc["creationInfo"]["creators"] if c.startswith("Tool: syft-")] == ["Tool: syft-1.52.0"]
                digest = "sha256:" + hashlib.sha256(raw).hexdigest()
            pin = lambda kind: "sha256:" + hashlib.sha256(f"{body['agent_version_id']}/{kind}".encode()).hexdigest()  # noqa: E731
            listing = {"id": self._id(), "state": "pending", "kind": "agent", "agent_id": body["agent_id"], "agent_version_id": body["agent_version_id"],
                       "artifact_digest": pin("artifact"), "config_digest": pin("config"), "sbom_digest": digest, "signature": None,
                       "signing_key_id": None, "approved_at": None, "created_by": who["principal"]}
            self.catalog[listing["id"]] = listing
            return 201, self.listing_view(listing)
        if method == "GET" and path == "/v1/marketplace/listings":
            return 200, {"items": [self.listing_view(x) for x in self.catalog.values() if x["state"] == "approved"]}
        if path.startswith("/v1/marketplace/listings/"):
            assert who["role"] in ("admin", "operator", "agent-owner"), "agent.manage"
            tail = path.split("/")
            listing = self.catalog.get(tail[4])
            if listing is None:
                raise seed.ApiError(404, '{"code":"ERROR_CODE_V1_NOT_FOUND"}', method, path)
            if method == "GET" and len(tail) == 5:
                return 200, self.listing_view(listing)
            assert (method, tail[5:]) == ("POST", ["approve"]) and set(body) == {"signature", "signing_key_id"} and key
            # approveListing, in its order: pending, an SBOM, a trusted key, a signature that verifies over the statement
            if listing["state"] != "pending" or listing["sbom_digest"] is None or body["signing_key_id"] != self.trusted_key \
                    or body["signature"] != fake_signature(self.listing_view(listing)["signed_statement"]):
                raise seed.ApiError(412, '{"code":"ERROR_CODE_V1_FAILED_PRECONDITION","message":"signing key is not trusted"}', method, path)
            listing.update(state="approved", signature=body["signature"], signing_key_id=body["signing_key_id"], approved_at="2026-10-11T09:00:00Z",
                           approved_by=who["principal"])
            return 200, self.listing_view(listing)
        if path.startswith(("/v1/event-subscriptions", "/v1/shadow/connector-configs")):
            assert who["role"] == "admin", "entitlement.manage"
        if (method, path) == ("GET", "/v1/event-subscriptions"):
            return 200, {"items": [x for x in self.subscriptions if x["state"] == "active"]}
        if (method, path) == ("POST", "/v1/event-subscriptions"):
            assert set(body) == {"event_types", "endpoint", "secret_ref", "format"} and "/" not in body["secret_ref"], "a plain name"
            out = dict(body, id=self._id(), state="active", secret_ref=f"tenants/{who['tenant']}/event-subscriptions/{body['secret_ref']}")
            self.subscriptions.append(out)
            return 201, out
        if tail[1:3] == ["v1", "event-subscriptions"] and tail[4:] == ["deliveries"] and method == "GET":
            return 200, {"items": sorted((d for d in self.deliveries if d["subscription_id"] == tail[3]), key=lambda d: d["id"])}
        if (method, path) == ("GET", "/v1/shadow/connector-configs"):
            return 200, {"items": [x for x in self.connectors if "deleted_at" not in x], "next_cursor": None}
        if (method, path) == ("POST", "/v1/shadow/connector-configs"):
            assert set(body) == {"kind", "name", "enabled", "config", "auth_ref"}
            out = dict(body, id=self._id())
            self.connectors.append(out)
            return 201, out
        raise AssertionError(f"unexpected {method} {path}")


class PersonaFlowTests(unittest.TestCase):
    """every persona flow is idempotent (a second pass makes no write), uses the right user and a valid role pair,
    and an API refusal leaves only that flow out."""

    def make(self, api=None, ledger=None, sql=None, **kwargs):
        story = seed.load_story()
        kwargs.setdefault("sign_listing", fake_signature)   # the real signer runs `go run`: never from a unit test
        s = seed.Seeder(story, api or FlowApi(), FakeS3(), ledger or seed.MemoryLedger(), sql, log=lambda *_: None, **kwargs)
        s.tenant_ids.update(acme="018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d", northwind="018f6b2a-7c3e-7a11-8b4d-0000000000e1")
        for a in story["agents"]:
            s.ids[f"agent.{a['key']}"] = seed.derived_id("agent", a["key"])
            for v in (1, 2):
                s.ids[f"agent_version.{a['key']}.{v}"] = seed.derived_id("av", a["key"], str(v))
        return s

    def twice(self, step, sql=None):
        api, ledger = FlowApi(), seed.MemoryLedger()
        sql = sql(api) if sql else None
        first = self.make(api, ledger, sql)
        getattr(first, step)()
        writes, direct = [c for c in api.calls if c[1] != "GET"], list(sql.writes) if sql else []
        second = self.make(api, ledger, sql)
        getattr(second, step)()
        self.assertEqual([c for c in api.calls if c[1] != "GET"], writes, f"{step}: the second pass wrote something")
        self.assertEqual(list(sql.writes) if sql else [], direct, f"{step}: the second pass wrote SQL")
        self.assertEqual(second.stats["created"], 0, step)
        return api, first

    def users(self, api, method, path_suffix):
        return [c[0]["principal"] for c in api.calls if c[1] == method and c[2].endswith(path_suffix)]

    def prepare_references(self, s):
        """The things a change request refers to, seeded by earlier flows of the real pass."""
        s.ledger.put("kill.billing_incident.engage", {"id": "018f6b2a-7c3e-7a11-8b4d-0000000c1101"})

    def test_change_requests_of_every_kind_and_state_with_valid_pairs(self):
        api, ledger = FlowApi(), seed.MemoryLedger()
        s = self.make(api, ledger)
        self.prepare_references(s)
        s.seed_change_requests()
        writes = [c for c in api.calls if c[1] != "GET"]
        s2 = self.make(api, ledger)
        self.prepare_references(s2)
        s2.seed_change_requests()
        self.assertEqual([c for c in api.calls if c[1] != "GET"], writes, "the second pass wrote something")
        self.assertEqual(s2.stats["created"], 0)
        by_kind = {}
        for c in api.changes.values():
            by_kind.setdefault(c["kind"], []).append(c)
        self.assertEqual(sorted(by_kind), sorted(seed.CHANGE_KINDS), "one of every kind")
        self.assertEqual({c["state"] for c in api.changes.values()}, {"pending", "approved", "rejected"})
        decisions = {}
        for who, method, path, body, headers in api.calls:
            m = re.fullmatch(r"/v1/change-requests/([^/]+)/(approve|reject)", path)
            if m and method == "POST":
                decisions[m.group(1)] = who
        pairs = {(c["kind"], c["maker_role"], decisions[c["id"]]["role"]) for c in api.changes.values() if c["state"] != "pending"}
        self.assertEqual(pairs, {("audit_admin", "admin", "change-approver"), ("policy_change", "operator", "change-approver"),
                                 ("entitlement_prod", "admin", "change-approver"), ("tool_classification", "operator", "change-approver"),
                                 ("trusted_issuer", "admin", "change-approver")})
        pending = {(c["kind"], c["maker_role"]) for c in api.changes.values() if c["state"] == "pending"}
        self.assertEqual(pending, {("policy_change", "operator"), ("kill_recovery", "operator"), ("tool_classification", "operator")})
        self.assertEqual({c["id"] for c in api.changes.values() if c["state"] == "pending"} & set(decisions), set(), "pending ones are never decided")
        # no break-glass grant and no data-plane kind is requested.
        self.assertFalse({"break_glass", "benchmark_change", "qualification_issue", "qualification_override"} & set(by_kind))
        # references resolve to what the earlier flows made
        self.assertEqual(by_kind["kill_recovery"][0]["payload"]["kill_id"], "018f6b2a-7c3e-7a11-8b4d-0000000c1101")

    def test_a_checker_decides_in_their_own_role(self):
        # no checker-role override; a checker decides in the one role of their login.
        api = FlowApi()
        s = self.make(api)
        self.prepare_references(s)
        s.story["change_requests"] = [dict(c, state="approved", checker="sam") for c in s.story["change_requests"]
                                      if c["key"] == "legal_hold_release"]
        s.seed_change_requests()
        decision = next(c for c in api.calls if c[2].endswith("/approve"))
        self.assertEqual((decision[0]["principal"], decision[0]["role"]), (s.users["sam"]["principal"], "security-lead"))

    def test_a_change_request_whose_reference_is_missing_leaves_the_flow_out(self):
        s = self.make(FlowApi())  # no kill engaged
        s.flow("maker-checker change requests", s.seed_change_requests)
        self.assertEqual(s.left_out, ["maker-checker change requests"])

    # every story tool whose version 1 is below high and irreversible is held until a change approver approves
    # its class; the seed files and approves one tool_classification request for each and waits for worker-temporal.
    def classification_flow(self, api, ledger=None, **kwargs):
        logs = []
        kwargs.setdefault("sleep", lambda _: None)
        s = self.make(api, ledger, **kwargs)
        s.log = logs.append
        self.prepare_references(s)
        s.flow("maker-checker change requests", s.seed_change_requests)
        return s, "\n".join(str(x) for x in logs)

    def classification_posts(self, api):
        return [c for c in api.calls if (c[1], c[2]) == ("POST", "/v1/change-requests") and c[3]["kind"] == "tool_classification"]

    def test_tool_classification_clears_every_held_tool_but_the_pinned_one(self):
        api, ledger = FlowApi(), seed.MemoryLedger()
        s, _ = self.classification_flow(api, ledger)
        self.assertEqual(s.left_out, [])
        held = {t["name"]: (t["base_risk"], t["reversibility"]) for t in s.story["tools"] if (t["base_risk"], t["reversibility"]) != ("high", "irreversible")}
        self.assertEqual(set(held), {"repo.read_file", "repo.post_review_comment", "kb.search", "billing.lookup", "payments.refund.execute", "coding.exec",
                                     "crm.contacts.search"})
        decided = {}
        for who, method, path, body, headers in api.calls:
            m = re.fullmatch(r"/v1/change-requests/([^/]+)/approve", path)
            if m and method == "POST":
                decided[m.group(1)] = who
        changes = [c for c in api.changes.values() if c["kind"] == "tool_classification"]
        got = {c["payload"]["tool_name"]: (c["payload"]["tool_version"], c["payload"]["base_risk"], c["payload"]["reversibility"]) for c in changes}
        self.assertEqual(got, {name: (1, risk, rev) for name, (risk, rev) in held.items()})
        waiting = [c for c in changes if c["state"] == "pending"]
        self.assertEqual([(c["payload"]["tool_name"], c["maker_principal_id"]) for c in waiting], [("crm.contacts.search", s.users["olivia"]["principal"])],
                         "the pinned version's request is left for Morgan to decide live")
        self.assertNotIn(waiting[0]["id"], decided)
        self.assertNotIn(("crm.contacts.search", 1), api.classified)
        for c in changes:
            if c is waiting[0]:
                continue
            self.assertEqual((c["state"], c["execution_state"]), ("approved", "executed"), c["payload"]["tool_name"])
            self.assertEqual(decided[c["id"]]["principal"], s.users["morgan"]["principal"])
        self.assertFalse({"crm.export", "coding.shell"} & set(got))
        writes = [c for c in api.calls if c[1] != "GET"]
        s2, _ = self.classification_flow(api, ledger)
        self.assertEqual(s2.left_out, [])
        self.assertEqual([c for c in api.calls if c[1] != "GET"], writes, "the second pass wrote something")

    def test_tool_classification_skips_a_version_not_pending(self):
        api = FlowApi()
        api.classification = "legacy"
        s, _ = self.classification_flow(api)
        self.assertEqual(self.classification_posts(api), [])
        self.assertEqual(s.left_out, [])

    def test_tool_classification_waits_for_worker_temporal(self):
        api = FlowApi()
        api.execute = "never"
        s, log = self.classification_flow(api, policy_wait=4)
        self.assertEqual(s.left_out, ["maker-checker change requests"])
        self.assertIn("worker-temporal", log)
        self.assertIn("did not finish within 4 s", log)

    def test_tool_classification_failed_execution_leaves_the_flow_out(self):
        api = FlowApi()
        api.execute = "failed"
        s, log = self.classification_flow(api)
        self.assertEqual(s.left_out, ["maker-checker change requests"])
        self.assertIn("is still pending: file a new tool_classification request and approve it", log)
        self.assertIn("docs/operator/tool-classification.md", log)

    def test_tool_classification_rerun_after_failed_names_the_recovery(self):
        api, ledger = FlowApi(), seed.MemoryLedger()
        api.execute = "failed"
        first, _ = self.classification_flow(api, ledger)
        self.assertEqual(first.left_out, ["maker-checker change requests"])
        writes = [c for c in api.calls if c[1] != "GET"]
        second, log = self.classification_flow(api, ledger)
        self.assertEqual(second.left_out, ["maker-checker change requests"])
        self.assertIn("file a new tool_classification request and approve it", log)
        self.assertEqual([c for c in api.calls if c[1] != "GET"], writes, "the re-run wrote something")

    def test_kill_is_engaged_acknowledged_and_reenabled_by_olivia(self):
        api, s = self.twice("seed_kills")
        steps = [(c[0]["role"], c[2].split("/")[-1]) for c in api.calls if c[1] == "POST"]
        # the past engagement (engaged, acknowledged, re-enabled), then a second kill that stays engaged
        self.assertEqual(steps, [("operator", "kill"), ("operator", "ack"), ("operator", "reenable"), ("operator", "kill")])
        reenable = next(c for c in api.calls if c[2].endswith("/reenable"))
        self.assertEqual((reenable[3]["scope"], reenable[3]["scope_id"]), ("purpose", "support.agent"))
        status = {k["scope_id"]: k.get("status") for k in api.kills.values()}
        self.assertEqual(status, {"support.agent": "reenabled", "billing.agent": None}, "the second kill is engaged only: no ack, no re-enable")
        engaged = [k for k in api.kills.values() if k["scope_id"] == "billing.agent"][0]
        self.assertEqual(engaged["scope"], "purpose")
        self.assertEqual(ledger_ids(s), {"drill", "billing_incident"})

    def test_kill_report_lists_both_ids_and_their_status(self):
        api, s = self.twice("seed_kills")
        rows = seed.kill_report(s)
        self.assertEqual([(r[0], r[3]) for r in rows], [("drill", "reenabled"), ("billing_incident", "engaged")])
        for r in rows:
            self.assertEqual(r[4], s.ledger.get(f"kill.{r[0]}.engage")["id"])

    def test_by_id_links_name_what_no_page_can_list(self):
        # the status output gives a link or an id for each kill, each listing that is not approved (those have no list route) and the pending risk proposal
        api, s = self.twice("seed_kills")
        s.ids.update({f"agent.{a['key']}": seed.derived_id("agent", a["key"]) for a in s.story["agents"]})
        s.ids.update({f"agent_version.{a['key']}.1": seed.derived_id("av", a["key"]) for a in s.story["agents"]})
        s.seed_marketplace()
        s.ledger.put("risk.blast_crm_export", {"id": "018f6b2a-7c3e-7a11-8b4d-0000000000e1", "state": "pending"})
        s.ledger.put("risk.blast_kb_search", {"id": "018f6b2a-7c3e-7a11-8b4d-0000000000e2", "state": "approved"})
        rows = seed.by_id_links(s, "http://localhost:3000")
        kills = {k["key"]: s.ledger.get(f"kill.{k['key']}.engage")["id"] for k in s.story["kills"]}
        self.assertEqual([(r[0], r[2], r[3]) for r in rows if r[0] == "Kill switch"],
                         [("Kill switch", "reenabled", f"http://localhost:3000/operator/kill?kill={kills['drill']}"),
                          ("Kill switch", "engaged", f"http://localhost:3000/operator/kill?kill={kills['billing_incident']}")])
        listings = [r for r in rows if r[0] == "Marketplace"]
        self.assertEqual([(r[1], r[2]) for r in listings], [("code_review_bot v1", "pending"), ("support_copilot v1", "pending")],
                         "the two pending listings; the approved one is in the page's own table and needs no link")
        self.assertTrue(all(re.fullmatch(r"http://localhost:3000/marketplace\?id=[0-9a-f-]{36}", r[3]) for r in listings))
        approved = s.ledger.get("listing.code_review_bot_v1_signed")["id"]
        self.assertNotIn(approved, "\n".join(r[3] for r in rows))
        # until its approval is ledgered (a pass that could not sign), that listing is pending too and is listed
        del s.ledger.steps["listing.code_review_bot_v1_signed.approve"]
        self.assertEqual([r[3] for r in seed.by_id_links(s, "http://localhost:3000") if r[0] == "Marketplace"][-1], f"http://localhost:3000/marketplace?id={approved}")
        risk = [r for r in rows if r[0] == "Risk context"]
        self.assertEqual(len(risk), 1, "only the proposal that is still pending needs its id; decided ones show on a look-up")
        self.assertTrue(risk[0][3].startswith("018f6b2a-7c3e-7a11-8b4d-0000000000e1 ") and "crm.export v1" in risk[0][1])
        self.assertEqual(seed.by_id_links(self.make(), "http://localhost:3000"), [], "nothing seeded, nothing listed")

    def test_tools_have_one_version_each(self):
        api, s = self.twice("seed_tools")
        self.assertEqual(sorted(api.tools), ["billing.lookup", "coding.exec", "coding.shell", "crm.contacts.search", "crm.export", "kb.search", "payments.refund.execute", "repo.post_review_comment", "repo.read_file"])
        self.assertEqual({n: len(v) for n, v in api.versions.items()}, {n: 1 for n in api.tools})
        v = api.versions["repo.read_file"][0]
        self.assertEqual((v["base_risk"], v["reversibility"]), ("low", "reversible"))
        # every base_risk and every reversibility value is present among the tool versions
        self.assertEqual({v[0]["base_risk"] for v in api.versions.values()}, {"low", "medium", "high"})
        self.assertEqual({v[0]["reversibility"] for v in api.versions.values()}, {"reversible", "compensable", "irreversible"})
        # the MCP server declares tools, and the tool that names it carries the reference
        self.assertEqual(list(api.mcp), ["crm.connector"])
        self.assertEqual(api.mcp["crm.connector"]["declared_tools"], ["crm.export", "crm.contacts.search"])
        self.assertEqual(api.tools["crm.export"]["mcp_server_ref"], "crm.connector")
        self.assertNotIn("mcp_server_ref", api.tools["kb.search"])
        # the second declared tool is pinned: its version carries the server's definition, and no schema or description of its own
        self.assertEqual(api.tools["crm.contacts.search"]["mcp_server_ref"], "crm.connector")
        [pinned] = api.versions["crm.contacts.search"]
        self.assertEqual(sorted(pinned), ["base_risk", "environments", "mcp_definition", "reversibility"])
        story_tool = next(x for x in s.story["tools"] if x["name"] == "crm.contacts.search")
        self.assertEqual(pinned["mcp_definition"], {"name": "search_contacts", "title": "Search contacts", "description": story_tool["description"],
                                                    "inputSchema": story_tool["json_schema"]})
        self.assertEqual([n for n, v in api.versions.items() if "mcp_definition" in v[0]], ["crm.contacts.search"])
        # a risk preview per tool, ledgered once (the preview persists nothing)
        self.assertEqual(sorted({p["tool_name"] for p in api.previews}), sorted(api.tools))
        # the two local previews behind the gateway demo, ledgered under their own keys (not the staging ones)
        local = {p["tool_name"]: p for p in api.previews if p["environment"] == "local"}
        self.assertEqual(sorted(local), ["billing.lookup", "coding.exec", "coding.shell", "kb.search"])
        self.assertEqual((local["kb.search"]["blast_radius"], local["kb.search"]["trust_score"], local["kb.search"]["chain_depth"]), (1, 85, 2))
        self.assertEqual((local["billing.lookup"]["blast_radius"], local["billing.lookup"]["trust_score"]), (3, 85))
        # the tools the local gateway demo calls, and the unmatched example, are usable in environment local
        for name in ("kb.search", "billing.lookup", "crm.export", "repo.post_review_comment"):
            self.assertIn("local", api.versions[name][0]["environments"], name)
        self.assertNotIn("local", api.versions["payments.refund.execute"][0]["environments"])
        self.assertTrue(all(0 <= p["base_risk"] <= 5 for p in api.previews))

    def test_delegations_give_each_agent_its_tools_and_only_the_sponsor_grants(self):
        api, s = self.twice("seed_delegations", sql=GrantSql)
        tools = {t["name"] for t in s.story["tools"]}
        self.assertEqual(len(api.delegations), 7)
        # Code Review Bot may read a file in `local` (the two calls the traffic step makes as that agent, which give it
        # an evidence trail); posting a review comment is granted for staging only.
        bot_local = [d for d in api.delegations if d["grantee_principal_id"] == s.ids["agent.code_review_bot"] and d["environments"] == ["local"]]
        self.assertEqual([(d["capabilities"], d["state"]) for d in bot_local], [(["repo.read_file"], "active")])
        pilot = next(d for d in api.delegations if d["capabilities"] == ["payments.refund.execute"])
        api.delegations.remove(pilot)  # the one backdated grant has its own test below
        for d in api.delegations:
            self.assertTrue(set(d["capabilities"]) <= tools, "every delegated capability names a registered tool (the graph's edges)")
            # rbac.matrix.v2: agent-owner holds no delegation.grant; the operator grants, the owner sponsors.
            self.assertEqual(d["grantor_principal_id"], s.users["olivia"]["principal"])
            self.assertEqual(d["sponsor_principal_id"], s.users["taylor"]["principal"])
        self.assertEqual({d["grantee_principal_id"] for d in api.delegations}, {s.ids["agent.code_review_bot"], s.ids["agent.support_copilot"]})
        self.assertEqual(sorted(d["state"] for d in api.delegations), ["active", "active", "active", "active", "active", "revoked"], "one revoked besides the active ones")
        revoked = next(d for d in api.delegations if d["state"] == "revoked")
        self.assertEqual(revoked["capabilities"], ["kb.search"])
        # the local grant is a separate delegation (same capabilities as the staging one), found by its environments
        grants = {tuple(d["environments"]): d for d in api.delegations if d["grantee_principal_id"] == s.ids["agent.support_copilot"] and d["state"] == "active"
                  and not d["capabilities"][0].startswith("coding.")}
        self.assertEqual(sorted(grants), [("local",), ("staging",)])
        # the coding agent's two tools are a grant of their own, for local only
        coding = [d for d in api.delegations if d["capabilities"][0].startswith("coding.")]
        self.assertEqual([(sorted(d["capabilities"]), d["environments"], d["state"]) for d in coding], [(["coding.exec", "coding.shell"], ["local"], "active")])
        self.assertEqual(sorted(grants[("local",)]["capabilities"]), ["billing.lookup", "kb.search"])
        revokes = [c for c in api.calls if c[2].endswith("/revoke")]
        self.assertEqual([(c[0]["principal"], c[4]["Idempotency-Key"]) for c in revokes],
                         [(s.users["olivia"]["principal"], "demo-seed.delegation.legacy_kb.revoke")], "revoked once, by the grantor")

    def test_the_backdated_grant_is_one_insert_dated_in_the_past(self):
        # DEMO ONLY: the advisor's "unused permission" rule needs a grant older than its window, and the API
        # stamps created_at now. The seeder inserts that one grant; it updates nothing and touches no guard.
        before = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        api, s = self.twice("seed_delegations", sql=GrantSql)
        after = datetime.datetime.now(datetime.timezone.utc)
        d = next(x for x in s.story["delegations"] if x.get("granted_days_ago"))
        row = next(x for x in api.delegations if x["capabilities"] == d["capabilities"])
        posted = [c[3] for c in api.calls if (c[1], c[2]) == ("POST", "/v1/delegations")]
        self.assertEqual(len(posted), 6, "the six other grants go through the API")
        self.assertNotIn(d["capabilities"], [b["capabilities"] for b in posted], "the API cannot date a grant in the past")
        at = lambda text: datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))  # noqa: E731
        ago = datetime.timedelta(days=d["granted_days_ago"])
        self.assertEqual(row["created_at"], row["not_before"], "valid since it was granted")
        self.assertTrue(before - ago <= at(row["created_at"]) <= after - ago, row["created_at"])
        self.assertGreater(d["granted_days_ago"], 7, "older than the advisor's window")
        self.assertEqual(at(row["expires_at"]) - at(row["created_at"]), datetime.timedelta(days=d["days"]))
        self.assertGreater(at(row["expires_at"]), after, "still valid")
        self.assertLessEqual(at(row["expires_at"]) - at(row["not_before"]), datetime.timedelta(days=366), "within the delegation service's longest lifetime")
        self.assertEqual((row["state"], row["chain_depth"], row["parent_id"]), ("active", "1", None), "a root grant")
        self.assertEqual((row["grantor_principal_id"], row["sponsor_principal_id"], row["grantee_principal_id"], row["tenant_id"]),
                         (s.users["olivia"]["principal"], s.users["taylor"]["principal"], s.ids["agent.support_copilot"], s.tenant_ids["acme"]))
        self.assertEqual(row["environments"], ["staging"])
        self.assertRegex(row["idempotency_key"], r"^demo-seed\.delegation\.support_copilot_refund_pilot\.\d{8}$")
        self.assertRegex(row["id"], r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        statement = api.sql_writes[0]
        self.assertEqual(len(api.sql_writes), 1, "one statement, once")
        self.assertTrue(statement.startswith("INSERT INTO delegations ("))
        self.assertTrue(statement.rstrip().endswith("ON CONFLICT (tenant_id, idempotency_key) DO NOTHING;"))
        for word in ("UPDATE", "DELETE", "ALTER", "DISABLE", "TRIGGER", "TRUNCATE", "DROP", "session_replication_role", "SET "):
            self.assertNotIn(word, statement, "an insert only: no row is changed and no guard is switched off")
        self.assertEqual(statement.count(";"), 1)
        # the product reads the row back, and the seeder remembers it
        self.assertIn(("GET", f"/v1/delegations/{row['id']}"), [c[1:3] for c in api.calls])
        self.assertEqual(s.ids["delegation.support_copilot_refund_pilot"], row["id"])
        self.assertEqual(s.ledger.get("delegation.support_copilot_refund_pilot")["id"], row["id"])

    def test_a_backdated_grant_the_product_does_not_read_back_is_left_out(self):
        class Unseen(FlowApi):
            def route(self, who, method, path, body, key):
                # The row was written, but the product does not return it (for instance a table the API no longer reads).
                if method == "GET" and any(path == f"/v1/delegations/{x['id']}" and x["capabilities"] == ["payments.refund.execute"] for x in self.delegations):
                    return 404, {"code": "ERROR_CODE_V1_NOT_FOUND"}
                return super().route(who, method, path, body, key)
        api = Unseen()
        s = self.make(api, sql=GrantSql(api))
        s.flow("delegations", s.seed_delegations)
        self.assertEqual(len(s.left_out), 1)
        self.assertIn("delegations", s.left_out[0])
        self.assertIsNone(s.ledger.get("delegation.support_copilot_refund_pilot"), "nothing is recorded for a grant the product does not show")
        self.assertEqual(len([c for c in api.calls if (c[1], c[2]) == ("POST", "/v1/delegations")]), 6, "the API grants before it were made")

    def test_peer_call_rests_on_the_callers_delegation_and_is_short_lived(self):
        api, s = self.twice("seed_peer_calls")
        self.assertEqual(sorted(p["state"] for p in api.peers), ["active", "revoked"], "one active hop and one revoked")
        self.assertEqual([c[4]["Idempotency-Key"] for c in api.calls if c[2].endswith("/revoke")], ["demo-seed.peer.review_posts_revoked.revoke"])
        p = next(x for x in api.peers if x["state"] == "active")
        self.assertEqual((p["caller_agent_id"], p["callee_agent_id"], p["trust_tier"]),
                         (s.ids["agent.code_review_bot"], s.ids["agent.support_copilot"], "internal"))
        delegated = next(d for d in s.story["delegations"] if d["agent"] == "code_review_bot")
        self.assertIn(p["capability"], delegated["capabilities"])
        self.assertIn(p["environment"], delegated["environments"])
        self.assertRegex(p["expires_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_an_expired_peer_call_is_replaced_under_a_new_key(self):
        api = FlowApi()
        s = self.make(api)
        s.seed_peer_calls()
        first_key = next(c for c in api.calls if c[1] == "POST")[4]["Idempotency-Key"]
        self.assertRegex(first_key, r"^demo-seed\.peer\.review_asks_copilot\.\d{8}$", "the key carries the day: a new day is a new body")
        api.peers[0]["expires_at"] = "2020-01-01T00:00:00Z"  # a day later the first hop has lapsed ...
        api.replays.clear()  # ... and the server's key for the new day is new
        self.make(api).seed_peer_calls()
        self.assertEqual(len(api.peers), 3, "the lapsed hop is replaced; the revoked one is found, not recreated")
        self.assertFalse(seed.alive(api.peers[0], datetime.datetime.now(datetime.timezone.utc)))
        self.assertTrue(seed.alive(api.peers[-1], datetime.datetime.now(datetime.timezone.utc)))

    def test_marketplace_two_listings_stay_pending_and_one_is_signed_and_approved(self):
        api, s = self.twice("seed_marketplace")
        posts = [c for c in api.calls if (c[1], c[2]) == ("POST", "/v1/marketplace/listings")]
        self.assertEqual([(c[0]["role"], c[3]["agent_version_id"], "sbom" in c[3]) for c in posts],
                         [("agent-owner", s.ids["agent_version.code_review_bot.1"], False), ("agent-owner", s.ids["agent_version.support_copilot.1"], False),
                          ("agent-owner", s.ids["agent_version.code_review_bot.1"], True)],
                         "a pending listing for each of the two agents, then Code Review Bot v1 again with an SBOM")
        self.assertEqual([x["state"] for x in api.catalog.values()], ["pending", "pending", "approved"])
        # the third is signed over the server's own statement and approved once, by a second person, under the key id of compose
        approves = [c for c in api.calls if c[2].endswith("/approve")]
        signed = api.catalog[s.ledger.get("listing.code_review_bot_v1_signed")["id"]]
        self.assertEqual(len(approves), 1)
        who, _, path, body, headers = approves[0]
        self.assertEqual((who["principal"], who["role"], path), (s.users["olivia"]["principal"], "operator", f"/v1/marketplace/listings/{signed['id']}/approve"))
        self.assertNotEqual(who["principal"], posts[2][0]["principal"], "the approver is not the publisher")
        statement = api.listing_view(signed)["signed_statement"]
        self.assertEqual(body, {"signature": fake_signature(statement), "signing_key_id": "local-marketplace-1"})
        self.assertEqual(headers["Idempotency-Key"], "demo-seed.listing.code_review_bot_v1_signed.approve")
        m = next(x for x in s.story["marketplace"] if x["key"] == "code_review_bot_v1_signed")
        sent = base64.b64decode(posts[2][3]["sbom"], validate=True)
        self.assertEqual((sent, signed["sbom_digest"]), (seed.listing_sbom(m), "sha256:" + hashlib.sha256(seed.listing_sbom(m)).hexdigest()))
        self.assertIn(signed["sbom_digest"], statement, "what is signed binds the SBOM that was sent")
        self.assertEqual(s.ledger.get("listing.code_review_bot_v1_signed.approve"),
                         {"id": signed["id"], "state": "approved", "signing_key_id": "local-marketplace-1", "approved_at": "2026-10-11T09:00:00Z"})
        self.assertEqual([x["id"] for x in api.request(s.who("taylor"), "GET", "/v1/marketplace/listings")[1]["items"]], [signed["id"]],
                         "the catalog (approved listings only) has exactly the signed one")
        # the two listings without an SBOM are left as they are: nobody tries to approve them
        self.assertEqual({c[2].split("/")[4] for c in api.calls if c[2].startswith("/v1/marketplace/listings/")}, {signed["id"]})

    def test_a_database_seeded_before_the_signed_listing_gains_only_that_listing(self):
        """The upgrade from demo-seed.v8: the two pending listings exist and are ledgered; a pass adds the third and approves it."""
        api, ledger = FlowApi(), seed.MemoryLedger()
        old = self.make(api, ledger)
        old.story["marketplace"] = old.story["marketplace"][:2]   # what demo-seed.v8 seeded
        old.seed_marketplace()
        before = {k: dict(v) for k, v in api.catalog.items()}
        api.calls.clear()
        s = self.make(api, ledger)
        s.seed_marketplace()
        self.assertEqual([(c[1], c[2].split("/")[-1]) for c in api.calls], [("POST", "listings"), ("GET", s.ledger.get("listing.code_review_bot_v1_signed")["id"]), ("POST", "approve")])
        self.assertEqual({k: v for k, v in api.catalog.items() if k in before}, before, "the two pending listings are untouched")
        self.assertEqual(s.stats, {"created": 2, "skipped": 2, "adopted": 0})

    def test_a_listing_that_could_not_be_signed_is_left_out_and_approved_by_a_later_pass(self):
        def no_go(statement):
            raise seed.FlowSkipped("the listing statement could not be signed: `go run ./scripts/local/demokeys sign-listing` did not run")
        api, ledger, logs = FlowApi(), seed.MemoryLedger(), []
        s = self.make(api, ledger, sign_listing=no_go)
        s.log = logs.append
        s.flow("marketplace", s.seed_marketplace)
        self.assertEqual(s.left_out, ["marketplace"])
        self.assertIn("LEFT OUT marketplace: the listing statement could not be signed", "\n".join(logs))
        self.assertEqual([x["state"] for x in api.catalog.values()], ["pending", "pending", "pending"], "the listing waits, with its SBOM")
        self.assertIsNone(ledger.get("listing.code_review_bot_v1_signed.approve"))
        self.assertFalse([c for c in api.calls if c[2].endswith("/approve")], "nothing unsigned is sent")
        again = self.make(api, ledger)
        again.flow("marketplace", again.seed_marketplace)
        self.assertEqual((again.left_out, [x["state"] for x in api.catalog.values()]), ([], ["pending", "pending", "approved"]))
        self.assertEqual(len([c for c in api.calls if (c[1], c[2]) == ("POST", "/v1/marketplace/listings")]), 3, "no listing was submitted twice")

    def test_an_approval_the_verifier_refuses_leaves_the_flow_out(self):
        # a stack whose control-api trusts another key (or none): 412, said with the status, and nothing is ledgered as approved
        api = FlowApi()
        api.trusted_key = "another-key"
        s = self.make(api)
        logs = []
        s.log = logs.append
        s.flow("marketplace", s.seed_marketplace)
        self.assertEqual(s.left_out, ["marketplace"])
        self.assertRegex("\n".join(logs), r"LEFT OUT marketplace: POST /v1/marketplace/listings/[0-9a-f-]{36}/approve -> 412")
        self.assertIsNone(s.ledger.get("listing.code_review_bot_v1_signed.approve"))
        self.assertEqual([x["state"] for x in api.catalog.values()], ["pending"] * 3)

    def test_a_listing_approved_before_it_was_ledgered_is_adopted_and_never_signed_again(self):
        # a pass that crashed after the approval reached the server
        signed = []
        api, ledger = FlowApi(), seed.MemoryLedger()
        s = self.make(api, ledger, sign_listing=lambda statement: signed.append(statement) or fake_signature(statement))
        s.seed_marketplace()
        del ledger.steps["listing.code_review_bot_v1_signed.approve"]
        api.calls.clear()
        again = self.make(api, ledger, sign_listing=lambda statement: signed.append(statement) or fake_signature(statement))
        again.seed_marketplace()
        self.assertEqual(len(signed), 1, "an approved listing is not signed again")
        self.assertEqual([c[1] for c in api.calls], ["GET"], "one read of the listing, no write")
        self.assertEqual((again.stats["adopted"], again.ledger.get("listing.code_review_bot_v1_signed.approve")["state"]), (1, "approved"))

    def test_a_listing_that_does_not_bind_the_sbom_sent_is_not_signed(self):
        signed = []
        api = FlowApi()
        s = self.make(api, sign_listing=lambda statement: signed.append(statement) or fake_signature(statement))
        real = api.listing_view
        api.listing_view = lambda listing: dict(real(listing), sbom_digest="sha256:" + "0" * 64) if listing["sbom_digest"] else real(listing)
        s.flow("marketplace", s.seed_marketplace)
        self.assertEqual((signed, s.left_out), ([], ["marketplace"]))

    def test_the_signer_hands_the_statement_to_the_helper_on_stdin_and_never_a_key(self):
        """sign_listing_statement: `go run ./scripts/local/demokeys sign-listing --dir deploy/local`, the statement on standard
        input, the signature from standard output. No argument, environment value or message holds a key."""
        ran = []

        class Done:
            def __init__(self, code, out, err=b""):
                self.returncode, self.stdout, self.stderr = code, out, err

        def run(command, **kwargs):
            ran.append((command, kwargs))
            return Done(0, b"MEUCIQDdemoSignatureBytesInStandardBase64AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n")
        root = Path("/somewhere/checkout")
        signature = seed.sign_listing_statement('{"_type":"x"}', root=root, run=run)
        self.assertEqual(signature, "MEUCIQDdemoSignatureBytesInStandardBase64AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==")
        command, kwargs = ran[0]
        self.assertEqual(command, ["go", "run", "./scripts/local/demokeys", "sign-listing", "--dir", str(root / "deploy/local")])
        self.assertEqual((kwargs["input"], kwargs["cwd"], kwargs["capture_output"]), (b'{"_type":"x"}', str(root), True))
        self.assertNotIn("env", kwargs, "no key travels in the environment")
        self.assertNotIn(".pem", " ".join(command), "the helper finds the key file itself: its path is no argument")
        # a refusal: the helper's last line is the message (it never holds key bytes); anything else on stdout is not a signature
        for done, said in ((Done(1, b"", b"demokeys: .env.marketplace-signing.pem is not a 0600 regular file (scripts/local_compose.py init-env generates it)\n"),
                            "exit 1): demokeys: .env.marketplace-signing.pem is not a 0600 regular file"),
                           (Done(0, b"not a signature!\n"), "exit 0): no output"),
                           (Done(0, b""), "exit 0): no output")):
            with self.assertRaises(seed.FlowSkipped) as refused:
                seed.sign_listing_statement("{}", root=root, run=lambda *a, **k: done)
            self.assertIn(said, str(refused.exception))

        def missing(*args, **kwargs):
            raise FileNotFoundError("go")
        with self.assertRaises(seed.FlowSkipped) as refused:
            seed.sign_listing_statement("{}", root=root, run=missing)
        self.assertIn("Go must be on PATH", str(refused.exception))

    def test_the_event_subscription_is_created_once_by_avery(self):
        api, s = self.twice("seed_event_subscriptions", sql=DeliverySql)
        [post] = [c for c in api.calls if c[1] == "POST"]
        self.assertEqual((post[0]["principal"], post[0]["role"], post[2]), (s.users["avery"]["principal"], "admin", "/v1/event-subscriptions"))
        self.assertEqual((post[3]["endpoint"], post[3]["secret_ref"], post[3]["format"]), ("https://hooks.example.com/agent-guard", "demo-hook", "cloudevents"))
        compose = (HERE.parents[3] / "deploy/local/docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("CONTROL_API_EVENT_SUBSCRIPTION_ALLOWED_HOSTS: hooks.example.com:443", compose, "or control-api refuses the create")
        self.assertRegex(s.story["event_subscriptions"][0]["note"], r"^Demo only[.:]")

    def test_the_deliveries_are_written_once_as_the_migration_admits_them(self):
        api, s = self.twice("seed_event_subscriptions", sql=DeliverySql)
        got = [(d["state"], d["attempts"], d["last_status"], d["reason"]) for d in sorted(api.deliveries, key=lambda d: d["id"])]
        self.assertEqual(got, [("delivered", "1", "200", ""), ("pending", "1", "503", "receiver_unavailable"), ("dead", "1", "403", "receiver_rejected")])
        self.assertEqual({d["tenant_id"] for d in api.deliveries}, {s.tenant_ids["acme"]})
        self.assertTrue({d["event_type"] for d in api.deliveries} <= set(api.subscriptions[0]["event_types"]))
        fallback = next(v for k, v in seed.FALLBACKS.items() if k.startswith("event_deliveries"))
        self.assertTrue(fallback.startswith("DEMO ONLY."))

    def test_a_delivery_already_there_is_never_written_again(self):
        api = FlowApi()
        sql = DeliverySql(api)
        self.make(api, seed.MemoryLedger(), sql).seed_event_subscriptions()
        dead = next(d for d in api.deliveries if d["state"] == "dead")
        api.deliveries.remove(dead)   # a pass that stopped half way
        before = copy.deepcopy(api.deliveries)
        self.make(api, seed.MemoryLedger(), sql).seed_event_subscriptions()
        self.assertEqual([d for d in api.deliveries if d["id"] != dead["id"]], before)
        self.assertEqual(len(api.deliveries), 3)

    def test_deliveries_the_api_does_not_return_leave_the_flow_out(self):
        api = FlowApi()
        sql = DeliverySql(api)
        sql.run = lambda text: []   # the rows were not stored
        s = self.make(api, sql=sql)
        s.flow("event subscription and its delivery log", s.seed_event_subscriptions)
        self.assertEqual(s.left_out, ["event subscription and its delivery log"])
        # A later pass finds the rows stored, but the API still does not return them: left out again, never "skip".
        sql.run = lambda text: [[d["id"]] for d in s.story["event_subscriptions"][0]["deliveries"]]
        again = self.make(api, sql=sql)
        again.flow("event subscription and its delivery log", again.seed_event_subscriptions)
        self.assertEqual(again.left_out, ["event subscription and its delivery log"], "the second pass trusted the stored rows")

    def left_out_after_a_deletion(self, name, step, delete):
        """A pass, a person's deletion, then two more passes: control-api answers the create's key with the deleted row."""
        api, ledger = FlowApi(), seed.MemoryLedger()
        sql = DeliverySql(api)
        first = self.make(api, ledger, sql)
        first.flow(name, getattr(first, step))
        self.assertEqual(first.left_out, [])
        delete(api)
        for _ in range(2):
            s, logs = self.make(api, ledger, sql), []
            s.log = logs.append
            s.flow(name, getattr(s, step))
            self.assertEqual(s.left_out, [name], "a deleted row was reported as seeded")
            self.assertIn("was deleted by a person: up.sh --clean --yes seeds it again", "\n".join(logs))
        return api

    def test_a_deleted_event_subscription_leaves_the_flow_out(self):
        api = self.left_out_after_a_deletion("event subscription and its delivery log", "seed_event_subscriptions",
                                             lambda api: api.subscriptions[0].update(state="deleted"))
        self.assertEqual((len(api.subscriptions), len(api.deliveries)), (1, 3))

    def test_a_deleted_registry_connector_leaves_the_flow_out(self):
        api = self.left_out_after_a_deletion("agent registry connector", "seed_connectors",
                                             lambda api: api.connectors[0].update(enabled=False, deleted_at="2026-10-11T09:00:00Z"))
        self.assertEqual(len(api.connectors), 1)

    def test_the_registry_connector_is_recorded_once_and_not_synced(self):
        api, s = self.twice("seed_connectors")
        [post] = [c for c in api.calls if c[1] == "POST"]
        self.assertEqual(post[0]["tenant"], s.tenant_ids["acme"], "the connector is Acme's")
        self.assertEqual((post[0]["principal"], post[2]), (s.users["avery"]["principal"], "/v1/shadow/connector-configs"))
        self.assertEqual((post[3]["kind"], post[3]["enabled"], post[3]["config"]),
                         ("aws_agent_registry", True, {"region": "us-east-1", "endpoint": "https://agent-registry-control.us-east-1.api.aws"}))
        compose = (HERE.parents[3] / "deploy/local/docker-compose.yml").read_text(encoding="utf-8")
        self.assertRegex(compose, r"CONTROL_API_SHADOW_EGRESS_ALLOWED_HOSTS: \S*agent-registry-control\.us-east-1\.api\.aws:443")

    def issuer_pass(self, api, ledger=None, **kwargs):
        s = self.make(api, ledger, sleep=lambda _: None, **kwargs)
        logs = []
        s.log = logs.append
        s.story["change_requests"] = [c for c in s.story["change_requests"] if c["kind"] == "trusted_issuer"]
        s.flow("maker-checker change requests", s.seed_change_requests)
        return s, "\n".join(str(x) for x in logs)

    def test_the_trusted_issuer_is_filed_by_avery_approved_by_morgan_and_executed_once(self):
        api, ledger = FlowApi(), seed.MemoryLedger()
        s, _ = self.issuer_pass(api, ledger)
        writes = [(c[0]["principal"], c[2].split("/")[-1]) for c in api.calls if c[1] == "POST"]
        self.assertEqual(writes, [(s.users["avery"]["principal"], "change-requests"), (s.users["morgan"]["principal"], "approve")])
        self.assertEqual(api.issuers, {"github-ci": {
            "action": "put", "name": "github-ci", "issuer": "https://token.actions.githubusercontent.com", "audience": "tool-gw:" + s.tenant_ids["acme"],
            "jwks_uri": "https://token.actions.githubusercontent.com/.well-known/jwks", "agent_claim": "sub", "max_lifetime_seconds": 900,
            "subjects": {"repo:acme-research/code-review-bot:ref:refs/heads/main": s.ids["agent.code_review_bot"]}}})
        again, _ = self.issuer_pass(api, ledger)
        self.assertEqual(len([c for c in api.calls if c[1] == "POST"]), len(writes), "the second pass wrote something")
        self.assertEqual((again.left_out, again.stats["created"]), ([], 0))

    def test_a_trusted_issuer_the_worker_did_not_record_leaves_the_flow_out(self):
        for execute, words in (("never", "did not finish within 4 s"), ("failed", "docs/operator/trusted-issuers.md")):
            with self.subTest(execute=execute):
                api, ledger = FlowApi(), seed.MemoryLedger()
                api.execute = execute
                s, log = self.issuer_pass(api, ledger, policy_wait=4)
                self.assertEqual(s.left_out, ["maker-checker change requests"])
                self.assertIn(words, log)
                # A later pass finds the request approved, but still not recorded: left out again, never "skip".
                again, log = self.issuer_pass(api, ledger, policy_wait=4)
                self.assertEqual(again.left_out, ["maker-checker change requests"], "the second pass trusted the approval")
                self.assertIn(words, log)

    def test_a_trusted_issuer_filed_again_after_a_failure_completes_the_flow(self):
        api, ledger = FlowApi(), seed.MemoryLedger()
        api.execute = "failed"
        s, _ = self.issuer_pass(api, ledger)
        self.assertEqual(s.left_out, ["maker-checker change requests"])
        api.execute = "executed"   # what the log asks for: a person files the same request again and another approves it
        [failed] = api.changes.values()
        new = api.request(s.who("avery"), "POST", "/v1/change-requests", {"kind": "trusted_issuer", "payload": failed["payload"]}, headers={"Idempotency-Key": "by-hand"})[1]
        api.request(s.who("morgan"), "POST", f"/v1/change-requests/{new['id']}/approve", headers={"Idempotency-Key": "by-hand.approve"})
        again, _ = self.issuer_pass(api, ledger)
        self.assertEqual((again.left_out, again.stats["created"]), ([], 0), "the failed request was read again")

    def test_a_refused_flow_is_left_out_and_the_rest_continue(self):
        api = FlowApi(refuse={"/v1/kill": 503})
        s = self.make(api)
        s.flow("kill switch history", s.seed_kills)
        s.flow("tools", s.seed_tools)
        self.assertEqual(s.left_out, ["kill switch history"])
        self.assertEqual(len(api.tools), 9)

    def test_other_errors_still_raise_in_a_step(self):
        s = self.make(FlowApi(refuse={"/v1/tools": 500}))
        with self.assertRaises(seed.ApiError):
            s.seed_tools()
        s.flow("tools", s.seed_tools)  # but the flow wrapper reports it instead of aborting the whole seed
        self.assertEqual(s.left_out, ["tools"])

    def test_the_whole_pass_runs_every_flow_and_files_the_approvals_after_the_runs(self):
        s = self.make()
        names = []
        s.flow = lambda name, run: names.append(name)
        for m in ("seed_tenants", "seed_agents", "seed_dataplanes"):
            setattr(s, m, lambda: None)
        s.apply()
        self.assertEqual(names, ["kill switch (past and engaged)", "agent runs", "approvals (filed for the runs just started)", "tools and MCP servers",
                                 "risk context", "maker-checker change requests", "policy studio: the first signed policy version", "delegations",
                                 "A2A peer calls", "marketplace", "event subscription and its delivery log", "agent registry connector"])


REPO = HERE.parents[3]
POLICY_GUIDE = REPO / "docs/operator/policy-studio.md"
DEMO_POLICY = REPO / "deploy/local/policy/authz_demo.rego"
TOOL_ACCESS = REPO / "policies/templates/tool-access"


def tool_access_decision(overlay, policy_input):
    """The tool-access template's decision order for a policy input (policies/templates/tool-access/policy.rego, after
    its envelope and label checks): HIGH is denied, then the two deny lists, then the capability rules, else unmatched."""
    principal_types = {"agent": "PRINCIPAL_TYPE_V1_AGENT", "user": "PRINCIPAL_TYPE_V1_USER", "service": "PRINCIPAL_TYPE_V1_SERVICE"}
    risk_levels = {"low": {"RISK_LEVEL_V1_LOW"}, "medium": {"RISK_LEVEL_V1_LOW", "RISK_LEVEL_V1_MEDIUM"}}
    level, capability, principal = policy_input["risk"]["level"], policy_input["capability"], policy_input["principal"]
    if level == "RISK_LEVEL_V1_HIGH":
        return "deny", "risk_high"
    if capability in overlay.get("deny_capabilities", []):
        return "deny", "unmatched"
    if any(d["capability"] == capability and d["agent_id"] == principal["id"] for d in overlay.get("deny_agent_capabilities", [])):
        return "deny", "unmatched"
    for rule in overlay.get("capabilities", []):
        if (rule["capability"] == capability and principal["type"] in {principal_types[k] for k in rule["principal_types"]}
                and level in risk_levels[rule["max_risk"]] and policy_input["environment"] in rule.get("environments", [policy_input["environment"]])):
            return "allow", "capability_allowed"
    return "deny", "unmatched"


class PolicyApi(FlowApi):
    """the Policy Studio routes the seeder uses, with the rules its flow relies on: a draft is edited at its revision
    and frozen once proposed; a proposal needs a passing run of exactly the draft's content and cases; an auditor who is
    not the maker approves; the worker publishes some reads later (`publish_after`), or refuses and reopens the draft
    (`refuse_publish`), or never does (`publish_after=None`). A write replays under its Idempotency-Key."""

    DEFAULT_OVERLAY = {"capabilities": []}
    KEY = re.compile(r"[A-Za-z0-9._:/-]{1,200}")

    def __init__(self, publish_after=1, refuse_publish=None, signature_status="verified", **kwargs):
        super().__init__(**kwargs)
        self.drafts, self.policy_versions, self.pending_publish = {}, [], {}
        self.publish_after, self.refuse_publish, self.signature_status = publish_after, refuse_publish, signature_status
        self.writes = {}

    def view(self, d):
        run = d["test_run"]
        fresh = bool(run) and run["of"] == json.dumps([d["overlay"], d["test_cases"]], sort_keys=True)
        out = {k: v for k, v in d.items() if k != "test_run"}
        out["test_run"] = None if run is None else dict({k: v for k, v in run.items() if k != "of"}, current=fresh)
        out["can_propose"] = d["state"] == "draft" and fresh and run["passed"]
        return copy.deepcopy(out)

    def request(self, who, method, path, body=None, headers=None, expect=(200, 201, 202, 204)):
        key = (headers or {}).get("Idempotency-Key")
        if method != "GET" and path.startswith("/v1/policy/"):
            assert key and self.KEY.fullmatch(key) and not key.startswith("sod-"), f"{method} {path}: Idempotency-Key {key!r}"
            assert who["role"] in ("admin", "operator"), f"{method} {path} as {who['role']}"
            # The server binds a key to one request: the same key for another request is 409 key_reuse.
            seen = self.writes.setdefault(key, (method, path, body))
            if seen != (method, path, body):
                raise seed.ApiError(409, "key_reuse", method, path)
        status, out = super().request(who, method, path, body, headers, expect)
        if status not in expect:
            raise seed.ApiError(status, json.dumps(out), method, path)
        return status, out

    def route(self, who, method, path, body, key):
        tail = path.split("/")
        if (method, path) == ("GET", "/v1/policy/versions/current"):
            if not self.policy_versions:
                return 200, {"source": "platform_default", "version": None}
            return 200, {"source": "tenant", "version": dict(self.policy_versions[-1], signature_status=self.signature_status, current=True)}
        if (method, path) == ("GET", "/v1/policy/drafts"):
            return 200, {"items": [self.view(d) for d in self.drafts.values()]}
        if (method, path) == ("POST", "/v1/policy/drafts"):
            # the injection demo drafts from tool-injection; everything else from tool-access.
            assert body in ({"source": "template", "template_id": "tool-access"}, {"source": "template", "template_id": "tool-injection"}), body
            d = {"id": self._id(), "template_id": body["template_id"], "overlay": copy.deepcopy(self.DEFAULT_OVERLAY), "test_cases": [], "test_run": None,
                 "state": "draft", "change_request_id": None, "published_version": None, "publish_failure": None, "revision": 1,
                 "created_by": who["principal"], "base_version": len(self.policy_versions), "source_version": 0}
            self.drafts[d["id"]] = d
            return 201, self.view(d)
        if method == "POST" and tail[1:4] == ["v1", "policy", "versions"] and len(tail) == 6 and tail[5] == "rollback":
            # A rollback: a proposed draft with an earlier version's template and overlay, and its change request.
            assert body is None, "the rollback route takes an empty body"
            earlier = next((v for v in self.policy_versions if v["version"] == int(tail[4])), None)
            if earlier is None:
                return 404, {"code": "ERROR_CODE_V1_NOT_FOUND"}
            d = {"id": self._id(), "template_id": earlier["template_id"], "overlay": copy.deepcopy(earlier["overlay"]), "test_cases": [],
                 "test_run": None, "state": "proposed", "change_request_id": None, "published_version": None, "publish_failure": None,
                 "revision": 1, "created_by": who["principal"], "base_version": len(self.policy_versions), "source_version": earlier["version"]}
            change = {"id": self._id(), "kind": "policy_change", "state": "pending", "execution_state": "waiting", "maker_principal_id": who["principal"],
                      "maker_role": who["role"], "subject": "policy-overlay:" + d["id"],
                      "payload": {"target": "policy_overlay", "action": "rollback", "template_id": d["template_id"], "draft_id": d["id"],
                                  "base_version": len(self.policy_versions)}}
            self.changes[change["id"]] = change
            d["change_request_id"] = change["id"]
            self.drafts[d["id"]] = d
            return 201, self.view(d)
        if tail[1:4] == ["v1", "policy", "drafts"]:
            d = self.drafts.get(tail[4])
            if d is None:
                return 404, {"code": "ERROR_CODE_V1_NOT_FOUND"}
            if method == "GET" and len(tail) == 5:
                self.worker(d)
                return 200, self.view(d)
            if d["state"] != "draft":
                raise seed.ApiError(412, "draft_not_editable", method, path)
            if method == "PUT":
                if body["revision"] != d["revision"]:
                    raise seed.ApiError(409, "revision_conflict", method, path)
                d.update(overlay=copy.deepcopy(body["overlay"]), test_cases=copy.deepcopy(body["test_cases"]), revision=d["revision"] + 1)
                return 200, self.view(d)
            if tail[5] == "test":
                results = []
                for c in d["test_cases"]:
                    outcome, reason = tool_access_decision(d["overlay"], c["input"])
                    ok = outcome == c["expected_outcome"] and c.get("expected_reason", reason) == reason
                    results.append({"name": c["name"], "status": "passed" if ok else "failed", "expected_outcome": c["expected_outcome"],
                                    "actual": {"outcome": outcome, "reasons": [reason], "obligations": []}})
                failed = sum(r["status"] != "passed" for r in results)
                d["test_run"] = {"passed": failed == 0, "template_tests": [{"name": f"test_{n}", "outcome": "pass"} for n in range(18)],
                                 "cases": results, "template_failed": 0, "cases_failed": failed, "timed_out": False,
                                 "of": json.dumps([d["overlay"], d["test_cases"]], sort_keys=True)}
                d["revision"] += 1
                return 200, self.view(d)
            if tail[5] == "propose":
                view = self.view(d)
                if d["test_run"] is None:
                    raise seed.ApiError(412, "test_run_missing", method, path)
                if not view["can_propose"]:
                    raise seed.ApiError(412, "test_run_failed" if view["test_run"]["current"] else "test_run_stale", method, path)
                change = {"id": self._id(), "kind": "policy_change", "state": "pending", "execution_state": "waiting", "maker_principal_id": who["principal"],
                          "maker_role": who["role"], "subject": "policy-overlay:" + d["id"],
                          "payload": {"target": "policy_overlay", "action": "publish", "template_id": d["template_id"], "draft_id": d["id"],
                                      "base_version": len(self.policy_versions)}}
                self.changes[change["id"]] = change
                d.update(state="proposed", change_request_id=change["id"], publish_failure=None, revision=d["revision"] + 1)
                return 200, self.view(d)
        if tail[1:3] == ["v1", "change-requests"] and len(tail) == 5 and method == "POST" and tail[3] in self.changes:
            change = self.changes[tail[3]]
            if change["payload"].get("target") == "policy_overlay":
                if who["role"] != "change-approver":
                    raise seed.ApiError(403, "conflicting_roles", method, path)
                status, out = super().route(who, method, path, body, key)
                if tail[4] == "approve" and self.publish_after is not None:
                    self.pending_publish[change["payload"]["draft_id"]] = self.publish_after
                return status, out
        return super().route(who, method, path, body, key)

    def worker(self, d):
        """worker-temporal's execute step, `publish_after` reads of the draft after the approval."""
        if d["id"] not in self.pending_publish:
            return
        self.pending_publish[d["id"]] -= 1
        if self.pending_publish[d["id"]] > 0:
            return
        del self.pending_publish[d["id"]]
        change = self.changes[d["change_request_id"]]
        if self.refuse_publish:
            change["execution_state"] = "failed"
            d.update(state="draft", change_request_id=None, publish_failure=self.refuse_publish, revision=d["revision"] + 1)
            return
        number = len(self.policy_versions) + 1
        self.policy_versions.append({"version": number, "template_id": d["template_id"], "overlay": copy.deepcopy(d["overlay"]),
                                     "content_digest": "sha256:" + hashlib.sha256(json.dumps(d["overlay"], sort_keys=True).encode()).hexdigest(),
                                     "signing_key_id": "6f" * 32, "signature": "MEQC", "change_request_id": change["id"], "draft_id": d["id"],
                                     "source_version": None, "published_by": change["maker_principal_id"], "approved_by": "the-approver"})
        change["execution_state"] = "executed"
        d.update(state="published", published_version=number, revision=d["revision"] + 1)


class PolicyStudioFlowTests(unittest.TestCase):
    """the first signed policy version is drafted, tested and proposed by the operator, approved by the change approver and
    published by the worker; a second pass writes nothing; an interrupted or refused pass is finished by a later one."""

    make = PersonaFlowTests.make  # the same seeder over the story, with the agents' ids resolved

    def writes(self, api):
        return [(c[0]["role"], c[1], c[2]) for c in api.calls if c[1] != "GET"]

    def test_first_pass_publishes_version_one_as_two_people(self):
        api, sleeps = PolicyApi(publish_after=3), []
        s = self.make(api, sleep=sleeps.append)
        s.flow("policy studio", s.seed_policy_studio)
        self.assertEqual(s.left_out, [])
        [draft] = api.drafts.values()
        [change] = api.changes.values()
        self.assertEqual(self.writes(api), [
            ("operator", "POST", "/v1/policy/drafts"), ("operator", "PUT", f"/v1/policy/drafts/{draft['id']}"),
            ("operator", "POST", f"/v1/policy/drafts/{draft['id']}/test"), ("operator", "POST", f"/v1/policy/drafts/{draft['id']}/propose"),
            ("change-approver", "POST", f"/v1/change-requests/{change['id']}/approve")])
        olivia, jordan = s.users["olivia"]["principal"], s.users["morgan"]["principal"]
        self.assertEqual([c[0]["principal"] for c in api.calls if c[1] != "GET"], [olivia] * 4 + [jordan], "a maker and a different checker")
        self.assertEqual((change["maker_principal_id"], change["state"], change["execution_state"]), (olivia, "approved", "executed"))
        self.assertEqual(sleeps, [2, 2], "the seeder polled until the worker had published")
        [version] = api.policy_versions
        self.assertEqual((version["version"], version["overlay"], version["draft_id"]), (1, s.story["policy_studio"]["overlay"], draft["id"]))
        self.assertEqual(s.ledger.get("policy.version"), {
            "version": 1, "template_id": "tool-access", "content_digest": version["content_digest"], "signing_key_id": "6f" * 32,
            "signature_status": "verified", "draft_id": draft["id"], "change_request_id": change["id"], "published_by": olivia, "approved_by": "the-approver"})
        self.assertEqual(s.ledger.get("policy.draft"), {"id": draft["id"]})
        # The four cases, as policy inputs of calls by the seeded agent, each with the outcome the story expects.
        cases = draft["test_cases"]
        self.assertEqual([(c["input"]["capability"], c["expected_outcome"], c["expected_reason"]) for c in cases], [
            ("kb.search", "allow", "capability_allowed"), ("billing.lookup", "allow", "capability_allowed"),
            ("crm.export", "deny", "unmatched"), ("inventory.adjust", "deny", "unmatched")])
        for c in cases:
            self.assertEqual(set(c["input"]), {"principal", "purpose", "capability", "resource", "environment", "classification", "risk"}, "the policy input only")
            self.assertEqual(c["input"]["principal"], {"id": s.ids["agent.support_copilot"], "type": "PRINCIPAL_TYPE_V1_AGENT"})
            self.assertEqual((c["input"]["purpose"], c["input"]["environment"], c["input"]["resource"]["type"]), ("support.agent", "local", "tool"))
            self.assertRegex(c["input"]["resource"]["id"], r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        self.assertEqual([r["status"] for r in draft["test_run"]["cases"]], ["passed"] * 4)
        self.assertEqual(s.stats, {"created": 6, "skipped": 0, "adopted": 0})

    def test_second_pass_reads_the_version_and_writes_nothing(self):
        api, ledger = PolicyApi(), seed.MemoryLedger()
        self.make(api, ledger).seed_policy_studio()
        writes, calls, recorded = self.writes(api), len(api.calls), copy.deepcopy(ledger.steps)
        second = self.make(api, ledger)
        second.seed_policy_studio()
        self.assertEqual(self.writes(api), writes, "the second pass wrote something")
        self.assertEqual([(c[1], c[2]) for c in api.calls[calls:]], [("GET", "/v1/policy/versions/current")], "one read")
        self.assertEqual(second.stats, {"created": 0, "skipped": 1, "adopted": 0})
        self.assertEqual((len(api.policy_versions), len(api.drafts), len(api.changes)), (1, 1, 1))
        self.assertEqual(ledger.steps, recorded, "the second pass changed the ledger")

    def test_a_lost_ledger_adopts_the_version_in_force(self):
        api = PolicyApi()
        self.make(api).seed_policy_studio()
        writes = self.writes(api)
        again = self.make(api, seed.MemoryLedger())
        again.seed_policy_studio()
        self.assertEqual(self.writes(api), writes)
        self.assertEqual(again.stats, {"created": 0, "skipped": 0, "adopted": 1})
        self.assertEqual(again.ledger.get("policy.version")["version"], 1)

    def test_a_later_version_made_by_hand_is_left_alone(self):
        api, ledger = PolicyApi(), seed.MemoryLedger()
        self.make(api, ledger).seed_policy_studio()
        api.policy_versions.append(dict(api.policy_versions[0], version=2, overlay={"capabilities": []}, draft_id="another", change_request_id="another"))
        writes = self.writes(api)
        s = self.make(api, ledger)
        s.seed_policy_studio()
        self.assertEqual(self.writes(api), writes, "the seed does not publish over a version made by hand")
        self.assertEqual((s.stats["created"], len(api.policy_versions), len(api.drafts)), (0, 2, 1))
        self.assertEqual(ledger.get("policy.version")["version"], 1, "the ledger keeps what the seed published")

    def test_a_pass_interrupted_after_the_proposal_is_finished_by_the_next(self):
        api, ledger = PolicyApi(), seed.MemoryLedger()
        api.refuse = {"/v1/change-requests/": 503}
        s = self.make(api, ledger)
        s.flow("policy studio", s.seed_policy_studio)
        self.assertEqual(s.left_out, ["policy studio"])
        [draft] = api.drafts.values()
        self.assertEqual((draft["state"], api.policy_versions, ledger.get("policy.version")), ("proposed", [], None))
        api.refuse = {}
        before = self.writes(api)
        s = self.make(api, ledger)
        s.flow("policy studio", s.seed_policy_studio)
        self.assertEqual(s.left_out, [])
        self.assertEqual(self.writes(api)[len(before):], [("change-approver", "POST", f"/v1/change-requests/{draft['change_request_id']}/approve")],
                         "no second draft, save, test run or proposal")
        self.assertEqual((len(api.drafts), len(api.changes), len(api.policy_versions)), (1, 1, 1))

    def test_a_pass_interrupted_after_the_approval_only_waits(self):
        api, ledger = PolicyApi(publish_after=None), seed.MemoryLedger()
        s = self.make(api, ledger, sleep=lambda _: None, policy_wait=4)
        s.flow("policy studio", s.seed_policy_studio)
        self.assertEqual(s.left_out, ["policy studio"])
        [draft] = api.drafts.values()
        before = self.writes(api)
        api.pending_publish[draft["id"]] = 1  # the worker comes back
        s = self.make(api, ledger)
        s.flow("policy studio", s.seed_policy_studio)
        self.assertEqual((s.left_out, self.writes(api), len(api.policy_versions)), ([], before, 1))

    def test_the_wait_for_the_worker_is_bounded_and_says_what_it_waited_for(self):
        api, logs, sleeps = PolicyApi(publish_after=None), [], []
        s = self.make(api, sleep=sleeps.append, policy_wait=6)
        s.log = logs.append
        s.flow("policy studio", s.seed_policy_studio)
        self.assertEqual(s.left_out, ["policy studio"])
        self.assertEqual(sleeps, [2, 2, 2])
        message = logs[-1]
        self.assertIn("LEFT OUT policy studio: the publish of the approved policy change", message)
        self.assertIn("by worker-temporal", message)
        self.assertIn("WORKER_POLICY_SIGNING_KEY_FILE", message)
        self.assertIn("did not finish within 6 s", message)
        self.assertEqual((s.ledger.get("policy.version"), api.policy_versions), (None, []))
        self.assertEqual(seed.POLICY_PUBLISH_WAIT, 90)
        self.assertEqual(self.make(PolicyApi()).policy_wait, seed.POLICY_PUBLISH_WAIT)

    def test_a_refused_publish_is_reported_and_proposed_again_as_a_new_request(self):
        for reason, words in (("signing_unavailable", "it has no usable signing key (WORKER_POLICY_SIGNING_KEY_FILE)"),
                              ("base_changed", "another policy version was published"), ("something_new", "see docs/operator/policy-studio.md")):
            with self.subTest(reason=reason):
                api, ledger, logs = PolicyApi(refuse_publish=reason), seed.MemoryLedger(), []
                s = self.make(api, ledger)
                s.log = logs.append
                s.flow("policy studio", s.seed_policy_studio)
                self.assertEqual(s.left_out, ["policy studio"])
                self.assertIn(f"worker-temporal refused to publish the approved policy change: {reason} ({words}", logs[-1])
                [draft] = api.drafts.values()
                self.assertEqual((draft["state"], draft["publish_failure"], api.policy_versions, ledger.get("policy.version")), ("draft", reason, [], None))
                # The worker is repaired: the next pass proposes the same draft again (its test run still stands), under a
                # new Idempotency-Key, and gets a new change request and a new approval.
                api.refuse_publish = None
                first_keys = {c[4]["Idempotency-Key"] for c in api.calls if c[1] != "GET"}
                before = len(self.writes(api))
                s = self.make(api, ledger)
                s.flow("policy studio", s.seed_policy_studio)
                self.assertEqual(s.left_out, [])
                later = [c for c in api.calls if c[1] != "GET"][before:]
                self.assertEqual([(c[0]["role"], c[2].rsplit("/", 1)[1]) for c in later], [("operator", "propose"), ("change-approver", "approve")])
                self.assertEqual({c[4]["Idempotency-Key"] for c in later} & first_keys, set(), "a replayed key would return the refused proposal")
                self.assertEqual((len(api.drafts), len(api.changes), len(api.policy_versions)), (1, 2, 1))
                self.assertEqual(api.policy_versions[0]["draft_id"], draft["id"])

    def test_a_failing_case_stops_before_the_proposal(self):
        api, logs = PolicyApi(), []
        s = self.make(api)
        s.log = logs.append
        s.story["policy_studio"]["test_cases"][2]["expected_outcome"] = "allow"
        s.flow("policy studio", s.seed_policy_studio)
        self.assertEqual(s.left_out, ["policy studio"])
        self.assertIn("test run did not pass", logs[-1])
        self.assertIn("cases not passed: crm.export is denied (deny list)", logs[-1])
        self.assertEqual([w[2].rsplit("/", 1)[1] for w in self.writes(api)][-1], "test", "no proposal after a failed run")
        self.assertEqual((api.changes, api.policy_versions), ({}, []))

    def test_a_version_control_api_cannot_verify_leaves_the_flow_out(self):
        for status in ("unknown_key", "invalid", "not_configured"):
            with self.subTest(status=status, when="after the seed's own publish"):
                api, logs = PolicyApi(signature_status=status), []
                s = self.make(api)
                s.log = logs.append
                s.flow("policy studio", s.seed_policy_studio)
                self.assertEqual(s.left_out, ["policy studio"])
                self.assertIn(f"signature_status {status}, not verified", logs[-1])
                self.assertIn("CONTROL_API_POLICY_PUBLIC_KEY_FILE", logs[-1])
                self.assertIsNone(s.ledger.get("policy.version"), "an unverified version is never recorded as seeded")
            with self.subTest(status=status, when="on a later pass"):
                writes = self.writes(api)
                s = self.make(api, s.ledger)
                s.flow("policy studio", s.seed_policy_studio)
                self.assertEqual((s.left_out, self.writes(api)), (["policy studio"], writes))

    def test_a_draft_deleted_by_hand_is_made_again_under_a_new_key(self):
        api, ledger = PolicyApi(), seed.MemoryLedger()
        api.refuse = {"/v1/policy/drafts/": 503}  # the pass stops right after the draft is created
        s = self.make(api, ledger)
        s.flow("policy studio", s.seed_policy_studio)
        [gone] = list(api.drafts)
        self.assertEqual(ledger.get("policy.draft"), {"id": gone})
        api.drafts.clear()
        api.refuse = {}
        s = self.make(api, ledger)
        s.flow("policy studio", s.seed_policy_studio)
        self.assertEqual(s.left_out, [])
        creates = [c[4]["Idempotency-Key"] for c in api.calls if (c[1], c[2]) == ("POST", "/v1/policy/drafts")]
        self.assertEqual(creates, ["demo-seed.policy.draft", f"demo-seed.policy.draft.replaces.{gone}"])
        self.assertEqual((len(api.policy_versions), ledger.get("policy.draft") != {"id": gone}), (1, True))

    # the injection demo's policy version, published by `seed.py injection-policy` and restored afterwards.
    INJECTION = {"enabled": True, "threshold": 70, "outcome": "deny"}

    def steered(self, api):
        """Version 1 from the seed, then a tool-steer version 2 made by hand (a walkthrough's), with a steer and a pre-approval."""
        base = api.policy_versions[0]
        overlay = dict(copy.deepcopy(base["overlay"]), steers=[{"capability": "billing.lookup", "tool": "kb.search", "reason": "Look it up."}],
                       pre_approvals=[{"agent_id": "a", "capability": "billing.lookup", "max_per_day": 5}])
        api.policy_versions.append(dict(base, version=2, template_id="tool-steer", overlay=overlay, draft_id="by-hand", change_request_id="by-hand"))
        return overlay

    def test_injection_policy_keeps_the_overlay_and_adds_the_check(self):
        api, ledger = PolicyApi(), seed.MemoryLedger()
        self.make(api, ledger).seed_policy_studio()
        overlay = self.steered(api)
        s = self.make(api, ledger)
        copilot = "018f6b2a-7c3e-7a11-8b4d-00000000c0a1"
        del s.ids["agent.support_copilot"]  # a live `seed.py injection-policy` starts with no ids: they come from the ledger
        ledger.put("agent.support_copilot", {"id": copilot, "name": "Support Copilot"})
        before = len(api.calls)
        s.flow("injection policy", s.publish_injection_policy)
        self.assertEqual(s.left_out, [])
        version = api.policy_versions[-1]
        self.assertEqual((version["version"], version["template_id"]), (3, "tool-injection"))
        want = {k: overlay[k] for k in ("capabilities", "deny_capabilities", "pre_approvals")}
        self.assertEqual(version["overlay"], dict(want, injection=self.INJECTION), "the version in force, its steering keys dropped, plus the check")
        self.assertNotIn("steers", version["overlay"])
        keys = [c[4]["Idempotency-Key"] for c in api.calls[before:] if c[1] != "GET"]
        self.assertEqual(len(keys), 5)
        self.assertTrue(all(k.startswith("demo-seed.policy.injection.") for k in keys), keys)
        self.assertEqual([(c[0]["role"], c[0]["principal"]) for c in api.calls[before:] if c[1] != "GET"],
                         [("operator", s.users["olivia"]["principal"])] * 4 + [("change-approver", s.users["morgan"]["principal"])], "Olivia drafts, Morgan approves")
        draft = api.drafts[version["draft_id"]]
        self.assertEqual([c["input"]["principal"]["id"] for c in draft["test_cases"]], [copilot] * 4, "the story's four cases, with the agent's id")
        self.assertEqual(ledger.get("policy.injection.prior"), {"version": 2, "template_id": "tool-steer"})
        self.assertEqual(ledger.get("policy.draft"), {"id": api.policy_versions[0]["draft_id"]}, "the seed's own draft step is untouched")
        # A second pass finds the check in force and writes nothing.
        writes, recorded = self.writes(api), copy.deepcopy(ledger.steps)
        logs = []
        again = self.make(api, ledger)
        again.log = logs.append
        again.publish_injection_policy()
        self.assertEqual((self.writes(api), ledger.steps), (writes, recorded))
        self.assertIn("already denies prompt injection", logs[-1])

    def test_injection_policy_without_a_tenant_version_starts_from_the_story(self):
        api, ledger = PolicyApi(), seed.MemoryLedger()
        s = self.make(api, ledger)
        s.flow("injection policy", s.publish_injection_policy)
        self.assertEqual(s.left_out, [])
        [version] = api.policy_versions
        self.assertEqual(version["overlay"], dict(s.story["policy_studio"]["overlay"], injection=self.INJECTION))
        self.assertEqual(ledger.get("policy.injection.prior"), {"version": None, "template_id": None})
        with self.assertRaisesRegex(seed.FlowSkipped, "no tenant version was in force"):
            self.make(api, ledger).restore_injection_policy()

    def test_injection_restore_republishes_the_prior_version_and_a_later_cycle_drafts_again(self):
        api, ledger = PolicyApi(), seed.MemoryLedger()
        self.make(api, ledger).seed_policy_studio()
        overlay = self.steered(api)
        self.make(api, ledger).publish_injection_policy()
        before = len(api.calls)
        s = self.make(api, ledger)
        s.flow("restore", s.restore_injection_policy)
        self.assertEqual(s.left_out, [])
        writes = [(c[0]["role"], c[1], c[2], c[4]["Idempotency-Key"]) for c in api.calls[before:] if c[1] != "GET"]
        [rollback, approve] = writes
        self.assertEqual(rollback[:3], ("operator", "POST", "/v1/policy/versions/2/rollback"), "a maker-checker rollback to the prior version")
        self.assertEqual(rollback[3], "demo-seed.policy.injection.restore.v3")
        self.assertEqual(approve[:2], ("change-approver", "POST"))
        self.assertTrue(approve[3].startswith("demo-seed.policy.injection.restore.approve."))
        version = api.policy_versions[-1]
        self.assertEqual((version["version"], version["template_id"], version["overlay"]), (4, "tool-steer", overlay))
        # Restored: a second restore writes nothing.
        done = self.writes(api)
        logs = []
        again = self.make(api, ledger)
        again.log = logs.append
        again.restore_injection_policy()
        self.assertEqual(self.writes(api), done)
        self.assertIn("nothing to restore", logs[-1])
        # A second cycle publishes a new injection version from a new draft (the first one is spent), then restores again.
        s = self.make(api, ledger)
        s.flow("injection policy", s.publish_injection_policy)
        self.assertEqual(s.left_out, [])
        self.assertEqual((api.policy_versions[-1]["version"], api.policy_versions[-1]["template_id"]), (5, "tool-injection"))
        self.assertEqual(len({v["draft_id"] for v in api.policy_versions if v["template_id"] == "tool-injection"}), 2)
        self.assertEqual(ledger.get("policy.injection.prior"), {"version": 4, "template_id": "tool-steer"})
        s = self.make(api, ledger)
        s.flow("restore", s.restore_injection_policy)
        self.assertEqual(s.left_out, [])
        self.assertEqual((api.policy_versions[-1]["version"], api.policy_versions[-1]["template_id"]), (6, "tool-steer"))

    def test_an_unseeded_agent_leaves_the_flow_out_before_any_write(self):
        api = PolicyApi()
        s = self.make(api)
        del s.ids["agent.support_copilot"]
        s.flow("policy studio", s.seed_policy_studio)
        self.assertEqual((s.left_out, self.writes(api)), (["policy studio"], []))


class PolicyStudioStoryTests(unittest.TestCase):
    """what the seed publishes is the overlay the operator guide names as the equivalent of the local demo policy."""

    def setUp(self):
        self.story = seed.load_story()
        self.studio = self.story["policy_studio"]

    def test_the_overlay_is_the_one_the_operator_guide_gives_for_the_demo_policy(self):
        guide = POLICY_GUIDE.read_text(encoding="utf-8")
        after = guide.split("The overlay equivalent to the local demo policy (`deploy/local/policy/authz_demo.rego`) is:", 1)[1]
        documented = json.loads(after.split("```json", 1)[1].split("```", 1)[0])
        self.assertEqual(self.studio["overlay"], documented)
        # And it says what the demo policy file says: its capability set, principal types and risk levels, and its one explicit deny.
        rego = DEMO_POLICY.read_text(encoding="utf-8")
        capabilities = set(re.search(r"demo_capabilities := \{([^}]*)\}", rego).group(1).replace('"', "").replace(" ", "").split(","))
        self.assertEqual({r["capability"] for r in self.studio["overlay"]["capabilities"]}, capabilities)
        self.assertIn('demo_principal_types := {"PRINCIPAL_TYPE_V1_AGENT", "PRINCIPAL_TYPE_V1_USER"}', rego)
        self.assertIn('demo_risk_levels := {"RISK_LEVEL_V1_LOW", "RISK_LEVEL_V1_MEDIUM"}', rego)
        for rule in self.studio["overlay"]["capabilities"]:
            self.assertEqual((rule["principal_types"], rule["max_risk"], "environments" in rule), (["agent", "user"], "medium", False))
        self.assertIn('input.capability == "crm.export"', rego)
        self.assertEqual(self.studio["overlay"]["deny_capabilities"], ["crm.export"])

    def test_the_overlay_holds_only_what_the_template_schema_names(self):
        schema = json.loads((TOOL_ACCESS / "overlay.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(json.loads((TOOL_ACCESS / "template.json").read_text(encoding="utf-8"))["id"], self.studio["template"])
        self.assertLessEqual(set(self.studio["overlay"]), set(schema["properties"]))
        self.assertLessEqual(set(schema["required"]), set(self.studio["overlay"]))

    def test_a_maker_and_a_different_checker_of_the_story(self):
        users = {u["key"]: u for u in self.story["users"]}
        self.assertEqual((self.studio["maker"], users[self.studio["maker"]]["role"]), ("olivia", "operator"))
        self.assertEqual((self.studio["checker"], users[self.studio["checker"]]["role"]), ("morgan", "change-approver"))

    def test_the_four_cases_decide_as_expected_under_the_template_rules(self):
        cases = self.studio["test_cases"]
        self.assertEqual(len(cases), 4)
        seeder = seed.Seeder(self.story, None, None, seed.MemoryLedger(), None, log=lambda *_: None)
        seeder.ids["agent.support_copilot"] = seed.derived_id("agent", "support_copilot")
        decided = [tool_access_decision(self.studio["overlay"], seeder.policy_case(self.studio, c)["input"]) for c in cases]
        self.assertEqual(decided, [(c["expected_outcome"], c["expected_reason"]) for c in cases])
        self.assertEqual(decided, [("allow", "capability_allowed"), ("allow", "capability_allowed"), ("deny", "unmatched"), ("deny", "unmatched")])
        # The denied capability is denied by the deny list, not by its risk; the unknown one is no tool of the story.
        self.assertEqual((cases[2]["capability"], cases[2]["risk_level"]), ("crm.export", "RISK_LEVEL_V1_LOW"))
        self.assertNotIn(cases[3]["capability"], {t["name"] for t in self.story["tools"]})
        allowlist = (REPO / "internal/shared/policy/evaluator.go").read_text(encoding="utf-8")
        for c in cases:
            self.assertIn(f'"{c["expected_reason"]}":', allowlist, "a reason of the evaluator's allowlist")

    def test_story_problems_are_reported(self):
        def problems(change):
            bad = copy.deepcopy(self.story)
            change(bad["policy_studio"])
            return "\n".join(seed.validate_story(bad))

        self.assertEqual(seed.validate_story(self.story), [], "the story's own studio passes every rule")
        self.assertIn("the maker must be an admin or an operator", problems(lambda p: p.update(maker="sam")))
        self.assertIn("the checker must be the story's change approver", problems(lambda p: p.update(checker="avery")))
        self.assertIn("maker and checker must differ", problems(lambda p: p.update(checker="olivia")))
        self.assertIn("is not a tool of the story", problems(lambda p: p["overlay"]["deny_capabilities"].append("warehouse.ship")))
        self.assertIn("duplicate policy overlay capability rule", problems(lambda p: p["overlay"]["capabilities"].append(dict(p["overlay"]["capabilities"][0]))))
        self.assertIn("duplicate policy test case name", problems(lambda p: p["test_cases"].append(dict(p["test_cases"][0]))))
        self.assertIn("1 to 80 letters", problems(lambda p: p["test_cases"][0].update(name="kb.search; allowed?")))
        self.assertIn("names unknown agent", problems(lambda p: p["test_cases"][0].update(agent="nobody")))
        self.assertIn("unknown outcome, risk level or risk score", problems(lambda p: p["test_cases"][0].update(expected_outcome="require_approval")))


class GovApi(FlowApi):
    """D5b routes with the product's rules: agent runs (POST /v1/agents/{id}/runs;: no qualification gate and no
    break-glass route), the end of an attached run, approval of a risk-context proposal with its revision check."""

    def __init__(self):
        super().__init__()
        self.runs, self.proposals, self.revisions, self.query = [], {}, {}, ""

    def request(self, who, method, path, body=None, headers=None, expect=(200, 201, 202, 204)):
        self.query = path.partition("?")[2]
        status, out = super().request(who, method, path, body, headers, expect)
        if status not in expect:
            raise seed.ApiError(status, json.dumps(out), method, path)
        return status, out

    def route(self, who, method, path, body, key):
        tail = path.split("/")
        if tail[1:3] == ["v1", "agents"] and tail[4:5] == ["runs"] and tail[-1] == "end":
            run = next(r for r in self.runs if r["id"] == tail[5])
            assert run["attached"], "only an attached run is ended through the API"
            if run["state"] != "running" and run["state"] != body["state"]:
                return 409, {"code": "ERROR_CODE_V1_CONFLICT"}
            run["state"] = body["state"]
            return 200, dict(run)
        if tail[1:3] == ["v1", "agents"] and tail[4:] == ["runs"]:
            assert set(body) <= {"agent_version_id", "purpose", "environment", "attached"}
            run = {"id": self._id(), "agent_version_id": body["agent_version_id"], "purpose": body["purpose"], "state": "running",
                   "attached": body.get("attached", False)}
            self.runs.append(run)
            return 201, run
        if (method, path) == ("POST", "/v1/risk/context/proposals"):
            subject = body["subject"] if body["kind"] == "trust" else f"{body['subject']['tool_name']}@{body['subject']['tool_version']}"
            assert body["base_revision"] == self.revisions.get(subject, 0)
            out = {"id": self._id(), "kind": body["kind"], "state": "pending", "proposed_by": who["principal"], "value": body["value"], "subject": subject}
            self.proposals[out["id"]] = out
            return 201, dict(out)
        if tail[1:4] == ["v1", "risk", "context"] and tail[4] in ("agents", "tools"):
            subject = tail[5] if tail[4] == "agents" else f"{tail[5]}@{tail[7]}"
            return (200, {"revision": self.revisions[subject]}) if subject in self.revisions else (404, {"code": "ERROR_CODE_V1_NOT_FOUND"})
        if tail[1:5] == ["v1", "risk", "context", "proposals"]:
            p = self.proposals[tail[5]]
            if p["proposed_by"] == who["principal"] and tail[6] == "approve":
                return 403, {"details": ["self_approval"]}
            p["state"] = "approved" if tail[6] == "approve" else "rejected"
            if p["state"] == "approved":
                self.revisions[p["subject"]] = self.revisions.get(p["subject"], 0) + 1
            return 200, dict(p)
        return super().route(who, method, path, body, key)


class GovernanceFlowTests(unittest.TestCase):
    """D5b: agent runs, risk context and hybrid data planes, each idempotent with the right persona."""

    def make(self, api, ledger=None, sql=None, **kwargs):
        story = seed.load_story()
        s = seed.Seeder(story, api, FakeS3(), ledger or seed.MemoryLedger(), sql, log=lambda *_: None, **kwargs)
        s.tenant_ids.update(acme="018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d")
        for a in story["agents"]:
            s.ids[f"agent.{a['key']}"] = seed.derived_id("agent", a["key"])
            for v in (1, 2):
                s.ids[f"agent_version.{a['key']}.{v}"] = seed.derived_id("av", a["key"], str(v))
        return s

    def states(self):
        api = GovApi()
        s = self.make(api)
        return api, s

    def test_agent_runs_a_platform_run_and_four_attached_runs(self):
        api, s = self.states()
        s.seed_agent_runs()
        starts = [(c[0]["role"], c[2].split("/")[-1], c[3]["purpose"], c[3]["agent_version_id"]) for c in api.calls if not c[2].endswith("/end")]
        bot1 = s.ids["agent_version.code_review_bot.1"]
        self.assertEqual(starts, [("agent-owner", "runs", "pr.review", bot1)] * 5)
        # the attached runs; two are ended by their owner, the other two stay running (the approvals are filed for them)
        self.assertEqual([(r["purpose"], r["attached"], r["state"]) for r in api.runs],
                         [("pr.review", False, "running"), ("pr.review", True, "failed"), ("pr.review", True, "cancelled"),
                          ("pr.review", True, "running"), ("pr.review", True, "running")])
        self.assertEqual([("attached" in c[3], c[3].get("attached")) for c in api.calls if not c[2].endswith("/end")],
                         [(False, None)] + [(True, True)] * 4, "only an attached run says so; the other body is unchanged")
        ends = [(c[0]["role"], c[2].split("/")[-2], c[3], c[4]["Idempotency-Key"]) for c in api.calls if c[2].endswith("/end")]
        self.assertEqual(ends, [("agent-owner", api.runs[1]["id"], {"state": "failed"}, "demo-seed.run.bot_v1_pr_review_failed.end"),
                                ("agent-owner", api.runs[2]["id"], {"state": "cancelled"}, "demo-seed.run.bot_v1_pr_review_cancelled.end")])
        results = {r["key"]: s.ledger.get(f"agent_run.{r['key']}") for r in s.story["agent_runs"]}
        self.assertEqual({k: v["status"] for k, v in results.items()},
                         {"bot_v1_demo": 201, "bot_v1_pr_review_failed": 201, "bot_v1_pr_review_cancelled": 201, "bot_v1_pr_review_running": 201,
                          "bot_v1_approvals_running": 201})
        self.assertEqual(s.ledger.get("agent_run.bot_v1_pr_review_failed.end"), {"id": api.runs[1]["id"], "state": "failed"})
        self.assertIsNone(s.ledger.get("agent_run.bot_v1_pr_review_running.end"))
        # no break-glass run.
        self.assertFalse([c for c in api.calls if c[2].endswith("/break-glass")])
        n = len(api.calls)
        s.seed_agent_runs()  # no list-runs route: the ledger is what makes a second pass a no-op
        self.assertEqual(len(api.calls), n)

    def test_an_attached_run_whose_end_was_lost_is_ended_once_by_the_next_pass(self):
        # a pass that crashed between the start and the end: the start is ledgered, the end is not
        api, s = self.states()
        s.seed_agent_runs()
        failed = next(r for r in api.runs if r["id"] == s.ledger.get("agent_run.bot_v1_pr_review_failed")["body"]["id"])
        started = len(api.runs)
        failed["state"] = "running"
        del s.ledger.steps["agent_run.bot_v1_pr_review_failed.end"]
        api.replays.clear()   # the POST never reached the server
        api.calls.clear()
        s.seed_agent_runs()
        self.assertEqual([(c[1], c[2].split("/")[-2:], c[3]) for c in api.calls], [("POST", [failed["id"], "end"], {"state": "failed"})])
        self.assertEqual(failed["state"], "failed")
        self.assertEqual(len(api.runs), started, "no run was started twice")

    def test_risk_context_proposals_approved_pending_and_rejected(self):
        api = GovApi()
        s = self.make(api)
        s.seed_risk_context()
        states = {p["kind"] + ":" + p["subject"].split("@")[0][-12:]: p["state"] for p in api.proposals.values()}
        self.assertEqual(sorted(p["state"] for p in api.proposals.values()), ["approved"] * 10 + ["pending", "rejected"])
        trust = next(p for p in api.proposals.values() if p["kind"] == "trust" and p["subject"] == s.ids["agent.code_review_bot"])
        self.assertEqual((trust["proposed_by"], trust["subject"], trust["value"]), (s.users["taylor"]["principal"], s.ids["agent.code_review_bot"], 72))
        # a second proposal raises it to 86, read at revision 1 and approved by Avery, so the bot's read of repo.read_file
        # through the local gateway scores 38 (allowed) and not 41 (step-up, which the gateway refuses)
        bot_trust = [p for p in api.proposals.values() if p["kind"] == "trust" and p["subject"] == s.ids["agent.code_review_bot"]]
        self.assertEqual([(p["value"], p["state"]) for p in bot_trust], [(72, "approved"), (86, "approved")])
        self.assertEqual(api.revisions[s.ids["agent.code_review_bot"]], 2, "the raise was proposed at the revision the first approval left")
        # the local gateway demo's context, through the same two-person route: trust 85, blast 1 and 3
        local = {(p["kind"], p["subject"]): p["value"] for p in api.proposals.values() if p["state"] == "approved"}
        self.assertEqual(local[("trust", s.ids["agent.support_copilot"])], 85)
        self.assertEqual((local[("blast", "kb.search@1")], local[("blast", "billing.lookup@1")]), (1, 3))
        self.assertEqual(api.revisions["billing.lookup@1"], 1, "the earlier rejected proposal left the revision at 0, so base_revision 0 was accepted")
        decisions = {c[2].split("/")[-2]: (c[0]["principal"], c[2].split("/")[-1]) for c in api.calls if c[1] == "POST" and c[2].count("/") == 6}
        self.assertEqual(decisions[trust["id"]], (s.users["avery"]["principal"], "approve"), "approved by someone other than the proposer")
        pending = next(p for p in api.proposals.values() if p["state"] == "pending")
        self.assertEqual((pending["subject"], pending["value"]), ("crm.export@1", 4))
        self.assertNotIn(pending["id"], decisions)
        n = len(api.calls)
        s.seed_risk_context()
        self.assertEqual(len(api.calls), n, "ledgered: a second pass calls nothing")
        # a later pass on a fresh ledger reads the current revision first (the product refuses a stale base_revision)
        again = self.make(api)
        again.ids = s.ids
        trust_only = [rc for rc in again.story["risk_context"] if rc["key"] == "trust_code_review_bot"]
        again.story["risk_context"] = [dict(rc, key=rc["key"] + "_again") for rc in trust_only]
        again.seed_risk_context()
        self.assertEqual(api.revisions[s.ids["agent.code_review_bot"]], 3, "base_revision 2 (the story's two approvals) was accepted")

    def test_hybrid_second_data_plane_is_retired_once(self):
        api, ledger = FakeApi(), seed.MemoryLedger()
        story = seed.load_story()
        for _ in range(2):
            seed.Seeder(story, api, FakeS3(), ledger, None, log=lambda *_: None).seed_dataplanes()
        self.assertEqual({k: v["state"] for k, v in api.dataplanes.items()}, {"acme-eu-west-1": "active", "acme-us-east-1": "retired"})
        self.assertEqual(api.posts.count("/v1/hybrid/dataplanes/acme-us-east-1/retire"), 1)

    def test_counts_stay_under_the_json_build_object_argument_limit_and_read_only_governance_and_shared_tables(self):
        blocks = seed.COUNT_SQL.split("json_build_object(")[1:]
        self.assertEqual(len(blocks), 1)
        self.assertLessEqual(len(re.findall(r"^ '[a-z_]+', ", blocks[0], re.M)) * 2, 100)
        for key in ("agent_runs_succeeded", "approvals_approved", "change_requests_by_kind", "change_requests_by_execution", "delegations_revoked",
                    "a2a_peer_calls_revoked", "hybrid_dataplanes_retired", "mcp_servers", "risk_proposals_by_state", "policy_versions",
                    "policy_drafts_by_state", "principals", "audit_events", "event_subscriptions", "event_deliveries_by_state", "shadow_connectors",
                    "trusted_issuers", "tool_versions_pinned"):
            self.assertIn(f"'{key}'", seed.COUNT_SQL)
        for key in ("tool_versions_pinned", "trusted_issuers", "event_subscriptions", "event_deliveries_by_state", "shadow_connectors"):
            [count] = re.findall(rf"^ '{key}', (.*)$", seed.COUNT_SQL, re.M)
            self.assertIn("tenant_id = t.id", count, f"{key} counts every tenant's rows")
        # every table it reads is created by a shared or governance migration; none of the data plane's.
        tables = set(re.findall(r"\bFROM ([a-z_]+) ", seed.COUNT_SQL))
        migrations = "".join(p.read_text(encoding="utf-8") for p in sorted((REPO / "migrations").glob("*.up.sql")))
        migrations += "".join(p.read_text(encoding="utf-8") for p in sorted((REPO / "migrations/modules/governance").glob("*.up.sql")))
        for table in tables:
            with self.subTest(table=table):
                self.assertRegex(migrations, r"CREATE TABLE (IF NOT EXISTS )?(public\.)?" + table + r" \(")
        for gone in ("datasets", "dataset_records", "lineage_edges", "rubrics", "workforce_members", "gold_decisions", "benchmarks",
                     "evaluation_runs", "qualifications", "qualification_notifications", "intake_manifests", "golden_set_journeys",
                     "partner_cadence_checklists", "campaigns", "model_endpoints", "model_runs"):
            self.assertNotIn(gone, tables)


class ArchiveSql:
    """The one lookup `seed.py archive` makes: how many segments the tenant has, and how many events they hold."""

    def __init__(self, segments=0, events=0):
        self.segments, self.events, self.queries = segments, events, []

    def run(self, sql):
        self.queries.append(sql)
        assert sql.startswith("SELECT count(*), coalesce(sum(event_count), 0) FROM audit_archive_segments WHERE tenant_id = '018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d'")
        return [[str(self.segments), str(self.events)]]


class ArchiveCommandTests(unittest.TestCase):
    """`seed.py archive` runs the audit archive job once for the demo tenant, as the story's service principal."""

    SUMMARY = {"Segments": [{"Index": 0, "ObjectKey": "tenants/018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d/audit-archive/2026/10/000000000000-00000000000000000002.json",
                             "EventCount": 500, "SHA256": "cf" * 32},
                            {"Index": 1, "ObjectKey": "tenants/018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d/audit-archive/2026/10/000000000001-00000000000000000509.json",
                             "EventCount": 168, "SHA256": "0a" * 32}], "Events": 668}

    def archive(self, sql, done=None, force=False, raises=None):
        story = seed.load_story()
        ran, logs = [], []

        class Done:
            returncode, stdout, stderr = (done or (0, json.dumps(self.SUMMARY), " Container x-audit-archive-run-1 Creating\n"))

        def run(command, **kwargs):
            ran.append((command, kwargs))
            if raises:
                raise raises
            return Done
        return seed.run_archive(story, sql, force=force, run=run, log=logs.append), ran, logs

    def test_a_tenant_without_a_segment_is_archived_as_the_storys_service_principal(self):
        code, ran, logs = self.archive(ArchiveSql())
        self.assertEqual(code, 0)
        (command, kwargs), = ran
        self.assertEqual(command, ["python3", str(seed.ROOT / "scripts/local_compose.py"), "run", "audit-archive", "export",
                                   "--tenant", "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d", "--principal", "018f6b2a-7c3e-7a11-9b4d-00000000d0a9", "--environment", "local"])
        self.assertEqual((kwargs["capture_output"], kwargs["text"]), (True, True))
        self.assertNotIn("env", kwargs)
        self.assertEqual(logs, ["audit archive: 2 segments, 668 audit events, written once to the demo bucket and indexed (segments 0 to 1; the last object is "
                                "tenants/018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d/audit-archive/2026/10/000000000001-00000000000000000509.json)"])

    def test_a_tenant_with_segments_is_not_archived_again_unless_forced(self):
        code, ran, logs = self.archive(ArchiveSql(2, 668))
        self.assertEqual((code, ran), (0, []), "a second up.sh archives nothing")
        self.assertEqual(logs, ["audit archive: 2 segments hold 668 audit events already; nothing was archived "
                                "(`seed.py archive --force` archives what was recorded since)"])
        code, ran, logs = self.archive(ArchiveSql(2, 668), force=True)
        self.assertEqual((code, len(ran)), (0, 1))
        code, ran, logs = self.archive(ArchiveSql(2, 668), force=True, done=(0, json.dumps({"Segments": None, "Events": 0}), ""))
        self.assertEqual((code, logs), (0, ["audit archive: nothing new to archive"]))

    def test_a_job_that_fails_or_says_nothing_readable_is_exit_1_with_one_line(self):
        code, _, logs = self.archive(ArchiveSql(), done=(1, "", " Container x Creating\naudit-archive: export: unavailable\n"))
        self.assertEqual((code, logs), (1, ["audit archive: the job failed (exit 1): audit-archive: export: unavailable"]))
        code, _, logs = self.archive(ArchiveSql(), done=(0, "not json", ""))
        self.assertEqual((code, logs), (1, ["audit archive: the job ended without a readable summary"]))
        code, _, logs = self.archive(ArchiveSql(), raises=FileNotFoundError("python3"))
        self.assertEqual((code, logs), (1, ["audit archive: the job could not be started (FileNotFoundError)"]))
        # a line that carries a database URL is masked like every message of the seeder
        code, _, logs = self.archive(ArchiveSql(), done=(1, "", "dial postgres://tenancy_app:hunter2@postgres:5432/local_preview failed\n"))
        self.assertNotIn("hunter2", logs[0])

    def test_the_story_names_a_service_principal_that_is_no_person(self):
        story = seed.load_story()
        archive = story["audit_archive"]
        self.assertEqual((archive["tenant"], archive["environment"]), ("acme", "local"))
        self.assertNotIn(archive["principal"], {u["principal"] for u in story["users"]} | {story["northwind"]["user"]["principal"]})

        def problems(**change):
            bad = copy.deepcopy(story)
            bad["audit_archive"].update(change)
            return "\n".join(seed.validate_story(bad))
        self.assertIn("archives the acme tenant in environment local", problems(environment="staging"))
        self.assertIn("archives the acme tenant in environment local", problems(tenant="northwind"))
        self.assertIn("not a canonical UUIDv7", problems(principal="archiver"))
        self.assertIn("a service principal of its own", problems(principal=story["users"][5]["principal"]))
        # the job and its flags are the ones the binary reads, and the service is the one compose defines
        tool = (REPO / "cmd/audit-archive/main.go").read_text(encoding="utf-8")
        for flag in ('fs.String("tenant"', 'fs.String("principal"', 'fs.String("environment"', 'case "export":'):
            self.assertIn(flag, tool)
        self.assertEqual(list(seed.ARCHIVE_COMMAND[2:]), ["run", "audit-archive", "export"])
        self.assertIn("\n  audit-archive:\n", (REPO / "deploy/local/docker-compose.yml").read_text(encoding="utf-8"))
        self.assertIn('"EventCount"', json.dumps(self.SUMMARY))
        record = (REPO / "internal/shared/audit/archive/export.go").read_text(encoding="utf-8")
        for field in ("Index           int64", "ObjectKey       string", "EventCount      int"):
            self.assertIn(field, record, "the summary's field names are the Go struct's (it has no json tags)")


class StoryGovernanceTests(unittest.TestCase):
    def setUp(self):
        self.story = seed.load_story()

    def test_agent_runs_are_one_platform_run_and_no_break_glass(self):
        # no run-start refusal (the qualification gate left with the data plane) and no break-glass run.
        runs = self.story["agent_runs"]
        self.assertEqual([r["expect"] for r in runs], [201] * len(runs))
        self.assertFalse([r for r in runs if "break_glass" in r])
        [platform] = [r for r in runs if not r.get("attached")]
        self.assertEqual((platform["key"], platform["agent"], platform["agent_version"], platform["purpose"]),
                         ("bot_v1_demo", "code_review_bot", 1, "pr.review"))
        for change in ({"break_glass": {"auditor": "jordan", "days": 2, "reason": "x"}}, {"expect": 412}):
            bad = copy.deepcopy(self.story)
            bad["agent_runs"][0].update(change)
            self.assertIn("agent run bot_v1_demo: every story run starts (201) through POST /v1/agents/{id}/runs, never a break-glass run",
                          seed.validate_story(bad))

    def test_attached_runs_give_the_run_list_a_running_a_failed_and_a_cancelled_run(self):
        # the platform's runtime ends every run it drives as succeeded; only an attached run can stay running or end otherwise
        attached = [r for r in self.story["agent_runs"] if r.get("attached")]
        self.assertEqual(sorted(r.get("end", "running") for r in attached), ["cancelled", "failed", "running", "running"])
        for r in attached:
            self.assertEqual((r["agent"], r["agent_version"], r["actor"], r["expect"]), ("code_review_bot", 1, "taylor", 201),
                             "started by the agent's owner")
            self.assertNotIn("break_glass", r)
        self.assertEqual([r["key"] for r in self.story["agent_runs"]][-1], attached[-1]["key"])
        self.assertNotIn("end", attached[-1], "the newest run is the one still running, so it heads the run list")
        bad = copy.deepcopy(self.story)
        next(r for r in bad["agent_runs"] if r.get("end") == "failed")["end"] = "succeeded"
        self.assertIn("only an attached run that starts (201) is ended by the seed, as failed or cancelled", "\n".join(seed.validate_story(bad)))
        bad = copy.deepcopy(self.story)
        bad["agent_runs"] = [r for r in bad["agent_runs"] if not (r.get("attached") and "end" not in r)]
        self.assertIn("one left running", "\n".join(seed.validate_story(bad)))

    def test_risk_context_has_one_of_each_state_and_the_proposer_never_decides(self):
        rc = self.story["risk_context"]
        self.assertEqual(sorted(r["state"] for r in rc), ["approved"] * 10 + ["pending", "rejected"])
        # Code Review Bot's trust score is proposed twice, in this order (the later approval is the value in force)
        self.assertEqual([(r["key"], r["value"]) for r in rc if r["kind"] == "trust" and r["agent"] == "code_review_bot"],
                         [("trust_code_review_bot", 72), ("trust_code_review_bot_raised", 86)])
        # every classified tool but the one whose proposal is left pending has an approved blast radius, so a look-up shows a value
        approved = {r["tool"] for r in rc if r["kind"] == "blast" and r["state"] == "approved"}
        pending = {r["tool"] for r in rc if r["kind"] == "blast" and r["state"] == "pending"}
        self.assertEqual(approved | pending, {t["name"] for t in self.story["tools"]} - {"crm.contacts.search"})
        self.assertEqual((pending, approved & pending), ({"crm.export"}, set()))
        self.assertEqual({r["kind"] for r in rc}, {"trust", "blast"})
        for r in rc:
            if r["state"] == "pending":
                self.assertNotIn("decider", r)
            else:
                self.assertNotEqual(r["decider"], r["proposer"], "the product refuses a self-approval")
        tools = {t["name"] for t in self.story["tools"]}
        for r in rc:
            if r["kind"] == "blast":
                self.assertIn(r["tool"], tools)
        self.assertEqual({r["tool"] for r in rc if r["state"] == "pending"}, {"crm.export"})

    def test_local_gateway_demo_scores_land_where_the_demo_needs_them(self):
        """The risk formula (internal/modules/governance/risk/score.go) over the story's local risk context: kb.search below
        the 40 step-up line (allowed) and billing.lookup inside 70 to 89 (hitl_required), with one grantor in the chain."""
        base = {"low": 1, "medium": 3, "high": 5}
        trust = next(r["value"] for r in self.story["risk_context"] if r["kind"] == "trust" and r["agent"] == "support_copilot" and r["state"] == "approved")
        blast = {r["tool"]: r["value"] for r in self.story["risk_context"] if r["kind"] == "blast" and r["state"] == "approved"}
        tools = {t["name"]: t for t in self.story["tools"]}

        def score(name):
            t = tools[name]
            return base[t["base_risk"]] * 12 + 0 + blast[name] * 8 + (0 if t["reversibility"] == "reversible" else 25) + (100 - trust) * 20 // 100 + 2 * 8
        self.assertEqual((score("kb.search"), score("billing.lookup")), (39, 79))
        # the coding agent's exec action scores like kb.search (allowed); its shell action is high risk (policy_risk_high)
        self.assertEqual(score("coding.exec"), 39)
        self.assertGreaterEqual(score("coding.shell"), 90)
        self.assertLess(score("kb.search"), 40)
        self.assertTrue(70 <= score("billing.lookup") <= 89)
        # the previews in the story show the same inputs
        previews = {p["key"]: p for p in self.story["risk_previews"] if p.get("key")}
        for key, name in (("kb.search.local", "kb.search"), ("billing.lookup.local", "billing.lookup")):
            self.assertEqual((previews[key]["blast_radius"], previews[key]["trust_score"], previews[key]["chain_depth"], previews[key]["environment"]),
                             (blast[name], trust, 2, "local"))
        # the rejected and pending proposals stay as history, and the engaged purpose kill is untouched
        self.assertEqual({r["key"] for r in self.story["risk_context"] if r["state"] in ("rejected", "pending")}, {"blast_billing_lookup", "blast_crm_export"})
        self.assertEqual([(k["scope_id"], k.get("reenable", False)) for k in self.story["kills"]], [("support.agent", True), ("billing.agent", False)])

    def test_local_delegation_covers_local_and_the_staging_one_stays(self):
        grants = {d["key"]: d for d in self.story["delegations"] if d["agent"] == "support_copilot"}
        self.assertEqual(grants["support_copilot"]["environments"], ["staging"])
        self.assertEqual(grants["support_copilot_local"]["environments"], ["local"])
        self.assertEqual(sorted(grants["support_copilot_local"]["capabilities"]), ["billing.lookup", "kb.search"])
        self.assertEqual(grants["support_copilot_local"]["grantor"], "olivia")
        self.assertNotIn("revoke", grants["support_copilot_local"])

    def test_mcp_server_and_tool_values(self):
        servers = {m["name"]: m for m in self.story["mcp_servers"]}
        for t in self.story["tools"]:
            if t.get("mcp_server_ref"):
                self.assertIn(t["name"], servers[t["mcp_server_ref"]]["declared_tools"])
        self.assertEqual({t["base_risk"] for t in self.story["tools"]}, {"low", "medium", "high"})
        self.assertEqual({t["reversibility"] for t in self.story["tools"]}, {"reversible", "compensable", "irreversible"})
        self.assertEqual({p["tool"] for p in self.story["risk_previews"]}, {t["name"] for t in self.story["tools"]})
        unique_keys = [p.get("key", p["tool"]) for p in self.story["risk_previews"]]
        self.assertEqual(len(unique_keys), len(set(unique_keys)), "a preview's ledger key is its key, else its tool")

    def test_revoked_delegation_peer_call_and_second_listing(self):
        self.assertEqual([d["key"] for d in self.story["delegations"] if d.get("revoke")], ["legacy_kb"])
        self.assertEqual([p["key"] for p in self.story["peer_calls"] if p.get("revoke")], ["review_posts_revoked"])
        self.assertEqual([(m["agent"], m["agent_version"], "sbom" in m) for m in self.story["marketplace"]],
                         [("code_review_bot", 1, False), ("support_copilot", 1, False), ("code_review_bot", 1, True)])
        self.assertEqual(sorted(a["state"] for a in self.story["approvals"] if a["key"] == "refund_approved"), ["approved"])
        approved = next(a for a in self.story["approvals"] if a["state"] == "approved")
        self.assertNotEqual(approved["decider"], approved["requester"])

    def test_the_signed_listing_is_what_the_marketplace_and_the_signer_accept(self):
        """the story's one approved listing, against the product's own rules (read from source, so a pin that moves
        fails here and not at the first clean start)."""
        signed = [m for m in self.story["marketplace"] if "sbom" in m]
        self.assertEqual([(m["key"], m["actor"], m["approver"], m["signing_key_id"]) for m in signed],
                         [("code_review_bot_v1_signed", "taylor", "olivia", "local-marketplace-1")])
        m = signed[0]
        users = {u["key"]: u["role"] for u in self.story["users"]}
        self.assertEqual((users[m["actor"]], users[m["approver"]]), ("agent-owner", "operator"), "both hold agent.manage; two people")
        # the version listed is the same the unsigned first submission names
        first = next(x for x in self.story["marketplace"] if x["key"] == "code_review_bot_v1")
        self.assertEqual((m["agent"], m["agent_version"]), (first["agent"], first["agent_version"]))
        model = (REPO / "internal/modules/governance/marketplace/model.go").read_text(encoding="utf-8")
        syft = re.search(r'SyftVersion\s+= "([0-9.]+)"', model).group(1)
        self.assertEqual(seed.SBOM_SYFT_CREATOR, "Tool: syft-" + syft)
        self.assertEqual(seed.SBOM_MAX_BYTES, 512 << 10)
        self.assertIn("MaxSBOMBytes  = 512 << 10", model)
        doc = m["sbom"]
        self.assertEqual((doc["spdxVersion"], doc["dataLicense"], doc["SPDXID"]), ("SPDX-2.3", "CC0-1.0", "SPDXRef-DOCUMENT"))
        self.assertEqual([c for c in doc["creationInfo"]["creators"] if c.startswith("Tool: ")], [seed.SBOM_SYFT_CREATOR])
        self.assertIn("DEMO ONLY", doc["comment"])
        self.assertIn("not produced by a Syft scan", doc["comment"])
        self.assertIn("DEMO ONLY", m["note"])
        ids = [p["SPDXID"] for p in doc["packages"]]
        self.assertEqual(len(ids), len(set(ids)))
        for rel in doc["relationships"]:
            self.assertIn(rel["spdxElementId"], ids + ["SPDXRef-DOCUMENT"])
            self.assertIn(rel["relatedSpdxElement"], ids)
        raw = seed.listing_sbom(m)
        self.assertEqual(raw, seed.listing_sbom(copy.deepcopy(m)), "the same bytes on every pass: the server's digest of them does not move")
        self.assertEqual(json.loads(raw), doc)
        self.assertNotIn(b" ", raw.split(b'"comment"')[0][:40])
        # the helper signs exactly the statement type the marketplace builds, and the key id has the product's grammar
        helper = (REPO / "scripts/local/demokeys/main.go").read_text(encoding="utf-8")
        statement_type = re.search(r'StatementType = "([^"]+)"', model).group(1)
        self.assertIn(f'statementType = "{statement_type}"', helper)
        self.assertIn('keyIDPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)', model)
        self.assertIsNotNone(seed.LISTING_KEY_ID.fullmatch(m["signing_key_id"]))
        self.assertEqual(list(seed.LISTING_SIGNER), ["go", "run", "./scripts/local/demokeys", "sign-listing", "--dir"])
        self.assertIn('signCommand = "sign-listing"', helper)

    def test_validate_story_refuses_a_listing_that_could_not_be_approved(self):
        def problems(change):
            bad = copy.deepcopy(self.story)
            change(next(m for m in bad["marketplace"] if "sbom" in m))
            return "\n".join(seed.validate_story(bad))
        self.assertEqual(seed.validate_story(self.story), [])
        self.assertIn("sbom, approver and signing_key_id go together", problems(lambda m: m.pop("sbom")))
        self.assertIn("sbom, approver and signing_key_id go together", problems(lambda m: m.pop("approver")))
        self.assertIn("the approver must be a second person", problems(lambda m: m.update(approver="taylor")))
        self.assertIn("approver sam needs agent.manage", problems(lambda m: m.update(approver="sam")))
        self.assertIn("signing_key_id must match", problems(lambda m: m.update(signing_key_id="Local Key")))
        self.assertIn("exactly the creator 'Tool: syft-1.52.0'", problems(lambda m: m["sbom"]["creationInfo"].update(creators=["Tool: syft-1.51.0"])))
        self.assertIn("exactly the creator", problems(lambda m: m["sbom"]["creationInfo"]["creators"].append("Tool: syft-1.52.0")))
        self.assertIn("must be SPDX 2.3 JSON", problems(lambda m: m["sbom"].update(packages=[])))
        self.assertIn("must be SPDX 2.3 JSON", problems(lambda m: m["sbom"].update(spdxVersion="SPDX-2.2")))
        self.assertIn("must say DEMO ONLY", problems(lambda m: m["sbom"].update(comment="An SBOM.")))
        self.assertIn("JSON of at most 524288 bytes", problems(lambda m: m["sbom"].update(comment="DEMO ONLY " + "x" * (512 << 10))))
        self.assertIn("JSON of at most 524288 bytes", problems(lambda m: m["sbom"].update(annotations={1, 2})))

    def test_two_kills_one_past_and_one_engaged(self):
        kills = self.story["kills"]
        self.assertEqual([(k["scope"], bool(k.get("reenable")), bool(k.get("acknowledge"))) for k in kills], [("purpose", True, True), ("purpose", False, False)])
        self.assertEqual(len({k["scope_id"] for k in kills}), 2)

    def test_validate_story_catches_a_missing_change_kind_and_a_bad_version(self):
        bad = copy.deepcopy(self.story)
        bad["change_requests"] = [c for c in bad["change_requests"] if c["kind"] != "kill_recovery"]
        bad["agent_runs"][0]["agent_version"] = 9
        problems = "\n".join(seed.validate_story(bad))
        self.assertIn("change request kinds", problems)
        self.assertIn("code_review_bot has no version 9", problems)


class StoryD5Tests(unittest.TestCase):
    def setUp(self):
        self.story = seed.load_story()

    def test_every_change_request_pair_is_in_the_sod_matrix(self):
        # internal/modules/governance/sod/matrix.go: makers and checkers per kind, for the six kinds the demo seeds.
        matrix = {"policy_change": ({"admin", "operator"}, {"change-approver"}), "entitlement_prod": ({"admin"}, {"change-approver"}),
                  "kill_recovery": ({"operator"}, {"change-approver"}), "audit_admin": ({"admin"}, {"change-approver"}),
                  "trusted_issuer": ({"admin"}, {"change-approver"}),
                  "tool_classification": ({"admin", "operator"}, {"change-approver"})}  # rbac.matrix.v2
        users = {u["key"]: u["role"] for u in self.story["users"]}
        states, kinds = set(), set()
        for c in self.story["change_requests"]:
            makers, checkers = matrix[c["kind"]]
            self.assertIn(users[c["maker"]], makers, c["key"])
            self.assertIn(users[c["checker"]], checkers, c["key"])
            self.assertNotEqual(c["maker"], c["checker"], c["key"])
            states.add(c["state"])
            kinds.add(c["kind"])
        self.assertEqual(states, {"pending", "approved", "rejected"})
        self.assertEqual(kinds, set(matrix), "at least one change request of every kind the demo seeds")
        self.assertEqual(set(seed.CHANGE_KINDS), set(matrix))
        bad = copy.deepcopy(self.story)
        bad["change_requests"].append({"key": "bg", "maker": "olivia", "checker": "jordan", "state": "pending", "kind": "break_glass", "payload": {}})
        self.assertIn("change request kinds ['audit_admin', 'break_glass', 'entitlement_prod', 'kill_recovery', 'policy_change', 'tool_classification', 'trusted_issuer'] != "
                      "['audit_admin', 'entitlement_prod', 'kill_recovery', 'policy_change', 'tool_classification', 'trusted_issuer']", seed.validate_story(bad))

    def test_a_change_request_checked_by_the_auditor_is_refused(self):
        # only the change approver decides a change request; the auditor's decision is 403 conflicting_roles.
        bad = copy.deepcopy(self.story)
        bad["change_requests"][0]["checker"] = "jordan"
        self.assertIn(f"change request {bad['change_requests'][0]['key']}: the checker must be a change approver of the story",
                      seed.validate_story(bad))
        self.assertEqual(seed.validate_story(self.story), [])

    def test_the_wire_approval_needs_a_second_approver(self):
        a = next(x for x in self.story["approvals"] if x["key"] == "wire_coapprove")
        users = {u["key"]: u for u in self.story["users"]}
        self.assertEqual(a["state"], "pending")
        self.assertEqual(a["co_approvers"], ["avery", "olivia"])
        self.assertNotIn(users[a["requester"]]["key"], a["co_approvers"])
        agent_owner = next(x for x in self.story["agents"] if x["key"] == "code_review_bot")["sponsor"]
        self.assertNotIn(agent_owner, a["co_approvers"], "the agent owner never counts")

    def test_delegated_capabilities_are_the_registered_tools(self):
        tools = {t["name"] for t in self.story["tools"]}
        self.assertEqual(len(tools), 9)
        self.assertNotIn("crm.contacts.search", {c for d in self.story["delegations"] for c in d["capabilities"]}, "still held for its classification")
        for d in self.story["delegations"]:
            self.assertTrue(set(d["capabilities"]) <= tools)
            # rbac.matrix.v2: the grantor is the caller and must hold delegation.grant (admin or operator);
            # the sponsor stays the agent's owner.
            roles = {u["key"]: u["role"] for u in self.story["users"]}
            self.assertIn(roles[d["grantor"]], ("admin", "operator"))
            self.assertEqual(roles[d["sponsor"]], "agent-owner")
        for p in self.story["peer_calls"]:
            delegated = next(d for d in self.story["delegations"] if d["agent"] == p["caller"])
            self.assertIn(p["capability"], delegated["capabilities"])
            self.assertLessEqual(p["hours"], 23, "the API refuses a hop over 24 h and the seeder's clock runs ahead of the server's")

    def test_northwind_user_has_a_button_only_with_the_minted_id(self):
        nw = self.story["northwind"]["user"]
        self.assertNotIn(nw["principal"], [b["username"] for b in seed.login_buttons(self.story)], "no id, no button")
        minted = "018f6b2a-7c3e-7a11-8b4d-0000000000e2"
        self.assertEqual([b["username"] for b in seed.login_buttons(self.story, minted)][-1], nw["principal"])
        self.assertIn("sign-in button generated after seeding", nw["title"])
        self.assertEqual(seed.validate_story(self.story), [])
        bad = copy.deepcopy(self.story)
        bad["northwind"]["user"]["principal"] = bad["users"][0]["principal"]
        self.assertIn("duplicate principal", "\n".join(seed.validate_story(bad)))

    def test_one_grant_is_backdated_for_the_advisor_and_says_demo_only(self):
        backdated = [d for d in self.story["delegations"] if "granted_days_ago" in d]
        self.assertEqual([d["key"] for d in backdated], ["support_copilot_refund_pilot"], "one grant, no more")
        d = backdated[0]
        self.assertTrue(d["note"].startswith("DEMO ONLY, written by SQL."))
        self.assertEqual((d["agent"], d["capabilities"], d["environments"], d["grantor"], d["sponsor"]),
                         ("support_copilot", ["payments.refund.execute"], ["staging"], "olivia", "taylor"))
        self.assertTrue(seed.BACKDATED_GRANT_DAYS[0] <= d["granted_days_ago"] <= seed.BACKDATED_GRANT_DAYS[1])
        self.assertGreater(seed.BACKDATED_GRANT_DAYS[0], 7, "older than the Policy Advisor's default window")
        # "Unused" must stay true: the tool is not registered for the local gateway, so no local call of it can be allowed,
        # and no other grant gives the agent the capability (the advisor names the oldest grant of a capability).
        tool = next(t for t in self.story["tools"] if t["name"] == "payments.refund.execute")
        self.assertNotIn("local", tool["environments"])
        others = [x for x in self.story["delegations"] if x["agent"] == d["agent"] and x is not d]
        self.assertFalse([x["key"] for x in others if set(x["capabilities"]) & set(d["capabilities"])])
        fallback = next(v for k, v in seed.FALLBACKS.items() if k.startswith("delegations"))
        self.assertTrue(fallback.startswith("DEMO ONLY."))
        self.assertIn("It is an INSERT: no row is updated", fallback)

    def test_a_backdated_grant_is_validated(self):
        def problems(**change):
            bad = copy.deepcopy(self.story)
            next(d for d in bad["delegations"] if "granted_days_ago" in d).update(change)
            return "\n".join(seed.validate_story(bad))
        self.assertEqual(seed.validate_story(self.story), [])
        for ago in (7, 0, -1, 181, 2.5, True, "30"):
            self.assertIn("granted_days_ago must be a whole number from 8 to 180", problems(granted_days_ago=ago), ago)
        self.assertIn("has expired", problems(granted_days_ago=30, days=30))
        self.assertIn("is not revoked by the seed", problems(revoke=True))
        self.assertIn("must say DEMO ONLY", problems(note="a grant from a pilot"))

    def test_event_subscriptions_and_connectors_are_validated(self):
        def problems(edit):
            bad = copy.deepcopy(self.story)
            edit(bad)
            return "\n".join(seed.validate_story(bad))
        sub = lambda b: b["event_subscriptions"][0]  # noqa: E731
        for edit, words in (
                (lambda b: sub(b).update(actor="olivia"), "an admin of the story creates it"),
                (lambda b: b["connectors"][0].update(actor="olivia"), "an admin of the story creates it"),
                (lambda b: sub(b).update(note="three deliveries"), "must say Demo only in its note"),
                (lambda b: sub(b)["deliveries"].reverse(), "delivery ids must rise in story order"),
                (lambda b: sub(b)["deliveries"][0].update(event_type="agp.kill.none"), "is not one of the subscription's event types"),
                (lambda b: sub(b)["deliveries"][2].update(reason=""), "a state, status and reason the publisher never records"),
                (lambda b: sub(b)["deliveries"][0].update(last_status=500), "a state, status and reason the publisher never records"),
                (lambda b: next(t for t in b["tools"] if "mcp_definition" in t).pop("mcp_server_ref"), "a pinned definition needs mcp_server_ref")):
            with self.subTest(words=words):
                self.assertIn(words, problems(edit))

    def test_story_version_moves_so_a_seeded_stack_reseeds(self):
        self.assertEqual(self.story["version"], "demo-seed.v11")


# what the data plane served, which left agent-guard. The seed calls none of these routes, and the presenter's
# guide names none of them nor the data plane's pages.
DATA_PLANE_ROUTES = ("/v1/datasets", "/v1/rubrics", "/v1/queues", "/v1/benchmarks", "/v1/evaluation-runs", "/v1/qualification", "/v1/intake",
                     "/v1/onboarding", "/v1/workforce", "/v1/campaign", "/v1/model-endpoints", "/v1/partners", "/v1/support-link",
                     "/v1/gold-cases", "/v1/budgets")
DATA_PLANE_PAGES = ("/datasets", "/queues", "/review", "/eval", "/campaigns", "/models", "/onboarding/", "/partners/",
                    "/governance/qualifications", "/governance/notifications")


class FullApi(PolicyApi, GovApi):
    """Every route a whole pass calls, from the fakes above (Policy Studio, runs and risk context, the persona flows) plus
    tenants, agents and their versions, hybrid data planes and approvals. A data-plane route is answered (an empty list)
    so that the guard below, not an unknown-route error, is what reports it."""

    def __init__(self):
        super().__init__(publish_after=1)
        self.sql, self.made_tenants, self.agent_rows, self.agent_versions, self.planes = None, {}, {}, {}, {}

    def route(self, who, method, path, body, key):
        tail = path.split("/")
        if path.startswith(DATA_PLANE_ROUTES):
            return 200, {"items": []}
        if (method, path) == ("POST", "/api/v1/tenants"):
            out = {"id": self._id(), "slug": body["slug"]}
            self.made_tenants[out["id"]] = out
            return 201, out
        if (method, path) == ("GET", "/v1/agents"):
            return 200, {"items": list(self.agent_rows.values())}
        if (method, path) == ("POST", "/v1/agents"):
            out = {"id": self._id(), "name": body["name"]}
            self.agent_rows[out["id"]] = out
            return 201, out
        if tail[1:3] == ["v1", "agents"] and tail[4:] == ["versions"]:
            versions = self.agent_versions.setdefault(tail[3], [])
            if method == "GET":
                return 200, {"items": list(versions)}
            out = {"id": self._id(), "ordinal": len(versions) + 1}
            versions.append(out)
            return 201, out
        if (method, path) == ("GET", "/v1/hybrid/dataplanes"):
            return 200, {"items": list(self.planes.values())}
        if (method, path) == ("POST", "/v1/hybrid/dataplanes"):
            self.planes[body["dataplane_id"]] = dict(body, state="active")
            return 201, dict(self.planes[body["dataplane_id"]])
        if tail[1:4] == ["v1", "hybrid", "dataplanes"] and tail[-1] == "retire":
            self.planes[tail[4]]["state"] = "retired"
            return 200, dict(self.planes[tail[4]])
        if (method, path) == ("POST", "/v1/approvals"):
            out = {"id": self._id(), "state": "pending"}
            self.sql.approvals.update({out["id"], key})
            return 201, out
        if tail[1:3] == ["v1", "approvals"] and tail[-1] in ("deny", "approve", "co-approve"):
            return 200, {"id": tail[3], "state": {"deny": "denied", "approve": "approved", "co-approve": "pending"}[tail[-1]]}
        return super().route(who, method, path, body, key)


class FullSql(FakePsql):
    """psql for a whole pass: the principal and approval lookups of FakePsql and the one backdated grant of GrantSql."""

    def __init__(self, api):
        super().__init__()
        self.grant, self.deliveries = GrantSql(api), DeliverySql(api)

    def run(self, sql):
        if sql.startswith("INSERT INTO delegations"):
            self.queries.append(sql)
            return self.grant.run(sql)
        if "event_deliveries" in sql:
            return self.deliveries.run(sql)
        return super().run(sql)


class GovernanceStoryGuardTests(unittest.TestCase):
    """the demo is the governance story. A whole pass over fakes of every route it calls makes no data-plane request,
    starts no break-glass run and files no change request outside the six kinds."""

    def whole_pass(self):
        api = FullApi()
        sql = api.sql = FullSql(api)
        s = seed.Seeder(seed.load_story(), api, FakeS3(), seed.MemoryLedger(), sql, log=lambda *_: None, sleep=lambda _: None,
                        sign_listing=fake_signature)
        s.apply()
        return api, s

    def test_a_whole_pass_makes_no_data_plane_request(self):
        api, s = self.whole_pass()
        self.assertEqual(s.left_out, [], "every flow of the governance story ran")
        paths = [c[2].split("?")[0] for c in api.calls]
        for prefix in ("/api/v1/tenants", "/v1/agents", "/v1/hybrid/dataplanes", "/v1/kill", "/v1/approvals", "/v1/tools", "/v1/mcp-servers",
                       "/v1/risk/", "/v1/change-requests", "/v1/policy/", "/v1/delegations", "/v1/a2a/peer-calls", "/v1/marketplace/listings",
                       "/v1/event-subscriptions", "/v1/shadow/connector-configs"):
            self.assertTrue(any(p.startswith(prefix) for p in paths), f"the pass reached {prefix}")
        self.assertEqual([p for p in paths if p.startswith(DATA_PLANE_ROUTES)], [], "no data-plane route")
        self.assertEqual([p for p in paths if p.endswith("/runs/break-glass")], [], "no break-glass run")
        kinds = [c[3]["kind"] for c in api.calls if (c[1], c[2]) == ("POST", "/v1/change-requests")]
        self.assertEqual(set(kinds), {"policy_change", "entitlement_prod", "kill_recovery", "audit_admin", "tool_classification", "trusted_issuer"})
        self.assertEqual(len(api.policy_versions), 1, "the Policy Studio published its version")
        self.assertEqual(len([c for c in api.calls if (c[1], c[2]) == ("POST", "/v1/approvals")]), len(s.story["approvals"]))


class UpShTests(unittest.TestCase):
    def run_up(self, *args, env=None):
        return subprocess.run([BASH, str(UP), *args], capture_output=True, text=True, timeout=60, env=env)

    def no_docker_env(self):
        """PATH holding only the basic tools up.sh --status needs, and no docker."""
        bin_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, bin_dir)
        for tool in ("python3", "sed", "grep", "dirname", "cat", "git", "printf"):
            found = shutil.which(tool)
            if found:
                os.symlink(found, os.path.join(bin_dir, tool))
        return {"PATH": bin_dir, "HOME": os.environ.get("HOME", "/tmp"), "PYTHONDONTWRITEBYTECODE": "1"}

    def test_syntax(self):
        self.assertEqual(subprocess.run([BASH, "-n", str(UP)]).returncode, 0)

    def test_start_without_go_and_without_env_file_names_the_requirement(self):
        env = self.no_docker_env()
        env["DEMO_ENV_FILE"] = os.path.join(tempfile.gettempdir(), "no-such-env-file.sh")
        out = self.run_up(env=env)
        self.assertEqual(out.returncode, 1, out.stderr)
        self.assertIn("Go is required", out.stderr)
        self.assertIn("provision_toolchain.sh --only go", out.stderr)
        self.assertNotIn("Docker is not reachable", out.stderr)

    def test_start_without_go_sources_the_env_file(self):
        env = self.no_docker_env()
        go_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, go_dir)
        fake_go = os.path.join(go_dir, "go")
        with open(fake_go, "w") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        os.chmod(fake_go, 0o755)
        env_file = os.path.join(go_dir, "env.sh")
        with open(env_file, "w") as fh:
            fh.write(f'export PATH="{go_dir}:$PATH"\n')
        env["DEMO_ENV_FILE"] = env_file
        out = self.run_up(env=env)
        self.assertEqual(out.returncode, 1, out.stderr)
        self.assertIn(f"sourcing {env_file}", out.stdout)
        self.assertNotIn("Go is required", out.stderr)
        self.assertIn("Docker is not reachable", out.stderr)

    def test_ui_as_lists_every_story_person_including_the_change_approver(self):
        # --ui-as takes every user key of the story; both lists in up.sh (the missing-key and the unknown-user message) name Morgan.
        out = self.run_up("--ui-as")
        self.assertNotEqual(out.returncode, 0)
        keys = [u["key"] for u in seed.load_story()["users"]]
        self.assertIn("morgan", keys)
        self.assertIn("(" + ", ".join(keys) + ")", out.stderr)
        self.assertEqual(UP.read_text(encoding="utf-8").count("(" + ", ".join(keys) + ")"), 2)

    def test_help(self):
        out = self.run_up("--help")
        self.assertEqual(out.returncode, 0)
        for flag in ("--seed", "--no-seed", "--clean --yes", "--down", "--status", "--ui-as", "DEMO_PUBLIC_URL", "DEMO_OIDC_PUBLIC_URL"):
            self.assertIn(flag, out.stdout)

    def test_status_without_docker(self):
        out = self.run_up("--status", env=self.no_docker_env())
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("http://localhost:3000", out.stdout)
        self.assertIn("Sam Okafor", out.stdout)
        self.assertIn("Noah Lindqvist", out.stdout)
        self.assertIn("(Northwind Labs; button added once the demo is seeded)", out.stdout)
        self.assertNotIn("Riley Quinn", out.stdout)
        self.assertIn("unknown (the stack is not running)", out.stdout)
        self.assertIn("Log in as", out.stdout)
        self.assertNotIn("as security lead", out.stdout)

    def test_status_with_public_hostnames(self):
        env = self.no_docker_env()
        env.update(DEMO_PUBLIC_URL="https://demo.example.com", DEMO_OIDC_PUBLIC_URL="https://oidc.demo.example.com")
        out = self.run_up("--status", env=env)
        self.assertEqual(out.returncode, 0, out.stderr)
        lines = out.stdout.splitlines()
        self.assertTrue(any(l.startswith("  UI, public hostname (environment; Sign in here)") and l.endswith(" https://demo.example.com") for l in lines), lines)
        self.assertTrue(any(l.startswith("  OIDC mock issuer") and l.endswith(" https://oidc.demo.example.com/local") for l in lines), lines)
        self.assertTrue(any(l.startswith("  UI on this machine") and l.endswith(" http://localhost:3000") for l in lines), lines)
        self.assertIn("http://127.0.0.1:18080", out.stdout)
        default = self.run_up("--status", env=self.no_docker_env())
        self.assertNotIn("public hostname", default.stdout)
        self.assertTrue(any(l.startswith("  OIDC mock issuer") and l.endswith(" http://oidc.localhost:18090/local") for l in default.stdout.splitlines()))
        env["DEMO_PUBLIC_URL"] = "http://demo.example.com"
        bad = self.run_up("--status", env=env)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("DEMO_PUBLIC_URL must use https", bad.stderr)

    def test_traffic_for_the_advisor_follows_the_agent_and_never_fails_the_start(self):
        text = UP.read_text(encoding="utf-8")
        arms = re.findall(r"    start_stack\n    run_seed\n    northwind_login\n    start_agent\n    seed_traffic\n    archive_audit\n    print_status;;", text)
        self.assertEqual(len(arms), 2, "after the seed and the agent, in both start modes (start and clean)")
        body = text[text.index("seed_traffic() {"):text.index("# DEMO_PUBLIC_URL and DEMO_OIDC_PUBLIC_URL as scripts/local_compose.py")]
        self.assertIn('if [[ $seed_mode == none ]]; then', body)
        self.assertIn('"${toolcall[@]}" traffic ||', body, "a traffic problem is a warning: the stack is up")
        self.assertIn("printf 'demo: warning: the Policy Advisor traffic is incomplete", body)
        self.assertNotIn("die ", body)
        self.assertNotIn("INSERT", text, "up.sh writes no decision row: every decision comes from a call through the gateway")
        out = self.run_up("--help")
        self.assertIn("Policy Advisor", out.stdout)

    def test_the_audit_archive_follows_the_traffic_once_and_never_fails_the_start(self):
        # after the demo's calls are made (their audit rows are what is archived), in both start modes
        text = UP.read_text(encoding="utf-8")
        self.assertEqual(text.count("    run_seed\n    northwind_login\n    start_agent\n    seed_traffic\n    archive_audit\n    print_status;;"), 2)
        body = text[text.index("archive_audit() {"):text.index("# DEMO_PUBLIC_URL and DEMO_OIDC_PUBLIC_URL as scripts/local_compose.py")]
        self.assertIn('if [[ $seed_mode == none ]]; then', body)
        self.assertIn('"${seed[@]}" archive ||', body, "a failed archive is a warning: the stack is up")
        self.assertIn("printf 'demo: warning: the audit archive was not made", body)
        self.assertNotIn("die ", body)
        self.assertNotIn("--force", body, "up.sh archives once: a second start archives nothing")
        self.assertNotIn("--tenant", text, "the job's arguments come from the story, through seed.py")
        self.assertIn("archive the audit log once", self.run_up("--help").stdout)
        self.assertIn("DEMO_OIDC_PUBLIC_URL, from", self.run_up("--help").stdout)
        self.assertIn("set the browser-facing UI origin and OIDC mock origin", self.run_up("--help").stdout, "the help still ends where the header does")

    def test_northwind_login_page_restarts_the_mock_only_when_written(self):
        # after the seed, in both start modes; the oidc-mock restarts only when the page changed, and a problem is a
        # warning (the stack is up either way).
        text = UP.read_text(encoding="utf-8")
        self.assertEqual(text.count("    run_seed\n    northwind_login\n    start_agent\n"), 2)
        body = text[text.index("northwind_login() {"):text.index("\n# The demo LangGraph agent (service demo-agent")]
        self.assertIn('if [[ $seed_mode == none ]]; then', body)
        self.assertIn("not made (--no-seed)", body)
        self.assertIn('"${seed[@]}" login-page', body)
        self.assertNotIn("die", body)
        self.assertIn("printf 'demo: warning: the Northwind sign-in page was not made", body)
        restarts = [m.start() for m in re.finditer(r'docker restart "\$\(project\)-oidc-mock-1"', body)]
        self.assertEqual(len(restarts), 1, "one restart")
        branch = re.search(r'\n  if \[\[ \$line == written\* \]\]; then\n(.*?)\n  fi\n', body, re.S)
        self.assertIsNotNone(branch, "the restart sits in the `written` branch")
        self.assertIn('docker restart "$(project)-oidc-mock-1"', branch.group(1))
        outside = body[:branch.start()] + body[branch.end():]
        self.assertNotIn('docker restart "', outside, "outside the branch a restart is only named in a message")
        self.assertEqual(text.count('docker restart "'), 2, "nothing else in up.sh restarts a container")

    def test_northwind_created_after_boot_restarts_control_api(self):
        # Control-api seeds role-map.json only into tenants that exist at boot, and Northwind is
        # created through the API after it; so the written branch also restarts control-api and waits for its
        # readiness, and a failed restart is a warning naming the command.
        text = UP.read_text(encoding="utf-8")
        body = text[text.index("northwind_login() {"):text.index("\n# The demo LangGraph agent (service demo-agent")]
        branch = re.search(r'\n  if \[\[ \$line == written\* \]\]; then\n(.*?)\n  fi\n', body, re.S)
        self.assertIsNotNone(branch)
        restart = '    if docker restart "$(project)-control-api-1" >/dev/null; then\n      wait_urls control-api http://127.0.0.1:18080/readyz\n    else\n'
        self.assertIn(restart, branch.group(1))
        self.assertIn("printf 'demo: warning: control-api was not restarted; Noah has a role in Northwind after: docker restart %s-control-api-1", branch.group(1))
        self.assertLess(branch.group(1).index("oidc-mock-1"), branch.group(1).index("control-api-1"))
        self.assertEqual(text.count('docker restart "$(project)-control-api-1"'), 1)
        # A control-api that does not come back fails the start (wait_urls exits 1 with its logs), so the comment
        # does not promise otherwise; and an interrupted first start stays recoverable: the summary always names the
        # restart.
        self.assertIn("a control-api that does not answer /readyz after the restart fails the start, with its logs", text)
        self.assertNotIn("A page or restart problem never fails the start", text)
        status = text[text.index("print_status() {"):text.index("\nrun_ui() {")]
        self.assertIn("printf '\\nNoah has no role in Northwind? docker restart %s-control-api-1\\n' \"$(project)\"", status)

    def test_flag_errors(self):
        cases = {("--clean",): (1, "--clean --yes"), ("--seed", "--no-seed"): (1, "exclude each other"),
                 ("--down", "--status"): (1, "cannot be combined"), ("--status", "--seed"): (1, "only apply when starting"),
                 ("--bogus",): (2, "unknown option"), ("--ui-as",): (1, "needs a user key")}
        for args, (code, text) in cases.items():
            out = self.run_up(*args, env=self.no_docker_env())
            self.assertEqual(out.returncode, code, (args, out.stderr))
            self.assertIn(text, out.stderr, args)


if __name__ == "__main__":
    unittest.main()
