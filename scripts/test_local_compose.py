import ast
import base64
import contextlib
import hashlib
import html.parser
import io
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tarfile
import tomllib
import unittest
import urllib.parse
from pathlib import Path
from types import SimpleNamespace
from datetime import datetime, timezone
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
LOADER_SPEC = importlib.util.spec_from_file_location("local_compose", ROOT / "scripts/local_compose.py")
if LOADER_SPEC is not None and LOADER_SPEC.loader is not None:
    local_compose = importlib.util.module_from_spec(LOADER_SPEC)
    LOADER_SPEC.loader.exec_module(local_compose)

# A tracked smoke record under the product's artifacts directory, where local_compose._evidence_dir also writes.
TRACKED_SMOKE = Path("artifacts", "local-smoke", "smoke.json")
# The words of the Compose header comment that opens the ClickHouse region (clickhouse_pack_test.go chRegionHeader).
CLICKHOUSE_HEADER = "opt-in ClickHouse"
# The record policy of the private checkout; a tree without it refuses SMOKE_EVIDENCE and --rotate-evidence.
RECORD_POLICY = ROOT / "scripts" / "program" / "smoke_evidence.py"


class PublicEvidenceFilesTests(unittest.TestCase):
    def test_evidence_files_name_no_planning_documents(self):
        # docs/implementation is not in the public tree, so make smoke-local cannot hash it.
        self.assertEqual([name for name in local_compose.EVIDENCE_FILES if name.startswith("docs/")], [])

    def test_evidence_files_name_no_ci_workflow(self):
        # The public tree has no .github/workflows/ci.yml, so make smoke-local cannot hash it.
        self.assertEqual([name for name in local_compose.EVIDENCE_FILES if name.startswith(".github/workflows/")], [])

    def test_demo_up_script_has_no_private_env_fallback(self):
        # the exported tree has no .superpowers; the documented DEMO_ENV_FILE stays.
        up = (ROOT / local_compose.DEMO_UP).read_text(encoding="utf-8")
        self.assertNotIn(".superpowers", up)
        self.assertIn("DEMO_ENV_FILE", up)

    def test_isolation_script_hashes_no_planning_documents(self):
        self.assertNotIn("docs/", (ROOT / "scripts/test_isolation.sh").read_text(encoding="utf-8"))

    def test_kill_drill_has_no_absolute_home_path(self):
        self.assertNotIn("/Us" + "ers/", (ROOT / "scripts/e2e/kill_recovery_drill.sh").read_text(encoding="utf-8"))

    def test_evidence_files_name_the_pin_file_not_the_document(self):
        self.assertIn("deploy/toolchain.toml", local_compose.EVIDENCE_FILES)
        needle = "toolchain" + "_versions"
        self.assertEqual([name for name in local_compose.EVIDENCE_FILES if needle in name], [])


class DemoLayoutTests(unittest.TestCase):
    def test_demo_paths_are_the_moved_files(self):
        self.assertEqual(local_compose.DEMO_DIR, "deploy/local/demo")
        self.assertEqual(local_compose.DEMO_UP, "deploy/local/demo/up.sh")
        self.assertEqual(local_compose.DEMO_STORY_FILE, "deploy/local/demo/seed/story.json")
        for name in (local_compose.DEMO_DIR, local_compose.DEMO_UP, local_compose.DEMO_STORY_FILE):
            self.assertNotIn("superpowers", name)
        self.assertTrue((ROOT / local_compose.DEMO_UP).is_file())
        self.assertTrue((ROOT / local_compose.DEMO_STORY_FILE).is_file())

    def test_evidence_files_exist_and_name_no_internal_directory(self):
        for name in local_compose.EVIDENCE_FILES:
            with self.subTest(name=name):
                self.assertTrue((ROOT / name).is_file(), name)
                self.assertNotIn("superpowers", name)
        self.assertIn(local_compose.DEMO_STORY_FILE, local_compose.EVIDENCE_FILES)

    def test_minio_archive_is_ignored_and_outside_docker_contexts(self):
        self.assertEqual(local_compose.MINIO_ARCHIVE, local_compose.MINIO_DIR + "/oci-layout.tar")
        self.assertTrue(local_compose.MINIO_ARCHIVE.startswith("deploy/local/generated/"))
        self.assertTrue(local_compose.excluded_from_context(local_compose.MINIO_ARCHIVE))
        self.assertIn("deploy/local/generated/", (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines())
        self.assertIn("**/generated", (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines())
        self.assertNotIn("artifacts", local_compose.MINIO_ARCHIVE)

    def test_up_script_uses_the_wrapper_archive_path(self):
        up = (ROOT / local_compose.DEMO_UP).read_text(encoding="utf-8")
        self.assertEqual([line for line in up.splitlines() if line.startswith("MINIO_ARCHIVE=")],
                         ["MINIO_ARCHIVE=" + local_compose.MINIO_ARCHIVE])
        self.assertNotIn("artifacts", up)
        self.assertNotIn("superpowers", up)


class InitEnvMissingGoTests(unittest.TestCase):
    def test_init_env_without_go_says_how_to_install_it(self):
        with tempfile.TemporaryDirectory() as temp:
            env = Path(temp) / ".env"
            missing = FileNotFoundError(2, "No such file or directory", "go")
            with mock.patch.object(local_compose.subprocess, "run", side_effect=missing):
                with self.assertRaises(ValueError) as caught:
                    local_compose.init_env(env)
        self.assertEqual(str(caught.exception), "Go 1.27.5 is required: bash scripts/provision_toolchain.sh --only go, "
                         "then add $VERSION_CHECK_HOME/go/bin to PATH (README, Quickstart)")


class MinioBuildTests(unittest.TestCase):
    GOOD = b"the locked archive"

    def make_root(self, temp):
        root = Path(temp)
        (root / "deploy/fixtures/minio").mkdir(parents=True)
        (root / local_compose.MINIO_LOCK).write_text(json.dumps({
            "source_origin": "https://github.com/minio/minio.git", "tag": "RELEASE.2025-09-07T16-13-09Z",
            "platforms": [{"platform": "linux/amd64"}, {"platform": "linux/arm64"}],
            "oci_archive_sha256": hashlib.sha256(self.GOOD).hexdigest()}))
        return root

    def test_build_minio_plan_is_the_pinned_builder_into_the_ignored_directory(self):
        argv = local_compose.minio_build_argv(ROOT)
        self.assertEqual(argv, ["bash", "scripts/build_minio_fixture.sh", "--source", "https://github.com/minio/minio.git", "--tag",
                                "RELEASE.2025-09-07T16-13-09Z", "--platforms", "linux/amd64,linux/arm64", "--lock",
                                "deploy/fixtures/minio/source.lock", "--evidence", "deploy/local/generated/minio/build.json"])
        self.assertEqual(str(Path(argv[argv.index("--evidence") + 1]).parent), str(Path(local_compose.MINIO_ARCHIVE).parent))
        out = io.StringIO()
        with mock.patch.object(local_compose.subprocess, "run", side_effect=AssertionError("--plan must run nothing")), \
                contextlib.redirect_stdout(out):
            self.assertEqual(local_compose.main(["build-minio", "--plan"]), 0)
        self.assertIn("archive deploy/local/generated/minio/oci-layout.tar", out.getvalue().splitlines())

    def test_build_minio_succeeds_only_on_the_builders_exit_0_with_a_locked_archive(self):
        record_failure = ("fixture verification failed: missing or unsafe implementation source: "
                          ".github/workflows/ci.yml")
        cases = [("a", 0, "", self.GOOD, False, 0), ("b", 1, "noise\n" + record_failure + "\n", self.GOOD, False, 1),
                 ("c", 1, record_failure + "\n", None, True, 1), ("d", 1, "another failure\n", self.GOOD, False, 1),
                 ("f", 0, "", b"other bytes", False, "source.lock")]
        for name, code, stderr, writes, preexisting, expected in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
                root = self.make_root(temp)
                archive = root / local_compose.MINIO_ARCHIVE
                if preexisting:
                    archive.parent.mkdir(parents=True, exist_ok=True)
                    archive.write_bytes(self.GOOD)

                def run(argv, cwd=None, stderr=None, text=None, _w=writes, _c=code, _e=stderr):
                    if _w is not None:
                        archive.parent.mkdir(parents=True, exist_ok=True)
                        archive.write_bytes(_w)
                    return SimpleNamespace(returncode=_c, stderr=_e)

                with contextlib.redirect_stderr(io.StringIO()):
                    if isinstance(expected, int):
                        self.assertEqual(local_compose.build_minio(root, run=run), expected)
                    else:
                        with self.assertRaisesRegex(ValueError, expected):
                            local_compose.build_minio(root, run=run)

    def test_load_minio_names_the_archive_and_the_build_action(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
            root = self.make_root(temp)
            with self.assertRaises(ValueError) as raised:
                local_compose.load_minio(root)
        self.assertIn(local_compose.MINIO_ARCHIVE, str(raised.exception))
        self.assertIn("build-minio", str(raised.exception))


class SmokeRecordTests(unittest.TestCase):
    """The public smoke record: .local/smoke/smoke.json in the checkout, replaced on every run; SMOKE_EVIDENCE and
    --rotate-evidence need the checkout's record policy."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.binding = {"head_commit": "a" * 40, "commit": "a" * 40, "implementation_commit": "a" * 40,
                        "source_binding": "commit_bound", "mismatched_paths": []}

    def report(self, mode="default"):
        return {"mode": mode, "source_sha256": {}, "observed_images": {}, "checks": ["healthz"]}

    def test_default_record_is_local_and_replaced_on_every_run(self):
        unbound = {"head_commit": "b" * 40, "commit": None, "implementation_commit": None,
                   "source_binding": "provisional_uncommitted", "mismatched_paths": ["Makefile"]}
        for binding in (self.binding, unbound):
            with self.subTest(binding=binding["source_binding"]), \
                    mock.patch.object(local_compose, "commit_binding", return_value=binding):
                destination, saved = local_compose.persist_smoke_report(self.root, self.report())
                self.assertEqual(destination, self.root / ".local/smoke/smoke.json")
                self.assertEqual(json.loads(destination.read_text(encoding="utf-8")), {**self.report(), **binding})
                self.assertEqual(saved, {**self.report(), **binding})
                self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(destination.parent.stat().st_mode), 0o700)
        self.assertEqual(sorted(p.name for p in destination.parent.iterdir()), ["smoke.json"])
        self.assertFalse((self.root / "artifacts").exists())

    def test_record_parent_symlink_is_refused(self):
        outside = self.root / "outside"
        outside.mkdir()
        (self.root / ".local").symlink_to(outside, target_is_directory=True)
        with mock.patch.object(local_compose, "commit_binding", return_value=self.binding), \
                self.assertRaises(ValueError):
            local_compose.persist_smoke_report(self.root, self.report())
        self.assertEqual(list(outside.iterdir()), [])

    def test_evidence_options_need_the_checkout_record_policy(self):
        for rotate, override in ((False, ".local/gate-logs/smoke.json"), (True, ""), (True, None)):
            with self.subTest(rotate=rotate, override=override), \
                    mock.patch.object(local_compose, "smoke_policy", return_value=None), \
                    mock.patch.object(local_compose, "commit_binding", return_value=self.binding), \
                    self.assertRaisesRegex(ValueError, "not supported in this checkout"):
                local_compose.persist_smoke_report(self.root, self.report(), rotate=rotate, override=override)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_record_destination_outside_local_and_artifacts_is_refused(self):
        for writer in (local_compose.write_smoke_record, local_compose.persist_smoke_evidence):
            for destination in (".git/hooks/smoke.json", "docs/smoke.json", "local/smoke/smoke.json"):
                with self.subTest(writer=writer.__name__, destination=destination), \
                        mock.patch.object(local_compose, "commit_binding", return_value=self.binding), \
                        self.assertRaisesRegex(ValueError, "outside .local and artifacts"):
                    writer(self.root, self.root / destination, self.report())
        self.assertEqual(list(self.root.iterdir()), [])

    def test_record_destination_with_dotdot_is_refused_before_any_write(self):
        git = self.root / ".git"
        git.mkdir(mode=0o700)
        for writer in (local_compose.write_smoke_record, local_compose.persist_smoke_evidence):
            for destination in (".local/../.git/hooks/smoke.json", Path("artifacts", "..", ".git", "smoke.json")):
                with self.subTest(writer=writer.__name__, destination=destination), \
                        mock.patch.object(local_compose, "commit_binding", return_value=self.binding), \
                        self.assertRaisesRegex(ValueError, "outside worktree"):
                    writer(self.root, self.root / destination, self.report())
                self.assertEqual(list(git.iterdir()), [])
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), [".git"])

    def test_tracked_evidence_writer_takes_only_smoke_json(self):
        for name in ("smoke-results.json", "config", "smoke.json.bak"):
            with self.subTest(name=name), \
                    mock.patch.object(local_compose, "commit_binding", return_value=self.binding), \
                    self.assertRaisesRegex(ValueError, "must be named smoke.json"):
                local_compose.persist_smoke_evidence(self.root, self.root / TRACKED_SMOKE.parent / name,
                                                     self.report())
        self.assertEqual(list(self.root.iterdir()), [])

    def test_smoke_script_refuses_evidence_options_before_any_check(self):
        # A checkout without the record policy: the script, local_compose.py and a seed_dev.sh that must not run.
        scripts = self.root / "scripts"
        scripts.mkdir()
        for name in ("smoke_local.sh", "local_compose.py"):
            shutil.copy2(ROOT / "scripts" / name, scripts / name)
        (scripts / "seed_dev.sh").write_text('#!/usr/bin/env bash\ntouch "$(dirname "$0")/seed-dev-ran"\nexit 97\n',
                                             encoding="utf-8")
        (scripts / "seed_dev.sh").chmod(0o700)
        environ = {key: value for key, value in os.environ.items() if key != "SMOKE_EVIDENCE"}
        for args, extra in (([], {"SMOKE_EVIDENCE": ".local/gate-logs/smoke.json"}),
                            (["--rotate-evidence"], {})):
            with self.subTest(args=args):
                result = subprocess.run(["bash", str(scripts / "smoke_local.sh"), *args], env={**environ, **extra},
                                        capture_output=True, text=True, timeout=60)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (2, "", "SMOKE_EVIDENCE and --rotate-evidence are not supported in this checkout\n"))
        self.assertFalse((scripts / "seed-dev-ran").exists())

    @unittest.skipUnless(RECORD_POLICY.is_file(), "this tree has no record policy")
    def test_smoke_script_lets_evidence_options_pass_with_the_record_policy(self):
        # The private checkout: the policy module sits beside local_compose.py, so the early check lets both through.
        scripts = self.root / "scripts"
        (scripts / "program").mkdir(parents=True)
        for name in ("smoke_local.sh", "local_compose.py"):
            shutil.copy2(ROOT / "scripts" / name, scripts / name)
        shutil.copy2(RECORD_POLICY, scripts / "program" / "smoke_evidence.py")
        (scripts / "seed_dev.sh").write_text('#!/usr/bin/env bash\ntouch "$(dirname "$0")/seed-dev-ran"\nexit 97\n',
                                             encoding="utf-8")
        (scripts / "seed_dev.sh").chmod(0o700)
        environ = {key: value for key, value in os.environ.items() if key != "SMOKE_EVIDENCE"}
        for args, extra in (([], {"SMOKE_EVIDENCE": ".local/gate-logs/smoke.json"}),
                            (["--rotate-evidence"], {})):
            with self.subTest(args=args):
                marker = scripts / "seed-dev-ran"
                if marker.exists():
                    marker.unlink()
                result = subprocess.run(["bash", str(scripts / "smoke_local.sh"), *args], env={**environ, **extra},
                                        capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, 97)
                self.assertTrue(marker.exists())

    def test_report_carries_no_evidence_field(self):
        # The report expression of scripts/smoke_local.sh, run without Docker: what it records is what it observed.
        script = (ROOT / "scripts/smoke_local.sh").read_text(encoding="utf-8")
        code = script.split("python3 - <<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
        tree = ast.parse(code)
        imports = [node for node in tree.body if isinstance(node, ast.ImportFrom) and node.module == "scripts.local_compose"]
        declaration = next(node for node in tree.body if isinstance(node, ast.Assign)
                           and any(isinstance(target, ast.Name) and target.id == "report" for target in node.targets))
        compiled = compile(ast.Module(body=imports + [declaration], type_ignores=[]), "smoke_local.sh report", "exec")
        with mock.patch.dict(sys.modules, {"scripts.local_compose": local_compose}), \
                mock.patch.dict(os.environ, LOCAL_SMOKE_MODE="demo", SMOKE_EVIDENCE="", LOCAL_SMOKE_SECONDS="1",
                                LOCAL_SMOKE_COUNTS="1:1", LOCAL_SMOKE_TIMINGS=""), \
                mock.patch.object(local_compose, "verify_image_labels", return_value={}), \
                mock.patch.object(subprocess, "check_output", return_value="5.5.1\n"):
            namespace = dict(root=self.root, files=[], images={}, refs={}, os=os, subprocess=subprocess,
                             datetime=datetime, timezone=timezone, hashlib=hashlib)
            exec(compiled, namespace)
        report = namespace["report"]
        self.assertEqual(report["mode"], "demo")
        self.assertEqual([key for key in ("task_id", "acceptance_decision", "gate_status", "nothing_claimed")
                          if key in report], [])


GO_DURATION = re.compile(r"(?:[0-9]+(?:\.[0-9]+)?(?:ns|us|µs|ms|s|m|h))+")
DURATION_KEY = re.compile(r"(?:Lifetime|Timeout|Duration|Interval|Period)$")


def temporal_duration_errors(content):
    """every duration-typed field of the Temporal server config must be a Go duration string
    (0s, 30s, 5m), never a bare number: Temporal parses these with time.ParseDuration-style decoding
    and a bare 0 reached a stack build on 2026-10-15. Returns one message per offending field."""
    import yaml
    config = yaml.safe_load(re.sub(r"\{\{.*?\}\}", "placeholder", content))
    errors, seen = [], []

    def walk(node, path):
        if isinstance(node, dict):
            for key, value in node.items():
                here = path + [str(key)]
                if DURATION_KEY.search(str(key)) or str(key) == "connectTimeout":
                    seen.append(".".join(here))
                    if not (isinstance(value, str) and GO_DURATION.fullmatch(value)):
                        errors.append("%s=%r is not a Go duration string" % (".".join(here), value))
                walk(value, here)
        elif isinstance(node, list):
            for i, value in enumerate(node):
                walk(value, path + [str(i)])

    walk(config, [])
    if not any(name.endswith("maxConnLifetime") for name in seen):
        errors.append("no maxConnLifetime found in the Temporal SQLite config block")
    return errors


class TemporalDurationTests(unittest.TestCase):
    GOOD = "persistence:\n  datastores:\n    a:\n      sql:\n        maxConnLifetime: 0s\nglobal:\n  membership:\n    maxJoinDuration: 30s\n    broadcastAddress: {{ env \"X\" | quote }}\n"

    def test_compose_temporal_config_durations_are_go_duration_strings(self):
        content = LocalComposeTests.compose_doc()["configs"]["temporal-config"]["content"]
        self.assertEqual(temporal_duration_errors(content), [])

    def test_bare_number_duration_fails(self):
        for bad in ("0", "30", "1.5"):
            with self.subTest(bad=bad):
                errors = temporal_duration_errors(self.GOOD.replace("maxConnLifetime: 0s", "maxConnLifetime: " + bad))
                self.assertEqual(len(errors), 1)
                self.assertIn("maxConnLifetime", errors[0])

    def test_other_duration_fields_are_checked_and_valid_forms_pass(self):
        self.assertEqual(temporal_duration_errors(self.GOOD), [])
        self.assertEqual(len(temporal_duration_errors(self.GOOD.replace("30s", "30"))), 1)
        self.assertEqual(temporal_duration_errors(self.GOOD.replace("0s", "5m").replace("30s", "1h30m")), [])

    def test_missing_max_conn_lifetime_fails(self):
        self.assertEqual(len(temporal_duration_errors("a:\n  b: 1\n")), 1)


class EnsureImagesTests(unittest.TestCase):
    """`up` starts only after every image it needs is present, whatever order the daemon made them visible in."""

    def test_stack_images_are_the_unbuilt_images_of_the_default_and_demo_profiles(self):
        images = local_compose.stack_images(ROOT)
        self.assertIn(local_compose.MINIO_IMAGE, images)
        self.assertTrue(any("/valkey/valkey:" in image for image in images), images)
        self.assertEqual(len(images), len(set(images)))
        self.assertFalse([i for i in images if "clamav" in i or "kafka" in i or "clickhouse" in i], "other profiles' images are not needed")

    def test_a_missing_image_is_loaded_or_pulled_then_checked_again(self):
        present, calls = set(), []

        def run(argv, **_):
            calls.append(argv)
            image = argv[-1]
            if argv[:3] == ["docker", "image", "inspect"]:
                return subprocess.CompletedProcess(argv, 0 if image in present else 1, "", "")
            present.add(image)  # docker pull
            return subprocess.CompletedProcess(argv, 0, "", "")

        def load(root):
            calls.append(["load-minio"])
            present.add(local_compose.MINIO_IMAGE)

        with mock.patch.object(local_compose.subprocess, "run", run), mock.patch.object(local_compose, "load_minio", load):
            local_compose.ensure_images(ROOT, sleep=lambda _: None)
        self.assertEqual(present, set(local_compose.stack_images(ROOT)))
        self.assertIn(["load-minio"], calls)
        self.assertTrue([c for c in calls if c[:2] == ["docker", "pull"]])

    def test_an_image_that_never_appears_is_refused_by_name(self):
        def run(argv, **_):
            return subprocess.CompletedProcess(argv, 1, "", "")

        with mock.patch.object(local_compose.subprocess, "run", run), mock.patch.object(local_compose, "load_minio", lambda root: None):
            with self.assertRaises(ValueError) as refused:
                local_compose.ensure_images(ROOT, attempts=2, sleep=lambda _: None)
        self.assertIn("image missing after 2 attempts", str(refused.exception))
        self.assertIn(local_compose.MINIO_IMAGE, str(refused.exception))
        up_sh = (ROOT / local_compose.DEMO_UP).read_text()
        self.assertLess(up_sh.index('"${compose[@]}" load-minio'), up_sh.index('"${compose[@]}" ensure-images'))
        self.assertLess(up_sh.index('"${compose[@]}" ensure-images'), up_sh.index('with_timeout "$UP_TIMEOUT" "${compose[@]}" up'))


def dockerfile_stages(text):
    """The stages of a Dockerfile: [(the FROM line's words, [(instruction, arguments)])], continuation lines joined
    and comment lines dropped."""
    stages = []
    for line in re.sub(r"\\\n", " ", text).splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        word, _, rest = line.partition(" ")
        if word.upper() == "FROM":
            stages.append((rest.split(), []))
        elif stages:
            stages[-1][1].append((word.upper(), rest.strip()))
    return stages


class ConsoleImageTests(unittest.TestCase):
    """The console image, read as text: console/Dockerfile and console/.dockerignore."""

    # Tracked top-level entries of console/ that the image does not copy: tests and the files around the build.
    NON_RUNTIME = {".dockerignore", ".gitignore", "Dockerfile", "e2e", "playwright.config.ts", "tests", "vitest.config.ts"}

    @classmethod
    def setUpClass(cls):
        cls.text = (ROOT / "console/Dockerfile").read_text(encoding="utf-8")
        cls.stages = dockerfile_stages(cls.text)
        cls.named = {words[2]: steps for words, steps in cls.stages if len(words) == 3 and words[1].upper() == "AS"}

    def env(self, stage):
        values = {}
        for word, args in self.named[stage]:
            if word == "ENV":
                values.update(pair.split("=", 1) for pair in args.split())
        return values

    def builder_sources(self):
        """The build-context sources of the builder stage's COPY lines, in order."""
        sources = []
        for word, args in self.named["builder"]:
            if word == "COPY" and not args.startswith("--from"):
                sources += args.split()[:-1]
        return sources

    def test_console_base_images_are_the_locked_node_pin(self):
        locked = [line.split()[-1] for line in (ROOT / "deploy/images.lock").read_text(encoding="utf-8").splitlines()
                  if line.startswith("Node.js ")]
        self.assertEqual(len(locked), 1)
        self.assertEqual([words[0] for words, _ in self.stages], [locked[0], locked[0], "scratch"])
        self.assertEqual(list(self.named), ["builder", "rootfs", "runtime"])

    def test_console_build_installs_from_the_frozen_lockfile(self):
        steps = [step for step in self.named["builder"] if step[0] in ("COPY", "RUN")]
        self.assertEqual(steps[:2], [("COPY", "package.json pnpm-lock.yaml ./"),
                                     ("RUN", "corepack pnpm install --frozen-lockfile --ignore-scripts")])
        self.assertEqual(steps[-1], ("RUN", "corepack pnpm build"))
        self.assertEqual([s for s in steps if s[0] == "RUN"], [steps[1], ("RUN", "rm -rf app/design"), steps[-1]])

    def test_console_build_runs_with_telemetry_off(self):
        self.assertEqual(self.env("builder").get("NEXT_TELEMETRY_DISABLED"), "1")
        steps = self.named["builder"]
        first_env = next(i for i, (word, args) in enumerate(steps) if word == "ENV" and "NEXT_TELEMETRY_DISABLED=1" in args)
        self.assertLess(first_env, steps.index(("RUN", "corepack pnpm build")))

    def test_console_image_sets_hostname_port_and_telemetry_off(self):
        self.assertEqual(self.env("runtime"), {"NODE_ENV": "production", "PORT": "3000", "HOSTNAME": "0.0.0.0",
                                               "NEXT_TELEMETRY_DISABLED": "1"})
        runtime = dict(self.named["runtime"])
        self.assertEqual((runtime["EXPOSE"], runtime["ENTRYPOINT"], runtime["CMD"]),
                         ("3000", '["/usr/local/bin/node"]', '["server.js"]'))

    def test_console_image_runs_as_10001_from_scratch(self):
        runtime = self.named["runtime"]
        self.assertEqual(self.stages[-1][0], ["scratch", "AS", "runtime"])
        self.assertEqual([args for word, args in runtime if word == "USER"], ["10001:10001"])
        last_copy = max(i for i, (word, _) in enumerate(runtime) if word == "COPY")
        self.assertGreater(runtime.index(("USER", "10001:10001")), last_copy)
        copies = [args for word, args in runtime if word == "COPY" and args.startswith("--from=builder")]
        self.assertEqual(copies, ["--from=builder --chown=10001:10001 /app/.next/standalone ./",
                                  "--from=builder --chown=10001:10001 /app/.next/static ./.next/static",
                                  "--from=builder --chown=10001:10001 /app/public ./public"])
        self.assertIn("printf 'app:x:10001:10001::/app:/nonexistent\\n' > /rootfs/etc/passwd", self.text)

    def test_console_build_removes_the_design_route_before_next_build(self):
        steps = self.named["builder"]
        removal = steps.index(("RUN", "rm -rf app/design"))
        self.assertGreater(removal, steps.index(("COPY", "app ./app")))
        self.assertEqual(removal, steps.index(("RUN", "corepack pnpm build")) - 1)

    def test_console_runtime_serves_public_files(self):
        self.assertIn(("COPY", "--from=builder --chown=10001:10001 /app/public ./public"), self.named["runtime"])

    def test_console_dockerignore_keeps_browser_tests_out(self):
        lines = set((ROOT / "console/.dockerignore").read_text(encoding="utf-8").splitlines())
        self.assertLessEqual({"/e2e", "/playwright.config.ts", "/test-results", "/playwright-report"}, lines)

    def test_console_image_names_no_runtime_or_design_setting(self):
        for name in ("CONSOLE_CONTROL_API_ORIGIN", "CONSOLE_DESIGN_PAGE"):
            self.assertNotIn(name, self.text)
        self.assertEqual([w for _, steps in self.stages for w, _ in steps if w == "ARG"], [])

    def test_console_dockerignore_keeps_secrets_and_builds_out(self):
        lines = set((ROOT / "console/.dockerignore").read_text(encoding="utf-8").splitlines())
        self.assertLessEqual({"**/.env", "**/.env.*", "**/node_modules", "**/.next", "**/secrets", "**/.npmrc", "**/*.pem",
                              "**/*.key"}, lines)

    def test_console_build_inputs_match_the_dockerfile(self):
        copied = {"console/" + source.rstrip("/") for source in self.builder_sources()}
        self.assertEqual(set(local_compose.COPY_FILES["console"]) | set(local_compose.COPY_DIRS["console"]), copied)
        self.assertEqual(local_compose.POLICY_FILES["console"], ("console/Dockerfile", "console/.dockerignore"))
        self.assertEqual(local_compose.LABELS["console"], "io.pingalert.agentguard.local.console-source-sha256")

    def test_every_console_top_level_entry_is_copied_or_non_runtime(self):
        tracked = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--", "console"], capture_output=True,
                                 check=True).stdout.decode("utf-8").split("\0")
        entries = {name.split("/")[1] for name in tracked if name.startswith("console/")}
        copied = {source.rstrip("/") for source in self.builder_sources()}
        self.assertEqual(sorted(entries - copied - self.NON_RUNTIME), [])
        self.assertEqual(sorted(copied - entries), [])


class LocalComposeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # init-env runs `go run ./scripts/local/demokeys`; fixtures have no Go module, so a fake go
        # on PATH runs this real helper binary, built once from the repository.
        cls.helper_dir = tempfile.TemporaryDirectory()
        go = shutil.which("go")
        if go is None:
            raise RuntimeError("go is required: init-env generates the demo key files with scripts/local/demokeys")
        cls.demokeys = Path(cls.helper_dir.name) / "demokeys"
        built = subprocess.run([go, "build", "-o", str(cls.demokeys), "./scripts/local/demokeys"], cwd=ROOT,
                               capture_output=True, text=True, timeout=600)
        if built.returncode:
            raise RuntimeError("building scripts/local/demokeys failed: " + built.stderr[-2000:])

    @classmethod
    def tearDownClass(cls):
        cls.helper_dir.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.state = self.base / "daemon.json"
        self.real_git_path = os.environ["PATH"]
        self.bin = self.base / "bin"
        self.bin.mkdir()
        fake = self.bin / "docker-compose"
        fake.write_text("""#!/usr/bin/env python3
import json,os,sys
from pathlib import Path
a=sys.argv[1:]
if a==['version','--short']:
    print('5.5.1');sys.exit(0)
p=a[a.index('--project-name')+1]
action=next(v for v in a if v in ('up','down','ps','exec','run','build'))
if action=='up' and os.environ.get('FAKE_DOCKER_FAIL_UP')=='1':sys.exit(42)
if action=='build' and os.environ.get('FAKE_DOCKER_FAIL_BUILD')=='1':print('build failed',file=sys.stderr);sys.exit(43)
f=Path(os.environ['FAKE_DOCKER_STATE'])
d=json.loads(f.read_text()) if f.exists() else {'projects':{},'volumes':[]}
d.setdefault('calls',[]).append({'project':p,'action':action,'argv':a[a.index(os.devnull)+1:],'files':[a[i+1] for i,v in enumerate(a) if v=='-f'],'tenant':os.environ.get('LOCAL_DEMO_TENANT_ID'),'labels':{k:v for k,v in os.environ.items() if k.endswith('_SOURCE_SHA256')},
    'profiles':os.environ.get('COMPOSE_PROFILES',''),'agent':{k:v for k,v in os.environ.items() if k.startswith('LOCAL_DEMO_AGENT_')},
    'ui_agent':{k:v for k,v in os.environ.items() if k.startswith('LOCAL_UI_DEMO_AGENT_')}})
if action=='build':
    # The image of a service `up` never starts, with the label it was built with,
    # and of the audit archive job, the second service `up` never starts.
    d.setdefault('built',{})[p]={'localsvid':os.environ.get('LOCAL_LOCALSVID_SOURCE_SHA256'),'auditarchive':os.environ.get('LOCAL_AUDITARCHIVE_SOURCE_SHA256')}
elif action=='up':
    import hashlib
    h=lambda k:hashlib.sha256(os.environ[k].encode()).hexdigest() if k in os.environ else None
    d['projects'][p]={'go':os.environ['LOCAL_GO_SOURCE_SHA256'],'ui':os.environ['LOCAL_UI_SOURCE_SHA256'],'console':os.environ['LOCAL_CONSOLE_SOURCE_SHA256'],'migrate':os.environ['LOCAL_MIGRATE_SOURCE_SHA256'],'worker':os.environ['LOCAL_WORKER_SOURCE_SHA256'],'pg':os.environ['LOCAL_POSTGRES_PASSWORD'],'ch':os.environ.get('LOCAL_CLICKHOUSE_PASSWORD'),'kf':os.environ.get('LOCAL_KAFKA_PASSWORD'),
        'toolgw':os.environ.get('LOCAL_TOOLGW_SOURCE_SHA256'),'demotools':os.environ.get('LOCAL_DEMOTOOLS_SOURCE_SHA256'),'localsvid':d.get('built',{}).get(p,{}).get('localsvid'),'auditarchive':d.get('built',{}).get(p,{}).get('auditarchive'),'tenant':os.environ.get('LOCAL_DEMO_TENANT_ID'),
        'demoagent':os.environ.get('LOCAL_DEMOAGENT_SOURCE_SHA256'),
        'profiles':os.environ.get('COMPOSE_PROFILES',''),'api_dsn':h('LOCAL_CONTROL_API_DATABASE_URL'),'migrate_dsn':h('LOCAL_MIGRATE_DATABASE_URL'),'minio_access':os.environ.get('LOCAL_MINIO_ACCESS_KEY'),'kms':h('LOCAL_MINIO_KMS_SECRET_KEY'),'public_base':os.environ.get('LOCAL_PUBLIC_BASE_URL'),'oidc_issuer':os.environ.get('LOCAL_OIDC_ISSUER'),
        'credentials':{k:h(k) for k in ('LOCAL_TENANCY_APP_PASSWORD','LOCAL_OIDC_CLIENT_SECRET','LOCAL_MINIO_PASSWORD','LOCAL_HITL_TOKEN_KEY','LOCAL_MINIO_KMS_SEED','LOCAL_DEMO_TOOLS_SIGNING_KEY')}}
    if p+'_postgres_data' not in d['volumes']:d['volumes'].append(p+'_postgres_data')
elif action=='down':d['projects'].pop(p,None)
elif action=='ps' and '-q' in a:
    service=a[-1]
    running=p in d['projects'] and (service not in ('worker-temporal','tool-gw','demo-tools') or 'demo' in d['projects'][p]['profiles'].split(','))
    # The demo agent and its sidecars run only when `up` selected the agent profile.
    if service in ('demo-agent','demo-agent-identity','demo-agent-control-identity'):running=running and 'agent' in d['projects'][p]['profiles'].split(',')
    print(p+'-'+service if running else '')
elif action=='run' and 'audit-archive' in a:
    # The audit archive job: its summary on stdout.
    print(json.dumps({'Segments':None,'Events':0}))
elif action=='run':
    # The mint tool: its token on stdout, one warning line on stderr.
    print('fake.agent.jwt-svid');print('local-svid: WARN: fake warning',file=sys.stderr)
f.write_text(json.dumps(d))
""")
        fake.chmod(0o700)
        docker = self.bin / "docker"
        docker.write_text("""#!/usr/bin/env python3
import json,os,sys
from pathlib import Path
a=sys.argv[1:]
f=Path(os.environ['FAKE_DOCKER_STATE'])
d=json.loads(f.read_text())
if a[0]!='inspect':sys.exit(2)
kinds={'worker-temporal':'worker','temporal-bootstrap':'worker','control-api':'go','migrate':'migrate','ui':'ui','console':'console','tool-gw':'toolgw','demo-tools':'demotools','local-svid':'localsvid',
       'demo-agent-identity':'localsvid','demo-agent-control-identity':'localsvid','demo-agent':'demoagent','audit-archive':'auditarchive'}
service=next(s for s in kinds if a[-1].endswith('-'+s))
p=a[-1][:-(len(service)+1)]
# local-svid has no container; its built image is inspected by name (--type image). Nor has audit-archive.
if (service in ('local-svid','audit-archive'))!=(a[1:3]==['--type','image']):sys.exit(3)
info=d['projects'][p]
key='io.pingalert.agentguard.local.'+kinds[service]+'-source-sha256'
print(json.dumps([{'Config':{'Labels':{key:info[kinds[service]]}}}]))
""")
        docker.chmod(0o700)
        self.env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ["PATH"], FAKE_DOCKER_STATE=str(self.state))
        git = self.bin / "git"
        git.write_text("""#!/usr/bin/env python3
import json,sys
from pathlib import Path
a=sys.argv[1:]
if a[0]=='ls-tree':
    names=json.loads(Path('.fake-tracked.json').read_text())
    prefixes=a[a.index('--')+1:]
    sys.stdout.buffer.write(('\\0'.join(n for n in names if any(n==p or n.startswith(p+'/') for p in prefixes))+'\\0').encode())
elif a[0]=='rev-parse':print('a'*40)
else:sys.exit(1)
""")
        git.chmod(0o700)
        self.go_log = self.base / "go.log"
        go = self.bin / "go"
        go.write_text("""#!/usr/bin/env python3
import json,os,sys
a=sys.argv[1:]
with open(os.environ['FAKE_GO_LOG'],'a') as log:log.write(json.dumps(a)+'\\n')
if len(a)==4 and a[:3]==['run','./scripts/local/demokeys','--dir']:
    os.execv(%r,[%r,'--dir',a[3]])
if len(a)==5 and a[:4]==['run','./scripts/local/demokeys','verdict-rotation','--dir']:
    os.execv(%r,[%r,'verdict-rotation','--dir',a[4]])
if len(a)==5 and a[:4]==['run','./scripts/local/demokeys','licence','--dir']:
    os.execv(%r,[%r,'licence','--dir',a[4]])
if a==['run','./scripts/local/ensurebucket']:
    seen={k:v for k,v in os.environ.items() if k.startswith('ENSURE_BUCKET_')}
    with open(os.environ['FAKE_GO_LOG']+'.ensure','w') as f:json.dump(seen,f)
    print('ensure '+seen.get('ENSURE_BUCKET_SECRET_KEY',''));print('ensure '+seen.get('ENSURE_BUCKET_SECRET_KEY',''),file=sys.stderr)
    sys.exit(int(os.environ.get('FAKE_ENSURE_EXIT','0')))
sys.exit(97)
""" % (str(self.demokeys), str(self.demokeys), str(self.demokeys), str(self.demokeys), str(self.demokeys), str(self.demokeys)))
        go.chmod(0o700)
        self.env["FAKE_GO_LOG"] = str(self.go_log)
        self.patch_env = mock.patch.dict(os.environ, {"PATH": self.env["PATH"], "FAKE_DOCKER_STATE": str(self.state), "FAKE_GO_LOG": str(self.go_log)})
        self.patch_env.start()
        self.addCleanup(self.patch_env.stop)
        self.roots = [self.fixture("left"), self.fixture("right")]

    GO_KINDS = ("go", "migrate", "worker", "toolgw", "demotools", "localsvid", "auditarchive")
    # The console image's build inputs: the five files and one file in each of its five directories.
    CONSOLE_FILES = ("console/package.json", "console/pnpm-lock.yaml", "console/tsconfig.json", "console/next.config.ts",
                     "console/proxy.ts", "console/app/page.tsx", "console/lib/runtime.ts", "console/areas/home/attention.ts",
                     "console/design/tokens.css", "console/public/theme-init.js")
    NAMED_GO_FILES = {"cmd/control-api": "main.go", "internal/shared/kernel": "kernel.go", "cmd/migrate": "main.go", "cmd/worker-temporal": "main.go",
                      "cmd/tool-gw": "main.go", "cmd/demo-tools": "main.go", "cmd/local-svid": "main.go", "cmd/audit-archive": "main.go"}
    # the one field of the demo story file scripts/local_compose.py reads (the demo tenant's id).
    STORY = {"tenants": [{"key": "acme", "id": "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d"}, {"key": "northwind"}]}
    # one file in each directory the demo agent image copies (its only Python image kind).
    AGENT_FILES = tuple(folder + "/fixture.py" for folder in local_compose.COPY_DIRS["demoagent"])

    def fixture(self, name):
        root = self.base / name
        go_folders = sorted({folder for kind in self.GO_KINDS for folder in local_compose.COPY_DIRS[kind]})
        for folder in ("scripts", "deploy/local", *go_folders, "ui/app", "ui/components", "ui/lib", "console/app", "console/lib", "console/areas", "console/areas/home", "console/design", "console/public"):
            (root / folder).mkdir(parents=True)
        go_packages = [folder + "/" + self.NAMED_GO_FILES.get(folder, "fixture.go") for folder in go_folders]
        policies = sorted({name for kind in (*self.GO_KINDS, "demoagent") for name in local_compose.POLICY_FILES[kind] if name != ".dockerignore"})
        agent_files = [*local_compose.COPY_FILES["demoagent"], *self.AGENT_FILES]
        (root / "scripts/local_compose.py").write_bytes((ROOT / "scripts/local_compose.py").read_bytes())
        for file in ("go.mod", "go.sum", *policies, "deploy/local/docker-compose.yml", *go_packages, *agent_files, "ui/Dockerfile", "ui/package.json", "ui/pnpm-lock.yaml", "ui/tsconfig.json", "ui/next.config.ts", "ui/proxy.ts", "ui/app/page.tsx", "ui/components/nav.tsx", "ui/lib/packs.ts", "console/Dockerfile", *self.CONSOLE_FILES):
            (root / file).parent.mkdir(parents=True, exist_ok=True)  # the demo policy has a directory of its own
            (root / file).write_text("fixture " + file + "\n")
        story = root / local_compose.DEMO_STORY_FILE
        story.parent.mkdir(parents=True)
        story.write_text(json.dumps(self.STORY))
        # init-env seeds the generated login page with the static one.
        (root / local_compose.LOGIN_PAGE_STATIC).parent.mkdir(parents=True)
        (root / local_compose.LOGIN_PAGE_STATIC).write_bytes((ROOT / local_compose.LOGIN_PAGE_STATIC).read_bytes())
        (root / ".fake-tracked.json").write_text(json.dumps(["go.mod", "go.sum", *go_packages, *agent_files, "ui/package.json", "ui/pnpm-lock.yaml", "ui/tsconfig.json", "ui/next.config.ts", "ui/proxy.ts", "ui/app/page.tsx", "ui/components/nav.tsx", "ui/lib/packs.ts", *self.CONSOLE_FILES]))
        for name in (".dockerignore", "ui/.dockerignore", "console/.dockerignore"):
            if (ROOT / name).is_file():
                (root / name).write_bytes((ROOT / name).read_bytes())
        return root

    def test_go_copy_dirs_match_dockerfile_and_import_closure(self):
        copied = re.findall(r"^COPY (\S+) \./(\S+)$", (ROOT / "deploy/local/Dockerfile.control-api").read_text(), re.M)
        self.assertTrue(all(source == target for source, target in copied), copied)
        self.assertEqual(sorted(source for source, _ in copied), sorted(local_compose.COPY_DIRS["go"]))
        go = shutil.which("go", path=self.real_git_path)  # setUp shadows git with a fake on PATH
        if go is None:
            self.skipTest("go not on PATH")
        listed = subprocess.run([go, "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", "./cmd/control-api"],
                                cwd=ROOT, env=dict(os.environ, PATH=self.real_git_path), capture_output=True, text=True, timeout=120, check=True).stdout.split()
        module = re.search(r"(?m)^module[ \t]+(\S+)[ \t]*$", (ROOT / "go.mod").read_text())[1] + "/"
        closure = {name[len(module):] for name in listed if name.startswith(module)}
        self.assertTrue(closure, f"go list names no package of the module {module}")
        missing = [name for name in sorted(closure) if not any(name == d or name.startswith(d + "/") for d in local_compose.COPY_DIRS["go"])]
        self.assertEqual(missing, [], "cmd/control-api imports packages the local Dockerfile does not COPY")

    def call(self, root, *args, ok=True):
        command = [sys.executable, str(root / "scripts/local_compose.py"), *args]
        result = subprocess.run(command, cwd=root, env=self.env, text=True, capture_output=True)
        self.assertEqual(result.returncode == 0, ok, (args, result.stderr))
        self.assertNotIn("LOCAL_POSTGRES_PASSWORD=", result.stderr + result.stdout)
        return result

    def test_two_worktrees_share_daemon_but_down_is_owned(self):
        a, b = self.roots
        for root in (a, b):
            self.call(root, "init-env")
            self.call(root, "up")
        daemon = json.loads(self.state.read_text())
        self.assertEqual(len(daemon["projects"]), 2)
        self.assertEqual(len(daemon["volumes"]), 2)
        a_project = self.call(a, "project-name").stdout.strip()
        b_project = self.call(b, "project-name").stdout.strip()
        self.assertNotEqual(a_project, b_project)
        self.assertEqual(a_project, "agent-guard-p0-" + hashlib.sha256(str(a.resolve()).encode()).hexdigest()[:16])
        self.call(b, "down")
        daemon = json.loads(self.state.read_text())
        self.assertEqual(set(daemon["projects"]), {a_project})
        self.assertEqual(set(daemon["volumes"]), {a_project + "_postgres_data", b_project + "_postgres_data"})

    def test_compose_start_failure_is_nonzero_and_cleanup_does_not_touch_peer(self):
        a, b = self.roots
        self.call(a, "init-env")
        self.call(b, "init-env")
        self.call(a, "up")
        self.env["FAKE_DOCKER_FAIL_UP"] = "1"
        self.call(b, "up", ok=False)
        self.env.pop("FAKE_DOCKER_FAIL_UP")
        self.call(b, "down")
        daemon = json.loads(self.state.read_text())
        self.assertEqual(set(daemon["projects"]), {self.call(a, "project-name").stdout.strip()})

    def test_env_single_open_rejects_hardlink_symlink_owner_mode_and_duplicate(self):
        root = self.roots[0]
        path = root / "deploy/local/.env"
        self.call(root, "check-env", ok=False)
        self.call(root, "init-env")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.call(root, "check-env")
        link = root / "deploy/local/linked"
        os.link(path, link)
        self.call(root, "check-env", ok=False)
        link.unlink()
        path.chmod(0o644)
        self.call(root, "check-env", ok=False)
        path.chmod(0o600)
        content = path.read_bytes()
        path.unlink()
        path.symlink_to(link)
        self.call(root, "check-env", ok=False)
        path.unlink()
        path.write_bytes(content + content.splitlines(keepends=True)[0])
        path.chmod(0o600)
        self.call(root, "check-env", ok=False)
        path.write_bytes(b"LOCAL_POSTGRES_PASSWORD=invalid\nLOCAL_VALKEY_PASSWORD=invalid\n")
        self.call(root, "init-env", ok=False)
        with mock.patch.object(local_compose.os, "getuid", return_value=os.getuid() + 1):
            self.assertRaises(ValueError, local_compose.load_env, path)

    # the ClickHouse profile's password, and the Kafka profile's SASL password, are
    # generated with the Postgres and Valkey ones (never tracked).
    # appends the tenancy_app login, the OIDC client secret, the MinIO root password
    # and the HITL token key; appends the seed of MinIO's static KMS key; appends the HMAC
    # key tool-gw's webhook executor and the mock tools server share. Every value is 48 hex
    # characters.: the model registry key (64 hex characters, between the KMS seed and the
    # HMAC key) left with the data plane; init-env drops its line from a pre-split file.
    ENV_KEYS = ("LOCAL_POSTGRES_PASSWORD", "LOCAL_VALKEY_PASSWORD", "LOCAL_CLICKHOUSE_PASSWORD", "LOCAL_KAFKA_PASSWORD",
                "LOCAL_TENANCY_APP_PASSWORD", "LOCAL_OIDC_CLIENT_SECRET", "LOCAL_MINIO_PASSWORD", "LOCAL_HITL_TOKEN_KEY",
                "LOCAL_MINIO_KMS_SEED", "LOCAL_DEMO_TOOLS_SIGNING_KEY")
    HEX_LENGTHS = {}

    def env_values(self, path):
        lines = path.read_bytes().decode("ascii").splitlines()
        self.assertEqual([line.split("=", 1)[0] for line in lines], list(self.ENV_KEYS))
        values = [line.split("=", 1)[1] for line in lines]
        for key, value in zip(self.ENV_KEYS, values):
            self.assertRegex(value, r"^[0-9a-f]{%d}$" % self.HEX_LENGTHS.get(key, 48))
        self.assertEqual(len(set(values)), 10)
        return values

    def test_init_env_generates_the_clickhouse_password_with_the_other_two(self):
        root = self.roots[0]
        path = root / "deploy/local/.env"
        self.call(root, "init-env")
        values = self.env_values(path)
        info = path.lstat()
        self.assertEqual((stat.S_IMODE(info.st_mode), info.st_nlink), (0o600, 1))
        self.assertEqual(local_compose.load_env(path)[0], dict(zip(self.ENV_KEYS, values)))
        self.call(root, "init-env")  # idempotent: an existing ten-credential file is kept
        self.assertEqual(self.env_values(path), values)

    def legacy_env(self, root):
        path = root / "deploy/local/.env"
        path.write_bytes(("LOCAL_POSTGRES_PASSWORD=" + "a1" * 24 + "\nLOCAL_VALKEY_PASSWORD=" + "b2" * 24 + "\n").encode("ascii"))
        path.chmod(0o600)
        return path

    def test_two_credential_env_is_refused_until_init_env_adds_the_clickhouse_password(self):
        root = self.roots[0]
        path = self.legacy_env(root)
        self.call(root, "check-env", ok=False)
        self.call(root, "up", ok=False)
        self.call(root, "init-env")
        values = self.env_values(path)
        # The Postgres and Valkey passwords are kept (their volumes keep working); the others are new.
        self.assertEqual(values[:2], ["a1" * 24, "b2" * 24])
        self.assertTrue(path.read_bytes().startswith(("LOCAL_POSTGRES_PASSWORD=" + "a1" * 24 + "\nLOCAL_VALKEY_PASSWORD=" + "b2" * 24 + "\n").encode()))
        info = path.lstat()
        self.assertEqual((stat.S_IMODE(info.st_mode), info.st_nlink), (0o600, 1))
        self.assertEqual(sorted(p.name for p in path.parent.iterdir() if p.name.startswith(".env")), sorted([".env", *local_compose.KEY_FILES, *local_compose.SCIM_FILES, *local_compose.LICENCE_FILES]))
        self.call(root, "check-env")

    def test_init_env_refuses_a_symlinked_two_credential_env(self):
        root = self.roots[0]
        target = self.base / "outside.env"
        target.write_bytes(self.legacy_env(root).read_bytes())
        target.chmod(0o600)
        path = root / "deploy/local/.env"
        path.unlink()
        path.symlink_to(target)
        before = target.read_bytes()
        self.call(root, "init-env", ok=False)
        self.assertTrue(path.is_symlink())
        self.assertEqual(target.read_bytes(), before)

    def test_adding_the_clickhouse_password_writes_through_an_exclusive_temporary_file(self):
        root = self.roots[0]
        path = self.legacy_env(root)
        real_mkstemp = local_compose.tempfile.mkstemp
        created = []

        def recording_mkstemp(*args, **kwargs):
            descriptor, name = real_mkstemp(*args, **kwargs)
            created.append(Path(name))
            return descriptor, name

        def failing_replace(source, target):
            raise OSError(28, "No space left on device")

        with mock.patch.object(local_compose.tempfile, "mkstemp", recording_mkstemp), \
                mock.patch.object(local_compose.os, "replace", failing_replace):
            with self.assertRaises(OSError):
                local_compose.init_env(path)
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0].parent, path.parent)
        self.assertTrue(created[0].name.startswith(".env."), created[0].name)
        self.assertFalse(created[0].exists(), "the temporary file outlived a failed rename")
        self.assertEqual(path.read_bytes().count(b"\n"), 2, "the two-credential file was changed in place")
        local_compose.init_env(path)
        self.assertEqual(self.env_values(path)[:2], ["a1" * 24, "b2" * 24])

    def test_compose_passes_the_generated_clickhouse_password_not_an_inherited_one(self):
        root = self.roots[0]
        self.call(root, "init-env")
        approved = local_compose.load_env(root / "deploy/local/.env")[0]["LOCAL_CLICKHOUSE_PASSWORD"]
        self.env["LOCAL_CLICKHOUSE_PASSWORD"] = "e" * 48
        self.call(root, "up")
        daemon = json.loads(self.state.read_text())
        self.assertEqual(daemon["projects"][local_compose.project_name(root)]["ch"], approved)

    def test_compose_redacts_the_clickhouse_password(self):
        root = self.roots[0]
        self.call(root, "init-env")
        secret = local_compose.load_env(root / "deploy/local/.env")[0]["LOCAL_CLICKHOUSE_PASSWORD"]
        echo = self.bin / "docker-compose"
        original = echo.read_text()
        self.addCleanup(echo.write_text, original)
        echo.write_text(original.replace("p=a[a.index('--project-name')+1]",
                                         "p=a[a.index('--project-name')+1]\nprint(os.environ.get('LOCAL_CLICKHOUSE_PASSWORD',''));print(os.environ.get('LOCAL_CLICKHOUSE_PASSWORD',''),file=sys.stderr)"))
        result = local_compose.compose(root, "ps", environ=self.env)
        self.assertNotIn(secret, result.stdout + result.stderr)
        self.assertIn("[REDACTED]", result.stdout)

    # the Kafka profile's SASL password.
    THREE = ("LOCAL_POSTGRES_PASSWORD=" + "a1" * 24 + "\nLOCAL_VALKEY_PASSWORD=" + "b2" * 24
             + "\nLOCAL_CLICKHOUSE_PASSWORD=" + "c3" * 24 + "\n").encode("ascii")

    def three_credential_env(self, root):
        path = root / "deploy/local/.env"
        path.write_bytes(self.THREE)
        path.chmod(0o600)
        return path

    def test_init_env_generates_the_kafka_password_with_the_other_three(self):
        root = self.roots[0]
        path = root / "deploy/local/.env"
        self.call(root, "init-env")
        values = self.env_values(path)
        kafka = local_compose.load_env(path)[0]["LOCAL_KAFKA_PASSWORD"]
        self.assertEqual(kafka, values[3])
        # The Compose kafka service quotes it into a JAAS line and refuses anything outside this set.
        self.assertRegex(kafka, r"^[A-Za-z0-9._~-]+$")
        # Written only to the gitignored deploy/local/.env: no other file of the tree holds it.
        holders = [str(f.relative_to(root)) for f in root.rglob("*") if f.is_file() and not f.is_symlink() and kafka.encode() in f.read_bytes()]
        self.assertEqual(holders, ["deploy/local/.env"])
        ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        self.assertIn(".env", ignored)
        self.assertNotIn("LOCAL_KAFKA_PASSWORD", (ROOT / "deploy/local/.env.example").read_text(encoding="utf-8"))

    def test_three_credential_env_is_refused_until_init_env_adds_the_kafka_password(self):
        root = self.roots[0]
        path = self.three_credential_env(root)
        self.call(root, "check-env", ok=False)
        self.call(root, "up", ok=False)
        self.call(root, "init-env")
        values = self.env_values(path)
        # The first three lines are kept byte for byte; only the Kafka password is new.
        self.assertTrue(path.read_bytes().startswith(self.THREE))
        self.assertEqual(values[:3], ["a1" * 24, "b2" * 24, "c3" * 24])
        info = path.lstat()
        self.assertEqual((stat.S_IMODE(info.st_mode), info.st_nlink), (0o600, 1))
        self.assertEqual(sorted(p.name for p in path.parent.iterdir() if p.name.startswith(".env")), sorted([".env", *local_compose.KEY_FILES, *local_compose.SCIM_FILES, *local_compose.LICENCE_FILES]))
        self.call(root, "check-env")
        self.call(root, "init-env")
        self.assertEqual(self.env_values(path), values)

    def test_init_env_refuses_a_symlinked_three_credential_env(self):
        root = self.roots[0]
        target = self.base / "outside3.env"
        target.write_bytes(self.THREE)
        target.chmod(0o600)
        path = root / "deploy/local/.env"
        path.symlink_to(target)
        self.call(root, "init-env", ok=False)
        self.assertTrue(path.is_symlink())
        self.assertEqual(target.read_bytes(), self.THREE)

    def test_adding_the_kafka_password_writes_through_an_exclusive_temporary_file(self):
        root = self.roots[0]
        path = self.three_credential_env(root)
        real_mkstemp = local_compose.tempfile.mkstemp
        created = []

        def recording_mkstemp(*args, **kwargs):
            descriptor, name = real_mkstemp(*args, **kwargs)
            created.append(Path(name))
            return descriptor, name

        def failing_replace(source, target):
            raise OSError(28, "No space left on device")

        with mock.patch.object(local_compose.tempfile, "mkstemp", recording_mkstemp), \
                mock.patch.object(local_compose.os, "replace", failing_replace):
            with self.assertRaises(OSError):
                local_compose.init_env(path)
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0].parent, path.parent)
        self.assertFalse(created[0].exists(), "the temporary file outlived a failed rename")
        self.assertEqual(path.read_bytes(), self.THREE, "the three-credential file was changed in place")
        local_compose.init_env(path)
        self.assertEqual(self.env_values(path)[:3], ["a1" * 24, "b2" * 24, "c3" * 24])

    def test_ui_gets_the_demo_agent_origin_only_for_the_plain_local_demo(self):
        # the Agent runs page's control forwards to the demo agent's unauthenticated endpoint,
        # so `up` hands the UI the agent's origin only with the demo profile and DEMO_PUBLIC_URL at
        # its default. Behind a public hostname the UI gets the reason instead and no origin; without
        # the demo profile neither; an inherited value never leaks in; no other action sets either.
        root = self.roots[0]
        self.call(root, "init-env")
        origin, off = {"LOCAL_UI_DEMO_AGENT_ORIGIN": "http://demo-agent:8445"}, {"LOCAL_UI_DEMO_AGENT_OFF": "public-hostname"}
        names = ("COMPOSE_PROFILES", "DEMO_PUBLIC_URL", "DEMO_OIDC_PUBLIC_URL", "LOCAL_UI_DEMO_AGENT_ORIGIN", "LOCAL_UI_DEMO_AGENT_OFF")
        for name in names:
            self.addCleanup(self.env.pop, name, None)

        def ui_agent(action, profiles, public=None, oidc=None, inherited=False):
            for name in names:
                self.env.pop(name, None)
            self.env["COMPOSE_PROFILES"] = profiles
            if public is not None:
                self.env["DEMO_PUBLIC_URL"] = public
            if oidc is not None:
                self.env["DEMO_OIDC_PUBLIC_URL"] = oidc
            if inherited:
                self.env.update(LOCAL_UI_DEMO_AGENT_ORIGIN="http://inherited.example:1", LOCAL_UI_DEMO_AGENT_OFF="inherited")
            self.call(root, action)
            call = json.loads(self.state.read_text())["calls"][-1]
            self.assertEqual(call["action"], action)
            return call["ui_agent"]

        for inherited in (False, True):
            with self.subTest(inherited=inherited):
                # The plain local demo: the origin, and nothing says "off".
                self.assertEqual(ui_agent("up", "demo", inherited=inherited), origin)
                self.assertEqual(ui_agent("up", "clickhouse,demo", inherited=inherited), origin)
                # The default spelled out (one trailing slash is dropped) is still the plain local demo.
                self.assertEqual(ui_agent("up", "demo", public="http://localhost:3000", inherited=inherited), origin)
                self.assertEqual(ui_agent("up", "demo", public="http://localhost:3000/", inherited=inherited), origin)
                # A public hostname, or any origin but the default: no origin, and the reason.
                for public in ("https://demo.example.com", "http://localhost:3001", "http://127.0.0.1:3000", "https://localhost:3000"):
                    self.assertEqual(ui_agent("up", "demo", public=public, oidc="https://oidc.demo.example.com", inherited=inherited), off, public)
                # Without the demo profile: neither, with or without a public hostname.
                for profiles in ("", "object-store", "agent"):
                    self.assertEqual(ui_agent("up", profiles, inherited=inherited), {}, profiles)
                    self.assertEqual(ui_agent("up", profiles, public="https://demo.example.com", inherited=inherited), {}, profiles)
                # Only `up` creates containers: no other action passes either name.
                self.assertEqual(ui_agent("ps", "demo", inherited=inherited), {})
                self.assertEqual(ui_agent("down", "demo", inherited=inherited), {})
        # The public hostname may also come from deploy/local/.env.demo: the control is off just the same.
        (root / "deploy/local/.env.demo").write_text("DEMO_PUBLIC_URL=https://file.example.com\n")
        self.assertEqual(ui_agent("up", "demo"), off)
        (root / "deploy/local/.env.demo").unlink()
        self.assertEqual(ui_agent("up", "demo"), origin)
        # The agent's ids play no part: the first `up` of a demo (before the seed) already sets the
        # origin, so the second `up`, which starts the agent, does not change the UI's container.
        self.assertIsNone(local_compose.read_agent_ids(root))
        # The origin is the agent's service name and container port, a name the agent's Host check accepts.
        self.assertEqual((local_compose.UI_AGENT_ORIGIN_KEY, local_compose.UI_AGENT_ORIGIN, local_compose.UI_AGENT_OFF_KEY, local_compose.UI_AGENT_OFF_PUBLIC),
                         ("LOCAL_UI_DEMO_AGENT_ORIGIN", "http://demo-agent:8445", "LOCAL_UI_DEMO_AGENT_OFF", "public-hostname"))
        agent = self.compose_doc()["services"]["demo-agent"]
        self.assertEqual((agent["environment"]["DEMO_AGENT_ADDR"], agent["ports"]), ("0.0.0.0:8445", ["127.0.0.1:18445:8445"]))
        hosts = re.search(r'^HOSTS = \(([^)]*)\)$', (ROOT / "examples/attach-langgraph/demo_agent/server.py").read_text(), re.M)
        self.assertIn('"demo-agent"', hosts[1].split(", "))
        # Nothing new can reach the agent: it and the UI were already on these two networks, and the
        # agent's one published port is still the host loopback's.
        self.assertEqual((agent["networks"], self.compose_doc()["services"]["ui"]["networks"]), (["local", "edge"], ["local", "edge"]))

    def test_public_urls_default_to_the_local_origins(self):
        # demo-public-url: unset, compose gets exactly the URLs the stack always had, and an
        # inherited value of a derived name never leaks in.
        root = self.roots[0]
        self.call(root, "init-env")
        project = local_compose.project_name(root)
        for name in ("DEMO_PUBLIC_URL", "DEMO_OIDC_PUBLIC_URL"):
            self.env.pop(name, None)
        self.env.update(LOCAL_PUBLIC_BASE_URL="https://inherited.example", LOCAL_OIDC_ISSUER="https://inherited.example/local")
        try:
            self.call(root, "up")
        finally:
            self.env.pop("LOCAL_PUBLIC_BASE_URL"), self.env.pop("LOCAL_OIDC_ISSUER")
        state = json.loads(self.state.read_text())["projects"][project]
        self.assertEqual((state["public_base"], state["oidc_issuer"]), ("http://localhost:3000", "http://oidc.localhost:18090/local"))
        self.assertEqual(self.call(root, "public-urls").stdout.splitlines(), [
            "DEMO_PUBLIC_URL=http://localhost:3000 (default)", "DEMO_OIDC_PUBLIC_URL=http://oidc.localhost:18090 (default)",
            "CONTROL_API_PUBLIC_BASE_URL=http://localhost:3000", "CONTROL_API_OIDC_ISSUER=http://oidc.localhost:18090/local"])

    def test_public_urls_from_the_environment_and_from_env_demo(self):
        # demo-public-url: DEMO_PUBLIC_URL becomes control-api's public base and DEMO_OIDC_PUBLIC_URL
        # plus /local its issuer; the environment wins over deploy/local/.env.demo, which wins over the default.
        root = self.roots[0]
        self.call(root, "init-env")
        project = local_compose.project_name(root)
        self.env.update(DEMO_PUBLIC_URL="https://demo.example.com", DEMO_OIDC_PUBLIC_URL="https://oidc.demo.example.com/")
        try:
            self.call(root, "up")
            state = json.loads(self.state.read_text())["projects"][project]
            self.assertEqual((state["public_base"], state["oidc_issuer"]), ("https://demo.example.com", "https://oidc.demo.example.com/local"))
            (root / "deploy/local/.env.demo").write_text("# public hostname\nDEMO_PUBLIC_URL=https://file.example.com\n\nDEMO_OIDC_PUBLIC_URL='https://oidc-file.example.com'\n")
            self.call(root, "up")
            state = json.loads(self.state.read_text())["projects"][project]
            self.assertEqual(state["public_base"], "https://demo.example.com", "the environment wins over .env.demo")
            self.env.pop("DEMO_PUBLIC_URL"), self.env.pop("DEMO_OIDC_PUBLIC_URL")
            self.call(root, "up")
            state = json.loads(self.state.read_text())["projects"][project]
            self.assertEqual((state["public_base"], state["oidc_issuer"]), ("https://file.example.com", "https://oidc-file.example.com/local"))
            self.assertIn("DEMO_PUBLIC_URL=https://file.example.com (deploy/local/.env.demo)", self.call(root, "public-urls").stdout.splitlines())
        finally:
            self.env.pop("DEMO_PUBLIC_URL", None), self.env.pop("DEMO_OIDC_PUBLIC_URL", None)

    def test_a_bad_public_url_refuses_up_but_not_down(self):
        root = self.roots[0]
        self.call(root, "init-env")
        project = local_compose.project_name(root)
        self.call(root, "up")
        for bad in ("http://demo.example.com", "https://demo.example.com/app", "https://Dev-Test.example", "ftp://x.example",
                    "https://user@x.example", "https://x.example:0", "demo.example.com"):
            with self.subTest(bad=bad):
                self.env["DEMO_PUBLIC_URL"] = bad
                result = self.call(root, "up", ok=False)
                self.assertIn("DEMO_PUBLIC_URL must", result.stderr)
        self.call(root, "down")
        self.assertNotIn(project, json.loads(self.state.read_text())["projects"])
        self.env.pop("DEMO_PUBLIC_URL")
        (root / "deploy/local/.env.demo").write_text("DEMO_PUBLIC_URL=https://x.example\nLOCAL_POSTGRES_PASSWORD=x\n")
        self.assertIn("only DEMO_PUBLIC_URL and DEMO_OIDC_PUBLIC_URL may be set there", self.call(root, "up", ok=False).stderr)

    def test_public_origin_accepts_origins_only(self):
        good = {"https://demo.example.com": "https://demo.example.com", "https://demo.example.com/": "https://demo.example.com",
                "https://demo.example.com:8443": "https://demo.example.com:8443", "http://localhost:3000": "http://localhost:3000",
                "http://oidc.localhost:18090": "http://oidc.localhost:18090", "http://127.0.0.1:3000": "http://127.0.0.1:3000"}
        for value, want in good.items():
            self.assertEqual(local_compose.public_origin("DEMO_PUBLIC_URL", value), want)
        for value in ("", "https://", "https://x.example//", "https://x.example/local", "https://x.example?a=b", "https://x.example#f",
                      "https://-x.example", "https://x.example:65536", "http://demo.example.com", " https://x.example"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                local_compose.public_origin("DEMO_PUBLIC_URL", value)
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "deploy/local").mkdir(parents=True)
            urls, sources = local_compose.public_urls(temp, {"DEMO_OIDC_PUBLIC_URL": "https://oidc.demo.example.com", "DEMO_PUBLIC_URL": ""})
            self.assertEqual(urls["CONTROL_API_OIDC_ISSUER"], "https://oidc.demo.example.com/local")
            self.assertEqual(sources, {"DEMO_PUBLIC_URL": "default", "DEMO_OIDC_PUBLIC_URL": "environment"})
            (Path(temp) / "deploy/local/.env.demo").write_text("DEMO_PUBLIC_URL=https://a.example\nDEMO_PUBLIC_URL=https://b.example\n")
            with self.assertRaisesRegex(ValueError, "set twice"):
                local_compose.public_urls(temp, {})

    def test_compose_passes_the_generated_kafka_password_not_an_inherited_one(self):
        root = self.roots[0]
        self.call(root, "init-env")
        approved = local_compose.load_env(root / "deploy/local/.env")[0]["LOCAL_KAFKA_PASSWORD"]
        self.env["LOCAL_KAFKA_PASSWORD"] = "f" * 48
        self.call(root, "up")
        daemon = json.loads(self.state.read_text())
        self.assertEqual(daemon["projects"][local_compose.project_name(root)]["kf"], approved)

    def test_compose_redacts_the_kafka_password(self):
        root = self.roots[0]
        self.call(root, "init-env")
        secret = local_compose.load_env(root / "deploy/local/.env")[0]["LOCAL_KAFKA_PASSWORD"]
        echo = self.bin / "docker-compose"
        original = echo.read_text()
        self.addCleanup(echo.write_text, original)
        echo.write_text(original.replace("p=a[a.index('--project-name')+1]",
                                         "p=a[a.index('--project-name')+1]\nprint(os.environ.get('LOCAL_KAFKA_PASSWORD',''));print(os.environ.get('LOCAL_KAFKA_PASSWORD',''),file=sys.stderr)"))
        result = local_compose.compose(root, "ps", environ=self.env)
        self.assertNotIn(secret, result.stdout + result.stderr)
        self.assertIn("[REDACTED]", result.stdout)
        self.assertIn("[REDACTED]", result.stderr)

    def test_swapping_env_between_validation_and_launch_fails_closed(self):
        root = self.roots[0]
        self.call(root, "init-env")
        path = root / "deploy/local/.env"
        original = local_compose.load_env(path)[0]
        real_load = local_compose.load_env

        def swap_after_read(*args, **kwargs):
            credential = real_load(*args, **kwargs)
            path.unlink()
            path.write_text("".join(key + "=" + fill * (2 * local_compose.env_key_bytes(key)) + "\n" for key, fill in zip(local_compose.ENV_KEYS, "bcfabcfabc", strict=True)))
            path.chmod(0o600)
            return credential

        with mock.patch.object(local_compose, "load_env", side_effect=swap_after_read):
            self.assertRaises(ValueError, local_compose.compose, root, "up", environ=self.env)
        self.assertFalse(self.state.exists())
        self.assertNotEqual(original["LOCAL_POSTGRES_PASSWORD"], local_compose.load_env(path)[0]["LOCAL_POSTGRES_PASSWORD"])

    def test_rewriting_env_in_place_between_validation_and_launch_fails_closed(self):
        # Same inode, different bytes, still 0600: what ext4 inode reuse looks like on any filesystem.
        root = self.roots[0]
        self.call(root, "init-env")
        path = root / "deploy/local/.env"
        real_load = local_compose.load_env
        inodes = []

        def rewrite_after_read(*args, **kwargs):
            credential = real_load(*args, **kwargs)
            inodes.append(path.stat().st_ino)
            path.write_text("".join(key + "=" + fill * (2 * local_compose.env_key_bytes(key)) + "\n" for key, fill in zip(local_compose.ENV_KEYS, "bcfabcfabc", strict=True)))
            path.chmod(0o600)
            return credential

        original = real_load(path)[0]
        with mock.patch.object(local_compose, "load_env", side_effect=rewrite_after_read):
            self.assertRaises(ValueError, local_compose.compose, root, "up", environ=self.env)
        self.assertEqual(inodes, [path.stat().st_ino])
        self.assertFalse(self.state.exists())
        self.assertNotEqual(original["LOCAL_POSTGRES_PASSWORD"], real_load(path)[0]["LOCAL_POSTGRES_PASSWORD"])

    def test_inherited_credential_override_cannot_replace_validated_bytes(self):
        root = self.roots[0]
        self.call(root, "init-env")
        approved = local_compose.load_env(root / "deploy/local/.env")[0]["LOCAL_POSTGRES_PASSWORD"]
        self.env["LOCAL_POSTGRES_PASSWORD"] = "d" * 48
        self.call(root, "up")
        daemon = json.loads(self.state.read_text())
        self.assertEqual(daemon["projects"][local_compose.project_name(root)]["pg"], approved)

    def test_edit_without_rebuild_rejects_running_image_labels(self):
        # F17: control-api, ui, migrate and temporal-bootstrap always; worker-temporal with the
        # demo profile (an edit only it builds is caught only when it runs).
        # with the demo profile also tool-gw (and the demo policy it mounts), demo-tools and
        # the built local-svid image.: and the built audit-archive image.
        for name, profiles in (("cmd/control-api/main.go", ""), ("ui/app/page.tsx", ""), ("console/app/page.tsx", ""), ("cmd/migrate/main.go", ""),
                               ("internal/shared/migrate/fixture.go", ""), ("cmd/worker-temporal/main.go", ""),
                               ("cmd/worker-temporal/main.go", "demo"), ("cmd/tool-gw/main.go", "demo"),
                               (local_compose.DEMO_POLICY_FILE, "demo"), ("cmd/demo-tools/main.go", "demo"), ("cmd/local-svid/main.go", "demo"),
                               ("cmd/audit-archive/main.go", "demo")):
            with self.subTest(name=name, profiles=profiles):
                root = self.fixture(name.replace("/", "-") + "-" + (profiles or "default"))
                self.env["COMPOSE_PROFILES"] = profiles
                self.call(root, "init-env")
                self.call(root, "up")
                self.call(root, "verify-images")
                with (root / name).open("a") as file:
                    file.write("// edited without build\n")
                self.call(root, "verify-images", ok=False)
        self.env.pop("COMPOSE_PROFILES")

    def test_worker_label_checked_only_when_the_demo_profile_runs(self):
        root = self.roots[0]
        self.call(root, "init-env")
        self.call(root, "up")
        project = local_compose.project_name(root)
        daemon = json.loads(self.state.read_text())
        daemon["projects"][project]["profiles"] = "demo"
        self.state.write_text(json.dumps(daemon))
        # The demo worker container now "runs" with the right label: still verified.
        self.call(root, "verify-images")
        daemon["projects"][project]["worker"] = "0" * 64
        self.state.write_text(json.dumps(daemon))
        self.call(root, "verify-images", ok=False)  # temporal-bootstrap shares the worker label
        self.env["COMPOSE_PROFILES"] = "demo"
        daemon["projects"][project]["profiles"] = ""
        daemon["projects"][project]["worker"] = local_compose.source_hashes(root)["worker"]
        self.state.write_text(json.dumps(daemon))
        # The demo profile is requested but no worker-temporal container runs: refused.
        self.call(root, "verify-images", ok=False)
        self.env.pop("COMPOSE_PROFILES")

    def test_demo_images_are_built_and_checked_only_with_the_demo_profile(self):
        # `up` with the demo profile first builds the image of the service it never starts
        # (local-svid, profile svid) with the same source label, then starts the stack; verify-images
        # then checks the tool-gw and demo-tools containers and the built local-svid image. Without
        # the demo profile nothing is built for it and none of the three is checked.
        root = self.roots[0]
        self.call(root, "init-env")
        project = local_compose.project_name(root)
        self.call(root, "up")
        state = json.loads(self.state.read_text())
        self.assertEqual([call["action"] for call in state["calls"]], ["up"])
        self.assertNotIn("built", state)
        self.call(root, "verify-images")
        with (root / "cmd/tool-gw/main.go").open("a") as file:  # an image the default profile never builds
            file.write("// edited without build\n")
        self.call(root, "verify-images")
        self.env["COMPOSE_PROFILES"] = "demo"
        self.addCleanup(self.env.pop, "COMPOSE_PROFILES", None)
        self.call(root, "verify-images", ok=False)  # the demo profile is requested but its images are not these
        self.state.unlink()
        self.call(root, "up")
        state = json.loads(self.state.read_text())
        build, up = state["calls"]
        hashes = local_compose.source_hashes(root)
        labels = {"LOCAL_" + kind.upper() + "_SOURCE_SHA256": value for kind, value in hashes.items()}
        # the two services `up` never starts are built in one step, each under its own profile.
        self.assertEqual(build["argv"], ["--profile", "svid", "--profile", "archive", "build", "local-svid", "audit-archive"])
        self.assertEqual(up["argv"], ["up", "-d", "--build", "--wait"])
        self.assertEqual((build["labels"], up["labels"]), (labels, labels))
        self.assertEqual(len(set(hashes.values())), len(local_compose.LABELS))
        self.assertEqual(state["built"], {project: {"localsvid": hashes["localsvid"], "auditarchive": hashes["auditarchive"]}})
        self.assertEqual({kind: state["projects"][project][kind] for kind in ("toolgw", "demotools", "localsvid", "auditarchive")},
                         {kind: hashes[kind] for kind in ("toolgw", "demotools", "localsvid", "auditarchive")})
        self.call(root, "verify-images")
        for kind in ("toolgw", "demotools", "localsvid", "auditarchive"):
            with self.subTest(kind=kind):
                daemon = json.loads(self.state.read_text())
                daemon["projects"][project][kind] = "0" * 64
                self.state.write_text(json.dumps(daemon))
                self.call(root, "verify-images", ok=False)
                daemon["projects"][project][kind] = hashes[kind]
                self.state.write_text(json.dumps(daemon))
                self.call(root, "verify-images")
        # A failed build of the mint image fails `up` before anything is started.
        self.call(root, "down")
        self.state.unlink()
        self.env["FAKE_DOCKER_FAIL_BUILD"] = "1"
        self.addCleanup(self.env.pop, "FAKE_DOCKER_FAIL_BUILD", None)
        result = self.call(root, "up", ok=False)
        self.assertIn("build failed", result.stderr)
        self.assertFalse(self.state.exists(), "up ran after the mint image failed to build")

    def test_run_starts_only_the_mint_tool_as_a_one_off_container(self):
        # `run local-svid <arguments>` is `docker-compose --profile svid run --rm --no-deps -T
        # local-svid <arguments>`: one container, removed on exit, no dependency started, no TTY. The
        # token it prints passes through on stdout and its warning on stderr; credentials are
        # redacted from both as for every action. No other service and no option before the service.
        root = self.roots[0]
        self.call(root, "init-env")
        mint = ["local-svid", "--once", "--stdout", "--tenant-id", self.DEMO_TENANT, "--agent-id", "018f6b2a-7c3e-7a11-8b4d-00000000a9e7"]
        result = self.call(root, "run", *mint)
        self.assertEqual(result.stdout, "fake.agent.jwt-svid\n")
        self.assertEqual(result.stderr, "local-svid: WARN: fake warning\n")
        [call] = json.loads(self.state.read_text())["calls"]
        self.assertEqual(call["argv"], ["--profile", "svid", "run", "--rm", "--no-deps", "-T", *mint])
        self.assertEqual(set(call["labels"].values()), {"0" * 64})  # run builds nothing: no source label
        self.assertEqual(json.loads(self.state.read_text())["projects"], {})  # nothing was brought up
        for refused in ([], ["tool-gw"], ["postgres", "psql"], ["--entrypoint", "/bin/sh", "local-svid"], ["-e", "LOCAL_SVID_ENVIRONMENT=prod", "local-svid"],
                        ["--rm", "local-svid"], ["local-svid "], ["Local-Svid"]):
            with self.subTest(arguments=refused):
                before = self.state.read_text()
                denied = self.call(root, "run", *refused, ok=False)
                self.assertIn("run starts only local-svid, audit-archive: run <service> [arguments of the tool]", denied.stderr)
                self.assertEqual(self.state.read_text(), before, "Compose ran for a refused run")
        # the audit archive job is the second and last such service, under its own profile; what
        # follows its name is the job's own arguments, and its summary passes through on stdout.
        self.assertEqual(local_compose.RUN_SERVICES, ("local-svid", "audit-archive"))
        self.assertEqual(local_compose.RUN_PROFILES, {"local-svid": "svid", "audit-archive": "archive"})
        export = ["audit-archive", "export", "--tenant", self.DEMO_TENANT, "--principal", "018f6b2a-7c3e-7a11-9b4d-00000000d0a9", "--environment", "local"]
        result = self.call(root, "run", *export)
        self.assertEqual(json.loads(result.stdout), {"Segments": None, "Events": 0})
        call = json.loads(self.state.read_text())["calls"][-1]
        self.assertEqual(call["argv"], ["--profile", "archive", "run", "--rm", "--no-deps", "-T", *export])
        self.assertEqual(set(call["labels"].values()), {"0" * 64})
        self.assertEqual(json.loads(self.state.read_text())["projects"], {})
        for refused in (["--entrypoint", "/bin/sh", "audit-archive"], ["audit-archive "], ["Audit-Archive"], ["-e", "AUDIT_ARCHIVE_S3_BUCKET=other", "audit-archive"]):
            with self.subTest(arguments=refused):
                before = self.state.read_text()
                denied = self.call(root, "run", *refused, ok=False)
                self.assertIn("run starts only local-svid, audit-archive", denied.stderr)
                self.assertEqual(self.state.read_text(), before, "Compose ran for a refused run")
        self.assertRaises(ValueError, local_compose.compose, root, "run", ["tool-gw"], environ=self.env)
        # The generated credentials are validated first and redacted, as for every action.
        echo = self.bin / "docker-compose"
        original = echo.read_text()
        self.addCleanup(echo.write_text, original)
        echo.write_text(original.replace("p=a[a.index('--project-name')+1]",
                                         "p=a[a.index('--project-name')+1]\nprint(os.environ.get('LOCAL_DEMO_TOOLS_SIGNING_KEY',''));print(os.environ.get('LOCAL_HITL_TOKEN_KEY',''),file=sys.stderr)"))
        credentials = local_compose.load_env(root / "deploy/local/.env")[0]
        leaked = local_compose.compose(root, "run", mint, environ=self.env)
        for value in credentials.values():
            self.assertNotIn(value, leaked.stdout + leaked.stderr)
        self.assertEqual(leaked.stdout, "[REDACTED]\nfake.agent.jwt-svid\n")
        self.assertIn("[REDACTED]", leaked.stderr)
        (root / "deploy/local/.env.local-issuer.pem").chmod(0o644)
        self.call(root, "run", *mint, ok=False)

    def test_rebuild_recreates_one_listed_service_without_its_dependencies(self):
        # `rebuild <service>` is `up -d --build --no-deps --wait <service>` with the same environment, source
        # labels and profiles as `up`, for one service of a fixed list; nothing else is rebuilt or recreated.
        root = self.roots[0]
        self.call(root, "init-env")
        self.call(root, "up")
        before = len(json.loads(self.state.read_text())["calls"])
        self.call(root, "rebuild", "ui")
        [call] = json.loads(self.state.read_text())["calls"][before:]
        self.assertEqual(call["argv"], ["up", "-d", "--build", "--no-deps", "--wait", "ui"])
        self.assertNotEqual(call["labels"]["LOCAL_UI_SOURCE_SHA256"], "0" * 64)  # built from this checkout, like up
        self.assertIn("ui", local_compose.REBUILD_SERVICES)
        for refused in ([], ["postgres"], ["ui", "tool-gw"], ["--no-deps", "ui"], ["ui "], ["UI"], ["local-svid"]):
            with self.subTest(arguments=refused):
                state = self.state.read_text()
                denied = self.call(root, "rebuild", *refused, ok=False)
                self.assertIn("rebuild takes exactly one of", denied.stderr)
                self.assertEqual(self.state.read_text(), state, "Compose ran for a refused rebuild")
        up_sh = (ROOT / local_compose.DEMO_UP).read_text()
        self.assertIn('"${compose[@]}" rebuild', up_sh)

    def test_generated_ui_outputs_do_not_invalidate_source_binding(self):
        root = self.roots[0]
        original = local_compose.source_hashes(root)
        for folder in (".next", "node_modules", "artifacts"):
            generated = root / "ui/app" / folder
            generated.mkdir()
            (generated / "output.js").write_text("not copied into image")
        self.assertEqual(original, local_compose.source_hashes(root))

    @unittest.skipUnless((ROOT / ".github/workflows/ci.yml").is_file(), "this tree has no CI workflow ci.yml")
    def test_ci_matrix_runs_live_stack_with_unconditional_cleanup(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("  local-stack:\n", workflow)
        job = re.split(r"\n  [a-zA-Z][\w-]*:\n", workflow.split("  local-stack:\n", 1)[1], maxsplit=1)[0]
        for required in ("ubuntu-24.04", "ubuntu-24.04-arm", "scripts/provision_toolchain.sh", "make up", "make seed-dev", "make smoke-local", "if: always()", "make down", "local-smoke/smoke.json", "scripts/test_local_compose.py"):
            self.assertIn(required, job)
        self.assertGreaterEqual(job.count("make seed-dev"), 2)

    def binding_fixture(self, root=None):
        root = self.roots[0] if root is None else root
        for name in ("README.md", ".github/workflows/ci.yml"):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("committed " + name + "\n")
        names = ["README.md", ".github/workflows/ci.yml", "cmd/control-api/main.go", "ui/app/page.tsx"]
        committed = {name: (root / name).read_bytes() for name in names}
        labels = local_compose.source_hashes(root)
        observed = {"control-api": {"source_label_sha256": labels["go"]}, "ui": {"source_label_sha256": labels["ui"]}}
        return root, names, committed, observed

    def commit_temp_git(self, root, message):
        env = dict(os.environ, PATH=self.real_git_path)
        if not (root / ".git").exists():
            subprocess.run(["git", "init", "--quiet"], cwd=root, env=env, capture_output=True, check=True)
        subprocess.run(["git", "add", "-A"], cwd=root, env=env, capture_output=True, check=True)
        subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--quiet", "-m", message], cwd=root, env=env, capture_output=True, check=True)
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, env=env, text=True).strip()

    def binding_result(self, root, names, committed, observed, previous=None, head="a" * 40):
        hashes = {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in names}
        with mock.patch.object(local_compose, "git_head", return_value=head), \
             mock.patch.object(local_compose, "git_blob", side_effect=lambda _root, _commit, name: committed.get(name)), \
             mock.patch.object(local_compose, "is_ancestor", return_value=True):
            return local_compose.commit_binding(root, hashes, observed, previous)

    def test_committed_source_ignores_artifact_and_private_env(self):
        root, names, committed, observed = self.binding_fixture()
        env = root / "deploy/local/.env"
        env.write_text("mock-only-private\n")
        env.chmod(0o600)
        artifact = root / TRACKED_SMOKE
        artifact.parent.mkdir(parents=True)
        artifact.write_text("{}")
        result = self.binding_result(root, names, committed, observed)
        self.assertEqual(result["source_binding"], "commit_bound")
        self.assertEqual(result["implementation_commit"], "a" * 40)
        self.assertEqual(result["mismatched_paths"], [])

    def test_changed_doc_or_ci_file_is_provisional_even_if_images_match(self):
        for name in ("README.md", ".github/workflows/ci.yml"):
            with self.subTest(name=name):
                root, names, committed, observed = self.binding_fixture()
                (root / name).write_text("locally edited without rebuild\n")
                result = self.binding_result(root, names, committed, observed)
                self.assertEqual(result["source_binding"], "provisional_uncommitted")
                self.assertIsNone(result["implementation_commit"])
                self.assertEqual(result["mismatched_paths"], [name])

    def test_untracked_build_input_prevents_commit_binding_even_if_rebuilt(self):
        for name in ("cmd/control-api/extra.go", "ui/lib/extra.ts"):
            with self.subTest(name=name):
                root, names, committed, observed = self.binding_fixture(self.fixture(name.replace("/", "-")))
                (root / name).write_text("untracked source\n")
                self.assertRaises(ValueError, local_compose.evidence_source_files, root)
                self.assertRaises(ValueError, local_compose.commit_binding, root, {item: hashlib.sha256((root / item).read_bytes()).hexdigest() for item in names}, observed)

    def test_qa_artifact_only_head_keeps_recorded_implementation_commit(self):
        root, names, committed, observed = self.binding_fixture()
        previous = {"source_binding": "commit_bound", "implementation_commit": "a" * 40,
                    "source_sha256": {name: hashlib.sha256(content).hexdigest() for name, content in committed.items()}}
        result = self.binding_result(root, names, committed, observed, previous, head="b" * 40)
        self.assertEqual(result["source_binding"], "commit_bound")
        self.assertEqual(result["implementation_commit"], "a" * 40)
        self.assertEqual(result["head_commit"], "b" * 40)

    def test_image_source_label_mismatch_never_binds_commit(self):
        root, names, committed, observed = self.binding_fixture()
        observed["ui"]["source_label_sha256"] = "0" * 64
        result = self.binding_result(root, names, committed, observed)
        self.assertEqual(result["source_binding"], "provisional_uncommitted")
        self.assertIsNone(result["implementation_commit"])

    def test_deleted_tracked_copy_input_cannot_be_rebuilt_or_verified(self):
        root = self.roots[0]
        self.call(root, "init-env")
        self.call(root, "up")
        (root / "cmd/control-api/main.go").unlink()
        self.call(root, "up", ok=False)
        self.call(root, "verify-images", ok=False)

    def test_new_untracked_copy_input_cannot_be_rebuilt(self):
        root = self.roots[0]
        self.call(root, "init-env")
        (root / "ui/app/untracked.tsx").write_text("new untracked copied source\n")
        self.call(root, "up", ok=False)

    def test_tracked_runtime_source_under_generated_exclusion_fails_closed(self):
        root = self.roots[0]
        generated = root / "ui/app/generated/page.tsx"
        generated.parent.mkdir()
        generated.write_text("tracked runtime page\n")
        tracked = json.loads((root / ".fake-tracked.json").read_text())
        tracked.append("ui/app/generated/page.tsx")
        (root / ".fake-tracked.json").write_text(json.dumps(tracked))
        self.assertRaises(ValueError, local_compose.source_hashes, root)

    def test_symlink_parent_to_identical_external_blob_is_rejected(self):
        root, names, committed, observed = self.binding_fixture()
        original = (root / ".github/workflows/ci.yml").read_bytes()
        external = self.base / "external"
        (external / "workflows").mkdir(parents=True)
        (external / "workflows/ci.yml").write_bytes(original)
        (root / ".github/workflows/ci.yml").unlink()
        (root / ".github/workflows").rmdir()
        (root / ".github").rmdir()
        (root / ".github").symlink_to(external, target_is_directory=True)
        with mock.patch.object(local_compose, "git_head", return_value="a" * 40), \
             mock.patch.object(local_compose, "git_blob", side_effect=lambda _root, _commit, name: committed.get(name)), \
             mock.patch.object(local_compose, "is_ancestor", return_value=True):
            self.assertRaises(ValueError, local_compose.commit_binding, root, {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in names}, observed)

    def test_docker_exclusions_reject_generated_and_secret_bytes_but_include_source(self):
        for path in (ROOT / ".dockerignore", ROOT / "ui/.dockerignore"):
            self.assertTrue(path.is_file(), str(path))
            rules = path.read_text()
            for part in (".env", "node_modules", ".next", "artifacts", ".superpowers", ".worktrees", ".git", "generated", "secrets"):
                self.assertIn(part, rules)
        root = self.roots[0]
        baseline = local_compose.source_hashes(root)
        (root / "ui/app/.next").mkdir()
        (root / "ui/app/.next/private.js").write_text("never enter build")
        self.assertEqual(local_compose.source_hashes(root), baseline)
        (root / "ui/app/page.tsx").write_text("changed included runtime source\n")
        self.assertNotEqual(local_compose.source_hashes(root)["ui"], baseline["ui"])

    def test_secrets_exact_path_exception_is_scoped_to_go_files_in_that_one_directory(self):
        # allow Go files only in the two exact adapter directories.
        self.assertFalse(local_compose.excluded_from_context("internal/adapters/secrets/provider.go"))
        self.assertTrue(local_compose.excluded_from_context("internal/adapters/secrets/provider.pem"))
        self.assertTrue(local_compose.excluded_from_context("internal/adapters/secrets/config.json"))
        self.assertTrue(local_compose.excluded_from_context("internal/other/secrets/provider.go"))
        self.assertTrue(local_compose.excluded_from_context("secrets/provider.go"))
        self.assertTrue(local_compose.excluded_from_context("internal/adapters/secrets/nested/provider.go"))
        self.assertFalse(local_compose.excluded_from_context("internal/adapters/secrets/vault/client.go"))
        self.assertFalse(local_compose.excluded_from_context("internal/adapters/secrets/vault/vault_test.go"))
        self.assertTrue(local_compose.excluded_from_context("internal/adapters/secrets/vault/token.pem"))
        self.assertTrue(local_compose.excluded_from_context("internal/adapters/secrets/vault/nested/x.go"))

    def test_dockerignore_mirrors_the_secrets_go_exceptions(self):
        lines = (ROOT / ".dockerignore").read_text().splitlines()
        expected = {f"!{directory}/*.go" for directory in local_compose.SECRETS_GO_EXCEPTION_DIRS}
        for line in expected:
            self.assertIn(line, lines)
        self.assertEqual({line for line in lines if line.startswith("!") and "secrets" in line}, expected)

    def test_ui_test_files_are_non_runtime_and_excluded_from_the_ui_image_context(self):
        # the ui image must not type-check test files; they are non-runtime, so excluding them
        # is neither a runtime-source exclusion nor part of the COPY inventory.
        ui_rules = (ROOT / "ui/.dockerignore").read_text().splitlines()
        self.assertIn("**/*.test.ts", ui_rules)
        self.assertIn("**/*.test.tsx", ui_rules)
        self.assertTrue(local_compose.excluded_from_context("ui/components/a2a/CoverageBadge.test.tsx"))
        self.assertTrue(local_compose.excluded_from_context("ui/lib/api/approvals.test.ts"))
        self.assertFalse(local_compose.excluded_from_context("ui/components/a2a/CoverageBadge.tsx"))
        root = self.roots[0]
        spec = root / "ui/components/nav.test.tsx"
        spec.write_text("test only\n")
        tracked = json.loads((root / ".fake-tracked.json").read_text())
        (root / ".fake-tracked.json").write_text(json.dumps([*tracked, "ui/components/nav.test.tsx"]))
        self.assertNotIn("ui/components/nav.test.tsx", local_compose.build_inputs(root)["ui"])

    def test_coverage_exclusion_is_exact_path_so_ui_lib_coverage_source_is_built(self):
        # test-output roots /coverage and ui/coverage stay excluded; a source package that
        # merely has a directory named "coverage" (ui/lib/coverage/mapping.ts) enters the context.
        self.assertFalse(local_compose.excluded_from_context("ui/lib/coverage/mapping.ts"))
        self.assertTrue(local_compose.excluded_from_context("coverage/x"))
        self.assertTrue(local_compose.excluded_from_context("ui/coverage/x"))
        self.assertTrue(local_compose.excluded_from_context("ui/coverage/lcov-report/index.html"))
        rules = (ROOT / ".dockerignore").read_text().splitlines()
        self.assertNotIn("**/coverage", rules)
        self.assertIn("/coverage", rules)
        self.assertIn("ui/coverage", rules)
        ui_rules = (ROOT / "ui/.dockerignore").read_text().splitlines()
        self.assertNotIn("**/coverage", ui_rules)
        self.assertIn("/coverage", ui_rules)

    def test_secrets_go_file_is_built_but_sibling_non_go_file_is_not(self):
        root = self.roots[0]
        pem = root / "internal/adapters/secrets/tls.pem"
        pem.write_text("never enter build\n")
        inputs = local_compose.build_inputs(root)
        self.assertIn("internal/adapters/secrets/fixture.go", inputs["go"])
        self.assertNotIn("internal/adapters/secrets/tls.pem", inputs["go"])
        pem.unlink()

    def test_real_docker_context_excludes_nested_generated_secret_bytes(self):
        if os.environ.get("LOCAL_STACK_CONTEXT_TEST") != "1":
            self.skipTest("set LOCAL_STACK_CONTEXT_TEST=1 for real Docker context test")
        real_path = os.pathsep.join(path for path in self.env["PATH"].split(os.pathsep) if path != str(self.bin))
        docker = shutil.which("docker", path=real_path)
        self.assertIsNotNone(docker)
        for context_name, included in (("root", "cmd/control-api/main.go"), ("ui", "app/page.tsx")):
            with self.subTest(context=context_name):
                context = self.base / (context_name + "-context")
                context.mkdir()
                policy = ROOT / (".dockerignore" if context_name == "root" else "ui/.dockerignore")
                (context / ".dockerignore").write_bytes(policy.read_bytes())
                copied = context / included
                copied.parent.mkdir(parents=True)
                copied.write_text("included runtime source")
                for suffix in (".next", "node_modules", "artifacts", "generated", "secrets"):
                    secret = copied.parent / suffix / "private.txt"
                    secret.parent.mkdir(parents=True)
                    secret.write_text("excluded private bytes")
                for suffix in (".env", ".git/config", *(str(Path(part, "cache")) for part in (".superpowers", ".worktrees"))):
                    secret = context / suffix
                    secret.parent.mkdir(parents=True, exist_ok=True)
                    secret.write_text("excluded private bytes")
                built = subprocess.run([docker, "build", "--quiet", "--no-cache", "--file", "-", str(context)], input="FROM scratch\nCOPY . /ctx\n", capture_output=True, text=True, timeout=120)
                self.assertEqual(built.returncode, 0, built.stderr)
                image = built.stdout.strip()
                try:
                    saved = subprocess.run([docker, "image", "save", image], capture_output=True, timeout=120, check=True).stdout
                    with tarfile.open(fileobj=io.BytesIO(saved)) as archive:
                        manifest = json.load(archive.extractfile("manifest.json"))[0]
                        names = set()
                        for layer in manifest["Layers"]:
                            with tarfile.open(fileobj=archive.extractfile(layer)) as contents:
                                names.update(entry.name.strip("./") for entry in contents.getmembers())
                    self.assertIn("ctx/" + included, names)
                    self.assertFalse(any("private.txt" in name or name.endswith(".env") or ".superpowers" in name or ".worktrees" in name or ".git/" in name for name in names), sorted(names))
                    self.assertNotIn(b"excluded private bytes", saved)
                finally:
                    subprocess.run([docker, "image", "rm", image], capture_output=True, check=True)

    def test_commit_bound_evidence_requires_explicit_rotation_and_archives_old_record(self):
        root, names, committed, observed = self.binding_fixture()
        destination = root / TRACKED_SMOKE
        destination.parent.mkdir(parents=True)
        old = {"source_binding": "commit_bound", "implementation_commit": "a" * 40, "source_sha256": {name: hashlib.sha256(data).hexdigest() for name, data in committed.items()}}
        old_bytes = (json.dumps(old, sort_keys=True) + "\n").encode()
        destination.write_bytes(old_bytes)
        (root / "cmd/control-api/main.go").write_text("new committed and rebuilt API\n")
        committed_b = {name: (root / name).read_bytes() for name in names}
        observed["control-api"]["source_label_sha256"] = local_compose.source_hashes(root)["go"]
        new = {"source_sha256": {name: hashlib.sha256(data).hexdigest() for name, data in committed_b.items()}, "observed_images": observed, "acceptance_decision": "pending_qa_review"}

        def blob(_root, commit, name):
            return (committed if commit == "a" * 40 else committed_b).get(name)

        with mock.patch.object(local_compose, "git_head", return_value="b" * 40), \
             mock.patch.object(local_compose, "git_blob", side_effect=blob), \
             mock.patch.object(local_compose, "is_ancestor", return_value=True):
            self.assertRaises(ValueError, local_compose.persist_smoke_evidence, root, destination, new.copy())
            self.assertEqual(destination.read_bytes(), old_bytes)
            saved = local_compose.persist_smoke_evidence(root, destination, new.copy(), rotate=True)
        self.assertEqual(saved["implementation_commit"], "b" * 40)
        old_hash = hashlib.sha256(old_bytes).hexdigest()
        self.assertEqual((destination.parent / "history" / (old_hash + ".json")).read_bytes(), old_bytes)
        new_hash = hashlib.sha256(destination.read_bytes()).hexdigest()
        link = json.loads((destination.parent / "history" / (old_hash + ".link.json")).read_text())
        self.assertEqual((link["previous_report_sha256"], link["next_report_sha256"]), (old_hash, new_hash))
        with mock.patch.object(local_compose, "git_head", return_value="c" * 40), \
             mock.patch.object(local_compose, "git_blob", side_effect=lambda _root, _commit, name: committed_b.get(name)), \
             mock.patch.object(local_compose, "is_ancestor", return_value=True):
            retained = local_compose.persist_smoke_evidence(root, destination, new.copy())
        self.assertEqual(retained["implementation_commit"], "b" * 40)

    def test_qa_accepted_record_is_never_silently_overwritten(self):
        root, names, committed, observed = self.binding_fixture()
        destination = root / TRACKED_SMOKE
        destination.parent.mkdir(parents=True)
        prior = {"source_binding": "commit_bound", "implementation_commit": "a" * 40,
                 "source_sha256": {name: hashlib.sha256(content).hexdigest() for name, content in committed.items()},
                 "acceptance_decision": "qa_accepted"}
        old_bytes = (json.dumps(prior) + "\n").encode()
        destination.write_bytes(old_bytes)
        report = {"source_sha256": {name: hashlib.sha256(data).hexdigest() for name, data in committed.items()},
                  "observed_images": observed, "acceptance_decision": "pending_qa_review"}
        with mock.patch.object(local_compose, "git_head", return_value="a" * 40), \
             mock.patch.object(local_compose, "git_blob", side_effect=lambda _root, _commit, name: committed.get(name)), \
             mock.patch.object(local_compose, "is_ancestor", return_value=True):
            self.assertEqual(local_compose.commit_binding(root, report["source_sha256"], observed, prior)["mismatched_paths"], [])
            with self.assertRaises(ValueError) as rejected:
                local_compose.persist_smoke_evidence(root, destination, report)
            self.assertIn("accepted evidence cannot be rewritten", str(rejected.exception))
        self.assertEqual(destination.read_bytes(), old_bytes)

    def test_actual_git_deletion_requires_rotation_and_status_only_head_keeps_b(self):
        root = self.fixture("committed-deletion")
        (root / "cmd/control-api/keep.go").write_text("keeps Docker COPY directory present\n")
        with mock.patch.dict(os.environ, {"PATH": self.real_git_path}):
            a = self.commit_temp_git(root, "fixture A")
            names = ["cmd/control-api/main.go", "cmd/control-api/keep.go", "ui/app/page.tsx"]
            a_hashes = {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in names}
            a_labels = local_compose.source_hashes(root)
            observed_a = {"control-api": {"source_label_sha256": a_labels["go"]}, "ui": {"source_label_sha256": a_labels["ui"]}}
            prior_binding = local_compose.commit_binding(root, a_hashes, observed_a)
            self.assertEqual(prior_binding["implementation_commit"], a)
            destination = root / TRACKED_SMOKE
            destination.parent.mkdir(parents=True)
            old_bytes = (json.dumps({**prior_binding, "source_sha256": a_hashes, "acceptance_decision": "pending_qa_review"}, sort_keys=True) + "\n").encode()
            destination.write_bytes(old_bytes)

            subprocess.run(["git", "rm", "--quiet", "cmd/control-api/main.go"], cwd=root, env=dict(os.environ, PATH=self.real_git_path), capture_output=True, check=True)
            b = self.commit_temp_git(root, "fixture B removes copied file")
            b_labels = local_compose.source_hashes(root)
            observed_b = {"control-api": {"source_label_sha256": b_labels["go"]}, "ui": {"source_label_sha256": b_labels["ui"]}}
            report = {"source_sha256": {name: a_hashes[name] for name in names if name != "cmd/control-api/main.go"}, "observed_images": observed_b, "acceptance_decision": "pending_qa_review"}
            with self.assertRaises(ValueError):
                local_compose.persist_smoke_evidence(root, destination, report.copy())
            self.assertEqual(destination.read_bytes(), old_bytes)
            saved = local_compose.persist_smoke_evidence(root, destination, report.copy(), rotate=True)
            self.assertEqual(saved["source_binding"], "commit_bound")
            self.assertEqual(saved["implementation_commit"], b)
            old_hash = hashlib.sha256(old_bytes).hexdigest()
            self.assertEqual((destination.parent / "history" / (old_hash + ".json")).read_bytes(), old_bytes)
            link = json.loads((destination.parent / "history" / (old_hash + ".link.json")).read_text())
            self.assertEqual(link["next_report_sha256"], hashlib.sha256(destination.read_bytes()).hexdigest())

            status = root / "artifacts" / "status-only.txt"
            status.parent.mkdir(parents=True, exist_ok=True)
            status.write_text("QA metadata only\n")
            self.commit_temp_git(root, "fixture C status only")
            retained = local_compose.persist_smoke_evidence(root, destination, report.copy())
            self.assertEqual(retained["implementation_commit"], b)

    def test_actual_git_copied_path_with_space_can_bind(self):
        root = self.fixture("committed-space")
        names = ("ui/components/My Component.tsx", "ui/components/Caf\u00e9 Component.tsx")
        for name in names:
            (root / name).write_text("export default function Component() { return null }\n")
        with mock.patch.dict(os.environ, {"PATH": self.real_git_path}):
            commit = self.commit_temp_git(root, "fixture with space in copied path")
            labels = local_compose.source_hashes(root)
            observed = {"control-api": {"source_label_sha256": labels["go"]}, "ui": {"source_label_sha256": labels["ui"]}}
            result = local_compose.commit_binding(root, {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in names}, observed)
            self.assertEqual(result["source_binding"], "commit_bound")
            self.assertEqual(result["implementation_commit"], commit)

    def test_missing_or_malformed_previous_path_set_fails_closed(self):
        root, names, committed, observed = self.binding_fixture()
        destination = root / TRACKED_SMOKE
        destination.parent.mkdir(parents=True)
        report = {"source_sha256": {name: hashlib.sha256(content).hexdigest() for name, content in committed.items()},
                  "observed_images": observed, "acceptance_decision": "pending_qa_review"}
        for source_map in (None, [], {}, {"ui/app/page.tsx": "not-a-sha256"}):
            with self.subTest(source_map=source_map):
                prior = {"source_binding": "commit_bound", "implementation_commit": "a" * 40}
                if source_map is not None:
                    prior["source_sha256"] = source_map
                old_bytes = (json.dumps(prior) + "\n").encode()
                destination.write_bytes(old_bytes)
                with mock.patch.object(local_compose, "git_head", return_value="a" * 40), \
                     mock.patch.object(local_compose, "git_blob", side_effect=lambda _root, _commit, name: committed.get(name)), \
                     mock.patch.object(local_compose, "is_ancestor", return_value=True):
                    self.assertRaises(ValueError, local_compose.persist_smoke_evidence, root, destination, report.copy(), rotate=True)
                self.assertEqual(destination.read_bytes(), old_bytes)
        valid_prior = {"source_binding": "commit_bound", "implementation_commit": "a" * 40,
                       "source_sha256": report["source_sha256"]}
        old_bytes = (json.dumps(valid_prior) + "\n").encode()
        destination.write_bytes(old_bytes)
        observed["ui"]["source_label_sha256"] = "0" * 64
        with mock.patch.object(local_compose, "git_head", return_value="a" * 40), \
             mock.patch.object(local_compose, "git_blob", side_effect=lambda _root, _commit, name: committed.get(name)), \
             mock.patch.object(local_compose, "is_ancestor", return_value=True):
            self.assertRaises(ValueError, local_compose.persist_smoke_evidence, root, destination, report.copy(), rotate=True)
        self.assertEqual(destination.read_bytes(), old_bytes)

    def test_previous_path_set_rejects_traversal_and_controls_without_leaking_names(self):
        for name in ("/tmp/secret", "../secret", "ui/app/new\nTOKEN=secret.tsx", "ui/app/null\x00.tsx", "ui/app/delete\x7f.tsx"):
            with self.subTest(name=repr(name)):
                with self.assertRaises(ValueError) as rejected:
                    local_compose.source_path_set({name: "0" * 64})
                self.assertNotIn("TOKEN=secret", str(rejected.exception))
                self.assertNotIn("/tmp/secret", str(rejected.exception))

    def test_evidence_ancestor_symlink_cannot_redirect_report_outside_worktree(self):
        root, names, committed, observed = self.binding_fixture()
        outside = self.base / "outside-evidence"
        outside.mkdir()
        (root / "artifacts").symlink_to(outside, target_is_directory=True)
        destination = root / TRACKED_SMOKE
        report = {"source_sha256": {name: hashlib.sha256(data).hexdigest() for name, data in committed.items()},
                  "observed_images": observed, "acceptance_decision": "pending_qa_review"}
        with mock.patch.object(local_compose, "git_head", return_value="a" * 40), \
             mock.patch.object(local_compose, "git_blob", side_effect=lambda _root, _commit, name: committed.get(name)):
            self.assertRaises(ValueError, local_compose.persist_smoke_evidence, root, destination, report)
        self.assertFalse((outside / "local-smoke").exists())

    def test_outside_or_traversal_destination_and_writable_parent_are_rejected(self):
        root, names, committed, observed = self.binding_fixture()
        report = {"source_sha256": {name: hashlib.sha256(data).hexdigest() for name, data in committed.items()},
                  "observed_images": observed, "acceptance_decision": "pending_qa_review"}
        outside = self.base / "outside-smoke.json"
        for destination in (outside, root / "artifacts" / ".." / "outside-smoke.json"):
            with self.subTest(destination=str(destination)):
                self.assertRaises(ValueError, local_compose.persist_smoke_evidence, root, destination, report)
        self.assertFalse(outside.exists())
        parent = root / "artifacts"
        parent.mkdir(mode=0o700)
        parent.chmod(0o777)
        self.assertRaises(ValueError, local_compose.persist_smoke_evidence, root, root / TRACKED_SMOKE, report)
        self.assertFalse((parent / "local-smoke").exists())

    def test_existing_history_hardlink_cannot_be_accepted_even_with_identical_bytes(self):
        root, names, committed, observed = self.binding_fixture()
        destination = root / TRACKED_SMOKE
        destination.parent.mkdir(parents=True)
        old = {"source_binding": "commit_bound", "implementation_commit": "a" * 40,
               "source_sha256": {name: hashlib.sha256(data).hexdigest() for name, data in committed.items()}}
        old_bytes = (json.dumps(old) + "\n").encode()
        destination.write_bytes(old_bytes)
        destination.chmod(0o600)
        archived = destination.parent / "history" / (hashlib.sha256(old_bytes).hexdigest() + ".json")
        archived.parent.mkdir()
        external = self.base / "outside-history"
        external.write_bytes(old_bytes)
        external.chmod(0o600)
        os.link(external, archived)
        (root / "cmd/control-api/main.go").write_text("committed rebuilt implementation B\n")
        new_blobs = {name: (root / name).read_bytes() for name in names}
        observed["control-api"]["source_label_sha256"] = local_compose.source_hashes(root)["go"]
        report = {"source_sha256": {name: hashlib.sha256(data).hexdigest() for name, data in new_blobs.items()},
                  "observed_images": observed, "acceptance_decision": "pending_qa_review"}
        with mock.patch.object(local_compose, "git_head", return_value="b" * 40), \
             mock.patch.object(local_compose, "git_blob", side_effect=lambda _root, commit, name: (committed if commit == "a" * 40 else new_blobs).get(name)), \
             mock.patch.object(local_compose, "is_ancestor", return_value=True):
            self.assertRaises(ValueError, local_compose.persist_smoke_evidence, root, destination, report, rotate=True)
        self.assertEqual(destination.read_bytes(), old_bytes)
        self.assertEqual(external.read_bytes(), old_bytes)

    def test_external_hardlink_source_cannot_bind_or_build(self):
        root, names, committed, observed = self.binding_fixture()
        api = root / "cmd/control-api/main.go"
        external = self.base / "outside-source.go"
        external.write_bytes(api.read_bytes())
        api.unlink()
        os.link(external, api)
        self.assertRaises(ValueError, local_compose.source_hashes, root)
        with mock.patch.object(local_compose, "git_head", return_value="a" * 40), \
             mock.patch.object(local_compose, "git_blob", side_effect=lambda _root, _commit, name: committed.get(name)):
            self.assertRaises(ValueError, local_compose.commit_binding, root, {name: hashlib.sha256(data).hexdigest() for name, data in committed.items()}, observed)

    def test_group_writable_source_and_hardlinked_static_evidence_fail_closed(self):
        root, names, committed, observed = self.binding_fixture()
        source = root / "cmd/control-api/main.go"
        source.chmod(0o666)
        self.assertRaises(ValueError, local_compose.source_hashes, root)
        source.chmod(0o644)
        readme = root / "README.md"
        outside = self.base / "outside-static-evidence"
        outside.write_bytes(readme.read_bytes())
        readme.unlink()
        os.link(outside, readme)
        self.assertRaises(ValueError, local_compose.read_source_bytes, root, "README.md")
        with mock.patch.object(local_compose, "git_head", return_value="a" * 40), \
             mock.patch.object(local_compose, "git_blob", side_effect=lambda _root, _commit, name: committed.get(name)):
            self.assertRaises(ValueError, local_compose.commit_binding, root, {name: hashlib.sha256(data).hexdigest() for name, data in committed.items()}, observed)

    def test_history_rotation_remains_owned_private_and_single_link(self):
        root, names, committed, observed = self.binding_fixture()
        destination = root / TRACKED_SMOKE
        destination.parent.mkdir(parents=True)
        old = {"source_binding": "commit_bound", "implementation_commit": "a" * 40,
               "source_sha256": {name: hashlib.sha256(data).hexdigest() for name, data in committed.items()}}
        old_bytes = (json.dumps(old) + "\n").encode()
        destination.write_bytes(old_bytes)
        destination.chmod(0o600)
        (root / "cmd/control-api/main.go").write_text("new committed source\n")
        new_blobs = {name: (root / name).read_bytes() for name in names}
        observed["control-api"]["source_label_sha256"] = local_compose.source_hashes(root)["go"]
        report = {"source_sha256": {name: hashlib.sha256(data).hexdigest() for name, data in new_blobs.items()},
                  "observed_images": observed, "acceptance_decision": "pending_qa_review"}
        with mock.patch.object(local_compose, "git_head", return_value="b" * 40), \
             mock.patch.object(local_compose, "git_blob", side_effect=lambda _root, commit, name: (committed if commit == "a" * 40 else new_blobs).get(name)), \
             mock.patch.object(local_compose, "is_ancestor", return_value=True):
            saved = local_compose.persist_smoke_evidence(root, destination, report, rotate=True)
        self.assertEqual(saved["implementation_commit"], "b" * 40)
        old_hash = hashlib.sha256(old_bytes).hexdigest()
        for file in (destination.parent / "history" / (old_hash + ".json"), destination.parent / "history" / (old_hash + ".link.json")):
            info = file.stat()
            self.assertEqual((info.st_uid, info.st_mode & 0o777, info.st_nlink), (os.getuid(), 0o600, 1))
        link = json.loads((destination.parent / "history" / (old_hash + ".link.json")).read_text())
        self.assertEqual(link["next_report_sha256"], hashlib.sha256(destination.read_bytes()).hexdigest())

    # ------------------------------------------------------------------------------------------
    # the demo stack's credentials, key files, derived values and Compose topology.

    def test_env_holds_exactly_ten_generated_credentials(self):
        # F1: exactly the ten generated keys (adds the MinIO KMS seed, the demo tools
        # signing key; removed the model registry key), in file order, lowercase hex (48
        # characters each), unique.
        self.assertEqual(local_compose.ENV_KEYS, self.ENV_KEYS)
        self.assertEqual(len(local_compose.ENV_KEYS), 10)
        self.assertEqual(local_compose.LEGACY_PREFIXES, (2, 3, 4, 8, 9))
        self.assertEqual(local_compose.ENV_KEY_BYTES, {})
        self.assertEqual({k: 2 * local_compose.env_key_bytes(k) for k in self.ENV_KEYS}, {k: self.HEX_LENGTHS.get(k, 48) for k in self.ENV_KEYS})
        self.assertEqual(local_compose.ENV_MAX_BYTES, 1024)
        root = self.roots[0]
        path = root / "deploy/local/.env"
        self.call(root, "init-env")
        values = self.env_values(path)
        info = path.lstat()
        self.assertEqual((stat.S_IMODE(info.st_mode), info.st_nlink), (0o600, 1))
        self.assertEqual(local_compose.load_env(path)[0], dict(zip(self.ENV_KEYS, values)))
        good = path.read_bytes()
        lines = good.splitlines(keepends=True)
        self.assertEqual(len(good), 727)  # well under ENV_MAX_BYTES (the pre-split eleven lines were 817)
        refused = {
            "seven keys": b"".join(lines[:7]),
            "nine keys": b"".join(lines[:9]),  # a legacy prefix: refused until init-env adds the tenth
            "eleven lines": good + lines[0],
            "two keys swapped": b"".join([lines[0], lines[1], lines[2], lines[3], lines[5], lines[4], lines[6], lines[7], lines[8], lines[9]]),
            "last two keys swapped": b"".join([*lines[:8], lines[9], lines[8]]),
            # a pre-split file is refused until init-env drops its registry line.
            "pre-split eleven keys": b"".join(lines[:9]) + b"LOCAL_MODEL_REGISTRY_KEY=" + b"ab" * 32 + b"\n" + lines[9],
            "pre-split ten keys": b"".join(lines[:9]) + b"LOCAL_MODEL_REGISTRY_KEY=" + b"ab" * 32 + b"\n",
            "signing key 64 hex": b"".join(lines[:9]) + b"LOCAL_DEMO_TOOLS_SIGNING_KEY=" + values[9].encode() + values[9][:16].encode() + b"\n",
            "uppercase hex": good.replace(values[8].encode(), values[8].upper().encode()),
            "crlf": good.replace(b"\n", b"\r\n"),
            "no final newline": good[:-1],
            "unknown eleventh key": good + b"LOCAL_OTHER_PASSWORD=" + b"a" * 48 + b"\n",
            "oversized": good + b"#" * (local_compose.ENV_MAX_BYTES - len(good)),
        }
        for name, data in refused.items():
            with self.subTest(name=name):
                path.write_bytes(data)
                path.chmod(0o600)
                self.assertRaises(ValueError, local_compose.load_env, path)
                self.call(root, "check-env", ok=False)
        path.write_bytes(good)
        path.chmod(0o600)
        self.call(root, "check-env")
        example = (ROOT / "deploy/local/.env.example").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"[0-9a-f]{48}", example), "the example holds no generated-looking value")

    def legacy_prefix(self, root, count):
        fills = ("a1", "b2", "c3", "d4", "e5", "f6", "a7", "b8", "c9", "d0")
        data = "".join(key + "=" + fill * (self.HEX_LENGTHS.get(key, 48) // 2) + "\n" for key, fill in zip(self.ENV_KEYS[:count], fills)).encode("ascii")
        path = root / "deploy/local/.env"
        path.write_bytes(data)
        path.chmod(0o600)
        return path, data

    def test_init_env_appends_the_four_demo_credentials(self):
        # F1: a two-, three-, four-, eight- or nine-key file (written before,
        # or) keeps its bytes and gains the missing keys through an
        # exclusive temporary file; five to seven keys are not a legacy prefix and stay refused.
        # (A pre-split file with the registry key: test_init_env_drops_the_registry_line_of_a_pre_split_env.)
        for count in (2, 3, 4, 8, 9):
            with self.subTest(count=count):
                root = self.fixture("legacy-" + str(count))
                path, data = self.legacy_prefix(root, count)
                self.call(root, "check-env", ok=False)
                self.call(root, "up", ok=False)
                self.call(root, "init-env")
                self.assertTrue(path.read_bytes().startswith(data))
                values = self.env_values(path)
                self.assertEqual(values[:count], [line.split("=", 1)[1] for line in data.decode().splitlines()])
                info = path.lstat()
                self.assertEqual((stat.S_IMODE(info.st_mode), info.st_nlink), (0o600, 1))
                self.assertEqual(sorted(p.name for p in path.parent.iterdir() if p.name.startswith(".env")),
                                 sorted([".env", *local_compose.KEY_FILES, *local_compose.SCIM_FILES, *local_compose.LICENCE_FILES]))
                self.call(root, "check-env")
        for count in (5, 6, 7):
            with self.subTest(count=count):
                root = self.fixture("not-legacy-" + str(count))
                path, data = self.legacy_prefix(root, count)
                self.call(root, "init-env", ok=False)
                self.assertEqual(path.read_bytes(), data)
        root = self.fixture("legacy-symlink")
        target = self.base / "outside4.env"
        _, data = self.legacy_prefix(root, 4)
        (root / "deploy/local/.env").unlink()
        target.write_bytes(data)
        target.chmod(0o600)
        (root / "deploy/local/.env").symlink_to(target)
        self.call(root, "init-env", ok=False)
        self.assertEqual(target.read_bytes(), data)

    PRE_SPLIT_REGISTRY = b"LOCAL_MODEL_REGISTRY_KEY=" + b"9e" * 32 + b"\n"

    def pre_split_env(self, root, count):
        """A pre-split .env: the first nine keys, the 64-hex registry line, then the tenth key
        (count 11) or nothing (count 10, before)."""
        path, head = self.legacy_prefix(root, 9)
        tail = b"LOCAL_DEMO_TOOLS_SIGNING_KEY=" + b"d0" * 24 + b"\n" if count == 11 else b""
        data = head + self.PRE_SPLIT_REGISTRY + tail
        path.write_bytes(data)
        path.chmod(0o600)
        return path, head, tail

    def test_init_env_drops_the_registry_line_of_a_pre_split_env(self):
        # an .env written before the split holds the model registry key after the first nine
        # keys: as the tenth of eleven lines, or the last of ten (before). `up` refuses it;
        # init-env drops exactly that line through the exclusive temporary file, keeps every other
        # value byte for byte and in order (the Postgres and Valkey volumes keep their credentials),
        # adds the demo tools key to the ten-line file, and check-env passes. The file stays 0600
        # with one link.
        for count in (11, 10):
            with self.subTest(count=count):
                root = self.fixture("pre-split-" + str(count))
                path, head, tail = self.pre_split_env(root, count)
                before = path.read_bytes()
                self.call(root, "check-env", ok=False)
                self.call(root, "up", ok=False)
                self.assertEqual(path.read_bytes(), before, "up rewrote the .env")
                self.call(root, "init-env")
                after = path.read_bytes()
                self.assertNotIn(b"REGISTRY", after)
                values = self.env_values(path)
                self.assertTrue(after.startswith(head))
                if count == 11:
                    self.assertEqual(after, head + tail)
                else:
                    self.assertEqual(len(after), len(head) + len(b"LOCAL_DEMO_TOOLS_SIGNING_KEY=") + 49)
                self.assertEqual(values[:9], [line.split("=", 1)[1] for line in head.decode().splitlines()])
                info = path.lstat()
                self.assertEqual((stat.S_IMODE(info.st_mode), info.st_nlink), (0o600, 1))
                self.call(root, "check-env")
                self.call(root, "init-env")
                self.assertEqual(path.read_bytes(), after, "a second init-env changed the migrated file")
        # Anything else that names the registry key is no pre-split layout: init-env leaves it as it
        # is and fails.
        root = self.fixture("not-pre-split")
        path, head, tail = self.pre_split_env(root, 11)
        lines = path.read_bytes().splitlines(keepends=True)
        registry = self.PRE_SPLIT_REGISTRY
        others = {
            "registry key 48 hex": head + b"LOCAL_MODEL_REGISTRY_KEY=" + b"9e" * 24 + b"\n" + tail,
            "registry key 66 hex": head + b"LOCAL_MODEL_REGISTRY_KEY=" + b"9e" * 33 + b"\n" + tail,
            "registry line first": registry + head + tail,
            "registry line last": head + tail + registry,
            "registry line twice": head + registry + registry + tail,
            "eight keys then the registry line": b"".join(lines[:8]) + registry + tail,
            "an extra line": head + registry + tail + lines[0],
            "crlf": (head + registry + tail).replace(b"\n", b"\r\n"),
            "uppercase registry hex": head + registry.upper() + tail,
        }
        for name, data in others.items():
            with self.subTest(name=name):
                path.write_bytes(data)
                path.chmod(0o600)
                self.call(root, "init-env", ok=False)
                self.assertEqual(path.read_bytes(), data)
        # The migration writes through the same exclusive temporary file: a failed rename leaves the
        # pre-split file as it was and no temporary file behind.
        path.write_bytes(head + registry + tail)
        path.chmod(0o600)
        created = []
        real_mkstemp = local_compose.tempfile.mkstemp

        def recording_mkstemp(*args, **kwargs):
            descriptor, name = real_mkstemp(*args, **kwargs)
            created.append(Path(name))
            return descriptor, name

        def failing_replace(source, target):
            raise OSError(28, "No space left on device")

        with mock.patch.object(local_compose.tempfile, "mkstemp", recording_mkstemp), \
                mock.patch.object(local_compose.os, "replace", failing_replace):
            with self.assertRaises(OSError):
                local_compose.add_missing_credentials(path)
        self.assertEqual(len(created), 1)
        self.assertFalse(created[0].exists(), "the temporary file outlived a failed rename")
        self.assertEqual(path.read_bytes(), head + registry + tail)

    def demokeys_runs(self):
        if not self.go_log.exists():
            return 0
        return sum(1 for line in self.go_log.read_text().splitlines() if json.loads(line)[:2] == ["run", "./scripts/local/demokeys"] and json.loads(line)[2] == "--dir")

    def test_key_files_generated_once_and_private(self):
        # F2: init-env runs the Go helper once, only while a key file is absent; the files are
        # private regular files that are never printed, never regenerated, and refused before any
        # Compose action when unsafe or malformed.
        self.assertEqual(local_compose.KEY_FILES, self.BASE_KEY_FILES + self.GATEWAY_KEY_FILES + self.POLICY_KEY_FILES + self.MARKETPLACE_KEY_FILES
                         + self.VERDICT_KEY_FILES)
        self.assertEqual(len(local_compose.KEY_FILES), 10)
        # one key file is for the host alone (the demo publisher's signing key): no container mounts it.
        self.assertEqual(local_compose.HOST_ONLY_KEY_FILES, (".env.marketplace-signing.pem",))
        root = self.roots[0]
        directory = root / "deploy/local"
        result = self.call(root, "init-env")
        self.assertEqual(self.demokeys_runs(), 1)
        self.assertEqual(json.loads(self.go_log.read_text().splitlines()[0]), ["run", "./scripts/local/demokeys", "--dir", str(directory.resolve())])
        original = {}
        for name in local_compose.KEY_FILES:
            info = (directory / name).lstat()
            self.assertTrue(stat.S_ISREG(info.st_mode), name)
            self.assertEqual((stat.S_IMODE(info.st_mode), info.st_nlink, info.st_uid), (0o600, 1, os.getuid()), name)
            original[name] = (directory / name).read_bytes()
            self.assertNotIn(original[name].decode().strip(), result.stdout + result.stderr)
            self.assertTrue(local_compose.excluded_from_context("deploy/local/" + name), name)
        # the verdict key is an Ed25519 seed.
        self.assertRegex(original[".env.verdict-signing-seed"].decode(), r"^[0-9a-f]{64}$")
        # rotation: its public keyring, one active key (demokeys checks it is the seed's).
        self.assertRegex(original[".env.verdict-public-keyring.json"].decode(),
                         r'^\{"keys":\[\{"key_id":"ed25519:[0-9a-f]{32}","public_key":"[0-9a-f]{64}","status":"active"\}\]\}$')
        # the private keys are SEC1 blocks, the public halves PKIX blocks; a public file
        # holds no private key and the four key pairs (adds the policy signing pair,
        # the marketplace publisher's pair) are different keys.
        for name in (".env.kill-signing.pem", ".env.local-issuer.pem", ".env.policy-signing.pem", ".env.marketplace-signing.pem"):
            self.assertTrue(original[name].startswith(pem_header("EC PRIVATE KEY")), name)
        for name in (".env.kill-public.pem", ".env.local-issuer-public.pem", ".env.policy-signing-public.pem", ".env.marketplace-verifier.pem"):
            self.assertTrue(original[name].startswith(pem_header("PUBLIC KEY")), name)
            self.assertNotIn(b"PRIVATE", original[name], name)
        self.assertEqual(len(set(original.values())), 10)
        self.assertEqual(local_compose.KEY_FILE_PAIRS, ((".env.kill-public.pem", ".env.kill-signing.pem"),
                                                        (".env.local-issuer-public.pem", ".env.local-issuer.pem"),
                                                        (".env.policy-signing-public.pem", ".env.policy-signing.pem"),
                                                        (".env.marketplace-verifier.pem", ".env.marketplace-signing.pem")))
        self.call(root, "init-env")
        self.call(root, "check-env")
        self.assertEqual(self.demokeys_runs(), 1, "the helper ran again over existing key files")
        for name in local_compose.KEY_FILES:
            self.assertEqual((directory / name).read_bytes(), original[name], name)
        self.assertIn(".env.*", (ROOT / ".gitignore").read_text().splitlines())

        def refused(mutate, restore):
            mutate()
            try:
                self.call(root, "check-env", ok=False)
                self.call(root, "up", ok=False)
                self.assertFalse(self.state.exists(), "Compose ran with an unsafe key file")
            finally:
                restore()
            self.call(root, "check-env")

        for name in local_compose.KEY_FILES:
            path = directory / name
            with self.subTest(name=name, case="mode"):
                refused(lambda: path.chmod(0o640), lambda: path.chmod(0o600))
            with self.subTest(name=name, case="hardlink"):
                link = directory / "linked-key"
                refused(lambda: os.link(path, link), link.unlink)
            with self.subTest(name=name, case="symlink"):
                moved = self.base / ("moved-" + name)

                def to_symlink():
                    os.replace(path, moved)
                    path.symlink_to(moved)

                def from_symlink():
                    path.unlink()
                    os.replace(moved, path)
                refused(to_symlink, from_symlink)
            with self.subTest(name=name, case="malformed"):
                def corrupt():
                    path.write_bytes(original[name][:-8])
                refused(corrupt, lambda: path.write_bytes(original[name]))
            with self.subTest(name=name, case="owner"):
                with mock.patch.object(local_compose.os, "getuid", return_value=os.getuid() + 1):
                    self.assertRaises(ValueError, local_compose.load_key_files, directory)
        keyring = directory / ".env.verdict-public-keyring.json"
        for name, data in {"no active key": original[".env.verdict-public-keyring.json"].replace(b'"active"', b'"retired"'),
                           "extra field": original[".env.verdict-public-keyring.json"][:-1] + b',"x":1}'}.items():
            with self.subTest(case=name):
                refused(lambda: keyring.write_bytes(data), lambda: keyring.write_bytes(original[".env.verdict-public-keyring.json"]))
        # a public key file that is a well-formed key, but not the public half of its
        # private key file, is refused before any Compose action (tool-gw would otherwise trust
        # another key's kill snapshots or agent tokens, or none; and, control-api and the
        # gateway would verify policy versions against a key the worker does not sign with).
        kill_public, issuer_public = directory / ".env.kill-public.pem", directory / ".env.local-issuer-public.pem"

        def swap_public_halves():
            kill_public.write_bytes(original[".env.local-issuer-public.pem"])
            issuer_public.write_bytes(original[".env.kill-public.pem"])

        def restore_public_halves():
            kill_public.write_bytes(original[".env.kill-public.pem"])
            issuer_public.write_bytes(original[".env.local-issuer-public.pem"])
        with self.subTest(case="public halves swapped"):
            refused(swap_public_halves, restore_public_halves)
        for public, private in local_compose.KEY_FILE_PAIRS:
            other = next(name for name, _ in local_compose.KEY_FILE_PAIRS if name != public)
            with self.subTest(case="other key's public half", name=public):
                refused(lambda: (directory / public).write_bytes(original[other]), lambda: (directory / public).write_bytes(original[public]))
                with self.assertRaisesRegex(ValueError, "not the public half of " + re.escape(private)) as error:
                    (directory / public).write_bytes(original[other])
                    try:
                        local_compose.load_key_files(directory)
                    finally:
                        (directory / public).write_bytes(original[public])
                self.assertNotIn(original[other].decode().splitlines()[1], str(error.exception))
        # A partial set is never completed: the helper refuses, and the remaining files are kept.
        runs = self.demokeys_runs()
        for missing in (".env.kill-signing.pem", ".env.local-issuer-public.pem", ".env.policy-signing.pem", ".env.policy-signing-public.pem",
                        ".env.marketplace-signing.pem", ".env.marketplace-verifier.pem"):
            with self.subTest(case="partial group", missing=missing):
                (directory / missing).unlink()
                self.call(root, "init-env", ok=False)
                runs += 1
                self.assertEqual(self.demokeys_runs(), runs)
                self.assertFalse((directory / missing).exists())
                for name in local_compose.KEY_FILES:
                    if name != missing:
                        self.assertEqual((directory / name).read_bytes(), original[name], name)
                (directory / missing).write_bytes(original[missing])
                (directory / missing).chmod(0o600)
                self.call(root, "check-env")

    BASE_KEY_FILES = (".env.kill-signing.pem",)
    GATEWAY_KEY_FILES = (".env.kill-public.pem", ".env.local-issuer.pem", ".env.local-issuer-public.pem")
    POLICY_KEY_FILES = (".env.policy-signing.pem", ".env.policy-signing-public.pem")
    MARKETPLACE_KEY_FILES = (".env.marketplace-signing.pem", ".env.marketplace-verifier.pem")
    VERDICT_KEY_FILES = (".env.verdict-signing-seed", ".env.verdict-public-keyring.json")
    # the key files of a checkout from before the data-plane split that no tool writes any more.
    REMOVED_KEY_FILES = (".env.attestation-seed", ".env.attestation-keyring.json", ".env.manifest-signing-seed")

    def test_key_files_under_removed_names_are_left_alone(self):
        # a checkout from before the split still holds the attestation seed and keyring and the
        # manifest seed. They are no key file: check-env, init-env and up never read, refuse, rewrite
        # or delete them (here they are unsafe, 0644, and one is a dangling symlink, which any read
        # would refuse), init-env runs no helper over the ten files, and nothing names them.
        root = self.roots[0]
        directory = root / "deploy/local"
        self.call(root, "init-env")
        self.assertEqual(set(self.REMOVED_KEY_FILES) & set(local_compose.KEY_FILES), set())
        planted = {}
        for index, name in enumerate(self.REMOVED_KEY_FILES[:2]):
            planted[name] = (format(index, "x") * 64).encode()
            (directory / name).write_bytes(planted[name])
            (directory / name).chmod(0o644)
        (directory / self.REMOVED_KEY_FILES[2]).symlink_to(self.base / "elsewhere-manifest-seed")
        runs = self.demokeys_runs()
        self.call(root, "check-env")
        self.call(root, "init-env")
        self.assertEqual(self.demokeys_runs(), runs, "the helper ran over a complete set")
        self.call(root, "up")
        self.call(root, "down")
        for name, data in planted.items():
            self.assertEqual(((directory / name).read_bytes(), stat.S_IMODE((directory / name).lstat().st_mode)), (data, 0o644), name)
        self.assertTrue((directory / self.REMOVED_KEY_FILES[2]).is_symlink())
        self.assertFalse((self.base / "elsewhere-manifest-seed").exists())
        script = (ROOT / "scripts/local_compose.py").read_text(encoding="utf-8")
        for name in self.REMOVED_KEY_FILES:
            self.assertNotIn(name, script)

    def test_init_env_adds_the_marketplace_key_files_to_an_older_checkout(self):
        # a checkout that ran the stack before the marketplace verifier was composed holds
        # ten credentials and six key files. init-env keeps every byte of them (the Postgres
        # volume, signed kill snapshots, the agent token issuer and the policy
        # versions a seeded database holds keep working) and has the helper add the marketplace
        # pair, once; until then every Compose action is refused.
        root = self.roots[0]
        directory = root / "deploy/local"
        self.call(root, "init-env")
        env = directory / ".env"
        credentials = env.read_bytes()
        kept = {name: (directory / name).read_bytes() for name in self.BASE_KEY_FILES + self.GATEWAY_KEY_FILES + self.POLICY_KEY_FILES}
        self.assertEqual(len(kept), 6)
        first = {name: (directory / name).read_bytes() for name in self.MARKETPLACE_KEY_FILES}
        for name in self.MARKETPLACE_KEY_FILES:
            (directory / name).unlink()
        self.call(root, "check-env", ok=False)
        self.call(root, "up", ok=False)
        self.call(root, "down", ok=False)
        self.assertFalse(self.state.exists(), "Compose ran without the marketplace key files")
        self.assertEqual(self.demokeys_runs(), 1)
        result = self.call(root, "init-env")
        self.assertEqual(self.demokeys_runs(), 2)
        self.assertEqual(env.read_bytes(), credentials)
        for name, data in kept.items():
            self.assertEqual((directory / name).read_bytes(), data, name)
        for name in self.MARKETPLACE_KEY_FILES:
            info = (directory / name).lstat()
            self.assertEqual((stat.S_ISREG(info.st_mode), stat.S_IMODE(info.st_mode), info.st_nlink), (True, 0o600, 1), name)
            # A fresh pair: derived from no kept file, never the removed one again, never printed.
            self.assertNotEqual((directory / name).read_bytes(), first[name], name)
            self.assertNotIn((directory / name).read_bytes().decode().strip(), result.stdout + result.stderr)
        self.assertTrue(local_compose._public_half((directory / ".env.marketplace-verifier.pem").read_bytes(),
                                                   (directory / ".env.marketplace-signing.pem").read_bytes()))
        self.assertEqual(sorted(p.name for p in directory.iterdir() if p.name.startswith(".env")), sorted([".env", *local_compose.KEY_FILES, *local_compose.SCIM_FILES, *local_compose.LICENCE_FILES]))
        self.call(root, "check-env")
        self.call(root, "init-env")
        self.assertEqual(self.demokeys_runs(), 2, "the helper ran again over a complete set")
        self.call(root, "up")

    def test_init_env_adds_the_policy_key_files_to_an_older_checkout(self):
        # a checkout that ran the stack before the Policy Studio was composed holds ten
        # credentials and four key files. init-env keeps every byte of them (the Postgres volume,
        # signed kill snapshots and the agent token issuer keep working) and has the
        # helper add the policy signing pair, once; until then every Compose action is refused.
        root = self.roots[0]
        directory = root / "deploy/local"
        self.call(root, "init-env")
        env = directory / ".env"
        credentials = env.read_bytes()
        kept = {name: (directory / name).read_bytes() for name in self.BASE_KEY_FILES + self.GATEWAY_KEY_FILES}
        first = {name: (directory / name).read_bytes() for name in self.POLICY_KEY_FILES}
        for name in self.POLICY_KEY_FILES:
            (directory / name).unlink()
        self.call(root, "check-env", ok=False)
        self.call(root, "up", ok=False)
        self.assertFalse(self.state.exists(), "Compose ran without the policy key files")
        self.assertEqual(self.demokeys_runs(), 1)
        result = self.call(root, "init-env")
        self.assertEqual(self.demokeys_runs(), 2)
        self.assertEqual(env.read_bytes(), credentials)
        for name, data in kept.items():
            self.assertEqual((directory / name).read_bytes(), data, name)
        for name in self.POLICY_KEY_FILES:
            info = (directory / name).lstat()
            self.assertEqual((stat.S_ISREG(info.st_mode), stat.S_IMODE(info.st_mode), info.st_nlink), (True, 0o600, 1), name)
            # A fresh pair: derived from no kept file, never the removed one again, never printed.
            self.assertNotEqual((directory / name).read_bytes(), first[name], name)
            self.assertNotIn((directory / name).read_bytes().decode().strip(), result.stdout + result.stderr)
        self.assertTrue(local_compose._public_half((directory / ".env.policy-signing-public.pem").read_bytes(),
                                                   (directory / ".env.policy-signing.pem").read_bytes()))
        self.assertEqual(sorted(p.name for p in directory.iterdir() if p.name.startswith(".env")), sorted([".env", *local_compose.KEY_FILES, *local_compose.SCIM_FILES, *local_compose.LICENCE_FILES]))
        self.call(root, "check-env")
        self.call(root, "init-env")
        self.assertEqual(self.demokeys_runs(), 2, "the helper ran again over a complete set")
        self.call(root, "up")

    def test_init_env_adds_the_gateway_key_files_to_an_older_checkout(self):
        # a checkout that ran the stack before the Tool Gateway was composed holds nine
        # credentials (the pre-split registry line aside) and the base key file. init-env keeps
        # every byte of them (the Postgres volume and signed kill snapshots keep verifying), appends
        # the tenth credential and has the helper add the gateway group and the policy group, once.
        root = self.roots[0]
        directory = root / "deploy/local"
        self.call(root, "init-env")
        env = directory / ".env"
        kept = b"".join(env.read_bytes().splitlines(keepends=True)[:9])
        env.write_bytes(kept)
        env.chmod(0o600)
        base = {name: (directory / name).read_bytes() for name in self.BASE_KEY_FILES}
        first = {name: (directory / name).read_bytes() for name in self.GATEWAY_KEY_FILES + self.POLICY_KEY_FILES}
        for name in self.GATEWAY_KEY_FILES + self.POLICY_KEY_FILES:
            (directory / name).unlink()
        self.call(root, "check-env", ok=False)
        self.call(root, "up", ok=False)
        self.assertFalse(self.state.exists(), "Compose ran without the gateway key files")
        self.assertEqual(self.demokeys_runs(), 1)
        self.call(root, "init-env")
        self.assertEqual(self.demokeys_runs(), 2)
        self.assertTrue(env.read_bytes().startswith(kept))
        self.env_values(env)
        for name in self.BASE_KEY_FILES:
            self.assertEqual((directory / name).read_bytes(), base[name], name)
        for name in self.GATEWAY_KEY_FILES + self.POLICY_KEY_FILES:
            info = (directory / name).lstat()
            self.assertEqual((stat.S_ISREG(info.st_mode), stat.S_IMODE(info.st_mode), info.st_nlink), (True, 0o600, 1), name)
        # The kill public key is derived from the kept signing key; the issuer key pair is new,
        # and so is the policy signing pair.
        self.assertEqual((directory / ".env.kill-public.pem").read_bytes(), first[".env.kill-public.pem"])
        self.assertNotEqual((directory / ".env.local-issuer.pem").read_bytes(), first[".env.local-issuer.pem"])
        self.assertNotEqual((directory / ".env.policy-signing.pem").read_bytes(), first[".env.policy-signing.pem"])
        self.call(root, "check-env")
        self.call(root, "init-env")
        self.assertEqual(self.demokeys_runs(), 2, "the helper ran again over a complete set")
        self.call(root, "up")

    def test_derived_values_are_passed_not_stored_and_redacted(self):
        # F3: the two database URLs, the MinIO access key id and MinIO's static KMS key are
        # computed from the generated .env into the Compose child environment only (inherited values
        # popped and replaced), control-api's URL is tenancy_app's, and every credential, URL and the
        # KMS key material are redacted.
        root = self.roots[0]
        self.call(root, "init-env")
        credentials = local_compose.load_env(root / "deploy/local/.env")[0]
        api_dsn = "postgres://tenancy_app:" + credentials["LOCAL_TENANCY_APP_PASSWORD"] + "@postgres:5432/local_preview?sslmode=disable"
        migrate_dsn = "postgres://postgres:" + credentials["LOCAL_POSTGRES_PASSWORD"] + "@postgres:5432/local_preview?sslmode=disable"
        kms_material = base64.b64encode(hashlib.sha256(b"ent-harness/local-minio-kms/v1\x00" + bytes.fromhex(credentials["LOCAL_MINIO_KMS_SEED"])).digest()).decode()
        kms = "agent-guard-local:" + kms_material
        self.assertRegex(kms, r"^agent-guard-local:[A-Za-z0-9+/]{43}=$")  # the minio-credential-guard shape
        self.assertEqual(local_compose.derived_values(credentials), {
            "LOCAL_CONTROL_API_DATABASE_URL": api_dsn, "LOCAL_MIGRATE_DATABASE_URL": migrate_dsn, "LOCAL_MINIO_ACCESS_KEY": "local-minio",
            "LOCAL_MINIO_KMS_SECRET_KEY": kms})
        self.env.update(LOCAL_CONTROL_API_DATABASE_URL="postgres://postgres:inherited@evil:5432/x",
                        LOCAL_MIGRATE_DATABASE_URL="postgres://other:inherited@evil:5432/x", LOCAL_MINIO_ACCESS_KEY="minioadmin",
                        LOCAL_MINIO_KMS_SECRET_KEY="evil:" + "A" * 43 + "=",
                        LOCAL_TENANCY_APP_PASSWORD="9" * 48, LOCAL_MINIO_PASSWORD="8" * 48)
        self.call(root, "up")
        recorded = json.loads(self.state.read_text())["projects"][local_compose.project_name(root)]
        digest = lambda value: hashlib.sha256(value.encode()).hexdigest()
        self.assertEqual(recorded["api_dsn"], digest(api_dsn))
        self.assertEqual(recorded["migrate_dsn"], digest(migrate_dsn))
        self.assertEqual(recorded["minio_access"], "local-minio")
        self.assertEqual(recorded["kms"], digest(kms))
        self.assertEqual(recorded["credentials"], {k: digest(credentials[k]) for k in self.ENV_KEYS[4:]})
        # Never stored: no file of the worktree holds a URL; only .env holds the passwords.
        for value in (api_dsn, migrate_dsn, kms_material):
            self.assertEqual([f for f in root.rglob("*") if f.is_file() and not f.is_symlink() and value.encode() in f.read_bytes()], [])
        for key in self.ENV_KEYS[4:]:
            holders = [str(f.relative_to(root)) for f in root.rglob("*") if f.is_file() and not f.is_symlink() and credentials[key].encode() in f.read_bytes()]
            self.assertEqual(holders, ["deploy/local/.env"], key)
        # Redacted from both streams of every Compose action.
        echo = self.bin / "docker-compose"
        original = echo.read_text()
        self.addCleanup(echo.write_text, original)
        leaked = ("LOCAL_CONTROL_API_DATABASE_URL", "LOCAL_MIGRATE_DATABASE_URL", "LOCAL_MINIO_KMS_SECRET_KEY", *self.ENV_KEYS)
        echo.write_text(original.replace("p=a[a.index('--project-name')+1]",
                                         "p=a[a.index('--project-name')+1]\nfor k in %r:print(os.environ.get(k,''));print(os.environ.get(k,''),file=sys.stderr)" % (leaked,)))
        result = local_compose.compose(root, "ps", environ=self.env)
        for value in (api_dsn, migrate_dsn, kms_material, *credentials.values()):
            self.assertNotIn(value, result.stdout + result.stderr)
        self.assertIn("[REDACTED]", result.stdout)
        self.assertIn("[REDACTED]", result.stderr)

    def test_load_minio_refuses_an_archive_that_differs_from_the_lock(self):
        root = self.base / "minio-root"
        (root / local_compose.MINIO_ARCHIVE).parent.mkdir(parents=True)
        (root / "deploy/fixtures/minio").mkdir(parents=True)
        (root / local_compose.MINIO_ARCHIVE).write_bytes(b"not the locked archive")
        (root / local_compose.MINIO_LOCK).write_text(json.dumps({"oci_archive_sha256": "0" * 64, "platforms": []}))
        with self.assertRaises(ValueError) as refused:
            local_compose.load_minio(root)
        self.assertIn("source.lock", str(refused.exception))
        (root / local_compose.MINIO_ARCHIVE).unlink()
        self.assertRaises(ValueError, local_compose.load_minio, root)
        self.assertEqual(local_compose.MINIO_IMAGE, "ent-harness/minio-fixture:RELEASE.2025-09-07T16-13-09Z")
        self.assertIn("    image: " + local_compose.MINIO_IMAGE + "\n", (ROOT / "deploy/local/docker-compose.yml").read_text())

    def fake_minio_layout(self, root, arch="arm64"):
        """A minimal OCI layout and source.lock for linux/<arch>."""
        def blob(data):
            return hashlib.sha256(data).hexdigest(), data
        config_sha, config = blob(json.dumps({"rootfs": {"type": "layers", "diff_ids": ["sha256:" + "7" * 64]}}).encode())
        manifest_sha, manifest = blob(json.dumps({"config": {"digest": "sha256:" + config_sha}, "layers": []}).encode())
        index = json.dumps({"manifests": [{"digest": "sha256:" + manifest_sha, "platform": {"architecture": arch, "os": "linux"}}]}).encode()
        archive = root / local_compose.MINIO_ARCHIVE
        archive.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(archive, "w") as layout:
            for name, data in (("index.json", index), ("blobs/sha256/" + manifest_sha, manifest), ("blobs/sha256/" + config_sha, config)):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                layout.addfile(info, io.BytesIO(data))
        lock = root / local_compose.MINIO_LOCK
        lock.parent.mkdir(parents=True, exist_ok=True)
        lock.write_text(json.dumps({"oci_archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                                    "platforms": [{"platform": "linux/" + arch, "oci_manifest_sha256": manifest_sha},
                                                  {"platform": "linux/other", "oci_manifest_sha256": "0" * 64}]}))
        return lock, manifest_sha

    def test_minio_fixture_diff_ids_are_read_from_the_locked_archive(self):
        # The smoke binds the running MinIO to source.lock through the archive's diff IDs.
        root = self.base / "minio-layout"
        lock, manifest_sha = self.fake_minio_layout(root)
        self.assertEqual(local_compose.minio_fixture_diff_ids(root, "arm64"), ["sha256:" + "7" * 64])
        self.assertRaises(ValueError, local_compose.minio_fixture_diff_ids, root, "amd64")
        data = json.loads(lock.read_text())
        data["platforms"][0]["oci_manifest_sha256"] = "1" * 64
        lock.write_text(json.dumps(data))
        with self.assertRaises(ValueError) as refused:
            local_compose.minio_fixture_diff_ids(root, "arm64")
        self.assertIn("index manifest", str(refused.exception))
        data["platforms"][0]["oci_manifest_sha256"] = manifest_sha
        data["oci_archive_sha256"] = "0" * 64
        lock.write_text(json.dumps(data))
        self.assertRaises(ValueError, local_compose.minio_fixture_diff_ids, root, "arm64")
        # The demo smoke records and checks the demo-only images.
        smoke = (ROOT / "scripts/smoke_local.sh").read_text()
        for needle in ('services = ["postgres", "valkey", "oidc-mock", "control-api", "ui", "temporal"] + (["minio", "worker-temporal"] if demo else [])',
                       'one_shots = ["migrate", "temporal-bootstrap"]', "locked = minio_fixture_diff_ids(root, arch)", '"temporal": refs["Temporal Server"]'):
            self.assertIn(needle, smoke)
        # the malware scanner left with the data plane, so the smoke requires none.
        self.assertNotIn("clamav", smoke.lower())

    def test_ensure_bucket_passes_the_secret_in_the_environment_only(self):
        root = self.roots[0]
        self.call(root, "init-env")
        secret = local_compose.load_env(root / "deploy/local/.env")[0]["LOCAL_MINIO_PASSWORD"]
        self.env["ENSURE_BUCKET_SECRET_KEY"] = "inherited"
        result = self.call(root, "ensure-bucket")
        calls = [json.loads(line) for line in self.go_log.read_text().splitlines()]
        self.assertEqual(calls[-1], ["run", "./scripts/local/ensurebucket"])
        seen = json.loads(Path(str(self.go_log) + ".ensure").read_text())
        self.assertEqual(seen, {"ENSURE_BUCKET_ENDPOINT": "http://127.0.0.1:19000", "ENSURE_BUCKET_NAME": "agent-guard-local",
                                "ENSURE_BUCKET_ACCESS_KEY": "local-minio", "ENSURE_BUCKET_SECRET_KEY": secret})
        self.assertNotIn(secret, result.stdout + result.stderr)
        self.env["FAKE_ENSURE_EXIT"] = "1"
        self.call(root, "ensure-bucket", ok=False)

    # --- Compose topology (read as YAML; duplicate keys refused) --------------------------------
    DEMO_TENANT = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d"
    DEMO_PRINCIPAL = "018f6b2a-7c3e-7a11-9b4d-9e0f1a2b3c4e"
    POSTGRES_IMAGE = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

    @staticmethod
    def compose_doc():
        import yaml

        class Strict(yaml.SafeLoader):
            pass

        def mapping(loader, node, deep=False):
            keys = [loader.construct_object(key, deep=deep) for key, _ in node.value]
            if len(keys) != len(set(keys)):
                raise ValueError("duplicate key in deploy/local/docker-compose.yml")
            return loader.construct_mapping(node, deep=deep)
        Strict.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
        return yaml.load((ROOT / "deploy/local/docker-compose.yml").read_text(encoding="utf-8"), Loader=Strict)

    def service(self, name):
        return self.compose_doc()["services"][name]

    def test_control_api_sets_run_taint_with_a_30_minute_lease(self):
        # run taint is on in the local stack (where attestation enforcement was), with its inputs.
        env = self.service("control-api")["environment"]
        self.assertEqual((env["CONTROL_API_RUN_TAINT"], env["CONTROL_API_RUN_LEASE"]), ("enabled", "30m"))
        for name in ("CONTROL_API_DATABASE_URL_FILE", "CONTROL_API_VALKEY_ADDR", "CONTROL_API_VALKEY_PASSWORD_FILE"):
            self.assertIn(name, env, "run taint needs " + name + " (cmd/control-api/config.go loadRunTaintConfig)")

    def test_compose_secrets_are_exactly_the_enumerated_set(self):
        # F5: exactly these secrets with these sources; each service gets exactly its own; the
        # superuser's URL and password reach only migrate and db-app-login.
        doc = self.compose_doc()
        env_sources = {"control-api-database-url": "LOCAL_CONTROL_API_DATABASE_URL", "migrate-database-url": "LOCAL_MIGRATE_DATABASE_URL",
                       "valkey-password": "LOCAL_VALKEY_PASSWORD", "oidc-client-secret": "LOCAL_OIDC_CLIENT_SECRET",
                       "postgres-password": "LOCAL_POSTGRES_PASSWORD", "tenancy-app-password": "LOCAL_TENANCY_APP_PASSWORD",
                       "minio-access-key": "LOCAL_MINIO_ACCESS_KEY", "minio-root-password": "LOCAL_MINIO_PASSWORD",
                       "hitl-token-key": "LOCAL_HITL_TOKEN_KEY", "minio-kms-secret-key": "LOCAL_MINIO_KMS_SECRET_KEY",
                       # the HMAC key of the webhook callbacks (tool-gw signs, demo-tools verifies).
                       "demo-tools-signing-key": "LOCAL_DEMO_TOOLS_SIGNING_KEY"}
        expected = {name: {"environment": source} for name, source in env_sources.items()}
        # the private files Compose cannot hand to uid 65532 as file secrets reach it from the environment.
        expected.update({"kill-signing-key": {"environment": "LOCAL_KILL_SIGNING_KEY"},
                         # the kill key's public half and the local issuer key pair.
                         "kill-public-key": {"file": "./.env.kill-public.pem"}, "local-issuer-key": {"file": "./.env.local-issuer.pem"},
                         "local-issuer-public-key": {"file": "./.env.local-issuer-public.pem"},
                         # the policy signing pair of the Policy Studio.
                         "policy-signing-key": {"file": "./.env.policy-signing.pem"},
                         "policy-signing-public-key": {"file": "./.env.policy-signing-public.pem"},
                         # the marketplace verifier key (the public half of the demo publisher's pair).
                         "marketplace-verifier-key": {"file": "./.env.marketplace-verifier.pem"},
                         # the verdict key (tool-gw signs decision rows, control-api verifies them).
                         "verdict-signing-key": {"file": "./.env.verdict-signing-seed"},
                         # rotation: the verdict public keyring both mount beside the key.
                         "verdict-public-keyring": {"file": "./.env.verdict-public-keyring.json"}})
        # the development licence and its public key, file secrets that are not demokeys key files.
        licence_secrets = {"licence": {"file": "./.env.licence.json"}, "licence-public-key": {"file": "./.env.licence-public.pem"}}
        self.assertEqual(doc["secrets"], {**expected, **licence_secrets})
        self.assertEqual(set(env_sources.values()) - set(local_compose.ENV_KEYS), set(local_compose.DERIVED_KEYS))
        # Every key file is a Compose secret, except the one that is for the host alone.
        self.assertEqual(sorted("./" + name for name in local_compose.KEY_FILES
                                if name not in local_compose.HOST_ONLY_KEY_FILES and name not in local_compose.KEY_SECRET_ENV),
                         sorted(v["file"] for v in expected.values() if "file" in v))
        self.assertEqual(local_compose.HOST_ONLY_KEY_FILES, (".env.marketplace-signing.pem",))
        per_service = {
            "migrate": ["migrate-database-url"],
            "db-app-login": ["postgres-password", "tenancy-app-password"],
            # control-api verifies an agent's bearer with the issuer's public key (never the private one).
            # and a published policy version's signature with the policy signing pair's public half.
            # and a marketplace listing's signature with the demo publisher's public key.
            "control-api": ["control-api-database-url", "valkey-password", "oidc-client-secret", "minio-access-key", "minio-root-password",
                            "kill-signing-key", "local-issuer-public-key", "policy-signing-public-key", "marketplace-verifier-key",
                            "verdict-signing-key", "verdict-public-keyring", "licence", "licence-public-key"],
            # the governance worker mints the agent token of a resumed call, so it mounts the issuer's private key.
            # it signs a tenant's published policy version, so it alone mounts the policy signing key.
            # and the public half, to verify the stored version it publishes over.
            "worker-temporal": ["control-api-database-url", "valkey-password", "minio-access-key", "minio-root-password", "hitl-token-key",
                                "kill-signing-key", "local-issuer-key", "policy-signing-key", "policy-signing-public-key"],
            "minio-credential-guard": ["minio-root-password", "minio-kms-secret-key"],
            "minio": ["minio-access-key", "minio-root-password", "minio-kms-secret-key"],
            # tool-gw connects as tenancy_app and mounts public keys only; demo-tools holds
            # only the callback HMAC key. The issuer's private key reaches the mint tool (local-svid
            # and the agent's two sidecars, which are that tool) and, the governance worker.
            # and the policy signing pair's public half, for the gateway that verifies policy versions.
            # and the verdict key, which it signs every decision row with.
            "tool-gw": ["control-api-database-url", "valkey-password", "kill-public-key", "local-issuer-public-key", "policy-signing-public-key",
                        "verdict-signing-key", "verdict-public-keyring", *({"source": source, "target": target} for target, source in self.TOOLGW_SECRET_TREE.items())],
            "demo-tools": ["demo-tools-signing-key"],
            "local-svid": ["local-issuer-key"],
            # the audit archive job connects as tenancy_app and writes segments to MinIO: three
            # secrets, and no key file.
            "audit-archive": ["control-api-database-url", "minio-access-key", "minio-root-password"],
            # the agent's identity sidecar is the mint tool in loop mode, so it mounts the
            # issuer's private key; the agent itself mounts no secret (its credential is the token file).
            "demo-agent-identity": ["local-issuer-key"],
            "demo-agent-control-identity": ["local-issuer-key"],
        }
        self.assertNotIn("secrets", doc["services"]["demo-agent"])
        for name, service in doc["services"].items():
            with self.subTest(service=name):
                self.assertEqual(service.get("secrets"), per_service.get(name))
                for forbidden in ("env_file", "configs") if name not in ("temporal", "tool-gw") else ("env_file",):
                    self.assertNotIn(forbidden, service)
        source = lambda entry: entry if isinstance(entry, str) else entry["source"]
        self.assertEqual({source(s) for v in per_service.values() for s in v}, set(expected) | set(licence_secrets))
        # The superuser's URL and password, the signing keys and the issuer's private key stay
        # where they were: none of the three new services mounts them.
        for name in ("tool-gw", "demo-tools", "local-svid"):
            mounted = {source(s) for s in per_service[name]}
            self.assertEqual(mounted & {"migrate-database-url", "postgres-password", "tenancy-app-password", "kill-signing-key",
                                        "oidc-client-secret", "minio-root-password", "policy-signing-key"}, set(), name)
        # the archive job holds no key file at all, and never the superuser's URL or password.
        self.assertEqual({source(s) for s in per_service["audit-archive"]} & ({name for name, v in expected.items() if "file" in v}
                                                                            | {"migrate-database-url", "postgres-password", "tenancy-app-password",
                                                                               "oidc-client-secret", "hitl-token-key"}), set())
        # Exactly four services hold the issuer's private key: the governance worker and the three
        # uses of the mint tool. Not control-api, not tool-gw, not the agent.
        self.assertEqual([name for name, v in per_service.items() if "local-issuer-key" in map(source, v)],
                         ["worker-temporal", "local-svid", "demo-agent-identity", "demo-agent-control-identity"])
        self.assertEqual([name for name, v in per_service.items() if "local-issuer-public-key" in map(source, v)], ["control-api", "tool-gw"])
        private_key_path = "/run/secrets/local-issuer-key"
        self.assertEqual(sorted(name for name, service in doc["services"].items() if private_key_path in (service.get("environment") or {}).values()),
                         sorted(["worker-temporal", "local-svid", "demo-agent-identity", "demo-agent-control-identity"]))
        # exactly one service holds the policy signing key, the governance worker that
        # publishes an approved policy change: no other service mounts the secret, names its path
        # or its file. control-api, tool-gw and the worker mount the public half and nothing else does.
        self.assertEqual([name for name, v in per_service.items() if "policy-signing-key" in map(source, v)], ["worker-temporal"])
        self.assertEqual([name for name, service in doc["services"].items()
                          if "policy-signing-key" in map(source, service.get("secrets") or [])], ["worker-temporal"])
        self.assertEqual([name for name, v in per_service.items() if "policy-signing-public-key" in map(source, v)], ["control-api", "worker-temporal", "tool-gw"])
        policy_key_path = "/run/secrets/policy-signing-key"
        self.assertEqual([name for name, service in doc["services"].items() if policy_key_path in (service.get("environment") or {}).values()],
                         ["worker-temporal"])
        for name, service in doc["services"].items():
            with self.subTest(service=name, case="policy signing key"):
                dumped = json.dumps(service)
                self.assertNotIn(".env.policy-signing.pem", dumped)
                if name != "worker-temporal":
                    # "policy-signing-key" is not a prefix of the public secret's name ("policy-signing-public-key").
                    self.assertNotIn("policy-signing-key", dumped)
                    self.assertEqual([entry for entry in service.get("secrets") or [] if not isinstance(entry, str) and "policy-signing" in entry["source"]], [])
        self.assertEqual(doc["secrets"]["policy-signing-key"], {"file": "./.env.policy-signing.pem"})
        self.assertEqual(doc["secrets"]["policy-signing-public-key"], {"file": "./.env.policy-signing-public.pem"})
        self.assertIn((".env.policy-signing-public.pem", ".env.policy-signing.pem"), local_compose.KEY_FILE_PAIRS)
        # exactly one service mounts the marketplace verifier key, control-api, and it reads it
        # from that path under the fixed key id. The publisher's signing key is no Compose secret: the
        # file is named nowhere in the Compose file, so no service can mount it or be pointed at it.
        self.assertEqual([name for name, v in per_service.items() if "marketplace-verifier-key" in map(source, v)], ["control-api"])
        self.assertEqual([name for name, service in doc["services"].items()
                          if "marketplace-verifier-key" in map(source, service.get("secrets") or [])], ["control-api"])
        marketplace_env = {name: {k: v for k, v in (service.get("environment") or {}).items() if "MARKETPLACE" in k}
                           for name, service in doc["services"].items()}
        self.assertEqual({name: env for name, env in marketplace_env.items() if env},
                         {"control-api": {"CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE": "/run/secrets/marketplace-verifier-key",
                                          "CONTROL_API_MARKETPLACE_VERIFIER_KEY_ID": "local-marketplace-1"}})
        self.assertEqual(doc["secrets"]["marketplace-verifier-key"], {"file": "./.env.marketplace-verifier.pem"})
        # The id is the one the demo seeder sends with the one listing it signs (the story names it).
        story = json.loads((ROOT / local_compose.DEMO_STORY_FILE).read_text(encoding="utf-8"))
        self.assertEqual([m["signing_key_id"] for m in story["marketplace"] if "signing_key_id" in m],
                         [marketplace_env["control-api"]["CONTROL_API_MARKETPLACE_VERIFIER_KEY_ID"]])
        self.assertIn((".env.marketplace-verifier.pem", ".env.marketplace-signing.pem"), local_compose.KEY_FILE_PAIRS)
        raw = (ROOT / "deploy/local/docker-compose.yml").read_text(encoding="utf-8")
        for name in local_compose.HOST_ONLY_KEY_FILES:
            self.assertNotIn(name, raw)
        self.assertNotIn("marketplace-signing", raw)
        self.assertEqual(raw.count(".env.marketplace-verifier.pem"), 1)
        # Configs: Temporal's server file, and the one executor URL of the mock tools.
        self.assertEqual(sorted(doc["configs"]), ["demo-tools-executor-url", "temporal-config"])
        self.assertEqual(doc["configs"]["demo-tools-executor-url"], {"content": "http://demo-tools:8444/v1/execute"})
        self.assertEqual(self.service("tool-gw")["configs"], [{"source": "demo-tools-executor-url", "target": target} for target in self.TOOLGW_EXECUTOR_URLS])

    # tool-gw's projected-secret tree (TOOLGW_SECRET_DIR): the path under it is the secret
    # name the gateway asks for. Compose interpolates the demo tenant's id into the webhook paths.
    TOOLGW_SECRET_DIR = "/run/secrets/tool-gw"
    DEMO_CAPABILITIES = ("kb.search", "repo.read_file", "billing.lookup")
    # Allowed by authz_demo.rego for agent-guard-hook's dry runs; the gateway executes nothing for
    # them, so they have no webhook executor secrets in the tree above.
    DEMO_HOOK_CAPABILITIES = ("coding.exec", "coding.shell")
    TENANT_REF = "${LOCAL_DEMO_TENANT_ID:?use scripts/local_compose.py}"
    TOOLGW_WEBHOOK_DIR = TOOLGW_SECRET_DIR + "/toolgw/webhook/" + TENANT_REF + "/"
    # target path -> the Compose secret mounted there (in file order)
    TOOLGW_SECRET_TREE = {
        TOOLGW_SECRET_DIR + "/hitl/capability-token-key": "hitl-token-key",
        TOOLGW_WEBHOOK_DIR + "kb.search/signing-key": "demo-tools-signing-key",
        TOOLGW_WEBHOOK_DIR + "repo.read_file/signing-key": "demo-tools-signing-key",
        TOOLGW_WEBHOOK_DIR + "billing.lookup/signing-key": "demo-tools-signing-key",
    }
    TOOLGW_EXECUTOR_URLS = (TOOLGW_WEBHOOK_DIR + "kb.search/executor-url", TOOLGW_WEBHOOK_DIR + "repo.read_file/executor-url",
                            TOOLGW_WEBHOOK_DIR + "billing.lookup/executor-url")

    def test_verdict_rotation_overlay_is_opt_in_generated_once_and_checked(self):
        # without LOCAL_VERDICT_ROTATION the stack is the one-key demo; with it the overlay is
        # a second -f file, its two files are generated once from the base verdict seed (mode 0600,
        # never overwritten), and a malformed or stale file refuses `up`.
        root = self.roots[0]
        directory = root / "deploy/local"
        self.call(root, "init-env")
        self.call(root, "up")
        self.assertEqual(len(json.loads(self.state.read_text())["calls"][-1]["files"]), 1)
        self.assertFalse(any((directory / name).exists() for name in local_compose.ROTATION_FILES))
        self.env["LOCAL_VERDICT_ROTATION"] = "1"
        self.call(root, "up")
        files = json.loads(self.state.read_text())["calls"][-1]["files"]
        self.assertEqual([Path(f).name for f in files], ["docker-compose.yml", "docker-compose.verdict-rotation.yml"])
        for name in local_compose.ROTATION_FILES:
            self.assertEqual(stat.S_IMODE((directory / name).stat().st_mode), 0o600)
        ring = json.loads((directory / local_compose.ROTATION_KEYRING_FILE).read_text())["keys"]
        base = json.loads((directory / local_compose.VERDICT_KEYRING_FILE).read_text())["keys"][0]
        self.assertEqual([k["status"] for k in ring], ["active", "retired"])
        self.assertEqual((ring[1]["key_id"], ring[1]["public_key"]), (base["key_id"], base["public_key"]))
        self.assertNotEqual(ring[0]["key_id"], base["key_id"])
        before = {name: (directory / name).read_bytes() for name in local_compose.ROTATION_FILES}
        self.call(root, "up")  # kept, not regenerated
        self.assertEqual(before, {name: (directory / name).read_bytes() for name in local_compose.ROTATION_FILES})
        self.call(root, "down")
        self.assertEqual(len(json.loads(self.state.read_text())["calls"][-1]["files"]), 2)
        # A keyring that is not the canonical two-key shape is refused before Compose runs.
        keyring = directory / local_compose.ROTATION_KEYRING_FILE
        good = keyring.read_bytes()
        for bad in (good.replace(b'"active"', b'"retired"', 1), good.replace(b"Z", b"Y", 1), b'{"keys":[]}'):
            keyring.write_bytes(bad)
            self.call(root, "up", ok=False)
        keyring.write_bytes(good)
        self.env["LOCAL_VERDICT_ROTATION"] = "yes"
        self.call(root, "up", ok=False)
        self.env["LOCAL_VERDICT_ROTATION"] = "0"
        self.call(root, "up")
        self.assertEqual(len(json.loads(self.state.read_text())["calls"][-1]["files"]), 1)

    def test_key_file_recovery_hint_names_only_the_group_at_fault(self):
        gateway = ".env.kill-public.pem, .env.local-issuer.pem, .env.local-issuer-public.pem"
        self.assertEqual(local_compose.GATEWAY_KEY_FILES, local_compose.KEY_FILES[1:4])
        self.assertEqual(local_compose.GATEWAY_KEY_FILES, self.GATEWAY_KEY_FILES)
        # a fault in a policy key file names the policy pair only, so the keys a seeded
        # database depends on (kill signing, the agent token issuer) are kept.
        policy = ".env.policy-signing.pem, .env.policy-signing-public.pem"
        self.assertEqual(local_compose.POLICY_KEY_FILES, local_compose.KEY_FILES[4:6])
        self.assertEqual(local_compose.POLICY_KEY_FILES, self.POLICY_KEY_FILES)
        for name in local_compose.POLICY_KEY_FILES:
            hint = local_compose.key_recovery_hint(name)
            self.assertEqual(hint, "(remove the two policy key files " + policy + " and run init-env; keep the others)")
            for other in (*local_compose.KEY_FILES[:4], *local_compose.KEY_FILES[6:]):
                self.assertNotIn(other, hint)
            self.assertNotIn("every key file", hint)
        # a fault in a marketplace key file names the marketplace pair only, so every key a
        # seeded database depends on is kept (an approved listing stays approved).
        marketplace = ".env.marketplace-signing.pem, .env.marketplace-verifier.pem"
        self.assertEqual(local_compose.MARKETPLACE_KEY_FILES, local_compose.KEY_FILES[6:8])
        self.assertEqual(local_compose.MARKETPLACE_KEY_FILES, self.MARKETPLACE_KEY_FILES)
        for name in local_compose.MARKETPLACE_KEY_FILES:
            hint = local_compose.key_recovery_hint(name)
            self.assertEqual(hint, "(remove the two marketplace key files " + marketplace + " and run init-env; keep the others)")
            for other in (*local_compose.KEY_FILES[:6], *local_compose.KEY_FILES[8:]):
                self.assertNotIn(other, hint)
            self.assertNotIn("every key file", hint)
        # a fault in the verdict seed names that file only (decision rows signed with the old key
        # then verify as unknown_key; nothing else a seeded database depends on is touched).
        self.assertEqual(local_compose.VERDICT_KEY_FILES, local_compose.KEY_FILES[8:10])
        self.assertEqual(local_compose.VERDICT_KEY_FILES, self.VERDICT_KEY_FILES)
        hint = local_compose.key_recovery_hint(".env.verdict-signing-seed")
        self.assertEqual(hint, "(remove the two verdict key files .env.verdict-signing-seed, .env.verdict-public-keyring.json and run init-env; keep the others)")
        for other in local_compose.KEY_FILES[:8]:
            self.assertNotIn(other, hint)
        # The keyring alone is derived from the seed: removing it is enough.
        hint = local_compose.key_recovery_hint(".env.verdict-public-keyring.json")
        self.assertEqual(hint, "(remove the verdict keyring file .env.verdict-public-keyring.json and run init-env: it is derived from the verdict seed; keep the others)")
        for other in local_compose.KEY_FILES[:9]:
            self.assertNotIn(other, hint)
        with mock.patch.object(local_compose, "KEY_FILES", (".env.marketplace-verifier.pem",)), \
                mock.patch.object(local_compose, "_read_key_file", return_value=b"junk"):
            with self.assertRaises(ValueError) as error:
                local_compose.load_key_files("unused")
        self.assertIn("malformed: .env.marketplace-verifier.pem (remove the two marketplace key files " + marketplace, str(error.exception))
        self.assertNotIn("policy", str(error.exception))
        pair = (".env.marketplace-verifier.pem", ".env.marketplace-signing.pem")
        with mock.patch.object(local_compose, "KEY_FILES", pair), mock.patch.object(local_compose, "KEY_FILE_PAIRS", (pair,)), \
                mock.patch.object(local_compose, "KEY_FILE_SHAPES", {name: re.compile(b"x") for name in pair}), \
                mock.patch.object(local_compose, "_public_half", return_value=False), \
                mock.patch.object(local_compose, "_read_key_file", return_value=b"x"):
            with self.assertRaises(ValueError) as error:
                local_compose.load_key_files("unused")
        self.assertIn("not the public half of .env.marketplace-signing.pem: .env.marketplace-verifier.pem (remove the two marketplace key files",
                      str(error.exception))
        with mock.patch.object(local_compose, "KEY_FILES", (".env.policy-signing-public.pem",)), \
                mock.patch.object(local_compose, "_read_key_file", return_value=b"junk"):
            with self.assertRaises(ValueError) as error:
                local_compose.load_key_files("unused")
        self.assertIn("malformed: .env.policy-signing-public.pem (remove the two policy key files " + policy, str(error.exception))
        self.assertNotIn("gateway", str(error.exception))
        for name in local_compose.GATEWAY_KEY_FILES:
            hint = local_compose.key_recovery_hint(name)
            self.assertEqual(hint, "(remove the three gateway key files " + gateway + " and run init-env; keep the others)")
            for base in (*local_compose.KEY_FILES[:1], *local_compose.POLICY_KEY_FILES):
                self.assertNotIn(base, hint)
            self.assertNotIn("every key file", hint)
        self.assertEqual(local_compose.KEY_FILES[:1], self.BASE_KEY_FILES)
        for name in local_compose.KEY_FILES[:1]:
            self.assertEqual(local_compose.key_recovery_hint(name), "(remove every key file and run init-env)")
        # Through the loader: a malformed gateway file, and a public file that is not its key's half.
        with mock.patch.object(local_compose, "KEY_FILES", (".env.kill-public.pem",)), \
                mock.patch.object(local_compose, "_read_key_file", return_value=b"junk"):
            with self.assertRaises(ValueError) as error:
                local_compose.load_key_files("unused")
        self.assertIn("malformed: .env.kill-public.pem (remove the three gateway key files " + gateway, str(error.exception))
        self.assertNotIn("every key file", str(error.exception))
        pair = (".env.local-issuer-public.pem", ".env.local-issuer.pem")
        with mock.patch.object(local_compose, "KEY_FILES", pair), mock.patch.object(local_compose, "KEY_FILE_PAIRS", (pair,)), \
                mock.patch.object(local_compose, "KEY_FILE_SHAPES", {name: re.compile(b"x") for name in pair}), \
                mock.patch.object(local_compose, "_public_half", return_value=False), \
                mock.patch.object(local_compose, "_read_key_file", return_value=b"x"):
            with self.assertRaises(ValueError) as error:
                local_compose.load_key_files("unused")
        self.assertNotIn("every key file", str(error.exception))
        self.assertIn("remove the three gateway key files", str(error.exception))

    def test_tool_gw_secret_tree_matches_the_names_the_gateway_asks_for(self):
        # the webhook executor reads toolgw/webhook/{tenant_id}/{capability}/executor-url and
        # .../signing-key, the approval gate hitl/capability-token-key, each under TOOLGW_SECRET_DIR.
        # The tree is the demo tenant's (the id comes from the demo story, not a second copy), covers
        # exactly the capabilities the demo policy allows and the mock tools answer, and holds
        # nothing else; the URL is the one allowlisted plain-HTTP host.
        gateway = self.service("tool-gw")
        environment = gateway["environment"]
        self.assertEqual(environment["TOOLGW_SECRET_DIR"], self.TOOLGW_SECRET_DIR)
        webhook = (ROOT / "internal/exec/toolgw/webhook/executor.go").read_text() + (ROOT / "internal/exec/toolgw/webhook/hmac.go").read_text()
        self.assertIn('"toolgw/webhook/" + tenantID + "/" + capability + "/executor-url"', webhook)
        self.assertIn('"toolgw/webhook/" + tenantID + "/" + capability + "/signing-key"', webhook)
        self.assertIn('"hitl/capability-token-key"', (ROOT / "internal/modules/governance/hitl/token.go").read_text())
        targets = [entry["target"] for entry in gateway["secrets"] if isinstance(entry, dict)] + [entry["target"] for entry in gateway["configs"]]
        self.assertEqual(len(targets), len(set(targets)))
        self.assertEqual(sorted(targets), sorted([self.TOOLGW_SECRET_DIR + "/hitl/capability-token-key",
                                                  *(self.TOOLGW_WEBHOOK_DIR + capability + "/" + leaf for capability in self.DEMO_CAPABILITIES for leaf in ("executor-url", "signing-key"))]))
        self.assertTrue(all(target.startswith(self.TOOLGW_SECRET_DIR + "/") for target in targets))
        story = json.loads((ROOT / local_compose.DEMO_STORY_FILE).read_text())
        [acme] = [tenant for tenant in story["tenants"] if tenant["key"] == "acme"]
        self.assertEqual(acme["id"], self.DEMO_TENANT)
        self.assertEqual(local_compose.demo_tenant_id(ROOT), self.DEMO_TENANT)
        self.assertEqual((local_compose.DEMO_TENANT_KEY, local_compose.DEMO_TENANT), ("LOCAL_DEMO_TENANT_ID", "acme"))
        self.assertEqual({tool["name"] for tool in story["tools"]} & set(self.DEMO_CAPABILITIES), set(self.DEMO_CAPABILITIES))
        policy = (ROOT / local_compose.DEMO_POLICY_FILE).read_text()
        self.assertIn("demo_capabilities := {" + ", ".join('"' + c + '"' for c in self.DEMO_CAPABILITIES + self.DEMO_HOOK_CAPABILITIES) + "}\n", policy)
        tools = (ROOT / "cmd/demo-tools/main.go").read_text()
        for capability in self.DEMO_CAPABILITIES:
            self.assertIn('"' + capability + '"', tools)
        url = self.compose_doc()["configs"]["demo-tools-executor-url"]["content"]
        self.assertEqual(url, "http://" + environment["TOOLGW_WEBHOOK_ALLOWED_HOSTS"] + "/v1/execute")
        tools_service = self.service("demo-tools")
        self.assertEqual(environment["TOOLGW_WEBHOOK_ALLOWED_HOSTS"], "demo-tools:" + tools_service["environment"]["DEMO_TOOLS_ADDR"].rsplit(":", 1)[1])
        # demo-tools verifies with the same secret tool-gw signs with.
        self.assertEqual(tools_service["environment"]["DEMO_TOOLS_SIGNING_KEY_FILE"], "/run/secrets/demo-tools-signing-key")
        self.assertEqual(tools_service["secrets"], ["demo-tools-signing-key"])
        # The worker mints approval tokens with the key tool-gw redeems them with.
        self.assertEqual(self.WORKER_ENV["WORKER_HITL_TOKEN_KEY_FILE"], "/run/secrets/hitl-token-key")
        self.assertEqual(self.TOOLGW_SECRET_TREE[self.TOOLGW_SECRET_DIR + "/hitl/capability-token-key"], "hitl-token-key")

    def test_demo_tenant_id_comes_from_the_story_and_reaches_compose(self):
        # `up` passes the demo tenant's id from the story file (an inherited value never
        # leaks in) and refuses a story it cannot read it from; down, ps, exec and run pass a
        # placeholder and never fail on the story (they create no tool-gw container).
        root = self.roots[0]
        self.call(root, "init-env")
        project = local_compose.project_name(root)
        self.env["LOCAL_DEMO_TENANT_ID"] = "018f6b2a-7c3e-7a11-8b4d-ffffffffffff"
        self.addCleanup(self.env.pop, "LOCAL_DEMO_TENANT_ID", None)
        self.call(root, "up")
        state = json.loads(self.state.read_text())
        self.assertEqual(state["projects"][project]["tenant"], self.DEMO_TENANT)
        self.assertEqual(local_compose.DEMO_TENANT_PLACEHOLDER, "00000000-0000-7000-8000-000000000000")
        self.assertIsNotNone(local_compose.UUID_V7.fullmatch(local_compose.DEMO_TENANT_PLACEHOLDER))
        story = root / local_compose.DEMO_STORY_FILE
        good = story.read_text()
        bad = {"missing": None, "not json": "{", "no tenants": "{}", "no acme": json.dumps({"tenants": [{"key": "northwind", "id": self.DEMO_TENANT}]}),
               "two acme": json.dumps({"tenants": [{"key": "acme", "id": self.DEMO_TENANT}] * 2}),
               "no id": json.dumps({"tenants": [{"key": "acme"}]}), "id not a string": json.dumps({"tenants": [{"key": "acme", "id": 7}]}),
               "not a uuidv7": json.dumps({"tenants": [{"key": "acme", "id": "018f6b2a-7c3e-4a11-8b4d-9e0f1a2b3c4d"}]}),
               "path in id": json.dumps({"tenants": [{"key": "acme", "id": "../../" + self.DEMO_TENANT}]}),
               "tenants not a list of objects": json.dumps({"tenants": ["acme"]})}
        for name, content in bad.items():
            with self.subTest(story=name):
                story.unlink()
                if content is not None:
                    story.write_text(content)
                self.assertRaises(ValueError, local_compose.demo_tenant_id, root)
                result = self.call(root, "up", ok=False)
                self.assertIn(local_compose.DEMO_STORY_FILE, result.stderr)
                story.write_text(good)
        story.unlink()
        calls = len(json.loads(self.state.read_text())["calls"])
        self.call(root, "ps")
        self.call(root, "exec", "-T", "postgres", "true")
        self.call(root, "run", "local-svid", "--once", "--stdout")
        self.call(root, "down")
        recorded = json.loads(self.state.read_text())["calls"][calls:]
        self.assertEqual([call["action"] for call in recorded], ["ps", "exec", "run", "down"])
        self.assertEqual({call["tenant"] for call in recorded}, {local_compose.DEMO_TENANT_PLACEHOLDER})
        story.write_text(good)

    # The credential regex of internal/shared/telemetry/clickhouse_pack_test.go:63.
    CREDENTIAL_WORD = re.compile(r"(?i)passw|pwd|secret|token|credential|bearer|auth|private[_-]?key|api[_-]?key|access[_-]?key|key[_-]?(file|pem)")
    COMPOSE_CREDENTIAL_LINES = (
        "# which generates every credential into the gitignored 0600 deploy/local/.env and the ten key",
        "# passes them to the secrets below. Containers read every credential from /run/secrets; none is a",
        "# temporal-bootstrap, then control-api; with COMPOSE_PROFILES=demo also minio-credential-guard ->",
        "      POSTGRES_PASSWORD: ${LOCAL_POSTGRES_PASSWORD:?generate deploy/local/.env with make up}",
        "      VALKEY_PASSWORD: ${LOCAL_VALKEY_PASSWORD:?generate deploy/local/.env with make up}",
        '    command: ["sh", "-c", "exec valkey-server --requirepass \\"$$VALKEY_PASSWORD\\""]',
        '      test: ["CMD-SHELL", "VALKEYCLI_AUTH=$$VALKEY_PASSWORD valkey-cli ping | grep -qx PONG"]',
        "    image: ghcr.io/navikt/mock-oauth2-server:6.0.2@sha256:b538810afd589d42fbfb856c588c2065eaeed1dc528d6c532972048e67fc2aff",
        "      MIGRATION_DATABASE_URL_FILE: /run/secrets/migrate-database-url",
        "    secrets: [migrate-database-url]",
        "  # One-shot: gives tenancy_app (NOSUPERUSER, NOBYPASSRLS) a login with the generated password.",
        "  # The password reaches psql through its own \\set from the secret file, never through argv.",
        "    secrets: [postgres-password, tenancy-app-password]",
        "        for name in postgres-password tenancy-app-password; do",
        '          if [ ! -s "/run/secrets/$$name" ]; then',
        '            echo "db-app-login: /run/secrets/$$name is empty or missing; run scripts/local_compose.py init-env" >&2',
        "        PGPASSWORD=\"$$(cat /run/secrets/postgres-password)\" exec psql -X -q -v ON_ERROR_STOP=1 -h postgres -U postgres -d local_preview <<'SQL'",
        "        \\set pw `cat /run/secrets/tenancy-app-password`",
        "        ALTER ROLE tenancy_app WITH LOGIN PASSWORD :'pw';",
        "      CONTROL_API_MOCK_AUTH: enabled",
        "      CONTROL_API_DATABASE_URL_FILE: /run/secrets/control-api-database-url",
        "      CONTROL_API_VALKEY_PASSWORD_FILE: /run/secrets/valkey-password",
        "      CONTROL_API_OIDC_CLIENT_SECRET_FILE: /run/secrets/oidc-client-secret",
        "      OBJECT_STORE_ACCESS_KEY_FILE: /run/secrets/minio-access-key",
        "      OBJECT_STORE_SECRET_KEY_FILE: /run/secrets/minio-root-password",
        # the verdict key, a key of its own.
        "      CONTROL_API_VERDICT_SIGNING_KEY_FILE: /run/secrets/verdict-signing-key",
        # rotation: and the verdict public keyring beside it.
        "      CONTROL_API_VERDICT_PUBLIC_KEYRING_FILE: /run/secrets/verdict-public-keyring",
        "      CONTROL_API_KILL_SIGNING_KEY_FILE: /run/secrets/kill-signing-key",
        # control-api verifies an agent's bearer with the local issuer's public key.
        "      # exactly local, and an agent bearer opens three routes only: POST /v1/approvals,",
        "      CONTROL_API_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE: /run/secrets/local-issuer-public-key",
        # control-api verifies a published policy version with the policy signing pair's public half.
        "      CONTROL_API_POLICY_PUBLIC_KEY_FILE: /run/secrets/policy-signing-public-key",
        # control-api verifies a marketplace listing's signature with the demo publisher's public key.
        "      CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE: /run/secrets/marketplace-verifier-key",
        # SCIM's token directory (one digest-named file holding the demo tenant id), mounted read-only.
        "      CONTROL_API_SCIM_TOKENS_DIR: /etc/control-api/scim-tokens",
        # the vendor egress allow-list names oauth2.googleapis.com, a host, not a credential.
        "      CONTROL_API_SHADOW_EGRESS_ALLOWED_HOSTS: agent-registry-control.us-east-1.api.aws:443,agentregistry.googleapis.com:443,oauth2.googleapis.com:443",
        "      PLATFORM_LICENCE_FILE: /run/secrets/licence",
        "      PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE: /run/secrets/licence-public-key",
        "    secrets: [control-api-database-url, valkey-password, oidc-client-secret, minio-access-key, minio-root-password, kill-signing-key, local-issuer-public-key, policy-signing-public-key, marketplace-verifier-key, verdict-signing-key, verdict-public-keyring, licence, licence-public-key]",
        "      - ./.env.scim-tokens:/etc/control-api/scim-tokens:ro",
        "  # origin, and the UI forwards /auth and the API to the in-network control-api.",
        "      APP_AUTH_MODE: session",
        "  # Dependency guard for the shell-less MinIO image: exits 64 unless the root password",
        "  # secret holds the 48 generated bytes and the KMS secret holds one static key line.",
        "  minio-credential-guard:",
        "    secrets: [minio-root-password, minio-kms-secret-key]",
        "        if [ \"$$(wc -c < /run/secrets/minio-root-password 2>/dev/null | tr -d ' ')\" != 48 ]; then",
        '          echo "minio-credential-guard: /run/secrets/minio-root-password must hold the 48-byte LOCAL_MINIO_PASSWORD; run scripts/local_compose.py init-env" >&2',
        "        if [ \"$$(wc -c < /run/secrets/minio-kms-secret-key 2>/dev/null | tr -d ' ')\" != 62 ] || ! grep -Eqx 'agent-guard-local:[A-Za-z0-9+/]{43}=' /run/secrets/minio-kms-secret-key; then",
        '          echo "minio-credential-guard: /run/secrets/minio-kms-secret-key must hold the static KMS key derived from LOCAL_MINIO_KMS_SEED; run scripts/local_compose.py init-env" >&2',
        '  # One static KMS key (MINIO_KMS_SECRET_KEY_FILE, "<name>:<base64 of 32 bytes>", derived by',
        "      MINIO_ROOT_USER_FILE: /run/secrets/minio-access-key",
        "      MINIO_ROOT_PASSWORD_FILE: /run/secrets/minio-root-password",
        "      MINIO_KMS_SECRET_KEY_FILE: /run/secrets/minio-kms-secret-key",
        "    secrets: [minio-access-key, minio-root-password, minio-kms-secret-key]",
        "      minio-credential-guard: {condition: service_completed_successfully}",
        # the worker mints the resumed call's agent token with the local issuer's private key.
        "  # capability token and a JWT-SVID the worker mints for that one call (60 s, audience tool-gw)",
        "  # as the agent that filed the approval, so the gateway authenticates it, runs the held call",
        "  # (WORKER_HITL_LOCAL_ISSUER_KEY_FILE): it refuses to start with it unless TEMPORAL_ENVIRONMENT",
        # the worker signs a tenant's published policy version; it alone mounts that key.
        "  # tenant's next policy version and signs it here (WORKER_POLICY_SIGNING_KEY_FILE). This is the",
        "      WORKER_DATABASE_URL_FILE: /run/secrets/control-api-database-url",
        "      WORKER_S3_ACCESS_KEY_FILE: /run/secrets/minio-access-key",
        "      WORKER_S3_SECRET_KEY_FILE: /run/secrets/minio-root-password",
        "      WORKER_VALKEY_PASSWORD_FILE: /run/secrets/valkey-password",
        "      WORKER_HITL_TOKEN_KEY_FILE: /run/secrets/hitl-token-key",
        "      WORKER_HITL_LOCAL_ISSUER_KEY_FILE: /run/secrets/local-issuer-key",
        "      WORKER_KILL_SIGNING_KEY_FILE: /run/secrets/kill-signing-key",
        "      WORKER_POLICY_SIGNING_KEY_FILE: /run/secrets/policy-signing-key",
        # the worker verifies the stored version it publishes over with the public half.
        "      WORKER_POLICY_PUBLIC_KEY_FILE: /run/secrets/policy-signing-public-key",
        "    secrets: [control-api-database-url, valkey-password, minio-access-key, minio-root-password, hitl-token-key, kill-signing-key, local-issuer-key, policy-signing-key, policy-signing-public-key]",
        # tool-gw, demo-tools and local-svid.
        "  #   TOOLGW_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE  Compose runs no SPIRE, so agent JWT-SVIDs are",
        "  #   TOOLGW_POLICY_FILE  the demo policy deploy/local/policy/authz_demo.rego replaces the platform",
        "  # TOOLGW_SECRET_DIR is a tree of files under /run/secrets/tool-gw, one per secret name the",
        "  # gateway asks for: hitl/capability-token-key (the worker's HITL token key) and, per demo",
        "  # verifies with). Each file is a Compose secret or config mounted at that path. Kill snapshots",
        # tool-gw mounts the policy signing pair's public half for the gateway that will verify policy versions.
        "  # TOOLGW_POLICY_PUBLIC_KEY_FILE is the public half of the policy signing pair. tool-gw",
        "      TOOLGW_DATABASE_URL_FILE: /run/secrets/control-api-database-url",
        "      TOOLGW_POLICY_FILE: /etc/tool-gw/policy/authz_demo.rego",
        "      TOOLGW_POLICY_VERSION: demo-authz-v1",
        "      TOOLGW_VALKEY_PASSWORD_FILE: /run/secrets/valkey-password",
        "      TOOLGW_HITL_VALKEY_PASSWORD_FILE: /run/secrets/valkey-password",
        "      TOOLGW_KILL_VALKEY_PASSWORD_FILE: /run/secrets/valkey-password",
        "      TOOLGW_KILL_PUBLIC_KEY_FILE: /run/secrets/kill-public-key",
        "      TOOLGW_RUN_TAINT_VALKEY_PASSWORD_FILE: /run/secrets/valkey-password",
        "      TOOLGW_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE: /run/secrets/local-issuer-public-key",
        "      TOOLGW_POLICY_PUBLIC_KEY_FILE: /run/secrets/policy-signing-public-key",
        "      TOOLGW_VERDICT_SIGNING_KEY_FILE: /run/secrets/verdict-signing-key",
        "      TOOLGW_VERDICT_PUBLIC_KEYRING_FILE: /run/secrets/verdict-public-keyring",
        "      TOOLGW_SECRET_DIR: /run/secrets/tool-gw",
        # S3 model path: the opt-in classifier's credential mode is a mode name (local-mock), not a secret.
        "      TOOLGW_INJECTION_CREDENTIAL: ${LOCAL_INJECTION_MODEL:+local-mock}",
        "    secrets:",
        "      - valkey-password",
        "      - source: hitl-token-key",
        "        target: /run/secrets/tool-gw/hitl/capability-token-key",
        "        target: /run/secrets/tool-gw/toolgw/webhook/${LOCAL_DEMO_TENANT_ID:?use scripts/local_compose.py}/kb.search/signing-key",
        "        target: /run/secrets/tool-gw/toolgw/webhook/${LOCAL_DEMO_TENANT_ID:?use scripts/local_compose.py}/repo.read_file/signing-key",
        "        target: /run/secrets/tool-gw/toolgw/webhook/${LOCAL_DEMO_TENANT_ID:?use scripts/local_compose.py}/billing.lookup/signing-key",
        "        target: /run/secrets/tool-gw/toolgw/webhook/${LOCAL_DEMO_TENANT_ID:?use scripts/local_compose.py}/kb.search/executor-url",
        "        target: /run/secrets/tool-gw/toolgw/webhook/${LOCAL_DEMO_TENANT_ID:?use scripts/local_compose.py}/repo.read_file/executor-url",
        "        target: /run/secrets/tool-gw/toolgw/webhook/${LOCAL_DEMO_TENANT_ID:?use scripts/local_compose.py}/billing.lookup/executor-url",
        "      - ./policy/authz_demo.rego:/etc/tool-gw/policy/authz_demo.rego:ro",
        "      DEMO_TOOLS_SIGNING_KEY_FILE: /run/secrets/demo-tools-signing-key",
        "    secrets: [demo-tools-signing-key]",
        "      LOCAL_SVID_KEY_FILE: /run/secrets/local-issuer-key",
        "    secrets: [local-issuer-key]",
        # the audit archive job reads its database URL and the two MinIO values from files.
        "      AUDIT_ARCHIVE_DATABASE_URL_FILE: /run/secrets/control-api-database-url",
        "      AUDIT_ARCHIVE_S3_ACCESS_KEY_FILE: /run/secrets/minio-access-key",
        "      AUDIT_ARCHIVE_S3_SECRET_KEY_FILE: /run/secrets/minio-root-password",
        "    secrets: [control-api-database-url, minio-access-key, minio-root-password]",
        # the demo agent and its identity sidecar; then the tmpfs volume of the token file.
        "  # DEMO_AGENT_TOKEN_TTL_SECONDS is set when the stack starts). The file is on a tmpfs volume both",
        "      LOCAL_SVID_KEY_FILE: /run/secrets/local-issuer-key",
        "      LOCAL_SVID_TTL_SECONDS: ${LOCAL_DEMO_AGENT_TOKEN_TTL_SECONDS:?use scripts/local_compose.py}",
        "      LOCAL_SVID_TOKEN_FILE: /run/demo-agent-token/token",
        "    secrets: [local-issuer-key]",
        "      - demo-agent-token:/run/demo-agent-token",
        # the second sidecar (audience control-api), then the agent with its two token files.
        "  # The agent's second identity sidecar, for the second audience. A token has exactly one",
        "      LOCAL_SVID_KEY_FILE: /run/secrets/local-issuer-key",
        "      LOCAL_SVID_TTL_SECONDS: ${LOCAL_DEMO_AGENT_TOKEN_TTL_SECONDS:?use scripts/local_compose.py}",
        "      LOCAL_SVID_TOKEN_FILE: /run/demo-agent-token/control-api-token",
        "    secrets: [local-issuer-key]",
        "      - demo-agent-token:/run/demo-agent-token",
        "  # SDK to tool-gw with the first sidecar's token; a call tool-gw holds is filed for approval",
        "  # through the SDK at control-api with the second sidecar's token, and the graph pauses",
        "  # owner (an agent's own token opens only its approvals there). It mounts no secret: its only",
        "  # credentials are the two token files. Its HTTP endpoint is an unauthenticated demo control,",
        "      DEMO_AGENT_TOKEN_FILE: /run/demo-agent-token/token",
        "      DEMO_AGENT_CONTROL_TOKEN_FILE: /run/demo-agent-token/control-api-token",
        "      DEMO_AGENT_POLICY_FILE: /etc/demo-agent/policy/authz_demo.rego",
        "      - demo-agent-token:/run/demo-agent-token:ro",
        "      - ./policy/authz_demo.rego:/etc/demo-agent/policy/authz_demo.rego:ro",
        "  # Where the identity sidecars write the demo agent's tokens (one file per audience). A",
        "  demo-agent-token:",
        "  # Where tool-gw's webhook executor sends the demo capabilities (not a credential; the",
        "# Every credential a container reads. Environment-sourced secrets come from the",
        "secrets:",
        "  valkey-password:",
        "    environment: LOCAL_VALKEY_PASSWORD",
        "  oidc-client-secret:",
        "    environment: LOCAL_OIDC_CLIENT_SECRET",
        "  postgres-password:",
        "    environment: LOCAL_POSTGRES_PASSWORD",
        "  tenancy-app-password:",
        "    environment: LOCAL_TENANCY_APP_PASSWORD",
        "  minio-access-key:",
        "    environment: LOCAL_MINIO_ACCESS_KEY",
        "  minio-root-password:",
        "    environment: LOCAL_MINIO_PASSWORD",
        "  hitl-token-key:",
        "    environment: LOCAL_HITL_TOKEN_KEY",
        "  minio-kms-secret-key:",
        "    environment: LOCAL_MINIO_KMS_SECRET_KEY",
    )

    @staticmethod
    def compose_lines_outside_pack_regions():
        """The Compose file's lines without the ClickHouse region (its header comment to the top-level
        networks key; clickhouse_pack_test.go) and the Kafka service with its leading comment
        (credentials_test.go splitComposeService), whose own allowlists own them."""
        raw = (ROOT / "deploy/local/docker-compose.yml").read_text(encoding="utf-8")
        if raw.count(CLICKHOUSE_HEADER) != 1:
            raise AssertionError("the ClickHouse header comment is not exactly once in the Compose file")
        start = raw.rindex("\n", 0, raw.index(CLICKHOUSE_HEADER)) + 1
        if not raw.startswith("  #", start):
            raise AssertionError("the ClickHouse header is not a comment line")
        end = raw.index("\nnetworks:\n")
        lines = (raw[:start] + raw[end:]).split("\n")
        kafka = lines.index("  kafka:")
        first = kafka
        while first > 0 and lines[first - 1].startswith("  #"):
            first -= 1
        last = kafka
        for index in range(kafka + 1, len(lines)):
            stripped = lines[index].strip()
            if stripped == "" or stripped.startswith("#"):
                continue
            if not lines[index].startswith("    "):
                break
            last = index
        return lines[:first] + lines[last + 1:]

    def test_compose_credential_lines_are_an_exact_allowlist(self):
        # F4: every credential-bearing line of every service and of the secrets block,
        # outside the ClickHouse and Kafka regions, is one of the enumerated lines, in order.
        found = [line for line in self.compose_lines_outside_pack_regions() if self.CREDENTIAL_WORD.search(line)]
        self.assertEqual(found, list(self.COMPOSE_CREDENTIAL_LINES))
        # Compose merges an override file without being asked (docker-compose.override.yml, compose.yaml): none may
        # exist. The one other file is the verdict rotation overlay, which Compose never merges by name: the
        # wrapper adds it as a second -f file only for LOCAL_VERDICT_ROTATION=1, and it holds nothing but the two verdict secrets.
        self.assertEqual(sorted(p.name for p in (ROOT / "deploy/local").iterdir() if re.search(r"(?i)compose.*\.ya?ml$", p.name)),
                         ["docker-compose.verdict-rotation.yml", "docker-compose.yml"])
        overlay = (ROOT / local_compose.ROTATION_OVERLAY).read_text()
        self.assertEqual([line for line in overlay.splitlines() if line and not line.lstrip().startswith("#")],
                         ["secrets:", "  verdict-signing-key:", "    file: ./.env.verdict-rotation-seed",
                          "  verdict-public-keyring:", "    file: ./.env.verdict-rotation-keyring.json"])

    # Compose interpolation: ${NAME...} or $NAME, but never the $$ escape (a literal $ for the shell).
    INTERPOLATION = re.compile(r"(?<!\$)\$(?:\{([A-Za-z_]\w*)|([A-Za-z_]\w*))")
    INTERPOLATIONS = {
        # service: the names Compose interpolates into it (outside the ClickHouse and Kafka regions).
        "postgres": {"LOCAL_POSTGRES_PASSWORD"}, "valkey": {"LOCAL_VALKEY_PASSWORD"},
        "migrate": {"LOCAL_MIGRATE_SOURCE_SHA256"}, "temporal-bootstrap": {"LOCAL_WORKER_SOURCE_SHA256"},
        "control-api": {"LOCAL_GO_SOURCE_SHA256", "LOCAL_OIDC_ISSUER", "LOCAL_PUBLIC_BASE_URL", "LOCAL_INJECTION_MODEL"},
        # the UI gets the demo agent's origin (or why the page's control is off) and,
        # the tenant the agent acts in, and nothing else.
        "ui": {"LOCAL_UI_SOURCE_SHA256", "LOCAL_UI_DEMO_AGENT_ORIGIN", "LOCAL_UI_DEMO_AGENT_OFF", "LOCAL_DEMO_TENANT_ID"}, "worker-temporal": {"LOCAL_WORKER_SOURCE_SHA256"},
        # The console gets its image's source label and nothing else.
        "console": {"LOCAL_CONSOLE_SOURCE_SHA256"},
        # each new image's source label, and the demo tenant's id in tool-gw's secret tree.
        # S3 model path: and the opt-in injection classifier switch (empty: heuristic only), on both sides.
        "tool-gw": {"LOCAL_TOOLGW_SOURCE_SHA256", "LOCAL_DEMO_TENANT_ID", "LOCAL_INJECTION_MODEL"}, "demo-tools": {"LOCAL_DEMOTOOLS_SOURCE_SHA256"},
        "local-svid": {"LOCAL_LOCALSVID_SOURCE_SHA256"},
        # the audit archive job gets its image's source label and nothing else.
        "audit-archive": {"LOCAL_AUDITARCHIVE_SOURCE_SHA256"},
        # the sidecar gets the tenant, the agent id and the token lifetime; the agent the four ids.
        "demo-agent-identity": {"LOCAL_LOCALSVID_SOURCE_SHA256", "LOCAL_DEMO_TENANT_ID", "LOCAL_DEMO_AGENT_ID", "LOCAL_DEMO_AGENT_TOKEN_TTL_SECONDS"},
        # the second sidecar (audience control-api) gets exactly what the first gets.
        "demo-agent-control-identity": {"LOCAL_LOCALSVID_SOURCE_SHA256", "LOCAL_DEMO_TENANT_ID", "LOCAL_DEMO_AGENT_ID", "LOCAL_DEMO_AGENT_TOKEN_TTL_SECONDS"},
        "demo-agent": {"LOCAL_DEMOAGENT_SOURCE_SHA256", "LOCAL_DEMO_TENANT_ID", "LOCAL_DEMO_AGENT_ID", "LOCAL_DEMO_AGENT_VERSION_IDS", "LOCAL_DEMO_AGENT_GRANTOR_ID"},
    }
    INTERPOLATION_LINES = (
        "      POSTGRES_PASSWORD: ${LOCAL_POSTGRES_PASSWORD:?generate deploy/local/.env with make up}",
        "      VALKEY_PASSWORD: ${LOCAL_VALKEY_PASSWORD:?generate deploy/local/.env with make up}",
        "        io.pingalert.agentguard.local.migrate-source-sha256: ${LOCAL_MIGRATE_SOURCE_SHA256:-}",
        "        io.pingalert.agentguard.local.worker-source-sha256: ${LOCAL_WORKER_SOURCE_SHA256:-}",
        "        io.pingalert.agentguard.local.go-source-sha256: ${LOCAL_GO_SOURCE_SHA256:?use scripts/local_compose.py}",
        "      CONTROL_API_OIDC_ISSUER: ${LOCAL_OIDC_ISSUER:-http://oidc.localhost:18090/local}",
        "      CONTROL_API_PUBLIC_BASE_URL: ${LOCAL_PUBLIC_BASE_URL:-http://localhost:3000}",
        "      CONTROL_API_INJECTION_MODEL: ${LOCAL_INJECTION_MODEL:-}",
        "        io.pingalert.agentguard.local.ui-source-sha256: ${LOCAL_UI_SOURCE_SHA256:?use scripts/local_compose.py}",
        "      DEMO_AGENT_ORIGIN: ${LOCAL_UI_DEMO_AGENT_ORIGIN:-}",
        "      DEMO_AGENT_OFF: ${LOCAL_UI_DEMO_AGENT_OFF:-}",
        "      DEMO_AGENT_TENANT_ID: ${LOCAL_DEMO_TENANT_ID:?use scripts/local_compose.py}",
        "        io.pingalert.agentguard.local.console-source-sha256: ${LOCAL_CONSOLE_SOURCE_SHA256:?use scripts/local_compose.py}",
        "        io.pingalert.agentguard.local.worker-source-sha256: ${LOCAL_WORKER_SOURCE_SHA256:-}",
        "        io.pingalert.agentguard.local.toolgw-source-sha256: ${LOCAL_TOOLGW_SOURCE_SHA256:-}",
        "      TOOLGW_INJECTION_MODEL: ${LOCAL_INJECTION_MODEL:+http://control-api:8080}",
        "      TOOLGW_INJECTION_CREDENTIAL: ${LOCAL_INJECTION_MODEL:+local-mock}",
        *("        target: /run/secrets/tool-gw/toolgw/webhook/${LOCAL_DEMO_TENANT_ID:?use scripts/local_compose.py}/" + capability + "/signing-key"
          for capability in ("kb.search", "repo.read_file", "billing.lookup")),
        *("        target: /run/secrets/tool-gw/toolgw/webhook/${LOCAL_DEMO_TENANT_ID:?use scripts/local_compose.py}/" + capability + "/executor-url"
          for capability in ("kb.search", "repo.read_file", "billing.lookup")),
        "        io.pingalert.agentguard.local.demotools-source-sha256: ${LOCAL_DEMOTOOLS_SOURCE_SHA256:-}",
        "        io.pingalert.agentguard.local.localsvid-source-sha256: ${LOCAL_LOCALSVID_SOURCE_SHA256:-}",
        "        io.pingalert.agentguard.local.auditarchive-source-sha256: ${LOCAL_AUDITARCHIVE_SOURCE_SHA256:-}",
        "        io.pingalert.agentguard.local.localsvid-source-sha256: ${LOCAL_LOCALSVID_SOURCE_SHA256:-}",
        "      LOCAL_SVID_TENANT_ID: ${LOCAL_DEMO_TENANT_ID:?use scripts/local_compose.py}",
        "      LOCAL_SVID_AGENT_ID: ${LOCAL_DEMO_AGENT_ID:?use scripts/local_compose.py}",
        "      LOCAL_SVID_TTL_SECONDS: ${LOCAL_DEMO_AGENT_TOKEN_TTL_SECONDS:?use scripts/local_compose.py}",
        "        io.pingalert.agentguard.local.localsvid-source-sha256: ${LOCAL_LOCALSVID_SOURCE_SHA256:-}",
        "      LOCAL_SVID_TENANT_ID: ${LOCAL_DEMO_TENANT_ID:?use scripts/local_compose.py}",
        "      LOCAL_SVID_AGENT_ID: ${LOCAL_DEMO_AGENT_ID:?use scripts/local_compose.py}",
        "      LOCAL_SVID_TTL_SECONDS: ${LOCAL_DEMO_AGENT_TOKEN_TTL_SECONDS:?use scripts/local_compose.py}",
        "        io.pingalert.agentguard.local.demoagent-source-sha256: ${LOCAL_DEMOAGENT_SOURCE_SHA256:-}",
        "      DEMO_AGENT_TENANT_ID: ${LOCAL_DEMO_TENANT_ID:?use scripts/local_compose.py}",
        "      DEMO_AGENT_ID: ${LOCAL_DEMO_AGENT_ID:?use scripts/local_compose.py}",
        "      DEMO_AGENT_VERSION_IDS: ${LOCAL_DEMO_AGENT_VERSION_IDS:?use scripts/local_compose.py}",
        "      DEMO_AGENT_GRANTOR_ID: ${LOCAL_DEMO_AGENT_GRANTOR_ID:?use scripts/local_compose.py}",
    )
    CREDENTIAL_NAME_LINES = (
        "      POSTGRES_PASSWORD: ${LOCAL_POSTGRES_PASSWORD:?generate deploy/local/.env with make up}",
        "      VALKEY_PASSWORD: ${LOCAL_VALKEY_PASSWORD:?generate deploy/local/.env with make up}",
        '          echo "minio-credential-guard: /run/secrets/minio-root-password must hold the 48-byte LOCAL_MINIO_PASSWORD; run scripts/local_compose.py init-env" >&2',
        '          echo "minio-credential-guard: /run/secrets/minio-kms-secret-key must hold the static KMS key derived from LOCAL_MINIO_KMS_SEED; run scripts/local_compose.py init-env" >&2',
        "    environment: LOCAL_CONTROL_API_DATABASE_URL",
        "    environment: LOCAL_MIGRATE_DATABASE_URL",
        "    environment: LOCAL_VALKEY_PASSWORD",
        "    environment: LOCAL_OIDC_CLIENT_SECRET",
        "    environment: LOCAL_POSTGRES_PASSWORD",
        "    environment: LOCAL_TENANCY_APP_PASSWORD",
        "    environment: LOCAL_MINIO_ACCESS_KEY",
        "    environment: LOCAL_MINIO_PASSWORD",
        "    environment: LOCAL_HITL_TOKEN_KEY",
        "    environment: LOCAL_MINIO_KMS_SECRET_KEY",
        "    environment: LOCAL_DEMO_TOOLS_SIGNING_KEY",
    )

    def interpolated_names(self, node):
        if isinstance(node, dict):
            return set().union(set(), *(self.interpolated_names(k) | self.interpolated_names(v) for k, v in node.items()))
        if isinstance(node, list):
            return set().union(set(), *(self.interpolated_names(v) for v in node))
        if isinstance(node, str):
            return {a or b for a, b in self.INTERPOLATION.findall(node)}
        return set()

    def test_compose_interpolations_and_credential_names_are_closed(self):
        # F4/F5: the derived database URLs carry no credential word, so the line
        # allowlist cannot see them. Every interpolation and every generated or derived name is
        # therefore closed exactly: Compose interpolates only the two server passwords, the source
        # labels, control-api's public origins and the demo tenant's id
        # in the paths of tool-gw's secret tree, each into its own service; every name of ENV_KEYS
        # and DERIVED_KEYS appears only there, in the top-level secrets block and in the MinIO
        # guard's refusal message.
        services = self.compose_doc()["services"]
        regions_owned_elsewhere = {"kafka", "clickhouse", "otel-collector"}
        found = {name: self.interpolated_names(service) for name, service in services.items() if name not in regions_owned_elsewhere}
        self.assertEqual({k: v for k, v in found.items() if v}, self.INTERPOLATIONS)
        top = {k: v for k, v in self.compose_doc().items() if k not in ("services", "configs")}
        self.assertEqual(self.interpolated_names(top), set())
        # Not a credential and never inherited: scripts/local_compose.py sets the tenant id itself,
        # and the demo agent's ids and its token lifetime.
        self.assertNotIn(local_compose.DEMO_TENANT_KEY, names_of_credentials := set(local_compose.ENV_KEYS) | set(local_compose.DERIVED_KEYS))
        agent_names = {*local_compose.AGENT_COMPOSE_KEYS.values(), local_compose.AGENT_TTL_KEY}
        self.assertEqual(agent_names & names_of_credentials, set())
        self.assertEqual(agent_names, (self.INTERPOLATIONS["demo-agent"] | self.INTERPOLATIONS["demo-agent-identity"]) - {"LOCAL_DEMOAGENT_SOURCE_SHA256", "LOCAL_LOCALSVID_SOURCE_SHA256", "LOCAL_DEMO_TENANT_ID"})
        self.assertEqual(self.INTERPOLATIONS["demo-agent-control-identity"], self.INTERPOLATIONS["demo-agent-identity"])
        self.assertEqual({name for name in names_of_credentials if "SOURCE_SHA256" in name}, set())
        lines = self.compose_lines_outside_pack_regions()
        self.assertEqual([line for line in lines if self.INTERPOLATION.search(line)], list(self.INTERPOLATION_LINES))
        names = set(local_compose.ENV_KEYS) | set(local_compose.DERIVED_KEYS)
        self.assertEqual([line for line in lines if any(name in line for name in names)], list(self.CREDENTIAL_NAME_LINES))
        # The secrets block names each derived URL exactly once, as its source.
        for name in ("LOCAL_CONTROL_API_DATABASE_URL", "LOCAL_MIGRATE_DATABASE_URL"):
            self.assertEqual(sum(name in line for line in lines), 1, name)

    INJECTION_SWITCH_ENV = {
        "CONTROL_API_INJECTION_MODEL": "${LOCAL_INJECTION_MODEL:-}",
        "TOOLGW_INJECTION_MODEL": "${LOCAL_INJECTION_MODEL:+http://control-api:8080}",
        "TOOLGW_INJECTION_CREDENTIAL": "${LOCAL_INJECTION_MODEL:+local-mock}",
    }

    CONTROL_API_ENV = {
        "CONTROL_API_ADDR": "0.0.0.0:8080", "CONTROL_API_ENVIRONMENT": "local",
        "CONTROL_API_MODE": "local", "CONTROL_API_MOCK_AUTH": "enabled",
        "CONTROL_API_DATABASE_URL_FILE": "/run/secrets/control-api-database-url",
        "PLATFORM_ENTITLEMENTS_FILE": "/etc/control-api/entitlements.json",
        "CONTROL_API_VALKEY_ADDR": "valkey:6379", "CONTROL_API_VALKEY_PASSWORD_FILE": "/run/secrets/valkey-password",
        "CONTROL_API_OIDC_ISSUER": "${LOCAL_OIDC_ISSUER:-http://oidc.localhost:18090/local}", "CONTROL_API_OIDC_CLIENT_ID": "agent-guard",
        "CONTROL_API_OIDC_CLIENT_SECRET_FILE": "/run/secrets/oidc-client-secret",
        "CONTROL_API_ROLE_MAP_FILE": "/etc/control-api/role-map.json",
        # The demo personas' admin group is the bootstrap admin group.
        "CONTROL_API_BOOTSTRAP_ADMIN_GROUP": "admin",
        "CONTROL_API_PUBLIC_BASE_URL": "${LOCAL_PUBLIC_BASE_URL:-http://localhost:3000}",
        "CONTROL_API_POLICY_DIR": "/etc/control-api/policies", "CONTROL_API_MAKER_CHECKER_FILE": "/etc/control-api/maker-checker.yaml",
        "OBJECT_STORE_ENDPOINT": "http://minio:9000", "OBJECT_STORE_BUCKET": "agent-guard-local",
        "OBJECT_STORE_ACCESS_KEY_FILE": "/run/secrets/minio-access-key", "OBJECT_STORE_SECRET_KEY_FILE": "/run/secrets/minio-root-password",
        "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS": "minio",
        "CONTROL_API_RUNTIME": "script", "CONTROL_API_RUNTIME_SCRIPT_FILE": "/etc/control-api/runtime-script.json",
        "CONTROL_API_MODEL_GATEWAY_MOCK": "enabled",
        # S3 model path: opt-in (LOCAL_INJECTION_MODEL=mock-echo); empty is unset.
        "CONTROL_API_INJECTION_MODEL": "${LOCAL_INJECTION_MODEL:-}",
        # the verdict key: control-api serves its public half and verifies decision rows.
        "CONTROL_API_VERDICT_SIGNING_KEY_FILE": "/run/secrets/verdict-signing-key",
        "CONTROL_API_VERDICT_PUBLIC_KEYRING_FILE": "/run/secrets/verdict-public-keyring",
        # run taint is on, with a 30 minute run lease.
        "CONTROL_API_RUN_TAINT": "enabled", "CONTROL_API_RUN_LEASE": "30m",
        "CONTROL_API_KILL_SIGNING_KEY_FILE": "/run/secrets/kill-signing-key", "CONTROL_API_KILL_KEY_ID": "local-kill-1",
        "CONTROL_API_KILL_FALLBACK_DIR": "/var/lib/control-api/kill-fallback", "CONTROL_API_KILL_TTL_SECONDS": "30",
        "CONTROL_API_AUDIT_TRAIL": "enabled", "CONTROL_API_STATUS_PAGE": "enabled", "CONTROL_API_PACKS_DEFAULT": "enabled",
        "TEMPORAL_FRONTEND_ADDRESS": "temporal:7233", "TEMPORAL_TASK_QUEUE": "platform-workflows",
        # the agent bearer path (an agent files and reads its own approvals), local only.
        "CONTROL_API_SPIFFE_TRUST_DOMAIN": "local.agent-guard.invalid", "CONTROL_API_SPIFFE_JWT_ISSUER": "urn:pingalert:agentguard:wim:local-issuer:compose",
        "CONTROL_API_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE": "/run/secrets/local-issuer-public-key",
        # the Policy Studio's verifier key (the public half of the policy signing pair).
        "CONTROL_API_POLICY_PUBLIC_KEY_FILE": "/run/secrets/policy-signing-public-key",
        # the marketplace verifier key (the public half of the demo publisher's pair) and the id approvers name.
        "CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE": "/run/secrets/marketplace-verifier-key",
        "CONTROL_API_MARKETPLACE_VERIFIER_KEY_ID": "local-marketplace-1",
        # SCIM is on; the bearer lookup reads the digest-named file init-env writes.
        "CONTROL_API_SCIM": "enabled", "CONTROL_API_SCIM_TOKENS_DIR": "/etc/control-api/scim-tokens",
        "CONTROL_API_SHADOW_VENDOR_FEEDS": "recorded",
        "CONTROL_API_SHADOW_EGRESS_ALLOWED_HOSTS": "agent-registry-control.us-east-1.api.aws:443,agentregistry.googleapis.com:443,oauth2.googleapis.com:443",
        # The one endpoint the demo's event subscription names. No publisher runs locally, so nothing is ever sent to it.
        "CONTROL_API_EVENT_SUBSCRIPTION_ALLOWED_HOSTS": "hooks.example.com:443",
        # the development licence init-env mints, and its public key (honoured: CONTROL_API_ENVIRONMENT is local).
        "PLATFORM_LICENCE_FILE": "/run/secrets/licence", "PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE": "/run/secrets/licence-public-key",
    }
    # demo-public-url: the two browser-facing origins scripts/local_compose.py derives from
    # DEMO_PUBLIC_URL and DEMO_OIDC_PUBLIC_URL; the defaults are the values the stack always had.
    PUBLIC_URL_ENV = {"CONTROL_API_OIDC_ISSUER": "${LOCAL_OIDC_ISSUER:-http://oidc.localhost:18090/local}",
                      "CONTROL_API_PUBLIC_BASE_URL": "${LOCAL_PUBLIC_BASE_URL:-http://localhost:3000}"}
    WORKER_ENV = {
        "TEMPORAL_ENVIRONMENT": "local", "TEMPORAL_FRONTEND_ADDRESS": "temporal:7233", "TEMPORAL_TASK_QUEUE": "platform-workflows",
        "TEMPORAL_WORKFLOWS": "agp.identity.HITLApprovalWorkflow,agp.identity.MakerCheckerWorkflow,agp.identity.DeprovisionCascadeWorkflow,agp.identity.DeprovisionSweepWorkflow",
        "PLATFORM_ENTITLEMENTS_FILE": "/etc/worker-temporal/entitlements.json", "CONTROL_API_PACKS_DEFAULT": "enabled",
        "WORKER_DATABASE_URL_FILE": "/run/secrets/control-api-database-url",
        "WORKER_S3_ENDPOINT": "http://minio:9000", "WORKER_S3_BUCKET": "agent-guard-local", "WORKER_S3_PLAIN_HTTP_HOST": "minio",
        "WORKER_S3_ACCESS_KEY_FILE": "/run/secrets/minio-access-key", "WORKER_S3_SECRET_KEY_FILE": "/run/secrets/minio-root-password",
        "WORKER_VALKEY_ADDR": "valkey:6379", "WORKER_VALKEY_PASSWORD_FILE": "/run/secrets/valkey-password",
        "WORKER_HITL_TOKEN_KEY_FILE": "/run/secrets/hitl-token-key", "WORKER_HITL_TOOLGW_URL": "http://tool-gw:8443/v1/tool-gateway/invoke",
        # the worker authenticates a resumed call as the agent that filed the approval, local only.
        "WORKER_HITL_SPIFFE_TRUST_DOMAIN": "local.agent-guard.invalid", "WORKER_HITL_SPIFFE_JWT_ISSUER": "urn:pingalert:agentguard:wim:local-issuer:compose",
        "WORKER_HITL_LOCAL_ISSUER_KEY_FILE": "/run/secrets/local-issuer-key",
        "WORKER_MAKER_CHECKER_FILE": "/etc/worker-temporal/maker-checker.yaml",
        "WORKER_KILL_SIGNING_KEY_FILE": "/run/secrets/kill-signing-key", "WORKER_KILL_KEY_ID": "local-kill-1",
        "WORKER_KILL_FALLBACK_DIR": "/var/lib/worker-temporal/kill-fallback", "WORKER_KILL_TTL_SECONDS": "30",
        # the key the maker-checker workflow's execute step signs a published policy version with.
        "WORKER_POLICY_SIGNING_KEY_FILE": "/run/secrets/policy-signing-key",
        # the public half, which the publisher verifies stored versions with.
        "WORKER_POLICY_PUBLIC_KEY_FILE": "/run/secrets/policy-signing-public-key",
    }

    # the Tool Gateway in the demo profile. Packs on: tools, identity, HITL, risk context.
    TOOLGW_ENV = {
        "TOOLGW_ADDR": "0.0.0.0:8443", "TOOLGW_ENVIRONMENT": "local",
        "AGP_TOOLS_ENABLED": "true", "AGP_IDENTITY_ENABLED": "true", "AGP_IDENTITY_HITL_ENABLED": "true", "AGP_RISK_CONTEXT": "enabled",
        "TOOLGW_DATABASE_URL_FILE": "/run/secrets/control-api-database-url",
        "TOOLGW_POLICY_FILE": "/etc/tool-gw/policy/authz_demo.rego", "TOOLGW_POLICY_VERSION": "demo-authz-v1",
        "TOOLGW_RISK_MAP_FILE": "/etc/tool-gw/policy/risk_map.rego",
        "TOOLGW_VALKEY_ADDR": "valkey:6379", "TOOLGW_VALKEY_PASSWORD_FILE": "/run/secrets/valkey-password", "TOOLGW_GATEWAY_PER_MINUTE": "600",
        "TOOLGW_HITL_VALKEY_ADDR": "valkey:6379", "TOOLGW_HITL_VALKEY_PASSWORD_FILE": "/run/secrets/valkey-password",
        "TOOLGW_KILL_VALKEY_ADDR": "valkey:6379", "TOOLGW_KILL_VALKEY_PASSWORD_FILE": "/run/secrets/valkey-password",
        "TOOLGW_KILL_KEY_ID": "local-kill-1", "TOOLGW_KILL_PUBLIC_KEY_FILE": "/run/secrets/kill-public-key",
        "TOOLGW_KILL_FALLBACK_DIR": "/var/lib/tool-gw/kill-fallback", "TOOLGW_KILL_TTL_SECONDS": "30",
        # the run taint control-api starts (CONTROL_API_RUN_TAINT); require_run_binding stays off (local).
        "TOOLGW_RUN_TAINT_VALKEY_ADDR": "valkey:6379", "TOOLGW_RUN_TAINT_VALKEY_PASSWORD_FILE": "/run/secrets/valkey-password",
        "TOOLGW_SPIFFE_TRUST_DOMAIN": "local.agent-guard.invalid", "TOOLGW_SPIFFE_JWT_ISSUER": "urn:pingalert:agentguard:wim:local-issuer:compose",
        "TOOLGW_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE": "/run/secrets/local-issuer-public-key",
        # the public half of the policy signing pair, for the gateway that verifies policy versions.
        "TOOLGW_POLICY_PUBLIC_KEY_FILE": "/run/secrets/policy-signing-public-key",
        # the verdict key tool-gw signs every decision row with.
        "TOOLGW_VERDICT_SIGNING_KEY_FILE": "/run/secrets/verdict-signing-key",
        "TOOLGW_VERDICT_PUBLIC_KEYRING_FILE": "/run/secrets/verdict-public-keyring",
        "TOOLGW_SECRET_DIR": "/run/secrets/tool-gw",
        "TOOLGW_WEBHOOK_ALLOWED_HOSTS": "demo-tools:8444", "TOOLGW_WEBHOOK_ALLOW_PLAIN_HTTP": "enabled",
        # S3 model path: the opt-in classifier: control-api's plain-HTTP listener with the local mock identity; both empty when off.
        "TOOLGW_INJECTION_MODEL": "${LOCAL_INJECTION_MODEL:+http://control-api:8080}", "TOOLGW_INJECTION_CREDENTIAL": "${LOCAL_INJECTION_MODEL:+local-mock}",
    }
    # The two settings tool-gw refuses to boot on unless TOOLGW_ENVIRONMENT is exactly local.
    LOCAL_ONLY_RELAXATIONS = ("TOOLGW_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE", "TOOLGW_WEBHOOK_ALLOW_PLAIN_HTTP")
    # every local-only variable of the approval path, and the one service that needs it. The
    # key-file variable of each service is the relaxation (the service refuses to boot with it
    # outside `local`); the two beside it are its companions and mean nothing without it.
    # the three variables of the Policy Studio's signing pair and the one service each is set on.
    POLICY_SIGNING = {
        "WORKER_POLICY_SIGNING_KEY_FILE": ("worker-temporal", "/run/secrets/policy-signing-key"),
        "WORKER_POLICY_PUBLIC_KEY_FILE": ("worker-temporal", "/run/secrets/policy-signing-public-key"),
        "CONTROL_API_POLICY_PUBLIC_KEY_FILE": ("control-api", "/run/secrets/policy-signing-public-key"),
        "TOOLGW_POLICY_PUBLIC_KEY_FILE": ("tool-gw", "/run/secrets/policy-signing-public-key"),
    }
    APPROVAL_LOCAL_ONLY = {
        "CONTROL_API_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE": "control-api", "CONTROL_API_SPIFFE_TRUST_DOMAIN": "control-api",
        "CONTROL_API_SPIFFE_JWT_ISSUER": "control-api",
        "WORKER_HITL_LOCAL_ISSUER_KEY_FILE": "worker-temporal", "WORKER_HITL_SPIFFE_TRUST_DOMAIN": "worker-temporal",
        "WORKER_HITL_SPIFFE_JWT_ISSUER": "worker-temporal",
        "LOCAL_SVID_AUDIENCE": "demo-agent-control-identity",
        "DEMO_AGENT_CONTROL_TOKEN_FILE": "demo-agent",
    }

    def test_the_kill_signing_key_reaches_compose_as_an_environment_secret(self):
        # read through the same 0600 checks, passed by value in the environment, never a file
        # source.: it is the only one; the attestation and manifest files of a pre-split
        # checkout are never read (here they are 0644 and stay so).
        self.assertEqual(local_compose.KEY_SECRET_ENV, {".env.kill-signing.pem": "LOCAL_KILL_SIGNING_KEY"})
        with tempfile.TemporaryDirectory() as tmp:
            for name, body in ((".env.kill-signing.pem", b"pem\n"), *((name, b"ab" * 32) for name in self.REMOVED_KEY_FILES)):
                fd = os.open(Path(tmp) / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600 if name == ".env.kill-signing.pem" else 0o644)
                os.write(fd, body)
                os.close(fd)
            self.assertEqual(local_compose.key_secret_env(tmp), {"LOCAL_KILL_SIGNING_KEY": "pem\n"})
            os.chmod(Path(tmp) / ".env.kill-signing.pem", 0o644)
            with self.assertRaises(ValueError):
                local_compose.key_secret_env(tmp)

    def test_tool_gw_environment_is_exact(self):
        # tool-gw's environment, secrets, binds, tmpfs, port and networks are exactly these.
        gateway = self.service("tool-gw")
        # No other key: a user, privileged, extra_hosts, command or another port would change what runs.
        self.assertEqual(sorted(gateway), ["build", "configs", "depends_on", "environment", "networks", "ports",
                                           "profiles", "secrets", "tmpfs", "volumes"])
        self.assertEqual(gateway["environment"], self.TOOLGW_ENV)
        binds = ["./policy/authz_demo.rego:/etc/tool-gw/policy/authz_demo.rego:ro",
                 "../../policies/governance/risk_map.rego:/etc/tool-gw/policy/risk_map.rego:ro"]
        self.assertEqual(gateway["volumes"], binds)
        for bind in binds:
            source = (ROOT / "deploy/local" / bind.split(":")[0]).resolve()
            self.assertTrue(source.is_file() and source.is_relative_to(ROOT), bind)
        self.assertEqual((ROOT / "deploy/local" / binds[0].split(":")[0]).resolve(), ROOT / local_compose.DEMO_POLICY_FILE)
        self.assertEqual(gateway["tmpfs"], ["/var/lib/tool-gw/kill-fallback:uid=65532,gid=65532,mode=0700"])
        self.assertEqual(gateway["tmpfs"][0].split(":")[0], self.TOOLGW_ENV["TOOLGW_KILL_FALLBACK_DIR"])
        # The host port is published on loopback only; the worker reaches the service by name.
        self.assertEqual(gateway["ports"], ["127.0.0.1:18443:8443"])
        self.assertEqual(gateway["networks"], ["local", "edge"])
        self.assertEqual(self.WORKER_ENV["WORKER_HITL_TOOLGW_URL"], "http://tool-gw:" + self.TOOLGW_ENV["TOOLGW_ADDR"].rsplit(":", 1)[1] + "/v1/tool-gateway/invoke")
        published = [port for service in self.compose_doc()["services"].values() for port in service.get("ports", [])]
        self.assertEqual(len(published), len({port.split(":")[1] for port in published}), "a host port is published twice")
        self.assertTrue(all(port.startswith("127.0.0.1:") for port in published), published)
        plain = [entry for entry in gateway["secrets"] if isinstance(entry, str)]
        self.assert_file_paths_only(gateway["environment"], plain, {b.split(":")[1] for b in binds})
        self.assertEqual(gateway["build"], {"context": "../..", "dockerfile": "deploy/local/Dockerfile.tool-gw",
                                            "labels": {local_compose.LABELS["toolgw"]: "${LOCAL_TOOLGW_SOURCE_SHA256:-}"}})
        # Identity comes from the local issuer key file alone: no FakeIssuer, no SPIRE socket, no
        # TLS mode (plain HTTP in local), and no literal credential beside a _FILE form.
        for absent in ("TOOLGW_SPIFFE_FAKE_ISSUER", "TOOLGW_SPIFFE_ENDPOINT_SOCKET", "TOOLGW_TLS", "TOOLGW_HEALTH_ADDR", "TOOLGW_DATABASE_URL",
                       "TOOLGW_VALKEY_PASSWORD", "TOOLGW_KILL_VALKEY_PASSWORD", "TOOLGW_HITL_VALKEY_PASSWORD", "AGP_A2A_ENABLED",
                       "AGP_AUTONOMY_L4_ENABLED", "AGP_HYBRID_ENABLED", "TOOLGW_WEBHOOK_CA_FILE"):
            self.assertNotIn(absent, gateway["environment"])
        # What must agree with control-api and the worker (their environments are unchanged):
        # the kill key id and TTL, the Valkey that holds kill snapshots, approval tokens and the
        # rate-limit counters, the tenancy_app login, and the local environment name.
        api, worker = self.CONTROL_API_ENV, self.WORKER_ENV
        self.assertEqual(self.TOOLGW_ENV["TOOLGW_KILL_KEY_ID"], api["CONTROL_API_KILL_KEY_ID"])
        self.assertEqual(self.TOOLGW_ENV["TOOLGW_KILL_KEY_ID"], worker["WORKER_KILL_KEY_ID"])
        self.assertEqual(self.TOOLGW_ENV["TOOLGW_KILL_TTL_SECONDS"], api["CONTROL_API_KILL_TTL_SECONDS"])
        for name in ("TOOLGW_VALKEY_ADDR", "TOOLGW_HITL_VALKEY_ADDR", "TOOLGW_KILL_VALKEY_ADDR"):
            self.assertEqual(self.TOOLGW_ENV[name], api["CONTROL_API_VALKEY_ADDR"], name)
            self.assertEqual(self.TOOLGW_ENV[name], worker["WORKER_VALKEY_ADDR"], name)
            self.assertEqual(self.TOOLGW_ENV[name.replace("_ADDR", "_PASSWORD_FILE")], api["CONTROL_API_VALKEY_PASSWORD_FILE"], name)
        self.assertEqual(self.TOOLGW_ENV["TOOLGW_DATABASE_URL_FILE"], api["CONTROL_API_DATABASE_URL_FILE"])
        self.assertEqual(self.TOOLGW_ENV["TOOLGW_ENVIRONMENT"], api["CONTROL_API_ENVIRONMENT"])
        # The kill public key is the public half of the key control-api and the worker sign with.
        secrets = self.compose_doc()["secrets"]
        self.assertEqual((secrets["kill-public-key"]["file"], secrets["kill-signing-key"]["environment"]), ("./.env.kill-public.pem", "LOCAL_KILL_SIGNING_KEY"))
        self.assertIn((".env.kill-public.pem", ".env.kill-signing.pem"), local_compose.KEY_FILE_PAIRS)
        self.assertEqual(api["CONTROL_API_KILL_SIGNING_KEY_FILE"], worker["WORKER_KILL_SIGNING_KEY_FILE"])

    def test_local_only_relaxations_appear_on_tool_gw_alone(self):
        # the local issuer key file and the plain-HTTP webhook flag relax a
        # production rule. Each is set on tool-gw, whose TOOLGW_ENVIRONMENT is local, and on no
        # other service; neither name occurs anywhere else in the file, a comment aside.
        services = self.compose_doc()["services"]
        for name in self.LOCAL_ONLY_RELAXATIONS:
            holders = [service for service, body in services.items() if name in (body.get("environment") or {})]
            self.assertEqual(holders, ["tool-gw"], name)
            self.assertIn(name, self.TOOLGW_ENV)
        self.assertEqual(self.TOOLGW_ENV["TOOLGW_ENVIRONMENT"], "local")
        self.assertEqual(self.TOOLGW_ENV["TOOLGW_WEBHOOK_ALLOW_PLAIN_HTTP"], "enabled")
        text = (ROOT / "deploy/local/docker-compose.yml").read_text().split("\n")
        for name in self.LOCAL_ONLY_RELAXATIONS:
            uses = [line for line in text if name in line and not line.lstrip().startswith("#")]
            self.assertEqual(len(uses), 1, name)
            self.assertTrue(uses[0].startswith("      " + name + ": "), uses[0])
        # No TOOLGW_ or AGP_ setting leaks onto another service either, and the other local seam of
        # the gateway (the in-process FakeIssuer) is not used anywhere.
        for service, body in services.items():
            if service != "tool-gw":
                self.assertEqual([key for key in (body.get("environment") or {}) if key.startswith(("TOOLGW_", "AGP_"))], [], service)
        self.assertNotIn("FAKE_ISSUER", "\n".join(text))
        # The plain-HTTP allowlist is the one mock tools host, which has no host port and sits on
        # the internal network only.
        tools = services["demo-tools"]
        self.assertEqual(self.TOOLGW_ENV["TOOLGW_WEBHOOK_ALLOWED_HOSTS"], "demo-tools:8444")
        self.assertEqual(tools["environment"], {"DEMO_TOOLS_ADDR": "0.0.0.0:8444", "DEMO_TOOLS_SIGNING_KEY_FILE": "/run/secrets/demo-tools-signing-key"})
        self.assertEqual(tools["networks"], ["local"])
        self.assertNotIn("ports", tools)
        self.assertEqual(self.compose_doc()["networks"]["local"], {"internal": True})
        self.assert_file_paths_only(tools["environment"], tools["secrets"], set())
        self.assertEqual(tools["build"], {"context": "../..", "dockerfile": "deploy/local/Dockerfile.demo-tools",
                                          "labels": {local_compose.LABELS["demotools"]: "${LOCAL_DEMOTOOLS_SOURCE_SHA256:-}"}})
        self.assertEqual(sorted(tools), ["build", "environment", "networks", "profiles", "secrets"])

    def test_approval_local_only_variables_appear_only_on_the_service_that_needs_them(self):
        # each new variable is set on exactly one service and occurs nowhere else in the
        # file, comments aside; each of those services declares the local environment itself.
        services = self.compose_doc()["services"]
        text = (ROOT / "deploy/local/docker-compose.yml").read_text().split("\n")
        for name, owner in self.APPROVAL_LOCAL_ONLY.items():
            with self.subTest(variable=name):
                holders = [service for service, body in services.items() if name in (body.get("environment") or {})]
                self.assertEqual(holders, [owner])
                uses = [line for line in text if name in line and not line.lstrip().startswith("#")]
                self.assertEqual(len(uses), 1)
                self.assertTrue(uses[0].startswith("      " + name + ": "), uses[0])
        # No prefix of the approval path leaks onto another service: not tool-gw, not the UI.
        for prefix, owner in (("CONTROL_API_SPIFFE_", "control-api"), ("WORKER_HITL_", "worker-temporal")):
            for service, body in services.items():
                if service != owner:
                    self.assertEqual([key for key in (body.get("environment") or {}) if key.startswith(prefix)], [], service)
        for service in ("temporal-bootstrap",):
            self.assertEqual([key for key in services[service]["environment"] if "ISSUER" in key or "SPIFFE" in key], [], service)
            self.assertNotIn("local-issuer-key", services[service].get("secrets") or [])
        # Each owner says `local` itself, in the variable its binary checks before it accepts the key.
        self.assertEqual(self.CONTROL_API_ENV["CONTROL_API_ENVIRONMENT"], "local")
        self.assertEqual(self.WORKER_ENV["TEMPORAL_ENVIRONMENT"], "local")
        self.assertEqual(services["demo-agent-control-identity"]["environment"]["LOCAL_SVID_ENVIRONMENT"], "local")
        self.assertEqual(self.AGENT_ENV["DEMO_AGENT_ENVIRONMENT"], "local")
        # control-api must not also be given a service identity (it refuses to boot with both), and
        # the worker's key is for the one workflow that resumes a held call.
        self.assertEqual([key for key in self.CONTROL_API_ENV if key in ("CONTROL_API_SERVICE_ALLOWLIST_FILE", "CONTROL_API_SPIFFE_SOCKET", "CONTROL_API_SERVICE_ADDR")], [])
        self.assertIn("agp.identity.HITLApprovalWorkflow", self.WORKER_ENV["TEMPORAL_WORKFLOWS"].split(","))
        # the data plane is not in this build: no dep.* pack is entitled in the demo, and the worker
        # registers no data-plane workflow and gets no review setting (it would refuse to start with one).
        self.assertEqual([k for k in json.loads((ROOT / "deploy/helm/platform/files/demo-entitlements.json").read_text()) if k.startswith("dep.")], [])
        self.assertEqual([w for w in self.WORKER_ENV["TEMPORAL_WORKFLOWS"].split(",") if not w.startswith("agp.")], [])
        self.assertEqual([k for k in services["worker-temporal"]["environment"] if k.startswith("REVIEW_")], [])
        # One trust domain and one issuer everywhere: what the mint tool signs is what control-api
        # and tool-gw verify and what the worker mints, and it is not the in-process FakeIssuer.
        mint = services["local-svid"]["environment"]
        for domain, issuer in (("CONTROL_API_SPIFFE_TRUST_DOMAIN", "CONTROL_API_SPIFFE_JWT_ISSUER"), ("WORKER_HITL_SPIFFE_TRUST_DOMAIN", "WORKER_HITL_SPIFFE_JWT_ISSUER")):
            env = self.CONTROL_API_ENV if domain.startswith("CONTROL") else self.WORKER_ENV
            self.assertEqual((env[domain], env[issuer]), (mint["LOCAL_SVID_TRUST_DOMAIN"], mint["LOCAL_SVID_ISSUER"]))
            self.assertEqual((env[domain], env[issuer]), (self.TOOLGW_ENV["TOOLGW_SPIFFE_TRUST_DOMAIN"], self.TOOLGW_ENV["TOOLGW_SPIFFE_JWT_ISSUER"]))
            self.assertNotEqual(env[issuer], "urn:pingalert:agentguard:wim:fake-issuer:local")
        # control-api reads the public half only; the worker the private key; each as a mounted secret.
        api, worker = services["control-api"], services["worker-temporal"]
        self.assertEqual(api["environment"]["CONTROL_API_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE"], "/run/secrets/local-issuer-public-key")
        self.assertIn("local-issuer-public-key", api["secrets"])
        self.assertNotIn("local-issuer-key", api["secrets"])
        self.assertNotIn(".env.local-issuer.pem", json.dumps(api))
        self.assertEqual(worker["environment"]["WORKER_HITL_LOCAL_ISSUER_KEY_FILE"], "/run/secrets/local-issuer-key")
        self.assertIn("local-issuer-key", worker["secrets"])
        # The names are the ones the binaries read.
        for name, source in (("CONTROL_API_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE", "cmd/control-api"), ("CONTROL_API_SPIFFE_TRUST_DOMAIN", "cmd/control-api"),
                             ("CONTROL_API_SPIFFE_JWT_ISSUER", "cmd/control-api"), ("WORKER_HITL_LOCAL_ISSUER_KEY_FILE", "cmd/worker-temporal"),
                             ("WORKER_HITL_SPIFFE_TRUST_DOMAIN", "cmd/worker-temporal"), ("WORKER_HITL_SPIFFE_JWT_ISSUER", "cmd/worker-temporal"),
                             ("LOCAL_SVID_AUDIENCE", "cmd/local-svid")):
            sources = "".join(path.read_text() for path in (ROOT / source).glob("*.go") if not path.name.endswith("_test.go"))
            self.assertIn('"' + name + '"', sources, name)

    def test_tool_gw_mounts_the_public_issuer_key_and_local_svid_the_private_one(self):
        # the local issuer's private key signs agent tokens, so it reaches the mint tool
        # (and, the governance worker: test_compose_secrets_are_exactly_the_enumerated_set
        # pins the four holders); tool-gw verifies with the public half and never mounts the private
        # key. The two agree on trust domain and issuer, which is not the in-process FakeIssuer's URI.
        doc = self.compose_doc()
        gateway, mint = doc["services"]["tool-gw"], doc["services"]["local-svid"]
        self.assertEqual(doc["secrets"]["local-issuer-public-key"], {"file": "./.env.local-issuer-public.pem"})
        self.assertEqual(doc["secrets"]["local-issuer-key"], {"file": "./.env.local-issuer.pem"})
        self.assertIn((".env.local-issuer-public.pem", ".env.local-issuer.pem"), local_compose.KEY_FILE_PAIRS)
        # The file tool-gw mounts must be a public key block and the one local-svid mounts a
        # private key block: neither shape accepts the other (the body here is not a key).
        block = lambda label: pem_header(label) + b"QUJD\n" + pem_header(label).replace(b"BEGIN", b"END")
        shapes = local_compose.KEY_FILE_SHAPES
        for name, accepted, refused in ((".env.local-issuer-public.pem", "PUBLIC KEY", "EC PRIVATE KEY"), (".env.kill-public.pem", "PUBLIC KEY", "EC PRIVATE KEY"),
                                        (".env.local-issuer.pem", "EC PRIVATE KEY", "PUBLIC KEY"), (".env.kill-signing.pem", "EC PRIVATE KEY", "PUBLIC KEY"),
                                        # the worker mounts a private key block, control-api and tool-gw a public key block.
                                        (".env.policy-signing-public.pem", "PUBLIC KEY", "EC PRIVATE KEY"), (".env.policy-signing.pem", "EC PRIVATE KEY", "PUBLIC KEY")):
            self.assertIsNotNone(shapes[name].fullmatch(block(accepted)), name)
            self.assertIsNone(shapes[name].fullmatch(block(refused)), name)
            self.assertIsNone(shapes[name].fullmatch(block(accepted) + block(accepted)), name)
        self.assertEqual(gateway["environment"]["TOOLGW_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE"], "/run/secrets/local-issuer-public-key")
        sources = [entry if isinstance(entry, str) else entry["source"] for entry in gateway["secrets"]]
        self.assertIn("local-issuer-public-key", sources)
        self.assertNotIn("local-issuer-key", sources)
        self.assertNotIn("kill-signing-key", sources)
        self.assertEqual([value for value in gateway["environment"].values() if value == "/run/secrets/local-issuer-key"], [])
        self.assertNotIn(".env.local-issuer.pem", json.dumps(gateway))
        self.assertEqual(mint["secrets"], ["local-issuer-key"])
        self.assertEqual(mint["environment"], {
            "LOCAL_SVID_ENVIRONMENT": "local", "LOCAL_SVID_KEY_FILE": "/run/secrets/local-issuer-key",
            "LOCAL_SVID_TRUST_DOMAIN": self.TOOLGW_ENV["TOOLGW_SPIFFE_TRUST_DOMAIN"], "LOCAL_SVID_ISSUER": self.TOOLGW_ENV["TOOLGW_SPIFFE_JWT_ISSUER"]})
        self.assert_file_paths_only(mint["environment"], mint["secrets"], set())
        self.assertIn('const FakeIssuerURI = "urn:pingalert:agentguard:wim:fake-issuer:local"', (ROOT / "internal/shared/wim/fakeissuer.go").read_text())
        self.assertNotEqual(self.TOOLGW_ENV["TOOLGW_SPIFFE_JWT_ISSUER"], "urn:pingalert:agentguard:wim:fake-issuer:local")
        # A one-off tool: no network, no port, never restarted, and no agent or tenant baked in
        # (those are arguments of each run); it has a profile that `up` never selects.
        self.assertEqual(mint["network_mode"], "none")
        self.assertEqual(mint["restart"], "no")
        self.assertEqual(mint["profiles"], [local_compose.RUN_PROFILE])
        self.assertEqual(mint["build"], {"context": "../..", "dockerfile": "deploy/local/Dockerfile.local-svid",
                                         "labels": {local_compose.LABELS["localsvid"]: "${LOCAL_LOCALSVID_SOURCE_SHA256:-}"}})
        self.assertEqual(sorted(mint), ["build", "environment", "network_mode", "profiles", "restart", "secrets"])
        self.assertEqual(local_compose.RUN_SERVICES[0], "local-svid")
        self.assertEqual(local_compose.RUN_PROFILES["local-svid"], local_compose.RUN_PROFILE)

    def test_policy_signing_key_is_held_by_the_worker_alone(self):
        # the Policy Studio's signing pair. The governance worker signs a tenant's published
        # policy version with the private key and is its only holder; control-api and tool-gw get
        # the public half. Each variable is set on exactly one service and occurs nowhere else in
        # the file, comments aside.
        doc = self.compose_doc()
        services = doc["services"]
        text = (ROOT / "deploy/local/docker-compose.yml").read_text().split("\n")
        for name, (owner, path) in self.POLICY_SIGNING.items():
            with self.subTest(variable=name):
                holders = [service for service, body in services.items() if name in (body.get("environment") or {})]
                self.assertEqual(holders, [owner])
                self.assertEqual(services[owner]["environment"][name], path)
                uses = [line for line in text if name in line and not line.lstrip().startswith("#")]
                self.assertEqual(uses, ["      " + name + ": " + path])
                sources = [entry if isinstance(entry, str) else entry["source"] for entry in services[owner]["secrets"]]
                self.assertIn(path.rsplit("/", 1)[1], sources)
        # No other service reads a policy key: no variable of the three prefixes' POLICY key names,
        # and no secret of the pair. The eval workers and the bootstrap run the worker's binary,
        # which refuses to start with a signing key it has no maker-checker workflow for.
        owners = {owner for owner, _ in self.POLICY_SIGNING.values()}
        for service, body in services.items():
            with self.subTest(service=service):
                keys = [key for key in (body.get("environment") or {}) if "POLICY_SIGNING" in key or "POLICY_PUBLIC_KEY" in key]
                sources = [entry if isinstance(entry, str) else entry["source"] for entry in body.get("secrets") or []]
                if service not in owners:
                    self.assertEqual(keys, [])
                    self.assertEqual([s for s in sources if s.startswith("policy-signing")], [])
                if service != "worker-temporal":
                    self.assertNotIn("policy-signing-key", sources)
                    self.assertNotIn("/run/secrets/policy-signing-key", (body.get("environment") or {}).values())
        worker, api, gateway = services["worker-temporal"], services["control-api"], services["tool-gw"]
        self.assertIn("policy-signing-key", worker["secrets"])
        # the worker also holds the public half, to verify what it publishes over.
        self.assertIn("policy-signing-public-key", worker["secrets"])
        for reader in (api, gateway):
            sources = [entry if isinstance(entry, str) else entry["source"] for entry in reader["secrets"]]
            self.assertIn("policy-signing-public-key", sources)
            self.assertNotIn("policy-signing-key", sources)
            self.assertNotIn(".env.policy-signing.pem", json.dumps(reader))
        # The worker signs only where the maker-checker workflow runs, and the studio needs what
        # change requests need: the pack on for the demo tenant in the entitlements both mount.
        self.assertIn("agp.identity.MakerCheckerWorkflow", self.WORKER_ENV["TEMPORAL_WORKFLOWS"].split(","))
        entitlements = json.loads((ROOT / "deploy/helm/platform/files/demo-entitlements.json").read_text())
        self.assertEqual(entitlements.get("agp.policy"), "enabled")
        for service in ("worker-temporal", "control-api"):
            self.assertTrue(any(bind.startswith("../helm/platform/files/demo-entitlements.json:") for bind in services[service]["volumes"]), service)
        # The files are a pair the wrapper checks before any Compose action.
        self.assertEqual((doc["secrets"]["policy-signing-key"]["file"], doc["secrets"]["policy-signing-public-key"]["file"]),
                         ("./.env.policy-signing.pem", "./.env.policy-signing-public.pem"))
        self.assertIn((".env.policy-signing-public.pem", ".env.policy-signing.pem"), local_compose.KEY_FILE_PAIRS)
        # The names are the ones the binaries read: the worker signs with its key, control-api
        # verifies a version it shows, and tool-gw verifies the version it enforces.
        for name, source in (("WORKER_POLICY_SIGNING_KEY_FILE", "cmd/worker-temporal"), ("WORKER_POLICY_PUBLIC_KEY_FILE", "cmd/worker-temporal"),
                             ("CONTROL_API_POLICY_PUBLIC_KEY_FILE", "cmd/control-api"),
                             ("TOOLGW_POLICY_PUBLIC_KEY_FILE", "cmd/tool-gw")):
            sources = "".join(path.read_text() for path in (ROOT / source).glob("*.go") if not path.name.endswith("_test.go"))
            self.assertIn('"' + name + '"', sources, name)

    def assert_file_paths_only(self, environment, secrets, mounts):
        # Credentials appear only as file paths: each *_FILE is a mounted secret or a bind target,
        # and no value is a credential, an interpolation or a URL with user info.
        for key, value in environment.items():
            self.assertIsInstance(value, str, key)
            if key in self.INJECTION_SWITCH_ENV:  # S3 model path: the opt-in classifier's switch, a model name, a URL or a mode, never a credential
                self.assertEqual(value, self.INJECTION_SWITCH_ENV[key])
                continue
            if key in self.PUBLIC_URL_ENV:  # demo-public-url: browser-facing origins, never credentials
                self.assertEqual(value, self.PUBLIC_URL_ENV[key])
                continue
            self.assertNotIn("${", value, key)
            self.assertIsNone(re.search(r"[0-9a-f]{32}", value), key)
            self.assertNotRegex(value, r"://[^/]*@", key)
            if key.endswith("_FILE"):
                self.assertTrue(value in {"/run/secrets/" + s for s in secrets} or value in mounts, (key, value))

    def test_control_api_environment_is_exact(self):
        # F6: control-api's environment, secrets, binds and tmpfs are exactly the spec's.
        api = self.service("control-api")
        # No other key: a user, privileged, extra_hosts, command or cap_add would change what runs.
        self.assertEqual(sorted(api), ["build", "depends_on", "environment", "networks", "ports", "secrets", "tmpfs", "volumes"])
        self.assertEqual(api["environment"], self.CONTROL_API_ENV)
        binds = ["../../policies:/etc/control-api/policies:ro",
                 "../helm/platform/values-fragments/maker-checker.yaml:/etc/control-api/maker-checker.yaml:ro",
                 "../helm/platform/files/demo-entitlements.json:/etc/control-api/entitlements.json:ro",
                 "../helm/platform/files/runtime-demo-script.json:/etc/control-api/runtime-script.json:ro",
                 "./role-map.json:/etc/control-api/role-map.json:ro",
                 # the SCIM token directory init-env writes (git-ignored, so absent from a fresh checkout).
                 "./.env.scim-tokens:/etc/control-api/scim-tokens:ro"]
        self.assertEqual(api["volumes"], binds)
        for bind in binds[:-1]:
            source = (ROOT / "deploy/local" / bind.split(":")[0]).resolve()
            self.assertTrue(source.exists() and source.is_relative_to(ROOT), bind)
        self.assertEqual(api["tmpfs"], ["/var/lib/control-api/kill-fallback:uid=65532,gid=65532,mode=0700"])
        self.assertEqual(api["ports"], ["127.0.0.1:18080:8080"])
        self.assertEqual(api["networks"], ["local", "edge"])
        self.assert_file_paths_only(api["environment"], api["secrets"], {b.split(":")[1] for b in binds})
        self.assertNotIn("migrate-database-url", api["secrets"])
        self.assertNotIn("postgres-password", api["secrets"])

    def test_local_worker_runs_the_deprovision_cascade(self):
        # control-api starts the cascade after a SCIM deprovision; the worker must register it with its sweep.
        names = self.service("worker-temporal")["environment"]["TEMPORAL_WORKFLOWS"].split(",")
        self.assertIn("agp.identity.DeprovisionCascadeWorkflow", names)
        self.assertIn("agp.identity.DeprovisionSweepWorkflow", names)
        text = (ROOT / "docs/operator/local-demo.md").read_text(encoding="utf-8")
        flat = " ".join(text.split())
        self.assertNotIn("delegations, agent tokens and pending approvals stay", flat)
        self.assertIn("delegations they granted are revoked", flat)

    def test_worker_environment_is_exact(self):
        # F6: the worker's environment, secrets, binds, health port and tmpfs; it carries the same
        # packs-default flag as control-api and connects as tenancy_app.
        worker = self.service("worker-temporal")
        self.assertEqual(worker["environment"], self.WORKER_ENV)
        binds = ["../helm/platform/files/demo-entitlements.json:/etc/worker-temporal/entitlements.json:ro",
                 "../helm/platform/values-fragments/maker-checker.yaml:/etc/worker-temporal/maker-checker.yaml:ro"]
        self.assertEqual(worker["volumes"], binds)
        self.assertEqual(worker["tmpfs"], ["/var/lib/worker-temporal/kill-fallback:uid=65532,gid=65532,mode=0700"])
        self.assertEqual(worker["ports"], ["127.0.0.1:18081:8081"])
        self.assertEqual(worker["networks"], ["local", "edge"])
        self.assert_file_paths_only(worker["environment"], worker["secrets"], {b.split(":")[1] for b in binds})
        self.assertEqual(worker["environment"]["CONTROL_API_PACKS_DEFAULT"], self.service("control-api")["environment"]["CONTROL_API_PACKS_DEFAULT"])
        self.assertEqual(worker["environment"]["WORKER_DATABASE_URL_FILE"], self.CONTROL_API_ENV["CONTROL_API_DATABASE_URL_FILE"])
        bootstrap = self.service("temporal-bootstrap")
        self.assertEqual(bootstrap["environment"], {"TEMPORAL_ENVIRONMENT": "local", "TEMPORAL_FRONTEND_ADDRESS": "temporal:7233",
                                                    "PLATFORM_ENTITLEMENTS_FILE": "/etc/worker-temporal/entitlements.json"})
        self.assertEqual(bootstrap["command"], ["bootstrap"])
        self.assertEqual(bootstrap["volumes"], binds[:1])
        self.assertEqual(self.service("migrate")["environment"], {"MIGRATION_DATABASE_URL_FILE": "/run/secrets/migrate-database-url"})

    def test_compose_console_on_3001(self):
        console = self.service("console")
        self.assertEqual(console["build"], {"context": "../../console", "dockerfile": "Dockerfile", "labels": {
            "io.pingalert.agentguard.local.console-source-sha256": "${LOCAL_CONSOLE_SOURCE_SHA256:?use scripts/local_compose.py}"}})
        self.assertEqual(console["environment"], {"CONSOLE_CONTROL_API_ORIGIN": "http://control-api:8080", "HOSTNAME": "0.0.0.0"})
        self.assertEqual((console.get("read_only"), console.get("cap_drop"), console.get("security_opt")),
                         (True, ["ALL"], ["no-new-privileges:true"]))
        self.assertEqual(console["ports"], ["127.0.0.1:3001:3000"])
        self.assertEqual(console["depends_on"], {"control-api": {"condition": "service_started"}})
        self.assertEqual(console["networks"], ["local", "edge"])
        self.assertNotIn("profiles", console)
        others = [name for name, svc in self.compose_doc()["services"].items()
                  if name != "console" and any(str(port).split(":")[-2:-1] == ["3001"] for port in svc.get("ports") or [])]
        self.assertEqual(others, [])

    def test_rebuild_accepts_the_console(self):
        root = self.roots[0]
        self.call(root, "init-env")
        self.call(root, "up")
        before = len(json.loads(self.state.read_text())["calls"])
        self.call(root, "rebuild", "console")
        [call] = json.loads(self.state.read_text())["calls"][before:]
        self.assertEqual(call["argv"], ["up", "-d", "--build", "--no-deps", "--wait", "console"])
        self.assertNotEqual(call["labels"]["LOCAL_CONSOLE_SOURCE_SHA256"], "0" * 64)

    def test_up_checks_the_console_image_label(self):
        root = self.roots[0]
        self.call(root, "init-env")
        self.call(root, "up")
        self.call(root, "verify-images")
        daemon = json.loads(self.state.read_text())
        daemon["projects"][local_compose.project_name(root)]["console"] = "0" * 64
        self.state.write_text(json.dumps(daemon))
        self.call(root, "verify-images", ok=False)

    def test_ui_environment_is_session_mode_on_localhost_3000(self):
        # F6: the demo UI is session mode on http://localhost:3000, the control-api's public origin,
        # and forwards to the in-network control-api; no preview or local identity variable.
        ui = self.service("ui")
        # plus the demo agent's origin for the Agent runs page's control, empty unless
        # scripts/local_compose.py sets it (test_ui_gets_the_demo_agent_origin_only_for_the_plain_local_demo).
        self.assertEqual(ui["environment"], {"APP_AUTH_MODE": "session", "APP_TENANT_NAME": "Acme Research",
                                          "CONTROL_API_ORIGIN": "http://control-api:8080",
                                          "DEMO_AGENT_ORIGIN": "${LOCAL_UI_DEMO_AGENT_ORIGIN:-}", "DEMO_AGENT_OFF": "${LOCAL_UI_DEMO_AGENT_OFF:-}",
                                          "DEMO_AGENT_TENANT_ID": "${LOCAL_DEMO_TENANT_ID:?use scripts/local_compose.py}"})
        self.assertEqual(ui["ports"], ["127.0.0.1:3000:3000"])
        self.assertEqual(self.service("control-api")["environment"]["CONTROL_API_PUBLIC_BASE_URL"], "${LOCAL_PUBLIC_BASE_URL:-http://localhost:3000}")
        self.assertEqual(local_compose.PUBLIC_SETTINGS["DEMO_PUBLIC_URL"], "http://localhost:3000")
        self.assertEqual(ui["depends_on"], {"control-api": {"condition": "service_started"}})
        text = (ROOT / "deploy/local/docker-compose.yml").read_text()
        for gone in ("APP_MODE", "APP_MOCK_AUTH", "CONTROL_API_URL", "APP_LOCAL_TENANT_ID", "APP_LOCAL_PRINCIPAL_ID", ":13000"):
            self.assertNotIn(gone, text)

    def copy_dirs_match_dockerfile_and_closure(self, kind, dockerfile, command, mounted=()):
        text = (ROOT / dockerfile).read_text()
        copied = re.findall(r"^COPY (\S+) \./(\S+)$", text, re.M)
        self.assertTrue(all(source == target for source, target in copied), copied)
        self.assertEqual([source for source, _ in copied], list(local_compose.COPY_DIRS[kind]))
        self.assertEqual(local_compose.COPY_FILES[kind], ("go.mod", "go.sum"))
        self.assertIn("COPY go.mod go.sum ./\n", text)
        self.assertEqual(local_compose.POLICY_FILES[kind], (dockerfile, ".dockerignore", *mounted))
        self.assertIn("FROM docker.io/library/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build\n", text)
        self.assertIn("go build -trimpath -ldflags='-s -w' -o /" + command.rsplit("/", 1)[1] + " " + command + "\n", text)
        self.assertIn("\nFROM scratch\n", text)
        self.assertIn("\nUSER 65532:65532\n", text)
        go = shutil.which("go", path=self.real_git_path)
        listed = subprocess.run([go, "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", command],
                                cwd=ROOT, env=dict(os.environ, PATH=self.real_git_path), capture_output=True, text=True, timeout=120, check=True).stdout.split()
        module = next(line.split()[1] for line in (ROOT / "go.mod").read_text().splitlines() if line.startswith("module "))
        closure = {name[len(module) + 1:] for name in listed if name.startswith(module + "/")}
        missing = sorted(name for name in closure if not any(name == d or name.startswith(d + "/") for d in local_compose.COPY_DIRS[kind]))
        extra = sorted(d for d in local_compose.COPY_DIRS[kind] if not any(name == d or name.startswith(d + "/") for name in closure))
        self.assertEqual((missing, extra), ([], []), kind + " build inputs differ from the import closure of " + command)

    def test_migrate_copy_dirs_match_dockerfile_and_import_closure(self):
        # F7
        self.copy_dirs_match_dockerfile_and_closure("migrate", "deploy/local/Dockerfile.migrate", "./cmd/migrate")
        self.assertIn('ENTRYPOINT ["/migrate", "up"]', (ROOT / "deploy/local/Dockerfile.migrate").read_text())
        self.assertEqual(local_compose.LABELS["migrate"], "io.pingalert.agentguard.local.migrate-source-sha256")
        self.assertEqual(self.service("migrate")["build"]["labels"], {local_compose.LABELS["migrate"]: "${LOCAL_MIGRATE_SOURCE_SHA256:-}"})

    def test_worker_copy_dirs_match_dockerfile_and_import_closure(self):
        # F7
        self.copy_dirs_match_dockerfile_and_closure("worker", "deploy/local/Dockerfile.worker-temporal", "./cmd/worker-temporal")
        self.assertIn('ENTRYPOINT ["/worker-temporal"]', (ROOT / "deploy/local/Dockerfile.worker-temporal").read_text())
        self.assertEqual(local_compose.LABELS["worker"], "io.pingalert.agentguard.local.worker-source-sha256")
        for name in ("temporal-bootstrap", "worker-temporal"):
            build = self.service(name)["build"]
            self.assertEqual(build, {"context": "../..", "dockerfile": "deploy/local/Dockerfile.worker-temporal",
                                     "labels": {local_compose.LABELS["worker"]: "${LOCAL_WORKER_SOURCE_SHA256:-}"}}, name)

    def scratch_image(self, dockerfile, binary):
        """the three new images have the shape of Dockerfile.control-api: one build stage on
        the pinned builder, a static binary in an otherwise empty scratch image (no shell, no base
        image of their own), uid 65532."""
        text = (ROOT / dockerfile).read_text()
        self.assertEqual(re.findall(r"^FROM (.+)$", text, re.M),
                         ["docker.io/library/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build", "scratch"])
        self.assertIn("RUN CGO_ENABLED=0 go build ", text)
        runtime = text.split("\nFROM scratch\n", 1)[1]
        self.assertEqual([line for line in runtime.splitlines() if line.startswith(("COPY", "ADD", "RUN"))],
                         ["COPY --from=build --chown=65532:65532 /" + binary + " /" + binary])
        self.assertTrue(runtime.rstrip("\n").endswith('ENTRYPOINT ["/' + binary + '"]'), runtime)
        self.assertNotIn("CMD", runtime)
        return text

    def test_tool_gw_copy_dirs_match_dockerfile_and_import_closure(self):
        # the mounted demo policy and risk map are policy files of the image, so its label covers them.
        self.assertEqual(local_compose.RISK_MAP_FILE, "policies/governance/risk_map.rego")
        self.copy_dirs_match_dockerfile_and_closure("toolgw", "deploy/local/Dockerfile.tool-gw", "./cmd/tool-gw",
                                                    mounted=(local_compose.DEMO_POLICY_FILE, local_compose.RISK_MAP_FILE))
        text = self.scratch_image("deploy/local/Dockerfile.tool-gw", "tool-gw")
        self.assertIn("RUN go mod download\n", text)
        self.assertEqual(local_compose.DEMO_POLICY_FILE, "deploy/local/policy/authz_demo.rego")
        self.assertEqual(local_compose.LABELS["toolgw"], "io.pingalert.agentguard.local.toolgw-source-sha256")
        # The policy is mounted, never copied into the image, and the chart does not carry it.
        self.assertNotIn("rego", text.split("\nFROM scratch\n", 1)[1])
        self.assertNotIn("policies", [source.split("/")[0] for source in local_compose.COPY_DIRS["toolgw"]])
        self.assertEqual([str(path) for path in (ROOT / "deploy/helm").rglob("*authz_demo*")], [])

    def test_demo_tools_copy_dirs_match_dockerfile_and_import_closure(self):
        # standard library only, so one directory and no module download.
        self.copy_dirs_match_dockerfile_and_closure("demotools", "deploy/local/Dockerfile.demo-tools", "./cmd/demo-tools")
        text = self.scratch_image("deploy/local/Dockerfile.demo-tools", "demo-tools")
        self.assertEqual(local_compose.COPY_DIRS["demotools"], ("cmd/demo-tools",))
        self.assertNotIn("go mod download", text)
        self.assertEqual(local_compose.LABELS["demotools"], "io.pingalert.agentguard.local.demotools-source-sha256")

    def test_local_svid_copy_dirs_match_dockerfile_and_import_closure(self):
        self.copy_dirs_match_dockerfile_and_closure("localsvid", "deploy/local/Dockerfile.local-svid", "./cmd/local-svid")
        text = self.scratch_image("deploy/local/Dockerfile.local-svid", "local-svid")
        self.assertIn("RUN go mod download\n", text)
        self.assertNotIn("EXPOSE", text)
        self.assertEqual(local_compose.LABELS["localsvid"], "io.pingalert.agentguard.local.localsvid-source-sha256")
        # Every image kind has a label, copy lists and policy files, and its label reaches Compose
        # under one name; no local image is listed in deploy/images.lock (only pinned externals are).
        kinds = set(local_compose.LABELS)
        self.assertEqual(kinds, {"go", "ui", "console", "migrate", "worker", "toolgw", "demotools", "localsvid", "demoagent",
                                 "auditarchive"})
        for table in (local_compose.COPY_FILES, local_compose.COPY_DIRS, local_compose.POLICY_FILES):
            self.assertEqual(set(table), kinds)
        self.assertEqual(len(set(local_compose.LABELS.values())), len(kinds))
        compose = (ROOT / "deploy/local/docker-compose.yml").read_text()
        for kind, label in local_compose.LABELS.items():
            self.assertIn("        " + label + ": ${LOCAL_" + kind.upper() + "_SOURCE_SHA256:", compose)
        dockerfiles = sorted(path.name for path in (ROOT / "deploy/local").glob("Dockerfile.*"))
        self.assertEqual(dockerfiles, sorted(Path(local_compose.POLICY_FILES[kind][0]).name for kind in kinds - {"ui", "console"}))
        self.assertNotIn("deploy/local", (ROOT / "deploy/images.lock").read_text())
        # Every Go image is checked against its command's import closure; the one Python image
        # has no Go command and its own test below.
        self.assertEqual(kinds - {"ui", "console", "demoagent"}, set(self.GO_KINDS))

    AUDIT_ARCHIVE_ENV = {
        "AUDIT_ARCHIVE_DATABASE_URL_FILE": "/run/secrets/control-api-database-url",
        "AUDIT_ARCHIVE_S3_ENDPOINT": "http://minio:9000", "AUDIT_ARCHIVE_S3_BUCKET": "agent-guard-local", "AUDIT_ARCHIVE_S3_PLAIN_HTTP_HOST": "minio",
        "AUDIT_ARCHIVE_S3_ACCESS_KEY_FILE": "/run/secrets/minio-access-key", "AUDIT_ARCHIVE_S3_SECRET_KEY_FILE": "/run/secrets/minio-root-password",
        # the local MinIO bucket has no Object Lock, so the job warns and goes on.
        "AUDIT_ARCHIVE_OBJECT_LOCK_REQUIRED": "false",
    }

    def test_audit_archive_is_exact_and_runs_only_on_request(self):
        # the audit archive job (cmd/audit-archive). Its image is the import closure of the command
        # in an empty scratch image; the service is exactly this: a profile `up` never selects, the
        # tenancy_app database URL and the MinIO of the stack, the internal network, no port, no key file.
        self.copy_dirs_match_dockerfile_and_closure("auditarchive", "deploy/local/Dockerfile.audit-archive", "./cmd/audit-archive")
        text = self.scratch_image("deploy/local/Dockerfile.audit-archive", "audit-archive")
        self.assertIn("RUN go mod download\n", text)
        self.assertNotIn("EXPOSE", text)
        self.assertEqual(local_compose.LABELS["auditarchive"], "io.pingalert.agentguard.local.auditarchive-source-sha256")
        job = self.service("audit-archive")
        self.assertEqual(sorted(job), ["build", "environment", "networks", "profiles", "restart", "secrets"])
        self.assertEqual(job["build"], {"context": "../..", "dockerfile": "deploy/local/Dockerfile.audit-archive",
                                        "labels": {local_compose.LABELS["auditarchive"]: "${LOCAL_AUDITARCHIVE_SOURCE_SHA256:-}"}})
        self.assertEqual(job["environment"], self.AUDIT_ARCHIVE_ENV)
        self.assertEqual((job["profiles"], job["restart"], job["networks"]), ([local_compose.RUN_PROFILES["audit-archive"]], "no", ["local"]))
        self.assertEqual(job["secrets"], ["control-api-database-url", "minio-access-key", "minio-root-password"])
        self.assert_file_paths_only(job["environment"], job["secrets"], set())
        # Every setting is one the command reads, and it reads no other; the endpoint, bucket and plain-HTTP
        # host are the ones control-api and the workers use, so the segments land where the trail's keys point.
        tool = (ROOT / "cmd/audit-archive/main.go").read_text()
        read = set(re.findall(r'"(AUDIT_ARCHIVE_[A-Z0-9_]+)"', tool))
        self.assertEqual(set(job["environment"]), read - {"AUDIT_ARCHIVE_S3_REGION"}, "the region is left to the object store's default")
        api, worker = self.service("control-api")["environment"], self.service("worker-temporal")["environment"]
        self.assertEqual((job["environment"]["AUDIT_ARCHIVE_S3_ENDPOINT"], job["environment"]["AUDIT_ARCHIVE_S3_BUCKET"]),
                         (api["OBJECT_STORE_ENDPOINT"], api["OBJECT_STORE_BUCKET"]))
        self.assertEqual(job["environment"]["AUDIT_ARCHIVE_S3_PLAIN_HTTP_HOST"], worker["WORKER_S3_PLAIN_HTTP_HOST"])
        self.assertEqual(job["environment"]["AUDIT_ARCHIVE_DATABASE_URL_FILE"], worker["WORKER_DATABASE_URL_FILE"], "tenancy_app, as the worker")
        # Its profile is its own: neither `make up`, the demo profile nor the mint tool's `run` selects it.
        self.assertEqual(local_compose.RUN_PROFILES["audit-archive"], "archive")
        self.assertNotIn("archive", ("demo", "object-store", "kafka", "clickhouse", "agent", local_compose.RUN_PROFILE))
        self.assertNotIn("COMPOSE_PROFILES=archive", (ROOT / local_compose.DEMO_UP).read_text() + (ROOT / "Makefile").read_text())
        # The demo starts it through the seeder, which takes the tenant and the service principal from the story.
        self.assertIn('"${seed[@]}" archive', (ROOT / local_compose.DEMO_UP).read_text())
        story = json.loads((ROOT / local_compose.DEMO_STORY_FILE).read_text(encoding="utf-8"))
        self.assertEqual((story["audit_archive"]["tenant"], story["audit_archive"]["environment"]), (local_compose.DEMO_TENANT, "local"))

    # names of the data plane that left the local stack with it (the malware scanner, the
    # qualification notifier, trusted intake, the attestation and manifest keys, the registry key).
    DATA_PLANE_NAMES = ("clamav", "LOCAL_QUALIFICATION_NOTIFIER", "LOCAL_INTAKE_", "LOCAL_ATTESTATION_", "LOCAL_MANIFEST_SIGNING_SEED",
                        "LOCAL_MODEL_REGISTRY_KEY")

    def test_the_local_stack_names_no_data_plane_setting(self):
        # deploy/local/docker-compose.yml and scripts/local_compose.py name none of them, but
        # for the one pattern that recognises a pre-split .env's registry line, so init-env can drop
        # it (test_init_env_drops_the_registry_line_of_a_pre_split_env).
        compose = (ROOT / "deploy/local/docker-compose.yml").read_text(encoding="utf-8")
        script = (ROOT / "scripts/local_compose.py").read_text(encoding="utf-8")
        for name in self.DATA_PLANE_NAMES:
            with self.subTest(name=name):
                self.assertNotIn(name.lower(), compose.lower())
                lines = [line for line in script.splitlines() if name.lower() in line.lower()]
                if name == "LOCAL_MODEL_REGISTRY_KEY":
                    self.assertEqual(lines, ['PRE_SPLIT_REGISTRY_LINE = rb"(?P<registry>LOCAL_MODEL_REGISTRY_KEY=[0-9a-f]{64}\\n)"'])
                else:
                    self.assertEqual(lines, [])
        # No service is the scanner and no profile is its own any more.
        doc = self.compose_doc()
        self.assertNotIn("scanner", {profile for service in doc["services"].values() for profile in service.get("profiles", [])})
        for word in ("CLAMD", "MALWARE_SCAN_BYPASS", "QUALIFICATION_NOTIFIER"):
            self.assertEqual([name for name, service in doc["services"].items() if word in json.dumps(service.get("environment", {}))], [], word)

    def test_the_smoke_scripts_probe_no_data_plane_route(self):
        # the local smoke and the app-shell smoke probe governance routes (agents, tools, the
        # capability graph pack), never a data-plane one.
        for path in ("scripts/smoke_local.sh", "scripts/smoke_app_shell.sh"):
            text = (ROOT / path).read_text(encoding="utf-8")
            for needle in ("/v1/datasets", "/v1/rubrics", '"datasets"'):
                with self.subTest(path=path, needle=needle):
                    self.assertNotIn(needle, text)
        smoke = (ROOT / "scripts/smoke_local.sh").read_text(encoding="utf-8")
        self.assertIn('check_http agents http://127.0.0.1:18080/v1/agents 200 "${admin[@]}"', smoke)
        self.assertIn('check_http tools http://127.0.0.1:18080/v1/tools 200 "${admin[@]}"', smoke)
        self.assertIn('get("packs") == []', smoke)
        self.assertIn('"seed-first", "seed-second", "agents", "tools", "audit-events"', smoke)
        shell = (ROOT / "scripts/smoke_app_shell.sh").read_text(encoding="utf-8")
        self.assertIn('{pack_id:"agp.graph",label:"Capability graph",href:"/agents/graph",enabled:true}', shell)

    def test_one_shot_ordering_and_profiles(self):
        # F8: every service starts after its prerequisites; one-shots never restart; the worker is
        # demo-only, MinIO and its guard are object-store and demo, everything else is default.
        services = self.compose_doc()["services"]
        done, healthy, started = ({"condition": c} for c in ("service_completed_successfully", "service_healthy", "service_started"))
        expected = {
            "migrate": {"postgres": healthy},
            "db-app-login": {"migrate": done},
            "temporal-bootstrap": {"temporal": healthy},
            "control-api": {"db-app-login": done, "temporal-bootstrap": done, "valkey": healthy, "oidc-mock": started},
            "ui": {"control-api": started},
            "console": {"control-api": started},
            "minio": {"minio-credential-guard": done},
            "worker-temporal": {"temporal-bootstrap": done, "db-app-login": done, "valkey": healthy, "minio": started},
            # tool-gw needs the tenancy_app login and Valkey; demo-tools and local-svid nothing.
            "tool-gw": {"db-app-login": done, "valkey": healthy},
            # the agent needs its token writer, the gateway it calls and control-api (run start, model gateway).
            "demo-agent": {"demo-agent-identity": started, "demo-agent-control-identity": started, "tool-gw": started, "control-api": started},
            "otel-collector": {"clickhouse": healthy},  # the ClickHouse pack's own ordering (unchanged)
        }
        for name, service in services.items():
            with self.subTest(service=name):
                self.assertEqual(service.get("depends_on"), expected.get(name))
        profiles = {name: service.get("profiles") for name, service in services.items()}
        self.assertEqual({k: v for k, v in profiles.items() if v is not None},
                         {"worker-temporal": ["demo"],
                          "minio": ["object-store", "demo"], "minio-credential-guard": ["object-store", "demo"],
                          "kafka": ["kafka"], "clickhouse": ["clickhouse"], "otel-collector": ["clickhouse"],
                          # the gateway and the mock tools are demo-only; the mint tool has a
                          # profile of its own that neither `make up` nor the demo ever selects.
                          "tool-gw": ["demo"], "demo-tools": ["demo"], "local-svid": ["svid"],
                          # the audit archive job has a profile of its own too.
                          "audit-archive": ["archive"],
                          # the demo agent and its sidecar have a profile `up` adds to the demo
                          # profile only once the agent's ids are recorded (they exist after seeding).
                          "demo-agent-identity": ["agent"], "demo-agent-control-identity": ["agent"], "demo-agent": ["agent"]})
        self.assertEqual(local_compose.RUN_PROFILE, "svid")
        self.assertNotIn(local_compose.RUN_PROFILE, ("demo", "object-store", "kafka", "clickhouse", "agent"))
        self.assertEqual(local_compose.AGENT_PROFILE, "agent")
        self.assertEqual(local_compose.AGENT_SERVICES, tuple(name for name, value in profiles.items() if value == ["agent"]))
        self.assertNotIn("COMPOSE_PROFILES=agent", (ROOT / local_compose.DEMO_UP).read_text() + (ROOT / "Makefile").read_text())
        up_sh = (ROOT / local_compose.DEMO_UP).read_text()
        self.assertNotIn("svid", up_sh)
        self.assertNotIn("svid", (ROOT / "Makefile").read_text())
        for name in ("migrate", "db-app-login", "temporal-bootstrap", "minio-credential-guard", "local-svid", "audit-archive"):
            self.assertEqual(services[name]["restart"], "no", name)

    # the demo LangGraph agent, its identity sidecar and the ids `up` starts them with.
    PYTHON_IMAGE = "docker.io/library/python:3.14.8-slim-trixie@sha256:a2b82f3c48559aa0a8446d9af49826b6e2b2016f4cd2afabfe6013ec53729170"
    AGENT_ID, AGENT_GRANTOR = "018f6b2a-7c3e-7a11-8b4d-00000000a9e7", "018f6b2a-7c3e-7a11-9b4d-00000000d0a5"
    AGENT_VERSIONS = ("018f6b2a-7c3e-7a11-8b4d-0000000000b2", "018f6b2a-7c3e-7a11-8b4d-0000000000b1")
    AGENT_TOKEN_MOUNT = "/run/demo-agent-token"
    AGENT_ENV = {
        "DEMO_AGENT_ADDR": "0.0.0.0:8445", "DEMO_AGENT_ENVIRONMENT": "local",
        "DEMO_AGENT_TOOL_GATEWAY_URL": "http://tool-gw:8443", "DEMO_AGENT_CONTROL_PLANE_URL": "http://control-api:8080",
        "DEMO_AGENT_TOKEN_FILE": "/run/demo-agent-token/token", "DEMO_AGENT_CONTROL_TOKEN_FILE": "/run/demo-agent-token/control-api-token",
        "DEMO_AGENT_POLICY_FILE": "/etc/demo-agent/policy/authz_demo.rego",
        "DEMO_AGENT_TENANT_ID": "${LOCAL_DEMO_TENANT_ID:?use scripts/local_compose.py}", "DEMO_AGENT_ID": "${LOCAL_DEMO_AGENT_ID:?use scripts/local_compose.py}",
        "DEMO_AGENT_VERSION_IDS": "${LOCAL_DEMO_AGENT_VERSION_IDS:?use scripts/local_compose.py}",
        "DEMO_AGENT_GRANTOR_ID": "${LOCAL_DEMO_AGENT_GRANTOR_ID:?use scripts/local_compose.py}",
    }
    AGENT_IDENTITY_ENV = {
        "LOCAL_SVID_ENVIRONMENT": "local", "LOCAL_SVID_KEY_FILE": "/run/secrets/local-issuer-key",
        "LOCAL_SVID_TRUST_DOMAIN": "local.agent-guard.invalid", "LOCAL_SVID_ISSUER": "urn:pingalert:agentguard:wim:local-issuer:compose",
        "LOCAL_SVID_TENANT_ID": "${LOCAL_DEMO_TENANT_ID:?use scripts/local_compose.py}", "LOCAL_SVID_AGENT_ID": "${LOCAL_DEMO_AGENT_ID:?use scripts/local_compose.py}",
        "LOCAL_SVID_TTL_SECONDS": "${LOCAL_DEMO_AGENT_TOKEN_TTL_SECONDS:?use scripts/local_compose.py}",
        "LOCAL_SVID_TOKEN_FILE": "/run/demo-agent-token/token",
    }

    def agent_ids(self, **changes):
        values = {"DEMO_AGENT_TENANT_ID": self.DEMO_TENANT, "DEMO_AGENT_ID": self.AGENT_ID, "DEMO_AGENT_VERSION_IDS": ",".join(self.AGENT_VERSIONS),
                  "DEMO_AGENT_GRANTOR_ID": self.AGENT_GRANTOR}
        values.update(changes)
        return "".join(name + "=" + value + "\n" for name, value in values.items())

    def set_agent_ids(self, root, text=None, ok=True):
        result = subprocess.run([sys.executable, str(root / "scripts/local_compose.py"), "set-agent-ids"], cwd=root, env=self.env, text=True,
                                capture_output=True, input=self.agent_ids() if text is None else text)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result

    def test_demo_agent_copy_inputs_match_dockerfile(self):
        # the one Python image. Its build installs exactly the hashed lock (no resolution, no
        # source build, nothing else from the network) into the pinned base image, copies the agent
        # and the in-repo SDK, and runs as uid 65532. COPY_FILES and COPY_DIRS are its COPY lines.
        dockerfile = "deploy/local/Dockerfile.demo-agent"
        text = (ROOT / dockerfile).read_text()
        self.assertEqual(local_compose.POLICY_FILES["demoagent"], (dockerfile, ".dockerignore"))
        self.assertEqual(local_compose.LABELS["demoagent"], "io.pingalert.agentguard.local.demoagent-source-sha256")
        self.assertEqual(local_compose.AGENT_LOCK_FILE, "examples/attach-langgraph/requirements.lock")
        self.assertEqual(local_compose.COPY_FILES["demoagent"], (local_compose.AGENT_LOCK_FILE,))
        self.assertEqual(local_compose.COPY_DIRS["demoagent"],
                         ("sdks/python/src/agent_guard_attach", "sdks/python/src/agent_guard", "examples/attach-langgraph/demo_agent", "examples/attach-langgraph/image_tests"))
        self.assertEqual(re.findall(r"^FROM (.+)$", text, re.M), [self.PYTHON_IMAGE + " AS deps", "deps AS test", self.PYTHON_IMAGE])
        deps, test, runtime = (stage.split("\n", 1)[1] for stage in re.split(r"^FROM ", text, flags=re.M)[1:])
        sources = lambda stage: [line.split()[1] for line in stage.splitlines() if line.startswith("COPY ") and "--from=" not in line]
        self.assertEqual(sources(deps), list(local_compose.COPY_FILES["demoagent"]))
        self.assertEqual(sources(test), list(local_compose.COPY_DIRS["demoagent"]))
        self.assertEqual(sources(runtime), list(local_compose.COPY_DIRS["demoagent"][:3]), "the graph tests are not part of the runtime image")
        self.assertEqual([line for line in runtime.splitlines() if line.startswith("COPY --from=")], ["COPY --from=deps /opt/demo-agent/site /opt/demo-agent/site"])
        self.assertNotIn("ADD ", text)
        # One RUN that reaches the network, and it installs only the lock, by hash, as wheels.
        runs = [line for line in re.sub(r"\\\n\s*", "", text).splitlines() if line.startswith("RUN ")]
        self.assertEqual(runs, [
            "RUN pip install --no-cache-dir --require-hashes --no-deps --only-binary=:all: --no-compile --target /opt/demo-agent/site -r examples/attach-langgraph/requirements.lock",
            "RUN python -m unittest discover -v -s examples/attach-langgraph/image_tests -t examples/attach-langgraph"])
        self.assertEqual([line for line in runtime.splitlines() if line.startswith("RUN ")], [], "the runtime stage runs nothing")
        self.assertIn("\nUSER 65532:65532\nEXPOSE 8445\nENTRYPOINT [\"python\", \"-m\", \"demo_agent\"]\n", runtime)
        self.assertTrue(runtime.rstrip("\n").endswith('ENTRYPOINT ["python", "-m", "demo_agent"]'))
        self.assertIn("PYTHONDONTWRITEBYTECODE=1", runtime)  # read-only root file system: no .pyc is written
        self.assertIn("LANGSMITH_TRACING=false", runtime)  # the framework's tracing client never calls out
        self.assertNotIn("CMD", runtime)
        # The image is the one deploy/toolchain.toml and deploy/images.lock pin, and no other
        # Dockerfile or Compose service uses it.
        self.assertIn("Python runtime " + self.PYTHON_IMAGE + "\n", (ROOT / "deploy/images.lock").read_text())
        self.assertEqual(tomllib.loads((ROOT / "deploy/toolchain.toml").read_text())["images"]["Python runtime"], self.PYTHON_IMAGE)
        users = sorted(str(path.relative_to(ROOT)) for path in (ROOT / "deploy").rglob("*") if path.is_file() and "docker.io/library/python" in path.read_text(errors="ignore"))
        self.assertEqual(users, ["deploy/images.lock", dockerfile, "deploy/toolchain.toml"])
        # The lock: made in that image from the one requirement, every line exact and hashed.
        lock = (ROOT / local_compose.AGENT_LOCK_FILE).read_text()
        self.assertIn("# Image: " + self.PYTHON_IMAGE + "\n", lock)
        [wanted] = [line for line in (ROOT / "examples/attach-langgraph/requirements.in").read_text().splitlines() if line and not line.startswith("#")]
        self.assertRegex(wanted, r"^langgraph==\d+\.\d+\.\d+$")
        self.assertIn("\n" + wanted + " \\\n    --hash=sha256:", lock)
        self.assertIn("# Input: " + wanted + " (", lock)
        requirements = [line for line in lock.splitlines() if line and not line.startswith(("#", "    "))]
        self.assertEqual(len(requirements), 38)
        for line in requirements:
            self.assertRegex(line, r"^[a-z0-9][a-z0-9-]*==[0-9][A-Za-z0-9.!+_-]* \\$")
        self.assertEqual(requirements, sorted(requirements, key=lambda line: line.split("==")[0]))
        hashes = [line for line in lock.splitlines() if line.startswith("    ")]
        for line in hashes:
            self.assertRegex(line, r"^    --hash=sha256:[0-9a-f]{64}( \\)?$")
        self.assertGreaterEqual(len(hashes), len(requirements))
        self.assertEqual(len(re.findall(r"^# \S+ \S+ \| licence: \S.*$", lock, re.M)), len(requirements), "each distribution states its licence")
        # lock.sh reads the image from this Dockerfile, so the lock cannot be made in another one.
        script = (ROOT / "examples/attach-langgraph/lock.sh").read_text()
        self.assertIn('dockerfile=$root/deploy/local/Dockerfile.demo-agent', script)
        self.assertIn('"$image" python -I /lock/lock.py /lock/requirements.in', script)
        self.assertNotRegex(script, r"\bpip3? install\b|\bvenv\b|\bbrew\b")
        for name in ("examples/attach-langgraph/requirements.in", "examples/attach-langgraph/lock.sh", "examples/attach-langgraph/lock.py"):
            self.assertIn(name, local_compose.EVIDENCE_FILES)
        # The real build inputs are tracked and inside the Docker context.
        for name in (*local_compose.COPY_FILES["demoagent"], *local_compose.COPY_DIRS["demoagent"]):
            self.assertFalse(local_compose.excluded_from_context(name), name)
            self.assertTrue((ROOT / name).exists(), name)

    def test_demo_agent_service_is_exact(self):
        # the agent's keys, environment, mounts, port, health check and hardening are exactly these.
        agent = self.service("demo-agent")
        self.assertEqual(sorted(agent), ["build", "cap_drop", "depends_on", "environment", "healthcheck", "networks", "ports", "profiles",
                                         "read_only", "security_opt", "volumes"])
        self.assertEqual(agent["environment"], self.AGENT_ENV)
        self.assertEqual(agent["build"], {"context": "../..", "dockerfile": "deploy/local/Dockerfile.demo-agent",
                                          "labels": {local_compose.LABELS["demoagent"]: "${LOCAL_DEMOAGENT_SOURCE_SHA256:-}"}})
        # Non-root (the image's USER 65532), a read-only root file system with nothing writable
        # (no tmpfs), no capability, no privilege gain. No user, privileged, pid or extra_hosts key.
        self.assertEqual((agent["read_only"], agent["cap_drop"], agent["security_opt"]), (True, ["ALL"], ["no-new-privileges:true"]))
        self.assertNotIn("tmpfs", agent)
        self.assertNotIn("secrets", agent)
        policy_bind = "./policy/authz_demo.rego:/etc/demo-agent/policy/authz_demo.rego:ro"
        self.assertEqual(agent["volumes"], ["demo-agent-token:" + self.AGENT_TOKEN_MOUNT + ":ro", policy_bind])
        self.assertEqual((ROOT / "deploy/local" / policy_bind.split(":")[0]).resolve(), ROOT / local_compose.DEMO_POLICY_FILE)
        self.assertEqual(agent["environment"]["DEMO_AGENT_TOKEN_FILE"], self.AGENT_TOKEN_MOUNT + "/token")
        # the second token (audience control-api) is a second file on the same read-only mount.
        self.assertEqual(agent["environment"]["DEMO_AGENT_CONTROL_TOKEN_FILE"], self.AGENT_TOKEN_MOUNT + "/control-api-token")
        self.assertNotEqual(agent["environment"]["DEMO_AGENT_CONTROL_TOKEN_FILE"], agent["environment"]["DEMO_AGENT_TOKEN_FILE"])
        self.assertEqual(agent["environment"]["DEMO_AGENT_POLICY_FILE"], policy_bind.split(":")[1])
        # The control endpoint is published on the host loopback only; it has no authentication.
        self.assertEqual(agent["ports"], ["127.0.0.1:18445:8445"])
        self.assertEqual(agent["environment"]["DEMO_AGENT_ADDR"], "0.0.0.0:" + agent["ports"][0].rsplit(":", 1)[1])
        self.assertIn("EXPOSE 8445\n", (ROOT / "deploy/local/Dockerfile.demo-agent").read_text())
        self.assertEqual(agent["networks"], ["local", "edge"])
        self.assertEqual(agent["healthcheck"], {
            "test": ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8445/healthz', timeout=2)"],
            # Probed every second while starting (so `up --wait` returns at once), every 15 s afterwards.
            "interval": "15s", "timeout": "3s", "retries": 3, "start_period": "60s", "start_interval": "1s"})
        # It reaches the gateway and control-api by service name on the ports they listen on.
        self.assertEqual(agent["environment"]["DEMO_AGENT_TOOL_GATEWAY_URL"], "http://tool-gw:" + self.TOOLGW_ENV["TOOLGW_ADDR"].rsplit(":", 1)[1])
        self.assertEqual(agent["environment"]["DEMO_AGENT_CONTROL_PLANE_URL"], "http://control-api:" + self.CONTROL_API_ENV["CONTROL_API_ADDR"].rsplit(":", 1)[1])
        self.assertEqual(self.CONTROL_API_ENV["CONTROL_API_MODEL_GATEWAY_MOCK"], "enabled")  # the summariser's model
        self.assertEqual(self.CONTROL_API_ENV["CONTROL_API_MOCK_AUTH"], "enabled")  # the identity headers the agent sends
        # No value is a credential or a URL with user info; the only interpolations are the four ids.
        for key, value in agent["environment"].items():
            self.assertNotRegex(value, r"://[^/]*@", key)
            self.assertIsNone(re.search(r"[0-9a-f]{32}", value), key)
            self.assertEqual("${" in value, key in ("DEMO_AGENT_TENANT_ID", "DEMO_AGENT_ID", "DEMO_AGENT_VERSION_IDS", "DEMO_AGENT_GRANTOR_ID"), key)
        # The environment is what demo_agent/config.py reads, no more and no less (the loop pause and
        # the approval wait keep their defaults).
        config = (ROOT / "examples/attach-langgraph/demo_agent/config.py").read_text()
        self.assertEqual(sorted(set(re.findall(r'"(DEMO_AGENT_[A-Z_]+)"', config)) - {"DEMO_AGENT_LOOP_SECONDS", "DEMO_AGENT_APPROVAL_WAIT_SECONDS"}),
                         sorted(self.AGENT_ENV))
        # The token volume: a tmpfs owned by the uid both containers run as.
        self.assertEqual(self.compose_doc()["volumes"], {"postgres_data": None, "demo-agent-token": {
            "driver_opts": {"type": "tmpfs", "device": "tmpfs", "o": "uid=65532,gid=65532,mode=0700,size=64k"}}})
        mounts = {name: [v for v in service.get("volumes", []) if v.startswith("demo-agent-token:")] for name, service in self.compose_doc()["services"].items()}
        self.assertEqual({name: v for name, v in mounts.items() if v},
                         {"demo-agent-identity": ["demo-agent-token:" + self.AGENT_TOKEN_MOUNT],
                          "demo-agent-control-identity": ["demo-agent-token:" + self.AGENT_TOKEN_MOUNT],
                          "demo-agent": ["demo-agent-token:" + self.AGENT_TOKEN_MOUNT + ":ro"]})

    def test_demo_agent_identity_sidecar_is_exact(self):
        # the sidecar is the mint tool (the local-svid image and settings) in loop mode for
        # one agent, writing the token file on the shared tmpfs. No network, no port.
        sidecar, mint = self.service("demo-agent-identity"), self.service("local-svid")
        self.assertEqual(sorted(sidecar), ["build", "cap_drop", "environment", "network_mode", "profiles", "read_only", "secrets", "security_opt", "volumes"])
        # F6: the holder of the issuer's private key has the agent's hardening (the token volume stays writable).
        agent = self.service("demo-agent")
        self.assertEqual((sidecar["read_only"], sidecar["cap_drop"], sidecar["security_opt"]), (True, ["ALL"], ["no-new-privileges:true"]))
        self.assertEqual((sidecar["read_only"], sidecar["cap_drop"], sidecar["security_opt"]), (agent["read_only"], agent["cap_drop"], agent["security_opt"]))
        self.assertEqual(sidecar["environment"], self.AGENT_IDENTITY_ENV)
        self.assertEqual(sidecar["build"], mint["build"])
        self.assertEqual({k: v for k, v in sidecar["environment"].items() if k in mint["environment"]}, mint["environment"])
        self.assertEqual(sorted(set(sidecar["environment"]) - set(mint["environment"])),
                         ["LOCAL_SVID_AGENT_ID", "LOCAL_SVID_TENANT_ID", "LOCAL_SVID_TOKEN_FILE", "LOCAL_SVID_TTL_SECONDS"])
        self.assertEqual((sidecar["secrets"], sidecar["network_mode"]), (["local-issuer-key"], "none"))
        self.assertEqual(sidecar["volumes"], ["demo-agent-token:" + self.AGENT_TOKEN_MOUNT])
        self.assertNotIn("command", sidecar)  # no --once: the tool loops and rewrites the file
        self.assertNotIn("ports", sidecar)
        # Every setting is one cmd/local-svid reads, and the file it writes is the one the agent reads.
        tool = (ROOT / "cmd/local-svid/main.go").read_text()
        for name in sidecar["environment"]:
            self.assertIn('"' + name + '"', tool)
        self.assertEqual(sidecar["environment"]["LOCAL_SVID_TOKEN_FILE"], self.AGENT_ENV["DEMO_AGENT_TOKEN_FILE"])
        self.assertEqual(sidecar["environment"]["LOCAL_SVID_AGENT_ID"], self.AGENT_ENV["DEMO_AGENT_ID"])
        self.assertEqual(sidecar["environment"]["LOCAL_SVID_TENANT_ID"], self.AGENT_ENV["DEMO_AGENT_TENANT_ID"])
        # The token is accepted by tool-gw: same trust domain and issuer, and tool-gw mounts the public half.
        self.assertEqual((sidecar["environment"]["LOCAL_SVID_TRUST_DOMAIN"], sidecar["environment"]["LOCAL_SVID_ISSUER"]),
                         (self.TOOLGW_ENV["TOOLGW_SPIFFE_TRUST_DOMAIN"], self.TOOLGW_ENV["TOOLGW_SPIFFE_JWT_ISSUER"]))
        self.assertEqual((local_compose.AGENT_TTL_DEFAULT, local_compose.AGENT_TTL_MAX), (600, 900))
        self.assertIn("maxTTLSeconds = int(wim.MaxTokenLifetime / time.Second)", tool)
        self.assertTrue("MaxTokenLifetime = 900 * time.Second" in (ROOT / "internal/shared/wim/token.go").read_text())

    def test_demo_agent_control_identity_sidecar_is_the_first_one_for_the_other_audience(self):
        # a token has one audience, so the agent's control-api token comes from a second
        # sidecar. It is the first sidecar in every respect but two: the audience and the file.
        first, second = self.service("demo-agent-identity"), self.service("demo-agent-control-identity")
        self.assertEqual(sorted(second), sorted(first))
        differing = {key for key in first if first[key] != second[key]}
        self.assertEqual(differing, {"environment"})
        self.assertEqual({k: v for k, v in second["environment"].items() if first["environment"].get(k) != v},
                         {"LOCAL_SVID_AUDIENCE": "control-api", "LOCAL_SVID_TOKEN_FILE": self.AGENT_TOKEN_MOUNT + "/control-api-token"})
        self.assertEqual(set(first["environment"]) - set(second["environment"]), set())
        # The first sidecar names no audience: the tool's default is the Tool Gateway's.
        self.assertNotIn("LOCAL_SVID_AUDIENCE", first["environment"])
        tool = (ROOT / "cmd/local-svid/main.go").read_text()
        self.assertIn('audienceToolGateway = "tool-gw"', tool)
        self.assertIn('audienceControlAPI  = "control-api"', tool)
        self.assertIn("var audiences = []string{audienceToolGateway, audienceControlAPI}", tool)
        for name in second["environment"]:
            self.assertIn('"' + name + '"', tool)
        # Two files on one volume: the agent reads each under the name its sidecar writes.
        self.assertEqual(second["environment"]["LOCAL_SVID_TOKEN_FILE"], self.AGENT_ENV["DEMO_AGENT_CONTROL_TOKEN_FILE"])
        self.assertEqual(first["environment"]["LOCAL_SVID_TOKEN_FILE"], self.AGENT_ENV["DEMO_AGENT_TOKEN_FILE"])
        self.assertEqual((second["secrets"], second["network_mode"], second["volumes"]), (["local-issuer-key"], "none", ["demo-agent-token:" + self.AGENT_TOKEN_MOUNT]))
        self.assertEqual((second["read_only"], second["cap_drop"], second["security_opt"]), (True, ["ALL"], ["no-new-privileges:true"]))
        self.assertNotIn("command", second)
        self.assertNotIn("ports", second)
        # control-api accepts it: same trust domain and issuer, and control-api mounts the public half.
        self.assertEqual((second["environment"]["LOCAL_SVID_TRUST_DOMAIN"], second["environment"]["LOCAL_SVID_ISSUER"]),
                         (self.CONTROL_API_ENV["CONTROL_API_SPIFFE_TRUST_DOMAIN"], self.CONTROL_API_ENV["CONTROL_API_SPIFFE_JWT_ISSUER"]))
        self.assertEqual(local_compose.AGENT_SERVICES, ("demo-agent-identity", "demo-agent-control-identity", "demo-agent"))

    def test_agent_ids_are_validated_and_recorded(self):
        # set-agent-ids takes exactly the four lines; the file is a private generated file
        # beside .env (ignored by git and by the Docker context) and is rewritten only when it changes.
        root = self.roots[0]
        self.call(root, "init-env")
        path = root / local_compose.AGENT_IDS_FILE
        self.assertEqual(local_compose.AGENT_IDS_FILE, "deploy/local/.env.demo-agent")
        self.assertTrue(local_compose.excluded_from_context(local_compose.AGENT_IDS_FILE))
        self.assertIsNone(local_compose.read_agent_ids(root))
        missing = self.call(root, "agent-ids", ok=False)
        self.assertIn("no agent ids recorded", missing.stderr)
        self.assertEqual(self.set_agent_ids(root).stdout, "deploy/local/.env.demo-agent written\n")
        self.assertEqual((path.read_text(), stat.S_IMODE(path.stat().st_mode)), (self.agent_ids(), 0o600))
        self.assertEqual(self.call(root, "agent-ids").stdout, self.agent_ids())
        self.assertEqual(local_compose.read_agent_ids(root), {
            "DEMO_AGENT_TENANT_ID": self.DEMO_TENANT, "DEMO_AGENT_ID": self.AGENT_ID, "DEMO_AGENT_VERSION_IDS": ",".join(self.AGENT_VERSIONS),
            "DEMO_AGENT_GRANTOR_ID": self.AGENT_GRANTOR})
        inode = path.stat().st_ino
        self.assertEqual(self.set_agent_ids(root).stdout, "deploy/local/.env.demo-agent unchanged\n")
        self.assertEqual(path.stat().st_ino, inode)
        one_version = self.agent_ids(DEMO_AGENT_VERSION_IDS=self.AGENT_VERSIONS[1])
        self.assertEqual(self.set_agent_ids(root, one_version).stdout, "deploy/local/.env.demo-agent written\n")
        self.assertEqual(path.read_text(), one_version)
        self.assertEqual(sorted(p.name for p in path.parent.iterdir() if p.name.startswith(".env.demo-agent")), [".env.demo-agent"])
        good = self.agent_ids()
        bad = {
            "empty": "", "three lines": "".join(good.splitlines(True)[:3]), "wrong order": "".join(reversed(good.splitlines(True))),
            "no final newline": good.rstrip("\n"), "a fifth line": good + "DEMO_AGENT_EXTRA=1\n", "a comment": "# ids\n" + good,
            "spaces": good.replace("=", " = ", 1), "quoted": good.replace(self.AGENT_ID, '"' + self.AGENT_ID + '"'),
            "uuid v4": self.agent_ids(DEMO_AGENT_ID="018f6b2a-7c3e-4a11-8b4d-00000000a9e7"), "upper case": self.agent_ids(DEMO_AGENT_ID=self.AGENT_ID.upper()),
            "no version": self.agent_ids(DEMO_AGENT_VERSION_IDS=""), "repeated version": self.agent_ids(DEMO_AGENT_VERSION_IDS=",".join(self.AGENT_VERSIONS[:1] * 2)),
            "nine versions": self.agent_ids(DEMO_AGENT_VERSION_IDS=",".join(self.AGENT_VERSIONS[0][:-1] + str(i) for i in range(9))),
            "a shell value": self.agent_ids(DEMO_AGENT_GRANTOR_ID="$(id)"), "a path": self.agent_ids(DEMO_AGENT_ID="../" + self.AGENT_ID),
            "crlf": good.replace("\n", "\r\n"), "too long": good + "#" * 2000,
        }
        for name, text in bad.items():
            with self.subTest(ids=name):
                result = self.set_agent_ids(root, text, ok=False)
                self.assertIn("agent ids must be exactly the four lines", result.stderr)
                self.assertEqual(path.read_text(), one_version, "a refused input replaced the recorded ids")
        # Ids of another tenant than the story's are refused on write, and on read if the file was edited.
        other = self.agent_ids(DEMO_AGENT_TENANT_ID="018f6b2a-7c3e-7a11-8b4d-ffffffffffff")
        self.assertIn("another tenant", self.set_agent_ids(root, other, ok=False).stderr)
        path.write_text(other)
        self.assertRaisesRegex(ValueError, "names another tenant", local_compose.read_agent_ids, root)
        # A file that is not a private regular file is refused when read (and replaced by a valid write).
        for spoil in ("mode", "symlink", "hardlink", "malformed"):
            with self.subTest(file=spoil):
                path.unlink(missing_ok=True)
                if spoil == "symlink":
                    target = self.base / "elsewhere-ids"
                    target.write_text(good)
                    target.chmod(0o600)
                    path.symlink_to(target)
                else:
                    path.write_text(good if spoil != "malformed" else good + "x\n")
                    path.chmod(0o644 if spoil == "mode" else 0o600)
                    if spoil == "hardlink":
                        os.link(path, self.base / "ids-link")
                self.assertRaises(ValueError, local_compose.read_agent_ids, root)
                self.env["COMPOSE_PROFILES"] = "demo"
                refused = self.call(root, "up", ok=False)
                self.env.pop("COMPOSE_PROFILES")
                self.assertIn(".env.demo-agent", refused.stderr)
                self.assertEqual(self.set_agent_ids(root).stdout, "deploy/local/.env.demo-agent written\n")
                self.assertFalse(path.is_symlink())
                self.assertEqual(local_compose.read_agent_ids(root)["DEMO_AGENT_ID"], self.AGENT_ID)
                (self.base / "ids-link").unlink(missing_ok=True)
        self.assertEqual((self.base / "elsewhere-ids").read_text(), good, "the write went through the symlink")

    def test_agent_starts_only_with_the_demo_profile_and_recorded_ids(self):
        # `up` adds the agent profile and passes the ids only with the demo profile and a
        # recorded ids file; an inherited value never leaks in; everything else gets placeholders.
        root = self.roots[0]
        self.call(root, "init-env")
        project = local_compose.project_name(root)
        placeholder = local_compose.DEMO_TENANT_PLACEHOLDER
        no_agent = {"LOCAL_DEMO_AGENT_ID": placeholder, "LOCAL_DEMO_AGENT_VERSION_IDS": placeholder, "LOCAL_DEMO_AGENT_GRANTOR_ID": placeholder,
                    "LOCAL_DEMO_AGENT_TOKEN_TTL_SECONDS": "600"}
        with_agent = {"LOCAL_DEMO_AGENT_ID": self.AGENT_ID, "LOCAL_DEMO_AGENT_VERSION_IDS": ",".join(self.AGENT_VERSIONS),
                      "LOCAL_DEMO_AGENT_GRANTOR_ID": self.AGENT_GRANTOR, "LOCAL_DEMO_AGENT_TOKEN_TTL_SECONDS": "600"}
        self.env.update(LOCAL_DEMO_AGENT_ID="018f6b2a-7c3e-7a11-8b4d-ffffffffffff", LOCAL_DEMO_AGENT_VERSION_IDS="inherited",
                        LOCAL_DEMO_AGENT_GRANTOR_ID="inherited", LOCAL_DEMO_AGENT_TOKEN_TTL_SECONDS="1")
        for name in ("LOCAL_DEMO_AGENT_ID", "LOCAL_DEMO_AGENT_VERSION_IDS", "LOCAL_DEMO_AGENT_GRANTOR_ID", "LOCAL_DEMO_AGENT_TOKEN_TTL_SECONDS", "COMPOSE_PROFILES",
                     "DEMO_AGENT_TOKEN_TTL_SECONDS"):
            self.addCleanup(self.env.pop, name, None)

        def last(action):
            call = json.loads(self.state.read_text())["calls"][-1]
            self.assertEqual(call["action"], action)
            return call

        # Demo profile, no ids yet (the first start, before the seed): no agent.
        self.env["COMPOSE_PROFILES"] = "demo"
        self.call(root, "up")
        call = last("up")
        self.assertEqual((call["profiles"], call["agent"], call["argv"]), ("demo", no_agent, ["up", "-d", "--build", "--wait"]))
        self.call(root, "verify-images")  # and none is expected
        # Ids recorded: the same `up` now also selects the agent profile and passes the ids.
        self.set_agent_ids(root)
        self.call(root, "up")
        call = last("up")
        self.assertEqual((call["profiles"], call["agent"], call["argv"]), ("demo,agent", with_agent, ["up", "-d", "--build", "--wait"]))
        self.assertEqual(json.loads(self.state.read_text())["projects"][project]["demoagent"], local_compose.source_hashes(root)["demoagent"])
        self.call(root, "verify-images")
        # The other actions see the agent's containers (profile on) but never read the ids.
        (root / local_compose.AGENT_IDS_FILE).write_text("not ids\n")
        for action, args in (("ps", []), ("exec", ["-T", "postgres", "true"]), ("down", [])):
            self.call(root, action, *args)
            call = last(action)
            self.assertEqual((call["profiles"], call["agent"]), ("demo,agent", no_agent), action)
        self.call(root, "up", ok=False)  # but `up` refuses unusable ids rather than start without the agent
        # A profile list that already names the agent profile does not gain it twice.
        self.set_agent_ids(root)
        self.env["COMPOSE_PROFILES"] = "agent,demo,object-store"
        self.call(root, "up")
        self.assertEqual(last("up")["profiles"], "demo,object-store,agent")
        # Without the demo profile the ids are not read and the profile is never added, even when named.
        (root / local_compose.AGENT_IDS_FILE).write_text("not ids\n")
        for profiles in ("", "object-store"):
            self.env["COMPOSE_PROFILES"] = profiles
            self.call(root, "up")
            call = last("up")
            self.assertEqual((call["profiles"], call["agent"]), (profiles, no_agent))
        # F3: an inherited list that names the agent profile never starts it without recorded ids, whatever
        # else it names, on every action; the placeholder then only fills Compose's interpolation of the
        # services it does not start, and the agent refuses it (demo_agent/config.py) if it ever ran.
        (root / local_compose.AGENT_IDS_FILE).unlink()
        for profiles, expected in (("agent", ""), ("demo,agent", "demo"), ("agent,demo,object-store", "demo,object-store"),
                                   ("object-store,agent", "object-store")):
            self.env["COMPOSE_PROFILES"] = profiles
            self.call(root, "up")
            call = last("up")
            self.assertEqual((call["profiles"], call["agent"]), (expected, no_agent), profiles)
            self.assertNotIn(self.AGENT_ID, json.dumps(call["agent"]))
        # With recorded ids the same lists start it, once.
        self.set_agent_ids(root)
        self.env["COMPOSE_PROFILES"] = "agent,demo"
        self.call(root, "up")
        self.assertEqual((last("up")["profiles"], last("up")["agent"]), ("demo,agent", with_agent))
        # The placeholder is never a recorded id.
        for field in ("DEMO_AGENT_ID", "DEMO_AGENT_GRANTOR_ID", "DEMO_AGENT_VERSION_IDS"):
            self.assertIn("all-zero placeholder", self.set_agent_ids(root, self.agent_ids(**{field: placeholder}), ok=False).stderr)
        self.assertIn("all-zero placeholder", self.set_agent_ids(root, self.agent_ids(DEMO_AGENT_VERSION_IDS=self.AGENT_VERSIONS[0] + "," + placeholder), ok=False).stderr)
        # The token lifetime: DEMO_AGENT_TOKEN_TTL_SECONDS at `up`, 1..900, default 600.
        self.set_agent_ids(root)
        self.env["COMPOSE_PROFILES"] = "demo"
        for value in ("1", "30", "900"):
            self.env["DEMO_AGENT_TOKEN_TTL_SECONDS"] = value
            self.call(root, "up")
            self.assertEqual(last("up")["agent"], dict(with_agent, LOCAL_DEMO_AGENT_TOKEN_TTL_SECONDS=value))
        calls = len(json.loads(self.state.read_text())["calls"])
        for value in ("0", "901", "1000", "30s", "-1", "3.5", " 30", "030"):
            self.env["DEMO_AGENT_TOKEN_TTL_SECONDS"] = value
            self.assertIn("DEMO_AGENT_TOKEN_TTL_SECONDS must be a whole number of seconds from 1 to 900", self.call(root, "up", ok=False).stderr)
        self.call(root, "down")  # a bad lifetime never blocks stopping the stack
        self.assertEqual(len(json.loads(self.state.read_text())["calls"]), calls + 1)
        self.assertEqual(last("down")["agent"]["LOCAL_DEMO_AGENT_TOKEN_TTL_SECONDS"], "600")

    def test_agent_image_labels_are_checked_when_the_agent_is_expected(self):
        # with recorded ids verify-images also checks the agent container (its own source
        # label: the lock, the agent, the SDK, its Dockerfile) and the sidecar (the mint tool's label).
        for name in (local_compose.AGENT_LOCK_FILE, *self.AGENT_FILES, "deploy/local/Dockerfile.demo-agent", "cmd/local-svid/main.go"):
            with self.subTest(name=name):
                root = self.fixture("agent-" + name.replace("/", "-"))
                self.env["COMPOSE_PROFILES"] = "demo"
                self.addCleanup(self.env.pop, "COMPOSE_PROFILES", None)
                self.call(root, "init-env")
                self.set_agent_ids(root)
                self.call(root, "up")
                self.call(root, "verify-images")
                with (root / name).open("a") as file:
                    file.write("# edited without build\n")
                self.call(root, "verify-images", ok=False)
        root = self.fixture("agent-not-running")
        self.env["COMPOSE_PROFILES"] = "demo"
        self.call(root, "init-env")
        self.call(root, "up")  # no ids: no agent
        self.call(root, "verify-images")
        self.set_agent_ids(root)  # ids recorded but `up` was not run again: the agent is expected and absent
        self.assertIn("owned image container unavailable: demo-agent-identity", self.call(root, "verify-images", ok=False).stderr)
        # An untracked file in the agent's source cannot be built (the inventory must equal tracked HEAD).
        (root / self.AGENT_FILES[1]).with_name("untracked.py").write_text("x = 1\n")
        self.assertIn("Docker COPY input inventory differs from tracked HEAD", self.call(root, "up", ok=False).stderr)
        (root / self.AGENT_FILES[1]).with_name("untracked.py").unlink()
        cache = (root / self.AGENT_FILES[1]).parent / "__pycache__"
        cache.mkdir()
        (cache / "fixture.cpython-314.pyc").write_bytes(b"\0")
        self.call(root, "up")  # compiled files of a host test run are outside the context

    def guard_script(self, service, secrets_dir):
        entrypoint = self.service(service)["entrypoint"]
        self.assertEqual(entrypoint[:2], ["/bin/sh", "-c"])
        # Compose unescapes $$; the secret directory moves to a temporary one.
        return entrypoint[2].replace("$$", "$").replace("/run/secrets/", str(secrets_dir) + "/")

    def seed_plan(self):
        """The demo tenant's SQL as scripts/seed_dev.sh --plan prints it."""
        result = subprocess.run(["bash", str(ROOT / "scripts/seed_dev.sh"), "--plan"], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_demo_tenant_exists_before_control_api_boots(self):
        # Control-api seeds role-map.json only into the tenants that exist at boot, so the
        # one-shot db-app-login, which control-api waits for, writes the demo tenant with seed_dev.sh's own SQL.
        plan = self.seed_plan()
        self.assertIn("INSERT INTO tenants", plan)
        heredoc = self.service("db-app-login")["entrypoint"][2].split("<<'SQL'\n", 1)[1].split("\nSQL", 1)[0]
        self.assertTrue(heredoc.endswith(plan.rstrip("\n")), "db-app-login ends with the SQL of seed_dev.sh --plan")
        self.assertEqual(self.service("control-api")["depends_on"]["db-app-login"], {"condition": "service_completed_successfully"})
        self.assertEqual(self.service("db-app-login")["depends_on"], {"migrate": {"condition": "service_completed_successfully"}})

    def test_one_shot_guards_refuse_empty_secrets(self):
        # F9: db-app-login and the MinIO guard exit 64 naming the file when a secret is missing or
        # empty (the guard also when it is not the 48 generated bytes); with both secrets,
        # db-app-login gives tenancy_app LOGIN with the password read by psql itself, never argv.
        secrets_dir = self.base / "run-secrets"
        secrets_dir.mkdir()
        fakebin = self.base / "guard-bin"
        fakebin.mkdir()
        record = self.base / "psql.json"
        (fakebin / "psql").write_text("""#!/usr/bin/env python3
import json,os,sys
json.dump({"argv":sys.argv[1:],"stdin":sys.stdin.read(),"pgpassword":os.environ.get("PGPASSWORD")},open(%r,"w"))
""" % str(record))
        (fakebin / "psql").chmod(0o700)
        env = dict(os.environ, PATH=str(fakebin) + os.pathsep + self.real_git_path)
        postgres, tenancy = "1" * 48, "2" * 48
        login = self.guard_script("db-app-login", secrets_dir)
        for missing in ("postgres-password", "tenancy-app-password"):
            for content in (None, ""):
                with self.subTest(service="db-app-login", missing=missing, content=content):
                    for name, value in (("postgres-password", postgres), ("tenancy-app-password", tenancy)):
                        path = secrets_dir / name
                        path.unlink(missing_ok=True)
                        if name != missing:
                            path.write_text(value)
                        elif content is not None:
                            path.write_text(content)
                    result = subprocess.run(["sh", "-c", login], env=env, capture_output=True, text=True, timeout=30)
                    self.assertEqual(result.returncode, 64)
                    self.assertIn(str(secrets_dir / missing), result.stderr)
                    self.assertFalse(record.exists(), "psql ran without both secrets")
        (secrets_dir / "postgres-password").write_text(postgres)
        (secrets_dir / "tenancy-app-password").write_text(tenancy)
        result = subprocess.run(["sh", "-c", login], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        call = json.loads(record.read_text())
        self.assertEqual(call["argv"], ["-X", "-q", "-v", "ON_ERROR_STOP=1", "-h", "postgres", "-U", "postgres", "-d", "local_preview"])
        self.assertEqual(call["pgpassword"], postgres)
        self.assertEqual(call["stdin"], "\\set pw `cat " + str(secrets_dir) + "/tenancy-app-password`\nALTER ROLE tenancy_app WITH LOGIN PASSWORD :'pw';\n"
                         + self.seed_plan())
        self.assertNotIn(tenancy, json.dumps(call))
        guard = self.guard_script("minio-credential-guard", secrets_dir)
        self.assertEqual(self.service("minio-credential-guard")["network_mode"], "none")
        kms = "agent-guard-local:" + base64.b64encode(bytes(range(32))).decode()
        (secrets_dir / "minio-kms-secret-key").write_text(kms)
        for content, code in ((None, 64), ("", 64), ("3" * 47, 64), ("3" * 49, 64), ("3" * 48, 0)):
            with self.subTest(service="minio-credential-guard", length=None if content is None else len(content)):
                path = secrets_dir / "minio-root-password"
                path.unlink(missing_ok=True)
                if content is not None:
                    path.write_text(content)
                result = subprocess.run(["sh", "-c", guard], env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, code, result.stderr)
                if code:
                    self.assertIn("LOCAL_MINIO_PASSWORD", result.stderr)
                    self.assertIn(str(path), result.stderr)
        # and unless the KMS secret is exactly one static key line of the derived shape.
        for content, code in ((None, 64), ("", 64), (kms[:-2], 64), ("other-name:" + kms.split(":", 1)[1], 64),
                              (kms + "\nextra", 64), (local_compose.derived_values(dict.fromkeys(local_compose.ENV_KEYS, "ab" * 24))["LOCAL_MINIO_KMS_SECRET_KEY"], 0), (kms, 0)):
            with self.subTest(service="minio-credential-guard", kms=None if content is None else len(content)):
                path = secrets_dir / "minio-kms-secret-key"
                path.unlink(missing_ok=True)
                if content is not None:
                    path.write_text(content)
                result = subprocess.run(["sh", "-c", guard], env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, code, result.stderr)
                if code:
                    self.assertIn("LOCAL_MINIO_KMS_SEED", result.stderr)
                    self.assertIn(str(path), result.stderr)
        self.assertEqual(self.service("minio")["environment"], {"MINIO_ROOT_USER_FILE": "/run/secrets/minio-access-key",
                                                               "MINIO_ROOT_PASSWORD_FILE": "/run/secrets/minio-root-password",
                                                               "MINIO_KMS_SECRET_KEY_FILE": "/run/secrets/minio-kms-secret-key"})
        self.assertEqual(self.service("minio")["ports"], ["127.0.0.1:19000:9000"])

    def test_scim_is_on_with_a_token_directory(self):
        # SCIM is on in compose. control-api's bearer lookup reads <dir>/<sha256 hex of the token>,
        # a file init-env writes holding the demo tenant id. The token itself stays in a 0600 host file: it is no Compose
        # secret, no container gets it, and the directory goes to control-api alone.
        api = self.service("control-api")
        self.assertEqual((api["environment"].get("CONTROL_API_SCIM"), api["environment"].get("CONTROL_API_SCIM_TOKENS_DIR")),
                         ("enabled", "/etc/control-api/scim-tokens"))
        self.assertIn("./" + local_compose.SCIM_TOKENS_DIR + ":/etc/control-api/scim-tokens:ro", api["volumes"])
        for name in ("CONTROL_API_DATABASE_URL_FILE", "CONTROL_API_VALKEY_ADDR", "CONTROL_API_VALKEY_PASSWORD_FILE"):
            self.assertIn(name, api["environment"], "SCIM needs " + name + " (cmd/control-api/config.go loadSCIMConfig)")
        doc = self.compose_doc()
        self.assertEqual([name for name, source in doc["secrets"].items() if "scim" in name or "scim" in json.dumps(source)], [])
        self.assertEqual([name for name, service in doc["services"].items() if name != "control-api" and "scim" in json.dumps(service).lower()], [])
        text = (ROOT / "deploy/local/docker-compose.yml").read_text(encoding="utf-8")
        comment = text[:text.index("      CONTROL_API_SCIM: enabled")].rsplit("\n      CONTROL_API_", 1)[1]
        self.assertIn("SCIM provisioning is on.", comment)
        self.assertIn("nothing consumes", comment)
        self.assertEqual(local_compose.SCIM_FILES, (".env.scim-token", ".env.scim-tokens"))
        git = shutil.which("git", path=self.real_git_path)  # setUp shadows git with a fake on PATH
        for name in ("deploy/local/.env.scim-token", "deploy/local/.env.scim-tokens/" + "0" * 64):
            ignored = subprocess.run([git, "check-ignore", "-q", name], cwd=ROOT, env=dict(os.environ, PATH=self.real_git_path))
            self.assertEqual(ignored.returncode, 0, name + " is not git-ignored")
            self.assertTrue(local_compose.excluded_from_context(name), name)
        self.assertIn("**/.env.*", (ROOT / ".dockerignore").read_text().splitlines())

    def test_init_env_creates_the_login_page_once(self):
        # Compose mounts deploy/local/oidc-mock/login.generated.html; a missing bind source would make Docker create a
        # directory there. init-env seeds it with the static page once and never overwrites it (seed.py login-page does).
        root = self.roots[0]
        page = root / local_compose.LOGIN_PAGE
        static = (root / local_compose.LOGIN_PAGE_STATIC).read_bytes()
        self.assertFalse(os.path.lexists(page))
        self.call(root, "init-env")
        info = page.lstat()
        self.assertEqual((page.read_bytes(), stat.S_ISREG(info.st_mode), stat.S_IMODE(info.st_mode)), (static, True, 0o644))
        page.write_text("the page seed.py login-page wrote\n")
        self.call(root, "init-env")
        self.assertEqual(page.read_text(), "the page seed.py login-page wrote\n", "an existing page is never overwritten")
        page.unlink()
        page.symlink_to(root / local_compose.LOGIN_PAGE_STATIC)
        refused = self.call(root, "init-env", ok=False)
        self.assertIn(local_compose.LOGIN_PAGE, refused.stderr)
        self.assertTrue(page.is_symlink())
        page.unlink()
        page.mkdir()
        refused = self.call(root, "init-env", ok=False)
        self.assertIn(local_compose.LOGIN_PAGE, refused.stderr)
        page.rmdir()
        self.call(root, "init-env")
        self.assertEqual(page.read_bytes(), static)

    def test_init_env_writes_the_scim_token_once_and_never_prints_it(self):
        root = self.roots[0]
        directory = root / "deploy/local"
        first = self.call(root, "init-env")
        token = (directory / ".env.scim-token").read_bytes()
        digest = hashlib.sha256(token.strip()).hexdigest()
        self.assertEqual(os.listdir(directory / ".env.scim-tokens"), [digest])
        self.assertEqual((directory / ".env.scim-tokens" / digest).read_text(), self.DEMO_TENANT + "\n")
        again = self.call(root, "init-env")
        self.assertEqual((directory / ".env.scim-token").read_bytes(), token, "never regenerated")
        for result in (first, again):
            for value in (token.decode().strip(), digest):
                self.assertNotIn(value, result.stdout + result.stderr)

    def test_temporal_on_by_default(self):
        # F10: Temporal has no profile and control-api and the worker point at it.
        temporal = self.service("temporal")
        self.assertNotIn("profiles", temporal)
        self.assertEqual(temporal["ports"], ["127.0.0.1:17233:7233"])
        self.assertEqual(self.CONTROL_API_ENV["TEMPORAL_FRONTEND_ADDRESS"], "temporal:7233")
        self.assertEqual(self.WORKER_ENV["TEMPORAL_FRONTEND_ADDRESS"], "temporal:7233")

    def test_oidc_issuer_is_host_reachable(self):
        # F11: one issuer for the browser and the containers: the alias oidc.localhost on the local
        # network, the same port inside and published on loopback, issuer id "local".
        oidc = self.service("oidc-mock")
        self.assertEqual(oidc["environment"], {"JSON_CONFIG_PATH": "/etc/oidc/config.yaml", "SERVER_PORT": "18090"})
        self.assertEqual(oidc["ports"], ["127.0.0.1:18090:18090"])
        self.assertEqual(oidc["networks"], {"local": {"aliases": ["oidc.localhost"]}, "edge": None})
        issuer = re.fullmatch(r"\$\{LOCAL_OIDC_ISSUER:-(.+)\}", self.CONTROL_API_ENV["CONTROL_API_OIDC_ISSUER"])[1]
        self.assertEqual(issuer, local_compose.PUBLIC_SETTINGS["DEMO_OIDC_PUBLIC_URL"] + "/" + local_compose.OIDC_ISSUER_ID)
        match = re.fullmatch(r"http://([a-z.]+):(\d+)/([a-z]+)", issuer)
        self.assertIsNotNone(match)
        host, port, issuer_id = match.groups()
        self.assertTrue(host.endswith(".localhost"))
        self.assertIn(host, oidc["networks"]["local"]["aliases"])
        self.assertEqual(oidc["ports"][0].split(":")[1:], [port, port])
        self.assertEqual(oidc["environment"]["SERVER_PORT"], port)
        config = json.loads((ROOT / "deploy/local/oidc-mock/config.yaml").read_text())
        # no token callback: the issuer id is the path segment, and each button's claims carry its own tenant.
        self.assertEqual(issuer_id, local_compose.OIDC_ISSUER_ID)
        self.assertNotIn("tokenCallbacks", config)

    def test_every_static_button_carries_the_acme_tenant(self):
        # with no token callback a button without a tenant_id would sign in with no tenant.
        forms = login_page_forms((ROOT / "deploy/local/oidc-mock/login.html").read_text())
        self.assertEqual(len(forms), 7)
        for form in forms:
            self.assertEqual(json.loads(form["claims"]).get("tenant_id"), self.DEMO_TENANT, form["username"])

    def test_oidc_mock_has_no_token_callback_overriding_the_tenant(self):
        config = json.loads((ROOT / "deploy/local/oidc-mock/config.yaml").read_text())
        self.assertNotIn("tokenCallbacks", config)

    def test_oidc_mock_persona_matches_role_map(self):
        # F12: the mock signs in through its mounted login page, one form per seeded demo user and
        # role; every form signs into the demo tenant with exactly one group, and that group maps to
        # an RBAC role the role map orders.: the mock has no token callback, so a token carries exactly the
        # claims of the button pressed (a callback that pinned the tenant put Noah in Acme).
        config = json.loads((ROOT / "deploy/local/oidc-mock/config.yaml").read_text())
        self.assertEqual(config["interactiveLogin"], True)
        self.assertEqual(config["loginPagePath"], "/etc/oidc/login.html")
        # the mock serves the generated page (the static one plus Noah once Northwind's id is known).
        self.assertEqual(self.service("oidc-mock")["volumes"], ["./oidc-mock/config.yaml:/etc/oidc/config.yaml:ro",
                                                                "./oidc-mock/login.generated.html:/etc/oidc/login.html:ro"])
        self.assertEqual(local_compose.LOGIN_PAGE, "deploy/local/oidc-mock/login.generated.html")
        self.assertIn(local_compose.LOGIN_PAGE, (ROOT / ".gitignore").read_text().splitlines())
        self.assertEqual(set(config), {"interactiveLogin", "loginPagePath"})
        role_map = json.loads((ROOT / "deploy/local/role-map.json").read_text())
        roles = ["admin", "security-lead", "change-approver", "operator", "adjudicator", "agent-owner", "reviewer", "auditor"]
        # Group admin is the bootstrap admin group, always admin and never in the map (a map
        # that names it is a boot error); every other role's group maps to itself.
        bootstrap = self.service("control-api")["environment"]["CONTROL_API_BOOTSTRAP_ADMIN_GROUP"]
        self.assertEqual(bootstrap, "admin")
        self.assertEqual(role_map, {"groups": {role: role for role in roles if role != bootstrap}, "precedence": roles})
        forms = login_page_forms((ROOT / "deploy/local/oidc-mock/login.html").read_text())
        self.assertEqual(len(forms), 7)
        self.assertIn(self.DEMO_PRINCIPAL, [form["username"] for form in forms])
        morgan = [json.loads(f["claims"]) for f in forms if f["username"] == "018f6b2a-7c3e-7a11-9b4d-00000000d0aa"]
        self.assertEqual([m["groups"] for m in morgan], [["change-approver"]])
        for form in forms:
            claims = json.loads(form["claims"])
            self.assertEqual(claims["tenant_id"], self.DEMO_TENANT)
            self.assertEqual(len(claims["groups"]), 1)
            for group in claims["groups"]:
                if group == bootstrap:
                    continue
                self.assertIn(group, role_map["groups"])
                self.assertIn(role_map["groups"][group], role_map["precedence"])
        self.assertIn(bootstrap, [g for form in forms for g in json.loads(form["claims"])["groups"]], "an admin persona")
        self.assertIn("./role-map.json:/etc/control-api/role-map.json:ro", self.service("control-api")["volumes"])


class LicenceFilesTests(unittest.TestCase):
    """init-env's development licence (scripts/local_compose.py ensure_licence_files and load_licence_files),
    in a scratch directory with a fake go on PATH that records its argv and writes the pair the helper writes."""

    PUBLIC = (b"-----BEGIN " + b"PUBLIC KEY-----\n" + b"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE" + b"A" * 28 + b"\n" + b"B" * 60 + b"==\n"
              + b"-----END " + b"PUBLIC KEY-----\n")
    LICENCE = b'{"schema":"ent-harness.licence.v1","licence_id":"x"}\n'

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.bin = self.dir / "bin"
        self.bin.mkdir()
        self.keys = self.dir / "keys"
        self.keys.mkdir()
        self.log = self.dir / "go.log"
        go = self.bin / "go"
        go.write_text("#!" + sys.executable + """
import json,os,sys
from pathlib import Path
a=sys.argv[1:]
with open(os.environ['FAKE_GO_LOG'],'a') as log:log.write(json.dumps(a)+'\\n')
if os.environ.get('FAKE_GO_FAIL'):print('demokeys: .env.licence.json exists; nothing was written',file=sys.stderr);sys.exit(1)
if len(a)==5 and a[:4]==['run','./scripts/local/demokeys','licence','--dir']:
    for name,data in (('.env.licence-public.pem',%r),('.env.licence.json',%r)):
        fd=os.open(os.path.join(a[4],name),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.write(fd,data);os.close(fd)
    print('demokeys: created .env.licence-public.pem, .env.licence.json (0600)',file=sys.stderr);sys.exit(0)
sys.exit(97)
""" % (self.PUBLIC, self.LICENCE))
        go.chmod(0o700)
        patch = mock.patch.dict(os.environ, {"PATH": str(self.bin) + os.pathsep + os.environ["PATH"], "FAKE_GO_LOG": str(self.log)})
        patch.start()
        self.addCleanup(patch.stop)

    def runs(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def write(self, name, data, mode=0o600):
        path = self.keys / name
        path.write_bytes(data)
        path.chmod(mode)
        return path

    def test_runs_the_helper_when_both_are_absent(self):
        self.assertEqual(local_compose.LICENCE_FILES, (".env.licence-public.pem", ".env.licence.json"))
        local_compose.ensure_licence_files(self.keys)
        self.assertEqual(self.runs(), [["run", "./scripts/local/demokeys", "licence", "--dir", str(self.keys.resolve())]])
        for name in local_compose.LICENCE_FILES:
            self.assertEqual(stat.S_IMODE((self.keys / name).stat().st_mode), 0o600)
        local_compose.load_licence_files(self.keys)

    def test_skips_when_both_are_present(self):
        self.write(".env.licence-public.pem", self.PUBLIC)
        self.write(".env.licence.json", self.LICENCE)
        local_compose.ensure_licence_files(self.keys)
        self.assertEqual(self.runs(), [])

    def test_refuses_a_partial_pair(self):
        for present in local_compose.LICENCE_FILES:
            with self.subTest(present=present):
                for name in local_compose.LICENCE_FILES:
                    if os.path.lexists(self.keys / name):
                        (self.keys / name).unlink()
                (self.keys / present).symlink_to(self.dir / "nowhere")  # a dangling symlink counts as present
                with self.assertRaisesRegex(ValueError, re.escape(present)):
                    local_compose.ensure_licence_files(self.keys)
                self.assertEqual(self.runs(), [])

    def test_helper_failure_is_refused_with_its_last_line(self):
        with mock.patch.dict(os.environ, {"FAKE_GO_FAIL": "1"}):
            with self.assertRaisesRegex(ValueError, "development licence generation failed: demokeys: .env.licence.json exists"):
                local_compose.ensure_licence_files(self.keys)

    def test_load_refuses_a_bad_shape(self):
        bad = {
            "not pem": (b"PUBLIC KEY\n", self.LICENCE),
            "private key": (self.PUBLIC.replace(b"PUBLIC KEY", b"EC PRIVATE KEY"), self.LICENCE),
            "two blocks": (self.PUBLIC + self.PUBLIC, self.LICENCE),
            "not json": (self.PUBLIC, b"schema: ent-harness.licence.v1\n"),
            "another schema": (self.PUBLIC, b'{"schema":"ent-harness.governance-snapshot.v1"}\n'),
            "not an object": (self.PUBLIC, b'["ent-harness.licence.v1"]\n'),
        }
        for name, (public, licence) in bad.items():
            with self.subTest(name=name):
                self.write(".env.licence-public.pem", public)
                self.write(".env.licence.json", licence)
                with self.assertRaisesRegex(ValueError, "local licence file is malformed"):
                    local_compose.load_licence_files(self.keys)
        self.write(".env.licence-public.pem", self.PUBLIC)
        self.write(".env.licence.json", self.LICENCE, mode=0o644)
        with self.assertRaisesRegex(ValueError, "0600"):
            local_compose.load_licence_files(self.keys)
        (self.keys / ".env.licence.json").unlink()
        (self.keys / ".env.licence.json").symlink_to(self.write("elsewhere.json", self.LICENCE))
        with self.assertRaisesRegex(ValueError, "missing or unsafe"):
            local_compose.load_licence_files(self.keys)

    def test_init_env_calls_both_after_the_key_files(self):
        calls = mock.Mock()
        with mock.patch.object(local_compose, "ensure_key_files", calls.ensure_key_files), \
                mock.patch.object(local_compose, "load_key_files", calls.load_key_files), \
                mock.patch.object(local_compose, "ensure_licence_files", calls.ensure_licence_files), \
                mock.patch.object(local_compose, "load_licence_files", calls.load_licence_files):
            local_compose.init_env(self.keys / ".env")
        self.assertEqual([c[0] for c in calls.mock_calls], ["ensure_key_files", "load_key_files", "ensure_licence_files", "load_licence_files"])
        self.assertEqual(calls.ensure_licence_files.call_args, mock.call(self.keys))
        self.assertEqual(calls.load_licence_files.call_args, mock.call(self.keys))


class ScimTokenTests(unittest.TestCase):
    """init-env's SCIM token (scripts/local_compose.py ensure_scim_token), in a scratch directory."""

    TENANT = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d"

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.token_path, self.tokens = self.dir / ".env.scim-token", self.dir / ".env.scim-tokens"

    def ensure(self, tenant=None):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            local_compose.ensure_scim_token(self.dir, tenant or self.TENANT)
        self.assertEqual((out.getvalue(), err.getvalue()), ("", ""), "ensure_scim_token prints nothing")

    def token(self):
        return self.token_path.read_bytes()

    def digest(self):
        return hashlib.sha256(self.token().strip()).hexdigest()

    def refused(self, pattern):
        with self.assertRaisesRegex(ValueError, pattern) as caught:
            self.ensure()
        self.assertNotIn(self.token().decode().strip(), str(caught.exception))
        self.assertNotIn(self.digest(), str(caught.exception))
        return str(caught.exception)

    def test_the_digest_named_file_holds_the_demo_tenant(self):
        self.ensure()
        self.assertRegex(self.token().decode(), r"\A[0-9a-f]{48}\n\Z")
        self.assertEqual(os.listdir(self.tokens), [self.digest()], "exactly one file, named by the token's sha256 hex")
        holder = self.tokens / self.digest()
        self.assertEqual(holder.read_text(), self.TENANT + "\n")
        self.assertNotIn(self.token().strip(), holder.read_bytes(), "the token is not in the container's file")
        info, folder = holder.lstat(), self.tokens.lstat()
        self.assertEqual((stat.S_ISREG(info.st_mode), stat.S_IMODE(info.st_mode), info.st_nlink), (True, 0o644, 1))
        self.assertEqual((stat.S_ISDIR(folder.st_mode), stat.S_IMODE(folder.st_mode)), (True, 0o755))

    def test_the_token_is_0600_and_kept_across_runs(self):
        self.ensure()
        token, info = self.token(), self.token_path.lstat()
        self.assertEqual((stat.S_ISREG(info.st_mode), stat.S_IMODE(info.st_mode), info.st_nlink, info.st_uid), (True, 0o600, 1, os.getuid()))
        self.ensure()
        self.assertEqual((self.token(), os.listdir(self.tokens)), (token, [self.digest()]), "never regenerated")
        self.token_path.chmod(0o640)
        self.assertIn(".env.scim-token", self.refused("0600"))
        self.token_path.chmod(0o600)
        link = self.dir / "linked"
        os.link(self.token_path, link)
        self.refused("one link")
        link.unlink()
        moved = self.dir / "moved"
        os.replace(self.token_path, moved)
        self.token_path.symlink_to(moved)
        with self.assertRaisesRegex(ValueError, "missing or unsafe"):
            self.ensure()
        self.token_path.unlink()
        os.replace(moved, self.token_path)
        self.token_path.write_bytes(token.upper())
        self.refused("malformed")
        self.token_path.write_bytes(token)
        self.ensure()

    def test_a_stray_file_is_refused(self):
        self.ensure()
        for stray in ("stray", hashlib.sha256(b"an older token").hexdigest()):
            with self.subTest(stray=stray):
                (self.tokens / stray).write_text(self.TENANT + "\n")
                message = self.refused("other than")
                self.assertIn("deploy/local/.env.scim-tokens", message)
                self.assertIn("remove it and run init-env", message)
                self.assertNotIn(stray, message)
                (self.tokens / stray).unlink()
        (self.tokens / self.digest()).write_text("00000000-0000-7000-8000-000000000000\n")
        self.refused("does not hold the demo tenant")
        (self.tokens / self.digest()).unlink()
        self.ensure()
        self.assertEqual((self.tokens / self.digest()).read_text(), self.TENANT + "\n", "a missing holder is written again")

    def test_no_output_holds_the_token(self):
        self.ensure()
        self.ensure()
        # And a refusal names the file, never its content.
        self.token_path.chmod(0o644)
        message = self.refused("0600")
        self.assertIn(".env.scim-token", message)


def pem_header(label):
    """The first line of a PEM block. Assembled, so no line of this file holds a whole PEM header
    (the secret scanner reads one as the start of a key)."""
    return ("-----BEGIN " + label + "-----\n").encode("ascii")


def login_page_forms(text):
    """The hidden username/claims fields of each POST form on the OIDC mock login page."""
    class Forms(html.parser.HTMLParser):
        def __init__(self):
            super().__init__()
            self.forms = []

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "form" and attrs.get("method") == "post" and "action" not in attrs:
                self.forms.append({})
            elif tag == "input" and self.forms and attrs.get("name") in ("username", "claims"):
                self.forms[-1][attrs["name"]] = attrs.get("value")

    parser = Forms()
    parser.feed(text)
    return parser.forms

if __name__ == "__main__":
    unittest.main()
