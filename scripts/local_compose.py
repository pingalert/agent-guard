#!/usr/bin/env python3
"""Isolated local Compose invocation; credentials are never passed by pathname."""

import base64
import datetime
import hashlib
import importlib.util
import json
import os
import re
import secrets
import shlex
import stat
import subprocess
import sys
import tarfile
import tempfile
from contextlib import contextmanager
from pathlib import Path


GO_LABEL = "io.pingalert.agentguard.local.go-source-sha256"
UI_LABEL = "io.pingalert.agentguard.local.ui-source-sha256"
CONSOLE_LABEL = "io.pingalert.agentguard.local.console-source-sha256"
# The source label of each locally built image kind (adds migrate and worker;
# adds the demo profile's Tool Gateway, mock tools server and local issuer mint tool; adds the
# demo LangGraph agent, the one Python image; adds the audit archive job); the hash reaches
# Compose as LOCAL_<KIND>_SOURCE_SHA256.
LABELS = {"go": GO_LABEL, "ui": UI_LABEL, "migrate": "io.pingalert.agentguard.local.migrate-source-sha256",
          "worker": "io.pingalert.agentguard.local.worker-source-sha256",
          "toolgw": "io.pingalert.agentguard.local.toolgw-source-sha256",
          "demotools": "io.pingalert.agentguard.local.demotools-source-sha256",
          "localsvid": "io.pingalert.agentguard.local.localsvid-source-sha256",
          "demoagent": "io.pingalert.agentguard.local.demoagent-source-sha256",
          "auditarchive": "io.pingalert.agentguard.local.auditarchive-source-sha256",
          "console": CONSOLE_LABEL}
# The demo's run-time code (up.sh, toolcall.py, the seeder and its story) lives in deploy/local/demo/.
DEMO_DIR = "deploy/local/demo"
DEMO_UP = DEMO_DIR + "/up.sh"
EVIDENCE_FILES = (
    "deploy/local/docker-compose.yml", "deploy/local/oidc-mock/config.yaml",
    "deploy/local/oidc-mock/login.html",
    "deploy/local/.env.example", "scripts/local_compose.py", "scripts/test_local_compose.py",
    "scripts/seed_dev.sh", "scripts/smoke_local.sh", "internal/shared/testkit/seed_test.go",
    "deploy/images.lock", "deploy/toolchain.toml",
    "ci/version-check/contract.go", "ci/version-check/contract_test.go",
    "ci/version-check/main.go", "Makefile", "README.md", ".dockerignore", "ui/.dockerignore",
    # the demo stack's mounted configuration and helpers.
    "deploy/local/role-map.json", "deploy/helm/platform/files/demo-entitlements.json",
    "deploy/helm/platform/files/runtime-demo-script.json", "deploy/helm/platform/values-fragments/maker-checker.yaml",
    "scripts/local/demokeys/main.go", "scripts/local/ensurebucket/main.go",
    # what the demo profile's Tool Gateway reads besides its image: the mounted risk map and
    # the story file the demo tenant id comes from (DEMO_STORY_FILE); the demo policy it mounts is a
    # POLICY_FILES entry, so it is evidence already.
    "policies/governance/risk_map.rego", DEMO_DIR + "/seed/story.json",
    # where the demo agent image's hashed lock comes from (the lock itself and the agent
    # source are COPY inputs of the image, so they are evidence already): the one requirement it
    # resolves and the script that writes it inside the pinned Python image.
    "examples/attach-langgraph/requirements.in", "examples/attach-langgraph/lock.sh", "examples/attach-langgraph/lock.py",
)
EXCLUDED_CONTEXT_PARTS = {"node_modules", ".next", "artifacts", ".superpowers", ".worktrees", ".git", "generated", "secrets", "dist", "__pycache__"}
# test-output "coverage" is excluded only at these exact roots (mirrors /coverage and ui/coverage
# in .dockerignore), so source such as ui/lib/coverage/mapping.ts enters the build context.
EXCLUDED_CONTEXT_PREFIXES = ("coverage", "ui/coverage")
# test files are non-runtime. ui/.dockerignore excludes them so the ui image build does not
# type-check them; they are not COPY inputs and their exclusion is not a runtime-source exclusion.
NON_RUNTIME_TEST_SUFFIXES = (".test.ts", ".test.tsx")
# one narrow exact-path exception to the "secrets" context
# exclusion above, mirrored by the "!internal/adapters/secrets/*.go" negation in .dockerignore.
# Only tracked *.go files directly in this exact directory re-enter the build context; every other
# file in it (e.g. a .pem/.json) and every other directory named "secrets" stay excluded.
# extends this exact-path exception to the Vault adapter.
SECRETS_GO_EXCEPTION_DIRS = ("internal/adapters/secrets", "internal/adapters/secrets/vault")
# the demo agent image's hashed Python lock (written by examples/attach-langgraph/lock.sh).
AGENT_LOCK_FILE = "examples/attach-langgraph/requirements.lock"
COPY_FILES = {
    "go": ("go.mod", "go.sum"),
    "ui": ("ui/package.json", "ui/pnpm-lock.yaml", "ui/tsconfig.json", "ui/next.config.ts", "ui/proxy.ts"),
    "migrate": ("go.mod", "go.sum"),
    "worker": ("go.mod", "go.sum"),
    "toolgw": ("go.mod", "go.sum"),
    "demotools": ("go.mod", "go.sum"),
    "localsvid": ("go.mod", "go.sum"),
    # the hashed lock is everything the agent image installs (pip --require-hashes --no-deps).
    "demoagent": (AGENT_LOCK_FILE,),
    "auditarchive": ("go.mod", "go.sum"),
    "console": ("console/package.json", "console/pnpm-lock.yaml", "console/tsconfig.json", "console/next.config.ts", "console/proxy.ts"),
}
# "go" must equal the package directories COPY'd by deploy/local/Dockerfile.control-api, i.e.
# the agent-guard import closure of ./cmd/control-api (go list -deps); test_local_compose checks both.
COPY_DIRS = {"go": (
    "cmd/control-api",
    "cmd/internal",
    "ee/inventory",
    "gen/go/platform/v1",
    "internal/adapters/idp/oidc",
    "internal/adapters/runtime/noop",
    "internal/adapters/runtime/script",
    "internal/adapters/secrets",
    "internal/adapters/siemsink",
    "internal/exec/hybrid",
    "internal/exec/modelgw",
    "internal/exec/runtime",
    "internal/exec/temporal",
    "internal/exec/toolgw",
    "internal/modules/governance/a2a",
    "internal/modules/governance/agent",
    "internal/modules/governance/autonomy",
    "internal/modules/governance/bundle",
    "internal/modules/governance/compliance",
    "internal/modules/governance/contextfw",
    "internal/modules/governance/delegation",
    "internal/modules/governance/deprovision",
    "internal/modules/governance/eventsub",
    "internal/modules/governance/graph",
    "internal/modules/governance/hitl",
    "internal/modules/governance/hybrid",
    "internal/modules/governance/invoke",
    "internal/modules/governance/marketplace",
    "internal/modules/governance/risk",
    "internal/modules/governance/riskcontext",
    "internal/modules/governance/shadow",
    "internal/modules/governance/sod",
    "internal/modules/governance/sre",
    "internal/modules/governance/tool",
    "internal/modules/governance/trustedissuer",
    "internal/modules/governance/verdicts",
    "internal/shared/api/middleware",
    "internal/shared/audit",
    "internal/shared/bundle",
    "internal/shared/contracts",
    "internal/shared/delegation",
    "internal/shared/entitlement",
    "internal/shared/events",
    "internal/shared/guardrail",
    "internal/shared/identity",
    "internal/shared/directory",
    "internal/shared/edition",
    "internal/shared/kernel",
    "internal/shared/kill",
    "internal/shared/mcpdef",
    "internal/shared/metering",
    "internal/shared/netutil",
    "internal/shared/policy",
    "internal/shared/qualification",
    "internal/shared/ratelimit",
    "internal/shared/rbac",
    "internal/shared/runtoken",
    "internal/shared/secretscan",
    "internal/shared/ssf",
    "internal/shared/statuspage",
    "internal/shared/storage/object",
    "internal/shared/svidauth",
    "internal/shared/taint",
    "internal/shared/telemetry",
    "internal/shared/tenancy",
    "internal/shared/types",
    "internal/shared/valkey",
    "internal/shared/wim",
), "ui": ("ui/app", "ui/components", "ui/lib"),
    # The console image copies these four directories and the five files of COPY_FILES (console/Dockerfile).
    "console": ("console/app", "console/lib", "console/areas", "console/design", "console/public"),
    # "migrate" and "worker" equal the directories COPY'd by deploy/local/Dockerfile.migrate
    # and Dockerfile.worker-temporal, i.e. the agent-guard import closures of ./cmd/migrate and
    # ./cmd/worker-temporal (go list -deps); test_local_compose checks both directions.
    "migrate": ("cmd/migrate", "internal/shared/migrate"),
    "worker": (
        "cmd/worker-temporal",
        "gen/go/platform/v1",
        "internal/adapters/idp/oidc/jwks",
        "internal/adapters/secrets",
        "internal/exec/temporal",
        "internal/modules/governance/agent",
        "internal/modules/governance/delegation",
        "internal/modules/governance/deprovision",
        "internal/modules/governance/hitl",
        "internal/modules/governance/hybrid",
        "internal/modules/governance/sod",
        "internal/modules/governance/spireentries",
        "internal/modules/governance/tool",
        "internal/shared/audit",
        "internal/shared/contracts",
        "internal/shared/delegation",
        "internal/shared/directory",
        "internal/shared/edition",
        "internal/shared/entitlement",
        "internal/shared/events",
        "internal/shared/guardrail",
        "internal/shared/identity/scim",
        "internal/shared/kernel",
        "internal/shared/kill",
        "internal/shared/mcpdef",
        "internal/shared/policy",
        "internal/shared/rbac",
        "internal/shared/runtoken",
        "internal/shared/secretscan",
        "internal/shared/storage/object",
        "internal/shared/taint",
        "internal/shared/tenancy",
        "internal/shared/types",
        "internal/shared/valkey",
        "internal/shared/wim",
    ),
    # "toolgw", "demotools" and "localsvid" equal the directories COPY'd by
    # deploy/local/Dockerfile.tool-gw, Dockerfile.demo-tools and Dockerfile.local-svid, i.e. the
    # agent-guard import closures of ./cmd/tool-gw, ./cmd/demo-tools (standard library only) and
    # ./cmd/local-svid (go list -deps); test_local_compose checks both directions.
    "toolgw": (
        "cmd/tool-gw",
        "gen/go/platform/v1",
        "internal/adapters/idp/oidc/jwks",
        "internal/adapters/secrets",
        "internal/exec/hybrid",
        "internal/exec/toolgw",
        "internal/modules/governance/autonomy",
        "internal/modules/governance/hitl",
        "internal/modules/governance/risk",
        "internal/modules/governance/riskcontext",
        "internal/modules/governance/sod",
        "internal/modules/governance/tool",
        "internal/shared/audit",
        "internal/shared/bundle",
        "internal/shared/contracts",
        "internal/shared/delegation",
        "internal/shared/directory",
        "internal/shared/edition",
        "internal/shared/events",
        "internal/shared/guardrail",
        "internal/shared/kernel",
        "internal/shared/kill",
        "internal/shared/mcpdef",
        "internal/shared/netutil",
        "internal/shared/policy",
        "internal/shared/ratelimit",
        "internal/shared/rbac",
        "internal/shared/runtoken",
        "internal/shared/secretscan",
        "internal/shared/storage/object",
        "internal/shared/svidauth",
        "internal/shared/taint",
        "internal/shared/telemetry",
        "internal/shared/tenancy",
        "internal/shared/types",
        "internal/shared/valkey",
        "internal/shared/wim",
    ),
    "demotools": ("cmd/demo-tools",),
    "localsvid": ("cmd/local-svid", "internal/adapters/idp/oidc/jwks", "internal/shared/types", "internal/shared/wim"),
    # "demoagent" equals the directories COPY'd by deploy/local/Dockerfile.demo-agent, in its
    # order: the in-repo attach SDK (standard library only; copied, not installed), the packaged
    # middleware over it (also standard library only), the agent, and the graph tests its `test`
    # stage runs (never part of the runtime image, but one build recipe).
    "demoagent": ("sdks/python/src/agent_guard_attach", "sdks/python/src/agent_guard", "examples/attach-langgraph/demo_agent", "examples/attach-langgraph/image_tests"),
    # "auditarchive" equals the directories COPY'd by deploy/local/Dockerfile.audit-archive, i.e.
    # the agent-guard import closure of ./cmd/audit-archive (go list -deps); test_local_compose checks
    # both directions.
    "auditarchive": (
        "cmd/audit-archive",
        "gen/go/platform/v1",
        "internal/adapters/secrets",
        "internal/shared/audit",
        "internal/shared/contracts",
        "internal/shared/events",
        "internal/shared/rbac",
        "internal/shared/storage/object",
        "internal/shared/tenancy",
        "internal/shared/types",
    ),
}
# The local demo policy tool-gw reads at boot in place of the platform policy. It is
# mounted, not copied, but it is a POLICY_FILES entry of the image so the source label covers it:
# an edited policy changes the label, and `up` then recreates tool-gw, which reads it again.
DEMO_POLICY_FILE = "deploy/local/policy/authz_demo.rego"
# The risk map tool-gw also mounts (read at boot): a policy file of the image for the same reason.
RISK_MAP_FILE = "policies/governance/risk_map.rego"
POLICY_FILES = {"go": ("deploy/local/Dockerfile.control-api", ".dockerignore"), "ui": ("ui/Dockerfile", "ui/.dockerignore"),
                "migrate": ("deploy/local/Dockerfile.migrate", ".dockerignore"),
                "worker": ("deploy/local/Dockerfile.worker-temporal", ".dockerignore"),
                "toolgw": ("deploy/local/Dockerfile.tool-gw", ".dockerignore", DEMO_POLICY_FILE, RISK_MAP_FILE),
                "demotools": ("deploy/local/Dockerfile.demo-tools", ".dockerignore"),
                "localsvid": ("deploy/local/Dockerfile.local-svid", ".dockerignore"),
                "demoagent": ("deploy/local/Dockerfile.demo-agent", ".dockerignore"),
                "auditarchive": ("deploy/local/Dockerfile.audit-archive", ".dockerignore"),
                "console": ("console/Dockerfile", "console/.dockerignore")}


def project_name(root):
    canonical = str(Path(root).resolve(strict=True))
    return "agent-guard-p0-" + hashlib.sha256(os.fsencode(canonical)).hexdigest()[:16]


def is_non_runtime_test_file(name):
    return str(name).endswith(NON_RUNTIME_TEST_SUFFIXES)


def excluded_from_context(name):
    path = Path(name)
    if is_non_runtime_test_file(name):
        return True
    if path.suffix == ".go" and str(path.parent) in SECRETS_GO_EXCEPTION_DIRS:
        return False
    if any(path.parts[:len(Path(prefix).parts)] == Path(prefix).parts for prefix in EXCLUDED_CONTEXT_PREFIXES):
        return True
    return any(part in EXCLUDED_CONTEXT_PARTS or part == ".env" or part.startswith(".env.") for part in path.parts)


def safe_source_path(root, name):
    root = Path(root).resolve(strict=True)
    if not isinstance(name, str) or not name.isprintable() or Path(name).is_absolute() or ".." in Path(name).parts or str(Path(name)) != name:
        raise ValueError("unsafe source path")
    path = root
    for part in Path(name).parts:
        path = path / part
        if path.is_symlink():
            raise ValueError("unsafe source path component")
    if not path.resolve(strict=False).is_relative_to(root):
        raise ValueError("source path outside worktree")
    return path


def read_source_bytes(root, name):
    safe_source_path(root, name)
    directory = _open_root(root)
    try:
        for part in Path(name).parts[:-1]:
            next_directory = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            info = os.fstat(next_directory)
            if info.st_uid != os.getuid() or info.st_mode & 0o022:
                os.close(next_directory)
                raise ValueError("unsafe source directory")
            os.close(directory)
            directory = next_directory
        fd = os.open(Path(name).name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(file.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or
                    info.st_nlink != 1 or info.st_mode & 0o022):
                raise ValueError("unsafe source file")
            return file.read()
    except OSError:
        raise ValueError("unsafe source file") from None
    finally:
        os.close(directory)


def _open_root(root):
    canonical = Path(root).resolve(strict=True)
    directory = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in canonical.parts[1:]:
            next_directory = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = next_directory
        info = os.fstat(directory)
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError("unsafe worktree directory")
        return directory
    except (OSError, ValueError):
        os.close(directory)
        raise ValueError("unsafe worktree directory") from None


def git_tracked_inputs(root, paths):
    result = subprocess.run(["git", "ls-tree", "-r", "-z", "--name-only", "HEAD", "--", *paths], cwd=root, env=_git_env(), capture_output=True, timeout=15)
    if result.returncode:
        raise ValueError("cannot inventory committed COPY inputs")
    return set(result.stdout.decode("utf-8").strip("\0").split("\0")) - {""}


def build_inputs(root):
    root = Path(root).resolve(strict=True)
    inputs = {}
    for kind, folders in COPY_DIRS.items():
        copied = set(COPY_FILES[kind])
        for folder in folders:
            directory = safe_source_path(root, folder)
            if not directory.is_dir():
                raise ValueError("missing build input directory")
            for file in directory.rglob("*"):
                name = str(file.relative_to(root))
                if excluded_from_context(name):
                    continue
                if file.is_file() or file.is_symlink():
                    safe_source_path(root, name)
                    copied.add(name)
        tracked = git_tracked_inputs(root, (*COPY_FILES[kind], *folders))
        if any(excluded_from_context(name) and not is_non_runtime_test_file(name) and Path(name).suffix in {".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".css", ".json"} for name in tracked):
            raise ValueError("tracked runtime source excluded from Docker context")
        expected = {name for name in tracked if not excluded_from_context(name)}
        if copied != expected:
            raise ValueError("Docker COPY input inventory differs from tracked HEAD")
        for name in (*copied, *POLICY_FILES[kind]):
            if not safe_source_path(root, name).is_file():
                raise ValueError("missing required build input")
        inputs[kind] = sorted(copied.union(POLICY_FILES[kind]))
    return inputs


def evidence_source_files(root):
    inputs = build_inputs(root)
    names = sorted(set(EVIDENCE_FILES).union(*inputs.values()))
    for name in names:
        safe_source_path(root, name)
    return names


def source_hashes(root):
    root = Path(root).resolve(strict=True)
    inputs = build_inputs(root)
    result = {}
    for kind, names in inputs.items():
        digest = hashlib.sha256()
        for name in sorted(names):
            path = safe_source_path(root, name)
            if not path.is_file():
                raise ValueError("missing required build input")
            content = read_source_bytes(root, name)
            path_bytes = name.encode("utf-8")
            digest.update(len(path_bytes).to_bytes(8, "big") + path_bytes)
            digest.update(len(content).to_bytes(8, "big") + content)
        result[kind] = digest.hexdigest()
    return result


def _git_env():
    env = os.environ.copy()
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_NAMESPACE"):
        env.pop(key, None)
    return env


def git_head(root):
    result = subprocess.run(["git", "rev-parse", "--verify", "HEAD^{commit}"], cwd=root, env=_git_env(), capture_output=True, text=True, timeout=15)
    head = result.stdout.strip()
    if result.returncode or re.fullmatch(r"[0-9a-f]{40}", head) is None:
        raise ValueError("cannot resolve local source HEAD")
    return head


def git_blob(root, commit, name):
    result = subprocess.run(["git", "cat-file", "blob", commit + ":" + name], cwd=root, env=_git_env(), capture_output=True, timeout=15)
    return result.stdout if result.returncode == 0 else None


def is_ancestor(root, older, newer):
    result = subprocess.run(["git", "merge-base", "--is-ancestor", older, newer], cwd=root, env=_git_env(), capture_output=True, timeout=15)
    return result.returncode == 0


def source_path_set(source_sha256):
    if not isinstance(source_sha256, dict) or not source_sha256:
        raise ValueError("commit-bound source inventory missing or invalid")
    names = set()
    for name, digest in source_sha256.items():
        if (not isinstance(name, str) or not name.isprintable() or Path(name).is_absolute() or
                ".." in Path(name).parts or str(Path(name)) != name or
                not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None):
            raise ValueError("commit-bound source inventory missing or invalid")
        names.add(name)
    return names


def commit_binding(root, source_sha256, observed_images, previous=None):
    root = Path(root).resolve(strict=True)
    head = git_head(root)
    candidate = head
    mismatched = set()
    if previous and previous.get("source_binding") == "commit_bound":
        if source_path_set(previous.get("source_sha256")) != source_path_set(source_sha256):
            mismatched.add("[source-path-set]")
        candidate = previous.get("implementation_commit")
        if not isinstance(candidate, str) or re.fullmatch(r"[0-9a-f]{40}", candidate) is None or not is_ancestor(root, candidate, head):
            mismatched.add("[recorded-commit]")
            candidate = head

    built = source_hashes(root)
    for service, kind in (("control-api", "go"), ("ui", "ui")):
        if observed_images.get(service, {}).get("source_label_sha256") != built[kind]:
            mismatched.add("[build-inputs/" + service + "]")

    for name, recorded in source_sha256.items():
        if (not isinstance(name, str) or not name.isprintable() or Path(name).is_absolute() or
                ".." in Path(name).parts or str(Path(name)) != name):
            mismatched.add("[redacted-path-" + hashlib.sha256(str(name).encode()).hexdigest()[:12] + "]")
            continue
        path = safe_source_path(root, name)
        if not path.is_file():
            mismatched.add(name)
            continue
        actual = read_source_bytes(root, name)
        if hashlib.sha256(actual).hexdigest() != recorded or git_blob(root, head, name) != actual or (candidate != head and git_blob(root, candidate, name) != actual):
            mismatched.add(name)
    if git_head(root) != head:
        mismatched.add("[head-moved]")
    bound = not mismatched
    return {
        "head_commit": head,
        "commit": candidate if bound else None,
        "implementation_commit": candidate if bound else None,
        "source_binding": "commit_bound" if bound else "provisional_uncommitted",
        "mismatched_paths": sorted(mismatched),
    }


@contextmanager
def _evidence_dir(root, destination):
    """The directory of a record at destination: root joined with a relative path of at least two parts, no ".."
    and a first part of .local or artifacts. Each directory on the way is opened without following a symlink and
    created 0700 when missing; each must be the current user's and writable by nobody else."""
    raw_root = Path(root)
    root = raw_root.resolve(strict=True)
    relative = None
    for base in (raw_root, root):
        try:
            relative = Path(destination).relative_to(base)
        except ValueError:
            continue
        break
    if relative is None or ".." in relative.parts or len(relative.parts) < 2:
        raise ValueError("evidence destination outside worktree")
    if relative.parts[0] not in (".local", "artifacts"):
        raise ValueError("evidence destination outside .local and artifacts")
    directory = _open_root(root)
    try:
        for part in relative.parts[:-1]:
            try:
                next_directory = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            except FileNotFoundError:
                os.mkdir(part, 0o700, dir_fd=directory)
                next_directory = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            info = os.fstat(next_directory)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
                os.close(next_directory)
                raise ValueError("unsafe evidence directory")
            os.close(directory)
            directory = next_directory
        yield directory
    except OSError:
        raise ValueError("unsafe evidence directory") from None
    finally:
        os.close(directory)


def _read_evidence_at(directory, name, *, history=False):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
    except FileNotFoundError:
        return None
    except OSError:
        raise ValueError("unsafe evidence file") from None
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        mode = stat.S_IMODE(info.st_mode)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or
                (mode != 0o600 if history else mode & 0o022 != 0)):
            raise ValueError("unsafe evidence file")
        contents = file.read(1_000_001)
        if len(contents) > 1_000_000:
            raise ValueError("evidence file too large")
        return contents, info


def _retain_history(directory, name, content):
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    except FileExistsError:
        existing = _read_evidence_at(directory, name, history=True)
        if existing is None or existing[0] != content:
            raise ValueError("content-addressed history collision")
    except OSError:
        raise ValueError("unsafe evidence history") from None
    else:
        with os.fdopen(fd, "wb") as file:
            info = os.fstat(file.fileno())
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
                raise ValueError("unsafe evidence history")
            file.write(content)
            file.flush()
            os.fsync(file.fileno())


def persist_smoke_evidence(root, destination, report, rotate=False):
    if Path(destination).name != "smoke.json":
        raise ValueError("tracked evidence must be named smoke.json")
    with _evidence_dir(root, destination) as directory:
        root = Path(root).resolve(strict=True)
        old = _read_evidence_at(directory, "smoke.json")
        old_bytes, old_info = old if old is not None else (None, None)
        previous = json.loads(old_bytes) if old_bytes is not None else None
        if previous is not None and not isinstance(previous, dict):
            raise ValueError("previous smoke evidence invalid")
        prior_bound = previous is not None and previous.get("source_binding") == "commit_bound"
        rotated = False
        if prior_bound:
            binding = commit_binding(root, report["source_sha256"], report["observed_images"], previous)
            if binding["source_binding"] == "commit_bound" and previous.get("acceptance_decision") not in (None, "pending_qa_review"):
                raise ValueError("accepted evidence cannot be rewritten")
            if binding["source_binding"] != "commit_bound":
                if not rotate:
                    raise ValueError("previous commit-bound evidence preserved; use --rotate-evidence for new committed source")
                binding = commit_binding(root, report["source_sha256"], report["observed_images"])
                if binding["source_binding"] != "commit_bound" or binding["implementation_commit"] == previous.get("implementation_commit"):
                    raise ValueError("rotation requires a different fully committed implementation")
                rotated = True
        else:
            if rotate:
                raise ValueError("no previous commit-bound evidence to rotate")
            binding = commit_binding(root, report["source_sha256"], report["observed_images"])

        result = {**report, **binding}
        if rotated:
            old_hash = hashlib.sha256(old_bytes).hexdigest()
            result.update(previous_evidence_sha256=old_hash,
                          previous_implementation_commit=previous["implementation_commit"],
                          previous_evidence_path="history/" + old_hash + ".json")
        data = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode("utf-8")

        if rotated:
            try:
                os.mkdir("history", 0o700, dir_fd=directory)
            except FileExistsError:
                pass
            try:
                history = os.open("history", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            except OSError:
                raise ValueError("unsafe evidence history") from None
            try:
                info = os.fstat(history)
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
                    raise ValueError("unsafe evidence history")
                _retain_history(history, old_hash + ".json", old_bytes)
                next_hash = hashlib.sha256(data).hexdigest()
                link = {"previous_report_sha256": old_hash, "next_report_sha256": next_hash,
                        "previous_implementation_commit": previous["implementation_commit"],
                        "next_implementation_commit": result["implementation_commit"]}
                _retain_history(history, old_hash + ".link.json", (json.dumps(link, sort_keys=True) + "\n").encode("utf-8"))
            finally:
                os.close(history)

        staged = ".smoke-" + secrets.token_hex(16)
        try:
            fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
            with os.fdopen(fd, "wb") as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
            try:
                current = os.stat("smoke.json", dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                current = None
            if (current is None) != (old_info is None) or (current is not None and (current.st_dev, current.st_ino, current.st_nlink) != (old_info.st_dev, old_info.st_ino, 1)):
                raise ValueError("evidence changed during update")
            os.replace(staged, "smoke.json", src_dir_fd=directory, dst_dir_fd=directory)
        finally:
            try:
                os.unlink(staged, dir_fd=directory)
            except FileNotFoundError:
                pass
        return result


def write_smoke_record(root, destination, report):
    """Write report with its commit binding to destination (a path _evidence_dir accepts), replacing any earlier
    record there: a staged 0600 file renamed over it. Returns the record written."""
    result = {**report, **commit_binding(root, report["source_sha256"], report["observed_images"])}
    data = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode("utf-8")
    with _evidence_dir(root, destination) as directory:
        staged = ".smoke-" + secrets.token_hex(16)
        try:
            fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
            with os.fdopen(fd, "wb") as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
            os.replace(staged, Path(destination).name, src_dir_fd=directory, dst_dir_fd=directory)
        finally:
            try:
                os.unlink(staged, dir_fd=directory)
            except FileNotFoundError:
                pass
    return result


# The local smoke run's record: in the checkout, git-ignored, replaced on every run.
SMOKE_RECORD = ".local/smoke/smoke.json"


def smoke_policy():
    """The checkout's record policy for SMOKE_EVIDENCE and --rotate-evidence: smoke_evidence.py in the directory
    "program" beside this script, or None when the checkout has none."""
    path = Path(__file__).resolve().parent / "program" / "smoke_evidence.py"
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location("smoke_evidence_policy", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def persist_smoke_report(root, report, rotate=False, override=None):
    """Write the smoke run's record. Without SMOKE_EVIDENCE or --rotate-evidence it goes to SMOKE_RECORD in root and
    replaces the last one; with either, the checkout's record policy writes it, and a checkout without one refuses."""
    if not override and not rotate:
        destination = Path(root) / SMOKE_RECORD
        return destination, write_smoke_record(root, destination, report)
    policy = smoke_policy()
    if policy is None:
        raise ValueError("SMOKE_EVIDENCE and --rotate-evidence are not supported in this checkout")
    return policy.persist(root, report, rotate=rotate, override=override,
                          tracked=persist_smoke_evidence, write=write_smoke_record)


# The generated credentials of deploy/local/.env, in file order: adds the ClickHouse profile's
# password, then the Kafka profile's SASL password, then the demo stack's
# tenancy_app login, OIDC client secret, MinIO root password and HITL token key, then the seed
# of MinIO's static KMS key (derived_values: SSE-S3 for the product's AES256 writes), then
# the HMAC key the Tool Gateway's webhook executor signs its callbacks with and the mock tools
# server verifies them with (48 hex characters; both read the file content as the key, so it is 48
# bytes, above their 32-byte minimum). Every value is 24 bytes, 48 hex characters. An .env written
# before a later key existed holds exactly a prefix: the first two (before), three (before
#), four (before), eight (before) or nine (before).
ENV_KEYS = ("LOCAL_POSTGRES_PASSWORD", "LOCAL_VALKEY_PASSWORD", "LOCAL_CLICKHOUSE_PASSWORD", "LOCAL_KAFKA_PASSWORD",
            "LOCAL_TENANCY_APP_PASSWORD", "LOCAL_OIDC_CLIENT_SECRET", "LOCAL_MINIO_PASSWORD", "LOCAL_HITL_TOKEN_KEY",
            "LOCAL_MINIO_KMS_SEED", "LOCAL_DEMO_TOOLS_SIGNING_KEY")
LEGACY_PREFIXES = (2, 3, 4, 8, 9)
# Generated bytes per key (hex characters are twice this); the default is 24.
ENV_KEY_BYTES = {}
# the model endpoint registry key (32 bytes, 64 hex characters) left with the data plane.
# An .env from before the split holds it after the first nine keys, as the tenth of eleven lines (or
# the last of ten, before). add_missing_credentials drops exactly that line and keeps every
# other byte in order, so the Postgres and Valkey volumes keep their credentials; nothing else
# reads the name.
PRE_SPLIT_REGISTRY_LINE = rb"(?P<registry>LOCAL_MODEL_REGISTRY_KEY=[0-9a-f]{64}\n)"
PRE_SPLIT_REGISTRY_INDEX = 9
# Ten generated lines are 727 bytes (the pre-split eleven, 817); anything this long is not a generated .env.
ENV_MAX_BYTES = 1024
# The key files scripts/local/demokeys writes next to .env (ignored by ".env.*" in .gitignore and
# .dockerignore). The base group: the kill-snapshot signing key. The gateway group: the kill key's public half, which tool-gw verifies
# kill snapshots with, and the local issuer key pair (cmd/local-svid and, for the one resumed call
# of an approved approval, worker-temporal sign agent tokens with the private key; tool-gw and
# control-api read only the public key). The policy group: the policy signing key pair of
# the Policy Studio (worker-temporal alone signs a tenant's published policy version with the
# private key; control-api verifies a version's signature with the public key, and tool-gw mounts
# the same public key for the gateway that will enforce the versions). The marketplace group
#: the demo publisher's key pair. control-api verifies a marketplace listing's signature
# with the public half (CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE); the private half is the one key
# file no container mounts (HOST_ONLY_KEY_FILES): the demo seeder signs one listing statement on
# the host with `go run ./scripts/local/demokeys sign-listing`, which reads the file itself. A
# public file holds no secret, but it is generated once, kept private and checked like the others:
# a stray one would decide whose kill snapshots, agent tokens, policy versions or listings a
# service trusts. The verdict group is the verdict key, an Ed25519 seed that tool-gw signs every
# decision row with and control-api verifies them with (both mount it), and the verdict public
# keyring derived from it (its public key, active; both mount it too, and boot only when the seed is
# its active key). A checkout from before the split may still hold the attestation seed and
# keyring and the manifest seed: they are no key file here, and nothing reads, refuses or deletes
# them.
KEY_FILES = (".env.kill-signing.pem",
             ".env.kill-public.pem", ".env.local-issuer.pem", ".env.local-issuer-public.pem",
             ".env.policy-signing.pem", ".env.policy-signing-public.pem",
             ".env.marketplace-signing.pem", ".env.marketplace-verifier.pem",
             ".env.verdict-signing-seed", ".env.verdict-public-keyring.json")
GATEWAY_KEY_FILES = KEY_FILES[1:4]
POLICY_KEY_FILES = KEY_FILES[4:6]
MARKETPLACE_KEY_FILES = KEY_FILES[6:8]
VERDICT_KEY_FILES = KEY_FILES[8:10]
VERDICT_KEYRING_FILE = ".env.verdict-public-keyring.json"
# the opt-in verdict rotation overlay. LOCAL_VERDICT_ROTATION=1 adds
# deploy/local/docker-compose.verdict-rotation.yml as a second -f file, which swaps the two verdict
# secrets for these (a new signing seed and a two-key keyring: the new key active, the base verdict
# key retired with a not_after in the past). They are generated on first use by
# `demokeys verdict-rotation` and checked like the other key files.
ROTATION_KEY = "LOCAL_VERDICT_ROTATION"
ROTATION_OVERLAY = "deploy/local/docker-compose.verdict-rotation.yml"
ROTATION_SEED_FILE = ".env.verdict-rotation-seed"
ROTATION_KEYRING_FILE = ".env.verdict-rotation-keyring.json"
ROTATION_FILES = (ROTATION_SEED_FILE, ROTATION_KEYRING_FILE)
# the development licence `demokeys licence` writes (edition development, every enterprise feature, 365
# days) and its public key; control-api mounts both (PLATFORM_LICENCE_FILE, PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE).
# The signing key is never written. To renew, remove both and run init-env.
LICENCE_FILES = (".env.licence-public.pem", ".env.licence.json")
LICENCE_SCHEMA = "ent-harness.licence.v1"
# The key files that are no Compose secret: nothing in deploy/local/docker-compose.yml names them.
HOST_ONLY_KEY_FILES = (".env.marketplace-signing.pem",)
KEY_FILE_MAX_BYTES = 4096


def _pem_shape(label):
    """Exactly one PEM block with this label; group 1 is its base64 body. The two markers are put
    together here, so no line of this file holds a whole PEM header (the secret scanner reads one
    as the start of a key)."""
    return re.compile(b"-----BEGIN " + label + b"-----\n((?:[A-Za-z0-9+/=]{1,64}\n)+)-----END " + label + b"-----\n")


_EC_PRIVATE_PEM = _pem_shape(b"EC PRIVATE KEY")
_PUBLIC_PEM = _pem_shape(b"PUBLIC KEY")
KEY_FILE_SHAPES = {
    ".env.kill-signing.pem": _EC_PRIVATE_PEM,
    ".env.kill-public.pem": _PUBLIC_PEM,
    ".env.local-issuer.pem": _EC_PRIVATE_PEM,
    ".env.local-issuer-public.pem": _PUBLIC_PEM,
    ".env.policy-signing.pem": _EC_PRIVATE_PEM,
    ".env.policy-signing-public.pem": _PUBLIC_PEM,
    ".env.marketplace-signing.pem": _EC_PRIVATE_PEM,
    ".env.marketplace-verifier.pem": _PUBLIC_PEM,
    ".env.verdict-signing-seed": re.compile(rb"[0-9a-f]{64}"),
}
# Each public key file and the private key file it is the public half of.
KEY_FILE_PAIRS = ((".env.kill-public.pem", ".env.kill-signing.pem"), (".env.local-issuer-public.pem", ".env.local-issuer.pem"),
                  (".env.policy-signing-public.pem", ".env.policy-signing.pem"),
                  (".env.marketplace-verifier.pem", ".env.marketplace-signing.pem"))
# A P-256 key in PKIX form is this DER header and then the 65-byte uncompressed point.
_P256_PKIX_HEADER = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
# Computed from the generated .env into the Compose child environment only, never written to disk
# (the MinIO access key is an identifier, not a credential; the KMS key is a credential).
DERIVED_KEYS = ("LOCAL_CONTROL_API_DATABASE_URL", "LOCAL_MIGRATE_DATABASE_URL", "LOCAL_MINIO_ACCESS_KEY",
                "LOCAL_MINIO_KMS_SECRET_KEY")
MINIO_ACCESS_KEY = "local-minio"
# MinIO's single static KMS key (MINIO_KMS_SECRET_KEY_FILE holds "<name>:<base64 of 32 bytes>"); the 32
# bytes are SHA-256 over a domain label and the 24 generated bytes of LOCAL_MINIO_KMS_SEED.
MINIO_KMS_KEY_NAME = "agent-guard-local"
# the demo tenant's id. deploy/local/docker-compose.yml interpolates it into the paths of
# tool-gw's webhook secret tree (toolgw/webhook/<tenant>/<capability>/...), so the tree is keyed by
# the tenant the demo story seeds: the id is read from the story file, not written a second time.
DEMO_TENANT_KEY = "LOCAL_DEMO_TENANT_ID"
DEMO_STORY_FILE = DEMO_DIR + "/seed/story.json"
DEMO_TENANT = "acme"
DEMO_STORY_MAX_BYTES = 4 << 20
UUID_V7 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
# down, ps, exec and run never fail on an unreadable story file; they create no tool-gw container.
DEMO_TENANT_PLACEHOLDER = "00000000-0000-7000-8000-000000000000"
# The services `run` may start as a one-off container, and the profile that keeps `up` from
# starting each of them: local-svid mints one agent token and exits (cmd/local-svid --once
# --stdout); audit-archive archives a tenant's audit events as write-once segments in the
# object store and exits (cmd/audit-archive export --tenant <id> --principal <id>).
RUN_PROFILES = {"local-svid": "svid", "audit-archive": "archive"}
RUN_SERVICES = tuple(RUN_PROFILES)
# the services `rebuild` may rebuild and recreate alone (the built ones that `up` starts with the demo profile).
REBUILD_SERVICES = ("control-api", "ui", "console", "worker-temporal", "tool-gw",
                    "demo-tools", "demo-agent", "demo-agent-identity", "demo-agent-control-identity")
RUN_PROFILE = RUN_PROFILES["local-svid"]
# the demo agent (service demo-agent) and its identity sidecars (demo-agent-identity for the
# Tool Gateway's audience and, demo-agent-control-identity for control-api's) are in a
# profile of their own. `up` selects it, with the demo profile, only once the agent's ids are known:
# the agent id is minted by control-api when the demo story is seeded, so deploy/local/demo/up.sh
# resolves the ids after the seed, hands them to `set-agent-ids`, and runs `up` again. The ids are
# kept in a generated, gitignored file beside .env: four NAME=value lines in this order, the tenant,
# the agent, its version ids newest first (the agent starts its run on the first one the run-start
# route accepts) and the grantor of its delegation (whom it acts for). None of them is a secret; the
# agent's credentials are the two tokens its sidecars write. Compose gets them under the LOCAL_ names
# below; an inherited value never leaks in, and an action that starts no agent gets placeholders.
AGENT_PROFILE = "agent"
AGENT_IDS_FILE = "deploy/local/.env.demo-agent"
AGENT_ID_KEYS = ("DEMO_AGENT_TENANT_ID", "DEMO_AGENT_ID", "DEMO_AGENT_VERSION_IDS", "DEMO_AGENT_GRANTOR_ID")
AGENT_COMPOSE_KEYS = {"DEMO_AGENT_ID": "LOCAL_DEMO_AGENT_ID", "DEMO_AGENT_VERSION_IDS": "LOCAL_DEMO_AGENT_VERSION_IDS",
                      "DEMO_AGENT_GRANTOR_ID": "LOCAL_DEMO_AGENT_GRANTOR_ID"}
AGENT_MAX_VERSIONS = 8
AGENT_IDS_MAX_BYTES = 1024
AGENT_IDS_SHAPE = re.compile(
    "DEMO_AGENT_TENANT_ID=(" + UUID_V7.pattern + ")\nDEMO_AGENT_ID=(" + UUID_V7.pattern + ")\nDEMO_AGENT_VERSION_IDS=(" + UUID_V7.pattern
    + "(?:," + UUID_V7.pattern + "){0," + str(AGENT_MAX_VERSIONS - 1) + "})\nDEMO_AGENT_GRANTOR_ID=(" + UUID_V7.pattern + ")\n")
AGENT_SERVICES = ("demo-agent-identity", "demo-agent-control-identity", "demo-agent")
# The lifetime of the token the sidecar writes, in seconds (cmd/local-svid: 1..900; it rewrites the
# file at two thirds of it). DEMO_AGENT_TOKEN_TTL_SECONDS in the environment of `up` overrides the
# default, for showing a refresh during one run.
AGENT_TTL_SETTING = "DEMO_AGENT_TOKEN_TTL_SECONDS"
AGENT_TTL_KEY = "LOCAL_DEMO_AGENT_TOKEN_TTL_SECONDS"
AGENT_TTL_DEFAULT = 600
AGENT_TTL_MAX = 900
# the Agent runs page of the plain local demo can start the demo agent's scenarios. The UI
# server forwards a signed-in agent manager's request to the agent's unauthenticated control
# endpoint, so the switch is here and nowhere else: compose() gives the `ui` service the agent's
# origin (deploy/local/docker-compose.yml interpolates it as DEMO_AGENT_ORIGIN) only for `up` with
# the demo profile and DEMO_PUBLIC_URL at its default. Without the origin the UI's route answers 404
# and makes no request. Behind a public hostname the UI gets UI_AGENT_OFF_PUBLIC under the second
# name instead, which only makes the page say why the control is absent. An inherited value of
# either name never leaks in. The origin is the agent's Compose service name and container port:
# the agent answers that Host name (examples/attach-langgraph/demo_agent/server.py HOSTS).
UI_AGENT_ORIGIN_KEY = "LOCAL_UI_DEMO_AGENT_ORIGIN"
UI_AGENT_ORIGIN = "http://demo-agent:8445"
UI_AGENT_OFF_KEY = "LOCAL_UI_DEMO_AGENT_OFF"
UI_AGENT_OFF_PUBLIC = "public-hostname"
# demo-public-url: the browser-facing origins of the demo, for running it behind a public hostname
# (a Cloudflare tunnel; docs/operator/local-demo.md). Two optional settings, from
# the environment or else from the gitignored deploy/local/.env.demo (NAME=value lines, # comments):
# DEMO_PUBLIC_URL, the UI origin control-api builds its OIDC redirect_uri and post-login redirect
# from, and DEMO_OIDC_PUBLIC_URL, the OIDC mock's origin; the issuer is that origin plus /local (the
# mock's issuer id). Unset, both keep the values the stack always had. compose() passes them to
# Compose as the two derived names below, which the compose file interpolates with the same defaults;
# an inherited value of a derived name never leaks in. The seeder pins login principals under the
# same issuer (deploy/local/demo/seed/seed.py oidc_issuer reads it through public_urls).
PUBLIC_SETTINGS = {"DEMO_PUBLIC_URL": "http://localhost:3000", "DEMO_OIDC_PUBLIC_URL": "http://oidc.localhost:18090"}
PUBLIC_SETTINGS_FILE = "deploy/local/.env.demo"
OIDC_ISSUER_ID = "local"
PUBLIC_KEYS = ("LOCAL_PUBLIC_BASE_URL", "LOCAL_OIDC_ISSUER")
# An origin only: scheme, lower-case host, optional port; no path, query, user info or trailing slash
# (one trailing slash is dropped). http only for loopback names: control-api's session cookies are
# Secure and its synthetic public client refuses a plain-http public base outside loopback.
PUBLIC_ORIGIN = re.compile(r"(https?)://([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*)(?::([0-9]{1,5}))?")
LOOPBACK_HOSTS = ("localhost", "127.0.0.1")
PUBLIC_SETTINGS_MAX_BYTES = 4096


def read_public_settings(path):
    """NAME=value lines of the two public settings, blank lines and # comments; anything else is refused."""
    try:
        data = Path(path).read_bytes()
    except FileNotFoundError:
        return {}
    if len(data) > PUBLIC_SETTINGS_MAX_BYTES:
        raise ValueError(f"{PUBLIC_SETTINGS_FILE} is larger than {PUBLIC_SETTINGS_MAX_BYTES} bytes")
    settings = {}
    for number, line in enumerate(data.decode("utf-8").splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, sep, value = line.partition("=")
        name, value = name.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        if not sep or name not in PUBLIC_SETTINGS:
            raise ValueError(f"{PUBLIC_SETTINGS_FILE} line {number}: only " + " and ".join(PUBLIC_SETTINGS) + " may be set there")
        if name in settings:
            raise ValueError(f"{PUBLIC_SETTINGS_FILE} line {number}: {name} is set twice")
        settings[name] = value
    return settings


def public_origin(name, value):
    origin = value[:-1] if value.endswith("/") else value
    match = PUBLIC_ORIGIN.fullmatch(origin)
    if not match or (match[3] is not None and not 0 < int(match[3]) < 65536):
        raise ValueError(f"{name} must be an origin such as https://demo.example.com (scheme, lower-case host, optional port; no path): {value!r}")
    scheme, host = match[1], match[2]
    if scheme == "http" and host not in LOOPBACK_HOSTS and not host.endswith(".localhost"):
        raise ValueError(f"{name} must use https for a host other than localhost (the session cookies are Secure): {value!r}")
    return origin


def public_urls(root, environ=None):
    """The resolved settings: each from the environment when set and non-empty, else from
    deploy/local/.env.demo, else the default; plus where each came from and the two values control-api gets."""
    environ = os.environ if environ is None else environ
    stored = read_public_settings(Path(root) / PUBLIC_SETTINGS_FILE)
    resolved, sources = {}, {}
    for name, default in PUBLIC_SETTINGS.items():
        if environ.get(name, ""):
            value, sources[name] = environ[name], "environment"
        elif stored.get(name, ""):
            value, sources[name] = stored[name], PUBLIC_SETTINGS_FILE
        else:
            value, sources[name] = default, "default"
        resolved[name] = public_origin(name, value)
    resolved["CONTROL_API_PUBLIC_BASE_URL"] = resolved["DEMO_PUBLIC_URL"]
    resolved["CONTROL_API_OIDC_ISSUER"] = resolved["DEMO_OIDC_PUBLIC_URL"] + "/" + OIDC_ISSUER_ID
    return resolved, sources


MINIO_IMAGE = "ent-harness/minio-fixture:RELEASE.2025-09-07T16-13-09Z"
# The source-built MinIO OCI archive: AGPLv3, built on this machine by `build-minio` and never committed. Its directory
# is git-ignored, and its name ("generated") keeps it out of every Docker build context and source hash.
MINIO_DIR = "deploy/local/generated/minio"
MINIO_ARCHIVE = MINIO_DIR + "/oci-layout.tar"
MINIO_BUILD_RECORD = MINIO_DIR + "/build.json"
MINIO_LOCK = "deploy/fixtures/minio/source.lock"
MINIO_BUILDER = "scripts/build_minio_fixture.sh"
BUCKET_ENDPOINT = "http://127.0.0.1:19000"
BUCKET_NAME = "agent-guard-local"


def env_key_bytes(key):
    return ENV_KEY_BYTES.get(key, 24)


def env_pattern(keys):
    return b"".join(key.encode("ascii") + b"=([0-9a-f]{" + str(2 * env_key_bytes(key)).encode("ascii") + b"})\n" for key in keys)


def generated_line(key):
    return (key + "=" + secrets.token_hex(env_key_bytes(key)) + "\n").encode("ascii")


def read_env(path):
    """The bytes of a current-user-owned 0600 regular .env with one link, opened without following
    a symlink; (data, (st_dev, st_ino))."""
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise ValueError("local .env missing or unsafe") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise ValueError("local .env must be a current-user-owned 0600 regular file with one link")
        data = os.read(fd, ENV_MAX_BYTES)
        if len(data) >= ENV_MAX_BYTES or os.read(fd, 1):
            raise ValueError("local .env has invalid length")
        return data, (info.st_dev, info.st_ino)
    finally:
        os.close(fd)


def env_bytes(credentials):
    """The exact bytes load_env validated: env_pattern admits one form only."""
    return b"".join(key.encode("ascii") + b"=" + credentials[key].encode("ascii") + b"\n" for key in ENV_KEYS)


def load_env(path):
    data, identity = read_env(path)
    match = re.fullmatch(env_pattern(ENV_KEYS), data)
    if not match:
        raise ValueError("local .env requires exactly ten generated hex credentials (run init-env)")
    return {key: match[index].decode("ascii") for index, key in enumerate(ENV_KEYS, start=1)}, identity


def migrated_env(data):
    """The bytes an .env written by an older wrapper (exactly a prefix of ENV_KEYS: two, three, four,
    eight or nine keys) or from before the data-plane split (the first nine keys, the registry line,
    then the tenth key or nothing) becomes, or None for any other content. A prefix
    keeps its bytes and gains the missing generated credentials; a pre-split file loses the registry
    line, keeps every other byte in order and, without the tenth key, gains it."""
    present = next((count for count in LEGACY_PREFIXES if re.fullmatch(env_pattern(ENV_KEYS[:count]), data)), None)
    if present is not None:
        return data + b"".join(generated_line(key) for key in ENV_KEYS[present:])
    head = env_pattern(ENV_KEYS[:PRE_SPLIT_REGISTRY_INDEX]) + PRE_SPLIT_REGISTRY_LINE
    for tail in (ENV_KEYS[PRE_SPLIT_REGISTRY_INDEX:], ()):
        match = re.fullmatch(head + env_pattern(tail), data)
        if match:
            kept = data[:match.start("registry")] + data[match.end("registry"):]
            return kept + b"".join(generated_line(key) for key in ENV_KEYS[PRE_SPLIT_REGISTRY_INDEX + len(tail):])
    return None


def add_missing_credentials(path):
    """Rewrite a legacy-prefix or pre-split .env (migrated_env): the Postgres and Valkey volumes keep
    working. The new bytes go through an exclusively created 0600 temporary file in the same
    directory and os.replace; the temporary file is removed on every path that does not rename it.
    Any other content is left for load_env to refuse."""
    data, _ = read_env(path)
    migrated = migrated_env(data)
    if migrated is None:
        return
    descriptor, temporary = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix=".env.", suffix=".tmp")
    installed = False
    try:
        with os.fdopen(descriptor, "wb") as file:
            file.write(migrated)
        os.replace(temporary, path)
        installed = True
    finally:
        if not installed:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass


def init_env(path):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        add_missing_credentials(path)
    else:
        with os.fdopen(fd, "wb") as file:
            file.write(b"".join(generated_line(key) for key in ENV_KEYS))
    load_env(path)
    try:
        ensure_key_files(Path(path).parent)
        load_key_files(Path(path).parent)
        ensure_licence_files(Path(path).parent)
        load_licence_files(Path(path).parent)
    except FileNotFoundError as error:
        if error.filename != "go":
            raise
        raise ValueError("Go 1.27.5 is required: bash scripts/provision_toolchain.sh --only go, "
                         "then add $VERSION_CHECK_HOME/go/bin to PATH (README, Quickstart)") from None


def ensure_key_files(directory):
    """Run the Go helper (no host tool beyond Docker and Go) when any key file is absent. The helper writes a
    group of files (the base kill signing key, the gateway three, the policy two, the marketplace two, the verdict
    seed and keyring) only when the whole group is absent, each file exclusively as a 0600 file, and refuses,
    writing nothing, when a group is partly present: an existing key is never regenerated, a partial group is
    refused, a directory an older wrapper wrote keeps its files and gains each group it lacks (after the base key
    the gateway group, then the policy, the marketplace and the verdict group), and one whose verdict seed
    predates the keyring gains the keyring derived from it. Files under the names the data-plane split removed
    are never read, written or deleted."""
    directory = Path(directory)
    if all(os.path.lexists(directory / name) for name in KEY_FILES):
        return
    result = subprocess.run(["go", "run", "./scripts/local/demokeys", "--dir", str(directory.resolve())],
                            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=900)
    if result.returncode:
        # The helper prints no key bytes; its last line names the refused file.
        detail = (result.stderr.strip().splitlines() or ["no output"])[-1][:300]
        raise ValueError("demo key generation failed: " + detail)


def rotation_requested(env):
    """Whether LOCAL_VERDICT_ROTATION asks for the overlay: exactly "1" (anything else but unset or
    "0" is a mistake worth refusing)."""
    value = env.get(ROTATION_KEY)
    if value in (None, "", "0"):
        return False
    if value != "1":
        raise ValueError(ROTATION_KEY + " must be 1 (or unset)")
    return True


def ensure_rotation_files(directory):
    """Run `demokeys verdict-rotation` when the overlay's files are absent. The helper writes both
    exclusively (mode 0600) from the base verdict seed, never overwrites, and refuses when only one
    exists; the files are generated once and kept, so a restart keeps the same keys."""
    directory = Path(directory)
    if all(os.path.lexists(directory / name) for name in ROTATION_FILES):
        return
    result = subprocess.run(["go", "run", "./scripts/local/demokeys", "verdict-rotation", "--dir", str(directory.resolve())],
                            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=900)
    if result.returncode:
        detail = (result.stderr.strip().splitlines() or ["no output"])[-1][:300]
        raise ValueError("verdict rotation key generation failed: " + detail)


def ensure_licence_files(directory):
    """Run `demokeys licence` when both licence files are absent. The helper writes both exclusively
    (mode 0600) from a key it holds in memory only, and refuses when either exists; nothing is done when both are
    present, and a partial pair is refused here, naming the present file, before the helper runs."""
    directory = Path(directory)
    present = [name for name in LICENCE_FILES if os.path.lexists(directory / name)]
    if len(present) == len(LICENCE_FILES):
        return
    if present:
        raise ValueError("local licence file without its pair: " + present[0] + " (remove both " + ", ".join(LICENCE_FILES)
                         + " and run init-env)")
    result = subprocess.run(["go", "run", "./scripts/local/demokeys", "licence", "--dir", str(directory.resolve())],
                            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=900)
    if result.returncode:
        detail = (result.stderr.strip().splitlines() or ["no output"])[-1][:300]
        raise ValueError("development licence generation failed: " + detail)


def load_licence_files(directory):
    """The safety checks of load_key_files for the licence files, plus their shapes: one PKIX PUBLIC KEY PEM block,
    and one JSON object whose schema is ent-harness.licence.v1 (control-api verifies the signature). Returns
    nothing."""
    public = _read_key_file(directory, LICENCE_FILES[0])
    licence = _read_key_file(directory, LICENCE_FILES[1])
    hint = " (remove both " + ", ".join(LICENCE_FILES) + " and run init-env)"
    if _pem_shape(b"PUBLIC KEY").fullmatch(public) is None:
        raise ValueError("local licence file is malformed: " + LICENCE_FILES[0] + hint)
    try:
        document = json.loads(licence.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        document = None
    if not isinstance(document, dict) or document.get("schema") != LICENCE_SCHEMA:
        raise ValueError("local licence file is malformed: " + LICENCE_FILES[1] + hint)


def load_rotation_files(directory):
    """The safety checks of load_key_files for the rotation files, plus their shapes: a 64-hex seed
    and the canonical two-key keyring, whose retired key is the base verdict key. Returns nothing."""
    base = _read_key_file(directory, VERDICT_KEYRING_FILE)
    seed = _read_key_file(directory, ROTATION_SEED_FILE)
    ring = _read_key_file(directory, ROTATION_KEYRING_FILE)
    if re.fullmatch(rb"[0-9a-f]{64}", seed) is None:
        raise ValueError("local key file is malformed: " + ROTATION_SEED_FILE + " (remove both rotation files and run again)")
    if not _verdict_rotation_keyring_shape(ring, base):
        raise ValueError("local key file is malformed: " + ROTATION_KEYRING_FILE + " (remove both rotation files and run again)")


def _verdict_rotation_keyring_shape(data, base_data):
    """The two-key keyring demokeys verdict-rotation writes: the new key active, then the base verdict
    key (the one key of base_data) retired with an RFC 3339 UTC not_after in the past."""
    try:
        ring = json.loads(data.decode("ascii"))
        base = json.loads(base_data.decode("ascii"))["keys"][0]
    except (UnicodeDecodeError, ValueError, KeyError, IndexError, TypeError):
        return False
    if not isinstance(ring, dict) or list(ring) != ["keys"] or not isinstance(ring["keys"], list) or len(ring["keys"]) != 2:
        return False
    new, old = ring["keys"]
    if not isinstance(new, dict) or not isinstance(old, dict) or list(new) != ["key_id", "public_key", "status"] or \
            list(old) != ["key_id", "public_key", "status", "not_after"]:
        return False
    for key in (new, old):
        if not all(isinstance(key[name], str) for name in key):
            return False
        if re.fullmatch(r"ed25519:[0-9a-f]{32}", key["key_id"]) is None or re.fullmatch(r"[0-9a-f]{64}", key["public_key"]) is None:
            return False
    if new["status"] != "active" or old["status"] != "retired" or new["key_id"] == old["key_id"]:
        return False
    if (old["key_id"], old["public_key"]) != (base.get("key_id"), base.get("public_key")):
        return False
    if re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", old["not_after"]) is None:
        return False
    try:
        retired = datetime.datetime.strptime(old["not_after"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return False
    return retired <= datetime.datetime.now(datetime.timezone.utc) and json.dumps(ring, separators=(",", ":")).encode("ascii") == data


def key_recovery_hint(name):
    """The recovery for a fault in one key file: only the files of the group at fault. A gateway
    file (the second to fourth of KEY_FILES) is derived from or paired with the base key, so removing
    the three gateway files is enough, and the kill signing key of a seeded database is kept; a
    policy file (the two after those) is a pair of its own, so removing those
    two is enough (the policy versions a seeded database already holds were signed with the old key
    and then read signature_status unknown_key until a new version is published); a marketplace file
    (the two after those) is a pair of its own too (a listing a seeded database already approved
    stays approved: its signature was checked when it was approved, and a new listing is signed with
    the new key); the verdict seed and its keyring are a group of their own (decision rows already
    signed with the old key then verify as unknown_key), and the keyring alone is derived from the
    seed, so removing it is enough when only it is at fault; the base file needs every key file removed."""
    if name in GATEWAY_KEY_FILES:
        return "(remove the three gateway key files " + ", ".join(GATEWAY_KEY_FILES) + " and run init-env; keep the others)"
    if name in POLICY_KEY_FILES:
        return "(remove the two policy key files " + ", ".join(POLICY_KEY_FILES) + " and run init-env; keep the others)"
    if name in MARKETPLACE_KEY_FILES:
        return "(remove the two marketplace key files " + ", ".join(MARKETPLACE_KEY_FILES) + " and run init-env; keep the others)"
    if name == VERDICT_KEYRING_FILE:
        return "(remove the verdict keyring file " + VERDICT_KEYRING_FILE + " and run init-env: it is derived from the verdict seed; keep the others)"
    if name in VERDICT_KEY_FILES:
        return "(remove the two verdict key files " + ", ".join(VERDICT_KEY_FILES) + " and run init-env; keep the others)"
    return "(remove every key file and run init-env)"


# Compose ignores uid, gid and mode on a file-sourced secret, so on a Linux Docker host the 0600 files are
# unreadable by the services' uid 65532. These private files reach Compose as environment-sourced secrets
# (Compose mounts those 0444): compose() reads each through _read_key_file (the same 0600 checks) and passes
# the value in the child's environment only, never on a command line, and redacts it from any output.
KEY_SECRET_ENV = {".env.kill-signing.pem": "LOCAL_KILL_SIGNING_KEY"}


def key_secret_env(directory):
    return {name: _read_key_file(directory, file).decode("utf-8") for file, name in KEY_SECRET_ENV.items()}


def _read_key_file(directory, name):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(Path(directory) / name, flags)
    except OSError:
        raise ValueError("local key file missing or unsafe: " + name + " (run init-env)") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise ValueError("local key file must be a current-user-owned 0600 regular file with one link: " + name)
        data = os.read(fd, KEY_FILE_MAX_BYTES)
        if len(data) >= KEY_FILE_MAX_BYTES or os.read(fd, 1):
            raise ValueError("local key file has invalid length: " + name)
        return data
    finally:
        os.close(fd)


def load_key_files(directory):
    """The safety checks of load_env for the key files (regular, 0600, owner, one link, no symlink)
    plus their shapes: one EC PRIVATE KEY or PUBLIC KEY PEM block, 64 lowercase hex, and the
    canonical one-key verdict keyring; and each public key file is the public half of its private key file.
    Returns nothing: no key byte leaves this function."""
    contents = {}
    for name in KEY_FILES:
        data = contents[name] = _read_key_file(directory, name)
        if name in KEY_FILE_SHAPES:
            valid = KEY_FILE_SHAPES[name].fullmatch(data) is not None
        else:  # VERDICT_KEYRING_FILE, the one key file without a pattern
            valid = name == VERDICT_KEYRING_FILE and _verdict_keyring_shape(data)
        if not valid:
            raise ValueError("local key file is malformed: " + name + " " + key_recovery_hint(name))
    for public, private in KEY_FILE_PAIRS:
        if not _public_half(contents[public], contents[private]):
            raise ValueError("local key file is not the public half of " + private + ": " + public + " " + key_recovery_hint(public))


def _public_half(public_pem, private_pem):
    """Whether the PKIX P-256 public key PEM names the point the SEC1 private key PEM records as its
    own public key (the helper always writes it). A byte comparison only: nothing is computed from
    the private scalar, and no key byte leaves this function."""
    try:
        public = base64.b64decode(_PUBLIC_PEM.fullmatch(public_pem)[1], validate=False)
        private = base64.b64decode(_EC_PRIVATE_PEM.fullmatch(private_pem)[1], validate=False)
    except (TypeError, ValueError):
        return False
    point = public[len(_P256_PKIX_HEADER):]
    return (public.startswith(_P256_PKIX_HEADER) and len(point) == 65 and point[0] == 4 and
            private.endswith(b"\x03\x42\x00" + point))


def _verdict_keyring_shape(data):
    """The one-key verdict public keyring demokeys writes: exactly
    {"keys":[{"key_id":"ed25519:<32 hex>","public_key":"<64 hex>","status":"active"}]} (demokeys'
    read-back check confirms the key is the verdict seed's)."""
    try:
        ring = json.loads(data.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        return False
    if not isinstance(ring, dict) or list(ring) != ["keys"]:
        return False
    keys = ring["keys"]
    if not isinstance(keys, list) or len(keys) != 1 or not isinstance(keys[0], dict) or list(keys[0]) != ["key_id", "public_key", "status"]:
        return False
    key = keys[0]
    return (isinstance(key["key_id"], str) and re.fullmatch(r"ed25519:[0-9a-f]{32}", key["key_id"]) is not None and
            isinstance(key["public_key"], str) and re.fullmatch(r"[0-9a-f]{64}", key["public_key"]) is not None and
            key["status"] == "active" and json.dumps(ring, separators=(",", ":")).encode("ascii") == data)


def derived_values(credentials):
    """The values Compose needs that are computed from the generated .env, never stored."""
    return {
        "LOCAL_CONTROL_API_DATABASE_URL": "postgres://tenancy_app:" + credentials["LOCAL_TENANCY_APP_PASSWORD"] + "@postgres:5432/local_preview?sslmode=disable",
        "LOCAL_MIGRATE_DATABASE_URL": "postgres://postgres:" + credentials["LOCAL_POSTGRES_PASSWORD"] + "@postgres:5432/local_preview?sslmode=disable",
        "LOCAL_MINIO_ACCESS_KEY": MINIO_ACCESS_KEY,
        "LOCAL_MINIO_KMS_SECRET_KEY": minio_kms_secret_key(credentials["LOCAL_MINIO_KMS_SEED"]),
    }


def minio_kms_secret_key(seed_hex):
    """MinIO's static KMS key line for the 48-hex LOCAL_MINIO_KMS_SEED."""
    digest = hashlib.sha256(b"ent-harness/local-minio-kms/v1\x00" + bytes.fromhex(seed_hex)).digest()
    return MINIO_KMS_KEY_NAME + ":" + base64.b64encode(digest).decode("ascii")


def demo_tenant_id(root):
    """The id of the demo tenant (key "acme") in the demo story file, a UUIDv7."""
    try:
        data = (Path(root) / DEMO_STORY_FILE).read_bytes()
        if len(data) > DEMO_STORY_MAX_BYTES:
            raise ValueError("too large")
        tenants = [tenant for tenant in json.loads(data.decode("utf-8"))["tenants"] if tenant.get("key") == DEMO_TENANT]
        tenant_id = tenants[0]["id"] if len(tenants) == 1 else None
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        tenant_id = None
    if not isinstance(tenant_id, str) or UUID_V7.fullmatch(tenant_id) is None:
        raise ValueError(DEMO_STORY_FILE + " must name exactly one tenant with key " + DEMO_TENANT + " and a UUIDv7 id")
    return tenant_id


# the OIDC mock's login page. Compose mounts the generated page; init-env seeds it with the static page (the six
# Acme buttons) so that a bind source always exists (a missing one makes Docker create a directory), and
# deploy/local/demo/seed/seed.py login-page rewrites it with Noah's button once Northwind's id is known.
LOGIN_PAGE_STATIC = "deploy/local/oidc-mock/login.html"
LOGIN_PAGE = "deploy/local/oidc-mock/login.generated.html"


def ensure_login_page(root):
    """Copy the static login page to the generated page's path (mode 0644) when nothing is there; leave an existing
    regular file alone; refuse anything else at that path (a symlink, a directory), naming it."""
    root = Path(root)
    target = root / LOGIN_PAGE
    if os.path.lexists(target):
        info = os.lstat(target)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ValueError(LOGIN_PAGE + " must be a regular file (not a symlink or a directory): remove it and run init-env")
        return False
    data = (root / LOGIN_PAGE_STATIC).read_bytes()
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o644)
    except FileExistsError:
        raise ValueError(LOGIN_PAGE + " appeared while init-env ran: run init-env again") from None
    with os.fdopen(fd, "wb") as file:
        os.fchmod(file.fileno(), 0o644)
        file.write(data)
    return True


# SCIM's bearer token. The token (24 random bytes, 48 lowercase hex and a newline) lives
# in a 0600 host file only deploy/local/demo/toolcall.py reads; control-api gets a directory holding exactly one file,
# named by the token's sha256 hex (its bearer lookup), whose content is the demo tenant id. Neither is a secret uid 65532
# could read. Nothing here prints the token or the digest.
SCIM_TOKEN_FILE = ".env.scim-token"
SCIM_TOKENS_DIR = ".env.scim-tokens"
SCIM_FILES = (SCIM_TOKEN_FILE, SCIM_TOKENS_DIR)
SCIM_TOKEN_SHAPE = re.compile(rb"[0-9a-f]{48}\n")
SCIM_TOKENS_NAME = "deploy/local/" + SCIM_TOKENS_DIR


def ensure_scim_token(directory, tenant):
    """Create the SCIM token once (exclusively, 0600), check it as the key files are checked, and keep the token
    directory holding exactly the digest-named file with `tenant`. Refuses, naming the path, anything else."""
    directory = Path(directory)
    if not isinstance(tenant, str) or UUID_V7.fullmatch(tenant) is None:
        raise ValueError("the SCIM token directory needs the demo tenant's UUIDv7")
    try:
        fd = os.open(directory / SCIM_TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "wb") as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(secrets.token_hex(24).encode("ascii") + b"\n")
    token = _read_key_file(directory, SCIM_TOKEN_FILE)
    if SCIM_TOKEN_SHAPE.fullmatch(token) is None:
        raise ValueError("local key file is malformed: " + SCIM_TOKEN_FILE + " (remove it, and " + SCIM_TOKENS_NAME + ", and run init-env)")
    digest = hashlib.sha256(token[:-1]).hexdigest()
    folder = directory / SCIM_TOKENS_DIR
    try:
        os.mkdir(folder, 0o755)
        os.chmod(folder, 0o755)
    except FileExistsError:
        pass
    info = os.lstat(folder)
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o755 or info.st_uid != os.getuid():
        raise ValueError(SCIM_TOKENS_NAME + " must be a current-user-owned 0755 directory: remove it and run init-env")
    if [name for name in os.listdir(folder) if name != digest]:
        raise ValueError(SCIM_TOKENS_NAME + " holds a file other than the current token's: remove it and run init-env")
    holder = folder / digest
    want = (tenant + "\n").encode("ascii")
    try:
        fd = os.open(holder, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o644)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "wb") as file:
            os.fchmod(file.fileno(), 0o644)
            file.write(want)
    info = os.lstat(holder)
    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o644 or info.st_nlink != 1 or info.st_uid != os.getuid():
        raise ValueError(SCIM_TOKENS_NAME + ": the file named by the token must be a current-user-owned 0644 regular file: remove it and run init-env")
    with open(holder, "rb") as file:
        if file.read(len(want) + 1) != want:
            raise ValueError(SCIM_TOKENS_NAME + ": the file named by the token does not hold the demo tenant: remove it and run init-env")


def parse_agent_ids(data):
    """The four ids of AGENT_IDS_FILE's content (bytes), keyed by AGENT_ID_KEYS; anything else is refused."""
    try:
        match = AGENT_IDS_SHAPE.fullmatch(data.decode("ascii")) if len(data) <= AGENT_IDS_MAX_BYTES else None
    except UnicodeDecodeError:
        match = None
    if match is None or len(set(match[3].split(","))) != len(match[3].split(",")):
        raise ValueError("agent ids must be exactly the four lines " + ", ".join(AGENT_ID_KEYS) + " with UUIDv7 values (version ids distinct, comma-separated)")
    ids = dict(zip(AGENT_ID_KEYS, match.groups()))
    # The placeholder is a well-formed UUIDv7 that Compose receives for services it does not start; it is never a recorded id.
    if DEMO_TENANT_PLACEHOLDER in ",".join(ids.values()).split(","):
        raise ValueError("agent ids must not contain the all-zero placeholder id")
    return ids


def read_agent_ids(root):
    """The recorded ids of the demo agent, or None when none are recorded (the agent then does not
    start). The file must be a current-user-owned 0600 regular file with one link, and its tenant
    must be the demo tenant of the story file: ids recorded for another story are refused."""
    path = Path(root) / AGENT_IDS_FILE
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        raise ValueError(AGENT_IDS_FILE + " is unsafe: remove it and run " + DEMO_UP) from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise ValueError(AGENT_IDS_FILE + " must be a current-user-owned 0600 regular file with one link: remove it and run " + DEMO_UP)
        data = os.read(fd, AGENT_IDS_MAX_BYTES + 1)
    finally:
        os.close(fd)
    try:
        ids = parse_agent_ids(data)
    except ValueError as error:
        raise ValueError(AGENT_IDS_FILE + ": " + str(error) + "; remove it and run " + DEMO_UP) from None
    if ids["DEMO_AGENT_TENANT_ID"] != demo_tenant_id(root):
        raise ValueError(AGENT_IDS_FILE + " names another tenant than " + DEMO_STORY_FILE + ": remove it and run " + DEMO_UP)
    return ids


def write_agent_ids(root, data):
    """Record the demo agent's ids (set-agent-ids; data is the four lines, as bytes). The content is
    validated first; the file is replaced through an exclusively created 0600 temporary file in
    the same directory, and left alone when it already holds these bytes. Returns True when written."""
    ids = parse_agent_ids(data)
    if ids["DEMO_AGENT_TENANT_ID"] != demo_tenant_id(root):
        raise ValueError("the agent ids name another tenant than " + DEMO_STORY_FILE)
    path = Path(root) / AGENT_IDS_FILE
    try:
        if read_agent_ids(root) == ids:
            return False
    except ValueError:
        pass  # an unusable file is replaced below (os.replace never follows a symlink at the target)
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=".env.demo-agent.", suffix=".tmp")
    installed = False
    try:
        with os.fdopen(descriptor, "wb") as file:
            file.write(data)
        os.replace(temporary, path)
        installed = True
    finally:
        if not installed:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
    return True


def agent_token_ttl(environ):
    """LOCAL_DEMO_AGENT_TOKEN_TTL_SECONDS for Compose: DEMO_AGENT_TOKEN_TTL_SECONDS when set, else the default."""
    value = environ.get(AGENT_TTL_SETTING, "")
    if not value:
        return str(AGENT_TTL_DEFAULT)
    if re.fullmatch(r"[1-9][0-9]{0,2}", value) is None or int(value) > AGENT_TTL_MAX:
        raise ValueError(AGENT_TTL_SETTING + " must be a whole number of seconds from 1 to " + str(AGENT_TTL_MAX))
    return value


def redact(text, values):
    for value in sorted(values, key=len, reverse=True):
        text = text.replace(value, "[REDACTED]")
    return text


def compose(root, action, args=(), *, environ=None):
    root = Path(root).resolve(strict=True)
    credentials, identity = load_env(root / "deploy/local/.env")
    load_key_files(root / "deploy/local")
    # a freed inode can be handed to the replacement file at once (ext4), so the identity alone
    # proves nothing; the current bytes must also be the validated bytes.
    try:
        current, observed = read_env(root / "deploy/local/.env")
    except ValueError as error:
        raise ValueError("local .env changed after validation") from error
    if observed != identity or current != env_bytes(credentials):
        raise ValueError("local .env changed after validation")
    if action not in {"up", "down", "ps", "exec", "run", "rebuild"}:
        raise ValueError("unsupported local Compose action")
    if action in {"up", "down"} and args:
        raise ValueError("up/down options are fixed; volume removal is not implicit")
    if action == "rebuild" and (len(args) != 1 or args[0] not in REBUILD_SERVICES):
        # one service, from a fixed list, rebuilt and recreated alone (--no-deps); never a free-form argument.
        raise ValueError("rebuild takes exactly one of " + ", ".join(REBUILD_SERVICES))
    if action == "run" and (not args or args[0] not in RUN_SERVICES):
        # No option may precede the service, so `run` cannot start any other service or override
        # the fixed options below; what follows the service name is the tool's own arguments.
        raise ValueError("run starts only " + ", ".join(RUN_SERVICES) + ": run <service> [arguments of the tool]")
    starts = action in {"up", "rebuild"}  # both create containers: same environment, labels and ids
    env = dict(os.environ if environ is None else environ)
    rotation = rotation_requested(env)
    env.pop(ROTATION_KEY, None)
    if rotation:  # generated on the first start with the overlay, then checked like the other key files
        if starts:
            ensure_rotation_files(root / "deploy/local")
        if starts or any(os.path.lexists(root / "deploy/local" / name) for name in ROTATION_FILES):
            load_rotation_files(root / "deploy/local")
    label_keys = tuple("LOCAL_" + kind.upper() + "_SOURCE_SHA256" for kind in LABELS)
    for key in (*ENV_KEYS, *DERIVED_KEYS, *label_keys, DEMO_TENANT_KEY, *PUBLIC_KEYS, *AGENT_COMPOSE_KEYS.values(), AGENT_TTL_KEY,
                UI_AGENT_ORIGIN_KEY, UI_AGENT_OFF_KEY, "COMPOSE_PROJECT_NAME", "COMPOSE_FILE", *KEY_SECRET_ENV.values()):
        env.pop(key, None)
    # the demo agent starts only with the demo profile and recorded ids; Compose
    # interpolates its services whatever the profile, so every other action gets placeholders.
    agent = read_agent_ids(root) if starts and demo_profile(env) else None
    env[AGENT_TTL_KEY] = agent_token_ttl(env) if starts else str(AGENT_TTL_DEFAULT)
    env.update({name: (agent[key] if agent else DEMO_TENANT_PLACEHOLDER) for key, name in AGENT_COMPOSE_KEYS.items()})
    # An inherited list never decides whether the agent starts: drop its name first, then add it back below.
    profiles = [name for name in env.get("COMPOSE_PROFILES", "").split(",") if name and name != AGENT_PROFILE]
    if "COMPOSE_PROFILES" in env:
        env["COMPOSE_PROFILES"] = ",".join(profiles)
    if demo_profile(env):
        if agent or not starts:
            # `up` starts the agent only with its ids; down, ps and exec always see its containers.
            env["COMPOSE_PROFILES"] = ",".join([*profiles, AGENT_PROFILE])
    if starts:  # only up and rebuild create containers; down, ps and exec never fail on a bad setting
        urls, _ = public_urls(root, env)
        env["LOCAL_PUBLIC_BASE_URL"] = urls["CONTROL_API_PUBLIC_BASE_URL"]
        env["LOCAL_OIDC_ISSUER"] = urls["CONTROL_API_OIDC_ISSUER"]
        if demo_profile(env):
            # the page's control exists only on the plain local demo (see UI_AGENT_ORIGIN_KEY).
            if urls["DEMO_PUBLIC_URL"] == PUBLIC_SETTINGS["DEMO_PUBLIC_URL"]:
                env[UI_AGENT_ORIGIN_KEY] = UI_AGENT_ORIGIN
            else:
                env[UI_AGENT_OFF_KEY] = UI_AGENT_OFF_PUBLIC
        env[DEMO_TENANT_KEY] = demo_tenant_id(root)
    else:  # Compose interpolates every service whatever the action; none of these reads the tree
        env[DEMO_TENANT_KEY] = DEMO_TENANT_PLACEHOLDER
    env.update(credentials)
    derived = derived_values(credentials)
    env.update(derived)
    key_secrets = key_secret_env(root / "deploy/local")
    env.update(key_secrets)
    hashes = source_hashes(root) if starts else {kind: "0" * 64 for kind in LABELS}
    env.update({"LOCAL_" + kind.upper() + "_SOURCE_SHA256": hashes[kind] for kind in LABELS})
    base = ["docker-compose", "--project-name", project_name(root), "-f", str(root / "deploy/local/docker-compose.yml"),
            *(["-f", str(root / ROTATION_OVERLAY)] if rotation else []), "--env-file", os.devnull]
    command = base + {"up": ["up", "-d", "--build", "--wait"],
                      "rebuild": ["up", "-d", "--build", "--no-deps", "--wait", *args], "down": ["down"], "ps": ["ps", *args], "exec": ["exec", *args],
                      # One-off, removed on exit, nothing else started, no TTY (the token is read from a pipe).
                      "run": ["--profile", RUN_PROFILES[args[0]] if action == "run" else RUN_PROFILE, "run", "--rm", "--no-deps", "-T", *args]}[action]
    version = subprocess.run(["docker-compose", "version", "--short"], env=env, text=True, capture_output=True, check=True)
    if version.stdout.strip() != "5.5.1":
        raise ValueError("local stack requires pinned Docker Compose 5.5.1")
    secret_values = (derived["LOCAL_CONTROL_API_DATABASE_URL"], derived["LOCAL_MIGRATE_DATABASE_URL"],
                     derived["LOCAL_MINIO_KMS_SECRET_KEY"].split(":", 1)[1], *credentials.values(), *key_secrets.values())

    def launch(argv):
        result = subprocess.run(argv, env=env, cwd=root, text=True, capture_output=True)
        result.stdout = redact(result.stdout, secret_values)
        result.stderr = redact(result.stderr, secret_values)
        return result

    if action == "up" and demo_profile(env):
        # `up` never starts a RUN_SERVICES service (its profile is not selected), so it
        # would not build its image either. Build it here, with the same source label as the rest
        # of the stack, so `run` finds an image built from this checkout (verify_image_labels).
        built = launch(base + [*(part for name in RUN_SERVICES for part in ("--profile", RUN_PROFILES[name])), "build", *RUN_SERVICES])
        if built.returncode:
            return built
    return launch(command)


def demo_profile(environ=None):
    environ = os.environ if environ is None else environ
    return "demo" in environ.get("COMPOSE_PROFILES", "").split(",")


def verify_image_labels(root):
    expected = source_hashes(root)
    # Running services, then the exited one-shots (ps -a), then the demo worker when that profile runs.
    checks = [("control-api", "go", ["-q"]), ("ui", "ui", ["-q"]), ("console", "console", ["-q"]), ("migrate", "migrate", ["-a", "-q"]),
              ("temporal-bootstrap", "worker", ["-a", "-q"])]
    if demo_profile():
        # the Tool Gateway and the mock tools server run with the demo profile; local-svid
        # never runs with the stack, so its built image is checked (None: no container to ask for).
        checks += [("worker-temporal", "worker", ["-q"]), ("tool-gw", "toolgw", ["-q"]), ("demo-tools", "demotools", ["-q"]),
                   ("local-svid", "localsvid", None), ("audit-archive", "auditarchive", None)]
        if read_agent_ids(root) is not None:
            # with recorded ids `up` starts the demo agent and its two sidecars (the mint tool's image).
            checks += [("demo-agent-identity", "localsvid", ["-q"]), ("demo-agent-control-identity", "localsvid", ["-q"]),
                       ("demo-agent", "demoagent", ["-q"])]
    for service, source, ps_args in checks:
        label = LABELS[source]
        if ps_args is None:
            # Compose names the image it builds for a service <project>-<service>.
            inspect = ["docker", "inspect", "--type", "image", project_name(root) + "-" + service]
        else:
            container = compose(root, "ps", [*ps_args, service])
            if container.returncode or not container.stdout.strip():
                raise ValueError("owned image container unavailable: " + service)
            inspect = ["docker", "inspect", container.stdout.strip()]
        details = subprocess.run(inspect, text=True, capture_output=True)
        if details.returncode:
            raise ValueError("owned image metadata unavailable: " + service)
        try:
            labels = json.loads(details.stdout)[0]["Config"]["Labels"]
        except (ValueError, IndexError, KeyError, TypeError) as error:
            raise ValueError("owned image labels missing: " + service) from error
        if labels.get(label) != expected[source]:
            raise ValueError("running " + service + " image source hash differs from current build inputs")
    if source_hashes(root) != expected:
        raise ValueError("build inputs changed during source verification")
    return expected


def _locked_minio_archive(root):
    """The hard-linked MinIO fixture archive and source.lock, after checking the archive's SHA-256."""
    root = Path(root).resolve(strict=True)
    archive = root / MINIO_ARCHIVE
    if not archive.is_file() or archive.is_symlink():
        raise ValueError("MinIO fixture archive missing: " + MINIO_ARCHIVE + "; build it with python3 scripts/local_compose.py "
                         "build-minio (docs/beta/BETA.md, step 1)")
    lock = json.loads((root / MINIO_LOCK).read_text(encoding="utf-8"))
    digest = hashlib.sha256()
    with archive.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    if digest.hexdigest() != lock.get("oci_archive_sha256"):
        raise ValueError("MinIO OCI archive does not match " + MINIO_LOCK)
    return archive, lock


def _locked_minio_config(root, arch):
    """The OCI image config of the hard-linked MinIO fixture archive for linux/<arch>, after checking
    the archive bytes and that platform's manifest digest against source.lock."""
    archive, lock = _locked_minio_archive(root)
    entries = [entry for entry in lock.get("platforms", []) if isinstance(entry, dict) and entry.get("platform") == "linux/" + arch]
    if len(entries) != 1 or re.fullmatch(r"[0-9a-f]{64}", str(entries[0].get("oci_manifest_sha256"))) is None:
        raise ValueError("source.lock has no single manifest for linux/" + arch)
    manifest_sha = entries[0]["oci_manifest_sha256"]
    with tarfile.open(archive, "r:") as layout:
        index = json.load(layout.extractfile("index.json"))
        listed = [d for d in index.get("manifests", []) if d.get("platform", {}).get("architecture") == arch]
        if len(listed) != 1 or listed[0].get("digest") != "sha256:" + manifest_sha:
            raise ValueError("MinIO OCI index manifest differs from " + MINIO_LOCK)
        manifest_bytes = layout.extractfile("blobs/sha256/" + manifest_sha).read()
        if hashlib.sha256(manifest_bytes).hexdigest() != manifest_sha:
            raise ValueError("MinIO OCI manifest blob differs from its digest")
        config_sha = json.loads(manifest_bytes)["config"]["digest"].removeprefix("sha256:")
        config_bytes = layout.extractfile("blobs/sha256/" + config_sha).read()
        if hashlib.sha256(config_bytes).hexdigest() != config_sha:
            raise ValueError("MinIO OCI config blob differs from its digest")
    return archive, manifest_sha, json.loads(config_bytes)


def minio_fixture_diff_ids(root, arch):
    """The layer diff IDs the loaded fixture image must have (docker image inspect .RootFS.Layers);
    the smoke binds the running MinIO to source.lock with them."""
    return list(_locked_minio_config(root, arch)[2]["rootfs"]["diff_ids"])


def load_minio(root):
    """Load the source-built MinIO fixture image under its Compose tag from the hard-linked OCI archive
    after checking it against source.lock (the procedure of scripts/dr/object_store_replicate.sh)."""
    root = Path(root).resolve(strict=True)
    _locked_minio_archive(root)  # refuses a missing or unlocked archive before asking Docker anything
    arch = subprocess.run(["docker", "version", "-f", "{{.Server.Arch}}"], capture_output=True, text=True, timeout=60, check=True).stdout.strip()
    archive, manifest_sha, _ = _locked_minio_config(root, arch)
    spec = importlib.util.spec_from_file_location("verify_minio_fixture", root / "scripts/fixtures/verify_minio_fixture.py")
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    fixture.docker_image(str(archive), arch, manifest_sha, MINIO_IMAGE)
    return MINIO_IMAGE


def minio_build_argv(root):
    """The unchanged builder's argv for this machine's archive: source, tag and platforms are source.lock's. The builder
    writes the archive next to its --evidence record."""
    lock = json.loads((Path(root) / MINIO_LOCK).read_text(encoding="utf-8"))
    platforms = ",".join(entry["platform"] for entry in lock["platforms"])
    return ["bash", MINIO_BUILDER, "--source", lock["source_origin"], "--tag", lock["tag"], "--platforms", platforms,
            "--lock", MINIO_LOCK, "--evidence", MINIO_BUILD_RECORD]


def build_minio(root, run=subprocess.run):
    """Build MINIO_ARCHIVE with the unchanged builder (it needs the network, the provisioned Go and several minutes).
    Success is the builder's exit 0, after which the archive must match source.lock; any failure is the builder's
    exit code."""
    root = Path(root).resolve(strict=True)
    (root / MINIO_DIR).mkdir(mode=0o700, parents=True, exist_ok=True)
    result = run(minio_build_argv(root), cwd=root, stderr=subprocess.PIPE, text=True)
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr)
    if result.returncode != 0:
        return result.returncode
    _locked_minio_archive(root)  # the archive must match source.lock, whatever the builder said
    return 0


def ensure_bucket(root):
    """Create the demo bucket on the host-published MinIO with scripts/local/ensurebucket; the secret
    goes to the helper's environment only, never argv, and is redacted from its output."""
    root = Path(root).resolve(strict=True)
    credentials, _ = load_env(root / "deploy/local/.env")
    env = {key: value for key, value in os.environ.items() if not key.startswith("ENSURE_BUCKET_")}
    env.update(ENSURE_BUCKET_ENDPOINT=BUCKET_ENDPOINT, ENSURE_BUCKET_NAME=BUCKET_NAME,
               ENSURE_BUCKET_ACCESS_KEY=MINIO_ACCESS_KEY, ENSURE_BUCKET_SECRET_KEY=credentials["LOCAL_MINIO_PASSWORD"])
    result = subprocess.run(["go", "run", "./scripts/local/ensurebucket"], cwd=root, env=env, capture_output=True, text=True, timeout=900)
    result.stdout = redact(result.stdout, credentials.values())
    result.stderr = redact(result.stderr, credentials.values())
    return result


def stack_images(root, profiles=("demo",)):
    """The images `up` needs that it does not build: each service of deploy/local/docker-compose.yml with an `image:`
    and either no profile or one of PROFILES, in file order, without repeats."""
    images, name, listed, seen = [], None, None, set()
    started = False
    for line in (Path(root) / "deploy/local/docker-compose.yml").read_text(encoding="utf-8").splitlines():
        if re.match(r"^services:\s*$", line):
            started = True
        elif started and re.match(r"^[A-Za-z]", line):
            break
        elif started and (match := re.match(r"^  ([a-z0-9][a-z0-9-]*):\s*$", line)):
            name, listed = match.group(1), None
        elif started and name and (match := re.match(r"^    profiles:\s*\[(.*)\]\s*$", line)):
            listed = [part.strip() for part in match.group(1).split(",") if part.strip()]
        elif started and name and (match := re.match(r"^    image:\s*(\S+)\s*$", line)):
            if match.group(1) not in seen and (listed is None or set(listed) & set(profiles)):
                seen.add(match.group(1))
                images.append(match.group(1))
    return images


def ensure_images(root, profiles=("demo",), attempts=3, pause=2.0, sleep=None):
    """Make every image `up` needs present before `up` runs, so a fresh --clean start does not fail once on an image
    the daemon had not yet made visible. The MinIO fixture is loaded again from its locked archive when absent (the daemon
    can take a moment to show a loaded image); a registry image is pulled when absent. Each is retried, then refused by name."""
    import time
    sleep = sleep or time.sleep
    missing = []
    for image in stack_images(root, profiles):
        for attempt in range(attempts):
            try:
                if subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image], capture_output=True, text=True, timeout=60).returncode == 0:
                    break
            except subprocess.TimeoutExpired:
                pass  # counted as a miss: retried, then refused by name below
            if image == MINIO_IMAGE:
                load_minio(root)
            else:
                subprocess.run(["docker", "pull", "--quiet", image], capture_output=True, text=True, timeout=900)
            sleep(pause)
        else:
            missing.append(image)
    if missing:
        raise ValueError("image missing after " + str(attempts) + " attempts: " + ", ".join(missing))
    return None


def main(argv):
    root = Path(__file__).resolve().parents[1]
    if not argv:
        raise ValueError("usage: local_compose.py init-env|check-env|public-urls|project-name|source-hashes|verify-images|load-minio|build-minio|ensure-images|ensure-bucket|set-agent-ids|agent-ids|up|down|ps|exec|run|rebuild")
    action, *args = argv
    if action == "init-env" and not args:
        init_env(root / "deploy/local/.env")
        ensure_login_page(root)
        ensure_scim_token(root / "deploy/local", demo_tenant_id(root))
    elif action == "check-env" and not args:
        load_env(root / "deploy/local/.env")
        load_key_files(root / "deploy/local")
    elif action == "ensure-images" and not args:
        ensure_images(root)
    elif action == "load-minio" and not args:
        print("loaded " + load_minio(root))
    elif action == "build-minio" and args == ["--plan"]:
        print(" ".join(shlex.quote(part) for part in minio_build_argv(root)))
        print("archive " + MINIO_ARCHIVE)
    elif action == "build-minio" and not args:
        code = build_minio(root)
        if code == 0:
            print("built " + MINIO_ARCHIVE)
        return code
    elif action == "ensure-bucket" and not args:
        result = ensure_bucket(root)
        if result.stdout:
            print(result.stdout, end="")
        if result.stderr:
            print(result.stderr[-4096:], end="", file=sys.stderr)
        return result.returncode
    elif action == "public-urls" and not args:
        urls, sources = public_urls(root)
        for name, value in urls.items():
            print(f"{name}={value}" + (f" ({sources[name]})" if name in sources else ""))
    elif action == "project-name" and not args:
        print(project_name(root))
    elif action == "set-agent-ids" and not args:
        # the four NAME=value lines on standard input (deploy/local/demo/toolcall.py agent-ids).
        changed = write_agent_ids(root, sys.stdin.buffer.read(AGENT_IDS_MAX_BYTES + 1))
        print(AGENT_IDS_FILE + (" written" if changed else " unchanged"))
    elif action == "agent-ids" and not args:
        ids = read_agent_ids(root)
        if ids is None:
            print("no agent ids recorded (" + AGENT_IDS_FILE + " is absent): the demo agent does not start", file=sys.stderr)
            return 1
        for name in AGENT_ID_KEYS:
            print(name + "=" + ids[name])
    elif action == "source-hashes" and not args:
        print(json.dumps(source_hashes(root), sort_keys=True))
    elif action == "verify-images" and not args:
        verify_image_labels(root)
    elif action in {"up", "down", "ps", "exec", "run", "rebuild"}:
        result = compose(root, action, args)
        if result.stdout:
            print(result.stdout, end="")
        if result.stderr:
            print(result.stderr[-4096:], end="", file=sys.stderr)
        return result.returncode
    else:
        raise ValueError("unsupported local Compose action or arguments")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print("local stack: " + str(error), file=sys.stderr)
        raise SystemExit(1)
