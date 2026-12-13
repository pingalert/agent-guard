#!/usr/bin/env python3
"""Internal-only MinIO source, OCI and signed S3 fixture evidence verifier."""

import argparse
import datetime
import gzip
import hashlib
import hmac
import http.client
import io
import json
import os
from pathlib import Path
import platform as host_platform
import re
import secrets
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request


ORIGIN = "https://github.com/minio/minio.git"
TAG = "RELEASE.2025-09-07T16-13-09Z"
TAG_OBJECT = "01ce918d8279a20e4706b96a64396146894adee4"
COMMIT = "07c3a429bfed433e49018cb0f78a52145d4bedeb"
API = "https://api.github.com/repos/minio/minio/git/tags/" + TAG_OBJECT
PLATFORMS = ("linux/amd64", "linux/arm64")
TASK = "P0-M01-S00-T03"
GO_VERSION = "1.27.5"
RUN_LABEL = "ent-harness.minio-fixture.run"
EPOCH = "1757268130"  # Upstream annotated tagger timestamp, not wall-clock time.
PAYLOAD = b"ent-harness internal fixture byte comparison\x00\xff\n"
FLAGS = {"GOTOOLCHAIN": "local", "GOPROXY": "https://proxy.golang.org",
         "GOSUMDB": "sum.golang.org", "CGO_ENABLED": "0", "SOURCE_DATE_EPOCH": EPOCH}
SOURCE_FILES = tuple(sorted((
    "scripts/build_minio_fixture.sh", "scripts/test_minio_fixture.sh",
    "scripts/fixtures/verify_minio_fixture.py", "ci/minio-fixture/fixture_test.go",
    "deploy/fixtures/minio/Dockerfile", "deploy/fixtures/minio/source.lock",
    ".github/workflows/ci.yml", "Makefile",
)))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def command(*args, cwd=None, env=None):
    result = subprocess.run(args, cwd=cwd, env=env, check=True, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, timeout=900)
    return result.stdout.strip()


def git_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_CONFIG_") and k not in ("GIT_PROXY_COMMAND", "GIT_SSH_COMMAND")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null")
    return env


def git(*args, cwd=None):
    return command("git", "-c", "protocol.file.allow=never", "-c", "http.followRedirects=false",
                   *args, cwd=cwd, env=git_env())


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        raise ValueError("HTTP redirect prohibited: " + newurl)


def official_identity():
    # An isolated cwd excludes the caller repository's local URL rewrite config.
    with tempfile.TemporaryDirectory(prefix="minio-remote-") as temp:
        output = git("ls-remote", ORIGIN, "refs/tags/" + TAG, "refs/tags/" + TAG + "^{}", cwd=temp)
    pairs = [line.split("\t") for line in output.splitlines()]
    if len(pairs) != 2 or any(len(pair) != 2 for pair in pairs):
        raise ValueError("tag object and peeled commit refs required")
    refs = dict((ref, digest) for digest, ref in pairs)
    tag_response = urllib.request.build_opener(NoRedirect()).open(
        urllib.request.Request(API, headers={"Accept": "application/vnd.github+json", "User-Agent": "ent-harness-internal-fixture"}), timeout=30).read()
    api = json.loads(tag_response)
    record = {"source_origin": ORIGIN, "tag": TAG, "tag_object": TAG_OBJECT,
              "source_commit": COMMIT, "remote_refs": {
                  "tag": refs.get("refs/tags/" + TAG),
                  "peeled": refs.get("refs/tags/" + TAG + "^{}")}, "tag_api": api}
    check_identity(record)
    return record


def check_identity(record):
    for key, expected, label in (("source_origin", ORIGIN, "origin"), ("tag", TAG, "tag"),
                                 ("tag_object", TAG_OBJECT, "tag object"), ("source_commit", COMMIT, "commit")):
        if record.get(key) != expected:
            raise ValueError(label + " mismatch")
    refs = record.get("remote_refs", {})
    if refs.get("tag") != TAG_OBJECT:
        raise ValueError("tag object remote mismatch")
    if refs.get("peeled") != COMMIT:
        raise ValueError("commit remote mismatch")
    api = record.get("tag_api", {})
    if api.get("sha") != TAG_OBJECT or api.get("tag") != TAG or api.get("object", {}).get("sha") != COMMIT or api.get("object", {}).get("type") != "commit":
        raise ValueError("GitHub tag object/commit mismatch")
    if api.get("verification", {}).get("verified") is not True:
        raise ValueError("GitHub verified flag is not true")


def check_checkout(path, expected):
    if git("rev-parse", "HEAD", cwd=path) != expected:
        raise ValueError("checkout commit mismatch")
    if git("status", "--porcelain", "--untracked-files=all", cwd=path):
        raise ValueError("dirty checkout")


def check_origin(path):
    if git("remote", "get-url", "origin", cwd=path) != ORIGIN:
        raise ValueError("origin URL rewritten")


def check_build_environment(flags):
    for name, expected in FLAGS.items():
        if flags.get(name) != expected:
            raise ValueError(name + " must be " + expected)


def check_module_hashes(before, after):
    for name in ("go.mod", "go.sum"):
        if not before.get(name) or before.get(name) != after.get(name):
            raise ValueError(name + " changed or missing")


def platform_map(entries):
    if not isinstance(entries, list) or len(entries) != 2 or {entry.get("platform") for entry in entries if isinstance(entry, dict)} != set(PLATFORMS):
        raise ValueError("platforms must contain exactly linux/amd64 and linux/arm64")
    return {entry["platform"]: entry for entry in entries}


def check_smoke_result(result):
    for key in ("health_live", "signed_bucket_create", "signed_put", "signed_get", "byte_match"):
        if result.get(key) is not True:
            raise ValueError(key + " must be true")
    if result.get("payload_sha256") != sha(PAYLOAD) or result.get("download_sha256") != sha(PAYLOAD):
        raise ValueError("S3 payload SHA-256 mismatch")
    platform = result.get("platform")
    if platform not in PLATFORMS or result.get("runtime_architecture") != platform.split("/")[1]:
        raise ValueError("runtime architecture must match tested OCI platform")


def check_qa(smoke):
    if smoke.get("accepted_by_role") != "qa-agent" or smoke.get("acceptance_decision") != "accepted":
        raise ValueError("qa-agent acceptance required")


def module_hashes(src):
    return {name: sha((Path(src) / name).read_bytes()) for name in ("go.mod", "go.sum")}


def go_archive_name(host_key):
    return "go1.27.5." + host_key + ".tar.gz"


def verified_go():
    home = os.environ.get("VERSION_CHECK_HOME")
    if not home:
        raise ValueError("VERSION_CHECK_HOME must name T01 checksum-verified provisioning")
    go = Path(home) / "go/bin/go"
    host_arch = host_platform.machine().replace("aarch64", "arm64").replace("x86_64", "amd64")
    host_os = "darwin" if sys.platform == "darwin" else "linux"
    if not go.is_file() or command(str(go), "version", env=dict(os.environ, GOTOOLCHAIN="local")) != "go version go1.27.5 " + host_os + "/" + host_arch:
        raise ValueError("pinned Go 1.27.5 binary missing or wrong platform")
    host_key = host_os + "-" + host_arch
    checksum_lines = (Path(__file__).resolve().parents[2] / "ci/checksums.lock").read_text().splitlines()
    matches = [line.split()[3] for line in checksum_lines if line.startswith("Go 1.27.5 " + host_key + " ")]
    archive = Path(os.environ.get("VERSION_CHECK_ASSETS", str(Path(home) / "assets"))) / go_archive_name(host_key)
    if len(matches) != 1 or not archive.is_file() or sha(archive.read_bytes()) != matches[0]:
        raise ValueError("T01 Go archive publisher checksum not verified")
    return go


def normalize_go_build_info(output, platform, expected_go_version=GO_VERSION):
    lines = output.splitlines()
    if not lines or ": " not in lines[0]:
        raise ValueError("Go build info header missing")
    version = lines[0].rsplit(": ", 1)[1]
    if version != "go" + expected_go_version:
        raise ValueError("Go build info compiler version mismatch")
    main_path, main_module, settings = None, None, {}
    for line in lines[1:]:
        fields = line.split("\t")
        if len(fields) < 3 or fields[0] != "":
            raise ValueError("Go build info line malformed")
        if fields[1] == "path":
            if main_path is not None or len(fields) != 3:
                raise ValueError("Go build info main path duplicated or malformed")
            main_path = fields[2]
        elif fields[1] == "mod":
            if main_module is not None or len(fields) not in (4, 5) or not fields[3]:
                raise ValueError("Go build info main module duplicated or malformed")
            main_module = {"path": fields[2], "version": fields[3]}
            if len(fields) == 5 and fields[4]:
                main_module["sum"] = fields[4]
        elif fields[1] == "build":
            if len(fields) != 3 or "=" not in fields[2]:
                raise ValueError("Go build info setting malformed")
            key, value = fields[2].split("=", 1)
            if key in settings:
                raise ValueError("Go build info setting duplicated: " + key)
            settings[key] = value
    if main_path != "github.com/minio/minio" or not main_module or main_module["path"] != main_path:
        raise ValueError("Go build info main module mismatch")
    expected = {"GOOS": "linux", "GOARCH": platform.split("/")[1], "CGO_ENABLED": "0", "-trimpath": "true"}
    if platform not in PLATFORMS or any(settings.get(key) != value for key, value in expected.items()):
        raise ValueError("Go build info architecture or settings mismatch")
    if "vcs.revision" in settings and settings["vcs.revision"] != COMMIT:
        raise ValueError("Go build info VCS revision mismatch")
    if "vcs.modified" in settings and settings["vcs.modified"] != "false":
        raise ValueError("Go build info VCS dirty")
    return {"go_version": version, "main_path": main_path, "main_module": main_module,
            "build_settings": settings}


def inspect_go_binary(go, binary, platform, expected_go_version):
    with tempfile.NamedTemporaryFile(prefix="minio-build-info-") as extracted:
        extracted.write(binary)
        extracted.flush()
        result = command(str(go), "version", "-m", extracted.name,
                         env=dict(os.environ, GOTOOLCHAIN="local"))
    return normalize_go_build_info(result, platform, expected_go_version)


def check_go_build_info(reported, actual):
    if not isinstance(reported, dict) or set(reported) != set(PLATFORMS) or reported != actual:
        raise ValueError("Go build info differs from retained binary")


def tar_bytes(files, epoch):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for name, data, mode in files:
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), mode, epoch
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            archive.addfile(info, io.BytesIO(data))
    return output.getvalue()


def blob(blobs, content):
    digest = sha(content)
    blobs[digest] = content
    return {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": "sha256:" + digest, "size": len(content)}


def descriptor(blobs, value, media):
    content = canonical(value)
    result = blob(blobs, content)
    result["mediaType"] = media
    return result


def package(binaries, license_bytes, epoch):
    blobs, manifests, platforms = {}, [], []
    notice = ("INTERNAL LOCAL/CI FIXTURE ONLY; NOT PRODUCTION MINIO SUPPORT.\n"
              "Source: " + ORIGIN + "\nTag: " + TAG + "\nCommit: " + COMMIT + "\n"
              "Build: scripts/build_minio_fixture.sh with checksum-verified Go 1.27.5.\n"
              "Upstream is archived AGPLv3; legal review required before external distribution.\n").encode()
    for name in PLATFORMS:
        arch = name.split("/")[1]
        binary = binaries[name]
        layer_raw = tar_bytes([("minio", binary, 0o755), ("LICENSE", license_bytes, 0o644),
                               ("SOURCE-NOTICE", notice, 0o644)], epoch)
        gz = io.BytesIO()
        with gzip.GzipFile(fileobj=gz, mode="wb", filename="", mtime=epoch, compresslevel=9) as stream:
            stream.write(layer_raw)
        layer = blob(blobs, gz.getvalue())
        config = descriptor(blobs, {"architecture": arch, "os": "linux", "created": datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).isoformat(),
                                    "config": {"Entrypoint": ["/minio"], "ExposedPorts": {"9000/tcp": {}}},
                                    "rootfs": {"type": "layers", "diff_ids": ["sha256:" + sha(layer_raw)]}},
                            "application/vnd.oci.image.config.v1+json")
        manifest = descriptor(blobs, {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                                      "config": config, "layers": [layer]}, "application/vnd.oci.image.manifest.v1+json")
        manifest["platform"] = {"os": "linux", "architecture": arch}
        manifests.append(manifest)
        platforms.append({"platform": name, "binary_sha256": sha(binary),
                          "oci_manifest_sha256": manifest["digest"].split(":")[1]})
    index = canonical({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": manifests})
    items = [("oci-layout", canonical({"imageLayoutVersion": "1.0.0"}), 0o644),
             ("index.json", index, 0o644)]
    items.extend(("blobs/sha256/" + digest, value, 0o644) for digest, value in sorted(blobs.items()))
    archive = tar_bytes(items, epoch)
    return archive, sha(index), platforms, sorted(blobs)


def check_layer_members(layer):
    members = layer.getmembers()
    expected = {"minio", "LICENSE", "SOURCE-NOTICE"}
    if len(members) != len(expected) or {member.name for member in members} != expected or any(not member.isfile() for member in members):
        raise ValueError("unsafe OCI layer member (duplicate, traversal or non-file)")
    return members


def verify_oci(archive_path, lock, go=None):
    path = Path(archive_path)
    if not path.is_file():
        raise ValueError("OCI archive missing")
    with tarfile.open(path, "r:") as archive:
        listing = archive.getmembers()
        if len({member.name for member in listing}) != len(listing):
            raise ValueError("duplicate OCI tar member")
        members = {member.name: member for member in listing}
        if any(not member.isfile() or member.issym() or member.islnk() for member in members.values()):
            raise ValueError("OCI archive contains non-file member")
        def read(name):
            if name not in members:
                raise ValueError("OCI missing " + name)
            return archive.extractfile(members[name]).read()
        if json.loads(read("oci-layout")) != {"imageLayoutVersion": "1.0.0"}:
            raise ValueError("OCI layout invalid")
        index_bytes = read("index.json")
        if sha(index_bytes) != lock["oci_index_sha256"]:
            raise ValueError("OCI index hash changed")
        index = json.loads(index_bytes)
        if index.get("schemaVersion") != 2:
            raise ValueError("OCI index schema invalid")
        entries = platform_map(lock["platforms"])
        manifests = index.get("manifests")
        if not isinstance(manifests, list) or len(manifests) != 2:
            raise ValueError("OCI missing platform manifest")
        seen, go_info = set(), {}
        referenced = {"oci-layout", "index.json"}
        def get_blob(descriptor, media):
            digest = descriptor.get("digest", "")
            if descriptor.get("mediaType") != media or not digest.startswith("sha256:") or len(digest) != 71:
                raise ValueError("OCI descriptor invalid")
            filename = "blobs/sha256/" + digest[7:]
            content = read(filename)
            referenced.add(filename)
            if len(content) != descriptor.get("size") or sha(content) != digest[7:]:
                raise ValueError("OCI blob hash changed: " + filename)
            return content
        for desc in manifests:
            name = desc.get("platform", {}).get("os", "") + "/" + desc.get("platform", {}).get("architecture", "")
            if name not in entries or name in seen or desc.get("digest") != "sha256:" + entries[name]["oci_manifest_sha256"]:
                raise ValueError("OCI manifest/platform hash changed")
            seen.add(name)
            manifest = json.loads(get_blob(desc, "application/vnd.oci.image.manifest.v1+json"))
            config = json.loads(get_blob(manifest["config"], "application/vnd.oci.image.config.v1+json"))
            if config.get("os") != "linux" or config.get("architecture") != name.split("/")[1] or config.get("config", {}).get("Entrypoint") != ["/minio"]:
                raise ValueError("OCI config platform or entrypoint changed")
            if len(manifest.get("layers", [])) != 1:
                raise ValueError("OCI layers invalid")
            layer = gzip.decompress(get_blob(manifest["layers"][0], "application/vnd.oci.image.layer.v1.tar+gzip"))
            if config["rootfs"]["diff_ids"] != ["sha256:" + sha(layer)]:
                raise ValueError("OCI layer diff_id changed")
            with tarfile.open(fileobj=io.BytesIO(layer)) as fs:
                check_layer_members(fs)
                binary = fs.extractfile("minio").read()
                if sha(binary) != entries[name]["binary_sha256"]:
                    raise ValueError("binary hash changed: " + name)
                if go is not None:
                    go_info[name] = inspect_go_binary(go, binary, name, lock["go_version"])
                if b"AGPL" not in fs.extractfile("LICENSE").read() and b"GNU AFFERO" not in fs.extractfile("LICENSE").read():
                    raise ValueError("license missing")
        if seen != set(PLATFORMS) or set(members) != referenced:
            raise ValueError("OCI missing platform or contains unreferenced blobs")
    result = (sha(path.read_bytes()), sorted(name.removeprefix("blobs/sha256/") for name in referenced if name.startswith("blobs/sha256/")))
    return result + (go_info,) if go is not None else result


def check_rebuild(archive_path, expected):
    path = Path(archive_path)
    if not path.is_file():
        raise ValueError("second canonical OCI archive missing")
    if sha(path.read_bytes()) != expected:
        raise ValueError("second canonical OCI archive differs")


def archive_reference(path, root):
    try:
        return str(Path(path).resolve().relative_to(Path(root).resolve()))
    except ValueError as error:
        raise ValueError("OCI archive outside repository") from error


def check_blob_inventory(reported, actual):
    if reported != actual:
        raise ValueError("OCI blob inventory differs from retained archive")


def committed_blob(root, commit, name):
    listing = git("ls-tree", "-r", commit, "--", name, cwd=root)
    if not listing:
        return None
    fields = listing.split()
    if len(fields) != 4 or fields[0] not in ("100644", "100755") or fields[1] != "blob" or fields[3] != name:
        raise ValueError("unexpected implementation commit tree entry: " + name)
    result = subprocess.run(("git", "-c", "protocol.file.allow=never", "cat-file", "blob", fields[2]),
                            cwd=root, env=git_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            check=True, timeout=30)
    return result.stdout


def implementation_evidence(root):
    root = Path(root).resolve()
    commit = git("rev-parse", "HEAD", cwd=root)
    hashes, reasons = {}, []
    for name in SOURCE_FILES:
        path = root / name
        if not path.exists() and not path.is_symlink():
            reasons.append("absent: " + name)
            continue
        if path.is_symlink() or not path.is_file():
            raise ValueError("missing or unsafe implementation source: " + name)
        content = path.read_bytes()
        hashes[name] = sha(content)
        blob = committed_blob(root, commit, name)
        if blob is None:
            reasons.append("untracked: " + name)
        elif blob != content:
            reasons.append("modified: " + name)
    return {"implementation_commit": commit,
            "implementation_status": "commit_bound" if not reasons else "provisional_uncommitted",
            "implementation_reason": reasons, "source_hashes": hashes}


def check_implementation_binding(build, smoke, root):
    if build.get("implementation_status") != "commit_bound" or smoke.get("implementation_status") != "commit_bound" or build.get("implementation_reason") != []:
        raise ValueError("implementation status is not commit_bound")
    commit = build.get("implementation_commit")
    if not isinstance(commit, str) or re.fullmatch(r"[0-9a-f]{40}", commit) is None:
        raise ValueError("implementation commit invalid")
    hashes = build.get("source_hashes")
    if not isinstance(hashes, dict) or set(hashes) != set(SOURCE_FILES) or any(not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None for value in hashes.values()):
        raise ValueError("source_hashes incomplete or malformed")
    if smoke.get("implementation_commit") != commit or smoke.get("source_hashes") != hashes or smoke.get("implementation_reason") != []:
        raise ValueError("smoke implementation binding differs from build")
    root = Path(root).resolve()
    current_head = git("rev-parse", "HEAD", cwd=root)
    ancestor = subprocess.run(("git", "-c", "protocol.file.allow=never", "merge-base", "--is-ancestor", commit, current_head),
                              cwd=root, env=git_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    if ancestor.returncode != 0:
        raise ValueError("implementation commit is not ancestor of HEAD")
    for name in SOURCE_FILES:
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("source hash changed: " + name)
        content = path.read_bytes()
        if sha(content) != hashes[name]:
            raise ValueError("source hash changed: " + name)
        if committed_blob(root, commit, name) != content:
            raise ValueError("implementation commit blob changed: " + name)
        if committed_blob(root, current_head, name) != content:
            raise ValueError("current HEAD blob changed: " + name)
    if git("rev-parse", "HEAD", cwd=root) != current_head:
        raise ValueError("current HEAD moved during implementation verification")


def approve_lock(path, generated, maintenance=False, repo_root=None):
    if maintenance:
        if os.environ.get("GITHUB_ACTIONS") == "true":
            raise ValueError("lock maintenance prohibited in CI")
        return
    approved_path = Path(path)
    if not approved_path.is_file():
        raise ValueError("approved lock missing")
    try:
        approved = json.loads(approved_path.read_text())
    except json.JSONDecodeError as error:
        raise ValueError("approved lock invalid JSON") from error
    if approved != generated:
        raise ValueError("approved lock mismatch: source, flags, binary, OCI or manifest drift")
    if os.environ.get("GITHUB_ACTIONS") == "true":
        root = Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[2]
        relative = archive_reference(approved_path, root)
        try:
            committed = command("git", "show", "HEAD:" + relative, cwd=root)
        except subprocess.CalledProcessError as error:
            raise ValueError("approved lock is not committed in CI") from error
        if json.loads(committed) != approved:
            raise ValueError("approved lock differs from committed CI lock")


def check_documents(lock, build, smoke=None, qa=True, expected_go_version=GO_VERSION):
    if qa and smoke is None:
        raise ValueError("QA smoke evidence required")
    # The approved lock is a public input of the quickstart build and carries no task_id; the build and smoke
    # records keep theirs.
    if type(lock.get("schema_version")) is not int or lock["schema_version"] != 1 or "task_id" in lock:
        raise ValueError("schema_version/task_id invalid")
    for doc in (build,) + ((smoke,) if smoke is not None else ()):
        if type(doc.get("schema_version")) is not int or doc["schema_version"] != 1 or doc.get("task_id") != TASK:
            raise ValueError("schema_version/task_id invalid")
    for field, expected in (("source_origin", ORIGIN), ("tag", TAG), ("tag_object", TAG_OBJECT),
                            ("source_commit", COMMIT), ("go_version", expected_go_version)):
        if lock.get(field) != expected:
            raise ValueError("lock " + field + " invalid")
    if build.get("gate_id") != "G-P0" or any(build.get(flag) is not True for flag in ("source_verified", "module_verified", "reproducible")):
        raise ValueError("build verification incomplete")
    for key in ("tag_object", "source_commit", "go_version", "oci_index_sha256", "oci_archive_sha256"):
        if build.get(key) != lock.get(key):
            raise ValueError("build/lock " + key + " mismatch")
    check_build_environment(build["build_flags"])
    if lock.get("build_flags") != build["build_flags"]:
        raise ValueError("lock/build flags mismatch")
    check_identity(build["source_verification"])
    check_module_hashes(build["module_hashes_before"], build["module_hashes_after"])
    expected = platform_map(lock["platforms"])
    actual = platform_map(build["platforms"])
    for name in PLATFORMS:
        for key in ("binary_sha256", "oci_manifest_sha256"):
            if actual[name].get(key) != expected[name].get(key):
                raise ValueError("build/lock " + name + " " + key + " mismatch")
    root = Path(__file__).resolve().parents[2]
    for field in ("oci_archive", "second_oci_archive"):
        value = build.get(field)
        if not isinstance(value, str) or Path(value).is_absolute() or archive_reference(root / value, root) != value:
            raise ValueError("OCI archive outside repository")
    path = root / build["oci_archive"]
    if sha(path.read_bytes()) != build["oci_archive_sha256"]:
        raise ValueError("OCI archive hash changed")
    go = verified_go()
    archive_hash, actual_blobs, actual_info = verify_oci(path, lock, go=go)
    if archive_hash != build["oci_archive_sha256"]:
        raise ValueError("OCI archive mismatch")
    check_blob_inventory(build.get("oci_blob_sha256"), actual_blobs)
    check_go_build_info(build.get("go_build_info"), actual_info)
    if build.get("canonical_builds") != [build["oci_archive_sha256"]] * 2:
        raise ValueError("second canonical build differs")
    second = build.get("second_oci_archive")
    if not isinstance(second, str):
        raise ValueError("second canonical OCI archive missing")
    check_rebuild(root / second, build["oci_archive_sha256"])
    second_hash, second_blobs, second_info = verify_oci(root / second, lock, go=go)
    if second_hash != archive_hash or second_blobs != actual_blobs:
        raise ValueError("second canonical OCI blob inventory differs")
    check_go_build_info(build["go_build_info"], second_info)
    if smoke is not None:
        if smoke.get("gate_id") != "G-P0" or smoke.get("oci_index_sha256") != lock["oci_index_sha256"] or smoke.get("oci_archive_sha256") != build["oci_archive_sha256"]:
            raise ValueError("smoke/lock OCI mismatch")
        results = platform_map(smoke["platforms"])
        for name in PLATFORMS:
            if results[name].get("oci_manifest_sha256") != expected[name]["oci_manifest_sha256"]:
                raise ValueError("smoke manifest changed")
            check_smoke_result(results[name])
        if qa:
            check_implementation_binding(build, smoke, root)
            check_qa(smoke)


def build(args):
    if args.source != ORIGIN or args.tag != TAG or args.platforms != ",".join(PLATFORMS):
        raise ValueError("source, tag or platforms differ from pinned literals")
    check_build_environment({key: os.environ.get(key, value) for key, value in FLAGS.items()})
    go = verified_go()
    flags = dict(FLAGS, GOOS="linux", GOFLAGS="-mod=readonly -trimpath")
    identity = official_identity()
    with tempfile.TemporaryDirectory(prefix="minio-source-") as temp:
        src = Path(temp) / "src"
        src.mkdir()
        git("init", "-q", cwd=src)
        git("remote", "add", "origin", ORIGIN, cwd=src)
        check_origin(src)
        git("fetch", "--no-tags", "--depth=1", "origin", "refs/tags/" + TAG, cwd=src)
        if git("rev-parse", "FETCH_HEAD^{tag}", cwd=src) != TAG_OBJECT or git("rev-parse", "FETCH_HEAD^{}", cwd=src) != COMMIT:
            raise ValueError("fetched tag object/commit changed")
        git("checkout", "-q", "--detach", COMMIT, cwd=src)
        check_checkout(src, COMMIT)
        before = module_hashes(src)
        license_bytes = (src / "LICENSE").read_bytes()
        if b"AGPL" not in license_bytes and b"GNU AFFERO" not in license_bytes:
            raise ValueError("upstream AGPL license missing")
        env = dict(os.environ, **flags)
        env["PATH"] = str(go.parent) + os.pathsep + env.get("PATH", "")
        command(str(go), "mod", "download", cwd=src, env=env)
        command(str(go), "mod", "verify", cwd=src, env=env)
        results = []
        for iteration in (1, 2):
            binaries, infos = {}, {}
            for name in PLATFORMS:
                arch = name.split("/")[1]
                destination = Path(temp) / str(iteration) / arch / "minio"
                destination.parent.mkdir(parents=True)
                command(str(go), "build", "-mod=readonly", "-trimpath", "-o", str(destination), ".", cwd=src,
                        env=dict(env, GOARCH=arch))
                binaries[name] = destination.read_bytes()
                infos[name] = normalize_go_build_info(command(str(go), "version", "-m", str(destination), env=env), name)
            after = module_hashes(src)
            check_module_hashes(before, after)
            check_checkout(src, COMMIT)
            archive_bytes, index, platforms, blobs = package(binaries, license_bytes, int(EPOCH))
            results.append((archive_bytes, index, platforms, blobs, infos))
        if results[0] != results[1]:
            raise ValueError("second canonical build differs (binary, index, manifests or OCI blobs)")
        archive_bytes, index, platforms, blobs, infos = results[0]
        lock = {"schema_version": 1, "source_origin": ORIGIN, "tag": TAG,
                "tag_object": TAG_OBJECT, "source_commit": COMMIT, "go_version": "1.27.5",
                "oci_index_sha256": index, "oci_archive_sha256": sha(archive_bytes),
                "platforms": platforms, "build_flags": flags}
        approve_lock(args.lock, lock, args.maintenance_refresh_lock)
        archive_path = Path(args.evidence).resolve().parent / "oci-layout.tar"
        archive_path.parent.mkdir(parents=True, exist_ok=True)
        archive_path.write_bytes(archive_bytes)
        second_path = archive_path.with_name("oci-layout-rebuild.tar")
        second_path.write_bytes(results[1][0])
        if verify_oci(archive_path, lock) != (sha(archive_bytes), blobs):
            raise ValueError("OCI integrity verification failed")
        implementation = implementation_evidence(Path(__file__).resolve().parents[2])
        build_record = {"schema_version": 1, "task_id": TASK, "gate_id": "G-P0",
                        "source_verified": True, "module_verified": True, "reproducible": True,
                        "tag_object": TAG_OBJECT, "source_commit": COMMIT, "go_version": "1.27.5",
                        "oci_index_sha256": index, "platforms": platforms,
                        "source_verification": identity, "build_flags": flags,
                        "module_hashes_before": before, "module_hashes_after": after,
                        "go_build_info": infos,
                        "oci_archive": archive_reference(archive_path, Path(__file__).resolve().parents[2]),
                        "second_oci_archive": archive_reference(second_path, Path(__file__).resolve().parents[2]),
                        "oci_archive_sha256": sha(archive_bytes), "oci_blob_sha256": blobs,
                        "canonical_builds": [sha(item[0]) for item in results],
                        "environment": host_platform.platform(),
                        **implementation,
                        "acceptance_decision": "pending_qa_review" if implementation["implementation_status"] == "commit_bound" else "provisional_uncommitted"}
        check_documents(lock, build_record, qa=False)
        if args.maintenance_refresh_lock:
            Path(args.lock).parent.mkdir(parents=True, exist_ok=True)
            Path(args.lock).write_text(json.dumps(lock, indent=2) + "\n")
        Path(args.evidence).write_text(json.dumps(build_record, indent=2) + "\n")
        print("OCI index sha256:" + index + " archive sha256:" + sha(archive_bytes))
        for entry in platforms:
            print(entry["platform"], "binary sha256:" + entry["binary_sha256"], "manifest sha256:" + entry["oci_manifest_sha256"])


def signed_request(method, url, key, secret, payload=b""):
    from urllib.parse import urlsplit
    parsed = urlsplit(url)
    date = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    day = date[:8]
    content_sha = sha(payload)
    headers = {"host": parsed.netloc, "x-amz-content-sha256": content_sha, "x-amz-date": date}
    canonical_headers = "".join(k + ":" + v + "\n" for k, v in sorted(headers.items()))
    scope = day + "/us-east-1/s3/aws4_request"
    request = "\n".join((method, parsed.path, "", canonical_headers, ";".join(sorted(headers)), content_sha))
    string = "AWS4-HMAC-SHA256\n" + date + "\n" + scope + "\n" + sha(request.encode())
    def sign(k, v): return hmac.new(k, v.encode(), hashlib.sha256).digest()
    signing_key = sign(sign(sign(sign(("AWS4" + secret).encode(), day), "us-east-1"), "s3"), "aws4_request")
    headers["Authorization"] = "AWS4-HMAC-SHA256 Credential=" + key + "/" + scope + ", SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=" + hmac.new(signing_key, string.encode(), hashlib.sha256).hexdigest()
    req = urllib.request.Request(url, data=payload if method in ("PUT", "POST") else None, headers=headers, method=method)
    with local_http(req, timeout=15) as response:
        return response.read()


def local_http(request, timeout):
    from urllib.parse import urlsplit
    url = request.full_url if isinstance(request, urllib.request.Request) else request
    parsed = urlsplit(url)
    if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or not parsed.port or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("loopback HTTP origin required")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    response = opener.open(request, timeout=timeout)
    if response.geturl() != url or not 200 <= response.status < 300:
        response.close()
        raise ValueError("off-origin or non-success loopback response")
    return response


def wait_health(url, attempts=60, interval=2):
    for _ in range(attempts):
        try:
            with local_http(url, timeout=2) as response:
                if response.status == 200:
                    return True
        except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.RemoteDisconnected, ValueError):
            pass
        time.sleep(interval)
    return False


def docker_image(archive_path, arch, manifest_sha, tag):
    with tarfile.open(archive_path, "r:") as archive:
        index = json.load(archive.extractfile("index.json"))
        desc = next(d for d in index["manifests"] if d["platform"]["architecture"] == arch)
        if desc["digest"] != "sha256:" + manifest_sha:
            raise ValueError("Docker load manifest mismatch")
        manifest = json.load(archive.extractfile("blobs/sha256/" + manifest_sha))
        config_sha = manifest["config"]["digest"][7:]
        layer_sha = manifest["layers"][0]["digest"][7:]
        config = archive.extractfile("blobs/sha256/" + config_sha).read()
        layer = gzip.decompress(archive.extractfile("blobs/sha256/" + layer_sha).read())
    manifest_json = canonical([{"Config": "config.json", "RepoTags": [tag], "Layers": ["layer.tar"]}])
    with tempfile.NamedTemporaryFile(suffix=".tar") as file:
        file.write(tar_bytes([("manifest.json", manifest_json, 0o644),
                              ("config.json", config, 0o644), ("layer.tar", layer, 0o644)], int(EPOCH)))
        file.flush()
        command("docker", "load", "-i", file.name)
    return tag


def cleanup_docker(image, container_name, token, loaded):
    failures = []
    try:
        inspect = subprocess.run(["docker", "container", "inspect", "--format",
                                  '{{index .Config.Labels "' + RUN_LABEL + '"}}', container_name],
                                 capture_output=True, text=True, timeout=30, check=False)
        if inspect.returncode == 0:
            if inspect.stdout.strip() != token:
                failures.append("container name collision: refusing to remove unrelated container")
            else:
                remove = subprocess.run(["docker", "rm", "-f", container_name],
                                        capture_output=True, text=True, timeout=30, check=False)
                if remove.returncode:
                    failures.append("docker rm -f: " + remove.stderr.strip())
        elif "No such object" not in inspect.stderr and "No such container" not in inspect.stderr:
            failures.append("docker container inspect: " + inspect.stderr.strip())
    except (OSError, subprocess.TimeoutExpired) as error:
        failures.append("docker container cleanup: " + str(error))
    args = ["docker", "image", "rm", "-f", image]
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=30, check=False)
        if result.returncode and not (not loaded and "No such image" in result.stderr):
            failures.append("docker image rm: " + result.stderr.strip())
    except (OSError, subprocess.TimeoutExpired) as error:
        failures.append("docker image rm: " + str(error))
    return failures


def smoke(args):
    if args.platforms != ",".join(PLATFORMS):
        raise ValueError("both platforms required")
    lock, build_record = [json.loads(Path(path).read_text()) for path in (args.lock, args.build)]
    check_documents(lock, build_record, qa=False)
    official_identity()
    results = []
    for name, entry in platform_map(lock["platforms"]).items():
        arch = name.split("/")[1]
        token = secrets.token_hex(16)
        image = "ent-harness-minio-fixture:" + token
        container_name = "ent-harness-minio-fixture-" + token
        cid, loaded, primary, result = "", False, None, None
        stage = "OCI load"
        try:
            docker_image(Path(__file__).resolve().parents[2] / build_record["oci_archive"], arch, entry["oci_manifest_sha256"], image)
            loaded = True
            access = "fixture" + secrets.token_hex(12)
            secret = secrets.token_urlsafe(30)
            with tempfile.TemporaryDirectory(prefix="minio-smoke-") as temp:
                data = Path(temp) / "data"
                data.mkdir()
                env_file = Path(temp) / "docker.env"
                stage = "env file"
                descriptor = os.open(env_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(descriptor, "w") as env_stream:
                    env_stream.write("MINIO_ROOT_USER=" + access + "\nMINIO_ROOT_PASSWORD=" + secret + "\n")
                stage = "container startup"
                cid = command("docker", "run", "-d", "--rm", "--platform", name,
                              "--name", container_name, "--label", RUN_LABEL + "=" + token,
                              "--network", "bridge", "-p", "127.0.0.1::9000",
                              "-v", str(data) + ":/data", "--env-file", str(env_file), image,
                              "server", "/data", "--address", ":9000")
                mapping = command("docker", "port", cid, "9000/tcp")
                port = mapping.rsplit(":", 1)[-1]
                base = "http://127.0.0.1:" + port
                stage = "health/live"
                if not wait_health(base + "/minio/health/live"):
                    raise ValueError(name + " health timed out; " + command("docker", "logs", cid)[-1000:])
                bucket = "fixture-" + secrets.token_hex(8)
                stage = "signed bucket creation"
                signed_request("PUT", base + "/" + bucket, access, secret)
                payload = PAYLOAD
                stage = "signed PUT"
                signed_request("PUT", base + "/" + bucket + "/payload", access, secret, payload)
                stage = "signed GET"
                received = signed_request("GET", base + "/" + bucket + "/payload", access, secret)
                result = {"platform": name, "oci_manifest_sha256": entry["oci_manifest_sha256"],
                          "health_live": True, "signed_bucket_create": True, "signed_put": True,
                          "signed_get": True, "byte_match": received == payload,
                          "payload_sha256": sha(payload), "download_sha256": sha(received),
                          "runtime_architecture": command("docker", "inspect", "--format", "{{.Architecture}}", image)}
                check_smoke_result(result)
        except Exception as error:
            primary = ValueError(name + " " + stage + " failed: " + str(error))
        cleanup_errors = cleanup_docker(image, container_name, token, loaded)
        if cleanup_errors:
            message = (str(primary) + "; " if primary else "") + "Docker cleanup failed: " + "; ".join(cleanup_errors)
            raise ValueError(message) from primary
        if primary:
            raise primary
        results.append(result)
        print(name, "health and signed bucket PUT/GET byte comparison: PASS")
    evidence = {"schema_version": 1, "task_id": TASK, "gate_id": "G-P0",
                "oci_index_sha256": lock["oci_index_sha256"], "oci_archive_sha256": build_record["oci_archive_sha256"],
                "platforms": results,
                "acceptance_decision": "pending_qa_review" if build_record["implementation_status"] == "commit_bound" else "provisional_uncommitted",
                "environment": host_platform.platform(),
                **{field: build_record[field] for field in ("implementation_commit", "implementation_status", "implementation_reason", "source_hashes")}}
    Path(args.evidence).parent.mkdir(parents=True, exist_ok=True)
    Path(args.evidence).write_text(json.dumps(evidence, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify-evidence")
    parser.add_argument("--lock", required=True)
    parser.add_argument("--build")
    parser.add_argument("--source")
    parser.add_argument("--tag")
    parser.add_argument("--platforms")
    parser.add_argument("--evidence")
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--maintenance-refresh-lock", action="store_true",
                        help="Local reviewed lock refresh only; prohibited in hosted CI")
    args = parser.parse_args()
    if args.verify_evidence:
        lock, build_record, result = [json.loads(Path(path).read_text()) for path in (args.lock, args.build, args.verify_evidence)]
        check_documents(lock, build_record, result)
        official_identity()
        print("T03 verified OCI and QA-accepted two-platform signed S3 evidence")
    elif args.smoke:
        smoke(args)
    else:
        build(args)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.SubprocessError, json.JSONDecodeError, urllib.error.URLError, tarfile.TarError) as error:
        print("fixture verification failed: " + str(error), file=sys.stderr)
        sys.exit(1)
