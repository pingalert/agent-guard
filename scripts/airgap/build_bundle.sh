#!/usr/bin/env bash
# build the air-gap SKU bundle tarball on a CONNECTED build host.
#
# Usage:
#   scripts/airgap/build_bundle.sh --dry-run [--image NAME]...
#   scripts/airgap/build_bundle.sh --out DIR --version N --signing-key KEY \
#       [--image NAME]... [--platform linux/ARCH] [--pack-dir DIR --pack-key PUB] [--created-at TS]
#
# --dry-run prints the canonical bundle plan (airgap-bundle-plan/v1): the selected
# deploy/images.lock pins, the tool pins and the images.lock / version-contract digests. It
# never touches Docker. internal/shared/airgap.PlanBundle computes the same plan and
# TestBundleIncludesLockCosignSyftContract requires both to agree byte for byte.
#
# A build writes DIR (layout below) and DIR.tar, the bundle tarball, and prints its sha256:
#   bundle-manifest.json         canonical airgap-bundle/v1 manifest (every file's sha256)
#   bundle-manifest.json.sig     cosign sign-blob signature over the manifest (release key)
#   images/<slug>.tar            OCI archive per pin; index.json names repo:tag and repo@digest,
#                                both targeting the pinned digest (docker save by digest)
#   sboms/<slug>.spdx.json       Syft SPDX SBOM of exactly that archive
#   packs/*                      P5 signed policy packs (PolicyBundleV1 .json, .json.sig, .tar.zst),
#                                each re-verified with cosign verify-blob before inclusion
#   chart/platform.tgz           deterministic archive of deploy/helm/platform (values-airgap.yaml)
#   contract/images.lock         the lock the pins came from
#   contract/toolchain.toml      the toolchain pin file
#   licenses/third-party.json    license expressions per image, from the SBOMs
# The customer license (license.json + .sig) is issued separately: it binds the sha256 of
# bundle-manifest.json, so it cannot be inside the bundle it covers.
#
# Pins are never invented: images come only from deploy/images.lock (the AGPL MinIO fixture is
# refused outright), tools are exactly Cosign 3.1.3 and Syft 1.52.0 from
# deploy/toolchain.toml, and no other scanner is run or recorded. Nothing is pushed.
# DIR must be outside the repository so bundles and tarballs are never committed.
#
# Exit codes: 0 ok, 1 build failure, 2 usage/pin/toolchain error.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
exec python3 - "$root" "$@" <<'PY'
import gzip, hashlib, io, json, os, re, shutil, subprocess, sys, tarfile, tempfile, tomllib
from datetime import datetime, timezone
from pathlib import Path

COSIGN, SYFT = "3.1.3", "1.52.0"
REF = re.compile(r"^([a-z0-9.-]+(?::[0-9]+)?/)?[a-z0-9._-]+(/[a-z0-9._-]+)*:([A-Za-z0-9._-]{1,128})@(sha256:[0-9a-f]{64})$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .()+-]{0,63}$")
PIN = "deploy/toolchain.toml"


def die(code, msg):
    print(f"build_bundle: {msg}", file=sys.stderr)
    sys.exit(code)


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def file_digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def parse_lock(raw):
    pins = []
    for n, line in enumerate(raw.decode().splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        name, sep, ref = line.rpartition(" ")
        m = REF.match(ref)
        if not sep or not NAME.match(name) or not m or "/" not in ref or m.group(3) == "latest":
            die(2, f"images.lock line {n} is not an exact '<name> <ref:tag@sha256>' pin")
        if any(p["name"] == name or p["ref"] == ref for p in pins):
            die(2, f"images.lock line {n} duplicates a pin")
        pins.append({"name": name, "ref": ref})
    if not pins:
        die(2, "images.lock has no pins")
    return pins


def plan(root, names):
    lock = (root / "deploy/images.lock").read_bytes()
    contract = (root / PIN).read_bytes()
    pins = parse_lock(lock)
    for p in pins:
        if "minio" in p["ref"].lower():
            die(2, f"{p['name']}: MinIO (AGPL, local/CI only) may never enter an air-gap bundle")
    try:
        versions = tomllib.loads(contract.decode())["versions"]
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, KeyError) as error:
        die(2, f"version contract is not a toolchain pin file: {error}")
    if versions.get("Cosign") != COSIGN or versions.get("Syft") != SYFT:
        die(2, f"version contract must pin Cosign {COSIGN} and Syft {SYFT} exactly once "
               f"(got {versions.get('Cosign')}, {versions.get('Syft')})")
    unknown = [n for n in names if n not in {p["name"] for p in pins}]
    if unknown:
        die(2, f"not pinned in deploy/images.lock: {unknown}")
    selected = [p for p in pins if not names or p["name"] in names]
    return lock, contract, {
        "schema": "airgap-bundle-plan/v1",
        "images": selected,
        "tools": {"cosign": COSIGN, "syft": SYFT},
        "images_lock_sha256": digest(lock),
        "version_contract_sha256": digest(contract),
    }


def canonical(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode()


def run(args, **kw):
    return subprocess.run(args, check=True, capture_output=True, text=True, **kw)


def check_tools():
    for tool in ("docker", "cosign", "syft"):
        if shutil.which(tool) is None:
            die(2, f"{tool} is not on PATH")
    if f"GitVersion:    v{COSIGN}" not in run(["cosign", "version"]).stdout.splitlines():
        die(2, f"cosign on PATH is not v{COSIGN}")
    if not re.search(rf"(?m)^Version:\s+{re.escape(SYFT)}$", run(["syft", "version"]).stdout):
        die(2, f"syft on PATH is not {SYFT}")


def repo_and_names(ref):
    tagged, _, dig = ref.rpartition("@")
    path, _, tag = tagged.rpartition(":")
    first = path.split("/", 1)[0]
    if "/" not in path or not ("." in first or ":" in first or first == "localhost"):
        path = "docker.io/" + path
    return f"{path}:{tag}", f"{path}@{dig}", dig


def slug(name):
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def save_image(pin, platform, dest):
    """docker save by digest, then name the pinned index twice (repo:tag, repo@digest)."""
    ref = pin["ref"]
    tag_name, digest_name, dig = repo_and_names(ref)
    if subprocess.run(["docker", "image", "inspect", ref], capture_output=True).returncode != 0:
        pull = ["docker", "pull", ref] + (["--platform", platform] if platform else [])
        run(pull)
    with tempfile.TemporaryDirectory() as tmp:
        raw = Path(tmp) / "save.tar"
        run(["docker", "save", ref, "-o", str(raw)])
        with tarfile.open(raw) as src, tarfile.open(dest, "w", format=tarfile.PAX_FORMAT) as dst:
            members = src.getmembers()
            if "index.json" not in {m.name for m in members}:
                die(1, f"{ref}: docker save produced no OCI index.json")
            for m in members:
                f = src.extractfile(m) if m.isfile() else None
                if m.name == "index.json":
                    idx = json.load(f)
                    targets = idx.get("manifests") or []
                    if len(targets) != 1 or targets[0].get("digest") != dig:
                        die(1, f"{ref}: saved index does not target the pinned digest {dig}")
                    entries = []
                    for name in (tag_name, digest_name):
                        d = json.loads(json.dumps(targets[0]))
                        d.setdefault("annotations", {})["io.containerd.image.name"] = name
                        entries.append(d)
                    idx["manifests"] = entries
                    data = canonical(idx)
                    m.size = len(data)
                    dst.addfile(m, io.BytesIO(data))
                else:
                    dst.addfile(m, f)


def sbom(archive, dest):
    run(["syft", "scan", f"docker-archive:{archive}", "-o", f"spdx-json={dest}", "-q"])
    doc = json.loads(Path(dest).read_text())
    if doc.get("spdxVersion") != "SPDX-2.3":
        die(1, f"{archive}: syft did not write an SPDX-2.3 SBOM")
    found = set()
    for p in doc.get("packages", []):
        for key in ("licenseDeclared", "licenseConcluded"):
            v = p.get(key)
            if v and v not in ("NOASSERTION", "NONE"):
                found.add(v)
    return sorted(found)


def deterministic_tar(src_dir, dest, prefix, gz):
    entries = sorted(p for p in Path(src_dir).rglob("*") if p.is_file())
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for p in entries:
            if p.is_symlink():
                die(1, f"refusing symlink {p}")
            data = p.read_bytes()
            info = tarfile.TarInfo(f"{prefix}{p.relative_to(src_dir).as_posix()}")
            info.size, info.mtime, info.mode, info.uid, info.gid = len(data), 0, 0o644, 0, 0
            tar.addfile(info, io.BytesIO(data))
    data = buf.getvalue()
    if gz:
        out = io.BytesIO()
        with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as g:
            g.write(data)
        data = out.getvalue()
    Path(dest).write_bytes(data)


def ref_of(out, rel):
    return {"path": rel, "sha256": file_digest(out / rel)}


def main():
    root = Path(sys.argv[1]).resolve()
    args = sys.argv[2:]
    names, opts, dry = [], {}, False
    while args:
        a = args.pop(0)
        if a == "--dry-run":
            dry = True
        elif a in ("--image", "--out", "--version", "--signing-key", "--platform", "--pack-dir", "--pack-key", "--created-at"):
            if not args:
                die(2, f"{a} needs a value")
            v = args.pop(0)
            if a == "--image":
                names.append(v)
            elif a in opts:
                die(2, f"{a} given twice")
            else:
                opts[a] = v
        else:
            die(2, f"unknown argument {a}")
    if len(set(names)) != len(names):
        die(2, "--image repeated")
    lock, contract, p = plan(root, names)
    if dry:
        if opts:
            die(2, "--dry-run takes only --image")
        sys.stdout.write(canonical(p).decode() + "\n")
        return
    for req in ("--out", "--version", "--signing-key"):
        if req not in opts:
            die(2, f"{req} is required")
    if not re.fullmatch(r"[1-9][0-9]{0,8}", opts["--version"]):
        die(2, "--version must be an integer 1..999999999")
    if ("--pack-dir" in opts) != ("--pack-key" in opts):
        die(2, "--pack-dir and --pack-key go together")
    if "--platform" in opts and not re.fullmatch(r"linux/(amd64|arm64)", opts["--platform"]):
        die(2, "--platform must be linux/amd64 or linux/arm64")
    created = opts.get("--created-at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", created):
        die(2, "--created-at must be whole-second UTC (YYYY-MM-DDTHH:MM:SSZ)")
    out = Path(opts["--out"]).resolve()
    if out == root or root in out.parents:
        die(2, "--out must be outside the repository (bundles and tarballs are never committed)")
    tarball = out.with_name(out.name + ".tar")
    if out.exists() or tarball.exists():
        die(2, f"{out} or {tarball} already exists; outputs are never overwritten")
    check_tools()
    for d in ("images", "sboms", "packs", "chart", "contract", "licenses"):
        (out / d).mkdir(parents=True)
    images, licenses = [], []
    for pin in p["images"]:
        s = slug(pin["name"])
        save_image(pin, opts.get("--platform"), out / "images" / f"{s}.tar")
        found = sbom(out / "images" / f"{s}.tar", out / "sboms" / f"{s}.spdx.json")
        licenses.append({"name": pin["name"], "ref": pin["ref"], "licenses": found})
        images.append({"name": pin["name"], "ref": pin["ref"], "archive": ref_of(out, f"images/{s}.tar"),
                       "sbom": ref_of(out, f"sboms/{s}.spdx.json")})
    packs = []
    if "--pack-dir" in opts:
        pack_dir = Path(opts["--pack-dir"])
        for manifest in sorted(pack_dir.glob("*.json")):
            base = manifest.name[: -len(".json")]
            sig, archive = pack_dir / f"{base}.json.sig", pack_dir / f"{base}.tar.zst"
            if not sig.is_file() or not archive.is_file():
                die(1, f"pack {base} needs {base}.json, {base}.json.sig and {base}.tar.zst")
            v = subprocess.run(["cosign", "verify-blob", "--key", opts["--pack-key"], "--signature", str(sig),
                                "--insecure-ignore-tlog=true", str(manifest)], capture_output=True, text=True)
            if v.returncode != 0 or "Verified OK" not in (v.stdout + v.stderr).splitlines():
                die(1, f"pack {base}: cosign verify-blob rejected the P5 signature")
            pack_digest = json.loads(manifest.read_bytes()).get("digest")
            if pack_digest != file_digest(archive):
                die(1, f"pack {base}: archive does not match the signed digest")
            for f in (manifest, sig, archive):
                shutil.copyfile(f, out / "packs" / f.name)
            packs.append({k: ref_of(out, f"packs/{f.name}") for k, f in
                          (("manifest", manifest), ("signature", sig), ("archive", archive))})
        if not packs:
            die(1, f"--pack-dir {pack_dir} holds no packs")
    deterministic_tar(root / "deploy/helm/platform", out / "chart/platform.tgz", "platform/", gz=True)
    (out / "contract/images.lock").write_bytes(lock)
    (out / "contract/toolchain.toml").write_bytes(contract)
    (out / "licenses/third-party.json").write_bytes(canonical({"images": licenses}) + b"\n")
    manifest = {
        "schema": "airgap-bundle/v1",
        "version": int(opts["--version"]),
        "created_at": created,
        "images": images,
        "packs": packs,
        "chart": ref_of(out, "chart/platform.tgz"),
        "images_lock": ref_of(out, "contract/images.lock"),
        "version_contract": ref_of(out, "contract/toolchain.toml"),
        "licenses": ref_of(out, "licenses/third-party.json"),
        "tools": {"cosign": COSIGN, "syft": SYFT},
    }
    (out / "bundle-manifest.json").write_bytes(canonical(manifest))
    signed = subprocess.run(["cosign", "sign-blob", "--key", opts["--signing-key"], "--tlog-upload=false",
                             "--use-signing-config=false", "--new-bundle-format=false", "--yes",
                             "--output-signature", str(out / "bundle-manifest.json.sig"), str(out / "bundle-manifest.json")],
                            capture_output=True, text=True)
    if signed.returncode != 0:
        die(1, "cosign sign-blob failed: " + signed.stderr.strip()[-400:])
    deterministic_tar(out, tarball, "", gz=False)
    print(f"bundle: {out}")
    print(f"tarball: {tarball} {file_digest(tarball)}")
    print(f"manifest: {file_digest(out / 'bundle-manifest.json')}")


main()
PY
