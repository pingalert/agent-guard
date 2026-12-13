"""Writes requirements.lock for the demo agent image. Runs inside a container of the pinned
Python image, started by lock.sh; it uses that image's own pip and the standard library, and installs
nothing.

    python -I lock.py requirements.in > requirements.lock

What it does:
  1. resolves requirements.in twice with `pip install --dry-run --report`, once for linux/amd64 and once
     for linux/arm64 (the interpreter of this image, binary wheels only);
  2. refuses a resolution that differs between the two platforms, a file that is not a wheel from
     files.pythonhosted.org, a distribution without a SHA-256, and a dependency whose marker gives a
     different answer on the two machines (pip evaluates markers for the machine it runs on);
  3. prints one `name==version` requirement per distribution with the SHA-256 of each platform's wheel,
     and above it the licence its own metadata declares;
  4. downloads every locked wheel for both platforms with `pip download --require-hashes --no-deps`
     and checks that each requirement produced a file, so the lock is known to install on both.

The output has no time stamp: the same input, image and index state give the same bytes.
"""

import json
import os
import re
import subprocess
import sys
import tempfile

ARCHES = (("linux/amd64", "x86_64"), ("linux/arm64", "aarch64"))
# glibc levels a wheel tag may name; the image is Debian trixie (glibc 2.41).
GLIBC_MINORS = range(17, 42)
INDEX_HOST = "https://files.pythonhosted.org/"
REQUIREMENT = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][A-Za-z0-9.!+_-]*)")
SHA256 = re.compile(r"[0-9a-f]{64}")


def fail(message):
    print("lock: " + message, file=sys.stderr)
    raise SystemExit(1)


def normalise(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def read_input(path):
    wanted = []
    with open(path, encoding="utf-8") as file:
        for raw in file:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if REQUIREMENT.fullmatch(line) is None:
                fail(f"{path}: every line must be name==version, got {line!r}")
            wanted.append(line)
    if not wanted:
        fail(f"{path}: no requirement")
    return wanted


def platform_flags(machine):
    flags = ["--only-binary=:all:", "--implementation", "cp",
             "--python-version", f"{sys.version_info.major}.{sys.version_info.minor}",
             "--abi", f"cp{sys.version_info.major}{sys.version_info.minor}"]
    for minor in GLIBC_MINORS:
        flags += ["--platform", f"manylinux_2_{minor}_{machine}"]
    return flags + ["--platform", f"manylinux2014_{machine}"]


def pip(*args):
    command = [sys.executable, "-I", "-m", "pip", "--disable-pip-version-check", "--no-input", "--no-cache-dir", "--quiet", *args]
    done = subprocess.run(command, capture_output=True, text=True)
    if done.returncode:
        fail("pip failed: " + " ".join(args[:3]) + "\n" + done.stderr[-2000:])


def resolve(wanted, machine, workdir):
    report = os.path.join(workdir, f"report-{machine}.json")
    pip("install", "--dry-run", "--ignore-installed", *platform_flags(machine), "--report", report, *wanted)
    with open(report, encoding="utf-8") as file:
        return json.load(file)


def licence(metadata):
    """What the distribution's own metadata declares, and which field said it."""
    if metadata.get("license_expression"):
        return metadata["license_expression"], "License-Expression"
    text = (metadata.get("license") or "").strip()
    first = text.splitlines()[0].strip() if text else ""
    if first and len(first) <= 80:
        return first, "License"
    classifiers = [c.rsplit("::", 1)[1].strip() for c in metadata.get("classifier", []) if c.startswith("License ::")]
    if classifiers:
        return "; ".join(classifiers), "Classifier"
    return "UNKNOWN", "none"


def marker_differs(requirement):
    """True when a dependency's marker answers differently for the two machines."""
    from pip._vendor.packaging.markers import Marker, default_environment
    if ";" not in requirement:
        return False
    marker = Marker(requirement.split(";", 1)[1].strip())
    answers = set()
    for _, machine in ARCHES:
        environment = dict(default_environment(), platform_machine=machine, sys_platform="linux", platform_system="Linux", os_name="posix", extra="")
        answers.add(marker.evaluate(environment))
    return len(answers) > 1


def collect(wanted, workdir):
    """{normalised name: {name, version, licence, licence_field, files: {filename: sha256}}}"""
    locked, per_arch = {}, {}
    for platform, machine in ARCHES:
        report = resolve(wanted, machine, workdir)
        seen = set()
        for item in report["install"]:
            metadata, info = item["metadata"], item["download_info"]
            name, version, url = metadata["name"], metadata["version"], info["url"]
            filename = url.rsplit("/", 1)[1]
            digest = (info.get("archive_info", {}).get("hashes") or {}).get("sha256", "")
            if not url.startswith(INDEX_HOST) or not filename.endswith(".whl"):
                fail(f"{name} {version}: not a wheel from {INDEX_HOST}: {url}")
            if SHA256.fullmatch(digest) is None:
                fail(f"{name} {version}: the index gave no SHA-256 for {filename}")
            for requirement in metadata.get("requires_dist", []):
                if marker_differs(requirement):
                    fail(f"{name} {version}: the marker of {requirement!r} differs between {ARCHES[0][0]} and {ARCHES[1][0]}; this script cannot lock it")
            key = normalise(name)
            text, field = licence(metadata)
            entry = locked.setdefault(key, {"name": key, "version": version, "licence": text, "licence_field": field, "files": {}})
            if entry["version"] != version:
                fail(f"{name}: {entry['version']} on one platform and {version} on the other")
            if entry["files"].setdefault(filename, digest) != digest:
                fail(f"{name} {version}: two SHA-256 values for {filename}")
            seen.add((key, version))
        per_arch[platform] = seen
    first, second = (per_arch[platform] for platform, _ in ARCHES)
    if first != second:
        fail("the resolution differs between the platforms: " + ", ".join(sorted(f"{n}=={v}" for n, v in first ^ second)))
    return locked


def render(wanted, locked):
    image = os.environ.get("LOCK_IMAGE", "(not recorded)")
    version = subprocess.run([sys.executable, "-I", "-m", "pip", "--version"], capture_output=True, text=True).stdout.split()[1]
    lines = [
        "# Generated by examples/attach-langgraph/lock.sh (lock.py). Do not edit by hand.",
        "# Input: " + ", ".join(wanted) + " (examples/attach-langgraph/requirements.in)",
        "# Image: " + image,
        f"# Resolver: pip {version}, CPython {sys.version_info.major}.{sys.version_info.minor}, binary wheels only, for " + " and ".join(p for p, _ in ARCHES),
        f"# {len(locked)} distributions. Each has the SHA-256 of every wheel either platform installs.",
        "# Install with: pip install --require-hashes --no-deps --only-binary=:all: -r requirements.lock",
        "",
    ]
    for key in sorted(locked):
        entry = locked[key]
        lines.append(f"# {entry['name']} {entry['version']} | licence: {entry['licence']} ({entry['licence_field']})")
        for filename in sorted(entry["files"]):
            lines.append(f"#   {filename}")
        hashes = sorted(set(entry["files"].values()))
        lines.append(f"{entry['name']}=={entry['version']} \\")
        lines += [f"    --hash=sha256:{digest}" + (" \\" if index + 1 < len(hashes) else "") for index, digest in enumerate(hashes)]
        lines.append("")
    return "\n".join(lines)


def verify(text, locked, workdir):
    """Every locked wheel downloads for both platforms and matches its hash."""
    lock = os.path.join(workdir, "requirements.lock")
    with open(lock, "w", encoding="utf-8") as file:
        file.write(text)
    for platform, machine in ARCHES:
        target = os.path.join(workdir, "wheels-" + machine)
        pip("download", "--no-deps", "--require-hashes", *platform_flags(machine), "--dest", target, "-r", lock)
        got = sorted(os.listdir(target))
        unknown = [name for name in got if not any(name in entry["files"] for entry in locked.values())]
        if len(got) != len(locked) or unknown:
            fail(f"{platform}: {len(got)} wheels for {len(locked)} requirements; not in the lock: {unknown}")
        print(f"lock: {platform}: {len(got)} wheels downloaded and checked against their hashes", file=sys.stderr)


def main(argv):
    if len(argv) != 2:
        fail("usage: python -I lock.py requirements.in > requirements.lock")
    wanted = read_input(argv[1])
    with tempfile.TemporaryDirectory() as workdir:
        locked = collect(wanted, workdir)
        text = render(wanted, locked)
        verify(text, locked, workdir)
    for requirement in wanted:
        name, version = requirement.split("==")
        if locked.get(normalise(name), {}).get("version") != version:
            fail(f"{requirement} is not in the resolution")
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
