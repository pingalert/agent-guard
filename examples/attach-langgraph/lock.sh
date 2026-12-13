#!/usr/bin/env bash
# Regenerate examples/attach-langgraph/requirements.lock.
#
#   bash examples/attach-langgraph/lock.sh
#
# The host installs nothing: lock.py runs inside a container of the Python image that
# deploy/local/Dockerfile.demo-agent pins (tag and digest are read from its first FROM line), with
# that image's own pip. Network: that image from its registry, and PyPI (metadata, then every locked
# wheel for linux/amd64 and linux/arm64, to check the hashes). The lock is replaced only when lock.py
# succeeds. A bump is: edit requirements.in (and the LangGraph pin of deploy/toolchain.toml),
# run this, read the diff and the licence lines, commit.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
dockerfile=$root/deploy/local/Dockerfile.demo-agent
image=$(sed -n 's/^FROM \(docker\.io\/library\/python:[^ ]*@sha256:[0-9a-f]\{64\}\) AS deps$/\1/p' "$dockerfile")
[[ -n $image ]] || { printf 'lock: no digest-pinned Python image in the first FROM line of %s\n' "$dockerfile" >&2; exit 1; }

staged=$(mktemp "$here/.requirements.lock.XXXXXX")
trap 'rm -f "$staged"' EXIT
docker run --rm -e LOCK_IMAGE="$image" \
  -v "$here/lock.py:/lock/lock.py:ro" -v "$here/requirements.in:/lock/requirements.in:ro" \
  "$image" python -I /lock/lock.py /lock/requirements.in >"$staged"
chmod 0644 "$staged"
mv "$staged" "$here/requirements.lock"
trap - EXIT
printf 'lock: wrote %s (%s requirements)\n' "$here/requirements.lock" "$(grep -c '^[a-z0-9].*==' "$here/requirements.lock")"
