#!/usr/bin/env bash
# Sign one PolicyBundleV1 for the hybrid data plane.
#
# Cosign 3.1.3 is the only signing CLI this script invokes (and the only one this phase may
# invoke); any other cosign version, or no cosign, is refused before anything is written.
# The private key is never read from a file: --key must be an env:// reference (in cluster
# the bundle-publisher Job injects it from the Kubernetes Secret that backs the
# SecretProvider; COSIGN_PASSWORD comes from the same Secret). See
# docs/operator/hybrid.md.
#
# Usage:
#   sign_policy_bundle.sh --tenant-id UUIDv7 --bundle-id UUIDv7 --version N \
#     --archive policy.tar.zst --not-before YYYY-MM-DDTHH:MM:SSZ --expires-at YYYY-MM-DDTHH:MM:SSZ \
#     --entitlement agp.hybrid [--entitlement ...] --policy-path governance/tools.rego [...] \
#     --key env://COSIGN_PRIVATE_KEY --out DIR [--public-key cosign.pub]
#
# Writes DIR/bundles/{tenant_id}/{bundle_id}/{version}.tar.zst (the archive, copied),
# {version}.json (the canonical manifest: compact JSON, fixed key order, whole-second UTC --
# byte-identical to internal/shared/bundle PolicyBundleV1.Canonical) and {version}.json.sig
# (cosign sign-blob detached signature over the manifest). With --public-key the result is
# verified with `cosign verify-blob` before the script succeeds. Existing outputs are never
# overwritten. Exit codes: 0 ok, 2 usage/validation, 3 toolchain, 4 signing/verification.
set -euo pipefail

readonly COSIGN_VERSION="3.1.3"
readonly UUID7='^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
readonly TS='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
readonly ENTITLEMENT='^[a-z][a-z0-9]*(\.[a-z][a-z0-9_-]*){1,4}$'
readonly POLICY_PATH='^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}(/[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}){0,7}$'
readonly KEYREF='^env://[A-Z_][A-Z0-9_]*$'

die() { echo "sign_policy_bundle: $2" >&2; exit "$1"; }

tenant="" bundle="" version="" archive="" not_before="" expires_at="" key="" out="" pub=""
entitlements=() paths=()
while [[ $# -gt 0 ]]; do
  [[ $# -ge 2 ]] || die 2 "missing value for $1"
  case "$1" in
    --tenant-id) tenant="$2" ;;
    --bundle-id) bundle="$2" ;;
    --version) version="$2" ;;
    --archive) archive="$2" ;;
    --not-before) not_before="$2" ;;
    --expires-at) expires_at="$2" ;;
    --entitlement) entitlements+=("$2") ;;
    --policy-path) paths+=("$2") ;;
    --key) key="$2" ;;
    --out) out="$2" ;;
    --public-key) pub="$2" ;;
    *) die 2 "unknown argument $1" ;;
  esac
  shift 2
done

[[ "$tenant" =~ $UUID7 ]] || die 2 "--tenant-id must be a canonical UUIDv7"
[[ "$bundle" =~ $UUID7 ]] || die 2 "--bundle-id must be a canonical UUIDv7"
[[ "$version" =~ ^[1-9][0-9]{0,8}$ || "$version" == "1000000000" ]] || die 2 "--version must be 1..1000000000"
[[ "$not_before" =~ $TS && "$expires_at" =~ $TS ]] || die 2 "timestamps must be whole-second UTC (YYYY-MM-DDTHH:MM:SSZ)"
[[ "$expires_at" > "$not_before" ]] || die 2 "--expires-at must be after --not-before"
[[ -f "$archive" && -s "$archive" ]] || die 2 "--archive must be a non-empty file"
[[ "$key" =~ $KEYREF ]] || die 2 "--key must be an env:// reference; private keys are never read from files"
key_var="${key#env://}"
[[ -n "${!key_var:-}" ]] || die 2 "the --key environment variable is empty"
[[ -n "$out" ]] || die 2 "--out is required"
[[ -z "$pub" || -f "$pub" ]] || die 2 "--public-key must be a file"
[[ ${#entitlements[@]} -ge 1 && ${#entitlements[@]} -le 64 ]] || die 2 "1..64 --entitlement values required"
[[ ${#paths[@]} -ge 1 && ${#paths[@]} -le 256 ]] || die 2 "1..256 --policy-path values required"
join_checked() { # regex, values... -> JSON array body; rejects invalid or duplicate values
  local re="$1" seen=" " body="" v part parts
  shift
  for v in "$@"; do
    [[ "$v" =~ $re ]] || return 1
    IFS=/ read -r -a parts <<< "$v"
    for part in "${parts[@]}"; do [[ "$part" != "." && "$part" != ".." ]] || return 1; done
    [[ "$seen" != *" $v "* ]] || return 1
    seen+="$v "
    body+="${body:+,}\"$v\""
  done
  printf '%s' "$body"
}
ent_json="$(join_checked "$ENTITLEMENT" "${entitlements[@]}")" || die 2 "invalid or duplicate --entitlement"
path_json="$(join_checked "$POLICY_PATH" "${paths[@]}")" || die 2 "invalid or duplicate --policy-path"

command -v cosign >/dev/null 2>&1 || die 3 "cosign v${COSIGN_VERSION} is required and is not on PATH"
cosign version 2>/dev/null | grep -qxF "GitVersion:    v${COSIGN_VERSION}" ||
  die 3 "cosign on PATH is not v${COSIGN_VERSION}; no other signing CLI or version may sign bundles"

if command -v sha256sum >/dev/null 2>&1; then
  digest="$(sha256sum "$archive" | cut -d' ' -f1)"
else
  digest="$(shasum -a 256 "$archive" | cut -d' ' -f1)"
fi
[[ "$digest" =~ ^[0-9a-f]{64}$ ]] || die 3 "cannot hash the archive"

dest="$out/bundles/$tenant/$bundle"
base="$dest/$version"
for f in "$base.tar.zst" "$base.json" "$base.json.sig"; do
  [[ ! -e "$f" ]] || die 2 "refusing to overwrite $f"
done
mkdir -p "$dest"
cp "$archive" "$base.tar.zst"
printf '{"tenant_id":"%s","bundle_id":"%s","version":%s,"digest":"sha256:%s","not_before":"%s","expires_at":"%s","entitlements":[%s],"policy_paths":[%s]}' \
  "$tenant" "$bundle" "$version" "$digest" "$not_before" "$expires_at" "$ent_json" "$path_json" > "$base.json"

cleanup_on_fail() { rm -f "$base.tar.zst" "$base.json" "$base.json.sig"; }
if ! cosign sign-blob --key "$key" --tlog-upload=false --use-signing-config=false --new-bundle-format=false \
    --output-signature "$base.json.sig" "$base.json" -y >/dev/null 2>&1; then
  cleanup_on_fail
  die 4 "cosign sign-blob failed"
fi
if [[ -n "$pub" ]]; then
  if ! cosign verify-blob --key "$pub" --signature "$base.json.sig" --insecure-ignore-tlog=true "$base.json" 2>&1 | grep -qx "Verified OK"; then
    cleanup_on_fail
    die 4 "cosign verify-blob rejected the new signature"
  fi
fi
echo "signed: $base.json ($base.json.sig) digest sha256:$digest"
