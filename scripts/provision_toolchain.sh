#!/usr/bin/env bash
set -euo pipefail

# Optional: --only go, --only node or --only go,node installs just those components and skips every other download.
only=
if (( $# > 0 )); then
  if [[ "$1" != --only || $# -ne 2 ]]; then printf 'Usage: provision_toolchain.sh [--only go,node]\n' >&2; exit 1; fi
  only=$2
  IFS=',' read -ra only_names <<< "$only,"
  for name in "${only_names[@]}"; do
    case "$name" in go|node) ;; *) printf 'Unknown --only component: %s (allowed: go, node)\n' "$name" >&2; exit 1 ;; esac
  done
  only=",$only,"
fi

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
platform="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
case "$platform" in
  darwin-arm64) ;;
  linux-x86_64) platform=linux-amd64 ;;
  linux-aarch64) platform=linux-arm64 ;;
  *) printf 'Unsupported toolchain platform: %s\n' "$platform" >&2; exit 1 ;;
esac
base=${VERSION_CHECK_HOME:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/agent-guard-toolchain}
assets=${VERSION_CHECK_ASSETS:-$base/assets}
bin=$base/bin
if [[ -e "$base" || -L "$base" ]]; then
  printf 'Isolated toolchain extraction already exists; refuse reuse: %s\n' "$base" >&2
  exit 1
fi
mkdir -p "$assets" "$bin" "$base/go" "$base/node"

locked() {
  local component=$1 version=$2 source=$3 line n key hash
  while IFS= read -r line; do
    read -ra fields <<< "$line"
    n=${#fields[@]}
    (( n >= 5 )) || continue
    key="${fields[*]:0:n-4}"
    if [[ "$key" == "$component" && "${fields[n-3]}" == "$platform" ]]; then
      [[ "${fields[n-4]}" == "$version" && "${fields[n-1]}" == "$source" && "${fields[n-2]}" =~ ^[a-f0-9]{64}$ ]] || { printf 'Invalid lock entry: %s\n' "$line" >&2; return 1; }
      printf '%s' "${fields[n-2]}"
      return 0
    fi
  done < "$root/ci/checksums.lock"
  printf 'Missing checksum: %s/%s\n' "$component" "$platform" >&2
  return 1
}

fetch() {
  local name=$1 url=$2 sha=$3 actual
  if [[ ! -f "$assets/$name" ]]; then curl -fLsS --retry 3 -o "$assets/$name" "$url"; fi
  actual=$(shasum -a 256 "$assets/$name")
  [[ "${actual%% *}" == "$sha" ]] || { printf 'Downloaded byte checksum drift: %s expected %s actual %s\n' "$name" "$sha" "${actual%% *}" >&2; return 1; }
  printf 'Verified %s/%s %s %s\n' "$platform" "$name" "$sha" "$url"
}

if [[ -z "$only" ]]; then
for row in \
  'Buf CLI|1.73.0|bufbuild/buf|buf-Darwin-arm64.tar.gz|buf-Linux-x86_64.tar.gz|buf-Linux-aarch64.tar.gz|buf|buf/bin/buf' \
  'Cosign|3.1.3|sigstore/cosign|cosign-darwin-arm64|cosign-linux-amd64|cosign-linux-arm64|cosign|.' \
  'Docker Compose|5.5.1|docker/compose|docker-compose-darwin-aarch64|docker-compose-linux-x86_64|docker-compose-linux-aarch64|docker-compose|.' \
  'Hadolint|2.15.1|hadolint/hadolint|hadolint-macos-arm64|hadolint-linux-x86_64|hadolint-linux-arm64|hadolint|.' \
  'Kyverno controller and CLI|1.19.1|kyverno/kyverno|kyverno-cli_v1.19.1_darwin_arm64.tar.gz|kyverno-cli_v1.19.1_linux_x86_64.tar.gz|kyverno-cli_v1.19.1_linux_arm64.tar.gz|kyverno|kyverno' \
  'OpenTofu|1.12.6|opentofu/opentofu|tofu_1.12.6_darwin_arm64.tar.gz|tofu_1.12.6_linux_amd64.tar.gz|tofu_1.12.6_linux_arm64.tar.gz|tofu|tofu' \
  'Syft|1.52.0|anchore/syft|syft_1.52.0_darwin_arm64.tar.gz|syft_1.52.0_linux_amd64.tar.gz|syft_1.52.0_linux_arm64.tar.gz|syft|syft' \
  'Trivy|0.74.0|aquasecurity/trivy|trivy_0.74.0_macOS-ARM64.tar.gz|trivy_0.74.0_Linux-64bit.tar.gz|trivy_0.74.0_Linux-ARM64.tar.gz|trivy|trivy' \
  'golang-migrate|4.20.1|golang-migrate/migrate|migrate.darwin-arm64.tar.gz|migrate.linux-amd64.tar.gz|migrate.linux-arm64.tar.gz|migrate|migrate' \
  'gosec|2.29.0|securego/gosec|gosec_2.29.0_darwin_arm64.tar.gz|gosec_2.29.0_linux_amd64.tar.gz|gosec_2.29.0_linux_arm64.tar.gz|gosec|gosec' \
  'gitleaks|8.30.1|gitleaks/gitleaks|gitleaks_8.30.1_darwin_arm64.tar.gz|gitleaks_8.30.1_linux_x64.tar.gz|gitleaks_8.30.1_linux_arm64.tar.gz|gitleaks|gitleaks'; do
  IFS='|' read -r component version repo mac amd64 arm64 executable member <<< "$row"
  case "$platform" in darwin-arm64) asset=$mac ;; linux-amd64) asset=$amd64 ;; linux-arm64) asset=$arm64 ;; esac
  source="https://api.github.com/repos/$repo/releases/tags/v$version"
  sha=$(locked "$component" "$version" "$source")
  metadata=$(curl -fLsS --retry 3 "$source")
  publisher=$(jq -er --arg name "$asset" '[.assets[] | select(.name == $name) | .digest] | if length == 1 then .[0] else error("missing or duplicate official asset") end' <<< "$metadata")
  [[ "$publisher" == "sha256:$sha" ]] || { printf 'Publisher checksum drift: %s %s\n' "$source" "$asset" >&2; exit 1; }
  fetch "$asset" "https://github.com/$repo/releases/download/v$version/$asset" "$sha"
  if [[ "$member" == . ]]; then
    cp "$assets/$asset" "$bin/$executable"
  else
    tar -xOzf "$assets/$asset" "$member" > "$bin/$executable"
  fi
  chmod +x "$bin/$executable"
done
fi

for component in 'Go' 'Node.js' kind kubeconform Helm; do
  if [[ -n "$only" ]]; then
    case "$component" in
      Go) [[ "$only" == *,go,* ]] || continue ;;
      Node.js) [[ "$only" == *,node,* ]] || continue ;;
      *) continue ;;
    esac
  fi
  case "$component/$platform" in
    Go/darwin-arm64) asset=go1.27.5.darwin-arm64.tar.gz; version=1.27.5; source='https://go.dev/dl/?mode=json'; url="https://go.dev/dl/$asset" ;;
    Go/linux-amd64) asset=go1.27.5.linux-amd64.tar.gz; version=1.27.5; source='https://go.dev/dl/?mode=json'; url="https://go.dev/dl/$asset" ;;
    Go/linux-arm64) asset=go1.27.5.linux-arm64.tar.gz; version=1.27.5; source='https://go.dev/dl/?mode=json'; url="https://go.dev/dl/$asset" ;;
    Node.js/darwin-arm64) asset=node-v24.21.0-darwin-arm64.tar.xz; version=24.21.0; source='https://nodejs.org/dist/v24.21.0/SHASUMS256.txt'; url="https://nodejs.org/dist/v24.21.0/$asset" ;;
    Node.js/linux-amd64) asset=node-v24.21.0-linux-x64.tar.xz; version=24.21.0; source='https://nodejs.org/dist/v24.21.0/SHASUMS256.txt'; url="https://nodejs.org/dist/v24.21.0/$asset" ;;
    Node.js/linux-arm64) asset=node-v24.21.0-linux-arm64.tar.xz; version=24.21.0; source='https://nodejs.org/dist/v24.21.0/SHASUMS256.txt'; url="https://nodejs.org/dist/v24.21.0/$asset" ;;
    kind/*) asset="kind-$platform"; version=0.33.0; source="https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/$asset.sha256sum"; url="https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/$asset" ;;
    kubeconform/*) asset="kubeconform-$platform.tar.gz"; version=0.8.0; source='https://github.com/yannh/kubeconform/releases/download/v0.8.0/CHECKSUMS'; url="https://github.com/yannh/kubeconform/releases/download/v0.8.0/$asset" ;;
    Helm/*) asset="helm-v4.3.0-$platform.tar.gz"; version=4.3.0; source="https://get.helm.sh/$asset.sha256"; url="https://get.helm.sh/$asset" ;;
  esac
  sha=$(locked "$component" "$version" "$source")
  listing=$(curl -fLsS --retry 3 "$source")
  case "$component" in
    Go) publisher=$(jq -er --arg name "$asset" '[.[] | select(.version == "go1.27.5") | .files[] | select(.filename == $name) | .sha256] | if length == 1 then .[0] else error("missing Go archive") end' <<< "$listing") ;;
    Helm) publisher=$listing ;;
    *) [[ "$listing" == *"$sha  $asset"* ]] || { printf 'Publisher checksum missing: %s %s\n' "$source" "$asset" >&2; exit 1; }; publisher=$sha ;;
  esac
  [[ "$publisher" == "$sha" ]] || { printf 'Publisher checksum drift: %s %s\n' "$source" "$asset" >&2; exit 1; }
  fetch "$asset" "$url" "$sha"
  case "$component" in
    Go) tar -xzf "$assets/$asset" -C "$base/go" --strip-components=1 ;;
    Node.js) tar -xJf "$assets/$asset" -C "$base/node" --strip-components=1 ;;
    kind) cp "$assets/$asset" "$bin/kind"; chmod +x "$bin/kind" ;;
    kubeconform) tar -xOzf "$assets/$asset" kubeconform > "$bin/kubeconform"; chmod +x "$bin/kubeconform" ;;
    Helm) tar -xOzf "$assets/$asset" "$platform/helm" > "$bin/helm"; chmod +x "$bin/helm" ;;
  esac
done

printf 'VERSION_CHECK_ASSETS=%s\n' "$assets"
printf 'PATH=%s:%s:%s:$PATH\n' "$bin" "$base/go/bin" "$base/node/bin"
if [[ -n "${GITHUB_PATH:-}" ]]; then printf '%s\n' "$bin" "$base/go/bin" "$base/node/bin" >> "$GITHUB_PATH"; fi
if [[ -n "${GITHUB_ENV:-}" ]]; then printf 'VERSION_CHECK_ASSETS=%s\n' "$assets" >> "$GITHUB_ENV"; fi
if [[ -n "${GITHUB_ENV:-}" ]]; then printf 'VERSION_CHECK_HOME=%s\n' "$base" >> "$GITHUB_ENV"; fi
