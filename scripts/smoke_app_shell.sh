#!/usr/bin/env bash
set -euo pipefail

if [[ -n ${GITHUB_RUN_ID:-} ]]; then
  if [[ ! $GITHUB_RUN_ID =~ ^[0-9]+$ || ! ${GITHUB_RUN_ATTEMPT:-} =~ ^[0-9]+$ || ! ${APP_SHELL_SMOKE_RUNNER:-} =~ ^[a-z0-9.-]+$ ]]; then
    printf 'invalid CI smoke scope\n' >&2
    exit 2
  fi
  scope="ci-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}-${APP_SHELL_SMOKE_RUNNER}"
else
  scope="local-$$"
fi
backend="app-shell-${scope}-backend"
ui="app-shell-${scope}-ui"
owner_label=agent-guard.app-shell.smoke-owner
image="app-shell-smoke-${scope}"
if [[ $scope == local-* ]]; then
  backend_network=(-p 127.0.0.1:18082:18082)
  ui_network=(-p 127.0.0.1:3301:3301)
  api_url=http://host.docker.internal:18082/api/v1/packs
else
  backend_network=(--network host)
  ui_network=(--network host)
  api_url=http://127.0.0.1:18082/api/v1/packs
fi

for name in "$backend" "$ui"; do
  if docker inspect "$name" >/dev/null 2>&1; then
    printf 'refusing existing Docker container: %s\n' "$name" >&2
    exit 1
  fi
done

backend_armed=0
ui_armed=0
cleanup_owned() {
  local name=$1 label
  label=$(docker inspect --format '{{ index .Config.Labels "agent-guard.app-shell.smoke-owner" }}' "$name" 2>/dev/null) || return 0
  if [[ $label != "$scope" ]]; then
    printf 'refusing to remove unowned Docker container: %s\n' "$name" >&2
    return 1
  fi
  docker rm -f "$name" >/dev/null
}
cleanup() {
  local status=$? cleanup_status
  trap - EXIT
  set +e
  if (( ui_armed )); then
    cleanup_owned "$ui"
    cleanup_status=$?
    if (( status == 0 && cleanup_status != 0 )); then status=$cleanup_status; fi
  fi
  if (( backend_armed )); then
    cleanup_owned "$backend"
    cleanup_status=$?
    if (( status == 0 && cleanup_status != 0 )); then status=$cleanup_status; fi
  fi
  exit "$status"
}
trap cleanup EXIT

docker build -f ui/Dockerfile ui --tag "$image"
backend_armed=1
docker run -d --rm --name "$backend" --label "$owner_label=$scope" "${backend_network[@]}" docker.io/library/node:24.21.0@sha256:64af3819f9275802414d7cdc38c27e9d82bd564dec4d4da87d008255d36c63b4 node -e 'require("http").createServer((req,res)=>{res.setHeader("Content-Type","application/json");res.end(JSON.stringify({packs:[{pack_id:"agp.graph",label:"Capability graph",href:"/agents/graph",enabled:true}]}))}).listen(18082,"0.0.0.0")' >/dev/null
ui_armed=1
docker run -d --rm --name "$ui" --label "$owner_label=$scope" "${ui_network[@]}" -e PORT=3301 -e "CONTROL_API_URL=$api_url" "$image" >/dev/null
if ! curl --fail --silent --retry 10 --retry-delay 1 --retry-connrefused http://127.0.0.1:18082/api/v1/packs >/dev/null; then
  printf 'mock backend not ready\n' >&2
  exit 1
fi
if ! curl --fail --silent --retry 10 --retry-delay 1 --retry-connrefused http://127.0.0.1:3301/login >/dev/null; then
  printf 'production-mode UI not ready\n' >&2
  exit 1
fi
PRODUCTION_SMOKE_URL=http://127.0.0.1:3301 corepack pnpm --dir ui exec playwright test e2e/pack-off.spec.ts --project=chromium
