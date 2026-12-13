#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
compose=(python3 "$root/scripts/local_compose.py")

# The one demo tenant is written into the
# real tenancy tables (migrations/0001_tenancy, 0006_tenant_lifecycle) by the superuser, after the
# migrate one-shot. Idempotent by primary key; it creates and drops nothing. The tenant is the OIDC
# mock's tenant claim (deploy/local/oidc-mock/config.yaml). The lifecycle audit rows that
# tenancy onboarding writes are absent for it.
seed_plan() {
  cat <<'SQL'
BEGIN;
INSERT INTO organizations (id, name, tenant_id)
VALUES ('018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4f', 'Demo Organization', '018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d') ON CONFLICT (id) DO NOTHING;
INSERT INTO tenants (id, organization_id, slug, state, tenant_id, lifecycle_revision, state_changed_at)
VALUES ('018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d', '018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4f', 'demo', 'active', '018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d', 1, now()) ON CONFLICT (id) DO NOTHING;
COMMIT;
SQL
}

case "${1:-}" in
  --plan) seed_plan;;
  --check-env) "${compose[@]}" check-env;;
  --init-env) "${compose[@]}" init-env;;
  '')
    "${compose[@]}" check-env
    running=$("${compose[@]}" ps --status running --services)
    if ! grep -qx postgres <<<"$running"; then
      printf '%s\n' 'local postgres unavailable; run make up; docker-compose ps for diagnostics' >&2
      exit 1
    fi
    seed_plan | "${compose[@]}" exec -T postgres \
      psql -X -q -v ON_ERROR_STOP=1 -U postgres -d local_preview
    printf '%s\n' 'demo tenant seed applied'
    # The demo bucket, when MinIO runs (object-store or demo profile).
    if grep -qx minio <<<"$running"; then
      "${compose[@]}" ensure-bucket
    fi
    ;;
  *) printf '%s\n' 'usage: seed_dev.sh [--plan|--check-env|--init-env]' >&2; exit 2;;
esac
