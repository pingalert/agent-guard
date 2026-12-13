package kill

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// tenant suspension through the kill path. A tenant whose lifecycle state (tenants.state, shared
// migrations 0001 and 0006) is anything but active has one lifecycle entry: a tenant-scope entry computed
// from that state wherever the tenant's kills are read, never stored. The publisher adds it to the signed
// snapshot (PostgresRecords.WithSnapshot), so every gateway, hybrid ones included, refuses the tenant's calls
// with no code of its own; control-api's checkers (PostgresChecker, TxChecker) add it to the kills they read,
// so the model gateway, PeerCall creation, run start, the runtime and HITL refuse them at once. The guard
// names its refusal tenant_suspended. Being no kill_records row, the kill API never lists, shows,
// acknowledges or re-enables it: resuming the tenant removes it, with no kill-recovery maker-checker (ruling
//).

// LifecyclePrincipal is the fixed actor of every lifecycle entry: the tenant lifecycle itself. It never
// authenticates and writes no row.
const LifecyclePrincipal = "00000000-0000-7000-8000-000000004179"

// LifecycleEntryID is the id of tenantID's lifecycle entry: derived from the tenant alone, in a domain no kill
// id (KillID) is derived in, and UUIDv7-shaped as KillID is.
func LifecycleEntryID(tenantID string) string {
	sum := sha256.Sum256([]byte("ent-harness/kill/tenant-lifecycle/v1:" + tenantID))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// LifecycleEntry is tenantID's lifecycle entry for a tenant not active since since (its state_changed_at).
func LifecycleEntry(tenantID string, since time.Time) KillRecord {
	return KillRecord{ID: LifecycleEntryID(tenantID), TenantID: tenantID, Scope: ScopeTenant, ScopeID: tenantID,
		Reason: ReasonTenantSuspended, ActorPrincipalID: LifecyclePrincipal, CreatedAt: since.UTC()}
}

// lifecycleEntries reads tenantID's lifecycle state on tx and returns its lifecycle entry when that state is
// not active. An active tenant, and a tenant tx sees no row of, have none. lock takes the tenant row FOR SHARE
// (tenancy.LifecycleStateTx). A read that fails is ErrUnavailable.
func lifecycleEntries(ctx context.Context, tx *sql.Tx, tenantID string, lock bool) ([]KillRecord, error) {
	state, since, found, err := tenancy.LifecycleStateTx(ctx, tx, tenantID, lock)
	if err != nil {
		return nil, ErrUnavailable
	}
	if !found || state == tenancy.LifecycleActive {
		return nil, nil
	}
	return []KillRecord{LifecycleEntry(tenantID, since)}, nil
}

// AdmitTx is lifecycle admission on a starter's own read-write transaction, bound to the tenant ctx carries
//: it reads the tenant's state with the row FOR SHARE, so no start commits after a suspend of the
// tenant commits. It returns nil for an active tenant (and one tx sees no row of), a *DeniedError
// (tenant_suspended, the lifecycle entry's id, scope tenant) for any other state, and ErrGuardUnavailable when
// it cannot decide: no transaction, ctx binding no tenant or another one than tenantID, or a failed read.
func AdmitTx(ctx context.Context, tx *sql.Tx, tenantID string) error {
	scope, ok := tenancy.FromContext(ctx)
	if tx == nil || !ok || tenantID == "" || scope.TenantID != tenantID {
		return ErrGuardUnavailable
	}
	entries, err := lifecycleEntries(ctx, tx, tenantID, true)
	if err != nil {
		return ErrGuardUnavailable
	}
	if len(entries) == 0 {
		return nil
	}
	return &DeniedError{Reason: ReasonTenantSuspended, KillID: entries[0].ID, Scope: ScopeTenant}
}
