package govbuild

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/govsnapshot"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	unitTenantA = "01990000-0000-7000-8000-0000000000a1"
	unitTenantB = "01990000-0000-7000-8000-0000000000b1"
	unitAgent1  = "01990000-0000-7000-8000-0000000000c1"
	unitAgent2  = "01990000-0000-7000-8000-0000000000c2"
	unitUser    = "01990000-0000-7000-8000-0000000000d1"
)

func unitCtx(t *testing.T, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// TestBegin: Build refuses before any read a context without the tenant or with another, no transaction and no
// build time; built_at is the build time in UTC whole seconds.
func TestBegin(t *testing.T) {
	at := time.Date(2026, 12, 7, 10, 11, 12, 345678901, time.FixedZone("UTC+1", 3600))
	tx := &sql.Tx{} // begin only checks that there is one
	for _, c := range []struct {
		name    string
		ctx     context.Context
		tx      *sql.Tx
		builtAt time.Time
	}{
		{"no tenant in the context", context.Background(), tx, at},
		{"the context of another tenant", unitCtx(t, unitTenantB), tx, at},
		{"no transaction", unitCtx(t, unitTenantA), nil, at},
		{"no build time", unitCtx(t, unitTenantA), tx, time.Time{}},
	} {
		if _, err := begin(c.ctx, c.tx, unitTenantA, c.builtAt); !errors.Is(err, ErrBinding) {
			t.Errorf("%s: err = %v, want ErrBinding", c.name, err)
		}
	}
	got, err := begin(unitCtx(t, unitTenantA), tx, unitTenantA, at)
	want := time.Date(2026, 12, 7, 9, 11, 12, 0, time.UTC)
	if err != nil || !got.Equal(want) || got.Location() != time.UTC {
		t.Errorf("built_at = %v (%v), want %v: UTC, whole seconds", got, err, want)
	}
}

// TestTxState: only a transaction bound to the tenant, read-only, repeatable read or serializable, under a login
// that does not bypass RLS is bound.
func TestTxState(t *testing.T) {
	good := txState{tenant: unitTenantA, readOnly: "on", isolation: "repeatable read"}
	serializable := good
	serializable.isolation = "serializable"
	for name, s := range map[string]txState{"repeatable read": good, "serializable": serializable} {
		if !s.bound(unitTenantA) {
			t.Errorf("control, %s: not bound", name)
		}
	}
	for name, s := range map[string]txState{
		"another tenant":            {tenant: unitTenantB, readOnly: "on", isolation: "repeatable read"},
		"unbound":                   {tenant: "", readOnly: "on", isolation: "repeatable read"},
		"writable":                  {tenant: unitTenantA, readOnly: "off", isolation: "repeatable read"},
		"read committed":            {tenant: unitTenantA, readOnly: "on", isolation: "read committed"},
		"a login that bypasses RLS": {tenant: unitTenantA, readOnly: "on", isolation: "repeatable read", bypass: true},
	} {
		if s.bound(unitTenantA) {
			t.Errorf("%s: bound", name)
		}
	}
}

// TestWithin: a kind at its bound passes; one row over is a SizeError naming the kind, which is govsnapshot.ErrSize.
func TestWithin(t *testing.T) {
	if err := within("agents", 2, 2); err != nil {
		t.Errorf("at the bound: %v", err)
	}
	err := within("delegations", 3, 2)
	var size *SizeError
	if !errors.As(err, &size) || size.Kind != "delegations" || size.Max != 2 || !errors.Is(err, govsnapshot.ErrSize) {
		t.Errorf("over the bound: %v, want a SizeError of delegations that is ErrSize", err)
	}
}

// TestBounds: the builder's bounds are the library's.
func TestBounds(t *testing.T) {
	if bounds.toolVersions != govsnapshot.MaxToolVersions || bounds.delegations != govsnapshot.MaxDelegations || bounds.agents != govsnapshot.MaxAgents {
		t.Errorf("bounds %+v are not the library's", bounds)
	}
}

// TestVersionOf: R5's range rule.
func TestVersionOf(t *testing.T) {
	for in, want := range map[int64]int{-1: 0, 0: 0, 1: 1, policyversion.MaxVersion: policyversion.MaxVersion, policyversion.MaxVersion + 1: 0} {
		if got := versionOf(in); got != want {
			t.Errorf("versionOf(%d) = %d, want %d", in, got, want)
		}
	}
}

func unitKinds() govsnapshot.Kinds {
	row := "2026-12-07T09:00:00.000000Z"
	return govsnapshot.Kinds{
		ToolVersions: []govsnapshot.ToolVersion{
			{Name: "repo.fetch_url", Ordinal: 2, JSONSchema: json.RawMessage(`{"type": "object", "properties": {}}`), BaseRisk: "high",
				Reversibility: "irreversible", Environments: []string{"hybrid-dp"}, Pending: true, Output: govsnapshot.OutputAttributes{Classification: "secret"}},
			{Name: "repo.fetch_url", Ordinal: 1, JSONSchema: json.RawMessage(`{"type": "object"}`), BaseRisk: "low",
				Reversibility: "reversible", Environments: []string{"local"}, Output: govsnapshot.OutputAttributes{Classification: "secret"}},
		},
		Delegations: []govsnapshot.Delegation{{ID: unitUser, Grantor: unitUser, Grantee: unitAgent1, Capabilities: []string{"repo.fetch_url"},
			Environments: []string{"hybrid-dp"}, NotBefore: row, ExpiresAt: row, ChainDepth: 1, Sponsor: unitUser, State: "active", CreatedAt: row}},
		Agents:      []govsnapshot.Agent{{ID: unitAgent2, Sponsor: unitUser}, {ID: unitAgent1, Sponsor: unitUser}},
		TrustScores: []govsnapshot.TrustScore{{AgentID: unitAgent1, TrustScore: 70}},
	}
}

// TestAssemble: the snapshot carries the schema, the tenant and built_at, and sequence 0 (the publisher's to set); its
// digest is the library's content digest, which ignores sequence and built_at and changes with any row; a repeated
// key in a kind refuses the whole snapshot; an empty tenant has a snapshot.
func TestAssemble(t *testing.T) {
	at := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	snap, digest, err := assemble(unitTenantA, at, unitKinds())
	if err != nil {
		t.Fatal(err)
	}
	if snap.Schema != govsnapshot.SnapshotSchema || snap.TenantID != unitTenantA || !snap.BuiltAt.Equal(at) || snap.Sequence != 0 {
		t.Errorf("snapshot %q %q %v sequence %d, want the schema, the tenant, built_at and sequence 0", snap.Schema, snap.TenantID, snap.BuiltAt, snap.Sequence)
	}
	other := snap
	other.Sequence, other.BuiltAt = 7, at.Add(time.Hour)
	if want, err := govsnapshot.ContentDigest(other); err != nil || digest != want {
		t.Errorf("digest %q, want the content digest %q (%v)", digest, want, err)
	}
	changed := unitKinds()
	changed.TrustScores[0].TrustScore = 71
	if _, d, err := assemble(unitTenantA, at, changed); err != nil || d == digest {
		t.Errorf("a changed trust score keeps the digest %q (%v)", d, err)
	}
	repeated := unitKinds()
	repeated.Agents = append(repeated.Agents, repeated.Agents[0])
	if _, _, err := assemble(unitTenantA, at, repeated); !errors.Is(err, govsnapshot.ErrMalformed) {
		t.Errorf("a repeated agent id: err = %v, want ErrMalformed", err)
	}
	if _, d, err := assemble(unitTenantA, at, govsnapshot.Kinds{}); err != nil || d == "" {
		t.Errorf("an empty tenant: %q %v", d, err)
	}
}
