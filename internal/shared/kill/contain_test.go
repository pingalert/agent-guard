package kill

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// refusingConnector is a database that counts its connection attempts and refuses every one.
type refusingConnector struct{ dials *int }

func (c refusingConnector) Connect(context.Context) (driver.Conn, error) {
	*c.dials++
	return nil, errors.New("no database")
}

func (refusingConnector) Driver() driver.Driver { return nil }

// TestContainmentHelpers: two containment keys of one kill and target differ (a fresh
// nonce each) and share the kill-to-target prefix, which differs for another kill or target; a key is a
// valid idempotency key; the kill id digest is its hex SHA-256; a decision is named as the Guard names
// it; Empty counts every kind.
func TestContainmentHelpers(t *testing.T) {
	const k1, k2, r1, r2 = "01999999-0000-7000-8000-0000000c0001", "01999999-0000-7000-8000-0000000c0002",
		"01999999-0000-7000-8000-0000000c0101", "01999999-0000-7000-8000-0000000c0102"
	key, err := ContainmentKey(k1, r1)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ContainmentKey(k1, r1)
	if err != nil {
		t.Fatal(err)
	}
	prefix := ContainmentPrefix(k1, r1)
	if key == again || !strings.HasPrefix(key, prefix+":") || !strings.HasPrefix(again, prefix+":") {
		t.Fatalf("keys %s and %s: want two distinct keys under the prefix %s", key, again, prefix)
	}
	if prefix == ContainmentPrefix(k1, r2) || prefix == ContainmentPrefix(k2, r1) {
		t.Fatalf("containment prefixes are not one per kill and target: %s", prefix)
	}
	if !regexp.MustCompile(`^kill-contain:[0-9a-f]{64}:[0-9a-f]{32}$`).MatchString(key) || !safeKey.MatchString(key) || keyLeak.MatchString(key) {
		t.Fatalf("containment key %q is not a valid idempotency key", key)
	}
	sum := sha256.Sum256([]byte(k1))
	if IDDigest(k1) != hex.EncodeToString(sum[:]) {
		t.Fatalf("IDDigest = %s", IDDigest(k1))
	}
	for d, want := range map[Decision]string{
		{Denied: true, Scope: ScopeAgent}:                        ReasonKillSwitch,
		{Denied: true, Scope: ScopeAgent, Upstream: true}:        ReasonKilledUpstream,
		{Denied: true, Scope: ScopeAgentVersion, Unproven: true}: ReasonVersionUnproven,
	} {
		if got := ReasonOf(d); got != want {
			t.Errorf("ReasonOf(%+v) = %s, want %s", d, got, want)
		}
	}
	for c, empty := range map[Containment]bool{{}: true, {ApprovalsExpired: 1}: false, {ApprovalResumesFailed: 1}: false, {RunsCancelled: 1}: false} {
		if c.Empty() != empty {
			t.Errorf("%+v.Empty() = %v", c, !empty)
		}
	}
}

// TestRecordContainmentFailsClosed: without a database, or without a tenant bound to ctx,
// LiveKills is ErrUnavailable, never an empty list; RecordContainment writes nothing for an empty
// containment, and a non-empty one is ErrUnavailable without a database, and without touching the
// database when ctx binds no tenant or another tenant than the kill's.
func TestRecordContainmentFailsClosed(t *testing.T) {
	bound, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := LiveKills(bound, nil, time.Now()); got != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("LiveKills without a database = %v %v", got, err)
	}
	if got, err := LiveKills(context.Background(), nil, time.Now()); got != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("LiveKills without a tenant = %v %v", got, err)
	}
	record := KillRecord{ID: "01999999-0000-7000-8000-0000000c0001", TenantID: tenantA, Scope: ScopeTenant, ScopeID: tenantA}
	if err := RecordContainment(bound, nil, record, Containment{}, time.Now()); err != nil {
		t.Fatalf("empty containment = %v, want nil and no write", err)
	}
	if err := RecordContainment(bound, nil, record, Containment{RunsCancelled: 1}, time.Now()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("containment without a database = %v, want ErrUnavailable", err)
	}
	dials := 0
	db := sql.OpenDB(refusingConnector{dials: &dials})
	defer db.Close()
	other := record
	other.TenantID, other.ScopeID = tenantB, tenantB
	for name, ctx := range map[string]context.Context{"another tenant": bound, "no tenant": context.Background()} {
		if err := RecordContainment(ctx, db, other, Containment{RunsCancelled: 1}, time.Now()); !errors.Is(err, ErrUnavailable) || dials != 0 {
			t.Fatalf("containment of tenant B under %s = %v after %d connection attempts, want ErrUnavailable before any", name, err, dials)
		}
	}
	if err := RecordContainment(bound, db, record, Containment{RunsCancelled: 1}, time.Now()); !errors.Is(err, ErrUnavailable) || dials == 0 {
		t.Fatalf("containment of the bound tenant = %v after %d connection attempts, want ErrUnavailable from the database", err, dials)
	}
}
