package agent

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestSponsorAdminRole (F8): only role admin re-sponsors a suspended agent or sets the grace.
func TestSponsorAdminRole(t *testing.T) {
	for role, want := range map[string]bool{
		"admin": true, "operator": false, "agent-owner": false, "reviewer": false, "adjudicator": false, "auditor": false,
		"security-lead": false, "change-approver": false, "system": false, "": false, "Admin": false,
	} {
		if got := sponsorAdmin(role); got != want {
			t.Fatalf("sponsorAdmin(%q) = %v, want %v", role, got, want)
		}
	}
}

func intPtr(n int) *int { return &n }

// TestSponsorPolicyValidation (F21): 1 and 720 pass validation; 0, 721 and a missing field are ErrInvalid
// before any database call; a non-admin is ErrForbidden before validation.
func TestSponsorPolicyValidation(t *testing.T) {
	svc := unitService(t, true)
	for _, bad := range []SponsorPolicyInput{{}, {GraceHours: intPtr(0)}, {GraceHours: intPtr(721)}, {GraceHours: intPtr(-1)}} {
		before := touchedDB.Load()
		if _, err := svc.SetSponsorPolicy(unitContext(t, "admin"), bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%+v: %v, want ErrInvalid", bad, err)
		}
		if touchedDB.Load() != before {
			t.Fatalf("%+v reached the database", bad)
		}
	}
	for _, good := range []int{1, MaxGraceHours, 720} {
		if _, err := svc.SetSponsorPolicy(unitContext(t, "admin"), SponsorPolicyInput{GraceHours: intPtr(good)}); errors.Is(err, ErrInvalid) || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("%d hours: %v, want it accepted (ErrUnavailable on the closed database)", good, err)
		}
	}
	before := touchedDB.Load()
	for _, role := range []string{"operator", "agent-owner"} {
		if _, err := svc.SetSponsorPolicy(unitContext(t, role), SponsorPolicyInput{GraceHours: intPtr(24)}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s: %v, want ErrForbidden", role, err)
		}
	}
	if touchedDB.Load() != before {
		t.Fatal("a non-admin PUT reached the database")
	}
	if MaxGraceHours != 720 {
		t.Fatalf("MaxGraceHours %d", MaxGraceHours)
	}
}

// TestSponsorshipArgsValidation (F25): the cascade methods refuse every malformed argument with ErrInvalid on a
// nil database (so before any database call).
func TestSponsorshipArgsValidation(t *testing.T) {
	const (
		tenant  = "01999999-0000-7000-8000-000000000001"
		cascade = "01999999-0000-7000-8000-0000000004c1"
		agentID = "01999999-0000-7000-8000-0000000004a1"
		sponsor = "01999999-0000-7000-8000-0000000004b1"
		other   = "01999999-0000-7000-8000-0000000004b2"
	)
	svc := NewService(nil)
	ctx := context.Background()
	for name, c := range map[string]struct {
		tenant, cascade, env, after string
		sponsors                    []string
	}{
		"tenant":       {"nope", cascade, "ci", "", []string{sponsor}},
		"tenant v4":    {"01999999-0000-4000-8000-000000000001", cascade, "ci", "", []string{sponsor}},
		"cascade":      {tenant, "nope", "ci", "", []string{sponsor}},
		"environment":  {tenant, cascade, "prod", "", []string{sponsor}},
		"no sponsors":  {tenant, cascade, "ci", "", nil},
		"102 sponsors": {tenant, cascade, "ci", "", slices.Repeat([]string{sponsor}, 102)},
		"bad sponsor":  {tenant, cascade, "ci", "", []string{sponsor, "nope"}},
		"cursor":       {tenant, cascade, "ci", "nope", []string{sponsor}},
		"cursor upper": {tenant, cascade, "ci", strings.ToUpper(agentID), []string{sponsor}},
	} {
		if _, err := svc.SuspendSponsoredPage(ctx, c.tenant, c.sponsors, c.cascade, c.env, c.after); !errors.Is(err, ErrInvalid) {
			t.Fatalf("SuspendSponsoredPage %s: %v, want ErrInvalid", name, err)
		}
	}
	// Valid arguments reach the (nil) database: ErrUnavailable, never ErrInvalid. A cascade brings the directory id and at
	// most 100 logins.
	for _, sponsors := range [][]string{{sponsor, other}, slices.Repeat([]string{sponsor}, 101)} {
		if _, err := svc.SuspendSponsoredPage(ctx, tenant, sponsors, cascade, "ci", agentID); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("SuspendSponsoredPage with %d sponsors: %v, want ErrUnavailable", len(sponsors), err)
		}
	}
	for name, args := range map[string][2]string{"tenant": {"nope", cascade}, "cascade": {tenant, "nope"}} {
		if _, err := svc.CascadeSuspensions(ctx, args[0], args[1]); !errors.Is(err, ErrInvalid) {
			t.Fatalf("CascadeSuspensions %s: %v", name, err)
		}
	}
	if _, err := svc.ClaimSponsorKills(ctx, "nope"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ClaimSponsorKills: %v", err)
	}
	for name, args := range map[string][3]string{
		"tenant": {"nope", agentID, cascade}, "agent": {tenant, "nope", cascade}, "cascade": {tenant, agentID, "nope"},
	} {
		if _, err := svc.NoteSponsorKillAttempt(ctx, args[0], args[1], args[2]); !errors.Is(err, ErrInvalid) {
			t.Fatalf("NoteSponsorKillAttempt %s: %v", name, err)
		}
		if err := svc.MarkSponsorKilled(ctx, args[0], args[1], args[2]); !errors.Is(err, ErrInvalid) {
			t.Fatalf("MarkSponsorKilled %s: %v", name, err)
		}
	}
	if _, err := svc.ClaimSponsorKills(ctx, tenant); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("valid ClaimSponsorKills: %v, want ErrUnavailable", err)
	}
}

// TestSponsorKillKeys: both key forms are valid outbox and kill-service keys, differ from each other and from
// another pair's, and keep their derivation (a change between an engage and its retry would create a second kill).
func TestSponsorKillKeys(t *testing.T) {
	const cascade, agentID = "01999999-0000-7000-8000-0000000004c1", "01999999-0000-7000-8000-0000000004a1"
	suspension, killKey := SuspensionKey(cascade, agentID), SponsorKillKey(cascade, agentID)
	if suspension != "deprovision:858b825a6c63838402c05152b344a0c15d5513f1aba71e87271522fbd476d148" {
		t.Fatalf("SuspensionKey = %s", suspension)
	}
	if killKey != "sponsor-kill:858b825a6c63838402c05152b344a0c15d5513f1aba71e87271522fbd476d148" {
		t.Fatalf("SponsorKillKey = %s", killKey)
	}
	outboxKey := regexp.MustCompile(`^[a-zA-Z0-9._:/-]+$`)
	for _, key := range []string{suspension, killKey} {
		if !outboxKey.MatchString(key) || !safeKey.MatchString(key) || keyLeak.MatchString(key) {
			t.Fatalf("key %s is not a safe idempotency key", key)
		}
		if strings.Contains(key, cascade) || strings.Contains(key, agentID) {
			t.Fatalf("key %s reveals an id", key)
		}
	}
	if suspension == killKey || SponsorKillKey(cascade, "01999999-0000-7000-8000-0000000004a2") == killKey {
		t.Fatal("keys collide")
	}
}

// TestSponsorErrorsMapTo412: both sentinels are FAILED_PRECONDITION with their own public message.
func TestSponsorErrorsMapTo412(t *testing.T) {
	for err, message := range map[error]string{ErrAgentSuspended: "agent is suspended pending a sponsor", ErrSponsorDeparted: "sponsor is a deprovisioned user"} {
		if status, code := StatusOf(err); status != 412 || code != "ERROR_CODE_V1_FAILED_PRECONDITION" {
			t.Fatalf("%v maps to %d %s", err, status, code)
		}
		if got := publicMessage(err); got != message {
			t.Fatalf("publicMessage(%v) = %q", err, got)
		}
	}
}
