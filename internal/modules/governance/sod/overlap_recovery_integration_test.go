//go:build integration

package sod

import (
	"net/http"
	"testing"
	"time"
)

func TestOverlappingShortGrantHTTP(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := "01900000-0000-7000-8000-000000004401"
	subject := "01900000-0000-7000-8000-000000004402"
	start := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	d := 24 * time.Hour
	grant := func(at, end time.Time) (int, map[string]any) {
		h.clock.set(at)
		id := h.create(t, tenant, "operator", operator1, KindBreakGlass, map[string]any{"target_type": "agent", "target_id": subject, "reason": "QA overlapping short grant", "expires_at": end.Format(time.RFC3339Nano)}, "")
		code, out := h.decide(t, tenant, "change-approver", auditor1, id, "approve")
		t.Logf("at=%s expires=%s HTTP=%d reset=%v", at, end, code, out["chain_reset"])
		return code, out
	}
	for _, p := range [][2]time.Time{{start, start.Add(7 * d)}, {start.Add(d), start.Add(2 * d)}, {start.Add(36 * time.Hour), start.Add(2 * d)}} {
		if code, _ := grant(p[0], p[1]); code != http.StatusOK {
			t.Fatalf("eligible grant failed: %d", code)
		}
	}
	if code, out := grant(start.Add(9*d), start.Add(16*d)); code != http.StatusPreconditionFailed || out["code"] != "ERROR_CODE_V1_FAILED_PRECONDITION" || len(out["details"].([]any)) != 1 || out["details"].([]any)[0] != string(ReasonRenewalCap) {
		t.Fatalf("third renewal inside original grant's 7day gap allowed without security-lead: HTTP %d, want 412 break_glass_renewal_cap", code)
	}
}

// A successful security-lead reset replaces the old, longer connected frontier.
func TestOverlappingResetDiscardsFrontierHTTP(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := "01900000-0000-7000-8000-000000004411"
	subject := "01900000-0000-7000-8000-000000004412"
	start := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	grant := func(at, end time.Time, role, checker string) {
		h.clock.set(at)
		id := h.create(t, tenant, "operator", operator1, KindBreakGlass, map[string]any{"target_type": "agent", "target_id": subject, "reason": "overlap reset regression", "expires_at": end.Format(time.RFC3339Nano)}, "")
		code, out := h.decide(t, tenant, role, checker, id, "approve")
		if code != http.StatusOK {
			t.Fatalf("reset frontier grant = %d %v", code, out)
		}
	}
	grant(start, start.Add(7*day), "change-approver", auditor1)
	grant(start.Add(day), start.Add(2*day), "change-approver", auditor1)
	grant(start.Add(36*time.Hour), start.Add(2*day), "change-approver", auditor1)
	grant(start.Add(42*time.Hour), start.Add(2*day), "security-lead", secLead1)
	grant(start.Add(9*day), start.Add(16*day), "change-approver", auditor1)
}
