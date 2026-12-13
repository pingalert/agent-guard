package hitl

// the deprovision cascade's approval step skips authorize, so its own
// argument check is the boundary before the database (F39).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

const (
	settleTenant  = "01999999-0000-7000-8000-0000000000a1"
	settleLogin   = "01999999-0000-7000-8000-0000000000d1"
	settleCascade = "01999999-0000-7000-8000-0000000000e1"
	settleRow     = "01999999-0000-7000-8000-0000000000f1"
)

// TestSettleRequestsPageValidation: every malformed argument is ErrInvalid before any database
// call; valid ones (the empty first-page cursor included) reach the database, which is absent
// here (ErrUnavailable). CascadeSettlements checks the same ids. ownsCascadeEvent accepts only
// this cascade's own expiry or resume of the row.
func TestSettleRequestsPageValidation(t *testing.T) {
	s := NewService(nil)
	ctx := context.Background()
	cases := map[string][]string{
		"tenant":            {"not-a-uuid", settleLogin, settleCascade, "staging", ""},
		"tenant v4":         {"01999999-0000-4000-8000-0000000000a1", settleLogin, settleCascade, "staging", ""},
		"principal":         {settleTenant, "", settleCascade, "staging", ""},
		"principal upper":   {settleTenant, "01999999-0000-7000-8000-0000000000D1", settleCascade, "staging", ""},
		"cascade":           {settleTenant, settleLogin, "x", "staging", ""},
		"environment":       {settleTenant, settleLogin, settleCascade, "prod", ""},
		"environment empty": {settleTenant, settleLogin, settleCascade, "", ""},
		"cursor":            {settleTenant, settleLogin, settleCascade, "staging", "00000000-0000-0000-0000-000000000000"},
		"cursor garbage":    {settleTenant, settleLogin, settleCascade, "staging", "' OR true --"},
	}
	for name, args := range cases {
		if _, err := s.SettleRequestsPage(ctx, args[0], args[1], args[2], args[3], args[4]); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: SettleRequestsPage = %v, want ErrInvalid", name, err)
		}
	}
	for _, after := range []string{"", settleRow} {
		if _, err := s.SettleRequestsPage(ctx, settleTenant, settleLogin, settleCascade, "staging", after); !errors.Is(err, ErrUnavailable) {
			t.Errorf("valid arguments (cursor %q) = %v, want ErrUnavailable from the absent database", after, err)
		}
	}
	if _, err := s.CascadeSettlements(ctx, settleTenant, "nope", settleCascade); !errors.Is(err, ErrInvalid) {
		t.Errorf("CascadeSettlements malformed principal = %v", err)
	}
	if _, err := s.CascadeSettlements(ctx, settleTenant, settleLogin, settleCascade); !errors.Is(err, ErrUnavailable) {
		t.Errorf("CascadeSettlements valid = %v", err)
	}
	sum := sha256.Sum256([]byte(settleCascade + ":" + settleRow))
	if got := cascadeKey(settleCascade, settleRow); got != "deprovision:"+hex.EncodeToString(sum[:]) {
		t.Errorf("cascadeKey = %s", got)
	}
	hash := cascadeRequestHash(settleCascade)
	for _, eventType := range []string{EventExpired, EventResumed} {
		if !ownsCascadeEvent(eventType, settleRow, hash, settleRow, hash) {
			t.Errorf("own %s refused", eventType)
		}
	}
	for name, got := range map[string]bool{
		"another type":    ownsCascadeEvent(EventApproved, settleRow, hash, settleRow, hash),
		"delegation type": ownsCascadeEvent("agp.delegation.created", settleRow, hash, settleRow, hash),
		"another row":     ownsCascadeEvent(EventExpired, settleLogin, hash, settleRow, hash),
		"another hash":    ownsCascadeEvent(EventExpired, settleRow, cascadeRequestHash(settleLogin), settleRow, hash),
		"no hash":         ownsCascadeEvent(EventExpired, settleRow, "", settleRow, hash),
	} {
		if got {
			t.Errorf("%s: a foreign event counted as this cascade's", name)
		}
	}
}
