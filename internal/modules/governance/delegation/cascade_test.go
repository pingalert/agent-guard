package delegation

// the deprovision cascade's grant step skips authorize, so its own
// argument check is the boundary before the database (F39).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

const (
	cascadeTenant = "01999999-0000-7000-8000-0000000000a1"
	testLogin     = "01999999-0000-7000-8000-0000000000d1"
	cascadeID     = "01999999-0000-7000-8000-0000000000e1"
)

// TestRevokeGrantsPageValidation: every malformed argument is ErrInvalid before any database
// call; valid ones (the empty first-page cursor included) reach the database, which is absent
// here (ErrUnavailable). CascadeRevocations checks the same arguments.
func TestRevokeGrantsPageValidation(t *testing.T) {
	s := NewService(nil)
	ctx := context.Background()
	valid := []string{cascadeTenant, testLogin, cascadeID, "staging", ""}
	cases := map[string][]string{
		"tenant":            {"not-a-uuid", testLogin, cascadeID, "staging", ""},
		"tenant v4":         {"01999999-0000-4000-8000-0000000000a1", testLogin, cascadeID, "staging", ""},
		"principal":         {cascadeTenant, "", cascadeID, "staging", ""},
		"principal upper":   {cascadeTenant, "01999999-0000-7000-8000-0000000000D1", cascadeID, "staging", ""},
		"cascade":           {cascadeTenant, testLogin, "x", "staging", ""},
		"environment":       {cascadeTenant, testLogin, cascadeID, "prod", ""},
		"environment empty": {cascadeTenant, testLogin, cascadeID, "", ""},
		"cursor":            {cascadeTenant, testLogin, cascadeID, "staging", "00000000-0000-0000-0000-000000000000"},
		"cursor garbage":    {cascadeTenant, testLogin, cascadeID, "staging", "' OR true --"},
	}
	for name, args := range cases {
		if _, err := s.RevokeGrantsPage(ctx, args[0], args[1], args[2], args[3], args[4]); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: RevokeGrantsPage = %v, want ErrInvalid", name, err)
		}
	}
	for _, after := range []string{"", "01999999-0000-7000-8000-0000000000f1"} {
		if _, err := s.RevokeGrantsPage(ctx, valid[0], valid[1], valid[2], valid[3], after); !errors.Is(err, ErrUnavailable) {
			t.Errorf("valid arguments (cursor %q) = %v, want ErrUnavailable from the absent database", after, err)
		}
	}
	if _, err := s.CascadeRevocations(ctx, "not-a-uuid", testLogin, cascadeID); !errors.Is(err, ErrInvalid) {
		t.Errorf("CascadeRevocations malformed tenant = %v", err)
	}
	if _, err := s.CascadeRevocations(ctx, cascadeTenant, testLogin, cascadeID); !errors.Is(err, ErrUnavailable) {
		t.Errorf("CascadeRevocations valid = %v", err)
	}
	if got, want := cascadeKey(cascadeID, "01999999-0000-7000-8000-0000000000f1"),
		"deprovision:"+sha256Hex(cascadeID+":01999999-0000-7000-8000-0000000000f1"); got != want {
		t.Errorf("cascadeKey = %s, want %s", got, want)
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
