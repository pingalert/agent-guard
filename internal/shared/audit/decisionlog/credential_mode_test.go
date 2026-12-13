package decisionlog

import (
	"errors"
	"testing"
)

// TestNormalizeRefusesAnUnknownCredentialMode: credential_mode is one of its three modes or empty
// (NULL), as the column's CHECK (shared 0029) says; anything else is ErrInvalid before the insert, and an
// accepted mode is kept as given. The static mode alone is standing, and the standing column is NULL without
// a mode.
func TestNormalizeRefusesAnUnknownCredentialMode(t *testing.T) {
	for _, mode := range []string{"", CredentialModeTokenExchange, CredentialModeDynamicSecret, CredentialModeStatic} {
		e := validEntry()
		e.CredentialMode = mode
		got, err := normalize(e)
		if err != nil || got.CredentialMode != mode {
			t.Errorf("credential mode %q: kept %q, err %v", mode, got.CredentialMode, err)
		}
	}
	for _, mode := range []string{"standing", "Static", "static ", " token_exchange", "token-exchange", "vault", "none"} {
		e := validEntry()
		e.CredentialMode = mode
		if _, err := normalize(e); !errors.Is(err, ErrInvalid) {
			t.Errorf("credential mode %q: err = %v, want ErrInvalid", mode, err)
		}
	}
	if ValidCredentialMode("") {
		t.Fatal("the empty credential mode is a mode")
	}
	if !StandingCredential(CredentialModeStatic) || StandingCredential(CredentialModeTokenExchange) || StandingCredential(CredentialModeDynamicSecret) {
		t.Fatal("only the static mode is standing")
	}
	if standing("") != nil || standing(CredentialModeStatic) != true || standing(CredentialModeTokenExchange) != false {
		t.Fatalf("standing column: %v %v %v", standing(""), standing(CredentialModeStatic), standing(CredentialModeTokenExchange))
	}
}
