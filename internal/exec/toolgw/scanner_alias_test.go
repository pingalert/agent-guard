package toolgw

import (
	"reflect"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/secretscan"
)

// TestToolgwAliasesSharedScanner proves the Tool Gateway uses the one shared rule set
//: every exported scanner name in this package is the secretscan one, not a
// copy. It lives here because internal/shared may not import internal/exec, even in tests.
func TestToolgwAliasesSharedScanner(t *testing.T) {
	// Compile-time identity: these assignments only compile if the types are identical.
	var scanner *secretscan.Scanner = NewSecretScanner()
	var finding secretscan.Finding = Finding{}
	var sanitizer secretscan.Sanitizer = Sanitizer{Scanner: scanner}
	_ = finding
	if reflect.TypeOf(SecretScanner{}) != reflect.TypeOf(secretscan.Scanner{}) ||
		reflect.TypeOf(Finding{}) != reflect.TypeOf(secretscan.Finding{}) ||
		reflect.TypeOf(sanitizer) != reflect.TypeOf(secretscan.Sanitizer{}) {
		t.Fatal("toolgw scanner types are not the secretscan types")
	}
	if Redacted != secretscan.Redacted || ErrUnsafeOutput != secretscan.ErrUnsafeOutput {
		t.Fatal("toolgw Redacted/ErrUnsafeOutput are not the secretscan values")
	}
	if !reflect.DeepEqual(NewSecretScanner(), secretscan.NewScanner()) {
		t.Fatal("NewSecretScanner does not return the shared default rule set")
	}
	const text = "AK" + "IAABCDEFGHIJKLMNOP and gh" + "p_abcdefghijklmnopqrstuvwxyz0123"
	if !reflect.DeepEqual(NewSecretScanner().Scan(text), secretscan.NewScanner().Scan(text)) {
		t.Fatal("toolgw and secretscan scans differ")
	}
}
