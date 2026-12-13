package observe

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
)

// allowAllGate restores the toolgw default (allow) after a test wrote the process-wide registry.
type allowAllGate struct{}

func (allowAllGate) AllowPrivileged(context.Context, toolgw.Call) (bool, error) { return true, nil }

// TestInstallFromEnvDatabaseURLFile: the gate's own environment wiring accepts the DSN from
// TOOLGW_DATABASE_URL_FILE exactly as from TOOLGW_DATABASE_URL (sql.Open never dials), and an
// invalid *_FILE setting fails closed (deny-all gate, an error naming the variable).
func TestInstallFromEnvDatabaseURLFile(t *testing.T) {
	t.Cleanup(func() { _ = toolgw.RegisterObserveGate(allowAllGate{}) })
	const dsn = "postgres://tester:fixture-pw@127.0.0.1:5432/observe_unreachable?sslmode=disable"
	dir := t.TempDir()
	file := filepath.Join(dir, "database-url")
	if err := os.WriteFile(file, []byte(dsn+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	if err := installFromEnv(env(map[string]string{"TOOLGW_DATABASE_URL_FILE": file})); err != nil {
		t.Fatalf("pack off: %v", err)
	}
	if err := installFromEnv(env(map[string]string{"AGP_TOOLS_ENABLED": "true", "TOOLGW_DATABASE_URL": dsn})); err != nil {
		t.Fatalf("plain DSN: %v", err)
	}
	if err := installFromEnv(env(map[string]string{"AGP_TOOLS_ENABLED": "true", "TOOLGW_DATABASE_URL_FILE": file})); err != nil {
		t.Fatalf("DSN file: %v", err)
	}
	if err := installFromEnv(env(map[string]string{"AGP_TOOLS_ENABLED": "true"})); !errors.Is(err, ErrDatabaseNotConfigured) {
		t.Fatalf("no DSN: err = %v, want ErrDatabaseNotConfigured", err)
	}
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"both_set":   {map[string]string{"TOOLGW_DATABASE_URL": dsn, "TOOLGW_DATABASE_URL_FILE": file}, "both set"},
		"unreadable": {map[string]string{"TOOLGW_DATABASE_URL_FILE": filepath.Join(dir, "absent")}, "TOOLGW_DATABASE_URL_FILE is unreadable"},
	} {
		tc.env["AGP_TOOLS_ENABLED"] = "true"
		err := installFromEnv(env(tc.env))
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "fixture-pw") {
			t.Fatalf("%s: err = %v, want one saying %q without the DSN", name, err, tc.want)
		}
	}
}
