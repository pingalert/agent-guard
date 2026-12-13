package toolgw

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCredentialFromEnv: the *_FILE variant of a tool-gw credential. Unset keeps the plain
// value untouched; both forms, an unreadable file, an empty file and an oversized file are
// errors that name the variable and never carry the value.
func TestCredentialFromEnv(t *testing.T) {
	const name = "TOOLGW_VALKEY_PASSWORD"
	dir := t.TempDir()
	write := func(file, content string) string {
		t.Helper()
		path := filepath.Join(dir, file)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	const secret = "s3cr3t-value-from-a-file"

	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{"neither", map[string]string{}, ""},
		{"plain_only", map[string]string{name: "plain-value"}, "plain-value"},
		{"plain_is_not_trimmed", map[string]string{name: " plain value \n"}, " plain value \n"},
		{"file_only", map[string]string{name + "_FILE": write("a", secret)}, secret},
		{"file_trailing_newline", map[string]string{name + "_FILE": write("b", secret+"\n")}, secret},
		{"file_crlf", map[string]string{name + "_FILE": write("c", secret+"\r\n")}, secret},
		{"file_inner_space_kept", map[string]string{name + "_FILE": write("d", "two words\n")}, "two words"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CredentialFromEnv(env(tc.env), name)
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{"both_set", map[string]string{name: "plain-value", name + "_FILE": write("e", secret)}, "both set"},
		{"both_set_file_missing", map[string]string{name: "plain-value", name + "_FILE": filepath.Join(dir, "absent")}, "both set"},
		{"missing_file", map[string]string{name + "_FILE": filepath.Join(dir, "absent")}, name + "_FILE is unreadable"},
		{"directory", map[string]string{name + "_FILE": dir}, name + "_FILE is unreadable"},
		{"empty_file", map[string]string{name + "_FILE": write("f", "")}, name + "_FILE is empty"},
		{"blank_file", map[string]string{name + "_FILE": write("g", " \n\n")}, name + "_FILE is empty"},
		{"oversized_file", map[string]string{name + "_FILE": write("h", strings.Repeat("x", maxCredentialFileBytes+1))}, name + "_FILE is too large"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CredentialFromEnv(env(tc.env), name)
			if err == nil || got != "" {
				t.Fatalf("accepted: %q", got)
			}
			if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), name) {
				t.Fatalf("error %q does not say %q", err, tc.want)
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "plain-value") || strings.Contains(err.Error(), dir) {
				t.Fatalf("error carries a value or a path: %q", err)
			}
		})
	}
}

// TestKillRegisterPasswordFile: the kill poller's Valkey password may come from
// TOOLGW_KILL_VALKEY_PASSWORD_FILE. A readable file installs the shared poller exactly as
// the plain variable does; both forms, an unreadable file or an empty file are the invalid
// configuration that installs the deny-all poller (nothing executes).
func TestKillRegisterPasswordFile(t *testing.T) {
	f := newKillFabric(t)
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "kill-public.pem")
	if err := os.WriteFile(keyFile, f.pubPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	passwordFile := filepath.Join(dir, "kill-valkey-password")
	if err := os.WriteFile(passwordFile, []byte("fixture-password-from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyFile := filepath.Join(dir, "empty")
	if err := os.WriteFile(emptyFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	base := map[string]string{
		"AGP_TOOLS_ENABLED":           "true",
		"TOOLGW_KILL_VALKEY_ADDR":     "127.0.0.1:1",
		"TOOLGW_KILL_KEY_ID":          f.keyID,
		"TOOLGW_KILL_PUBLIC_KEY_FILE": keyFile,
		"TOOLGW_KILL_FALLBACK_DIR":    f.dir,
	}
	env := func(over map[string]string) func(string) string {
		return func(k string) string {
			if v, ok := over[k]; ok {
				return v
			}
			return base[k]
		}
	}
	t.Run("file", func(t *testing.T) {
		installTestHooks(t)
		if err := installKillFromEnv(env(map[string]string{"TOOLGW_KILL_VALKEY_PASSWORD_FILE": passwordFile})); err != nil {
			t.Fatal(err)
		}
		if _, ok := current().kill.(SharedKillPoller); !ok {
			t.Fatalf("kill hook = %T, want the shared poller", current().kill)
		}
	})
	for name, tc := range map[string]struct {
		over map[string]string
		want string
	}{
		"both_set":   {map[string]string{"TOOLGW_KILL_VALKEY_PASSWORD": "fixture-password", "TOOLGW_KILL_VALKEY_PASSWORD_FILE": passwordFile}, "both set"},
		"unreadable": {map[string]string{"TOOLGW_KILL_VALKEY_PASSWORD_FILE": filepath.Join(dir, "absent")}, "TOOLGW_KILL_VALKEY_PASSWORD_FILE is unreadable"},
		"empty":      {map[string]string{"TOOLGW_KILL_VALKEY_PASSWORD_FILE": emptyFile}, "TOOLGW_KILL_VALKEY_PASSWORD_FILE is empty"},
	} {
		t.Run(name, func(t *testing.T) {
			installTestHooks(t)
			err := installKillFromEnv(env(tc.over))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one saying %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "fixture-password") {
				t.Fatalf("error carries the password: %v", err)
			}
			if _, ok := current().kill.(denyAllKill); !ok {
				t.Fatalf("kill hook = %T, want denyAllKill", current().kill)
			}
		})
	}
}
