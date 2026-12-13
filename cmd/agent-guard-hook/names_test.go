package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TestConfigReadsOnlyTheAgentGuardVariables pins the renamed environment (D-11: no alias): the hook reads
// AGENT_GUARD_* and no variable under the old prefix. For each variable the hook reads, setting it only under its
// old-prefix twin leaves the configuration and the error exactly as leaving it unset does, and an environment that
// sets only the old names configures nothing. The old prefix is built by concatenation, so that no old name is
// written here.
func TestConfigReadsOnlyTheAgentGuardVariables(t *testing.T) {
	env := testEnv(t, "https://gateway.example")
	if _, err := loadConfig(env); err != nil {
		t.Fatalf("AGENT_GUARD_* configuration: %v", err)
	}
	oldPrefix := "E" + "H_"
	// a value for every variable the hook reads, none of them its default (AGENT_GUARD_STATE_DIR is read only
	// without a run id: TestStateDirectoryIsNamedAfterTheHook covers its twin)
	values := map[string]string{
		"AGENT_GUARD_GATEWAY_URL": env("AGENT_GUARD_GATEWAY_URL"), "AGENT_GUARD_AGENT_TOKEN_FILE": env("AGENT_GUARD_AGENT_TOKEN_FILE"),
		"AGENT_GUARD_TENANT_ID": testTenant, "AGENT_GUARD_AGENT_ID": testAgent, "AGENT_GUARD_AGENT_VERSION_ID": testVersion,
		"AGENT_GUARD_RUN_ID": testRun, "AGENT_GUARD_ENVIRONMENT": "dev", "AGENT_GUARD_CONSOLE_URL": "https://console.example",
		"AGENT_GUARD_PURPOSE": "coding.review", "AGENT_GUARD_CAPABILITY_PREFIX": "coding.alt",
		"AGENT_GUARD_POLICY_BUNDLE_ID": "bundle-2", "AGENT_GUARD_POLICY_VERSION": "2", "AGENT_GUARD_POLICY_DIGEST": "pinned",
		"AGENT_GUARD_HOOK_FAIL_OPEN": "1", "AGENT_GUARD_CONTROL_API_URL": "https://control.example",
		"AGENT_GUARD_CONTROL_API_TOKEN_FILE": "/control-svid", "AGENT_GUARD_RUN_RELAY": "1", "AGENT_GUARD_STATE_DIR": "/state",
		"AGENT_GUARD_DELEGATED_BY": testRun, "AGENT_GUARD_TOOL_VERSION": "2", "AGENT_GUARD_HOOK_TIMEOUT_SECONDS": "7",
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if read := variablesTheHookReads(t); strings.Join(read, " ") != strings.Join(keys, " ") {
		t.Fatalf("the hook reads %v; this test sets %v", read, keys)
	}
	for _, key := range keys {
		twin := oldPrefix + strings.TrimPrefix(key, "AGENT_GUARD_")
		unset := func(k string) string {
			if k == key {
				return ""
			}
			return env(k)
		}
		wantConfig, wantErr := loadConfig(unset)
		gotConfig, gotErr := loadConfig(func(k string) string {
			if k == twin {
				return values[key]
			}
			return unset(k)
		})
		if gotConfig != wantConfig || fmt.Sprint(gotErr) != fmt.Sprint(wantErr) {
			t.Errorf("%s set only under the old prefix changes the configuration: %+v, %v; unset: %+v, %v", key,
				gotConfig, gotErr, wantConfig, wantErr)
		}
	}
	old := func(k string) string {
		if rest, ok := strings.CutPrefix(k, oldPrefix); ok {
			return env("AGENT_GUARD_" + rest)
		}
		return ""
	}
	if _, err := loadConfig(old); err == nil || !strings.Contains(err.Error(), "AGENT_GUARD_GATEWAY_URL") {
		t.Fatalf("old-prefix configuration: err = %v, want AGENT_GUARD_GATEWAY_URL missing", err)
	}
}

// variablesTheHookReads is every AGENT_GUARD_ variable the hook's sources name as a whole string literal (a getenv
// argument, a table entry), sorted.
func variablesTheHookReads(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`"(AGENT_GUARD_[A-Z_]+)"`).FindAllStringSubmatch(string(raw), -1) {
			seen[m[1]] = true
		}
	}
	read := make([]string, 0, len(seen))
	for name := range seen {
		read = append(read, name)
	}
	sort.Strings(read)
	return read
}

// TestStateDirectoryIsNamedAfterTheHook: the default state directory is agent-guard-hook under XDG_STATE_HOME, else
// under ~/.local/state, and AGENT_GUARD_STATE_DIR overrides both; the old-prefix twin overrides nothing.
func TestStateDirectoryIsNamedAfterTheHook(t *testing.T) {
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"xdg":          {map[string]string{"XDG_STATE_HOME": "/x", "HOME": "/h"}, filepath.Join("/x", "agent-guard-hook")},
		"home":         {map[string]string{"HOME": "/h"}, filepath.Join("/h", ".local", "state", "agent-guard-hook")},
		"override":     {map[string]string{"AGENT_GUARD_STATE_DIR": "/s", "HOME": "/h"}, "/s"},
		"old override": {map[string]string{"E" + "H_STATE_DIR": "/s", "HOME": "/h"}, filepath.Join("/h", ".local", "state", "agent-guard-hook")},
	} {
		got, err := stateDirectory(func(k string) string { return tc.env[k] })
		if err != nil || got != tc.want {
			t.Errorf("%s: stateDirectory = %q, %v; want %q", name, got, err, tc.want)
		}
	}
}
