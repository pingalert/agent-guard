package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
)

// testBootstrapGroup is the bootstrap admin group of the config tests (a placeholder group name).
const testBootstrapGroup = "platform-bootstrap"

// TestRoleMap: the CONTROL_API_ROLE_MAP_FILE seed is a closed group->role map; every value is a role; an invalid
// map is refused at parse (boot). Resolution is rolemap's (TestResolvePrecedence).
func TestRoleMap(t *testing.T) {
	m, err := parseRoleMap([]byte(`{"groups":{"ops":"operator","admins":"admin","rev":"reviewer"},"precedence":["admin","operator"]}`), "")
	if err != nil {
		t.Fatal(err)
	}
	if want := (rolemap.Document{Groups: map[string]string{"ops": "operator", "admins": "admin", "rev": "reviewer"},
		Precedence: []string{"admin", "operator"}}); !reflect.DeepEqual(m, want) {
		t.Fatalf("parsed %+v, want %+v", m, want)
	}
	if _, err := parseRoleMap([]byte(`{"groups":{"a":"operator","b":"auditor"}}`), testBootstrapGroup); err != nil {
		t.Fatalf("a seed without admin is valid beside a bootstrap admin group: %v", err)
	}
	for _, bad := range []string{
		``, `[]`, `{}`, `{"groups":{}}`,
		`{"groups":{"a":"superuser"}}`,                               // not a P0 role
		`{"groups":{"a":"operator"},"extra":1}`,                      // unknown key
		`{"groups":{"a":"operator"},"Groups":{"a":"admin"}}`,         // case variant
		`{"groups":{"a":"operator","a":"admin"}}`,                    // duplicate group
		`{"groups":{"a":"operator"},"precedence":["admin","admin"]}`, // duplicate precedence
		`{"groups":{"a":"operator"},"precedence":["root"]}`,
		`{"groups":{"a":"operator"}} {}`, // trailing data
	} {
		if _, err := parseRoleMap([]byte(bad), testBootstrapGroup); err == nil {
			t.Fatalf("role map %q accepted", bad)
		}
	}
}

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestBootConfigRefused: an invalid role map, service allowlist, revocation file or ext_proc
// address stops the process (newBoot error; the binary exits non-zero).
func TestBootConfigRefused(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]map[string]string{
		"role map":        {"CONTROL_API_ROLE_MAP_FILE": writeFile(t, dir, "roles.json", `{"groups":{"a":"root"}}`)},
		"role map absent": {"CONTROL_API_ROLE_MAP_FILE": filepath.Join(dir, "missing.json")},
		// P0-8: the seed never maps the install's bootstrap group (a seed without admin is accepted with a warning:
		// TestLoadConfigSeedWithoutAdmin).
		"role map maps the bootstrap group": {"CONTROL_API_ROLE_MAP_FILE": writeFile(t, dir, "boot.json", `{"groups":{"platform-bootstrap":"admin"}}`),
			"CONTROL_API_BOOTSTRAP_ADMIN_GROUP": testBootstrapGroup},
		"bootstrap group padded":   {"CONTROL_API_BOOTSTRAP_ADMIN_GROUP": " platform-bootstrap"},
		"bootstrap group too long": {"CONTROL_API_BOOTSTRAP_ADMIN_GROUP": strings.Repeat("g", 257)},
		"allowlist": {"CONTROL_API_SERVICE_ALLOWLIST_FILE": writeFile(t, dir, "allow.json", `{"spiffe://td/ns/x/sa/worker-temporal/":"review-workflow-reader"}`),
			"CONTROL_API_SPIFFE_SOCKET": "/tmp/s", "CONTROL_API_SPIFFE_JWT_ISSUER": "https://issuer"},
		"allowlist unknown role": {"CONTROL_API_SERVICE_ALLOWLIST_FILE": writeFile(t, dir, "allow2.json", `{"spiffe://td/ns/x/sa/worker-temporal":"admin"}`),
			"CONTROL_API_SPIFFE_SOCKET": "/tmp/s", "CONTROL_API_SPIFFE_JWT_ISSUER": "https://issuer"},
		"allowlist without socket": {"CONTROL_API_SERVICE_ALLOWLIST_FILE": writeFile(t, dir, "allow3.json", `{"spiffe://td/ns/x/sa/worker-temporal":"review-workflow-reader"}`)},
		"revocation file": {"CONTROL_API_DATAPLANE_ADDR": "127.0.0.1:0", "CONTROL_API_DATAPLANE_CA_FILE": "ca", "CONTROL_API_DATAPLANE_CERT_FILE": "c",
			"CONTROL_API_DATAPLANE_KEY_FILE": "k", "CONTROL_API_DATAPLANE_TRUST_DOMAIN": "hybrid.agent-guard.invalid",
			"CONTROL_API_DATAPLANE_REVOCATION_FILE": writeFile(t, dir, "rev.json", `{"schema":"other","serials":[],"dataplanes":[],"issued_at":"2026-10-01T00:00:00Z"}`)},
		"extproc address":   {"CONTROL_API_EXTPROC_ENABLED": "true", "CONTROL_API_EXTPROC_ADDR": "not an address"},
		"extproc port":      {"CONTROL_API_EXTPROC_ENABLED": "true", "CONTROL_API_EXTPROC_ADDR": ":99999"},
		"environment":       {"CONTROL_API_ENVIRONMENT": "production"},
		"policy dir":        {"CONTROL_API_POLICY_DIR": dir},
		"entitlements file": {"PLATFORM_ENTITLEMENTS_FILE": writeFile(t, dir, "ents.json", `{"dep.core":"on"}`)},
	}
	for name, env := range cases {
		t.Run(name, func(t *testing.T) {
			b, err := newBoot(context.Background(), envMap(env))
			if err == nil {
				b.close()
				t.Fatalf("%s accepted", name)
			}
			for variable := range env {
				if strings.HasPrefix(name, "role map") || strings.HasPrefix(name, "bootstrap group") {
					if !strings.Contains(err.Error(), "CONTROL_API_") || (len(env) == 1 && !strings.Contains(err.Error(), variable)) {
						t.Fatalf("%s refused without naming %s: %v", name, variable, err)
					}
				}
			}
		})
	}
	// run taint refuses boot naming the variable.
	for name, tc := range runTaintRefusals(t, dir) {
		t.Run(name, func(t *testing.T) {
			b, err := newBoot(context.Background(), envMap(tc.env))
			if err == nil {
				b.close()
				t.Fatalf("%s accepted", name)
			}
			if !strings.Contains(err.Error(), tc.names) {
				t.Fatalf("%s refused for another reason: %v (want %s)", name, err, tc.names)
			}
		})
	}
	// The binary exits non-zero on a refused configuration.
	if os.Getenv("C1_BOOT_CHILD") == "1" {
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestBootChild$")
	cmd.Env = append(os.Environ(), "C1_BOOT_CHILD=1", "CONTROL_API_ROLE_MAP_FILE="+cases["role map"]["CONTROL_API_ROLE_MAP_FILE"])
	out, err := cmd.CombinedOutput()
	if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() == 0 {
		t.Fatalf("binary did not exit non-zero: %v %s", err, out)
	}
	if !strings.Contains(string(out), "CONTROL_API_ROLE_MAP_FILE") {
		t.Fatalf("exit reason missing: %s", out)
	}
}

// TestBootChild runs main() in a child process for TestBootConfigRefused.
func TestBootChild(t *testing.T) {
	if os.Getenv("C1_BOOT_CHILD") != "1" {
		t.Skip("child process only")
	}
	main()
}

// TestServiceAllowlistV2Validation (spec §3): every failure is a start error: unknown route,
// unknown group, unknown role, bad ID, foreign trust domain, duplicate or wrong-case keys. The
// valid v2 file yields exact grants and the X.509 policy. (The v1 flat map is refused in every
// environment: TestServiceAllowlistV1Refused.)
func TestServiceAllowlistV2Validation(t *testing.T) {
	const (
		head   = `{"schema": "control-api-service-allowlist.v2", "trust_domain": "platform.agent-guard.invalid", `
		groups = `"groups": {"injection": ["POST /v1/governance/injection/classify"]}`
		worker = `"spiffe://platform.agent-guard.invalid/ns/platform/sa/worker-temporal"`
		caller = `"callers": {` + worker + `: {"role": "injection-classifier", "groups": ["injection"]}}`
	)
	good := head + groups + ", " + caller + "}"
	a, err := parseServiceAllowlist([]byte(good), "staging")
	if err != nil {
		t.Fatal(err)
	}
	grant := a.callers[workerID]
	if grant.role != injectionClassifierRole || len(grant.routes) != 1 || grant.routes[modelgw.InjectionRoute] != "injection" ||
		len(a.policy.Exact) != 1 || a.policy.TrustDomain.String() != "platform.agent-guard.invalid" {
		t.Fatalf("allowlist %+v grant %+v", a, grant)
	}
	refused := map[string]string{
		"unknown route":            head + `"groups": {"injection": ["POST /v1/governance/injection/everything"]}, ` + caller + "}",
		"route without method":     head + `"groups": {"injection": ["/v1/governance/injection/classify"]}, ` + caller + "}",
		"wildcard route":           head + `"groups": {"injection": ["POST /v1/governance/{rest...}"]}, ` + caller + "}",
		"public route":             head + `"groups": {"injection": ["GET /readyz"]}, ` + caller + "}",
		"own-auth route":           head + `"groups": {"injection": ["GET /scim/v2/Users/{id}"]}, ` + caller + "}",
		"duplicate route":          head + `"groups": {"injection": ["POST /v1/governance/injection/classify", "POST /v1/governance/injection/classify"]}, ` + caller + "}",
		"empty group":              head + `"groups": {"injection": []}, ` + caller + "}",
		"no groups":                head + `"groups": {}, ` + caller + "}",
		"bad group name":           head + `"groups": {"Injection Read": ["POST /v1/governance/injection/classify"]}, "callers": {` + worker + `: {"role": "injection-classifier", "groups": ["Injection Read"]}}}`,
		"unknown group":            head + groups + `, "callers": {` + worker + `: {"role": "injection-classifier", "groups": ["admin-all"]}}}`,
		"no caller groups":         head + groups + `, "callers": {` + worker + `: {"role": "injection-classifier", "groups": []}}}`,
		"unknown role":             head + groups + `, "callers": {` + worker + `: {"role": "admin", "groups": ["injection"]}}}`,
		"missing role":             head + groups + `, "callers": {` + worker + `: {"groups": ["injection"]}}}`,
		"bad ID":                   head + groups + `, "callers": {"spiffe://platform.agent-guard.invalid/ns/platform/sa/worker-temporal/": {"role": "injection-classifier", "groups": ["injection"]}}}`,
		"template ID":              head + groups + `, "callers": {"spiffe://platform.agent-guard.invalid/ns/*/sa/worker-temporal": {"role": "injection-classifier", "groups": ["injection"]}}}`,
		"trust-domain ID":          head + groups + `, "callers": {"spiffe://platform.agent-guard.invalid": {"role": "injection-classifier", "groups": ["injection"]}}}`,
		"foreign trust domain":     head + groups + `, "callers": {"spiffe://other.agent-guard.invalid/ns/platform/sa/worker-temporal": {"role": "injection-classifier", "groups": ["injection"]}}}`,
		"no callers":               head + groups + `, "callers": {}}`,
		"bad trust domain":         `{"schema": "control-api-service-allowlist.v2", "trust_domain": "Platform.Invalid", ` + groups + ", " + caller + "}",
		"trust domain as ID":       `{"schema": "control-api-service-allowlist.v2", "trust_domain": "spiffe://platform.agent-guard.invalid", ` + groups + ", " + caller + "}",
		"wrong schema":             `{"schema": "control-api-service-allowlist.v3", "trust_domain": "platform.agent-guard.invalid", ` + groups + ", " + caller + "}",
		"missing trust domain":     `{"schema": "control-api-service-allowlist.v2", ` + groups + ", " + caller + "}",
		"unknown top-level key":    head + groups + ", " + caller + `, "templates": {}}`,
		"duplicate top-level key":  head + groups + ", " + groups + ", " + caller + "}",
		"wrong-case top-level key": head + `"Groups": {"injection": ["POST /v1/governance/injection/classify"]}, ` + caller + "}",
		"duplicate group key":      head + `"groups": {"injection": ["POST /v1/governance/injection/classify"], "injection": ["GET /readyz"]}, ` + caller + "}",
		"duplicate caller":         head + groups + `, "callers": {` + worker + `: {"role": "injection-classifier", "groups": ["injection"]}, ` + worker + `: {"role": "injection-classifier", "groups": ["injection"]}}}`,
		"wrong-case caller key":    head + groups + `, "callers": {` + worker + `: {"Role": "injection-classifier", "groups": ["injection"]}}}`,
		"duplicate caller field":   head + groups + `, "callers": {` + worker + `: {"role": "injection-classifier", "role": "admin", "groups": ["injection"]}}}`,
		"unknown caller field":     head + groups + `, "callers": {` + worker + `: {"role": "injection-classifier", "groups": ["injection"], "tenant": "x"}}}`,
		"groups not a list":        head + groups + `, "callers": {` + worker + `: {"role": "injection-classifier", "groups": "injection"}}}`,
		"trailing data":            good + "{}",
		"not an object":            `["injection"]`,
	}
	for name, raw := range refused {
		if _, err := parseServiceAllowlist([]byte(raw), "staging"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A file at boot: the same refusal is a start error.
	dir := t.TempDir()
	bad := writeFile(t, dir, "bad.json", head+groups+`, "callers": {`+worker+`: {"role": "admin", "groups": ["injection"]}}}`)
	if _, err := loadConfig(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": "staging", "CONTROL_API_SPIFFE_SOCKET": "/s", "CONTROL_API_SERVICE_ALLOWLIST_FILE": bad})); err == nil {
		t.Fatal("invalid allowlist file booted")
	}
	big := writeFile(t, dir, "big.json", head+groups+", "+caller+strings.Repeat(" ", 64<<10)+"}")
	if _, err := loadConfig(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": "staging", "CONTROL_API_SPIFFE_SOCKET": "/s", "CONTROL_API_SERVICE_ALLOWLIST_FILE": big})); err == nil {
		t.Fatal("allowlist over 64 KiB booted")
	}
}

// TestLoadConfigSeedWithoutAdmin: a seed that maps no group to admin, or none to change-approver, boots. Without a
// bootstrap group a seed with no admin is marked for the role_mapping.seed_no_admin warning, with one (or with an
// admin mapping) it is not; a seed with no change-approver is marked for role_mapping.seed_no_checker whatever the
// bootstrap group (it never grants change-approver).
func TestLoadConfigSeedWithoutAdmin(t *testing.T) {
	dir := t.TempDir()
	noAdmin := writeFile(t, dir, "no-admin.json", `{"groups":{"ops":"operator"}}`)
	withAdmin := writeFile(t, dir, "admin.json", `{"groups":{"ops":"operator","admins":"admin"}}`)
	both := writeFile(t, dir, "both.json", `{"groups":{"admins":"admin","approvers":"change-approver"}}`)
	for _, tc := range []struct {
		file, group      string
		noAdmin, noCheck bool
	}{
		{noAdmin, "", true, true}, {noAdmin, testBootstrapGroup, false, true}, {withAdmin, "", false, true},
		{both, "", false, false}, {both, testBootstrapGroup, false, false},
	} {
		c, err := loadConfig(envMap(map[string]string{"CONTROL_API_ROLE_MAP_FILE": tc.file, "CONTROL_API_BOOTSTRAP_ADMIN_GROUP": tc.group}))
		if err != nil || c.roleMapSeed == nil || c.roleMapSeedNoAdmin != tc.noAdmin || c.roleMapSeedNoChecker != tc.noCheck {
			t.Fatalf("%s with group %q: seed %v no-admin %v no-checker %v (%v), want %v %v", filepath.Base(tc.file), tc.group,
				c.roleMapSeed != nil, c.roleMapSeedNoAdmin, c.roleMapSeedNoChecker, err, tc.noAdmin, tc.noCheck)
		}
	}
}

// TestLoadConfigBootstrapAdminGroup (P0-8): CONTROL_API_BOOTSTRAP_ADMIN_GROUP is read as given; unset is "".
func TestLoadConfigBootstrapAdminGroup(t *testing.T) {
	for _, group := range []string{"", testBootstrapGroup, "Platform Admins (prod)"} {
		c, err := loadConfig(envMap(map[string]string{"CONTROL_API_BOOTSTRAP_ADMIN_GROUP": group}))
		if err != nil || c.bootstrapAdminGroup != group {
			t.Fatalf("bootstrap group %q: %q %v", group, c.bootstrapAdminGroup, err)
		}
	}
}

// TestRoleMapAdmitsSecurityLead: an IdP group maps to security-lead
// through the closed role map; near-miss spellings stay refused at boot.
func TestRoleMapAdmitsSecurityLead(t *testing.T) {
	m, err := parseRoleMap([]byte(`{"groups":{"sec-leads":"security-lead"}}`), testBootstrapGroup)
	if err != nil {
		t.Fatal(err)
	}
	if role, ok := m.Resolve([]string{"sec-leads"}, testBootstrapGroup); !ok || role != "security-lead" {
		t.Fatalf("resolve = %q %v", role, ok)
	}
	for _, bad := range []string{"security_lead", "Security-Lead", "securitylead", "security-lead "} {
		if _, err := parseRoleMap([]byte(`{"groups":{"g":"`+bad+`"}}`), testBootstrapGroup); err == nil {
			t.Errorf("role %q accepted", bad)
		}
	}
}

// TestRoleMapAdmitsChangeApprover: an IdP group maps to change-approver,
// the checker of every maker-checker kind, through the closed role map; near-miss spellings
// stay refused at boot.
func TestRoleMapAdmitsChangeApprover(t *testing.T) {
	m, err := parseRoleMap([]byte(`{"groups":{"change-approvers":"change-approver"}}`), testBootstrapGroup)
	if err != nil {
		t.Fatal(err)
	}
	if role, ok := m.Resolve([]string{"change-approvers"}, testBootstrapGroup); !ok || role != "change-approver" {
		t.Fatalf("resolve = %q %v", role, ok)
	}
	for _, bad := range []string{"change_approver", "Change-Approver", "changeapprover", "change-approver "} {
		if _, err := parseRoleMap([]byte(`{"groups":{"g":"`+bad+`"}}`), testBootstrapGroup); err == nil {
			t.Errorf("role %q accepted", bad)
		}
	}
}

// runTaintEnv is a complete CONTROL_API_RUN_TAINT=enabled configuration.
func runTaintEnv(t *testing.T, dir string) map[string]string {
	t.Helper()
	return map[string]string{
		"CONTROL_API_RUN_TAINT":            "enabled",
		"CONTROL_API_DATABASE_URL_FILE":    writeFile(t, dir, "dsn", "postgres://run-taint.invalid/none"),
		"CONTROL_API_VALKEY_ADDR":          "127.0.0.1:1",
		"CONTROL_API_VALKEY_PASSWORD_FILE": writeFile(t, dir, "valkey-password", "pw"),
	}
}

type configRefusal struct {
	env   map[string]string
	names string // the refusal message naming the variable (exact fragment)
}

// runTaintRefusals are the run-taint boot refusals, each from a configuration that is
// otherwise complete, so only the named defect can refuse it.
func runTaintRefusals(t *testing.T, dir string) map[string]configRefusal {
	t.Helper()
	with := func(change map[string]string) map[string]string {
		env := runTaintEnv(t, dir)
		for k, v := range change {
			if v == "" {
				delete(env, k)
			} else {
				env[k] = v
			}
		}
		return env
	}
	off := func(k, v string) map[string]string { return map[string]string{k: v} }
	return map[string]configRefusal{
		"run_taint_value":                  {with(map[string]string{"CONTROL_API_RUN_TAINT": "true"}), "CONTROL_API_RUN_TAINT must be unset or enabled"},
		"run_taint_value_case":             {with(map[string]string{"CONTROL_API_RUN_TAINT": "Enabled"}), "CONTROL_API_RUN_TAINT must be unset or enabled"},
		"run_taint_value_off":              {with(map[string]string{"CONTROL_API_RUN_TAINT": "disabled"}), "CONTROL_API_RUN_TAINT must be unset or enabled"},
		"run_taint_without_database":       {with(map[string]string{"CONTROL_API_DATABASE_URL_FILE": ""}), "CONTROL_API_RUN_TAINT=enabled requires CONTROL_API_DATABASE_URL_FILE"},
		"run_taint_without_valkey":         {with(map[string]string{"CONTROL_API_VALKEY_ADDR": ""}), "CONTROL_API_RUN_TAINT=enabled requires CONTROL_API_VALKEY_ADDR"},
		"run_taint_without_password":       {with(map[string]string{"CONTROL_API_VALKEY_PASSWORD_FILE": ""}), "CONTROL_API_RUN_TAINT=enabled requires a non-empty CONTROL_API_VALKEY_PASSWORD_FILE"},
		"run_taint_empty_password":         {with(map[string]string{"CONTROL_API_VALKEY_PASSWORD_FILE": writeFile(t, dir, "empty-password", "\n")}), "CONTROL_API_RUN_TAINT=enabled requires a non-empty CONTROL_API_VALKEY_PASSWORD_FILE"},
		"run_lease_zero":                   {off("CONTROL_API_RUN_LEASE", "0s"), "CONTROL_API_RUN_LEASE must be a duration in (0, 24h]"},
		"run_lease_negative":               {off("CONTROL_API_RUN_LEASE", "-1m"), "CONTROL_API_RUN_LEASE must be a duration in (0, 24h]"},
		"run_lease_over_24h":               {off("CONTROL_API_RUN_LEASE", "24h0m1s"), "CONTROL_API_RUN_LEASE must be a duration in (0, 24h]"},
		"run_lease_unparseable":            {off("CONTROL_API_RUN_LEASE", "an hour"), "CONTROL_API_RUN_LEASE must be a duration in (0, 24h]"},
		"run_lease_over_24h_with_taint_on": {with(map[string]string{"CONTROL_API_RUN_LEASE": "25h"}), "CONTROL_API_RUN_LEASE must be a duration in (0, 24h]"},
	}
}

// TestRunTaintConfig: CONTROL_API_RUN_TAINT unset or empty is off with a 1h run
// lease; enabled with the database, the Valkey address and a non-empty password is on; any
// other value, each missing input and a lease outside (0, 24h] (checked whenever set, off too)
// refuse, each naming its variable.
func TestRunTaintConfig(t *testing.T) {
	for _, env := range []map[string]string{nil, {"CONTROL_API_RUN_TAINT": ""}} {
		c, err := loadConfig(envMap(env))
		if err != nil || c.runTaint || c.runLease != time.Hour {
			t.Fatalf("off %v: run taint %v lease %v err %v", env, c.runTaint, c.runLease, err)
		}
	}
	for _, tc := range []struct {
		lease string
		want  time.Duration
	}{{"24h", 24 * time.Hour}, {"1ns", time.Nanosecond}, {"90m", 90 * time.Minute}} {
		c, err := loadConfig(envMap(map[string]string{"CONTROL_API_RUN_LEASE": tc.lease}))
		if err != nil || c.runLease != tc.want || c.runTaint {
			t.Fatalf("lease %s: %v %v", tc.lease, c.runLease, err)
		}
	}
	dir := t.TempDir()
	env := runTaintEnv(t, dir)
	env["CONTROL_API_RUN_LEASE"] = "30m"
	c, err := loadConfig(envMap(env))
	if err != nil || !c.runTaint || c.runLease != 30*time.Minute {
		t.Fatalf("enabled: run taint %v lease %v err %v", c.runTaint, c.runLease, err)
	}
	for name, tc := range runTaintRefusals(t, dir) {
		_, err := loadConfig(envMap(tc.env))
		if err == nil || !strings.Contains(err.Error(), tc.names) {
			t.Errorf("%s: %v, want a refusal naming %q", name, err, tc.names)
		}
	}
}

// TestConfigRefusesDataPlaneVariables: every control-api data-plane setting, when
// set, fails start with an error that names it and says the data plane is not in this build.
func TestConfigRefusesDataPlaneVariables(t *testing.T) {
	want := []string{"CONTROL_API_ATTESTATION_ENFORCEMENT", "CONTROL_API_ATTESTATION_CACHE_TTL", "CONTROL_API_QUALIFICATION_ATTESTATION_KEYRING_FILE",
		"CONTROL_API_QUALIFICATION_ATTESTATION_SEED_FILE", "CONTROL_API_QUALIFICATION_ATTESTATION_ISSUER", "CONTROL_API_QUALIFICATION_NOTIFIER",
		"CONTROL_API_QUALIFY_EXPIRY_INTERVAL", "CONTROL_API_QUALIFY_EXPIRY_TASK_QUEUE", "CONTROL_API_CAMPAIGN_RUNNER", "CONTROL_API_LOCAL_DATASETS",
		"CONTROL_API_INTAKE_CLAMD_ADDR", "CONTROL_API_INTAKE_MALWARE_SCAN_BYPASS", "CONTROL_API_MODEL_REGISTRY_KEY_FILE",
		"CONTROL_API_MANIFEST_SIGNING_SEED_FILE", "CONTROL_API_MANIFEST_LEGACY_KEYRING_FILE"}
	for _, name := range want {
		t.Run(name, func(t *testing.T) {
			_, err := loadConfig(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": "local", name: "enabled"}))
			if err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "data plane is not in this build") {
				t.Fatalf("%s set: %v", name, err)
			}
			b, err := newBoot(context.Background(), envMap(map[string]string{name: "x"}))
			if err == nil {
				b.close()
				t.Fatalf("%s set: boot accepted", name)
			}
		})
	}
	// Empty is unset.
	empty := map[string]string{}
	for _, name := range want {
		empty[name] = ""
	}
	if _, err := loadConfig(envMap(empty)); err != nil {
		t.Fatalf("empty data-plane settings refused: %v", err)
	}
}

// TestServiceAllowlistV1Refused: a v1 flat-map CONTROL_API_SERVICE_ALLOWLIST_FILE
// (its only grant, the review gold routes, left with the data plane) is refused in every
// environment, at parse and at boot naming the variable; review-workflow-reader is no service
// role.
func TestServiceAllowlistV1Refused(t *testing.T) {
	if _, ok := serviceRoles["review-workflow-reader"]; ok {
		t.Fatal("review-workflow-reader is still a service role")
	}
	dir := t.TempDir()
	for _, v1 := range []string{`{"` + workerID + `":"review-workflow-reader"}`, `{"` + workerID + `":"injection-classifier"}`} {
		for _, env := range []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp"} {
			if a, err := parseServiceAllowlist([]byte(v1), env); err == nil || a != nil {
				t.Fatalf("v1 %s accepted in %s: %+v", v1, env, a)
			}
		}
		file := writeFile(t, dir, "v1.json", v1)
		_, err := loadConfig(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": "local", "CONTROL_API_SPIFFE_SOCKET": "/s",
			"CONTROL_API_SPIFFE_JWT_ISSUER": "https://issuer", "CONTROL_API_SERVICE_ALLOWLIST_FILE": file}))
		if err == nil || !strings.Contains(err.Error(), "CONTROL_API_SERVICE_ALLOWLIST_FILE") || !strings.Contains(err.Error(), "v1") {
			t.Fatalf("v1 file %s at boot: %v", v1, err)
		}
	}
}
