package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policyadvisor"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// The periodic advisor is opt-in and allowed in every environment: it writes only
// proposals. Its window and thresholds also apply to "run now", so they are read with the
// switch off too. A value outside its bounds is a start error naming the variable.
func TestPolicyAdvisorConfig(t *testing.T) {
	defaults := policyAdvisorConfig{advisor: policyadvisor.DefaultConfig(), interval: time.Hour}
	enabled := defaults
	enabled.advisor.Enabled = true
	tuned := policyAdvisorConfig{advisor: policyadvisor.Config{Enabled: true, WindowDays: 31, MinApprovals: 1, MinDenials: 10000}, interval: 10 * time.Second}
	quiet := policyAdvisorConfig{advisor: policyadvisor.Config{WindowDays: 1, MinApprovals: 20, MinDenials: 3}, interval: 24 * time.Hour}
	for _, tc := range []struct {
		name string
		env  map[string]string
		want policyAdvisorConfig
		fail string
	}{
		{"nothing set", nil, defaults, ""},
		{"enabled in production", map[string]string{"CONTROL_API_ENVIRONMENT": "prod-saas", "CONTROL_API_POLICY_ADVISOR": "enabled"}, enabled, ""},
		{"enabled locally", map[string]string{"CONTROL_API_ENVIRONMENT": "local", "CONTROL_API_POLICY_ADVISOR": "enabled"}, enabled, ""},
		{"every value at a bound", map[string]string{"CONTROL_API_POLICY_ADVISOR": "enabled", "CONTROL_API_POLICY_ADVISOR_INTERVAL": "10s",
			"CONTROL_API_POLICY_ADVISOR_WINDOW_DAYS": "31", "CONTROL_API_POLICY_ADVISOR_MIN_APPROVALS": "1", "CONTROL_API_POLICY_ADVISOR_MIN_DENIALS": "10000"}, tuned, ""},
		{"the window and thresholds apply with the switch off", map[string]string{"CONTROL_API_POLICY_ADVISOR_INTERVAL": "24h",
			"CONTROL_API_POLICY_ADVISOR_WINDOW_DAYS": "1", "CONTROL_API_POLICY_ADVISOR_MIN_APPROVALS": "20", "CONTROL_API_POLICY_ADVISOR_MIN_DENIALS": "3"}, quiet, ""},
		{"a switch value that is not enabled", map[string]string{"CONTROL_API_POLICY_ADVISOR": "true"}, defaults, "CONTROL_API_POLICY_ADVISOR must be empty or enabled"},
		{"disabled is not a value", map[string]string{"CONTROL_API_POLICY_ADVISOR": "disabled"}, defaults, "CONTROL_API_POLICY_ADVISOR must be empty or enabled"},
		{"an interval that is too short", map[string]string{"CONTROL_API_POLICY_ADVISOR_INTERVAL": "9s"}, defaults, "CONTROL_API_POLICY_ADVISOR_INTERVAL"},
		{"an interval that is too long", map[string]string{"CONTROL_API_POLICY_ADVISOR_INTERVAL": "24h1s"}, defaults, "CONTROL_API_POLICY_ADVISOR_INTERVAL"},
		{"an interval without a unit", map[string]string{"CONTROL_API_POLICY_ADVISOR_INTERVAL": "3600"}, defaults, "CONTROL_API_POLICY_ADVISOR_INTERVAL"},
		{"a window of zero days", map[string]string{"CONTROL_API_POLICY_ADVISOR_WINDOW_DAYS": "0"}, defaults, "CONTROL_API_POLICY_ADVISOR_WINDOW_DAYS must be a whole number from 1 to 31"},
		{"a window wider than the decision log lists", map[string]string{"CONTROL_API_POLICY_ADVISOR_WINDOW_DAYS": "32"}, defaults, "CONTROL_API_POLICY_ADVISOR_WINDOW_DAYS"},
		{"a window that is not a number", map[string]string{"CONTROL_API_POLICY_ADVISOR_WINDOW_DAYS": "7d"}, defaults, "CONTROL_API_POLICY_ADVISOR_WINDOW_DAYS"},
		{"a threshold of zero", map[string]string{"CONTROL_API_POLICY_ADVISOR_MIN_APPROVALS": "0"}, defaults, "CONTROL_API_POLICY_ADVISOR_MIN_APPROVALS must be a whole number from 1 to 10000"},
		{"a threshold with a sign", map[string]string{"CONTROL_API_POLICY_ADVISOR_MIN_DENIALS": "+5"}, defaults, "CONTROL_API_POLICY_ADVISOR_MIN_DENIALS"},
		{"a threshold above the bound", map[string]string{"CONTROL_API_POLICY_ADVISOR_MIN_DENIALS": "10001"}, defaults, "CONTROL_API_POLICY_ADVISOR_MIN_DENIALS"},
	} {
		env := map[string]string{"CONTROL_API_ENVIRONMENT": "local"}
		for k, v := range tc.env {
			env[k] = v
		}
		c, err := loadConfig(envMap(env))
		if tc.fail != "" {
			if err == nil || !strings.Contains(err.Error(), tc.fail) {
				t.Fatalf("%s: err = %v, want %q", tc.name, err, tc.fail)
			}
			continue
		}
		if err != nil || c.policyAdvisor != tc.want {
			t.Fatalf("%s: config %+v, err %v; want %+v", tc.name, c.policyAdvisor, err, tc.want)
		}
	}
}

// Without a database the runner cannot start (a boot error, not a silent no-op).
func TestPolicyAdvisorRunnerRequiresDatabase(t *testing.T) {
	if _, err := newPolicyAdvisorRunner(&deps{}); err == nil || !strings.Contains(err.Error(), "CONTROL_API_DATABASE_URL_FILE") {
		t.Fatalf("err = %v", err)
	}
	if _, err := newPolicyAdvisorRunner(nil); err == nil {
		t.Fatal("nil deps accepted")
	}
}

type fakeAdvisorRuns struct {
	mu     sync.Mutex
	ran    []string
	active int
	most   int
	fail   map[string]bool
	// left is what a tenant's run reports as kept back by its limits.
	left map[string]int
}

func (f *fakeAdvisorRuns) RunTenant(ctx context.Context) (bool, int, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return false, 0, errors.New("no tenant")
	}
	f.mu.Lock()
	f.ran = append(f.ran, scope.TenantID)
	f.active++
	f.most = max(f.most, f.active)
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.active--
		f.mu.Unlock()
	}()
	if f.fail[scope.TenantID] {
		return false, 0, errors.New("this tenant's run failed")
	}
	return true, f.left[scope.TenantID], nil
}

// A pass in which the limits of a run kept candidates back says so in one line: how many
// candidates and how many tenants, and neither a tenant nor a proposal. A pass that raised
// everything logs nothing.
func TestPolicyAdvisorRunnerLogsWhatTheLimitsKeptBack(t *testing.T) {
	const tenantC = "01999999-0000-7000-8000-0000000000c3"
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	tenants := func(context.Context) ([]string, error) { return []string{tenantA, tenantB, tenantC}, nil }

	(&policyAdvisorRunner{tenants: tenants, advisor: &fakeAdvisorRuns{}, interval: time.Hour}).tick(context.Background())
	if logs.Len() != 0 {
		t.Fatalf("a pass that raised everything logged %q", logs.String())
	}
	(&policyAdvisorRunner{tenants: tenants, advisor: &fakeAdvisorRuns{left: map[string]int{tenantA: 56, tenantC: 3}}, interval: time.Hour}).tick(context.Background())
	line := logs.String()
	if strings.Count(line, "\n") != 1 || !strings.Contains(line, "policy advisor: 59 candidates of 2 tenants were not raised this pass") {
		t.Fatalf("log %q", line)
	}
	for _, id := range []string{tenantA, tenantB, tenantC} {
		if strings.Contains(line, id) {
			t.Fatalf("the line names a tenant: %q", line)
		}
	}
}

// One pass runs every tenant once, one at a time, each bound to its own tenant; a tenant whose
// run fails does not stop the others; a value that is not a tenant id is skipped; without the
// tenant list nothing runs; a stopped pass runs nothing more.
func TestPolicyAdvisorRunnerPass(t *testing.T) {
	const tenantC = "01999999-0000-7000-8000-0000000000c3"
	advisor := &fakeAdvisorRuns{fail: map[string]bool{tenantA: true}}
	n := &policyAdvisorRunner{tenants: func(context.Context) ([]string, error) {
		return []string{tenantA, "not-a-tenant", tenantB, tenantC}, nil
	},
		advisor: advisor, interval: time.Hour}
	n.tick(context.Background())
	if !slices.Equal(advisor.ran, []string{tenantA, tenantB, tenantC}) || advisor.most != 1 {
		t.Fatalf("ran %v, %d at once", advisor.ran, advisor.most)
	}
	// The next pass tries the failed tenant again.
	n.tick(context.Background())
	if len(advisor.ran) != 6 || advisor.ran[3] != tenantA {
		t.Fatalf("second pass ran %v", advisor.ran)
	}

	none := &fakeAdvisorRuns{}
	(&policyAdvisorRunner{tenants: func(context.Context) ([]string, error) { return nil, errors.New("unavailable") }, advisor: none}).tick(context.Background())
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	(&policyAdvisorRunner{tenants: func(context.Context) ([]string, error) { return []string{tenantA, tenantB}, nil }, advisor: none}).tick(stopped)
	if len(none.ran) != 0 {
		t.Fatalf("ran %v without a tenant list or after the stop", none.ran)
	}

	// run makes a first pass at once and stops when its context ends.
	looped := &fakeAdvisorRuns{}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		(&policyAdvisorRunner{tenants: func(context.Context) ([]string, error) { return []string{tenantB}, nil }, advisor: looped, interval: time.Hour}).run(ctx)
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		looped.mu.Lock()
		ran := len(looped.ran)
		looped.mu.Unlock()
		if ran == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the runner made no first pass")
		}
		time.Sleep(5 * time.Millisecond)
	}
	stop()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the runner did not stop")
	}
}

// The advisor is composed behind the human chain under the decision log's pack, and its
// handler exists whatever else is configured (it needs only the database).
func TestPolicyAdvisorComposed(t *testing.T) {
	if policyadvisor.Pack != "agp.policy" {
		t.Fatalf("pack %q", policyadvisor.Pack)
	}
	comp, d, _ := testComposition(t, nil)
	if comp.handlers["modules/governance/sod/policyadvisor.NewHandler"] == nil {
		t.Fatal("policyadvisor.NewHandler is not composed")
	}
	// A deps value that never loaded a config (as tests build it) still runs with the defaults.
	if d.cfg.policyAdvisor.advisor.Valid() {
		t.Fatal("this test expects an unloaded config")
	}
	if n, err := newPolicyAdvisorRunner(d); err != nil || n.interval != policyAdvisorDefaultInterval {
		t.Fatalf("runner over an unloaded config: %v %+v", err, n)
	}
}
