package main

// the Policy Advisor. control-api serves the advisor's routes (pack
// agp.policy) and, behind a switch, runs it in process on an interval (the campaign runner's
// pattern, campaign_runner.go).
//
//	CONTROL_API_POLICY_ADVISOR=enabled            the periodic runner (every environment, default off)
//	CONTROL_API_POLICY_ADVISOR_INTERVAL           time between its passes, a Go duration in [10s, 24h] (default 1h)
//	CONTROL_API_POLICY_ADVISOR_WINDOW_DAYS        the window a run looks at, 1 to 31 days (default 7)
//	CONTROL_API_POLICY_ADVISOR_MIN_APPROVALS      approved calls that make "always approved", 1 to 10000 (default 5)
//	CONTROL_API_POLICY_ADVISOR_MIN_DENIALS        denials that make a cluster, 1 to 10000 (default 5)
//
// The window and the two thresholds also apply to POST /v1/policy/advisor/run, which runs the
// caller's tenant whether or not the switch is on. A pass lists tenants through the narrow
// SECURITY DEFINER kill.tenant_ids() (as the campaign runner does) and runs one tenant at a
// time under tenancy.WithTenant on the tenancy_app pool, so every statement is under that
// tenant's RLS. A tenant without the pack is skipped; a tenant whose run fails does not stop
// the others and is tried again on the next pass; two runs of one tenant never overlap (an
// advisory lock in the run's transaction), so several replicas may run it. A run only writes
// proposals and the time it ran: no policy, no draft, no delegation, no audit row. The one log
// line it writes is fixed text.

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policyadvisor"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policystudio"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	policyAdvisorDefaultInterval = time.Hour
	policyAdvisorMinInterval     = 10 * time.Second
	policyAdvisorMaxInterval     = 24 * time.Hour
	policyAdvisorStopTimeout     = 10 * time.Second
)

// policyAdvisorConfig is the advisor's part of the boot configuration.
type policyAdvisorConfig struct {
	advisor  policyadvisor.Config
	interval time.Duration
}

// loadPolicyAdvisorConfig reads the five variables above. A value outside its bounds is a
// start error naming the variable.
func loadPolicyAdvisorConfig(c *config, getenv func(string) string) error {
	cfg := policyAdvisorConfig{advisor: policyadvisor.DefaultConfig(), interval: policyAdvisorDefaultInterval}
	switch getenv("CONTROL_API_POLICY_ADVISOR") {
	case "":
	case "enabled":
		cfg.advisor.Enabled = true
	default:
		return errors.New("CONTROL_API_POLICY_ADVISOR must be empty or enabled")
	}
	if raw := getenv("CONTROL_API_POLICY_ADVISOR_INTERVAL"); raw != "" {
		interval, err := time.ParseDuration(raw)
		if err != nil || interval < policyAdvisorMinInterval || interval > policyAdvisorMaxInterval {
			return errors.New("CONTROL_API_POLICY_ADVISOR_INTERVAL must be a duration in [10s, 24h]")
		}
		cfg.interval = interval
	}
	for _, v := range []struct {
		name   string
		target *int
		max    int
	}{
		{"CONTROL_API_POLICY_ADVISOR_WINDOW_DAYS", &cfg.advisor.WindowDays, policyadvisor.MaxWindowDays},
		{"CONTROL_API_POLICY_ADVISOR_MIN_APPROVALS", &cfg.advisor.MinApprovals, policyadvisor.MaxThreshold},
		{"CONTROL_API_POLICY_ADVISOR_MIN_DENIALS", &cfg.advisor.MinDenials, policyadvisor.MaxThreshold},
	} {
		raw := getenv(v.name)
		if raw == "" {
			continue
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > v.max || strconv.Itoa(n) != raw {
			return errors.New(v.name + " must be a whole number from 1 to " + strconv.Itoa(v.max))
		}
		*v.target = n
	}
	c.policyAdvisor = cfg
	return nil
}

// policyAdvisorService builds the advisor over d.db. Converting goes through the Policy
// Studio's draft store: a studio service of its own over the same pool and pack. It does not
// need the maker-checker module, because converting proposes and publishes nothing. It is given
// the policy public key (CONTROL_API_POLICY_PUBLIC_KEY_FILE) when one is configured: a draft is
// started from the tenant's current version only when that version verifies, so without the key
// a conversion in a tenant that has a version and no draft being edited is 412
// current_version_unverified.
func (d *deps) policyAdvisorService() *policyadvisor.Service {
	cfg := d.cfg.policyAdvisor.advisor
	if !cfg.Valid() {
		cfg = policyadvisor.DefaultConfig()
	}
	draftOpts := []policystudio.Option{policystudio.WithPack(d.packOn(policystudio.Pack))}
	if d.cfg.policyVerifier != nil {
		draftOpts = append(draftOpts, policystudio.WithVerifier(d.cfg.policyVerifier))
	}
	drafts := policystudio.NewService(d.db, draftOpts...)
	return policyadvisor.NewService(d.db, policyadvisor.WithPack(d.packOn(policyadvisor.Pack)), policyadvisor.WithConfig(cfg), policyadvisor.WithDrafts(drafts))
}

func (d *deps) policyAdvisor() http.Handler {
	return policyadvisor.NewHandler(d.policyAdvisorService())
}

// policyAdvisorRuns is the advisor as the runner uses it (*policyadvisor.Service).
type policyAdvisorRuns interface {
	RunTenant(ctx context.Context) (ran bool, left int, err error)
}

type policyAdvisorRunner struct {
	tenants  func(context.Context) ([]string, error)
	advisor  policyAdvisorRuns
	interval time.Duration
}

func newPolicyAdvisorRunner(d *deps) (*policyAdvisorRunner, error) {
	if d == nil || d.db == nil {
		return nil, errors.New("CONTROL_API_POLICY_ADVISOR requires CONTROL_API_DATABASE_URL_FILE")
	}
	interval := d.cfg.policyAdvisor.interval
	if interval < policyAdvisorMinInterval || interval > policyAdvisorMaxInterval {
		interval = policyAdvisorDefaultInterval
	}
	return &policyAdvisorRunner{tenants: kill.PostgresRecords{DB: d.db}.TenantIDs, advisor: d.policyAdvisorService(), interval: interval}, nil
}

// tick runs one pass: every tenant once, one at a time. A tenant that fails is left for the
// next pass and the others still run. A pass in which a run's limits kept candidates back says
// so in one line: two counts, no tenant and no proposal.
func (n *policyAdvisorRunner) tick(ctx context.Context) {
	ids, err := n.tenants(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log.Print("policy advisor: tenant list unavailable")
		}
		return
	}
	failed, left, cut := false, 0, 0
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		tctx, err := tenancy.WithTenant(ctx, id)
		if err != nil {
			continue
		}
		_, more, err := n.advisor.RunTenant(tctx)
		if err != nil {
			failed = true
		}
		if more > 0 {
			left, cut = left+more, cut+1
		}
	}
	if cut > 0 && ctx.Err() == nil {
		log.Printf("policy advisor: %d candidates of %d tenants were not raised this pass (the per-run limits; raised once earlier ones are decided)", left, cut)
	}
	if failed && ctx.Err() == nil {
		log.Print("policy advisor: some tenants were not run this pass (retried on the next)")
	}
}

func (n *policyAdvisorRunner) run(ctx context.Context) {
	ticker := time.NewTicker(n.interval)
	defer ticker.Stop()
	for {
		n.tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// startPolicyAdvisorRunner runs the runner until boot closes; close cancels and awaits it
// before the database closes (cleanup runs in reverse order).
func startPolicyAdvisorRunner(b *boot, d *deps) error {
	n, err := newPolicyAdvisorRunner(d)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		n.run(ctx)
		close(done)
	}()
	b.cleanup = append(b.cleanup, func() {
		cancel()
		select {
		case <-done:
		case <-time.After(policyAdvisorStopTimeout):
		}
	})
	return nil
}
