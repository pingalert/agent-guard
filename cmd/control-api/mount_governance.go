package main

// Governance plane group (spec §2). Cross-module reads use the modules' own exported adapters
// over the public services (graph.AgentRegistry, a2a.DelegationRegistry, ...), composed here.

import (
	"context"
	sodwf "github.com/pingalert/agent-guard/internal/exec/temporal/sod"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policystudio"
	"errors"
	"net/http"

	"github.com/pingalert/agent-guard/internal/modules/governance/a2a"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/autonomy"
	"github.com/pingalert/agent-guard/internal/modules/governance/bundle"
	"github.com/pingalert/agent-guard/internal/modules/governance/contextfw"
	"github.com/pingalert/agent-guard/internal/modules/governance/delegation"
	"github.com/pingalert/agent-guard/internal/modules/governance/eventsub"
	"github.com/pingalert/agent-guard/internal/modules/governance/graph"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/modules/governance/hybrid"
	"github.com/pingalert/agent-guard/internal/modules/governance/marketplace"
	"github.com/pingalert/agent-guard/internal/modules/governance/risk/preview"
	"github.com/pingalert/agent-guard/internal/modules/governance/riskcontext"
	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
	"github.com/pingalert/agent-guard/internal/modules/governance/sre"
	"github.com/pingalert/agent-guard/internal/modules/governance/tool"
	"github.com/pingalert/agent-guard/internal/modules/governance/trustedissuer"
	shareddelegation "github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/edition"

	hitlwf "github.com/pingalert/agent-guard/internal/exec/temporal/hitl"
	"github.com/prometheus/client_golang/prometheus"
)

func mountGovernance(d *deps, h map[string]http.Handler) error {
	// The risk preview is pure (no database); without a risk map it answers 503 itself.
	var decider preview.Decider
	if d.risk != nil {
		decider = d.risk
	}
	h["modules/governance/risk/preview.NewHandler"] = preview.NewHandler(decider, d.packOn(preview.PreviewPacks...))
	// autonomy pack definition (read-only, no database).
	autonomyPack, err := autonomy.NewPack()
	if err != nil {
		return err
	}
	h["modules/governance/autonomy.NewHandler"] = autonomy.NewHandler(autonomyPack, d.packOn(autonomy.PackID))
	if d.db == nil {
		if d.cfg.runTaint {
			return errRunTaintNoDatabase
		}
		return nil
	}
	bundleOpts := []bundle.Option{bundle.WithPack(d.packOn(packAgpHybrid))}
	if d.objects != nil {
		bundleOpts = append(bundleOpts, bundle.WithObjects(d.objects))
	}
	bundles := bundle.NewService(d.db, bundleOpts...)
	// with CONTROL_API_RUN_TAINT=enabled every created run starts its
	// taint once. Off, runTaint is nil and nothing below changes. The run-start qualification
	// gate and its break-glass route are not composed (they left with the data plane).
	runTaint, err := d.newRunTaint()
	if err != nil {
		return err
	}
	agentOpts := []agent.Option{agent.WithPack(d.packOn(agent.Pack)), agent.WithStartGuard(d.killStartGuard())}
	if runTaint != nil {
		// an attached run's start answers its taint lease (lease_until), so an agent
		// that starts its own run (agent-guard-hook) starts the next one before the gateway's run_taint_lost.
		agentOpts = append(agentOpts, runTaint.StartHook(), agent.WithAttachedRunLease(d.cfg.runLease), agent.WithTaintStager(runTaint))
	}
	// with CONTROL_API_RUN_TOKEN_KEY_FILE every started run answers its run token (run_token.go).
	runTokens, err := d.runTokenOption()
	if err != nil {
		return err
	}
	if runTokens != nil {
		agentOpts = append(agentOpts, runTokens)
	}
	// with CONTROL_API_RUNTIME set, every created run is handed to the runtime
	// registry after commit; the hook is the last option.
	if hook := d.runtimeStartHook(); hook != nil {
		agentOpts = append(agentOpts, hook)
	}
	agents := agent.NewService(d.db, agentOpts...)
	// pinned MCP definitions are also scored by the injection model, when one is configured.
	tools := tool.NewService(d.db, tool.WithPack(d.packOn(tool.Pack)), tool.WithDefinitionClassifier(d.definitionClassifier()))
	delegations := delegation.NewService(d.db, delegation.WithPack(d.packOn(shareddelegation.Pack)),
		delegation.WithSponsors(delegation.AgentRegistry{Agents: agents}))
	h["modules/governance/agent.NewHandler"] = agent.NewHandler(agents)
	h["modules/governance/tool.NewHandler"] = tool.NewHandler(tools)
	h["modules/governance/delegation.NewHandler"] = delegation.NewHandler(delegations)
	h["modules/governance/graph.NewHandler"] = graph.NewHandler(graph.NewService(graph.WithPack(d.packOn(graph.Pack)),
		graph.WithAgents(graph.AgentRegistry{Agents: agents}), graph.WithTools(graph.ToolRegistry{Tools: tools}),
		graph.WithDelegations(graph.DelegationRegistry{Delegations: delegations})))
	ctxfw := contextfw.NewService(d.db, contextfw.WithPack(d.packOn(contextfw.Pack)))
	h["modules/governance/contextfw.NewHandler"] = contextfw.NewHandler(ctxfw)
	h["modules/governance/contextfw.NewIFCHandler"] = contextfw.NewIFCHandler(ctxfw)
	peerCallKill, err := d.killGuard(killPointPeerCall)
	if err != nil {
		return err
	}
	h["modules/governance/a2a.NewHandler"] = a2a.NewHandler(a2a.NewService(d.db, a2a.WithPack(d.packOn(a2a.Pack)),
		a2a.WithAgents(a2a.AgentRegistry{Agents: agents}), a2a.WithGrants(a2a.DelegationRegistry{Delegations: delegations}),
		a2a.WithKillGuard(peerCallKill)))
	h["modules/governance/bundle.NewHandler"] = bundle.NewHandler(bundles)
	// the hybrid data-plane registry shares one service with the data-plane
	// routes (hybrid_retention.go); its post-commit adapter ensures each data plane's retention.
	hc, err := d.hybrid()
	if err != nil {
		return err
	}
	h["modules/governance/hybrid.NewRegistryHandler"] = hybridActor(hybrid.NewRegistryHandler(hc.svc))
	// the connector registry; the sync resolves each tenant's enabled connectors from it.
	shadowSvc := shadow.NewService(d.db, agents, append([]shadow.Option{shadow.WithPack(d.packOn(shadow.Pack))}, d.shadowOptions()...)...)
	h["modules/governance/shadow.NewHandler"] = shadow.NewHandler(shadowSvc)
	h["modules/governance/shadow.NewSaaSInventoryHandler"] = shadow.NewSaaSInventoryHandler(shadowSvc, d.packOn(shadow.SaaSInventoryPack))
	// two-person risk-context changes; tool-gw reads the values.
	h["modules/governance/riskcontext.NewHandler"] = riskcontext.NewHandler(riskcontext.NewService(d.db, riskcontext.WithPack(d.packOn(riskcontext.Pack))))
	// tenant event subscriptions; endpoints must pass the operator's allow-list.
	// the stream formats (ocsf, sentinel, secops) need siem.sinks.
	eventSubs := eventsub.NewService(d.db, eventsub.WithPack(d.packOn(eventsub.Pack)), eventsub.WithEgress(d.cfg.eventSubEgress),
		eventsub.WithStreams(d.streamsAllowed))
	h["modules/governance/eventsub.NewHandler"] = eventsub.NewHandler(eventSubs)
	// the tenant's approved trusted issuers, read-only (writes go through trusted_issuer change requests).
	h["modules/governance/trustedissuer.NewHandler"] = trustedissuer.NewHandler(trustedissuer.NewService(d.db, d.packOn(trustedissuer.Pack)))
	h["modules/governance/marketplace.NewHandler"] = marketplace.NewHandler(marketplace.NewService(d.db, agents, d.marketplaceOptions()...))
	// the agp.sre cost roll-up.
	h["modules/governance/sre.NewCostRollupHandler"] = sre.NewCostRollupHandler(sre.Store{DB: d.db}, d.packOn(sre.Pack))

	// the Policy Studio. Proposing a draft files a maker-checker change request, so the
	// studio shares the sod service; without Temporal that service does not exist and the
	// studio's propose, rollback and reopen routes are 503 while the rest of it works.
	var changes *sod.Service
	// HITL waits on Temporal: without it the group is 503.
	if d.temporal != nil && d.temporal.executor != nil {
		hitlOpts := []hitl.Option{hitl.WithPack(d.packOn(shareddelegation.Pack, packExecTemporal)), hitl.WithRiskScorer(d.hitlRiskScorer()),
			hitl.WithWorkflows(hitlwf.Client{Starter: d.starter(d.temporal.taskQueue), Signaler: d.temporal.signals})}
		if d.objects != nil {
			hitlOpts = append(hitlOpts, hitl.WithObjects(d.objects))
		}
		// approval create (and so every filing by a killed agent) passes the kill switch.
		hitlKill, kerr := d.killGuard(killPointHITL)
		if kerr != nil {
			return kerr
		}
		hitlOpts = append(hitlOpts, hitl.WithKillGuard(hitlKill), hitl.WithConsequence(d.hitlConsequence()))
		h["modules/governance/hitl.NewHandler"] = hitl.NewHandler(hitl.NewService(d.db, hitlOpts...))
		// maker-checker ChangeRequests wait on Temporal like HITL.
		if changes, err = d.makerChecker(); err != nil {
			return err
		}
		h["modules/governance/sod.NewHandler"] = sod.NewHandler(changes)
		// GET /v1/approvals/{id}/arguments is served by this handler; its
		// view and create-guard counters register on the control-api registry.
		if d.metrics != nil {
			if err := hitl.RegisterArgumentsMetrics(d.metrics.registry); err != nil && !errors.As(err, new(prometheus.AlreadyRegisteredError)) {
				return err
			}
		}
	}
	studio, err := d.policyStudio(changes)
	if err != nil {
		return err
	}
	h["modules/governance/sod/policystudio.NewHandler"] = studio
	h["modules/governance/sod/policyadvisor.NewHandler"] = d.policyAdvisor()
	h["modules/governance/verdicts.NewHandler"] = d.verdictsHandler() // signed verdicts and replay
	return nil
}

// Compile-time pins: the governance service and the exec workflow agree on their method sets
// (internal/exec never imports internal/modules; the composition root adapts them).
var (
	_ sodwf.Activities = sod.WorkflowActivities{}
	_ sod.Workflows    = sodwf.Client{}
)

// hitlConsequence is the high_consequence read of the held-call views and decisions: the Tool
// Gateway's own source (sod.ConsequenceSource over this database; a miss is true, a failed read an
// error), the flag its two-approver check reads when its autonomy gate is on. Without a database it
// is nil and every view's high_consequence is null.
func (d *deps) hitlConsequence() func(ctx context.Context, tenantID, capability string, toolVersion int) (bool, error) {
	if d.db == nil {
		return nil
	}
	return sod.NewConsequenceSource(d.db).Read
}

// makerCheckerCap reads CONTROL_API_MAKER_CHECKER_FILE (the Helm fragment). Unset is the
// invalid configuration (fail closed: every grant on an active chain needs security-lead); a
// set but unreadable file stops the process.
func (d *deps) makerCheckerCap() (sod.CapConfig, error) {
	if d.cfg.makerCheckerFile == "" {
		return sod.CapConfig{ChainGapDays: sod.DefaultChainGapDays}, nil
	}
	raw, err := readBounded(d.cfg.makerCheckerFile)
	if err != nil {
		return sod.CapConfig{}, errors.New("CONTROL_API_MAKER_CHECKER_FILE unreadable")
	}
	return sod.ParseCapFragment(raw), nil
}

// sodKindAllowed is the sod licence seam: break_glass and sod_matrix need oversight.maker_checker;
// every other kind is open source.
func (d *deps) sodKindAllowed(k sod.Kind) bool {
	if k == sod.KindBreakGlass || k == sod.KindSoDMatrix {
		return d.licensed(edition.OversightMakerChecker)
	}
	return true
}

// streamsAllowed is the eventsub licence seam: the stream formats need siem.sinks.
func (d *deps) streamsAllowed() bool { return d.licensed(edition.SIEMSinks) }

// makerChecker builds the sod service (agp.identity + exec.temporal, the HITL packs). Without
// the reviewed maker_checker.rego or an ObjectStore decisions are 503 (fail closed).
func (d *deps) makerChecker() (*sod.Service, error) {
	capCfg, err := d.makerCheckerCap()
	if err != nil {
		return nil, err
	}
	// this service serves the approve route but never publishes, so it carries the
	// read-only draft check (no publisher, no signing key).
	opts := []sod.Option{sod.WithPack(d.packOn(sod.Pack, packExecTemporal)), sod.WithCapConfig(capCfg),
		sod.WithOverlayDraftChecker(policystudio.DraftChecker{}),
		sod.WithWorkflows(sodwf.Client{Starter: d.starter(d.temporal.taskQueue), Signaler: d.temporal.signals})}
	// the change-request kinds break_glass and sod_matrix need oversight.maker_checker.
	opts = append(opts, sod.WithKindAllowed(d.sodKindAllowed))
	// an approved role_mapping change writes through this replica's role-mapping cache.
	opts = append(opts, sod.WithRoleMappings(d.roleMappings(), d.cfg.bootstrapAdminGroup))
	if d.objects != nil {
		opts = append(opts, sod.WithObjects(d.objects))
	}
	if d.policies.makerChecker != "" {
		policy, err := sod.NewPolicy(d.policies.makerChecker, capCfg)
		if err != nil {
			return nil, err
		}
		opts = append(opts, sod.WithPolicy(policy))
	}
	svc := sod.NewService(d.db, opts...)
	if !svc.DraftCheckerConfigured() {
		return nil, errors.New("maker-checker: approving a policy_overlay change request has no draft check")
	}
	return svc, nil
}
