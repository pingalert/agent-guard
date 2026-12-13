package contextfw

import "github.com/pingalert/agent-guard/internal/shared/taint"

// InstallDestinationGuard registers the taint IFC guard through the frozen
// registrar (RegisterDestinationGuard), replacing the deny-closed p5noop default.
// The context-fw workload calls it at boot after Install when agp.context is on, with the
// Valkey run-taint store (taint.NewValkeyRunStore) and the control-plane decider
// (NewHTTPFlowDecider). The agent runtime must call RunStore.Start once when it creates
// each AgentRun and bind the run with taint.WithRun or, renewed, taint.WithLease (control-api
// does both: invoke.RunTaint's StartHook and the runtime manager's run binder); a run
// that was never started, or whose run-taint key was lost, is denied. A nil dependency is refused and leaves the deny-closed default in
// place. Wiring the workload into cmd/control-api is outside this change's boundary.
func InstallDestinationGuard(runs taint.RunStore, decider FlowDecider, opts ...GuardOption) error {
	guard, err := NewIFCGuard(runs, decider, opts...)
	if err != nil {
		return err
	}
	return RegisterDestinationGuard(guard)
}
