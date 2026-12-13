package toolgw

import (
	"context"
	"os"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

// P5 defaults (the spec's hybridnoop.Install). InstallHybridNoop runs from this package's
// init(), so neither gateway.go nor cmd/tool-gw/main.go wires it: the agp.hybrid pack
// follows the process flag AGP_HYBRID_ENABLED ("true" only; the Helm fragment
// values-fragments/hybrid-split.yaml defaults it off) and the BundleGuard is deny-closed
// until a later registration installs the real guard. With the pack off the guard is
// skipped entirely (skip-when-off), whatever the tool's risk; with it on, a privileged tool
// and no guard registered every call is 503 before any side effect, and a non-privileged
// tool is unaffected. RegisterHybridPack and RegisterBundleGuard replace either default.

func init() { InstallHybridNoop() }

// InstallHybridNoop installs the P5 defaults where nothing is registered yet.
func InstallHybridNoop() {
	enabled := os.Getenv("AGP_HYBRID_ENABLED") == "true"
	hybridregistry.Lock()
	defer hybridregistry.Unlock()
	if hybridregistry.pack == nil {
		hybridregistry.pack = func(context.Context) bool { return enabled }
	}
}

type denyClosedBundleGuard struct{}

func (denyClosedBundleGuard) Allow(context.Context, *platformv1.ActionEnvelopeV1) error {
	return ErrBundleGuardNotConfigured
}

func hybridPackOff(context.Context) bool { return false }

// resetHybridHooks clears every P5 registration (tests only; production never
// unregisters).
func resetHybridHooks() {
	hybridregistry.Lock()
	defer hybridregistry.Unlock()
	hybridregistry.guard, hybridregistry.pack = nil, nil
}
