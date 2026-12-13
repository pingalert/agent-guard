package invoke

import (
	"sync"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
)

var attestation struct {
	sync.RWMutex
	checker AttestationChecker
}

// RegisterAttestationChecker installs the process-wide attestation checker the gate calls
// after an admitted qualification decision. Registering nil removes it; with no checker the
// step is a no-op. A later registration replaces an earlier one.
func RegisterAttestationChecker(checker AttestationChecker) {
	attestation.Lock()
	defer attestation.Unlock()
	attestation.checker = checker
}

func registeredAttestationChecker() AttestationChecker {
	attestation.RLock()
	defer attestation.RUnlock()
	return attestation.checker
}

// StartGuard returns the governance/agent option that installs this gate on every run start
// of an agent.Service. The composition root passes it to agent.NewService.
func (g *Gate) StartGuard() agent.Option {
	return agent.WithStartGuard(g.check)
}
