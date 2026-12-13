package toolgw

import (
	"strings"
	"testing"
)

// TestOutputHeadersUseTheAgentGuardPrefix pins the renamed output headers (O-1): the injection score, its
// signals and the spotlight marker all start with X-Agent-Guard-Output-, the prefix the MCP endpoint copies.
func TestOutputHeadersUseTheAgentGuardPrefix(t *testing.T) {
	for _, h := range []string{HeaderOutputInjectionScore, HeaderOutputInjectionSignals, HeaderOutputSpotlit} {
		if !strings.HasPrefix(h, "X-Agent-Guard-Output-") {
			t.Errorf("output header %q does not start with X-Agent-Guard-Output-", h)
		}
	}
}
