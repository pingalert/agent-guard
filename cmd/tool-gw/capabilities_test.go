package main

import (
	"os"
	"regexp"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
)

// TestToolGwCachesCapabilities: the served gateway reads the tool registry through the capability
// cache: capabilityLookup builds it, and build passes capabilityLookup's lookup to the gateway. build also
// registers the kill poller's collectors on its registry.
func TestToolGwCachesCapabilities(t *testing.T) {
	// the steer interfaces pass through the cache, or every tenant-policy steer is refused.
	if _, ok := capabilityLookup(nil).(toolgw.ToolEntitlements); !ok {
		t.Fatalf("capability lookup %T is no toolgw.ToolEntitlements: every steer would be refused", capabilityLookup(nil))
	}
	if _, ok := capabilityLookup(nil).(toolgw.ToolPrivilege); !ok {
		t.Fatalf("capability lookup %T is no toolgw.ToolPrivilege", capabilityLookup(nil))
	}
	if _, ok := capabilityLookup(nil).(*toolgw.CachedCapabilities); !ok {
		t.Fatalf("capability lookup = %T, want *toolgw.CachedCapabilities", capabilityLookup(nil))
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^\s+Capabilities:\s+capabilityLookup\(db\),$`).Match(src) {
		t.Fatal("build does not pass capabilityLookup(db) as the gateway's Capabilities")
	}
	if !regexp.MustCompile(`(?m)^\s+if err = toolgw\.RegisterKillPollerMetrics\(metrics\); err != nil \{$`).Match(src) {
		t.Fatal("build does not register the kill poller's metrics")
	}
}
