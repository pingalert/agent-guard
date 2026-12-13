package main

// the platform chart's demo files are bound to what this binary
// composes and parses, so a drift fails here rather than at a demo install.

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"testing"

	"github.com/pingalert/agent-guard/internal/adapters/runtime/script"
	"github.com/pingalert/agent-guard/internal/exec/runtime"
	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
)

const (
	demoEntitlementsFile = "../../deploy/helm/platform/files/demo-entitlements.json"
	demoRuntimeScript    = "../../deploy/helm/platform/files/runtime-demo-script.json"
)

// demoForwardPacks are packs the demo entitles before the composition knows them:
// agp.sre joins composedPackIDs once cost route merges. The union with the
// composed set is idempotent, so the file stays correct after that merge.
var demoForwardPacks = []kernel.PackID{"agp.sre"}

var updateDemoEntitlements = flag.Bool("update-demo-entitlements", false, "rewrite deploy/helm/platform/files/demo-entitlements.json from composedPackIDs()")

// demoEntitlements is the chart's all-packs entitlement document: every composed pack plus the
// forward set, each "enabled", in the parseEntitlements format (sorted keys, two-space indent,
// trailing newline).
func demoEntitlements(t *testing.T) []byte {
	t.Helper()
	packs := map[kernel.PackID]kernel.PackState{}
	for _, id := range composedPackIDs() {
		packs[id] = kernel.PackEnabled
	}
	for _, id := range demoForwardPacks {
		packs[id] = kernel.PackEnabled
	}
	raw, err := json.MarshalIndent(packs, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

func TestDemoEntitlementsFileEqualsComposedPacks(t *testing.T) {
	want := demoEntitlements(t)
	if *updateDemoEntitlements {
		if err := os.WriteFile(demoEntitlementsFile, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(demoEntitlementsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from composedPackIDs() + %v (regenerate with -update-demo-entitlements and review the diff):\n got: %s\nwant: %s",
			demoEntitlementsFile, demoForwardPacks, got, want)
	}
	// The file must be accepted by the reader control-api and the worker use for
	// PLATFORM_ENTITLEMENTS_FILE (exectemporal.EntitlementFile, strict, duplicate-free).
	path := t.TempDir() + "/entitlements.json"
	if err := os.WriteFile(path, got, 0o600); err != nil {
		t.Fatal(err)
	}
	install, err := exectemporal.EntitlementFile(path)(context.Background())
	if err != nil {
		t.Fatalf("PLATFORM_ENTITLEMENTS_FILE reader refuses the demo file: %v", err)
	}
	for id, state := range install {
		if state != kernel.PackEnabled {
			t.Fatalf("pack %s is %q, want enabled", id, state)
		}
	}
}

func TestDemoRuntimeScriptParses(t *testing.T) {
	raw, err := os.ReadFile(demoRuntimeScript)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := script.ParseFixture(raw)
	if err != nil {
		t.Fatalf("script.ParseFixture(%s): %v", demoRuntimeScript, err)
	}
	if len(parsed.Steps) == 0 {
		t.Fatal("the demo runtime script has no steps")
	}
	if last := parsed.Steps[len(parsed.Steps)-1].Type; last != runtime.EventSucceeded {
		t.Fatalf("the last step is %q, want %q", last, runtime.EventSucceeded)
	}
	for i, step := range parsed.Steps {
		if step.Type == runtime.EventAwaitingInput {
			t.Fatalf("step %d is %q: the demo script must run to completion without input", i, step.Type)
		}
	}
}
