package kafka

import (
	"reflect"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
)

// F1: with the pack off (off, licensed or absent) the kernel registers no consumer and no
// workload; only an enabled pack desires the kafka-publisher workload.
func TestPackOffRegistersNoWorkload(t *testing.T) {
	if PackID != "exec.events.kafka" {
		t.Fatalf("pack id %q", PackID)
	}
	for _, ents := range []kernel.Entitlements{{}, {PackID: kernel.PackOff}, {PackID: kernel.PackLicensed}} {
		got, err := kernel.Registry{Packs: []kernel.Pack{Pack{}}, Entitlements: ents}.Resolve()
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Enabled)+len(got.Consumers)+len(got.DesiredWorkloads)+len(got.Routes)+len(got.UI)+len(got.Workflows) != 0 {
			t.Fatalf("pack off (%v) registered something: %+v", ents, got)
		}
	}
	on, err := kernel.Registry{Packs: []kernel.Pack{Pack{}}, Entitlements: kernel.Entitlements{PackID: kernel.PackEnabled}}.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(on.DesiredWorkloads, []kernel.Workload{{Name: "kafka-publisher"}}) || !reflect.DeepEqual(on.Consumers, []string{"exec.events.kafka.outbox-relay"}) {
		t.Fatalf("pack on registration: %+v", on)
	}
	if len(on.Routes)+len(on.UI)+len(on.Workflows) != 0 {
		t.Fatalf("the pack has no route, UI or workflow: %+v", on)
	}
	if len((Pack{}).Dependencies()) != 0 {
		t.Fatal("the pack depends on Shared Fabric only")
	}
}
