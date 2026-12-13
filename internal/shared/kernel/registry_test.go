package kernel

import (
	"reflect"
	"strings"
	"testing"
)

type testPack struct {
	id    PackID
	deps  []PackID
	calls *int
}

type panicPack struct{ testPack }

func (p panicPack) Register(*Registration) { panic("registration failed") }

func (p testPack) ID() PackID             { return p.id }
func (p testPack) Dependencies() []PackID { return p.deps }
func (p testPack) Register(r *Registration) {
	*p.calls++
	r.Routes = append(r.Routes, "/"+string(p.id))
	r.UI = append(r.UI, string(p.id))
	r.Workflows = append(r.Workflows, string(p.id))
	r.Consumers = append(r.Consumers, string(p.id))
	r.Workloads = append(r.Workloads, Workload{Name: string(p.id)})
}

func TestRegistryDisabledPackRegistersNothing(t *testing.T) {
	for _, state := range []PackState{PackOff, PackLicensed} {
		t.Run(string(state), func(t *testing.T) {
			calls := 0
			result, err := (Registry{Packs: []Pack{testPack{id: "quality", calls: &calls}}, Entitlements: Entitlements{"quality": state}}).Resolve()
			if err != nil {
				t.Fatal(err)
			}
			if calls != 0 || len(result.Routes) != 0 || len(result.UI) != 0 || len(result.Workflows) != 0 || len(result.Consumers) != 0 || len(result.DesiredWorkloads) != 0 {
				t.Fatalf("disabled pack registered: calls=%d result=%+v", calls, result)
			}
		})
	}
}

func TestRegistryEnabledPackRegistersOnce(t *testing.T) {
	calls := 0
	result, err := (Registry{Packs: []Pack{testPack{id: "quality", calls: &calls}}, Entitlements: Entitlements{"quality": PackEnabled}}).Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || !reflect.DeepEqual(result.Routes, []string{"/quality"}) || !reflect.DeepEqual(result.UI, []string{"quality"}) || !reflect.DeepEqual(result.Workflows, []string{"quality"}) || !reflect.DeepEqual(result.Consumers, []string{"quality"}) || !reflect.DeepEqual(result.DesiredWorkloads, []Workload{{Name: "quality"}}) {
		t.Fatalf("enabled pack not registered exactly once: calls=%d result=%+v", calls, result)
	}
}

func TestRegistryRejectsCycle(t *testing.T) {
	calls := 0
	_, err := (Registry{Packs: []Pack{testPack{id: "a", deps: []PackID{"b"}, calls: &calls}, testPack{id: "b", deps: []PackID{"a"}, calls: &calls}}}).Resolve()
	if err == nil || !strings.Contains(err.Error(), "cycle") || calls != 0 {
		t.Fatalf("cycle must abort before registration: err=%v calls=%d", err, calls)
	}
}

func TestRegistryRejectsUnknownDependency(t *testing.T) {
	calls := 0
	_, err := (Registry{Packs: []Pack{testPack{id: "a", deps: []PackID{"missing"}, calls: &calls}}}).Resolve()
	if err == nil || !strings.Contains(err.Error(), "missing") || calls != 0 {
		t.Fatalf("unknown dependency must abort before registration: err=%v calls=%d", err, calls)
	}
}

func TestRegistryRejectsDuplicateID(t *testing.T) {
	calls := 0
	_, err := (Registry{Packs: []Pack{testPack{id: "a", calls: &calls}, testPack{id: "a", calls: &calls}}}).Resolve()
	if err == nil || !strings.Contains(err.Error(), "duplicate") || calls != 0 {
		t.Fatalf("duplicate ID must abort before registration: err=%v calls=%d", err, calls)
	}
}

func TestRegistryDeterministicDependencyOrder(t *testing.T) {
	calls := 0
	registry := Registry{Packs: []Pack{testPack{id: "z", deps: []PackID{"a"}, calls: &calls}, testPack{id: "b", calls: &calls}, testPack{id: "a", calls: &calls}}, Entitlements: Entitlements{"a": PackEnabled, "b": PackEnabled, "z": PackEnabled}}
	result, err := registry.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(result.Order, []PackID{"a", "b", "z"}) || !reflect.DeepEqual(result.Routes, []string{"/a", "/b", "/z"}) {
		t.Fatalf("unexpected DAG order: %+v", result)
	}
}

func TestRegistryRejectsDisabledDependencyBeforeAnyRegistration(t *testing.T) {
	for _, state := range []PackState{PackOff, PackLicensed} {
		t.Run(string(state), func(t *testing.T) {
			calls := 0
			_, err := (Registry{
				Packs: []Pack{
					testPack{id: "a", calls: &calls},
					testPack{id: "middle", calls: &calls},
					testPack{id: "z", deps: []PackID{"middle"}, calls: &calls},
				},
				Entitlements: Entitlements{"a": PackEnabled, "middle": state, "z": PackEnabled},
			}).Resolve()
			if err == nil || !strings.Contains(err.Error(), "z") || !strings.Contains(err.Error(), "middle") || !strings.Contains(err.Error(), string(state)) || calls != 0 {
				t.Fatalf("enabled dependency %s must abort all registration: err=%v calls=%d", state, err, calls)
			}
		})
	}
}

func TestRegistryRejectsDuplicateDependency(t *testing.T) {
	calls := 0
	_, err := (Registry{Packs: []Pack{
		testPack{id: "a", calls: &calls},
		testPack{id: "z", deps: []PackID{"a", "a"}, calls: &calls},
	}, Entitlements: Entitlements{"a": PackEnabled, "z": PackEnabled}}).Resolve()
	if err == nil || !strings.Contains(err.Error(), "duplicate dependency") || calls != 0 {
		t.Fatalf("duplicate dependency must abort registration: err=%v calls=%d", err, calls)
	}
}

func TestRegistryRejectsInvalidState(t *testing.T) {
	calls := 0
	_, err := (Registry{Packs: []Pack{testPack{id: "a", calls: &calls}}, Entitlements: Entitlements{"a": "unknown"}}).Resolve()
	if err == nil || !strings.Contains(err.Error(), "invalid state") || calls != 0 {
		t.Fatalf("invalid state must abort registration: err=%v calls=%d", err, calls)
	}
}

func TestRegistryRegistrationPanicAborts(t *testing.T) {
	calls := 0
	defer func() {
		if recovered := recover(); recovered != "registration failed" || calls != 0 {
			t.Fatalf("registration panic must abort before later pack: panic=%v calls=%d", recovered, calls)
		}
	}()
	_, _ = (Registry{Packs: []Pack{
		panicPack{testPack{id: "a", calls: &calls}},
		testPack{id: "z", calls: &calls},
	}, Entitlements: Entitlements{"a": PackEnabled, "z": PackEnabled}}).Resolve()
	t.Fatal("registration panic was swallowed")
}

func TestRegistryDigestStableUnderPackPermutation(t *testing.T) {
	calls := 0
	a := testPack{id: "a", calls: &calls}
	z := testPack{id: "z", deps: []PackID{"a"}, calls: &calls}
	states := Entitlements{"a": PackEnabled, "z": PackEnabled}
	first, err := (Registry{Packs: []Pack{z, a}, Entitlements: states}).Resolve()
	if err != nil {
		t.Fatal(err)
	}
	second, err := (Registry{Packs: []Pack{a, z}, Entitlements: states}).Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if first.Digest == "" || first.Digest != second.Digest || !reflect.DeepEqual(first.Order, second.Order) || !reflect.DeepEqual(first.Routes, second.Routes) {
		t.Fatalf("permuted input changed resolved graph: first=%+v second=%+v", first, second)
	}
}
