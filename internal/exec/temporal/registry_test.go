package temporal

import (
	"errors"
	"reflect"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
)

func studioWorkflow() {}
func coreWorkflow()   {}

func testRegistry(t *testing.T) *Registry {
	t.Helper()
	r := NewRegistry()
	for _, def := range []WorkflowDefinition{
		{Name: "dep.studio.Review", Pack: "dep.studio", Func: studioWorkflow},
		{Name: "dep.core.Publish", Pack: "dep.core", Func: coreWorkflow},
	} {
		if err := r.Register(def); err != nil {
			t.Fatalf("register %s: %v", def.Name, err)
		}
	}
	return r
}

func TestDesiredWorkloadsZeroWhenPacksOff(t *testing.T) {
	r := testRegistry(t)
	cases := []struct {
		name string
		ents kernel.Entitlements
		want int
	}{
		{"no entitlements", nil, 0},
		{"empty entitlements", kernel.Entitlements{}, 0},
		{"temporal off, workflow pack on", kernel.Entitlements{PackID: kernel.PackOff, "dep.studio": kernel.PackEnabled}, 0},
		{"temporal absent, workflow pack on", kernel.Entitlements{"dep.studio": kernel.PackEnabled}, 0},
		{"temporal on, every workflow pack off", kernel.Entitlements{PackID: kernel.PackEnabled, "dep.studio": kernel.PackOff, "dep.core": kernel.PackOff}, 0},
		{"temporal on, workflow pack only licensed", kernel.Entitlements{PackID: kernel.PackEnabled, "dep.studio": kernel.PackLicensed}, 0},
		{"temporal licensed, workflow pack on", kernel.Entitlements{PackID: kernel.PackLicensed, "dep.studio": kernel.PackEnabled}, 0},
		{"unparseable state fails closed", kernel.Entitlements{PackID: "on", "dep.studio": kernel.PackEnabled}, 0},
		{"temporal and one workflow pack on", kernel.Entitlements{PackID: kernel.PackEnabled, "dep.studio": kernel.PackEnabled}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := DesiredWorkloads(tc.ents, r); got != tc.want {
				t.Fatalf("DesiredWorkloads = %d, want %d", got, tc.want)
			}
		})
	}
	if got := DesiredWorkloads(kernel.Entitlements{PackID: kernel.PackEnabled, "dep.studio": kernel.PackEnabled}, nil); got != 0 {
		t.Fatalf("nil registry DesiredWorkloads = %d, want 0", got)
	}
	if got := DesiredWorkloads(kernel.Entitlements{PackID: kernel.PackEnabled, "dep.studio": kernel.PackEnabled}, NewRegistry()); got != 0 {
		t.Fatalf("empty registry DesiredWorkloads = %d, want 0", got)
	}
}

func TestRegistryRejectsDuplicateWorkflow(t *testing.T) {
	r := testRegistry(t)
	err := r.Register(WorkflowDefinition{Name: "dep.studio.Review", Pack: "dep.core", Func: coreWorkflow})
	if !errors.Is(err, ErrDuplicateWorkflow) {
		t.Fatalf("duplicate name error = %v, want ErrDuplicateWorkflow", err)
	}
	if !reflect.DeepEqual(r.Names(), []string{"dep.core.Publish", "dep.studio.Review"}) {
		t.Fatalf("duplicate registration mutated registry: %v", r.Names())
	}
	// A plugin carrying a duplicate is rejected atomically: none of its workflows register.
	err = r.RegisterPlugin(pluginFunc{{Name: "dep.core.Other", Pack: "dep.core", Func: coreWorkflow}, {Name: "dep.core.Other", Pack: "dep.core", Func: coreWorkflow}})
	if !errors.Is(err, ErrDuplicateWorkflow) {
		t.Fatalf("plugin duplicate error = %v", err)
	}
	if len(r.Names()) != 2 {
		t.Fatalf("partial plugin registration: %v", r.Names())
	}
	for name, def := range map[string]WorkflowDefinition{
		"empty name":        {Pack: "dep.core", Func: coreWorkflow},
		"unsafe name":       {Name: "dep core/../x", Pack: "dep.core", Func: coreWorkflow},
		"empty pack":        {Name: "dep.core.X", Func: coreWorkflow},
		"temporal own pack": {Name: "dep.core.Y", Pack: PackID, Func: coreWorkflow},
		"nil func":          {Name: "dep.core.Z", Pack: "dep.core"},
		"non-func":          {Name: "dep.core.W", Pack: "dep.core", Func: "not a func"},
	} {
		if err := r.Register(def); !errors.Is(err, ErrInvalidWorkflow) {
			t.Fatalf("%s: error = %v, want ErrInvalidWorkflow", name, err)
		}
	}
	if err := (*Registry)(nil).Register(WorkflowDefinition{Name: "a.b", Pack: "a", Func: coreWorkflow}); !errors.Is(err, ErrInvalidWorkflow) {
		t.Fatalf("nil registry error = %v", err)
	}
	if err := r.RegisterPlugin(nil); !errors.Is(err, ErrInvalidWorkflow) {
		t.Fatalf("nil plugin error = %v", err)
	}
}

func TestRegistryEntitledOnlyAndFailsClosed(t *testing.T) {
	r := testRegistry(t)
	plan, err := r.Entitled(kernel.Entitlements{PackID: kernel.PackEnabled, "dep.studio": kernel.PackEnabled, "dep.core": kernel.PackOff}, nil)
	if err != nil || len(plan) != 1 || plan[0].Name != "dep.studio.Review" {
		t.Fatalf("entitled plan = %v, %v; want only dep.studio.Review", plan, err)
	}
	plan, err = r.Entitled(kernel.Entitlements{PackID: kernel.PackEnabled, "dep.studio": kernel.PackEnabled, "dep.core": kernel.PackEnabled}, nil)
	if err != nil || len(plan) != 2 || plan[0].Name != "dep.core.Publish" || plan[1].Name != "dep.studio.Review" {
		t.Fatalf("plan not deterministic/sorted: %v, %v", plan, err)
	}
	plan, err = r.Entitled(kernel.Entitlements{PackID: kernel.PackEnabled, "dep.studio": kernel.PackEnabled, "dep.core": kernel.PackEnabled}, []string{"dep.core.Publish"})
	if err != nil || len(plan) != 1 || plan[0].Name != "dep.core.Publish" {
		t.Fatalf("requested subset plan = %v, %v", plan, err)
	}
	if _, err := r.Entitled(kernel.Entitlements{PackID: kernel.PackEnabled, "dep.studio": kernel.PackEnabled}, []string{"dep.studio.Unknown"}); !errors.Is(err, ErrUnknownWorkflow) {
		t.Fatalf("unknown requested workflow error = %v", err)
	}
	if _, err := r.Entitled(kernel.Entitlements{PackID: kernel.PackEnabled, "dep.studio": kernel.PackEnabled}, []string{"dep.studio.Review", "dep.studio.Review"}); !errors.Is(err, ErrDuplicateWorkflow) {
		t.Fatalf("duplicate requested workflow error = %v", err)
	}
	if _, err := r.Entitled(nil, nil); !errors.Is(err, ErrEntitlementLookup) {
		t.Fatalf("nil entitlements error = %v", err)
	}
	if _, err := r.Entitled(kernel.Entitlements{PackID: "yes"}, nil); !errors.Is(err, ErrEntitlementLookup) {
		t.Fatalf("invalid state error = %v", err)
	}
	if _, err := r.Entitled(kernel.Entitlements{"": kernel.PackEnabled}, nil); !errors.Is(err, ErrEntitlementLookup) {
		t.Fatalf("empty pack id error = %v", err)
	}
}

type pluginFunc []WorkflowDefinition

func (p pluginFunc) Workflows() []WorkflowDefinition { return p }
