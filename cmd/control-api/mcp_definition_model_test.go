package main

import (
	"context"
	"errors"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/tool"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/policy/injection"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// definitionGateway answers every completion with answer (and err), counting them.
type definitionGateway struct {
	answer string
	err    error
	calls  int
}

func (g *definitionGateway) Complete(_ context.Context, req modelgw.ModelRequest) (modelgw.ModelResponse, error) {
	g.calls++
	return modelgw.ModelResponse{Model: req.Model, Output: g.answer}, g.err
}

// TestDefinitionClassifier: with CONTROL_API_INJECTION_MODEL and the gateway composed, the registry gets a
// classifier over that model; it asks nothing for a tenant without the exec.modelgw pack, names the classifier
// modelgw:<model>@<prompt version>, reports an unusable answer as such and passes a gateway failure on.
func TestDefinitionClassifier(t *testing.T) {
	if c := (&deps{}).definitionClassifier(); c != nil {
		t.Fatalf("unconfigured: %v, want nil", c)
	}
	if c := (&deps{cfg: config{injectionModel: "classifier-small"}}).definitionClassifier(); c != nil {
		t.Fatalf("no gateway: %v, want nil", c)
	}
	gw := &definitionGateway{answer: `{"score": 88}`}
	composed, ok := (&deps{cfg: config{injectionModel: "classifier-small"}, gateway: gw}).definitionClassifier().(gatewayDefinitionClassifier)
	if !ok || composed.model != "classifier-small" || composed.gateway != modelgw.ModelGateway(gw) || composed.entitled == nil {
		t.Fatalf("composed: %+v", composed)
	}
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	entitled := true
	c := gatewayDefinitionClassifier{gateway: gw, model: "classifier-small", entitled: func(context.Context) bool { return entitled }}
	got, err := c.ClassifyDefinition(ctx, "Find issues by text")
	if err != nil || got.Classifier != "modelgw:classifier-small@"+injection.ModelPromptVersion || got.Score != 88 || gw.calls != 1 {
		t.Fatalf("scored: %+v %v (%d calls)", got, err, gw.calls)
	}
	entitled = false
	if _, err = c.ClassifyDefinition(ctx, "x"); !errors.Is(err, tool.ErrClassifierNotEntitled) || gw.calls != 1 {
		t.Fatalf("pack off: %v (%d calls), want ErrClassifierNotEntitled and no call", err, gw.calls)
	}
	entitled = true
	gw.answer = "probably 80"
	if _, err = c.ClassifyDefinition(ctx, "x"); !errors.Is(err, tool.ErrClassifierUnusable) {
		t.Fatalf("unusable: %v, want ErrClassifierUnusable", err)
	}
	gw.err = modelgw.ErrBudgetExceeded
	if _, err = c.ClassifyDefinition(ctx, "x"); !errors.Is(err, modelgw.ErrBudgetExceeded) {
		t.Fatalf("budget: %v, want ErrBudgetExceeded", err)
	}

	// The composition's own pack check is the only gate (the gateway checks no pack), so its value is asserted: the
	// exec.modelgw pack decides, not another pack (the tool pack is on throughout) and not a closure that says yes.
	db, ents := fakeEntDB(t)
	gw2 := &definitionGateway{answer: `{"score": 12}`}
	wired := (&deps{cfg: config{injectionModel: "classifier-small"}, gateway: gw2,
		ents: entitlement.NewPostgres(db, nil, nil, kernel.Entitlements{modelgw.PackID: kernel.PackEnabled, tool.Pack: kernel.PackEnabled})}).definitionClassifier()
	ents.set(tenantA, string(tool.Pack), "enabled")
	ents.set(tenantA, string(modelgw.PackID), "off")
	if _, err = wired.ClassifyDefinition(ctx, "x"); !errors.Is(err, tool.ErrClassifierNotEntitled) || gw2.calls != 0 {
		t.Fatalf("modelgw pack off: %v (%d calls), want ErrClassifierNotEntitled and no call", err, gw2.calls)
	}
	ents.set(tenantA, string(modelgw.PackID), "enabled")
	if got, err = wired.ClassifyDefinition(ctx, "x"); err != nil || got.Score != 12 || gw2.calls != 1 {
		t.Fatalf("modelgw pack on: %+v %v (%d calls), want a score and one call", got, err, gw2.calls)
	}
}
