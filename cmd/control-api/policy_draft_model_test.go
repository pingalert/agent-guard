package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policystudio"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

type draftPromptStore struct {
	refs   []object.ObjectRef
	bodies [][]byte
	err    error
}

func (s *draftPromptStore) Put(ref object.ObjectRef, body []byte) error {
	if s.err != nil {
		return s.err
	}
	s.refs, s.bodies = append(s.refs, ref), append(s.bodies, append([]byte(nil), body...))
	return nil
}

func (s *draftPromptStore) Get(string, string) (object.ObjectRef, []byte, error) {
	return object.ObjectRef{}, nil, object.ErrNotFound
}

type draftGateway struct {
	reqs  []modelgw.ModelRequest
	scope []string
	resp  modelgw.ModelResponse
	err   error
}

func (g *draftGateway) Complete(ctx context.Context, req modelgw.ModelRequest) (modelgw.ModelResponse, error) {
	scope, _ := tenancy.FromContext(ctx)
	g.reqs, g.scope = append(g.reqs, req), append(g.scope, scope.TenantID)
	return g.resp, g.err
}

// TestPolicyDraftModelConfig: CONTROL_API_POLICY_DRAFT_MODEL names a model the gateway serves,
// or the boot fails naming the variable.
func TestPolicyDraftModelConfig(t *testing.T) {
	served := completionConfig{gateway: &gatewayFile{models: map[string]gatewayModel{"gpt-small": {}}}}
	for name, tc := range map[string]struct {
		value string
		comp  completionConfig
		want  string
		fails bool
	}{
		"unset":             {"", completionConfig{}, "", false},
		"served":            {"gpt-small", served, "gpt-small", false},
		"mock":              {mockModelName, completionConfig{gatewayMock: true}, mockModelName, false},
		"not served":        {"gpt-large", served, "", true},
		"no gateway":        {"gpt-small", completionConfig{}, "", true},
		"mock not enabled":  {mockModelName, served, "", true},
		"not a model token": {"GPT Small", served, "", true},
	} {
		c := config{completion: tc.comp}
		err := loadPolicyDraftModelConfig(&c, func(k string) string {
			if k == "CONTROL_API_POLICY_DRAFT_MODEL" {
				return tc.value
			}
			return ""
		})
		if (err != nil) != tc.fails || c.policyDraftModel != tc.want || (err != nil && !strings.Contains(err.Error(), "CONTROL_API_POLICY_DRAFT_MODEL")) {
			t.Fatalf("%s: %q %v", name, c.policyDraftModel, err)
		}
	}
}

// TestGatewayDraftModel: the prompt is stored content-addressed under the caller's tenant and the
// gateway is asked under that tenant with the studio's purpose; every failure is one opaque error.
func TestGatewayDraftModel(t *testing.T) {
	const tenant = "01900000-0000-7000-8000-0000000000a1"
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	store := &draftPromptStore{}
	gw := &draftGateway{resp: modelgw.ModelResponse{Model: "gpt-small", Output: `{"rego":"x"}`}}
	m := gatewayDraftModel{gateway: gw, prompts: store, model: "gpt-small"}
	modelID, answer, err := m.Draft(ctx, []byte("the prompt"), "policy-draft:abc")
	if err != nil || modelID != "gpt-small" || answer != `{"rego":"x"}` {
		t.Fatalf("draft = %q %q %v", modelID, answer, err)
	}
	ref := store.refs[0]
	if ref.TenantID != tenant || !strings.HasPrefix(ref.Key, policyDraftPromptPrefix) || !strings.HasSuffix(ref.Key, ref.SHA256+".txt") ||
		ref.Size != 10 || ref.Encryption != "AES256" || string(store.bodies[0]) != "the prompt" {
		t.Fatalf("stored %+v", ref)
	}
	req := gw.reqs[0]
	if req.TenantID != tenant || gw.scope[0] != tenant || req.PromptRef != ref.Key || req.Purpose != policystudio.DraftPurpose ||
		req.Model != "gpt-small" || req.IdempotencyKey != "policy-draft:abc" {
		t.Fatalf("request %+v", req)
	}

	if _, _, err := m.Draft(context.Background(), []byte("p"), "k"); !errors.Is(err, errPolicyDraftModel) {
		t.Fatalf("no tenant: %v", err)
	}
	gw.err = modelgw.ErrBudgetExceeded
	if _, _, err := m.Draft(ctx, []byte("p"), "k"); !errors.Is(err, errPolicyDraftModel) || strings.Contains(err.Error(), "budget") {
		t.Fatalf("gateway failure: %v", err)
	}
	gw.err, gw.resp.Model = nil, "other"
	if _, _, err := m.Draft(ctx, []byte("p"), "k"); !errors.Is(err, errPolicyDraftModel) {
		t.Fatalf("another model answered: %v", err)
	}
	store.err = errors.New("store down")
	if _, _, err := m.Draft(ctx, []byte("p"), "k"); !errors.Is(err, errPolicyDraftModel) {
		t.Fatalf("store failure: %v", err)
	}
	// Composition: no model configured is the template matcher (nil); a configured model without
	// the gateway or the object store is a start error naming what is missing, never a silent
	// fallback to the matcher.
	d := &deps{}
	if model, err := d.policyDraftModel(); model != nil || err != nil {
		t.Fatalf("a model without configuration: %v", err)
	}
	d.cfg.policyDraftModel = "gpt-small"
	if model, err := d.policyDraftModel(); model != nil || err == nil || !strings.Contains(err.Error(), "model gateway") {
		t.Fatalf("a model without a gateway: %v", err)
	}
	d.gateway = gw
	if model, err := d.policyDraftModel(); model != nil || err == nil || !strings.Contains(err.Error(), "object store") {
		t.Fatalf("a model without an object store: %v", err)
	}
	if _, err := d.policyStudio(nil); err == nil || !strings.Contains(err.Error(), "object store") {
		t.Fatalf("the studio composed without an object store: %v", err)
	}
	d.objects = store
	if model, err := d.policyDraftModel(); model == nil || err != nil {
		t.Fatalf("no model with a gateway and a store: %v", err)
	}
}
