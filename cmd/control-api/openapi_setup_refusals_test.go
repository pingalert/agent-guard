package main

import (
	"os"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// specParam and specOperation read only what these tests compare.
type specParam struct {
	Name     string `yaml:"name"`
	In       string `yaml:"in"`
	Required bool   `yaml:"required"`
	Schema   struct {
		Enum    []string `yaml:"enum"`
		Default string   `yaml:"default"`
		Pattern string   `yaml:"pattern"`
	} `yaml:"schema"`
}

type specOperation struct {
	Summary     string      `yaml:"summary"`
	Description string      `yaml:"description"`
	Parameters  []specParam `yaml:"parameters"`
	Responses   map[string]struct {
		Description string `yaml:"description"`
	} `yaml:"responses"`
}

func (o specOperation) param(name string) (specParam, bool) {
	i := slices.IndexFunc(o.Parameters, func(p specParam) bool { return p.Name == name })
	if i < 0 {
		return specParam{}, false
	}
	return o.Parameters[i], true
}

func specOp(t *testing.T, method, path string) specOperation {
	t.Helper()
	raw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	node, ok := spec.Paths[path][strings.ToLower(method)]
	if !ok {
		t.Fatalf("the spec has no %s %s", method, path)
	}
	var op specOperation
	if err := node.Decode(&op); err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return op
}

func wantText(t *testing.T, where, text string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("%s does not say %q: %s", where, w, text)
		}
	}
}

// TestSpecDeliveryFilters: the spec offers the delivery log's order and state, both optional, with the route's own
// values and today's order as the default.
func TestSpecDeliveryFilters(t *testing.T) {
	op := specOp(t, "GET", "/v1/event-subscriptions/{id}/deliveries")
	for name, want := range map[string][]string{"order": {"asc", "desc"}, "state": {"pending", "delivered", "dead"}} {
		p, ok := op.param(name)
		if !ok || p.In != "query" || p.Required || !slices.Equal(p.Schema.Enum, want) {
			t.Errorf("deliveries: the spec's %s must be an optional query parameter of %v, got %+v", name, want, p)
		}
	}
	if p, _ := op.param("order"); p.Schema.Default != "asc" {
		t.Errorf("deliveries: the spec's default order is %q, want asc", p.Schema.Default)
	}
}

// TestSpecConnectorRefusals: the spec names every reason a connector refusal can carry, and that an endpoint holds
// no percent sign.
func TestSpecConnectorRefusals(t *testing.T) {
	create := specOp(t, "POST", "/v1/shadow/connector-configs")
	wantText(t, "connector create", create.Description, "fragment, % or credential-shaped text")
	for where, op := range map[string]specOperation{"connector create 400": create, "connector update 400": specOp(t, "PATCH", "/v1/shadow/connector-configs/{id}")} {
		wantText(t, where, op.Responses["400"].Description, "with a %", "endpoint_not_allowed", "field:kind", "field:name", "field:auth_ref",
			"field:config or", "field:config.endpoint", "field:config.region", "field:config.project", "field:config.location")
	}
	wantText(t, "connector sync 412", specOp(t, "POST", "/v1/shadow/connectors/{id}/sync").Responses["412"].Description,
		"connector_authentication_required", "connector_feed_invalid", "connector_observe_only")
}

// TestSpecContextPreconditions: the spec offers If-None-Match on an access list write as an optional header that is
// exactly *, and names both reasons of its 412.
func TestSpecContextPreconditions(t *testing.T) {
	op := specOp(t, "PUT", "/v1/context/sources/{source_id}/acl")
	if p, ok := op.param("If-None-Match"); !ok || p.In != "header" || p.Required || p.Schema.Pattern != `^\*$` {
		t.Errorf("access list: the spec's If-None-Match must be an optional header of exactly *, got %+v", p)
	}
	wantText(t, "access list 412", op.Responses["412"].Description, "acl_version_conflict", "acl_exists")
	wantText(t, "access list 404", op.Responses["404"].Description, "source_id is not a lowercase UUIDv7")
}

// TestSpecRiskDecisionCapabilities: deciding a risk-context proposal names the capability its route checks, not the
// one that proposes.
func TestSpecRiskDecisionCapabilities(t *testing.T) {
	for decision, capability := range map[string]string{"approve": "riskcontext.approve", "reject": "riskcontext.reject"} {
		op := specOp(t, "POST", "/v1/risk/context/proposals/{id}/"+decision)
		for where, text := range map[string]string{" summary": op.Summary, " 403": op.Responses["403"].Description} {
			wantText(t, "risk "+decision+where, text, capability)
			if strings.Contains(text, "agent.manage") {
				t.Errorf("risk %s%s names agent.manage: %s", decision, where, text)
			}
		}
	}
}
