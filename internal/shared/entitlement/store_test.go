package entitlement

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"
)

func TestUnknownPackAndMissingTenantDeny(t *testing.T) {
	s := NewPostgres(nil, nil, nil, kernel.Entitlements{"quality": kernel.PackEnabled})
	if _, err := s.State(context.Background(), "quality"); !errors.Is(err, tenancy.ErrTenantContextRequired) {
		t.Fatalf("missing scope: %v", err)
	}
	ctx, err := tenancy.WithTenant(context.Background(), "01999999-0000-7000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	if state, err := s.State(ctx, "unknown"); err != nil || state != kernel.PackOff {
		t.Fatalf("unknown pack: %s %v", state, err)
	}
	if err := s.Set(ctx, VerifiedMutation{Role: "operator"}, "quality", kernel.PackEnabled); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator mutation: %v", err)
	}
	if err := s.Set(ctx, VerifiedMutation{Role: "admin", PrincipalID: "01999999-0000-7000-8000-000000000010", RequestID: "01999999-0000-7000-8000-000000000011", TraceID: "11111111111111111111111111111111", SpanID: "2222222222222222", IdempotencyKey: "key-1"}, "quality", kernel.PackEnabled); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing sink/db: %v", err)
	}
	missing := NewPostgres(nil, nil, nil, nil)
	if state, err := missing.State(ctx, "quality"); err != nil || state != kernel.PackOff {
		t.Fatalf("missing install state=%s err=%v", state, err)
	}
	install := kernel.Entitlements{"quality": kernel.PackOff}
	immutable := NewPostgres(nil, nil, nil, install)
	install["quality"] = kernel.PackEnabled
	if state, err := immutable.State(ctx, "quality"); err != nil || state != kernel.PackOff {
		t.Fatalf("mutated install map changed state=%s err=%v", state, err)
	}
}

func TestHelmModulesValuesSchema(t *testing.T) {
	root := "../../../deploy/helm/platform/"
	raw, err := os.ReadFile(root + "values.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]struct {
			Properties map[string]struct {
				Properties map[string]struct {
					Type string `json:"type"`
				} `json:"properties"`
			} `json:"properties"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	var document any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource("platform-values.json", document); err != nil {
		t.Fatal(err)
	}
	validator, err := compiler.Compile("platform-values.json")
	if err != nil {
		t.Fatal(err)
	}
	modules := schema.Properties["modules"].Properties
	for _, pack := range []string{"quality", "governance"} {
		if modules[pack].Properties["enabled"].Type != "boolean" {
			t.Fatalf("%s.enabled not boolean", pack)
		}
	}
	for _, name := range []string{"values.yaml", "values-local.yaml", "values-staging.yaml", "values-prod-saas.yaml"} {
		data, err := os.ReadFile(root + name)
		if err != nil {
			t.Fatal(err)
		}
		var values struct {
			Modules map[string]struct {
				Enabled bool `yaml:"enabled"`
			} `yaml:"modules"`
		}
		if err := yaml.Unmarshal(data, &values); err != nil {
			t.Fatal(err)
		}
		if name == "values.yaml" {
			var full map[string]any
			if err := yaml.Unmarshal(data, &full); err != nil {
				t.Fatal(err)
			}
			if err := validator.Validate(full); err != nil {
				t.Fatal(err)
			}
			full["modules"] = map[string]any{"quality": map[string]any{"enabled": "true"}, "governance": map[string]any{"enabled": false}}
			if err := validator.Validate(full); err == nil {
				t.Fatal("schema accepted string enabled")
			}
		}
		for pack, config := range values.Modules {
			if _, ok := modules[pack]; !ok {
				t.Fatalf("%s names unknown pack %s", name, pack)
			}
			// the demo topologies enable the governance
			// plane in values-local.yaml; the hosted files and the chart default keep every
			// pack off, and that half of the invariant stays fail-closed here.
			if config.Enabled && name != "values-local.yaml" {
				t.Fatalf("%s enables pack %s; only values-local.yaml may enable a pack", name, pack)
			}
		}
	}
}
