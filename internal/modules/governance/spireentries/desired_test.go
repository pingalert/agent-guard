package spireentries

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/wim"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const (
	tenantA = "01999999-0000-7000-8000-00000000a001"
	tenantB = "01999999-0000-7000-8000-00000000b001"
	agentA1 = "01999999-0000-7000-8000-00000000a101"
	agentA2 = "01999999-0000-7000-8000-00000000a102"
	agentB1 = "01999999-0000-7000-8000-00000000b101"
	nsA     = "tenant-a-agents"
	nsB     = "tenant-b-agents"
	release = "platform-staging"
)

var testCfg = Config{ReleaseNamespace: release}

func testMap() NamespaceMap { return NamespaceMap{tenantA: nsA, tenantB: nsB} }

func TestDesiredEntries(t *testing.T) {
	got, err := Desired([]AgentRef{{tenantB, agentB1}, {tenantA, agentA2}, {tenantA, agentA1}}, testMap(), testCfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("want exactly one object per active agent, got %d", len(got))
	}
	// Stable order by name.
	if got[0].Metadata.Name != NamePrefix+agentA1 || got[1].Metadata.Name != NamePrefix+agentA2 || got[2].Metadata.Name != NamePrefix+agentB1 {
		t.Fatalf("unstable order: %s %s %s", got[0].Metadata.Name, got[1].Metadata.Name, got[2].Metadata.Name)
	}
	// The exact §2 object, as the API server receives it.
	raw, err := json.Marshal(got[0])
	if err != nil {
		t.Fatal(err)
	}
	want := `{"apiVersion":"spire.spiffe.io/v1alpha1","kind":"ClusterSPIFFEID","metadata":{"name":"agent-guard-agent-` + agentA1 +
		`","labels":{"agentguard.pingalert.io/managed-by":"agent-spire-entries","agentguard.pingalert.io/tenant-id":"` + tenantA + `"}},` +
		`"spec":{"className":"agent-guard","spiffeIDTemplate":"spiffe://{{ .TrustDomain }}/tenant/` + tenantA + `/agent/` + agentA1 + `",` +
		`"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"` + nsA + `"}},` +
		`"podSelector":{"matchLabels":{"agentguard.pingalert.io/agent-id":"` + agentA1 + `"}},` +
		`"workloadSelectorTemplates":["k8s:sa:agent-` + agentA1 + `"],"ttl":"600s","jwtTtl":"300s","hint":"agent-guard:agent:` + tenantA + `:` + agentA1 + `"}}`
	if string(raw) != want {
		t.Fatalf("object differs from §2:\n got %s\nwant %s", raw, want)
	}

	t.Run("selector construction", func(t *testing.T) {
		b := got[2]
		if b.Spec.NamespaceSelector.MatchLabels[NamespaceNameKey] != nsB || len(b.Spec.NamespaceSelector.MatchLabels) != 1 || len(b.Spec.NamespaceSelector.MatchExpressions) != 0 {
			t.Fatalf("namespace selector is not exactly the tenant's runtime namespace: %+v", b.Spec.NamespaceSelector)
		}
		if b.Spec.PodSelector.MatchLabels[AgentLabel] != agentB1 || len(b.Spec.PodSelector.MatchLabels) != 1 || len(b.Spec.PodSelector.MatchExpressions) != 0 {
			t.Fatalf("pod selector is not exactly the agent label: %+v", b.Spec.PodSelector)
		}
		if len(b.Spec.WorkloadSelectorTemplates) != 1 || b.Spec.WorkloadSelectorTemplates[0] != "k8s:sa:agent-"+agentB1 {
			t.Fatalf("workload selectors must pin the agent ServiceAccount: %v", b.Spec.WorkloadSelectorTemplates)
		}
	})

	t.Run("SPIFFE ID is the agent SVID tool-gw accepts", func(t *testing.T) {
		td := spiffeid.RequireTrustDomainFromString("platform.local")
		for _, obj := range got {
			id, err := spiffeid.FromString(strings.Replace(obj.Spec.SPIFFEIDTemplate, "{{ .TrustDomain }}", td.Name(), 1))
			if err != nil {
				t.Fatal(err)
			}
			w, err := wim.ParseWorkloadID(id, td)
			if err != nil {
				t.Fatalf("%s: wim rejects %s: %v", obj.Metadata.Name, id, err)
			}
			if obj.Metadata.Name != NamePrefix+w.AgentID || obj.Metadata.Labels[TenantLabel] != w.TenantID {
				t.Fatalf("name/label and SPIFFE ID disagree: %s %v", obj.Metadata.Name, w)
			}
		}
	})

	t.Run("TTLs inside the 900s cap", func(t *testing.T) {
		for _, ttl := range []string{got[0].Spec.TTL, got[0].Spec.JWTTTL} {
			if !sameDuration(ttl, ttl) || ttl == "" {
				t.Fatalf("bad ttl %q", ttl)
			}
		}
		if X509TTL != "600s" || JWTTTL != "300s" {
			t.Fatal("TTLs changed")
		}
	})

	t.Run("refusal outside the tenant runtime namespace", func(t *testing.T) {
		base := got[0]
		cases := map[string]func(*ClusterSPIFFEID){
			"other tenant's namespace": func(o *ClusterSPIFFEID) { o.Spec.NamespaceSelector.MatchLabels[NamespaceNameKey] = nsB },
			"release namespace":        func(o *ClusterSPIFFEID) { o.Spec.NamespaceSelector.MatchLabels[NamespaceNameKey] = release },
			"kube-system":              func(o *ClusterSPIFFEID) { o.Spec.NamespaceSelector.MatchLabels[NamespaceNameKey] = "kube-system" },
			"no namespace selector":    func(o *ClusterSPIFFEID) { o.Spec.NamespaceSelector = nil },
			"namespace expression": func(o *ClusterSPIFFEID) {
				o.Spec.NamespaceSelector.MatchExpressions = []LabelSelectorRequirement{{Key: "x", Operator: "Exists"}}
			},
			"other agent's pod label": func(o *ClusterSPIFFEID) { o.Spec.PodSelector.MatchLabels[AgentLabel] = agentA2 },
			"other ServiceAccount":    func(o *ClusterSPIFFEID) { o.Spec.WorkloadSelectorTemplates = []string{"k8s:sa:default"} },
			"extra workload selector": func(o *ClusterSPIFFEID) {
				o.Spec.WorkloadSelectorTemplates = append(o.Spec.WorkloadSelectorTemplates, "k8s:ns:"+nsA)
			},
			"other tenant's SPIFFE ID": func(o *ClusterSPIFFEID) {
				o.Spec.SPIFFEIDTemplate = "spiffe://{{ .TrustDomain }}/tenant/" + tenantB + "/agent/" + agentA1
			},
			"templated SPIFFE ID": func(o *ClusterSPIFFEID) {
				o.Spec.SPIFFEIDTemplate = "spiffe://{{ .TrustDomain }}/tenant/" + tenantA + "/agent/{{ index .PodMeta.Labels \"agentguard.pingalert.io/agent-id\" }}"
			},
			"platform SPIFFE ID": func(o *ClusterSPIFFEID) {
				o.Spec.SPIFFEIDTemplate = "spiffe://{{ .TrustDomain }}/ns/" + release + "/sa/tool-gw"
			},
			"tenant label of an unmapped tenant": func(o *ClusterSPIFFEID) {
				o.Metadata.Labels[TenantLabel] = "01999999-0000-7000-8000-00000000c001"
			},
			"long ttl":        func(o *ClusterSPIFFEID) { o.Spec.TTL = "3600s" },
			"admin":           func(o *ClusterSPIFFEID) { o.Spec.Admin = true },
			"downstream":      func(o *ClusterSPIFFEID) { o.Spec.Downstream = true },
			"federation":      func(o *ClusterSPIFFEID) { o.Spec.FederatesWith = []string{"other.example"} },
			"other class":     func(o *ClusterSPIFFEID) { o.Spec.ClassName = "other" },
			"no class":        func(o *ClusterSPIFFEID) { o.Spec.ClassName = "" },
			"unmanaged name":  func(o *ClusterSPIFFEID) { o.Metadata.Name = "agent-guard-platform-tool-gw" },
			"no managed-by":   func(o *ClusterSPIFFEID) { delete(o.Metadata.Labels, ManagedByLabel) },
			"extra label":     func(o *ClusterSPIFFEID) { o.Metadata.Labels["x"] = "y" },
			"non-UUIDv7 name": func(o *ClusterSPIFFEID) { o.Metadata.Name = NamePrefix + "not-a-uuid" },
		}
		for name, mutate := range cases {
			t.Run(name, func(t *testing.T) {
				obj := clone(t, base)
				mutate(&obj)
				if err := Validate(obj, testMap(), testCfg); !errors.Is(err, ErrRefused) {
					t.Fatalf("want ErrRefused, got %v", err)
				}
			})
		}
		if err := Validate(clone(t, base), testMap(), testCfg); err != nil {
			t.Fatalf("the derived object itself must validate: %v", err)
		}
		// A namespace map that (somehow) maps a tenant to a reserved namespace still refuses.
		if err := Validate(clone(t, base), NamespaceMap{tenantA: release}, testCfg); !errors.Is(err, ErrRefused) {
			t.Fatalf("release namespace accepted as a runtime namespace: %v", err)
		}
	})

	t.Run("invalid registry rows are refused, not derived", func(t *testing.T) {
		for _, bad := range []AgentRef{{tenantA, "not-a-uuid"}, {"not-a-uuid", agentA1}, {tenantA, strings.ToUpper(agentA1)}} {
			if _, err := Desired([]AgentRef{bad}, testMap(), testCfg); !errors.Is(err, ErrRefused) {
				t.Fatalf("%+v: want ErrRefused, got %v", bad, err)
			}
		}
		if _, err := Desired([]AgentRef{{tenantA, agentA1}, {tenantA, agentA1}}, testMap(), testCfg); !errors.Is(err, ErrDuplicateAgent) {
			t.Fatalf("duplicate agent: %v", err)
		}
		if _, err := Desired([]AgentRef{{tenantA, agentA1}, {tenantB, agentA1}}, testMap(), testCfg); !errors.Is(err, ErrDuplicateAgent) {
			t.Fatalf("one agent ID in two tenants: %v", err)
		}
	})
}

func TestDesiredEntriesUnmappedTenant(t *testing.T) {
	got, err := Desired([]AgentRef{{tenantA, agentA1}, {"01999999-0000-7000-8000-00000000c001", "01999999-0000-7000-8000-00000000c101"}},
		NamespaceMap{tenantA: nsA}, testCfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Metadata.Name != NamePrefix+agentA1 {
		t.Fatalf("a tenant with no mapped namespace must get no objects: %+v", got)
	}
	got, err = Desired([]AgentRef{{tenantA, agentA1}}, NamespaceMap{}, testCfg)
	if err != nil || len(got) != 0 {
		t.Fatalf("empty map: %v %v", got, err)
	}
}

func TestNamespaceMapRejectsSharing(t *testing.T) {
	ok, err := ParseNamespaceMap([]byte(`{"`+tenantA+`":"`+nsA+`","`+tenantB+`":"`+nsB+`"}`), testCfg)
	if err != nil || len(ok) != 2 || ok[tenantA] != nsA {
		t.Fatalf("valid map rejected: %v %v", ok, err)
	}
	if got := ok.Tenants(); len(got) != 2 || got[0] != tenantA {
		t.Fatalf("tenants: %v", got)
	}
	if m, err := ParseNamespaceMap([]byte(`{}`), testCfg); err != nil || len(m) != 0 {
		t.Fatalf("empty map: %v %v", m, err)
	}
	for name, raw := range map[string]string{
		"shared namespace":     `{"` + tenantA + `":"shared","` + tenantB + `":"shared"}`,
		"kube-system":          `{"` + tenantA + `":"kube-system"}`,
		"kube-public":          `{"` + tenantA + `":"kube-public"}`,
		"release namespace":    `{"` + tenantA + `":"` + release + `"}`,
		"duplicate tenant key": `{"` + tenantA + `":"` + nsA + `","` + tenantA + `":"` + nsB + `"}`,
		"uppercase tenant":     `{"` + strings.ToUpper(tenantA) + `":"` + nsA + `"}`,
		"non-UUID tenant":      `{"tenant-a":"` + nsA + `"}`,
		"non-DNS namespace":    `{"` + tenantA + `":"Tenant_A"}`,
		"long namespace":       `{"` + tenantA + `":"` + strings.Repeat("a", 64) + `"}`,
		"empty namespace":      `{"` + tenantA + `":""}`,
		"number namespace":     `{"` + tenantA + `":1}`,
		"array":                `[]`,
		"trailing data":        `{"` + tenantA + `":"` + nsA + `"}{}`,
		"truncated":            `{"` + tenantA + `":"` + nsA + `"`,
		"empty":                ``,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseNamespaceMap([]byte(raw), testCfg); !errors.Is(err, ErrNamespaceMap) {
				t.Fatalf("want ErrNamespaceMap, got %v", err)
			}
		})
	}
	if _, err := ParseNamespaceMap([]byte(`{}`), Config{ReleaseNamespace: ""}); !errors.Is(err, ErrNamespaceMap) {
		t.Fatalf("missing release namespace accepted: %v", err)
	}
}

func clone(t *testing.T, obj ClusterSPIFFEID) ClusterSPIFFEID {
	t.Helper()
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	var out ClusterSPIFFEID
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
