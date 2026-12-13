//go:build integration

package hybrid

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

type refKey struct{ name, key string }

// renderedObject is the slice of a rendered manifest the guard reads.
type renderedObject struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec struct {
		Template struct {
			Spec podSpec `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

type podSpec struct {
	Volumes []struct {
		Secret *struct {
			SecretName string `yaml:"secretName"`
			Items      []struct {
				Key string `yaml:"key"`
			} `yaml:"items"`
		} `yaml:"secret"`
		ConfigMap *struct {
			Name  string `yaml:"name"`
			Items []struct {
				Key string `yaml:"key"`
			} `yaml:"items"`
		} `yaml:"configMap"`
	} `yaml:"volumes"`
	Containers     []containerSpec `yaml:"containers"`
	InitContainers []containerSpec `yaml:"initContainers"`
}

type containerSpec struct {
	Env []struct {
		ValueFrom struct {
			SecretKeyRef    *struct{ Name, Key string } `yaml:"secretKeyRef"`
			ConfigMapKeyRef *struct{ Name, Key string } `yaml:"configMapKeyRef"`
		} `yaml:"valueFrom"`
	} `yaml:"env"`
}

// TestKindFixtureCoversEveryChartSecretReference: every Secret and ConfigMap
// (name, key) a rendered data-plane Deployment references, other than the Secrets the chart
// renders itself, is in the kind fixture, and the fixture's workloads are exactly the
// rendered Deployments. It needs only helm.
func TestKindFixtureCoversEveryChartSecretReference(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not on PATH")
	}
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "helm", "template", "hybrid-dp", filepath.Join(root, "deploy/helm/dataplane"),
		"-f", filepath.Join(root, "deploy/helm/platform/values-hybrid-dp.yaml"),
		"--set", "hybrid.tenantID=01999999-0000-7000-8000-000000000001",
		"--set", "hybrid.dataplaneID=kind-fixture-guard",
		"--set", "mtls.localInsecureSelfSigned=true",
		"--set", "executor.enabled=true",
	).CombinedOutput()
	if err != nil {
		t.Fatalf("helm template: %v: %s", err, out)
	}

	secrets := map[refKey]bool{}
	configs := map[refKey]bool{}
	chartSecrets := map[string]bool{}
	deployments := map[string]bool{}
	dec := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var obj renderedObject
		if err := dec.Decode(&obj); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("decode rendered manifest: %v", err)
		}
		switch obj.Kind {
		case "Secret":
			chartSecrets[obj.Metadata.Name] = true
		case "Deployment":
			deployments["deployment/"+obj.Metadata.Name] = true
			ps := obj.Spec.Template.Spec
			for _, v := range ps.Volumes {
				if v.Secret != nil {
					for _, it := range v.Secret.Items {
						secrets[refKey{v.Secret.SecretName, it.Key}] = true
					}
				}
				if v.ConfigMap != nil {
					for _, it := range v.ConfigMap.Items {
						configs[refKey{v.ConfigMap.Name, it.Key}] = true
					}
				}
			}
			for _, c := range append(append([]containerSpec{}, ps.Containers...), ps.InitContainers...) {
				for _, e := range c.Env {
					if r := e.ValueFrom.SecretKeyRef; r != nil {
						secrets[refKey{r.Name, r.Key}] = true
					}
					if r := e.ValueFrom.ConfigMapKeyRef; r != nil {
						configs[refKey{r.Name, r.Key}] = true
					}
				}
			}
		}
	}
	if len(deployments) == 0 {
		t.Fatal("rendered no Deployments")
	}

	fx := loadFixture(t)
	have := func(list []secretFixture) map[refKey]bool {
		m := map[refKey]bool{}
		for _, s := range list {
			for _, k := range s.Keys {
				m[refKey{s.Name, k}] = true
			}
		}
		return m
	}
	haveSecrets := have(fx.OperatorProvisionedSecrets["hybrid-dp"])
	haveConfigs := have(fx.OperatorProvisionedConfig["hybrid-dp"])
	for _, r := range sortedRefs(secrets) {
		if chartSecrets[r.name] {
			continue
		}
		if !haveSecrets[r] {
			t.Errorf("rendered Deployments reference Secret %s key %s; the kind fixture does not provision it", r.name, r.key)
		}
	}
	for _, r := range sortedRefs(configs) {
		if !haveConfigs[r] {
			t.Errorf("rendered Deployments reference ConfigMap %s key %s; the kind fixture does not provision it", r.name, r.key)
		}
	}

	fxWorkloads := map[string]bool{}
	for _, w := range fx.Workloads["hybrid-dp"] {
		fxWorkloads[w] = true
		if !deployments[w] {
			t.Errorf("fixture workload %s is not rendered by the chart", w)
		}
	}
	for d := range deployments {
		if !fxWorkloads[d] {
			t.Errorf("chart renders %s; the fixture's workloads do not list it", d)
		}
	}
}

func sortedRefs(m map[refKey]bool) []refKey {
	out := make([]refKey, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].name != out[j].name {
			return out[i].name < out[j].name
		}
		return out[i].key < out[j].key
	})
	return out
}

// TestKindFixtureHoldsNoKeyMaterial: the fixture commits names only. No private key
// block, and every entry's material is empty (placeholder) or a known generator name.
func TestKindFixtureHoldsNoKeyMaterial(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "two-namespace-kind.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "PRIVATE KEY") || strings.Contains(string(raw), "BEGIN ") {
		t.Fatal("fixture contains PEM material")
	}
	fx := loadFixture(t)
	for _, group := range []map[string][]secretFixture{fx.OperatorProvisionedSecrets, fx.OperatorProvisionedConfig} {
		for ns, list := range group {
			for _, s := range list {
				switch s.Material {
				case "", "p256-public-key", "random":
				default:
					t.Errorf("%s/%s: material %q is not a generator name", ns, s.Name, s.Material)
				}
			}
		}
	}
}
