package main

// the environment the platform chart renders for topology hybrid-control is what
// the control API's real hybrid composition boots with (spec §4, F14). The chart is rendered with
// helm (a missing helm fails the test, as cmd/worker-temporal/catalog_test.go does), the
// control-api env is decoded with yaml.v3, and the cursor-key path is pointed at a temp file.

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/hybrid"

	"gopkg.in/yaml.v3"
)

const hybridChartKeyPath = "/etc/control-api/hybrid-cursor-key/cursor-key"

type chartObject struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec struct {
		Template struct {
			Spec struct {
				Containers []struct {
					Env []struct {
						Name  string `yaml:"name"`
						Value string `yaml:"value"`
					} `yaml:"env"`
				} `yaml:"containers"`
			} `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

// renderedControlAPIEnv renders hybrid-control with extra helm arguments and returns the
// control-api container's environment.
func renderedControlAPIEnv(t *testing.T, extra ...string) map[string]string {
	t.Helper()
	chart := filepath.Join("..", "..", "deploy", "helm", "platform")
	args := append([]string{"template", "platform", chart, "-f", filepath.Join(chart, "values-hybrid-control.yaml"),
		"--namespace", "platform-hybrid-control", "--set", "modules.governance.enabled=false"}, extra...)
	var stderr bytes.Buffer
	cmd := exec.Command("helm", args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("helm template: %v: %s", err, stderr.String())
	}
	dec := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var obj chartObject
		if err := dec.Decode(&obj); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatalf("decode render: %v", err)
		}
		if obj.Kind != "Deployment" || obj.Metadata.Name != "control-api" {
			continue
		}
		env := map[string]string{}
		for _, e := range obj.Spec.Template.Spec.Containers[0].Env {
			env[e.Name] = e.Value
		}
		return env
	}
	t.Fatal("control-api Deployment not rendered")
	return nil
}

// TestHybridChartEnvBoots: the rendered hybrid environment boots newHybridComposition with a
// cursor key file, and the parsed settings equal the rendered strings (default and custom values).
func TestHybridChartEnvBoots(t *testing.T) {
	custom := filepath.Join(t.TempDir(), "hybrid-values.yaml")
	if err := os.WriteFile(custom, []byte("hybridControl:\n  cursorKeySecretName: my-cursor-secret\n  cursorKeyItem: key.v2\n"+
		"  heartbeatMinInterval: 30s\n  staleAfter: 5m\n  workRetention: 720h\n  retentionInterval: 30m\n  retentionTaskQueue: hybrid-retention\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name                       string
		extra                      []string
		heartbeat, stale, retained time.Duration
		interval                   time.Duration
		queue                      string
	}{
		{"defaults", nil, 10 * time.Second, 60 * time.Second, 168 * time.Hour, time.Hour, "platform-workflows"},
		{"custom", []string{"-f", custom}, 30 * time.Second, 5 * time.Minute, 720 * time.Hour, 30 * time.Minute, "hybrid-retention"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := renderedControlAPIEnv(t, tc.extra...)
			if env["CONTROL_API_HYBRID_CURSOR_KEY_FILE"] != hybridChartKeyPath {
				t.Fatalf("cursor key path %q", env["CONTROL_API_HYBRID_CURSOR_KEY_FILE"])
			}
			keyFile := filepath.Join(t.TempDir(), "cursor-key")
			if err := os.WriteFile(keyFile, bytes.Repeat([]byte{0x5a}, 48), 0o600); err != nil {
				t.Fatal(err)
			}
			getenv := func(k string) string {
				if k == "CONTROL_API_HYBRID_CURSOR_KEY_FILE" {
					return keyFile
				}
				return env[k]
			}
			for _, k := range []string{"HYBRID_HEARTBEAT_MIN_INTERVAL", "HYBRID_STALE_AFTER", "HYBRID_WORK_RETENTION", "HYBRID_RETENTION_INTERVAL", "HYBRID_RETENTION_TASK_QUEUE"} {
				if env[k] == "" {
					t.Fatalf("%s not rendered", k)
				}
			}
			cfg, err := hybrid.ConfigFromEnv(getenv)
			if err != nil {
				t.Fatalf("ConfigFromEnv: %v", err)
			}
			if cfg.HeartbeatMinInterval != tc.heartbeat || cfg.StaleAfter != tc.stale || cfg.WorkRetention != tc.retained {
				t.Fatalf("settings %+v", cfg)
			}
			_, d, _ := hybridComposed(t, &hybridSchedules{})
			hc, err := newHybridComposition(d, getenv)
			if err != nil {
				t.Fatalf("newHybridComposition: %v", err)
			}
			if hc.retention.cfg.Interval != tc.interval || hc.retention.cfg.TaskQueue != tc.queue {
				t.Fatalf("schedule config %+v", hc.retention.cfg)
			}
		})
	}
}
