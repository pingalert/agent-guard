package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention"

	"github.com/prometheus/client_golang/prometheus"
)

// baseEnv is a valid main-worker environment with no production plugin requested.
func baseEnv(t *testing.T, environment string) {
	t.Helper()
	dir := t.TempDir()
	ents := filepath.Join(dir, "entitlements.json")
	if err := os.WriteFile(ents, []byte(`{"exec.temporal":"enabled"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"TEMPORAL_ENVIRONMENT": environment, "TEMPORAL_FRONTEND_ADDRESS": "127.0.0.1:7233", "PLATFORM_ENTITLEMENTS_FILE": ents,
		"TEMPORAL_WORKFLOWS": "", "TEMPORAL_FIXTURES": "", "TEMPORAL_EVAL": "", "TEMPORAL_TASK_QUEUE": "",
		"WORKER_DATABASE_URL_FILE": "", "WORKER_S3_ENDPOINT": "", "WORKER_S3_BUCKET": "", "WORKER_S3_REGION": "",
		"WORKER_S3_PLAIN_HTTP_HOST": "", "WORKER_S3_ACCESS_KEY_FILE": "", "WORKER_S3_SECRET_KEY_FILE": "",
		"REVIEW_API_URL": "", "REVIEW_PLAIN_HTTP_HOST": "", "REVIEW_SERVICE_CREDENTIAL": "", "REVIEW_SPIFFE_SOCKET": "", "REVIEW_API_SPIFFE_ID": "",
		// the governance settings and the packs default.
		"WORKER_HITL_TOKEN_KEY_FILE": "", "WORKER_HITL_TOOLGW_URL": "", "WORKER_VALKEY_ADDR": "", "WORKER_VALKEY_PASSWORD_FILE": "",
		"WORKER_MAKER_CHECKER_FILE": "", "WORKER_QUALIFICATION_ATTESTATION_SEED_FILE": "", "WORKER_QUALIFICATION_ATTESTATION_KEYRING_FILE": "",
		"WORKER_QUALIFICATION_ATTESTATION_ISSUER": "", "WORKER_KILL_SIGNING_KEY_FILE": "", "WORKER_KILL_KEY_ID": "",
		"WORKER_KILL_FALLBACK_DIR": "", "WORKER_KILL_TTL_SECONDS": "", "CONTROL_API_PACKS_DEFAULT": "",
		"WORKER_POLICY_SIGNING_KEY_FILE": "", "WORKER_POLICY_PUBLIC_KEY_FILE": "",
	} {
		t.Setenv(k, v)
	}
}

func secretFile(t *testing.T, name, value string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// pluginEnv is a complete valid environment for the hybrid retention plugin.
func pluginEnv(t *testing.T) map[string]string {
	t.Helper()
	return map[string]string{
		"TEMPORAL_WORKFLOWS":       hybridretention.WorkflowName,
		"WORKER_DATABASE_URL_FILE": secretFile(t, "database-url", "postgres://tenancy_app:pw@127.0.0.1:5432/platform?sslmode=disable\n"),
	}
}

// startWorker runs the worker's start-time configuration path (env parsing and plugin
// dependency construction), exactly as run does before supervising.
func startWorker(t *testing.T) (config, *pluginDeps, error) {
	t.Helper()
	c, err := loadConfig()
	if err != nil {
		return c, nil, err
	}
	if c.plugins, err = loadPluginConfig(c); err != nil {
		return c, nil, err
	}
	deps, err := buildPluginDeps(c, prometheus.NewRegistry())
	if err == nil {
		t.Cleanup(deps.close)
	}
	return c, deps, err
}

// TestWorkerConfigRetention: a requested production plugin whose dependencies are missing or
// invalid is a start error (the worker never polls); an unrequested plugin needs no
// configuration.
func TestWorkerConfigRetention(t *testing.T) {
	t.Run("valid: retention", func(t *testing.T) {
		baseEnv(t, "staging")
		for k, v := range pluginEnv(t) {
			t.Setenv(k, v)
		}
		c, deps, err := startWorker(t)
		if err != nil {
			t.Fatal(err)
		}
		if !c.plugins.retention || deps.pruner == nil || deps.db == nil {
			t.Fatalf("plugins %+v deps %+v", c.plugins, deps)
		}
	})
	t.Run("valid: nothing requested needs no plugin config", func(t *testing.T) {
		baseEnv(t, "staging")
		c, deps, err := startWorker(t)
		if err != nil || c.plugins.any() || deps.db != nil {
			t.Fatalf("plugins %+v deps %+v err %v", c.plugins, deps, err)
		}
	})
	for name, edit := range map[string]func(map[string]string){
		"database url file unset":   func(e map[string]string) { e["WORKER_DATABASE_URL_FILE"] = "" },
		"database url file missing": func(e map[string]string) { e["WORKER_DATABASE_URL_FILE"] = "/nonexistent/database-url" },
		"database url empty":        func(e map[string]string) { e["WORKER_DATABASE_URL_FILE"] = secretFile(t, "empty", "\n") },
		"database url not a DSN":    func(e map[string]string) { e["WORKER_DATABASE_URL_FILE"] = secretFile(t, "bad", "postgres://%zz") },
	} {
		t.Run(name, func(t *testing.T) {
			baseEnv(t, "staging")
			env := pluginEnv(t)
			edit(env)
			for k, v := range env {
				t.Setenv(k, v)
			}
			if _, _, err := startWorker(t); err == nil {
				t.Fatal("start accepted an invalid plugin configuration")
			}
		})
	}
}

// TestWorkerConfigRefusesDataPlane: every data-plane worker setting, and every
// TEMPORAL_WORKFLOWS entry naming a data-plane workflow, fails loadConfig naming it; any other
// unknown workflow name is left to the Supervisor (ErrUnknownWorkflow), as before.
func TestWorkerConfigRefusesDataPlane(t *testing.T) {
	for _, name := range []string{"TEMPORAL_EVAL", "TEMPORAL_FIXTURES", "REVIEW_API_URL", "REVIEW_PLAIN_HTTP_HOST", "REVIEW_SERVICE_CREDENTIAL",
		"REVIEW_SPIFFE_SOCKET", "REVIEW_API_SPIFFE_ID", "EVAL_DATABASE_URL_FILE", "EVAL_S3_ENDPOINT", "EVAL_S3_BUCKET", "EVAL_S3_REGION",
		"EVAL_S3_PLAIN_HTTP_HOST", "EVAL_S3_ACCESS_KEY_FILE", "EVAL_S3_SECRET_KEY_FILE", "WORKER_QUALIFICATION_ATTESTATION_SEED_FILE",
		"WORKER_QUALIFICATION_ATTESTATION_KEYRING_FILE", "WORKER_QUALIFICATION_ATTESTATION_ISSUER"} {
		for _, value := range []string{"enabled", "x", "/run/secrets/x"} {
			t.Run(name+"="+value, func(t *testing.T) {
				baseEnv(t, "local")
				t.Setenv(name, value)
				_, err := loadConfig()
				if err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "data plane is not in this build") {
					t.Fatalf("%s=%q: %v", name, value, err)
				}
				if strings.Contains(err.Error(), value) && !strings.Contains(name, value) {
					t.Fatalf("%s=%q: the error names the value: %v", name, value, err)
				}
			})
		}
	}
	for _, workflow := range []string{"dep.core.PublishDatasetWorkflow", "dep.studio.ReviewWorkflow", "dep.studio.ReviewWorkflowFake",
		"dep.promotion.QualificationExpiryWorkflow", "eval.EvalParent", "eval.EvalChild"} {
		t.Run(workflow, func(t *testing.T) {
			baseEnv(t, "local")
			t.Setenv("TEMPORAL_WORKFLOWS", hybridretention.WorkflowName+","+workflow)
			_, err := loadConfig()
			if err == nil || !strings.Contains(err.Error(), workflow) || !strings.Contains(err.Error(), "data plane is not in this build") {
				t.Fatalf("TEMPORAL_WORKFLOWS with %s: %v", workflow, err)
			}
		})
	}
	baseEnv(t, "local")
	t.Setenv("TEMPORAL_WORKFLOWS", hybridretention.WorkflowName+",agp.unknown.SomeWorkflow")
	if c, err := loadConfig(); err != nil || len(c.workflows) != 2 {
		t.Fatalf("an unknown governance name is the Supervisor's to refuse, not loadConfig's: %v %v", c.workflows, err)
	}
}
