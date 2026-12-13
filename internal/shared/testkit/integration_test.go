//go:build integration

package testkit

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestIntegrationStackStartsUnder90Seconds(t *testing.T) {
	start := time.Now()
	db, err := NewTestDB(context.Background(), "../../../docker-compose.test.yml")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	if elapsed := time.Since(start); elapsed >= 90*time.Second {
		t.Fatalf("stack startup = %s, >= 90s", elapsed)
	}
	t.Logf("startup_ms=%d migration_version=%d app_role=%s", db.StartupDuration.Milliseconds(), db.MigrationVersion, db.AppRole)
	if err := db.PingValkey(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := db.SetValkey(context.Background(), "smoke", "isolated"); err != nil {
		t.Fatal(err)
	}
	value, err := db.GetValkey(context.Background(), "smoke")
	if err != nil || value != "isolated" {
		t.Fatalf("namespaced Valkey value = %q, %v", value, err)
	}
	if db.ValkeyKey("smoke") == "smoke" {
		t.Fatal("Valkey key lacks test namespace")
	}
}

func TestIntegrationInvalidComposeReportsFailure(t *testing.T) {
	_, err := NewTestDB(context.Background(), "missing-testkit-compose.yml")
	if err == nil || !strings.Contains(err.Error(), "compose startup failed") || !strings.Contains(err.Error(), "logs unavailable") {
		t.Fatalf("missing stack diagnostics: %v", err)
	}
}

// compose down must remove the stack's anonymous volumes with its containers.
func TestIntegrationCloseRemovesStackVolumes(t *testing.T) {
	db, err := NewTestDB(context.Background(), "../../../docker-compose.test.yml")
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = db.Close(context.Background())
		}
	})
	project := "testkit-" + strings.Split(db.ValkeyNamespace, ":")[1]
	ids, err := exec.Command("docker", "ps", "-aq", "--filter", "label=com.docker.compose.project="+project).Output()
	if err != nil || strings.TrimSpace(string(ids)) == "" {
		t.Fatalf("stack containers not found: %v", err)
	}
	args := append([]string{"inspect", "-f", `{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}`}, strings.Fields(string(ids))...)
	out, err := exec.Command("docker", args...).Output()
	if err != nil {
		t.Fatal(err)
	}
	volumes := strings.Fields(string(out))
	if len(volumes) == 0 {
		t.Fatal("stack containers have no volumes; the assertion would be vacuous")
	}
	closed = true
	if err := db.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, name := range volumes {
		if err := exec.Command("docker", "volume", "inspect", name).Run(); err == nil {
			t.Errorf("volume %s survived Close", name)
		}
	}
}
