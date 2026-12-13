package testkit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLatestMigrationVersion(t *testing.T) {
	dir := t.TempDir()
	if _, err := LatestMigrationVersion(dir); err == nil {
		t.Fatal("empty directory accepted")
	}
	for _, name := range []string{"0001_a.up.sql", "0001_a.down.sql", "0012_b.up.sql", "0012_b.down.sql", "0003_c.up.sql", "manifest.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := LatestMigrationVersion(dir); err != nil || got != 12 {
		t.Fatalf("latest = %d, %v; want 12", got, err)
	}
	if got, err := LatestMigrationVersion("../../../migrations/modules/governance"); err != nil || got < 30 {
		t.Fatalf("repo governance latest = %d, %v", got, err)
	}
}
