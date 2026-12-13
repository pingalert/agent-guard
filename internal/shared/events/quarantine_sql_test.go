package events

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestQuarantineSQLParserNoMigrate reads the root migration SQL from disk and
// asserts its required shape. It never opens a database connection, runs
// cmd/migrate, or applies the migration: spec "This PR adds those SQL files
// plus parser/unit tests only... and must not open Postgres."
func TestQuarantineSQLParserNoMigrate(t *testing.T) {
	root := filepath.Join("..", "..", "..", "migrations")
	up, err := os.ReadFile(filepath.Join(root, "0009_outbox_quarantine.up.sql"))
	if err != nil {
		t.Fatalf("read up migration: %v", err)
	}
	upText := string(up)
	for _, want := range []string{"CREATE TABLE outbox_quarantine", "tenant_id NOT NULL", "ENABLE ROW LEVEL SECURITY", "FORCE ROW LEVEL SECURITY", "outbox_quarantine"} {
		if !strings.Contains(upText, want) {
			t.Fatalf("up migration missing %q", want)
		}
	}
	// Append-only: no UPDATE/DELETE grant to the application role.
	if strings.Contains(upText, "GRANT SELECT, INSERT, UPDATE") || strings.Contains(upText, "GRANT ALL") {
		t.Fatal("outbox_quarantine grants more than SELECT, INSERT to tenancy_app")
	}
	if !strings.Contains(upText, "GRANT SELECT, INSERT ON outbox_quarantine TO tenancy_app") {
		t.Fatal("outbox_quarantine does not grant the expected minimal app-role privileges")
	}
	down, err := os.ReadFile(filepath.Join(root, "0009_outbox_quarantine.down.sql"))
	if err != nil {
		t.Fatalf("read down migration: %v", err)
	}
	if !strings.Contains(string(down), "DROP TABLE IF EXISTS outbox_quarantine") {
		t.Fatal("down migration does not drop outbox_quarantine")
	}

	// The embedded copy under internal/shared/migrate/sql/ must be byte-identical
	// so the compiled binary and the on-disk migration never drift.
	embeddedUp, err := os.ReadFile(filepath.Join("..", "migrate", "sql", "0009_outbox_quarantine.up.sql"))
	if err != nil {
		t.Fatalf("read embedded up migration: %v", err)
	}
	if string(embeddedUp) != upText {
		t.Fatal("embedded up migration differs from the root migration")
	}
	embeddedDown, err := os.ReadFile(filepath.Join("..", "migrate", "sql", "0009_outbox_quarantine.down.sql"))
	if err != nil {
		t.Fatalf("read embedded down migration: %v", err)
	}
	if string(embeddedDown) != string(down) {
		t.Fatal("embedded down migration differs from the root migration")
	}
}
