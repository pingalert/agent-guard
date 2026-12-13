package migrate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

const (
	verdictsChecksum    = "132b1e6bb23ce2641cdaa91ade572ed435ef4e05b5943c2a8b1e34f1cbb5cb86"
	verdictsOldChecksum = "2748a996e1ce878ef7053c70400dbe8a26726c0f3bf6095ebe41b3c6b1de3d31"
	verdictsStatements  = "1705eb71bfa58e5dfec9c00482cb57858a51c41b937c5a89f63c1286b9ede4a3"
	othersAggregate     = "df08f1e8298ecffb43ffe8a22192a1bc2be709c7c46a4c93ff5579a1fa58e50d"
)

// TestDecisionVerdictsChecksum pins governance 0023 after its comment edit: the new whole-file checksum, and the
// statements (the file without its comment lines) unchanged.
func TestDecisionVerdictsChecksum(t *testing.T) {
	all, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	found := false
	for _, m := range all {
		if m.Module != "governance" || m.Version != 23 {
			continue
		}
		found = true
		if m.Checksum != verdictsChecksum {
			t.Errorf("governance 23 checksum %s, want %s", m.Checksum, verdictsChecksum)
		}
		if m.Checksum == verdictsOldChecksum {
			t.Errorf("governance 23 still has the checksum older ledgers hold")
		}
	}
	if !found {
		t.Fatal("governance 23 is not in the manifest")
	}
	body, err := migrationFiles.ReadFile("sql/modules/governance/0023_decision_verdicts.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "docs/"+"superpowers/") {
		t.Error("the embedded 0023 up file names a design document")
	}
	var kept []string
	for _, line := range strings.Split(string(body), "\n") {
		if !strings.HasPrefix(line, "--") {
			kept = append(kept, line)
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(kept, "\n")))
	if got := hex.EncodeToString(sum[:]); got != verdictsStatements {
		t.Errorf("0023 statements hash %s, want %s", got, verdictsStatements)
	}
}

// TestOtherMigrationsUnchanged pins every other migration's bytes through their checksums.
func TestOtherMigrationsUnchanged(t *testing.T) {
	all, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var lines []string
	for _, m := range all {
		if (m.Module == "shared" && m.Version <= 30) || (m.Module == "governance" && m.Version <= 53 && m.Version != 23) {
			lines = append(lines, fmt.Sprintf("%s/%d %s\n", m.Module, m.Version, m.Checksum))
		}
	}
	if len(lines) != 82 {
		t.Fatalf("%d migrations in the pinned set, want 82", len(lines))
	}
	sum := sha256.Sum256([]byte(strings.Join(lines, "")))
	if got := hex.EncodeToString(sum[:]); got != othersAggregate {
		t.Errorf("aggregate checksum %s, want %s", got, othersAggregate)
	}
}
