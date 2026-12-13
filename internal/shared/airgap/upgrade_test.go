package airgap

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPlanUpgradeOrdersVersions(t *testing.T) {
	installed, err := newFixture(t, 1, nil).verify()
	if err != nil {
		t.Fatal(err)
	}
	next, err := newFixture(t, 2, nil).verify()
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanUpgrade(installed.Manifest(), next)
	if err != nil {
		t.Fatalf("PlanUpgrade(1 -> 2) = %v", err)
	}
	ref := installed.Manifest().Images[0].Ref
	if plan.FromVersion != 1 || plan.ToVersion != 2 || !slices.Equal(plan.Unchanged, []string{ref}) ||
		len(plan.Added) != 0 || len(plan.Retained) != 0 || len(plan.Packs) != 1 {
		t.Fatalf("plan = %+v", plan)
	}
	// Same or lower version is never an upgrade; rollback is helm rollback, not a re-import.
	if _, err := PlanUpgrade(next.Manifest(), next); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("PlanUpgrade(2 -> 2) = %v, want ErrDowngrade", err)
	}
	if _, err := PlanUpgrade(next.Manifest(), installed); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("PlanUpgrade(2 -> 1) = %v, want ErrDowngrade", err)
	}
	// A bundle that did not pass VerifyBundleDir cannot be planned.
	if _, err := PlanUpgrade(installed.Manifest(), Verified{}); !errors.Is(err, ErrUnverified) {
		t.Fatalf("PlanUpgrade(unverified) = %v, want ErrUnverified", err)
	}
}

func TestPlanUpgradeRetainsReplacedImages(t *testing.T) {
	installed, err := newFixture(t, 4, nil).verify()
	if err != nil {
		t.Fatal(err)
	}
	newRef := "docker.io/valkey/valkey:9.1.3@sha256:" + strings.Repeat("e", 64)
	next, err := newFixture(t, 5, func(f *fixture) {
		f.lock = []byte("Valkey " + newRef + "\n")
		pins, _ := ParseImagesLock(f.lock)
		f.pin = pins[0]
		f.manifest.ImagesLock = writeFileNoT(f.dir, "contract/images.lock", f.lock)
		f.manifest.Images[0].Ref = newRef
		f.manifest.Images[0].Archive = writeFileNoT(f.dir, "images/valkey.tar", ociArchiveNoT(archiveIndex(f.pin)))
	}).verify()
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanUpgrade(installed.Manifest(), next)
	if err != nil {
		t.Fatal(err)
	}
	old := installed.Manifest().Images[0].Ref
	if !slices.Equal(plan.Added, []string{newRef}) || !slices.Equal(plan.Retained, []string{old}) || len(plan.Unchanged) != 0 {
		t.Fatalf("plan = %+v; the replaced image must be retained on nodes for rollback", plan)
	}
}

func TestDisconnectedUpgradeRunbookPresent(t *testing.T) {
	path := filepath.Join(repoRoot(t), RunbookPath)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("disconnected-upgrade runbook missing (DoD): %v", err)
	}
	if err := CheckRunbook(raw); err != nil {
		t.Fatalf("CheckRunbook(%s) = %v", RunbookPath, err)
	}
	if err := CheckRunbook(nil); !errors.Is(err, ErrRunbook) {
		t.Fatalf("CheckRunbook(empty) = %v, want ErrRunbook", err)
	}
	for _, section := range RunbookRequiredSections {
		cut := strings.Replace(string(raw), section, "## Removed", 1)
		if err := CheckRunbook([]byte(cut)); !errors.Is(err, ErrRunbook) {
			t.Fatalf("runbook without %q accepted: %v", section, err)
		}
	}
	for _, phrase := range RunbookRequiredPhrases {
		cut := strings.ReplaceAll(string(raw), phrase, "")
		if err := CheckRunbook([]byte(cut)); !errors.Is(err, ErrRunbook) {
			t.Fatalf("runbook without %q accepted: %v", phrase, err)
		}
	}
}
