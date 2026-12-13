package airgap

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/bundle"
)

// Upgrade errors.
var (
	ErrDowngrade  = errors.New("airgap: next bundle version must be greater than the installed version")
	ErrUnverified = errors.New("airgap: next bundle has not passed VerifyBundleDir")
	ErrRunbook    = errors.New("airgap: disconnected-upgrade runbook incomplete")
)

// UpgradePlan is a disconnected upgrade from the installed bundle to a verified next bundle.
// Retained images are the installed images the next bundle no longer pins: they stay on the
// nodes until the rollback window closes, because rollback is `helm rollback` to the prior
// revision and must not need a registry.
type UpgradePlan struct {
	FromVersion int
	ToVersion   int
	Added       []string
	Unchanged   []string
	Retained    []string
	Packs       []bundle.PolicyBundleV1
}

// PlanUpgrade orders a disconnected upgrade. The next bundle must be Verified (signature,
// license, content, packs) and strictly newer; equal or older versions are ErrDowngrade.
func PlanUpgrade(installed BundleManifest, next Verified) (UpgradePlan, error) {
	if !next.ok {
		return UpgradePlan{}, ErrUnverified
	}
	if err := installed.Validate(); err != nil {
		return UpgradePlan{}, err
	}
	to := next.manifest
	if to.Version <= installed.Version {
		return UpgradePlan{}, fmt.Errorf("%w: installed %d, next %d", ErrDowngrade, installed.Version, to.Version)
	}
	refs := func(m BundleManifest) []string {
		out := make([]string, 0, len(m.Images))
		for _, i := range m.Images {
			out = append(out, i.Ref)
		}
		return out
	}
	have, want := refs(installed), refs(to)
	plan := UpgradePlan{FromVersion: installed.Version, ToVersion: to.Version, Packs: next.Packs()}
	for _, r := range want {
		if slices.Contains(have, r) {
			plan.Unchanged = append(plan.Unchanged, r)
		} else {
			plan.Added = append(plan.Added, r)
		}
	}
	for _, r := range have {
		if !slices.Contains(want, r) {
			plan.Retained = append(plan.Retained, r)
		}
	}
	return plan, nil
}

// RunbookPath is the DoD artifact: the documented disconnected upgrade.
const RunbookPath = "docs/operator/airgap-upgrade.md"

// RunbookRequiredSections are the headings the runbook must contain, as whole lines.
var RunbookRequiredSections = []string{
	"## Scope and claim boundary",
	"## Prerequisites",
	"## 1. Transfer the bundle",
	"## 2. Verify offline",
	"## 3. Load images",
	"## 4. Upgrade the release",
	"## 5. Verify the upgrade",
	"## Rollback",
	"## No egress",
}

// RunbookRequiredPhrases are the operations the runbook must name.
var RunbookRequiredPhrases = []string{
	"cosign verify-blob",
	"license.json",
	"bundle-manifest.json",
	"ctr -n k8s.io images import",
	"helm upgrade",
	"helm rollback",
	"airgap-default-deny-egress",
	"Hybrid is not air-gap", "forward off-site", "namespace RBAC", "Policy programming window",
}

// CheckRunbook fails when a required section or operation is missing.
func CheckRunbook(raw []byte) error {
	lines := strings.Split(string(raw), "\n")
	for _, s := range RunbookRequiredSections {
		if !slices.Contains(lines, s) {
			return fmt.Errorf("%w: missing section %q", ErrRunbook, s)
		}
	}
	for _, p := range RunbookRequiredPhrases {
		if !strings.Contains(string(raw), p) {
			return fmt.Errorf("%w: missing %q", ErrRunbook, p)
		}
	}
	return nil
}
