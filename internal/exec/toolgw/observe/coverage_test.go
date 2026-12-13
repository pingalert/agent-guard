package observe

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type fixtureCase struct {
	Name              string   `json:"name"`
	Privileged        bool     `json:"privileged"`
	ObservationTraces string   `json:"observation_traces"`
	Missing           []string `json:"missing"`
	Expect            string   `json:"expect"`
}

type fixture struct {
	CoveragePercent map[string]int `json:"coverage_percent"`
	Cases           []fixtureCase  `json:"cases"`
}

func loadFixture(t *testing.T) fixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "modes-attrs-decisions.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx fixture
	if err = json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if len(fx.Cases) == 0 {
		t.Fatal("fixture has no cases")
	}
	return fx
}

// TestObservationModesMissingAttrsTable is the task's named unit test (spec "Unit tests
// required": table of modes x missing attrs x expected decision). Every row the fixture
// enumerates -- every observation_traces mode crossed with every required-attribute
// presence combination, for both a privileged and a non-privileged tool -- must decide
// exactly as recorded, including unknown/malformed/empty modes, which must fail closed for
// a privileged tool exactly like a missing attribute.
func TestObservationModesMissingAttrsTable(t *testing.T) {
	fx := loadFixture(t)
	seen := map[string]bool{}
	for _, tc := range fx.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			if tc.Expect != "allow" && tc.Expect != "deny" {
				t.Fatalf("case %s: expect must be allow or deny, got %q", tc.Name, tc.Expect)
			}
			want := tc.Expect == "allow"
			got := Decide(tc.Privileged, tc.ObservationTraces, tc.Missing)
			if got != want {
				t.Fatalf("Decide(privileged=%v, mode=%q, missing=%v) = %v, want %v (expect=%s)",
					tc.Privileged, tc.ObservationTraces, tc.Missing, got, want, tc.Expect)
			}
			seen[tc.ObservationTraces+"|"+boolStr(tc.Privileged)] = true
		})
	}
	// Coverage sanity: the fixture must actually exercise every mode (including at least
	// one unknown/malformed value) crossed with both privileged and non-privileged, or the
	// "every combination" claim above is false.
	for _, mode := range []string{TracesOff, TracesOptional, TracesRequired, ""} {
		for _, privileged := range []bool{true, false} {
			key := mode + "|" + boolStr(privileged)
			if !seen[key] {
				t.Fatalf("fixture missing a case for observation_traces=%q privileged=%v", mode, privileged)
			}
		}
	}
}

func boolStr(b bool) string {
	if b {
		return "privileged"
	}
	return "nonprivileged"
}

// TestCoveragePercentMatchesFixture guards the requirement that
// the observation-coverage guide, this fixture, and the Go CoveragePercent map never
// drift apart ("Inventory and CX badges must copy that table verbatim").
func TestCoveragePercentMatchesFixture(t *testing.T) {
	fx := loadFixture(t)
	if !reflect.DeepEqual(fx.CoveragePercent, CoveragePercent) {
		t.Fatalf("fixture coverage_percent = %v, want %v", fx.CoveragePercent, CoveragePercent)
	}
}

// TestMissingAttributesIsDeterministic checks MissingAttributes returns RequiredAttributes
// order for a stable audit/log string and an empty slice once every attribute is present.
func TestMissingAttributesIsDeterministic(t *testing.T) {
	if got := MissingAttributes(map[string]bool{}); !reflect.DeepEqual(got, RequiredAttributes) {
		t.Fatalf("MissingAttributes(empty) = %v, want %v", got, RequiredAttributes)
	}
	full := map[string]bool{}
	for _, attr := range RequiredAttributes {
		full[attr] = true
	}
	if got := MissingAttributes(full); len(got) != 0 {
		t.Fatalf("MissingAttributes(full) = %v, want none", got)
	}
}

// TestPrivileged covers the base_risk/reversibility predicate Decide and Gate rely on.
func TestPrivileged(t *testing.T) {
	cases := []struct {
		baseRisk, reversibility string
		want                    bool
	}{
		{"high", "reversible", true},
		{"low", "irreversible", true},
		{"medium", "compensable", false},
		{"low", "reversible", false},
		{"", "", false},
	}
	for _, tc := range cases {
		if got := Privileged(tc.baseRisk, tc.reversibility); got != tc.want {
			t.Fatalf("Privileged(%q, %q) = %v, want %v", tc.baseRisk, tc.reversibility, got, tc.want)
		}
	}
}
