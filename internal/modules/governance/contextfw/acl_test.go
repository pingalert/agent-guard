package contextfw

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type aclFixture struct {
	ACL         SourceACL        `json:"acl"`
	BaseRequest RetrievalRequest `json:"base_request"`
	Cases       []struct {
		Name     string          `json:"name"`
		Override json.RawMessage `json:"override"`
		Expect   struct {
			Allow  bool   `json:"allow"`
			Reason string `json:"reason"`
		} `json:"expect"`
	} `json:"cases"`
}

func loadACLFixture(t *testing.T) aclFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "acl-deny.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx aclFixture
	if err = json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	return fx
}

// runCase applies the case override to the base request and evaluates it.
func runCase(t *testing.T, name string) {
	t.Helper()
	fx := loadACLFixture(t)
	for _, c := range fx.Cases {
		if c.Name != name {
			continue
		}
		base, _ := json.Marshal(fx.BaseRequest)
		var req RetrievalRequest
		if err := json.Unmarshal(base, &req); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(c.Override, &req); err != nil {
			t.Fatal(err)
		}
		got := Evaluate(fx.ACL, req)
		if got.Allow != c.Expect.Allow || got.Reason != c.Expect.Reason {
			t.Fatalf("%s: Evaluate = %+v, want allow=%t reason=%q", name, got, c.Expect.Allow, c.Expect.Reason)
		}
		return
	}
	t.Fatalf("fixture case %s missing", name)
}

// TestACLDenyUnknownPrincipal: a principal outside allow_principals is denied.
func TestACLDenyUnknownPrincipal(t *testing.T) { runCase(t, "unknown_principal") }

// TestACLDenyPurposeMismatch: a purpose outside allow_purposes is denied.
func TestACLDenyPurposeMismatch(t *testing.T) { runCase(t, "purpose_mismatch") }

// TestACLDenyClassificationExceedsMax: a requested classification above
// max_classification is denied.
func TestACLDenyClassificationExceedsMax(t *testing.T) { runCase(t, "classification_exceeds_max") }

// TestACLFixtureAllCases runs every fixture case: the allowed baseline, the PII region
// rule, and the fail-closed cases (unknown/missing classification, unknown destination
// kind, cross-tenant and other-source ACLs).
func TestACLFixtureAllCases(t *testing.T) {
	for _, c := range loadACLFixture(t).Cases {
		t.Run(c.Name, func(t *testing.T) { runCase(t, c.Name) })
	}
}

// TestACLFailsClosedOnMalformedACL: an ACL with empty allowlists or an unparseable
// maximum denies everything, including the fixture's otherwise-allowed request.
func TestACLFailsClosedOnMalformedACL(t *testing.T) {
	fx := loadACLFixture(t)
	mutations := map[string]func(*SourceACL){
		"no principals": func(a *SourceACL) { a.AllowPrincipals = nil },
		"no purposes":   func(a *SourceACL) { a.AllowPurposes = nil },
		"bad max":       func(a *SourceACL) { a.MaxClassification = "restricted" },
		"empty max":     func(a *SourceACL) { a.MaxClassification = "" },
		"no tenant":     func(a *SourceACL) { a.TenantID = "" },
		"no source":     func(a *SourceACL) { a.SourceID = "" },
	}
	for name, mutate := range mutations {
		acl := fx.ACL
		mutate(&acl)
		if d := Evaluate(acl, fx.BaseRequest); d.Allow {
			t.Fatalf("%s: malformed ACL allowed the request", name)
		}
	}
	// No allow_regions: non-PII still allowed, PII to any region denied.
	acl := fx.ACL
	acl.AllowRegions = nil
	if d := Evaluate(acl, fx.BaseRequest); !d.Allow {
		t.Fatalf("non-PII without regions: %+v", d)
	}
	req := fx.BaseRequest
	req.Classification = []string{"confidential"}
	req.Destination.Region = "eu-west-1"
	if d := Evaluate(acl, req); d.Allow || d.Reason != ReasonRegion {
		t.Fatalf("PII with no allowed regions: %+v", d)
	}
}

// TestACLDigestStable: the policy digest is independent of list order and changes with
// any ACL field, so provenance binds the exact ACL that authorized a retrieval.
func TestACLDigestStable(t *testing.T) {
	a := loadACLFixture(t).ACL
	b := a
	b.AllowPurposes = []string{"support.answer"}
	if a.Digest() != b.Digest() || len(a.Digest()) != len("sha256:")+64 {
		t.Fatal("digest not stable")
	}
	b.AllowRegions = []string{"eu-west-1", "eu-central-1"}
	c := a
	c.AllowRegions = []string{"eu-central-1", "eu-west-1"}
	if b.Digest() != c.Digest() || b.Digest() == a.Digest() {
		t.Fatal("digest must ignore order and reflect content")
	}
}
