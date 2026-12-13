package contextfw

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Deny reasons. They are fixed strings, safe for audit, events and the public 403 body.
const (
	ReasonNotFound       = "not_found" // wrong tenant or source: callers answer 404, never 403
	ReasonPrincipal      = "principal_not_allowed"
	ReasonPurpose        = "purpose_not_allowed"
	ReasonClassification = "classification_exceeds_max"
	ReasonUnclassifiable = "classification_unknown"
	ReasonRegion         = "region_not_allowed"
	ReasonDestination    = "destination_invalid"
	ReasonACLInvalid     = "acl_invalid"
)

// Decision is the ACL verdict for one request.
type Decision struct {
	Allow  bool
	Reason string
}

func deny(reason string) Decision { return Decision{Reason: reason} }

// Evaluate decides a retrieval against a source ACL before any chunk is fetched. It is
// pure and fails closed: a malformed ACL (including its injection terms), an unknown or missing classification, or an
// unknown destination is a deny. Order: tenant/source (404 class), ACL shape, principal,
// purpose, destination, classification maximum, then the labeled-PII region rule.
func Evaluate(acl SourceACL, req RetrievalRequest) Decision {
	if acl.TenantID == "" || acl.SourceID == "" || acl.TenantID != req.TenantID || acl.SourceID != req.SourceID {
		return deny(ReasonNotFound)
	}
	max, err := taint.ParseClassification(acl.MaxClassification)
	if err != nil || len(acl.AllowPrincipals) == 0 || len(acl.AllowPurposes) == 0 {
		return deny(ReasonACLInvalid)
	}
	if !ValidInjectionThreshold(acl.InjectionThreshold) || !ValidOnInjection(acl.OnInjection) {
		return deny(ReasonACLInvalid)
	}
	if !types.Valid(types.PrincipalID(req.Principal)) || !slices.Contains(acl.AllowPrincipals, req.Principal) {
		return deny(ReasonPrincipal)
	}
	if !ValidPurpose(req.Purpose) || !slices.Contains(acl.AllowPurposes, req.Purpose) {
		return deny(ReasonPurpose)
	}
	if !ValidDestination(req.Destination) {
		return deny(ReasonDestination)
	}
	if len(req.Classification) == 0 {
		return deny(ReasonUnclassifiable)
	}
	classes := make([]taint.Classification, 0, len(req.Classification))
	for _, raw := range req.Classification {
		c, err := taint.ParseClassification(raw)
		if err != nil {
			return deny(ReasonUnclassifiable)
		}
		classes = append(classes, c)
	}
	for _, c := range classes {
		if c.Rank() > max.Rank() {
			return deny(ReasonClassification)
		}
	}
	if taint.IsPII(classes, nil) && !slices.Contains(acl.AllowRegions, req.Destination.Region) {
		return deny(ReasonRegion)
	}
	return Decision{Allow: true}
}

// Digest is the ACL policy digest stamped into chunk provenance: sha256 over the
// canonical ACL terms (lists sorted), so it binds the exact policy and version that
// authorized a retrieval.
func (a SourceACL) Digest() string {
	sorted := func(in []string) []string {
		out := slices.Clone(in)
		slices.Sort(out)
		if out == nil {
			out = []string{}
		}
		return out
	}
	raw, _ := json.Marshal(struct {
		V           string   `json:"v"`
		Tenant      string   `json:"tenant"`
		Source      string   `json:"source"`
		Principals  []string `json:"principals"`
		Purposes    []string `json:"purposes"`
		Max         string   `json:"max"`
		Regions     []string `json:"regions"`
		Threshold   int      `json:"injection_threshold"`
		OnInjection string   `json:"on_injection"`
		Version     int      `json:"version"`
	}{"contextfw.acl.v2", a.TenantID, a.SourceID, sorted(a.AllowPrincipals), sorted(a.AllowPurposes), a.MaxClassification, sorted(a.AllowRegions),
		a.InjectionThreshold, a.OnInjection, a.Version})
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}
