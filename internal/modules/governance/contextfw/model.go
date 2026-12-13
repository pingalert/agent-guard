// Package contextfw is the agp.context control-plane resource: the
// per-source retrieval ACL (principal, purpose, classification maximum, region allowlist
// for labeled PII) and the RetrievalRequest authorization record. The retrieval proxy
// itself (chunk fetch, injection scanner, provenance and taint stamps, destination guard)
// is internal/exec/contextfw; it consumes this package only through the public HTTP API
// (POST /v1/context/retrievals), never by import.
package contextfw

import (
	"regexp"
	"slices"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
)

// Pack gates every agp.context route. Off: every path is an indistinguishable 404, no
// context-fw workload is desired, and the governance control migration still runs.
const Pack kernel.PackID = "agp.context"

// Destination kinds a retrieval may feed.
const (
	DestinationModel = "model"
	DestinationTool  = "tool"
)

// Decisions recorded on a RetrievalRequest.
const (
	DecisionAllow = "allow"
	DecisionDeny  = "deny"
)

// On-injection actions of a source: what the retrieval proxy does with a chunk whose
// injection score reaches the source's threshold. deny (the default) denies the retrieval;
// quarantine delivers the chunk with the injection-suspect taint label on it and the envelope.
// No platform policy acts on that label yet, so today quarantine forwards the chunk to
// the destination just as label does and only records the label; label delivers it marked
// injection_suspect with its taint unchanged.
const (
	OnInjectionDeny       = "deny"
	OnInjectionQuarantine = "quarantine"
	OnInjectionLabel      = "label"
)

// Injection threshold bounds and default on the 0..100 scale of the injection score
// (injection.Threshold 0.7 is 70; the tool-injection template uses the same scale).
const (
	MinInjectionThreshold     = 1
	MaxInjectionThreshold     = 100
	DefaultInjectionThreshold = 70
)

// ValidInjectionThreshold reports a threshold in 1..100.
func ValidInjectionThreshold(t int) bool {
	return t >= MinInjectionThreshold && t <= MaxInjectionThreshold
}

// ValidOnInjection reports a known on_injection action (exact, lowercase).
func ValidOnInjection(a string) bool {
	return slices.Contains([]string{OnInjectionDeny, OnInjectionQuarantine, OnInjectionLabel}, a)
}

// Destination is where retrieved chunks would be sent.
type Destination struct {
	Kind   string `json:"kind"`
	ID     string `json:"id"`
	Region string `json:"region"`
}

// SourceACL is the tenant-scoped retrieval policy for one context source. Principals,
// purposes and regions are exact-match allowlists; MaxClassification is the highest level
// the source may release. Labeled PII (confidential or above) may only reach a
// destination whose region is in AllowRegions. InjectionThreshold and OnInjection are the
// source's injection terms.
type SourceACL struct {
	TenantID           string    `json:"tenant_id"`
	SourceID           string    `json:"source_id"`
	AllowPrincipals    []string  `json:"allow_principals"`
	AllowPurposes      []string  `json:"allow_purposes"`
	MaxClassification  string    `json:"max_classification"`
	AllowRegions       []string  `json:"allow_regions"`
	InjectionThreshold int       `json:"injection_threshold"`
	OnInjection        string    `json:"on_injection"`
	Version            int       `json:"version"`
	PolicyDigest       string    `json:"policy_digest"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// RetrievalRequest is one mediated retrieval: who retrieves, for what purpose, from which
// source, at which classification levels, and where the result would go. QueryRef is an
// object key under the tenant's ObjectStore prefix; the query text itself never enters
// Postgres, audit or events.
type RetrievalRequest struct {
	TenantID       string      `json:"tenant_id"`
	Principal      string      `json:"principal"`
	Purpose        string      `json:"purpose"`
	SourceID       string      `json:"source_id"`
	QueryRef       string      `json:"query_ref"`
	Classification []string    `json:"classification"`
	Destination    Destination `json:"destination"`
	IdempotencyKey string      `json:"idempotency_key"`
}

// Retrieval is the recorded authorization of a RetrievalRequest (allow or deny) plus the
// ACL terms the retrieval proxy must enforce on every returned chunk.
type Retrieval struct {
	ID                 string      `json:"id"`
	SourceID           string      `json:"source_id"`
	Purpose            string      `json:"purpose"`
	Classification     []string    `json:"classification"`
	Destination        Destination `json:"destination"`
	Decision           string      `json:"decision"`
	Reason             string      `json:"reason,omitempty"`
	MaxClassification  string      `json:"max_classification"`
	AllowRegions       []string    `json:"allow_regions"`
	InjectionThreshold int         `json:"injection_threshold"`
	OnInjection        string      `json:"on_injection"`
	PolicyDigest       string      `json:"policy_digest"`
	CreatedAt          time.Time   `json:"created_at"`
}

var (
	purposeShape  = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)*$`)
	regionShape   = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	destIDShape   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	maxListLength = 64
)

// ValidPurpose reports a dotted purpose name of at most 128 characters.
func ValidPurpose(p string) bool { return len(p) <= 128 && purposeShape.MatchString(p) }

// ValidRegion reports a lowercase region name (eu-west-1 style).
func ValidRegion(r string) bool { return regionShape.MatchString(r) }

// ValidDestination reports a known kind, a safe id and a region.
func ValidDestination(d Destination) bool {
	return (d.Kind == DestinationModel || d.Kind == DestinationTool) && destIDShape.MatchString(d.ID) && ValidRegion(d.Region)
}
