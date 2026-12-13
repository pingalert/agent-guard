package riskcontext

import (
	"context"
	"database/sql"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Source is the invoke-time risk-context read used by the Tool Gateway risk gate (through the
// cmd/tool-gw adapter). There is no cache: an approval takes effect on the next call.
type Source struct {
	read    lookup
	timeout time.Duration
}

// SourceOption configures a Source.
type SourceOption func(*Source)

// WithResolveTimeout overrides ResolveTimeout (tests); a non-positive value is ignored.
func WithResolveTimeout(d time.Duration) SourceOption {
	return func(s *Source) {
		if d > 0 {
			s.timeout = d
		}
	}
}

// NewSource reads the governance risk-context tables through db (the gateway's
// tenant-bound application role). A nil db resolves every call to the worst case.
func NewSource(db *sql.DB, opts ...SourceOption) *Source {
	s := &Source{read: pgLookup(db), timeout: ResolveTimeout}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Resolve returns the blast radius and trust score for one call:
//
//   - trust: the agent's approved trust score in tenantID; an empty agentID (a non-agent
//     principal), a missing or stale row, an invalid input or any error is trust 0;
//   - blast radius: the approved radius of (capability, toolVersion) in tenantID; a missing
//     or stale row, an invalid input or any error is 5.
//
// The two factors fall back independently. The read is one tenant-bound read-only
// transaction bounded by the resolve timeout; a timeout is the worst case for both. Resolve
// never fails open: it has no error result, and the risk gate decides the band.
func (s *Source) Resolve(ctx context.Context, tenantID, agentID, capability string, toolVersion int) (blastRadius, trustScore int) {
	blastRadius, trustScore = WorstBlast, WorstTrust
	if s == nil || s.read == nil || ctx == nil || !validUUID(tenantID) {
		return blastRadius, trustScore
	}
	// The call's tenant must agree with any tenant already bound to the request.
	if scope, ok := tenancy.FromContext(ctx); ok && scope.TenantID != tenantID {
		return blastRadius, trustScore
	}
	if agentID != "" && !validUUID(agentID) {
		agentID = ""
	}
	validTool := ValidToolName(capability) && toolVersion >= 1
	if agentID == "" && !validTool {
		return blastRadius, trustScore
	}
	if !validTool {
		capability, toolVersion = "", 0
	}
	bound, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return blastRadius, trustScore
	}
	bound, cancel := context.WithTimeout(bound, s.timeout)
	defer cancel()

	type result struct {
		trust, blast     int
		trustOK, blastOK bool
	}
	done := make(chan result, 1)
	go func() {
		defer func() {
			if recover() != nil {
				done <- result{}
			}
		}()
		var r result
		r.trust, r.trustOK, r.blast, r.blastOK = s.read(bound, agentID, capability, toolVersion)
		done <- r
	}()
	var r result
	select {
	case r = <-done:
	case <-bound.Done():
		return blastRadius, trustScore
	}
	if bound.Err() != nil {
		return blastRadius, trustScore
	}
	if r.trustOK && agentID != "" && r.trust >= MinTrust && r.trust <= MaxTrust {
		trustScore = r.trust
	}
	if r.blastOK && validTool && r.blast >= MinBlast && r.blast <= MaxBlast {
		blastRadius = r.blast
	}
	return blastRadius, trustScore
}
