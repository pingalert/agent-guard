// Package riskcontext is the trusted, server-side risk-context source of the Tool Gateway
// risk gate (N3). It holds two inputs the gateway never takes from a
// caller:
//
//   - the operator-declared trust score (0..100) of one registered agent, and
//   - the blast radius (1..5) of one registered tool version.
//
// Both change only through a two-person proposal: one human proposes, a different human
// approves (maker-checker); the approval writes the value, its audit row and the
// agp.risk.context.changed outbox event in one transaction. The Tool Gateway reads them at
// invoke time through Source.Resolve; any miss, error or timeout yields the worst case for
// that factor (trust 0, blast radius 5), each factor independently.
//
// The package takes only plain types at its Resolve boundary and never imports
// internal/exec: the toolgw.RiskContextSource adapter lives in cmd/tool-gw.
package riskcontext

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Pack gates every route (spec §2): agp.identity. Off: every path is an indistinguishable 404.
const Pack kernel.PackID = "agp.identity"

// Proposal kinds.
const (
	KindTrust = "trust"
	KindBlast = "blast"
)

// Proposal states. A proposal leaves pending exactly once.
const (
	StatePending  = "pending"
	StateApproved = "approved"
	StateRejected = "rejected"
	StateExpired  = "expired"
)

// Outbox events (one per state change, written with its audit row in the same transaction).
const (
	EventProposed = "agp.risk.context.proposed"
	EventChanged  = "agp.risk.context.changed"
	EventRejected = "agp.risk.context.rejected"
	EventExpired  = "agp.risk.context.expired"
)

// Value ranges and the worst case each factor falls back to.
const (
	MinTrust = 0
	MaxTrust = 100
	MinBlast = 1
	MaxBlast = 5

	// WorstTrust and WorstBlast are the fail-safe context (equal to toolgw.FailClosedRiskContext).
	WorstTrust = MinTrust
	WorstBlast = MaxBlast

	// ProposalTTL: a proposal older than this cannot be approved or rejected (412).
	ProposalTTL = 7 * 24 * time.Hour
	// ResolveTimeout bounds the invoke-time read; exceeding it is the worst case.
	ResolveTimeout = 50 * time.Millisecond
)

// Error reasons carried as the single ErrorV1 detail.
const (
	ReasonSelfApproval     = "self_approval"
	ReasonRevisionConflict = "revision_conflict"
	ReasonExpired          = "proposal_expired"
	ReasonNotPending       = "proposal_not_pending"
	ReasonHumanOnly        = "human_principal_required"
	ReasonKeyReuse         = "idempotency_key_reused"
)

var (
	ErrNotFound        = errors.New("not found")
	ErrConflict        = errors.New("conflict")
	ErrPrecondition    = errors.New("failed precondition")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrUnavailable     = errors.New("unavailable")
	ErrInvalid         = errors.New("invalid request")
)

// ReasonError is a domain error with a fixed public reason (the only ErrorV1 detail).
type ReasonError struct {
	Kind   error
	Reason string
}

func (e *ReasonError) Error() string        { return e.Kind.Error() + ": " + e.Reason }
func (e *ReasonError) Is(target error) bool { return target == e.Kind }

func reasonErr(kind error, reason string) error { return &ReasonError{Kind: kind, Reason: reason} }

// StatusOf maps a domain error to its HTTP status and ErrorV1 code.
func StatusOf(err error) (int, string) {
	switch {
	case errors.Is(err, ErrInvalid):
		return 400, "ERROR_CODE_V1_INVALID_ARGUMENT"
	case errors.Is(err, ErrUnauthenticated):
		return 401, "ERROR_CODE_V1_UNAUTHENTICATED"
	case errors.Is(err, ErrForbidden):
		return 403, "ERROR_CODE_V1_PERMISSION_DENIED"
	case errors.Is(err, ErrNotFound):
		return 404, "ERROR_CODE_V1_NOT_FOUND"
	case errors.Is(err, ErrConflict):
		return 409, "ERROR_CODE_V1_ALREADY_EXISTS"
	case errors.Is(err, ErrPrecondition):
		return 412, "ERROR_CODE_V1_FAILED_PRECONDITION"
	default:
		return 503, "ERROR_CODE_V1_UNAVAILABLE"
	}
}

var (
	traceHex  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex   = regexp.MustCompile(`^[0-9a-f]{16}$`)
	safeKey   = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,200}$`)
	keyLeak   = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|api[_-]?key|sk_live_|ghp_|AKIA)`)
	toolName  = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`)
	blastSubj = regexp.MustCompile(`^([a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)+)@([1-9][0-9]{0,8})$`)
	// environments a control-API actor may come from.
	environments = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}
)

// Actor must originate from trusted upstream authentication (cmd/control-api bridge).
// PrincipalType must be USER: every route is for human principals only.
type Actor struct {
	PrincipalID, Role, RequestID, TraceID, SpanID, IdempotencyKey, Environment string
	PrincipalType                                                              platformv1.PrincipalTypeV1
}

type actorKey struct{}

// WithActor binds the authenticated caller.
func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorFrom(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorKey{}).(Actor)
	if !ok || actor.Role == "" || !validUUID(actor.PrincipalID) || !validUUID(actor.RequestID) ||
		!traceHex.MatchString(actor.TraceID) || !spanHex.MatchString(actor.SpanID) ||
		strings.Trim(actor.TraceID, "0") == "" || strings.Trim(actor.SpanID, "0") == "" || !slices.Contains(environments, actor.Environment) {
		return Actor{}, false
	}
	return actor, true
}

func validUUID(v string) bool { return types.Valid(types.PrincipalID(v)) }

// ValidToolName reports a dotted registry capability name of at most 128 characters.
func ValidToolName(name string) bool { return len(name) <= 128 && toolName.MatchString(name) }

// ToolSubject is the blast-radius subject: one registered tool version.
type ToolSubject struct {
	ToolName    string `json:"tool_name"`
	ToolVersion int    `json:"tool_version"`
}

// Subject is a proposal subject: AgentID for trust, Tool for blast.
type Subject struct {
	AgentID string
	Tool    ToolSubject
}

// key is the stored subject text: the agent id, or "<tool_name>@<tool_version>".
func (s Subject) key(kind string) string {
	if kind == KindTrust {
		return s.AgentID
	}
	return s.Tool.ToolName + "@" + strconv.Itoa(s.Tool.ToolVersion)
}

// parseSubjectKey is the inverse of Subject.key; a malformed stored subject is an error.
func parseSubjectKey(kind, key string) (Subject, error) {
	switch kind {
	case KindTrust:
		if validUUID(key) {
			return Subject{AgentID: key}, nil
		}
	case KindBlast:
		if m := blastSubj.FindStringSubmatch(key); m != nil && ValidToolName(m[1]) {
			v, err := strconv.Atoi(m[2])
			if err == nil && v >= 1 {
				return Subject{Tool: ToolSubject{ToolName: m[1], ToolVersion: v}}, nil
			}
		}
	}
	return Subject{}, ErrUnavailable
}

// Proposal is the public representation of one two-person change.
type Proposal struct {
	ID           string     `json:"id"`
	Kind         string     `json:"kind"`
	Subject      any        `json:"subject"`
	Value        int        `json:"value"`
	BaseRevision int        `json:"base_revision"`
	State        string     `json:"state"`
	ProposedBy   string     `json:"proposed_by"`
	DecidedBy    *string    `json:"decided_by"`
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	DecidedAt    *time.Time `json:"decided_at"`
}

// AgentTrust is the current trust of one agent.
type AgentTrust struct {
	AgentID    string    `json:"agent_id"`
	TrustScore int       `json:"trust_score"`
	Revision   int       `json:"revision"`
	UpdatedAt  time.Time `json:"updated_at"`
	ProposedBy string    `json:"proposed_by"`
	ApprovedBy string    `json:"approved_by"`
}

// ToolBlast is the current blast radius of one tool version.
type ToolBlast struct {
	ToolName    string    `json:"tool_name"`
	ToolVersion int       `json:"tool_version"`
	BlastRadius int       `json:"blast_radius"`
	Revision    int       `json:"revision"`
	UpdatedAt   time.Time `json:"updated_at"`
	ProposedBy  string    `json:"proposed_by"`
	ApprovedBy  string    `json:"approved_by"`
}

// proposalRow is the stored proposal.
type proposalRow struct {
	ID, Kind, Subject    string
	Value, BaseRevision  int
	State, ProposedBy    string
	DecidedBy            string
	CreatedAt, ExpiresAt time.Time
	DecidedAt            *time.Time
}

// view renders the public proposal; a stored subject that does not parse is unavailable.
func (p proposalRow) view() (Proposal, error) {
	subject, err := parseSubjectKey(p.Kind, p.Subject)
	if err != nil {
		return Proposal{}, err
	}
	out := Proposal{ID: p.ID, Kind: p.Kind, Value: p.Value, BaseRevision: p.BaseRevision, State: p.State, ProposedBy: p.ProposedBy,
		CreatedAt: p.CreatedAt.UTC(), ExpiresAt: p.ExpiresAt.UTC()}
	if p.Kind == KindTrust {
		out.Subject = subject.AgentID
	} else {
		out.Subject = subject.Tool
	}
	if p.DecidedBy != "" {
		decided := p.DecidedBy
		out.DecidedBy = &decided
	}
	if p.DecidedAt != nil {
		at := p.DecidedAt.UTC()
		out.DecidedAt = &at
	}
	return out, nil
}

// ProposalInput is the validated POST /v1/risk/context/proposals body.
type ProposalInput struct {
	Kind         string
	Subject      Subject
	Value        int
	BaseRevision int
}

// validateProposal checks kinds, ranges and subject shape (400 on anything else).
func validateProposal(in ProposalInput) error {
	if in.BaseRevision < 0 {
		return ErrInvalid
	}
	switch in.Kind {
	case KindTrust:
		if !validUUID(in.Subject.AgentID) || in.Subject.Tool != (ToolSubject{}) || in.Value < MinTrust || in.Value > MaxTrust {
			return ErrInvalid
		}
	case KindBlast:
		if in.Subject.AgentID != "" || !ValidToolName(in.Subject.Tool.ToolName) || in.Subject.Tool.ToolVersion < 1 ||
			in.Subject.Tool.ToolVersion > 999999999 || in.Value < MinBlast || in.Value > MaxBlast {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}
