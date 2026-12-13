// Package policystudio is the control plane of the Policy Studio: how a
// tenant changes the policy the Tool Gateway's first gate enforces, without writing policy
// code.
//
// The product ships policy templates (internal/shared/contracts/policytemplates; Rego, read-only). A
// tenant edits an overlay: structured settings validated against the template's JSON schema.
// The lifecycle of one change:
//
//	draft      an overlay being edited, with the tenant's own test cases (policy_drafts)
//	test run   on the server, in a sandbox: the template's Rego tests over the draft's overlay
//	           and each tenant case through the evaluator the gateway uses; the result is
//	           stored on the draft with the digests it ran against
//	propose    needs a passing run of exactly the draft's content and cases; files a
//	           maker-checker change request (internal/modules/governance/sod, kind
//	           policy_change, target policy_overlay) that names the draft by digest
//	approve    an auditor, never the proposer, approves the change request
//	publish    the change request's execute step (Publisher, in the process that runs the
//	           maker-checker workflow) re-checks the draft, signs the tenant's next version and
//	           inserts it (policy_versions), in one transaction
//	rollback   the same kind of change request for the content of an earlier version, which is
//	           republished as a new version
//
// A published version is immutable and signed (internal/shared/contracts/policyversion); the Tool
// Gateway reads and verifies it. This package never touches the gateway and never evaluates a
// policy for a live call. A tenant with no version is on the platform default.
//
// The package sits under internal/modules/governance/sod because it is compiled into exactly
// the binaries that already build that tree: control-api serves its routes and worker-temporal
// runs its Publisher as the execute step of sod's policy_overlay target. It imports sod; sod
// imports nothing of it. It does not import the evaluator either (Sandbox is injected), so the
// worker's import closure gains no evaluator package.
//
// Trust: a template is the platform's code; the overlay, the test cases and their inputs are
// the tenant's. Everything a tenant controls is bounded (sizes, counts, time, concurrent test
// runs), and evaluation runs in policy's sandbox.
//
// A stored version is trusted only as far as it verifies (usable: its overlay and digests fit
// and its signature verifies with a trusted key). The studio copies nothing from a version that
// does not: not into a draft, not into a rollback, not for the advisor. A change compared with
// a current version that does not verify is never "no change", and its change request says so
// in the summary the approver reads (SummaryCurrentUnverified); the publisher publishes over
// such a version only for a change request that says it.
package policystudio

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Pack gates every route. Off: every path, known or not, is an indistinguishable 404.
const Pack kernel.PackID = "agp.policy"

// Draft states.
const (
	StateDraft     = "draft"
	StateProposed  = "proposed"
	StatePublished = "published"
)

// Limits on what a tenant supplies.
const (
	// MaxCases bounds a draft's test cases.
	MaxCases = 50
	// MaxCaseInputBytes bounds one case's input document.
	MaxCaseInputBytes = 4 << 10
	// MaxOpenDrafts bounds a tenant's drafts that are not published.
	MaxOpenDrafts = 50
	// MaxBodyBytes bounds a request body (an overlay of at most 64 KiB and fifty cases).
	MaxBodyBytes = 384 << 10
	// ListLimit bounds a list response.
	ListLimit = 200
	// CaseTimeout bounds one case's decision (the gateway's own evaluation timeout).
	CaseTimeout = time.Second
	// RegoTestTimeout bounds one of the template's Rego tests.
	RegoTestTimeout = 5 * time.Second
	// TestRunBudget bounds a whole test run.
	TestRunBudget = 15 * time.Second
	// MaxConcurrentTestRuns bounds the test runs one process evaluates at once.
	MaxConcurrentTestRuns = 4
)

// Outbox events (one per write, with its audit row in the same transaction). A CloudEvent type
// is lower case with dots and hyphens (internal/shared/contracts).
const (
	EventDraftCreated     = "agp.policy.draft.created"
	EventDraftUpdated     = "agp.policy.draft.updated"
	EventDraftDeleted     = "agp.policy.draft.deleted"
	EventDraftTested      = "agp.policy.draft.tested"
	EventDraftProposed    = "agp.policy.draft.proposed"
	EventDraftReopened    = "agp.policy.draft.reopened"
	EventRollbackProposed = "agp.policy.version.rollback-proposed"
	EventVersionPublished = "agp.policy.version.published"
)

// Audit actions.
const (
	ActionDraftCreate  = "agp.policy.draft.create"
	ActionDraftUpdate  = "agp.policy.draft.update"
	ActionDraftDelete  = "agp.policy.draft.delete"
	ActionDraftTest    = "agp.policy.draft.test"
	ActionDraftPropose = "agp.policy.draft.propose"
	ActionDraftReopen  = "agp.policy.draft.reopen"
	ActionRollback     = "agp.policy.version.rollback"
	ActionPublish      = "agp.policy.version.publish"
)

// Error reasons carried as the first ErrorV1 detail (fixed vocabulary).
const (
	ReasonHumanOnly          = "human_principal_required"
	ReasonKeyReuse           = "idempotency_key_reused"
	ReasonRevisionConflict   = "revision_conflict"
	ReasonUnknownTemplate    = "unknown_template"
	ReasonOverlayInvalid     = "overlay_invalid"
	ReasonCasesInvalid       = "test_cases_invalid"
	ReasonNotEditable        = "draft_not_editable"
	ReasonTooManyDrafts      = "too_many_drafts"
	ReasonNoVersion          = "no_published_version"
	ReasonTestRunMissing     = "test_run_missing"
	ReasonTestRunStale       = "test_run_stale"
	ReasonTestRunFailed      = "test_run_failed"
	ReasonTestBusy           = "policy_test_busy"
	ReasonNoSandbox          = "policy_sandbox_unavailable"
	ReasonSigningUnavailable = "policy_signing_unavailable"
	ReasonChangesUnavailable = "change_requests_unavailable"
	ReasonNotProposed        = "draft_not_proposed"
	ReasonChangePending      = "change_request_pending"
	ReasonNoChange           = "no_change"
	ReasonConflictingRoles   = "conflicting_roles"
	// ReasonCurrentUnverified: the tenant's current version does not pass the control plane's
	// own check (see usable), so nothing is copied from it. ReasonSourceUnverified is the same
	// for a version the caller named: the source of a draft or of a rollback.
	ReasonCurrentUnverified = "current_version_unverified"
	ReasonSourceUnverified  = "source_version_unverified"
)

// SummaryCurrentUnverified opens the summary of every change request that was proposed while
// the tenant's current version did not pass the control plane's check. It is the sentence the
// approver reads in place of a plain diff summary, and it is what the publisher looks for
// before it publishes over a current version that fails its own check.
const (
	SummaryCurrentUnverified = "current version failed verification"
	// summaryStoredDiff introduces the difference from what the current row holds now, which is
	// not what was published; summaryNoStoredDiff stands in when that cannot be computed.
	summaryStoredDiff   = "; compared with its stored content: "
	summaryNoStoredDiff = "; its stored content cannot be compared"
	// maxSummary is the maker-checker module's bound on a summary (sod summaryRe).
	maxSummary = 512
)

// Publish refusal reasons (audited, and stored on the reopened draft as publish_failure).
const (
	RefusedPackOff        = "pack_off"
	RefusedPayload        = "payload_invalid"
	RefusedDraftMissing   = "draft_missing"
	RefusedNotProposed    = "draft_not_proposed"
	RefusedNoSigner       = "signing_unavailable"
	RefusedTemplate       = "template_changed"
	RefusedDraftChanged   = "draft_changed"
	RefusedUntested       = "test_run_missing"
	RefusedRollbackSource = "rollback_source_changed"
	RefusedBaseChanged    = "base_changed"
	// RefusedCurrentUnverified: the current version fails the publisher's check and the change
	// request was not proposed with SummaryCurrentUnverified, so its approver was not told.
	// RefusedSourceUnverified: the version a rollback names fails the publisher's check.
	RefusedCurrentUnverified = ReasonCurrentUnverified
	RefusedSourceUnverified  = ReasonSourceUnverified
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

// ReasonError is a domain error with a fixed public reason and, for an invalid overlay or
// test case, the JSON pointers of what is wrong (property names and indices only).
type ReasonError struct {
	Kind     error
	Reason   string
	Pointers []string
}

func (e *ReasonError) Error() string        { return e.Kind.Error() + ": " + e.Reason }
func (e *ReasonError) Is(target error) bool { return target == e.Kind }

func reasonErr(kind error, reason string, pointers ...string) error {
	return &ReasonError{Kind: kind, Reason: reason, Pointers: pointers}
}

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
	traceHex = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex  = regexp.MustCompile(`^[0-9a-f]{16}$`)
	// safeKey leaves room for this package's "policy:" prefix inside the outbox's 256.
	safeKey  = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,200}$`)
	keyLeak  = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|api[_-]?key|sk_live_|ghp_|AKIA)`)
	caseName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._,:/()+-]{0,79}$`)
	// environments a control-API actor may come from.
	environments = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}
)

// Actor must originate from trusted upstream authentication (cmd/control-api bridge); the role
// is the authenticated RBAC role, never request data.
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

// Sandbox is the evaluator a test run uses, in built-in types only: the sandbox of
// internal/shared/policy (policy.TemplateSandbox has this method set). It is injected by the
// composition root rather than imported, because this package is also compiled into the process
// that only publishes versions (worker-temporal), which evaluates nothing.
type Sandbox interface {
	// Vocabulary returns the outcomes and the reasons a decision can carry.
	Vocabulary() (outcomes, reasons []string)
	// ValidInput reports whether raw is one JSON object in the gateway's policy input shape.
	ValidInput(raw []byte) bool
	// RegoTests compiles the modules with the sandbox restrictions and runs every test rule
	// over data, each bounded by timeout; names and outcomes ("pass", "fail", "error",
	// "timeout") are parallel.
	RegoTests(ctx context.Context, modules map[string]string, data map[string]any, timeout time.Duration) (names, outcomes []string, err error)
	// Decider compiles the modules once and returns the decision of one policy input, exactly
	// as the gateway's first gate would record it.
	Decider(digest, query string, modules map[string]string, data map[string]any, timeout time.Duration) (func(context.Context, []byte) (string, []string, []string, error), error)
	// ReplayDecider is Decider for a recorded decision: a steer is accepted exactly when it
	// names steerTool (the alternative the decision recorded; none when ""), and the decision's
	// alternative (tool, arguments, reason) is returned, the zero steer unless the outcome is steer.
	ReplayDecider(digest, query string, modules map[string]string, data map[string]any, timeout time.Duration) (func(ctx context.Context, raw []byte, steerTool string) (outcome string, reasons []string, steer policy.ReplaySteer, err error), error)
}

// TemplateTestPass is the outcome of a template test that passed.
const TemplateTestPass = "pass"

// TemplateView is one shipped template as the catalogue routes return it (read-only).
type TemplateView struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Version     int    `json:"version"`
	// Digest is "sha256:" + hex(SHA-256(source)), or for a template that uses the shared policy
	// library, of source and its library modules (policytemplates).
	Digest     string `json:"digest"`
	Entrypoint string `json:"entrypoint"`
	// DataKey is where the evaluator loads the overlay: data.<data_key>.
	DataKey        string              `json:"data_key"`
	Source         string              `json:"source"`
	Tests          string              `json:"tests"`
	Schema         json.RawMessage     `json:"schema"`
	DefaultOverlay json.RawMessage     `json:"default_overlay"`
	ListKeys       map[string][]string `json:"list_keys"`
	// Libraries are the shared library modules the template compiles with, by module name
	// (lib/<name>.rego); {} when it uses none.
	Libraries map[string]string `json:"libraries"`
}

// Case is one of a tenant's test cases: an input in the Tool Gateway's policy input shape and
// what the tenant expects the policy to answer.
type Case struct {
	Name string `json:"name"`
	// Input is the policy input document (internal/shared/policy Input).
	Input json.RawMessage `json:"input"`
	// ExpectedOutcome is allow, deny or require_approval.
	ExpectedOutcome string `json:"expected_outcome"`
	// ExpectedReason, when set, must be one of the decision's reasons.
	ExpectedReason string `json:"expected_reason,omitempty"`
}

// Actual is the decision a case's input got.
type Actual struct {
	Outcome     string   `json:"outcome"`
	Reasons     []string `json:"reasons"`
	Obligations []string `json:"obligations"`
}

// CaseResult is the result of one tenant case. Status is "passed", "failed" (the decision
// differs from what was expected) or "not_run" (the run's time budget ended first).
type CaseResult struct {
	Name            string  `json:"name"`
	Status          string  `json:"status"`
	ExpectedOutcome string  `json:"expected_outcome"`
	ExpectedReason  string  `json:"expected_reason,omitempty"`
	Actual          *Actual `json:"actual"`
}

// TemplateTestResult is the result of one of the template's own Rego tests over the draft's
// overlay. Outcome is "pass", "fail", "error" or "timeout".
type TemplateTestResult struct {
	Name    string `json:"name"`
	Outcome string `json:"outcome"`
}

// Case result statuses.
const (
	CasePassed = "passed"
	CaseFailed = "failed"
	CaseNotRun = "not_run"
)

// TestRun is the result of one server test run, stored on the draft.
type TestRun struct {
	// Passed: every template test passed and every case got what it expected.
	Passed bool      `json:"passed"`
	RanAt  time.Time `json:"ran_at"`
	// ContentDigest and CasesDigest are the draft's digests the run evaluated.
	ContentDigest string `json:"content_digest"`
	CasesDigest   string `json:"cases_digest"`
	// Current: the draft still has exactly those digests (computed on read, not stored).
	Current        bool                 `json:"current"`
	TemplateTests  []TemplateTestResult `json:"template_tests"`
	Cases          []CaseResult         `json:"cases"`
	TemplateFailed int                  `json:"template_failed"`
	CasesFailed    int                  `json:"cases_failed"`
	// TimedOut: the run's time budget ended before everything ran.
	TimedOut bool `json:"timed_out"`
	// Source is what the run evaluated besides the template's tests: "cases" (the tenant's
	// cases) or "run" (the cases and, in Replay, the decisions of the recorded run RunID).
	Source string     `json:"source"`
	RunID  string     `json:"run_id,omitempty"`
	Replay *RunReplay `json:"replay,omitempty"`
}

// Draft is the public representation of a policy draft.
type Draft struct {
	ID             string          `json:"id"`
	TemplateID     string          `json:"template_id"`
	TemplateDigest string          `json:"template_digest"`
	Overlay        json.RawMessage `json:"overlay"`
	OverlayDigest  string          `json:"overlay_digest"`
	// ContentDigest binds the template and the overlay: what a change request approves.
	ContentDigest string   `json:"content_digest"`
	TestCases     []Case   `json:"test_cases"`
	CasesDigest   string   `json:"cases_digest"`
	TestRun       *TestRun `json:"test_run"`
	// BaseVersion is the tenant's version when the draft was created (0: none).
	BaseVersion int `json:"base_version"`
	// SourceVersion is the earlier version whose content this draft republishes unchanged
	// (a rollback), or 0.
	SourceVersion    int     `json:"source_version"`
	State            string  `json:"state"`
	ChangeRequestID  *string `json:"change_request_id"`
	PublishedVersion *int    `json:"published_version"`
	// PublishFailure is why the last approved change request did not publish (see the
	// Refused* reasons), or null.
	PublishFailure *string `json:"publish_failure"`
	// CanPropose: the draft is editable and holds a passing run of its current content.
	CanPropose bool `json:"can_propose"`
	// Document is how a draft from a document was drafted (POST /v1/policy/drafts/from-document),
	// or null. A list leaves out its prompt, answer and rego.
	Document  *Document `json:"document"`
	Revision  int       `json:"revision"`
	CreatedBy string    `json:"created_by"`
	UpdatedBy string    `json:"updated_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Signature statuses of a version as the control plane read it.
const (
	SignatureVerified      = "verified"
	SignatureInvalid       = "invalid"
	SignatureUnknownKey    = "unknown_key"
	SignatureNotConfigured = "not_configured"
)

// Version is the public representation of a published policy version. In a list, Overlay is
// omitted and SignatureStatus is empty.
type Version struct {
	Version        int             `json:"version"`
	TemplateID     string          `json:"template_id"`
	TemplateDigest string          `json:"template_digest"`
	Overlay        json.RawMessage `json:"overlay,omitempty"`
	// OverlayUnreadable: the stored overlay has no canonical form (it was altered after it was
	// signed), so a one-version read carries no overlay; SignatureStatus is then invalid.
	OverlayUnreadable bool   `json:"overlay_unreadable,omitempty"`
	OverlayDigest     string `json:"overlay_digest"`
	ContentDigest     string `json:"content_digest"`
	SigningKeyID      string `json:"signing_key_id"`
	Signature         string `json:"signature"`
	// SignatureStatus is verified, invalid, unknown_key or not_configured (the control plane
	// has no public key); the Tool Gateway does its own verification.
	SignatureStatus string `json:"signature_status,omitempty"`
	ChangeRequestID string `json:"change_request_id"`
	DraftID         string `json:"draft_id"`
	// SourceVersion is the earlier version a rollback republished, or null.
	SourceVersion *int `json:"source_version"`
	// PublishedAt is UTC with microseconds, exactly as it was signed.
	PublishedAt string `json:"published_at"`
	// PublishedBy proposed the change; ApprovedBy, a different person, approved it.
	PublishedBy string `json:"published_by"`
	ApprovedBy  string `json:"approved_by"`
	Current     bool   `json:"current"`
}

// Current is the answer of GET /v1/policy/versions/current. Source is "tenant" with the
// version, or "platform_default" with none: the gateway then enforces the platform's own
// policy for this tenant.
type Current struct {
	Source  string   `json:"source"`
	Version *Version `json:"version"`
}

// Sources of the policy in force.
const (
	SourceTenant          = "tenant"
	SourcePlatformDefault = "platform_default"
)

// CreateInput is the POST /v1/policy/drafts body. Source is "template" (TemplateID's default
// overlay), "current" (the tenant's current version) or "version" (Version).
type CreateInput struct {
	Source     string `json:"source"`
	TemplateID string `json:"template_id,omitempty"`
	Version    int    `json:"version,omitempty"`
}

// Draft sources.
const (
	FromTemplate = "template"
	FromCurrent  = "current"
	FromVersion  = "version"
)

// UpdateInput is the PUT /v1/policy/drafts/{id} body: the whole overlay and all test cases,
// with the revision the caller read.
type UpdateInput struct {
	Revision  int             `json:"revision"`
	Overlay   json.RawMessage `json:"overlay"`
	TestCases []Case          `json:"test_cases"`
}
