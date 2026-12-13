package policystudio

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"google.golang.org/protobuf/types/known/structpb"
)

const (
	// manageCapability, readCapability and decideCapability read the studio (the change-approver
	// reads what it decides); draftAction writes drafts (rbac.matrix.v2). Proposing
	// is a policy_change maker's right: sod.CheckMaker binds policy.propose.
	manageCapability = rbac.AgentManage
	readCapability   = rbac.AuditRead
	decideCapability = rbac.ChangeRequestDecide
	draftAction      = rbac.PolicyDraft

	eventSource  = "urn:pingalert:agentguard:agp:policy-studio"
	eventSchema  = "https://schemas.agentguard.pingalert.io/v1/agp.policy.studio.json"
	keyNamespace = "policy:"

	resourceDraft   = "policy_draft"
	resourceVersion = "policy_version"
)

// ChangeRequests is the maker-checker module as the studio uses it (*sod.Service): it files
// the change request of a proposal and reads one back to learn how it ended.
type ChangeRequests interface {
	Create(ctx context.Context, in sod.CreateInput) (sod.ChangeRequest, error)
	Get(ctx context.Context, id string) (sod.ChangeRequest, error)
}

// Option configures a Service.
type Option func(*Service)

// WithPack supplies the agp.policy entitlement check; without it every route is 404.
func WithPack(enabled func(context.Context) bool) Option {
	return func(s *Service) { s.pack = enabled }
}

// WithChangeRequests supplies the maker-checker module. Without it proposing, rolling back
// and reopening are 503; everything else works.
func WithChangeRequests(c ChangeRequests) Option { return func(s *Service) { s.changes = c } }

// WithVerifier supplies the public half of the policy signing key. Without it publishing is
// not configured for this installation: proposing and rolling back are 503
// policy_signing_unavailable (nothing is filed that could never be published), a version's
// signature_status reads not_configured, and everything else works.
func WithVerifier(v *policyversion.Verifier) Option { return func(s *Service) { s.verifier = v } }

// WithVerdictKey gives the studio the public half of the decision log's verdict key as a
// keyring of that one key (keyID is the key's id): a run replay trusts a recorded decision
// only when its signature verifies with it. Without it (or WithVerdictKeyring) every signed
// decision is verdict_key_unavailable and is not evaluated.
func WithVerdictKey(keyID string, pub ed25519.PublicKey) Option {
	return func(s *Service) {
		if len(pub) == ed25519.PublicKeySize && keyID == decisionlog.VerdictKeyID(pub) {
			s.verdictRing = decisionlog.OneKeyVerdictKeyring(pub)
		}
	}
}

// WithVerdictKeyring gives the studio the verdict public keyring (rotation): a recorded
// decision's key_id resolves against it, so a decision signed by a retired key is still trusted.
func WithVerdictKeyring(ring *decisionlog.VerdictKeyring) Option {
	return func(s *Service) { s.verdictRing = ring }
}

// WithSandbox supplies the evaluator of test runs (policy.TemplateSandbox). Without it,
// saving test cases, running tests and rolling back are 503 policy_sandbox_unavailable.
func WithSandbox(sandbox Sandbox) Option { return func(s *Service) { s.sandbox = sandbox } }

// WithLogger supplies the logger of the failures that follow a filed change request.
func WithLogger(l *slog.Logger) Option { return func(s *Service) { s.logger = l } }

// WithClock overrides the clock (tests).
func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

// WithIDs overrides the draft ID source (tests).
func WithIDs(ids func() (string, error)) Option { return func(s *Service) { s.ids = ids } }

// Service is the Policy Studio API.
type Service struct {
	db       *sql.DB
	now      func() time.Time
	logger   *slog.Logger
	ids      func() (string, error)
	pack     func(context.Context) bool
	changes  ChangeRequests
	verifier *policyversion.Verifier
	sandbox  Sandbox
	// verdictRing verifies recorded decisions (runreplay.go); nil: none.
	verdictRing *decisionlog.VerdictKeyring
	// draftModel drafts a policy from a document (document.go); nil: the template matcher.
	draftModel DraftModel
	// runs bounds the test runs evaluated at once in this process.
	runs   chan struct{}
	audit  audit.AuditWriter
	outbox events.OutboxWriter
}

// NewService serves the API over db (the tenant-bound application role).
func NewService(db *sql.DB, opts ...Option) *Service {
	s := &Service{db: db, now: time.Now, logger: slog.Default(), ids: types.NewUUIDv7, runs: make(chan struct{}, MaxConcurrentTestRuns)}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) enabled(ctx context.Context) bool {
	return s != nil && s.pack != nil && s.pack(ctx)
}

func (s *Service) clock() time.Time { return s.now().UTC().Truncate(time.Microsecond) }

// authorize refuses before any database access: pack (404), identity (401), RBAC (403) and,
// for a write, a human principal (403) and the Idempotency-Key (400). A read needs
// agent.manage, audit.read or change_request.decide (the change-approver reads the drafts and
// diffs it decides); a write needs policy.draft (rbac.matrix.v2).
func (s *Service) authorize(ctx context.Context, write bool) (tenancy.Scope, Actor, error) {
	if !s.enabled(ctx) {
		return tenancy.Scope{}, Actor{}, ErrNotFound
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	actor, ok := actorFrom(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	if !write {
		if !rbac.Allowed(actor.Role, manageCapability) && !rbac.Allowed(actor.Role, readCapability) && !rbac.Allowed(actor.Role, decideCapability) {
			return tenancy.Scope{}, Actor{}, ErrForbidden
		}
		return scope, actor, nil
	}
	if !rbac.Allowed(actor.Role, draftAction) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	if actor.PrincipalType != platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER {
		return tenancy.Scope{}, Actor{}, reasonErr(ErrForbidden, ReasonHumanOnly)
	}
	if !safeKey.MatchString(actor.IdempotencyKey) || keyLeak.MatchString(actor.IdempotencyKey) || strings.HasPrefix(actor.IdempotencyKey, "sod-") {
		return tenancy.Scope{}, Actor{}, ErrInvalid
	}
	return scope, actor, nil
}

// authorizeMaker is authorize for a write that files a change request: the caller must also
// be a maker of policy_change in the maker-checker matrix (admin or operator), and both the
// maker-checker module and the signing key must be configured.
func (s *Service) authorizeMaker(ctx context.Context) (tenancy.Scope, Actor, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return tenancy.Scope{}, Actor{}, err
	}
	if sod.CheckMaker(sod.KindPolicyChange, sod.Party{PrincipalID: actor.PrincipalID, Role: actor.Role}) != nil {
		return tenancy.Scope{}, Actor{}, reasonErr(ErrForbidden, ReasonConflictingRoles)
	}
	if s.changes == nil {
		return tenancy.Scope{}, Actor{}, reasonErr(ErrUnavailable, ReasonChangesUnavailable)
	}
	if s.verifier == nil {
		return tenancy.Scope{}, Actor{}, reasonErr(ErrUnavailable, ReasonSigningUnavailable)
	}
	return scope, actor, nil
}

// requestHash binds an Idempotency-Key to one request by one authenticated principal.
func requestHash(op, principal string, body any) string {
	raw, _ := json.Marshal(map[string]any{"domain": "ent-harness/policy-studio/request/v1", "op": op, "principal": strings.ToLower(principal), "body": body})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func digestOf(v string) string {
	sum := sha256.Sum256([]byte("ent-harness/policy-studio/subject/v1:" + v))
	return hex.EncodeToString(sum[:])
}

// replay reports whether key already committed exactly this request (then subject is the
// draft it was for); the same key for anything else is 409.
func replay(ctx context.Context, tx *sql.Tx, key, eventType, hash string) (string, bool, error) {
	ev, found, err := eventForKey(ctx, tx, key)
	if err != nil {
		return "", false, ErrUnavailable
	}
	if !found {
		return "", false, nil
	}
	if ev.Type != eventType || ev.Hash != hash {
		return "", false, reasonErr(ErrConflict, ReasonKeyReuse)
	}
	return ev.Subject, true, nil
}

// ---- templates -----------------------------------------------------------------------------

func templateView(t policytemplates.Template) TemplateView {
	libraries := map[string]string{}
	maps.Copy(libraries, t.Libraries)
	return TemplateView{ID: t.ID, Title: t.Title, Description: t.Description, Version: t.Version, Digest: t.Digest, Entrypoint: t.Entrypoint,
		DataKey: policytemplates.DataKey, Source: t.Source, Tests: t.Tests, Schema: t.Schema, DefaultOverlay: t.DefaultOverlay, ListKeys: t.ListKeys,
		Libraries: libraries}
}

// Templates lists the shipped templates with source, tests, schema and digest.
func (s *Service) Templates(ctx context.Context) ([]TemplateView, error) {
	if _, _, err := s.authorize(ctx, false); err != nil {
		return nil, err
	}
	all, err := policytemplates.All()
	if err != nil {
		return nil, ErrUnavailable
	}
	out := make([]TemplateView, 0, len(all))
	for _, t := range all {
		out = append(out, templateView(t))
	}
	return out, nil
}

// Template returns one shipped template.
func (s *Service) Template(ctx context.Context, id string) (TemplateView, error) {
	if _, _, err := s.authorize(ctx, false); err != nil {
		return TemplateView{}, err
	}
	t, err := policytemplates.Get(id)
	if errors.Is(err, policytemplates.ErrUnknown) {
		return TemplateView{}, ErrNotFound
	}
	if err != nil {
		return TemplateView{}, ErrUnavailable
	}
	return templateView(t), nil
}

// ---- drafts --------------------------------------------------------------------------------

// overlayErr turns a template's refusal of an overlay into the route's error.
func overlayErr(kind error, violations []string, err error) error {
	switch {
	case errors.Is(err, policytemplates.ErrUnknown):
		return reasonErr(kind, ReasonUnknownTemplate)
	case errors.Is(err, policytemplates.ErrOverlay):
		return reasonErr(kind, ReasonOverlayInvalid, violations...)
	default:
		return ErrUnavailable
	}
}

// CreateDraft starts a draft from a template's default overlay, from the tenant's current
// version or from one of its earlier versions (201). A version is copied only when it is usable
// (verified): otherwise 412 current_version_unverified, or source_version_unverified for a
// version the caller named. A draft from a template needs no version.
func (s *Service) CreateDraft(ctx context.Context, in CreateInput) (Draft, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return Draft{}, err
	}
	switch in.Source {
	case FromTemplate:
		if in.Version != 0 || !policyversion.ValidTemplateID(in.TemplateID) {
			return Draft{}, ErrInvalid
		}
		if _, err = policytemplates.Get(in.TemplateID); err != nil {
			return Draft{}, overlayErr(ErrInvalid, nil, err)
		}
	case FromCurrent:
		if in.Version != 0 || in.TemplateID != "" {
			return Draft{}, ErrInvalid
		}
	case FromVersion:
		if in.Version < 1 || in.Version > policyversion.MaxVersion || in.TemplateID != "" {
			return Draft{}, ErrInvalid
		}
	default:
		return Draft{}, ErrInvalid
	}
	hash := requestHash("create", actor.PrincipalID, in)
	key := keyNamespace + actor.IdempotencyKey
	var out Draft
	err = inTx(ctx, s.db, true, func(tx *sql.Tx) error {
		if err := lock(ctx, tx, scope.TenantID+":policy:key:"+key); err != nil {
			return err
		}
		if subject, done, err := replay(ctx, tx, key, EventDraftCreated, hash); err != nil || done {
			if err != nil {
				return err
			}
			row, err := draftByID(ctx, tx, subject, false)
			if err != nil {
				return err
			}
			out, err = row.view()
			return err
		}
		latest, hasLatest, err := latestVersion(ctx, tx)
		if err != nil {
			return err
		}
		row := draftRow{BaseVersion: latest.Version, CreatedBy: actor.PrincipalID, UpdatedBy: actor.PrincipalID}
		var source content
		switch in.Source {
		case FromTemplate:
			tpl, terr := policytemplates.Get(in.TemplateID)
			if terr != nil {
				return overlayErr(ErrInvalid, nil, terr)
			}
			source, err = derive(tpl.ID, tpl.DefaultOverlay)
		case FromCurrent:
			if !hasLatest {
				return reasonErr(ErrPrecondition, ReasonNoVersion)
			}
			// Nothing is copied from a row that does not verify.
			if !usable(s.verifier, latest) {
				return reasonErr(ErrPrecondition, ReasonCurrentUnverified)
			}
			source, err = derive(latest.TemplateID, latest.Overlay)
		case FromVersion:
			earlier, verr := versionByNumber(ctx, tx, in.Version)
			if verr != nil {
				return verr
			}
			if !usable(s.verifier, earlier) {
				return reasonErr(ErrPrecondition, ReasonSourceUnverified)
			}
			source, err = derive(earlier.TemplateID, earlier.Overlay)
		}
		if err != nil {
			// A stored version the catalogue's template no longer accepts cannot be edited as is.
			return overlayErr(ErrPrecondition, nil, err)
		}
		if err = s.newDraft(ctx, tx, scope, &row, source, []byte("[]"), s.clock()); err != nil {
			return err
		}
		if err = s.emit(ctx, tx, scope, actor, row.CreatedAt, ActionDraftCreate, resourceDraft, "success", row.ID, EventDraftCreated, key,
			draftData(row, hash)); err != nil {
			return err
		}
		out, err = row.view()
		return err
	})
	return out, err
}

// newDraft fills and inserts a draft in state 'draft' (the tenant's open drafts are bounded).
// now is the request's one instant: the draft's created_at and updated_at, so a later write of the
// same request can never carry an earlier updated_at (policy_drafts_times).
func (s *Service) newDraft(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, row *draftRow, source content, cases []byte, now time.Time) error {
	open, err := openDrafts(ctx, tx)
	if err != nil {
		return err
	}
	if open >= MaxOpenDrafts {
		return reasonErr(ErrPrecondition, ReasonTooManyDrafts)
	}
	id, err := s.ids()
	if err != nil || !validUUID(id) {
		return ErrUnavailable
	}
	row.ID, row.TemplateID, row.TemplateDigest = id, source.Template.ID, source.Template.Digest
	row.Overlay, row.OverlayDigest, row.ContentDigest = source.Overlay, source.OverlayDigest, source.ContentDigest
	row.Cases, row.CasesDigest = cases, policyversion.SourceDigest(cases)
	row.State, row.Revision, row.CreatedAt, row.UpdatedAt = StateDraft, 1, now, now
	return insertDraft(ctx, tx, scope.TenantID, *row)
}

// Draft reads one draft; another tenant's is the same 404 as a missing one.
func (s *Service) Draft(ctx context.Context, id string) (Draft, error) {
	if _, _, err := s.authorize(ctx, false); err != nil {
		return Draft{}, err
	}
	var out Draft
	err := inTx(ctx, s.db, false, func(tx *sql.Tx) error {
		row, err := draftByID(ctx, tx, id, false)
		if err != nil {
			return err
		}
		out, err = row.view()
		return err
	})
	return out, err
}

// Drafts lists the tenant's drafts, most recently changed first (optionally one state).
func (s *Service) Drafts(ctx context.Context, state string) ([]Draft, error) {
	if _, _, err := s.authorize(ctx, false); err != nil {
		return nil, err
	}
	if !slices.Contains([]string{"", StateDraft, StateProposed, StatePublished}, state) {
		return nil, ErrInvalid
	}
	out := []Draft{}
	err := inTx(ctx, s.db, false, func(tx *sql.Tx) error {
		rows, err := listDrafts(ctx, tx, state)
		if err != nil {
			return err
		}
		for _, row := range rows {
			view, err := row.view()
			if err != nil {
				return err
			}
			if view.TestRun != nil && view.TestRun.Replay != nil {
				// A list keeps a replay's totals; the draft itself carries its decisions.
				view.TestRun.Replay.Decisions = nil
			}
			out = append(out, view)
		}
		return nil
	})
	return out, err
}

// UpdateDraft replaces a draft's overlay and test cases (200). The overlay must satisfy the
// template's schema; the draft must be in state 'draft' (412) at the revision the caller read
// (409). The stored test run is kept: it names the digests it ran against, so it simply stops
// being current.
func (s *Service) UpdateDraft(ctx context.Context, id string, in UpdateInput) (Draft, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return Draft{}, err
	}
	if !validUUID(id) {
		return Draft{}, ErrNotFound
	}
	if in.Revision < 1 || len(in.Overlay) == 0 {
		return Draft{}, ErrInvalid
	}
	cases, casesJSON, casesDigest, err := normalizeCases(s.sandbox, in.TestCases)
	if err != nil {
		return Draft{}, err
	}
	hash := requestHash("update", actor.PrincipalID, map[string]any{"id": id, "revision": in.Revision, "overlay": policyversion.SourceDigest(in.Overlay), "cases": casesDigest})
	key := keyNamespace + actor.IdempotencyKey
	var out Draft
	err = inTx(ctx, s.db, true, func(tx *sql.Tx) error {
		if err := lock(ctx, tx, scope.TenantID+":policy:key:"+key); err != nil {
			return err
		}
		_, done, err := replay(ctx, tx, key, EventDraftUpdated, hash)
		if err != nil {
			return err
		}
		row, err := draftByID(ctx, tx, id, !done)
		if err != nil {
			return err
		}
		if done {
			out, err = row.view()
			return err
		}
		if row.State != StateDraft {
			return reasonErr(ErrPrecondition, ReasonNotEditable)
		}
		if row.Revision != in.Revision {
			return reasonErr(ErrConflict, ReasonRevisionConflict)
		}
		tpl, terr := policytemplates.Get(row.TemplateID)
		if terr != nil {
			return overlayErr(ErrPrecondition, nil, terr)
		}
		canonical, violations, verr := tpl.Validate(in.Overlay)
		if verr != nil {
			return overlayErr(ErrInvalid, violations, verr)
		}
		source, err := derive(tpl.ID, canonical)
		if err != nil {
			return ErrUnavailable
		}
		if source.OverlayDigest != row.OverlayDigest {
			// Edited content is no longer an earlier version's content.
			row.SourceVersion = 0
		}
		now := s.clock()
		row.TemplateDigest, row.Overlay, row.OverlayDigest, row.ContentDigest = tpl.Digest, source.Overlay, source.OverlayDigest, source.ContentDigest
		row.Cases, row.CasesDigest = casesJSON, casesDigest
		if err = updateContent(ctx, tx, row, actor.PrincipalID, now); err != nil {
			return err
		}
		row.Revision, row.UpdatedBy, row.UpdatedAt = row.Revision+1, actor.PrincipalID, now
		data := draftData(row, hash)
		data["cases"] = strconv.Itoa(len(cases))
		if err = s.emit(ctx, tx, scope, actor, now, ActionDraftUpdate, resourceDraft, "success", row.ID, EventDraftUpdated, key, data); err != nil {
			return err
		}
		out, err = row.view()
		return err
	})
	return out, err
}

// DeleteDraft removes a draft that is in state 'draft' (204). A proposed or published draft
// is retained (412).
func (s *Service) DeleteDraft(ctx context.Context, id string) error {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return err
	}
	if !validUUID(id) {
		return ErrNotFound
	}
	hash := requestHash("delete", actor.PrincipalID, id)
	key := keyNamespace + actor.IdempotencyKey
	return inTx(ctx, s.db, true, func(tx *sql.Tx) error {
		if err := lock(ctx, tx, scope.TenantID+":policy:key:"+key); err != nil {
			return err
		}
		if _, done, err := replay(ctx, tx, key, EventDraftDeleted, hash); err != nil || done {
			return err
		}
		row, err := draftByID(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if row.State != StateDraft {
			return reasonErr(ErrPrecondition, ReasonNotEditable)
		}
		if err = deleteDraft(ctx, tx, id, row.Revision); err != nil {
			return err
		}
		return s.emit(ctx, tx, scope, actor, s.clock(), ActionDraftDelete, resourceDraft, "success", row.ID, EventDraftDeleted, key, draftData(row, hash))
	})
}

// acquireRun takes one of the process's test-run slots, or reports that all are busy (503).
func (s *Service) acquireRun() (func(), error) {
	select {
	case s.runs <- struct{}{}:
		return func() { <-s.runs }, nil
	default:
		return nil, reasonErr(ErrUnavailable, ReasonTestBusy)
	}
}

// TestDraft runs the template's own Rego tests over the draft's overlay and the tenant's
// cases, in the sandbox and in memory, and stores the result on the draft with the digests it
// ran against (200, whether the run passed or not). Nothing is evaluated inside a database
// transaction; a draft that changed while its tests ran is 409.
func (s *Service) TestDraft(ctx context.Context, id string) (Draft, error) {
	return s.testDraft(ctx, id, "")
}

// testDraft is TestDraft; with runID it also replays the decisions of that recorded run against
// the draft (runreplay.go) and stores both as one test run with source "run".
func (s *Service) testDraft(ctx context.Context, id, runID string) (Draft, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return Draft{}, err
	}
	if !validUUID(id) {
		return Draft{}, ErrNotFound
	}
	hash := requestHash("test", actor.PrincipalID, id)
	if runID != "" {
		hash = requestHash("testrun", actor.PrincipalID, map[string]string{"draft_id": id, "source": SourceRun, "run_id": runID})
	}
	key := keyNamespace + actor.IdempotencyKey
	var (
		row       draftRow
		done      bool
		replayed  Draft
		decisions []recordedDecision
	)
	err = inTx(ctx, s.db, false, func(tx *sql.Tx) error {
		var err error
		if _, done, err = replay(ctx, tx, key, EventDraftTested, hash); err != nil {
			return err
		}
		if row, err = draftByID(ctx, tx, id, false); err != nil {
			return err
		}
		if done {
			replayed, err = row.view()
			return err
		}
		if runID != "" {
			decisions, err = runDecisions(ctx, tx, scope.TenantID, runID)
		}
		return err
	})
	if err != nil || done {
		return replayed, err
	}
	if row.State != StateDraft {
		return Draft{}, reasonErr(ErrPrecondition, ReasonNotEditable)
	}
	source, err := derive(row.TemplateID, row.Overlay)
	if err != nil {
		return Draft{}, overlayErr(ErrPrecondition, nil, err)
	}
	var stored []Case
	if err = json.Unmarshal(row.Cases, &stored); err != nil {
		return Draft{}, ErrUnavailable
	}
	if s.sandbox == nil {
		return Draft{}, reasonErr(ErrUnavailable, ReasonNoSandbox)
	}
	cases, _, casesDigest, err := normalizeCases(s.sandbox, stored)
	if err != nil {
		return Draft{}, ErrUnavailable
	}
	release, err := s.acquireRun()
	if err != nil {
		return Draft{}, err
	}
	run, err := runTests(ctx, s.sandbox, source.Template, source.Overlay, source.ContentDigest, cases)
	if err == nil && runID != "" {
		run.Source, run.RunID = SourceRun, runID
		run.Replay, err = s.replayRun(ctx, source, decisions)
	}
	release()
	if err != nil {
		return Draft{}, ErrUnavailable
	}
	run.CasesDigest = casesDigest
	raw, err := json.Marshal(run)
	if err != nil {
		return Draft{}, ErrUnavailable
	}
	var out Draft
	err = inTx(ctx, s.db, true, func(tx *sql.Tx) error {
		if err := lock(ctx, tx, scope.TenantID+":policy:key:"+key); err != nil {
			return err
		}
		if _, done, err := replay(ctx, tx, key, EventDraftTested, hash); err != nil || done {
			if err != nil {
				return err
			}
			current, err := draftByID(ctx, tx, id, false)
			if err != nil {
				return err
			}
			out, err = current.view()
			return err
		}
		current, err := draftByID(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if current.State != StateDraft {
			return reasonErr(ErrPrecondition, ReasonNotEditable)
		}
		if current.Revision != row.Revision {
			return reasonErr(ErrConflict, ReasonRevisionConflict)
		}
		now := s.clock()
		current.TemplateDigest, current.ContentDigest, current.CasesDigest = source.Template.Digest, source.ContentDigest, casesDigest
		if err = updateTestRun(ctx, tx, current, raw, run.Passed, actor.PrincipalID, now); err != nil {
			return err
		}
		current.Run, current.RunContent, current.RunCases = raw, sql.NullString{String: source.ContentDigest, Valid: true}, sql.NullString{String: casesDigest, Valid: true}
		current.RunPassed, current.RunAt = sql.NullBool{Bool: run.Passed, Valid: true}, sql.NullTime{Time: now, Valid: true}
		current.Revision, current.UpdatedBy, current.UpdatedAt = current.Revision+1, actor.PrincipalID, now
		data := draftData(current, hash)
		data["passed"], data["cases"], data["cases_failed"] = strconv.FormatBool(run.Passed), strconv.Itoa(len(run.Cases)), strconv.Itoa(run.CasesFailed)
		data["template_tests"], data["template_failed"] = strconv.Itoa(len(run.TemplateTests)), strconv.Itoa(run.TemplateFailed)
		if run.Replay != nil {
			totals := run.Replay.Totals
			data["source"], data["run_sha256"] = SourceRun, digestOf(runID)
			data["decisions"], data["decisions_same"] = strconv.Itoa(totals.Decisions), strconv.Itoa(totals.Same)
			data["decisions_different"], data["decisions_not_evaluated"] = strconv.Itoa(totals.Different), strconv.Itoa(totals.NotEvaluated)
		}
		outcome := "passed"
		if !run.Passed {
			outcome = "failed"
		}
		if err = s.emit(ctx, tx, scope, actor, now, ActionDraftTest, resourceDraft, outcome, current.ID, EventDraftTested, key, data); err != nil {
			return err
		}
		out, err = current.view()
		return err
	})
	return out, err
}

// tested checks that a draft holds a passing run of exactly its current content and cases,
// evaluated against the template code the catalogue ships now.
func tested(row draftRow, source content) error {
	switch {
	case row.Run == nil:
		return reasonErr(ErrPrecondition, ReasonTestRunMissing)
	case source.Template.Digest != row.TemplateDigest || source.ContentDigest != row.ContentDigest ||
		row.RunContent.String != row.ContentDigest || row.RunCases.String != row.CasesDigest:
		return reasonErr(ErrPrecondition, ReasonTestRunStale)
	case !row.RunPassed.Bool:
		return reasonErr(ErrPrecondition, ReasonTestRunFailed)
	}
	return nil
}

// fileChange files the maker-checker change request of a proposal and maps its refusals.
// baseVersion is the tenant's version the summary was computed against (0: none), recorded for
// the approver; the publish step refuses the request once that is no longer the current
// version (base_changed).
func (s *Service) fileChange(ctx context.Context, row draftRow, action string, baseVersion int, summary string) (string, error) {
	kind := sod.KindPolicyChange
	payload := map[string]any{"target": sod.TargetPolicyOverlay, "action": action, "template_id": row.TemplateID,
		"template_digest": trimDigest(row.TemplateDigest), "draft_id": row.ID, "content_digest": trimDigest(row.ContentDigest),
		"base_version": baseVersion, "source_version": row.SourceVersion, "summary": summary}
	change, err := s.changes.Create(ctx, sod.CreateInput{Kind: &kind, Payload: &payload})
	switch {
	case err == nil:
		return change.ID, nil
	case errors.Is(err, sod.ErrNotFound):
		// The maker-checker pack is off for this tenant.
		return "", reasonErr(ErrUnavailable, ReasonChangesUnavailable)
	case errors.Is(err, sod.ErrForbidden):
		return "", reasonErr(ErrForbidden, ReasonConflictingRoles)
	case errors.Is(err, sod.ErrConflict):
		return "", reasonErr(ErrConflict, ReasonKeyReuse)
	case errors.Is(err, sod.ErrUnauthenticated):
		return "", ErrUnauthenticated
	default:
		return "", ErrUnavailable
	}
}

// ProposeDraft files the change request that will publish the draft (200): kind policy_change,
// target policy_overlay, naming the template, the draft and its content digest, with a
// generated summary of the difference from the current version. The draft must hold a passing
// test run of exactly its content (412 test_run_missing, test_run_stale or test_run_failed)
// and must differ from the current version (412 no_change). The caller is the maker: an admin
// or an operator. An auditor, never the maker, approves it on the change-request routes.
//
// The comparison is with what the current row stores now (compare). When that row is not
// usable, no content is "no change" and the summary opens with SummaryCurrentUnverified, so
// the approver is told that the difference shown is not from what was published.
//
// The studio's transaction holds only the draft's row lock while the maker-checker module
// commits its own: its audit row is written after that call returns, so the two never wait on
// each other. If this transaction fails after the change request was filed, the request names
// a draft that is not marked proposed and can never publish it; a retry with the same
// Idempotency-Key finds the same request and finishes.
func (s *Service) ProposeDraft(ctx context.Context, id string) (Draft, error) {
	scope, actor, err := s.authorizeMaker(ctx)
	if err != nil {
		return Draft{}, err
	}
	if !validUUID(id) {
		return Draft{}, ErrNotFound
	}
	hash := requestHash("propose", actor.PrincipalID, id)
	key := keyNamespace + actor.IdempotencyKey
	var out Draft
	filed := false
	err = inTx(ctx, s.db, true, func(tx *sql.Tx) error {
		if err := lock(ctx, tx, scope.TenantID+":policy:key:"+key); err != nil {
			return err
		}
		_, done, err := replay(ctx, tx, key, EventDraftProposed, hash)
		if err != nil {
			return err
		}
		row, err := draftByID(ctx, tx, id, !done)
		if err != nil {
			return err
		}
		if done {
			out, err = row.view()
			return err
		}
		if row.State != StateDraft {
			return reasonErr(ErrPrecondition, ReasonNotEditable)
		}
		source, err := derive(row.TemplateID, row.Overlay)
		if err != nil {
			return overlayErr(ErrPrecondition, nil, err)
		}
		if err = tested(row, source); err != nil {
			return err
		}
		latest, hasLatest, err := latestVersion(ctx, tx)
		if err != nil {
			return err
		}
		base, err := s.compare(latest, hasLatest, source.Template.ID, source.Template.Digest, source.Overlay, source.Template.ListKeys)
		if err != nil {
			return err
		}
		if base.identical {
			return reasonErr(ErrPrecondition, ReasonNoChange)
		}
		action := sod.OverlayPublish
		if row.SourceVersion > 0 {
			// A rollback draft that was reopened: the change request will say it republishes
			// that version, which must still be usable.
			action = sod.OverlayRollback
			earlier, verr := versionByNumber(ctx, tx, row.SourceVersion)
			if verr != nil && !errors.Is(verr, ErrNotFound) {
				return verr
			}
			if verr != nil || !usable(s.verifier, earlier) {
				return reasonErr(ErrPrecondition, ReasonSourceUnverified)
			}
		}
		changeID, err := s.fileChange(ctx, row, action, latest.Version, base.summary)
		if err != nil {
			return err
		}
		filed = true
		now := s.clock()
		if err = markProposed(ctx, tx, row.ID, changeID, actor.PrincipalID, row.Revision, now); err != nil {
			return err
		}
		row.State, row.ChangeRequestID, row.PublishFailure = StateProposed, sql.NullString{String: changeID, Valid: true}, sql.NullString{}
		row.Revision, row.UpdatedBy, row.UpdatedAt = row.Revision+1, actor.PrincipalID, now
		data := draftData(row, hash)
		data["action"] = action
		if err = s.emit(ctx, tx, scope, actor, now, ActionDraftPropose, resourceDraft, "success", row.ID, EventDraftProposed, key, data); err != nil {
			return err
		}
		out, err = row.view()
		return err
	})
	if filed && err != nil {
		s.logger.ErrorContext(ctx, "policystudio.write_failed_after_change_request_filed", "route", "propose", "request_id", actor.RequestID)
	}
	return out, err
}

// comparison is how some content differs from the tenant's current version (or from the
// platform default when it has none). It is the one source of both the "no change" decision of
// a proposal and the diff a person is shown, so the two cannot disagree.
type comparison struct {
	// status is the control plane's check of the current row; empty when the tenant has none.
	status          string
	sections        []DiffSection
	templateChanged bool
	// identical: the current version is usable and holds exactly this content.
	identical bool
	// summary is what a change request for this content carries.
	summary string
}

// compare compares content (a template id and digest, a canonical overlay) with the latest
// version row. Everything comes from what the row stores now, recomputed: the overlay is
// compared, never a digest column. When the row is not usable the content is never identical to
// it and the summary opens with SummaryCurrentUnverified, followed by the difference from the
// stored overlay when there is one to compute.
func (s *Service) compare(latest versionRow, hasLatest bool, templateID, templateDigest string, overlay []byte, listKeys map[string][]string) (comparison, error) {
	if !hasLatest {
		sections, err := diffOverlays([]byte(emptyOverlay), overlay, listKeys)
		if err != nil {
			return comparison{}, ErrUnavailable
		}
		return comparison{sections: sections, summary: summarize(foldUnknown(sections, schemaProperties(templateID)), false)}, nil
	}
	c := comparison{status: signatureStatus(s.verifier, latest), templateChanged: latest.TemplateID != templateID || latest.TemplateDigest != templateDigest}
	from, err := policyversion.CanonicalJSON(latest.Overlay)
	if err == nil {
		c.sections, err = diffOverlays(from, overlay, listKeys)
	}
	if c.status == SignatureVerified {
		if err != nil {
			return comparison{}, ErrUnavailable
		}
		c.identical = len(c.sections) == 0 && !c.templateChanged
		c.summary = summarize(foldUnknown(c.sections, schemaProperties(templateID)), c.templateChanged)
		return c, nil
	}
	if err != nil {
		// An altered overlay need not be comparable at all; that must not stand in the way of
		// the change that repairs the tenant.
		c.sections, c.summary = []DiffSection{}, SummaryCurrentUnverified+summaryNoStoredDiff
		return c, nil
	}
	lead := SummaryCurrentUnverified + summaryStoredDiff
	c.summary = lead + summarizeWithin(foldUnknown(c.sections, schemaProperties(templateID)), c.templateChanged, maxSummary-len(lead))
	return c, nil
}

// Change-request outcomes a reopened draft records as its publish_failure.
const (
	ClosedRejected = "change_rejected"
	ClosedExpired  = "change_expired"
	ClosedFailed   = "execution_failed"
	// ClosedStranded: the request was approved but is still waiting to execute StrandedAfter
	// after the decision.
	ClosedStranded = "execution_stranded"
)

// StrandedAfter is how long after its approval a change request may stay approved and waiting
// before its draft may be reopened. A healthy execute step ends within the workflow's
// two-minute local-activity budget, retries included; a request still waiting long after that
// was stranded (its execute step and the record of its failure both failed). Reopening it is
// safe: the draft leaves the proposed state and no longer names the request, so the request
// can never publish it (the publisher refuses a draft that is not proposed under it).
const StrandedAfter = 15 * time.Minute

// ReopenDraft returns a proposed draft to editing once its change request can no longer
// publish it: the request was rejected, expired, was approved and failed to execute, or was
// approved and is still waiting StrandedAfter after the decision (200). While the request is
// pending, or approved and not yet executed within StrandedAfter, it is 412
// change_request_pending.
func (s *Service) ReopenDraft(ctx context.Context, id string) (Draft, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return Draft{}, err
	}
	if s.changes == nil {
		return Draft{}, reasonErr(ErrUnavailable, ReasonChangesUnavailable)
	}
	if !validUUID(id) {
		return Draft{}, ErrNotFound
	}
	hash := requestHash("reopen", actor.PrincipalID, id)
	key := keyNamespace + actor.IdempotencyKey
	var out Draft
	err = inTx(ctx, s.db, true, func(tx *sql.Tx) error {
		if err := lock(ctx, tx, scope.TenantID+":policy:key:"+key); err != nil {
			return err
		}
		_, done, err := replay(ctx, tx, key, EventDraftReopened, hash)
		if err != nil {
			return err
		}
		row, err := draftByID(ctx, tx, id, !done)
		if err != nil {
			return err
		}
		if done {
			out, err = row.view()
			return err
		}
		if row.State != StateProposed {
			return reasonErr(ErrPrecondition, ReasonNotProposed)
		}
		change, err := s.changes.Get(ctx, row.ChangeRequestID.String)
		if err != nil {
			return reasonErr(ErrUnavailable, ReasonChangesUnavailable)
		}
		var closed string
		now := s.clock()
		switch {
		case change.State == sod.StateRejected:
			closed = ClosedRejected
		case change.State == sod.StateExpired:
			closed = ClosedExpired
		case change.State == sod.StateApproved && change.ExecutionState == sod.ExecFailed:
			closed = ClosedFailed
		case change.State == sod.StateApproved && change.ExecutionState == sod.ExecWaiting && change.DecidedAt != nil &&
			!now.Before(change.DecidedAt.Add(StrandedAfter)):
			closed = ClosedStranded
		default:
			return reasonErr(ErrPrecondition, ReasonChangePending)
		}
		if err = reopenDraft(ctx, tx, row.ID, closed, actor.PrincipalID, now); err != nil {
			return err
		}
		row.State, row.ChangeRequestID, row.PublishFailure = StateDraft, sql.NullString{}, sql.NullString{String: closed, Valid: true}
		row.Revision, row.UpdatedBy, row.UpdatedAt = row.Revision+1, actor.PrincipalID, now
		data := draftData(row, hash)
		data["closed"] = closed
		if err = s.emit(ctx, tx, scope, actor, now, ActionDraftReopen, resourceDraft, "success", row.ID, EventDraftReopened, key, data); err != nil {
			return err
		}
		out, err = row.view()
		return err
	})
	return out, err
}

// ---- versions ------------------------------------------------------------------------------

// Versions lists the tenant's published versions, newest first, without their overlays.
func (s *Service) Versions(ctx context.Context) ([]Version, error) {
	if _, _, err := s.authorize(ctx, false); err != nil {
		return nil, err
	}
	out := []Version{}
	err := inTx(ctx, s.db, false, func(tx *sql.Tx) error {
		rows, err := listVersions(ctx, tx)
		if err != nil {
			return err
		}
		current := 0
		if len(rows) > 0 {
			current = rows[0].Version
		}
		for _, row := range rows {
			view, err := row.view(false, current)
			if err != nil {
				return err
			}
			out = append(out, view)
		}
		return nil
	})
	return out, err
}

func (s *Service) versionView(row versionRow, current int) (Version, error) {
	view, err := row.view(true, current)
	if err != nil {
		return Version{}, err
	}
	view.SignatureStatus = signatureStatus(s.verifier, row)
	return view, nil
}

// Version reads one published version with its overlay and the control plane's own check of
// its signature.
func (s *Service) Version(ctx context.Context, n int) (Version, error) {
	if _, _, err := s.authorize(ctx, false); err != nil {
		return Version{}, err
	}
	var out Version
	err := inTx(ctx, s.db, false, func(tx *sql.Tx) error {
		row, err := versionByNumber(ctx, tx, n)
		if err != nil {
			return err
		}
		latest, _, err := latestVersion(ctx, tx)
		if err != nil {
			return err
		}
		out, err = s.versionView(row, latest.Version)
		return err
	})
	return out, err
}

// CurrentVersion is the policy in force for the tenant: its highest version, or the platform
// default when it has published none (200 either way).
func (s *Service) CurrentVersion(ctx context.Context) (Current, error) {
	if _, _, err := s.authorize(ctx, false); err != nil {
		return Current{}, err
	}
	out := Current{Source: SourcePlatformDefault}
	err := inTx(ctx, s.db, false, func(tx *sql.Tx) error {
		latest, ok, err := latestVersion(ctx, tx)
		if err != nil || !ok {
			return err
		}
		view, err := s.versionView(latest, latest.Version)
		if err != nil {
			return err
		}
		out = Current{Source: SourceTenant, Version: &view}
		return nil
	})
	return out, err
}

// side is one side of a diff: a version row with the control plane's check of it, or the
// platform default for number 0.
func (s *Service) side(ctx context.Context, tx *sql.Tx, n int) (DiffSide, []byte, error) {
	if n == 0 {
		return DiffSide{}, []byte(emptyOverlay), nil
	}
	row, err := versionByNumber(ctx, tx, n)
	if err != nil {
		return DiffSide{}, nil, err
	}
	overlay, err := policyversion.CanonicalJSON(row.Overlay)
	if err != nil {
		return DiffSide{}, nil, ErrUnavailable
	}
	return versionSide(row, signatureStatus(s.verifier, row)), overlay, nil
}

func versionSide(row versionRow, status string) DiffSide {
	return DiffSide{Version: row.Version, TemplateID: row.TemplateID, TemplateDigest: row.TemplateDigest, ContentDigest: row.ContentDigest, SignatureStatus: status}
}

// listKeysOf are the key fields of a template; a template the catalogue no longer ships has
// none, and its lists are then compared as whole values.
func listKeysOf(templateID string) map[string][]string {
	tpl, err := policytemplates.Get(templateID)
	if err != nil {
		return nil
	}
	return tpl.ListKeys
}

func buildDiff(from, to DiffSide, fromOverlay, toOverlay []byte) (Diff, error) {
	sections, err := diffOverlays(fromOverlay, toOverlay, listKeysOf(to.TemplateID))
	if err != nil {
		return Diff{}, ErrUnavailable
	}
	// The platform default (version 0, no draft) has no template of its own.
	fromDefault := from.Version == 0 && from.DraftID == nil
	changed := !fromDefault && (from.TemplateID != to.TemplateID || from.TemplateDigest != to.TemplateDigest)
	return Diff{From: from, To: to, Identical: len(sections) == 0 && !changed && !fromDefault, TemplateChanged: changed, Sections: sections,
		Summary: summarize(foldUnknown(sections, schemaProperties(to.TemplateID)), changed)}, nil
}

// DiffVersions is the structured difference of the overlays of versions a and b (from a to
// b), as the two rows are stored now. 0 for a is the platform default: an empty overlay. Each
// version side carries signature_status: a side that is not verified is not known to be what
// was published, and identical then only says that the two stored overlays are equal.
func (s *Service) DiffVersions(ctx context.Context, a, b int) (Diff, error) {
	if _, _, err := s.authorize(ctx, false); err != nil {
		return Diff{}, err
	}
	if a < 0 || b < 1 {
		return Diff{}, ErrNotFound
	}
	var out Diff
	err := inTx(ctx, s.db, false, func(tx *sql.Tx) error {
		from, fromOverlay, err := s.side(ctx, tx, a)
		if err != nil {
			return err
		}
		to, toOverlay, err := s.side(ctx, tx, b)
		if err != nil {
			return err
		}
		out, err = buildDiff(from, to, fromOverlay, toOverlay)
		return err
	})
	return out, err
}

// DiffDraft is the structured difference from the tenant's current version (or the platform
// default) to a draft: what approving its change request would change. It is computed exactly
// as a proposal computes it (compare): identical here is 412 no_change there, and the summary
// is the one the change request would carry. Against a current version that is not verified
// (from.signature_status) the draft is never identical and the summary says so.
func (s *Service) DiffDraft(ctx context.Context, id string) (Diff, error) {
	if _, _, err := s.authorize(ctx, false); err != nil {
		return Diff{}, err
	}
	var out Diff
	err := inTx(ctx, s.db, false, func(tx *sql.Tx) error {
		row, err := draftByID(ctx, tx, id, false)
		if err != nil {
			return err
		}
		latest, hasLatest, err := latestVersion(ctx, tx)
		if err != nil {
			return err
		}
		toOverlay, err := policyversion.CanonicalJSON(row.Overlay)
		if err != nil {
			return ErrUnavailable
		}
		base, err := s.compare(latest, hasLatest, row.TemplateID, row.TemplateDigest, toOverlay, listKeysOf(row.TemplateID))
		if err != nil {
			return err
		}
		var from DiffSide
		if hasLatest {
			from = versionSide(latest, base.status)
		}
		to := DiffSide{DraftID: &row.ID, TemplateID: row.TemplateID, TemplateDigest: row.TemplateDigest, ContentDigest: row.ContentDigest}
		out = Diff{From: from, To: to, Identical: base.identical, TemplateChanged: base.templateChanged, Sections: base.sections, Summary: base.summary}
		return nil
	})
	return out, err
}

// Rollback files the change request that republishes the content of version n as the tenant's
// next version (201, the new draft in state 'proposed'). It is the same kind of change request
// as a proposal, with action rollback and source_version n, and the same two people decide.
// The earlier overlay is validated against the template the catalogue ships now and the
// template's tests are run over it first: content that no longer validates (412
// overlay_invalid) or no longer passes (412 test_run_failed) is not proposed. Rolling back to
// the content that is already current is 412 no_change.
//
// Version n must be usable (412 source_version_unverified otherwise). The current version need
// not be: a rollback to a verified version is how a tenant whose current version fails
// verification is repaired. It is then never "no change", whatever the digest columns of the
// current row say, and the change request's summary opens with SummaryCurrentUnverified.
func (s *Service) Rollback(ctx context.Context, n int) (Draft, error) {
	scope, actor, err := s.authorizeMaker(ctx)
	if err != nil {
		return Draft{}, err
	}
	if n < 1 || n > policyversion.MaxVersion {
		return Draft{}, ErrNotFound
	}
	hash := requestHash("rollback", actor.PrincipalID, n)
	key := keyNamespace + actor.IdempotencyKey
	var (
		earlier versionRow
		done    bool
		out     Draft
	)
	err = inTx(ctx, s.db, false, func(tx *sql.Tx) error {
		subject, replayed, err := replay(ctx, tx, key, EventRollbackProposed, hash)
		if err != nil {
			return err
		}
		if replayed {
			row, err := draftByID(ctx, tx, subject, false)
			if err != nil {
				return err
			}
			done = true
			out, err = row.view()
			return err
		}
		if earlier, err = versionByNumber(ctx, tx, n); err != nil {
			return err
		}
		// Nothing is republished from a row that does not verify.
		if !usable(s.verifier, earlier) {
			return reasonErr(ErrPrecondition, ReasonSourceUnverified)
		}
		return nil
	})
	if err != nil || done {
		return out, err
	}
	source, err := derive(earlier.TemplateID, earlier.Overlay)
	if err != nil {
		return Draft{}, overlayErr(ErrPrecondition, nil, err)
	}
	if s.sandbox == nil {
		return Draft{}, reasonErr(ErrUnavailable, ReasonNoSandbox)
	}
	release, err := s.acquireRun()
	if err != nil {
		return Draft{}, err
	}
	run, err := runTests(ctx, s.sandbox, source.Template, source.Overlay, source.ContentDigest, nil)
	release()
	if err != nil {
		return Draft{}, ErrUnavailable
	}
	if !run.Passed {
		return Draft{}, reasonErr(ErrPrecondition, ReasonTestRunFailed)
	}
	cases := []byte("[]")
	run.CasesDigest = policyversion.SourceDigest(cases)
	raw, err := json.Marshal(run)
	if err != nil {
		return Draft{}, ErrUnavailable
	}
	filed := false
	err = inTx(ctx, s.db, true, func(tx *sql.Tx) error {
		if err := lock(ctx, tx, scope.TenantID+":policy:key:"+key); err != nil {
			return err
		}
		if subject, replayed, err := replay(ctx, tx, key, EventRollbackProposed, hash); err != nil || replayed {
			if err != nil {
				return err
			}
			row, err := draftByID(ctx, tx, subject, false)
			if err != nil {
				return err
			}
			out, err = row.view()
			return err
		}
		latest, hasLatest, err := latestVersion(ctx, tx)
		if err != nil {
			return err
		}
		base, err := s.compare(latest, hasLatest, source.Template.ID, source.Template.Digest, source.Overlay, source.Template.ListKeys)
		if err != nil {
			return err
		}
		if base.identical {
			return reasonErr(ErrPrecondition, ReasonNoChange)
		}
		now := s.clock()
		row := draftRow{BaseVersion: latest.Version, SourceVersion: n, CreatedBy: actor.PrincipalID, UpdatedBy: actor.PrincipalID, Run: raw,
			RunContent: sql.NullString{String: source.ContentDigest, Valid: true}, RunCases: sql.NullString{String: run.CasesDigest, Valid: true},
			RunPassed: sql.NullBool{Bool: true, Valid: true}, RunAt: sql.NullTime{Time: now, Valid: true}}
		if err = s.newDraft(ctx, tx, scope, &row, source, cases, now); err != nil {
			return err
		}
		changeID, err := s.fileChange(ctx, row, sod.OverlayRollback, latest.Version, base.summary)
		if err != nil {
			return err
		}
		filed = true
		if err = markProposed(ctx, tx, row.ID, changeID, actor.PrincipalID, row.Revision, now); err != nil {
			return err
		}
		row.State, row.ChangeRequestID, row.Revision = StateProposed, sql.NullString{String: changeID, Valid: true}, row.Revision+1
		data := draftData(row, hash)
		data["action"], data["source_version"] = sod.OverlayRollback, strconv.Itoa(n)
		if err = s.emit(ctx, tx, scope, actor, now, ActionRollback, resourceVersion, "success", row.ID, EventRollbackProposed, key, data); err != nil {
			return err
		}
		out, err = row.view()
		return err
	})
	if filed && err != nil {
		s.logger.ErrorContext(ctx, "policystudio.write_failed_after_change_request_filed", "route", "rollback", "request_id", actor.RequestID)
	}
	return out, err
}

// ---- audit and events ----------------------------------------------------------------------

// draftData is the string-only audit and event payload of a draft. It never carries a tenant,
// principal, draft or change-request identifier, nor any of the overlay.
func draftData(row draftRow, requestHash string) map[string]string {
	return map[string]string{"template_id": row.TemplateID, "template_digest": row.TemplateDigest, "content_digest": row.ContentDigest,
		"cases_digest": row.CasesDigest, "state": row.State, "revision": strconv.Itoa(row.Revision), "base_version": strconv.Itoa(row.BaseVersion),
		"draft_sha256": digestOf(row.ID), "request_sha256": requestHash}
}

func principalDigest(tenantID, principalID string) string {
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + tenantID + ":" + strings.ToLower(principalID)))
	return "principal:" + hex.EncodeToString(sum[:])
}

// emit writes the redacted audit row and its CloudEvent in the caller's transaction.
func (s *Service) emit(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, action, resource, outcome, subject, eventType, key string, data map[string]string) error {
	return emit(ctx, tx, s.audit, s.outbox, scope.TenantID, principalDigest(scope.TenantID, actor.PrincipalID), actor.RequestID, actor.TraceID, actor.SpanID,
		now, action, resource, outcome, subject, eventType, key, data)
}

func emit(ctx context.Context, tx *sql.Tx, auditWriter audit.AuditWriter, outbox events.OutboxWriter, tenantID, auditActor, requestID, traceID, spanID string,
	now time.Time, action, resource, outcome, subject, eventType, key string, data map[string]string) error {
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	if _, err = auditWriter.AppendTx(ctx, tx, audit.Event{TenantID: tenantID, OccurredAt: now, Actor: auditActor, Action: action, Resource: resource,
		Outcome: outcome, RequestID: requestID, TraceID: traceID, PolicyBundle: rbac.BundleID(), Payload: payload}); err != nil {
		return ErrUnavailable
	}
	if eventType == "" {
		return nil
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return ErrUnavailable
	}
	fields := make(map[string]any, len(data))
	for k, v := range data {
		fields[k] = v
	}
	body, err := structpb.NewStruct(fields)
	if err != nil {
		return ErrUnavailable
	}
	event := &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: id, Source: eventSource, Type: eventType, Subject: subject, Time: now.Format(time.RFC3339Nano),
		Datacontenttype: "application/json", Dataschema: eventSchema, Tenantid: tenantID, Idempotencykey: key,
		Traceparent: "00-" + traceID + "-" + spanID + "-01", Data: body,
	}
	if err = outbox.AddTx(ctx, tx, event); err != nil {
		return ErrUnavailable
	}
	return nil
}
