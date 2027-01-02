// Package setup is a tenant's first-run setup state (console P0-5): the five steps of the setup checklist, whether
// setup is open, and the setup-only role-mapping save of a bootstrap admin. Rows live in setup_state (shared 0033).
//
//	GET  /v1/setup                    the state (admin: entitlement.manage)
//	POST /v1/setup/steps/{step}       mark a step done or skipped (a bootstrap admin; Idempotency-Key)
//	PUT  /v1/setup/role-mapping       the first mapping, saved alone (a bootstrap admin; Idempotency-Key)
//	POST /v1/setup/finish             close setup for good (a bootstrap admin; Idempotency-Key)
//
// A bootstrap admin is a session whose groups hold CONTROL_API_BOOTSTRAP_ADMIN_GROUP (rolemap.IsBootstrapAdmin); the
// bridge binds the flag (Actor.BootstrapAdmin). Every write holds the tenant's setup row lock, so a finish and a save
// never interleave, and writes its audit row in its own transaction. Once setup is finished every write answers 409
// setup_finished, and shared 0033 refuses a later setup role-mapping revision and any change of the finished row.
package setup

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/edition"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// The steps, in checklist order, and their statuses.
const (
	StepIdentity    = "identity"
	StepSCIM        = "scim"
	StepRoleMapping = "role_mapping"
	StepLicence     = "licence"
	StepOptional    = "optional"

	StatusPending = "pending"
	StatusDone    = "done"
	StatusSkipped = "skipped"
)

// Steps are the checklist's steps in order.
var Steps = []string{StepIdentity, StepSCIM, StepRoleMapping, StepLicence, StepOptional}

// mandatory steps must be done before finish and are never skipped. scim is mandatory only on an install with SCIM
// on: with SCIM off no SCIM user can ever exist, so the step does not apply.
func mandatory(step string, scimEnabled bool) bool {
	return step == StepIdentity || step == StepRoleMapping || (step == StepSCIM && scimEnabled)
}

const (
	// CheckerRole is the only checker of a role_mapping change (the sod floor matrix): a mapping without it could
	// never be changed again.
	CheckerRole = "change-approver"
	// MaxChangePayloadBytes is the governance change-request payload bound (governance 0016
	// sod_change_requests_payload): a document whose role_mapping change payload is larger could never be changed.
	MaxChangePayloadBytes = 16384
	// MaxBody caps a write's request body; a larger body is ErrInvalid (400).
	MaxBody = 64 << 10
)

// Reasons are the fixed details[0] of a 400, 409 or 412 refusal.
const (
	ReasonFinished       = "setup_finished"
	ReasonIncomplete     = "setup_incomplete"
	ReasonNotSkippable   = "setup_step_not_skippable"
	ReasonNotReady       = "setup_step_not_ready"
	ReasonNeedsSave      = "setup_step_needs_save"
	ReasonConflict       = "role_mapping_conflict"
	ReasonBootstrapGroup = "role_mapping_bootstrap_group"
	ReasonNoAdmin        = "role_mapping_no_admin"
	ReasonNoChecker      = "role_mapping_no_checker"
	ReasonTooLarge       = "role_mapping_too_large"
	ReasonSuperseded     = "setup_superseded"
)

// Audit actions of the three writes (resource "setup").
const (
	ActionStep        = "setup.step_marked"
	ActionRoleMapping = "setup.role_mapping_saved"
	ActionFinish      = "setup.finished"
)

var (
	ErrUnauthenticated = errors.New("setup: unauthenticated")
	ErrForbidden       = errors.New("setup: permission denied")
	ErrInvalid         = errors.New("setup: invalid request")
	ErrNotFound        = errors.New("setup: not found")
	ErrUnavailable     = errors.New("setup: unavailable")
)

// ReasonError is a refusal with a fixed reason: Status 400, 409 or 412. Steps names the missing steps of
// setup_incomplete, in checklist order.
type ReasonError struct {
	Status int
	Reason string
	Steps  []string
}

func (e *ReasonError) Error() string { return "setup: " + e.Reason }

var (
	ErrFinished       = &ReasonError{Status: http.StatusConflict, Reason: ReasonFinished}
	ErrConflict       = &ReasonError{Status: http.StatusConflict, Reason: ReasonConflict}
	ErrNotSkippable   = &ReasonError{Status: http.StatusPreconditionFailed, Reason: ReasonNotSkippable}
	ErrNotReady       = &ReasonError{Status: http.StatusPreconditionFailed, Reason: ReasonNotReady}
	ErrNeedsSave      = &ReasonError{Status: http.StatusPreconditionFailed, Reason: ReasonNeedsSave}
	ErrBootstrapGroup = &ReasonError{Status: http.StatusPreconditionFailed, Reason: ReasonBootstrapGroup}
	ErrNoAdmin        = &ReasonError{Status: http.StatusPreconditionFailed, Reason: ReasonNoAdmin}
	ErrNoChecker      = &ReasonError{Status: http.StatusPreconditionFailed, Reason: ReasonNoChecker}
	ErrTooLarge       = &ReasonError{Status: http.StatusBadRequest, Reason: ReasonTooLarge}
	ErrSuperseded     = &ReasonError{Status: http.StatusConflict, Reason: ReasonSuperseded}
)

// Step is one step's state: at and by are set when a bootstrap admin marked it (or finish recorded the licence).
type Step struct {
	Status string     `json:"status"`
	At     *time.Time `json:"at"`
	By     *string    `json:"by"`
}

// State is a tenant's setup state. A tenant without a row is Initial: open, every step pending. Superseded is read,
// never stored: the tenant has a role_mappings revision with source change_request (maker-checker is in use).
type State struct {
	Steps      map[string]Step
	FinishedAt *time.Time
	FinishedBy *string
	Superseded bool
}

// Initial is the state of a tenant without a row.
func Initial() State {
	s := State{Steps: make(map[string]Step, len(Steps))}
	for _, step := range Steps {
		s.Steps[step] = Step{Status: StatusPending}
	}
	return s
}

// Open reports whether setup is still open (never finished).
func (s State) Open() bool { return s.FinishedAt == nil }

// clone copies s so that a write never changes the state it was given.
func (s State) clone() State {
	c := s
	c.Steps = maps.Clone(s.Steps)
	if c.Steps == nil {
		c.Steps = map[string]Step{}
	}
	for _, step := range Steps {
		if _, ok := c.Steps[step]; !ok {
			c.Steps[step] = Step{Status: StatusPending}
		}
	}
	return c
}

// effective is s as the checklist shows it while open, with no write (at and by stay null until finish records them):
// a pending licence step reads done when the install's licence is valid now (P0-10: install config, never uploaded
// here); a pending scim step reads skipped when the install has SCIM off; a pending role_mapping step reads
// done once maker-checker has changed the mapping (Superseded).
func (s State) effective(licensed, scimEnabled bool) State {
	c := s.clone()
	if !c.Open() {
		return c
	}
	if licensed && c.Steps[StepLicence].Status == StatusPending {
		c.Steps[StepLicence] = Step{Status: StatusDone}
	}
	if !scimEnabled && c.Steps[StepSCIM].Status == StatusPending {
		c.Steps[StepSCIM] = Step{Status: StatusSkipped}
	}
	if c.Superseded && c.Steps[StepRoleMapping].Status == StatusPending {
		c.Steps[StepRoleMapping] = Step{Status: StatusDone}
	}
	return c
}

// View is the GET /v1/setup body. BootstrapGroupConfigured is false when the install names no bootstrap admin group:
// then nobody can write setup and it stays open.
// SCIMEnabled is false when the install has SCIM off: the scim step then does not apply.
type View struct {
	Open                     bool            `json:"open"`
	BootstrapGroupConfigured bool            `json:"bootstrap_group_configured"`
	SCIMEnabled              bool            `json:"scim_enabled"`
	Steps                    map[string]Step `json:"steps"`
	FinishedAt               *time.Time      `json:"finished_at"`
	FinishedBy               *string         `json:"finished_by"`
}

// LicenceValid reports whether the install's licence enables its features now (active or in grace); a nil state is
// the open-source edition.
func LicenceValid(s *edition.State) bool {
	status := s.Status()
	return status == edition.StatusActive || status == edition.StatusGrace
}

// ChangePayloadBytes is octet_length(payload::text) of the role_mapping change payload {"document": doc,
// "base_revision": revision} as Postgres stores it: jsonb text separates with ", " and ": ", escapes '"' and '\' with
// one more byte each and writes every other character as raw UTF-8 (ValidGroupName refuses the control characters
// jsonb writes as \uXXXX; role names are ASCII). Key order does not change the length.
func ChangePayloadBytes(doc rolemap.Document, revision int64) int {
	quoted := func(s string) int { return 2 + len(s) + strings.Count(s, `"`) + strings.Count(s, `\`) }
	n := len(`{"document": {"groups": {`)
	first := true
	for group, role := range doc.Groups {
		if !first {
			n += len(", ")
		}
		first = false
		n += quoted(group) + len(": ") + quoted(role)
	}
	n += len(`}, "precedence": [`)
	for i, role := range doc.Precedence {
		if i > 0 {
			n += len(", ")
		}
		n += quoted(role)
	}
	return n + len(`]}, "base_revision": `) + len(strconv.FormatInt(revision, 10)) + len(`}`)
}

// CheckRoleMapping is the setup save's rule, checked in this order: the document's structure
// (ErrInvalid); the bootstrap group mapped (role_mapping_bootstrap_group); no group mapped to admin
// (role_mapping_no_admin, whether or not a bootstrap group is set); no group mapped to change-approver
// (role_mapping_no_checker); a change payload naming revision over MaxChangePayloadBytes (role_mapping_too_large).
func CheckRoleMapping(doc rolemap.Document, bootstrapGroup string, revision int64) error {
	switch err := doc.Validate(bootstrapGroup); {
	case errors.Is(err, rolemap.ErrBootstrapGroupMapped):
		return ErrBootstrapGroup
	case errors.Is(err, rolemap.ErrNoAdmin):
		return ErrNoAdmin
	case err != nil:
		return ErrInvalid
	}
	admin, checker := false, false
	for _, role := range doc.Groups {
		admin = admin || role == rolemap.AdminRole
		checker = checker || role == CheckerRole
	}
	if !admin {
		return ErrNoAdmin
	}
	if !checker {
		return ErrNoChecker
	}
	if ChangePayloadBytes(doc, revision) > MaxChangePayloadBytes {
		return ErrTooLarge
	}
	return nil
}

// Config composes a Service. Licensed reports whether the install's licence is valid now (nil: open source).
// SCIMEnabled reports whether the install serves SCIM (nil: off).
type Config struct {
	Store          Store
	BootstrapGroup string
	Licensed       func() bool
	SCIMEnabled    func() bool
	Now            func() time.Time
}

// Service applies the setup rules over a Store.
type Service struct{ cfg Config }

func NewService(cfg Config) *Service { return &Service{cfg: cfg} }

func (s *Service) now() time.Time {
	if s.cfg.Now != nil {
		return s.cfg.Now().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

func (s *Service) licensed() bool { return s.cfg.Licensed != nil && s.cfg.Licensed() }

func (s *Service) scimEnabled() bool { return s.cfg.SCIMEnabled != nil && s.cfg.SCIMEnabled() }

// permitted: reading and writing setup need entitlement.manage (admin; a bootstrap admin resolves to admin).
func permitted(role string) bool { return rbac.Allowed(role, rbac.EntitlementManage) }

// authorize checks identity, then role, then (writes) the bootstrap admin flag and the Idempotency-Key, before any
// input or store.
func (s *Service) authorize(ctx context.Context, write bool) (tenancy.Scope, Actor, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	actor, ok := actorFrom(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	if !permitted(actor.Role) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	if write && !actor.BootstrapAdmin {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	if write && !validKey(actor.IdempotencyKey) {
		return tenancy.Scope{}, Actor{}, ErrInvalid
	}
	return scope, actor, nil
}

func (s *Service) view(st State) View {
	e := st.effective(s.licensed(), s.scimEnabled())
	return View{Open: e.Open(), BootstrapGroupConfigured: s.cfg.BootstrapGroup != "", SCIMEnabled: s.scimEnabled(), Steps: e.Steps,
		FinishedAt: e.FinishedAt, FinishedBy: e.FinishedBy}
}

func (s *Service) store() (Store, error) {
	if s == nil || s.cfg.Store == nil {
		return nil, ErrUnavailable
	}
	return s.cfg.Store, nil
}

// Get returns the caller's tenant's setup state.
func (s *Service) Get(ctx context.Context) (View, error) {
	scope, _, err := s.authorize(ctx, false)
	if err != nil {
		return View{}, err
	}
	store, err := s.store()
	if err != nil {
		return View{}, err
	}
	st, err := store.Get(ctx, scope.TenantID)
	if err != nil {
		return View{}, ErrUnavailable
	}
	return s.view(st), nil
}

// StepInput is the POST /v1/setup/steps/{step} body.
type StepInput struct {
	Status *string `json:"status"`
}

// MarkStep marks step done or skipped. identity and scim are never skipped; scim is done only once a SCIM user
// exists; licence is done only with a valid licence; role_mapping is done only by SaveRoleMapping. A write that
// changes nothing stores and audits nothing.
func (s *Service) MarkStep(ctx context.Context, step string, in StepInput) (View, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return View{}, err
	}
	known := false
	for _, k := range Steps {
		known = known || k == step
	}
	if !known {
		return View{}, ErrNotFound
	}
	if in.Status == nil || (*in.Status != StatusDone && *in.Status != StatusSkipped) {
		return View{}, ErrInvalid
	}
	status := *in.Status
	store, err := s.store()
	if err != nil {
		return View{}, err
	}
	var out State
	err = store.Write(ctx, scope.TenantID, func(tx Tx) error {
		st := tx.State()
		if !st.Open() { // every step write after finish is 409 (Review Focus 3)
			return ErrFinished
		}
		switch {
		case step == StepRoleMapping:
			return ErrNeedsSave
		case status == StatusSkipped && mandatory(step, s.scimEnabled()):
			return ErrNotSkippable
		case step == StepLicence && status == StatusDone && !s.licensed():
			return ErrNotReady
		case step == StepSCIM && status == StatusDone:
			exists, err := tx.SCIMUserExists(ctx)
			if err != nil {
				return ErrUnavailable
			}
			if !exists {
				return ErrNotReady
			}
		}
		if st.Steps[step].Status == status {
			out = st
			return nil
		}
		at, by := s.now(), actor.PrincipalID
		st.Steps[step] = Step{Status: status, At: &at, By: &by}
		if err := tx.Put(ctx, st); err != nil {
			return err
		}
		if err := tx.Audit(ctx, actor, ActionStep, map[string]string{"step": step, "status": status}); err != nil {
			return err
		}
		out = st
		return nil
	})
	if err != nil {
		return View{}, storeErr(err)
	}
	return s.view(out), nil
}

// RoleMappingInput is the PUT /v1/setup/role-mapping body: the document and the revision it replaces (0: none).
type RoleMappingInput struct {
	Document     *rolemap.Document `json:"document"`
	BaseRevision *int64            `json:"base_revision"`
}

// Saved is the PUT /v1/setup/role-mapping answer.
type Saved struct {
	Revision int64  `json:"revision"`
	Digest   string `json:"digest"`
	Setup    View   `json:"setup"`
}

// SaveRoleMapping writes the document as revision base_revision + 1 (source setup, by the caller) and marks
// role_mapping done, in one transaction under the setup row lock: 409 setup_finished once setup is finished (before
// the document is judged), then CheckRoleMapping, then 409 role_mapping_conflict when base_revision is not the
// latest.
func (s *Service) SaveRoleMapping(ctx context.Context, in RoleMappingInput) (Saved, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return Saved{}, err
	}
	if in.Document == nil || in.Document.Groups == nil || in.BaseRevision == nil || *in.BaseRevision < 0 {
		return Saved{}, ErrInvalid
	}
	doc, base := *in.Document, *in.BaseRevision
	if doc.Precedence == nil {
		doc.Precedence = []string{}
	}
	store, err := s.store()
	if err != nil {
		return Saved{}, err
	}
	var out Saved
	var st State
	err = store.Write(ctx, scope.TenantID, func(tx Tx) error {
		st = tx.State()
		if !st.Open() { // Review Focus 3: a finished setup refuses before the document is judged
			return ErrFinished
		}
		if st.Superseded { // maker-checker changed the mapping; the one-person save is closed
			return ErrSuperseded
		}
		if err := CheckRoleMapping(doc, s.cfg.BootstrapGroup, base+1); err != nil {
			return err
		}
		now := s.now()
		rev, err := tx.AppendRoleMapping(ctx, doc, base, actor.PrincipalID, now)
		switch {
		case errors.Is(err, rolemap.ErrConflict):
			return ErrConflict
		case errors.Is(err, rolemap.ErrInvalid):
			return ErrInvalid
		case err != nil:
			return ErrUnavailable
		}
		by := actor.PrincipalID
		st.Steps[StepRoleMapping] = Step{Status: StatusDone, At: &now, By: &by}
		if err := tx.Put(ctx, st); err != nil {
			return err
		}
		if err := tx.Audit(ctx, actor, ActionRoleMapping, map[string]string{"revision": strconv.FormatInt(rev.Revision, 10),
			"source": rolemap.SourceSetup, "digest": rev.Digest}); err != nil {
			return err
		}
		out = Saved{Revision: rev.Revision, Digest: rev.Digest}
		return nil
	})
	if err != nil {
		return Saved{}, storeErr(err)
	}
	out.Setup = s.view(st)
	return out, nil
}

// Finish closes setup for good: identity, scim and role_mapping must be done and every other step done or skipped
// (the licence step as the checklist shows it), else 412 setup_incomplete naming the missing steps. It records the
// steps as shown, and the finisher.
func (s *Service) Finish(ctx context.Context) (View, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return View{}, err
	}
	store, err := s.store()
	if err != nil {
		return View{}, err
	}
	var out State
	err = store.Write(ctx, scope.TenantID, func(tx Tx) error {
		st := tx.State()
		if !st.Open() { // a second finish is 409 (Review Focus 3)
			return ErrFinished
		}
		scim := s.scimEnabled()
		e := st.effective(s.licensed(), scim)
		var missing []string
		for _, step := range Steps {
			status := e.Steps[step].Status
			if status == StatusPending || (mandatory(step, scim) && status != StatusDone) {
				missing = append(missing, step)
			}
		}
		if len(missing) > 0 {
			return &ReasonError{Status: http.StatusPreconditionFailed, Reason: ReasonIncomplete, Steps: missing}
		}
		// The mapping setup leaves behind is the latest one, judged now (a changed bootstrap group). A
		// superseded tenant's latest mapping passed maker-checker under the change kind's own rule instead.
		if !st.Superseded {
			latest, found, err := tx.LatestRoleMapping(ctx)
			if err != nil {
				return ErrUnavailable
			}
			if !found || CheckRoleMapping(latest.Document, s.cfg.BootstrapGroup, latest.Revision) != nil {
				return &ReasonError{Status: http.StatusPreconditionFailed, Reason: ReasonIncomplete, Steps: []string{StepRoleMapping}}
			}
		}
		now, by := s.now(), actor.PrincipalID
		for _, step := range Steps { // record the steps that only read done or skipped (licence, scim, role_mapping)
			if e.Steps[step].At == nil {
				e.Steps[step] = Step{Status: e.Steps[step].Status, At: &now, By: &by}
			}
		}
		e.FinishedAt, e.FinishedBy = &now, &by
		if err := tx.Put(ctx, e); err != nil {
			return err
		}
		payload := make(map[string]string, len(Steps))
		for _, step := range Steps {
			payload[step] = e.Steps[step].Status
		}
		if err := tx.Audit(ctx, actor, ActionFinish, payload); err != nil {
			return err
		}
		out = e
		return nil
	})
	if err != nil {
		return View{}, storeErr(err)
	}
	return s.view(out), nil
}

// storeErr keeps the service's own refusals and hides every store detail as ErrUnavailable.
func storeErr(err error) error {
	var reason *ReasonError
	if errors.As(err, &reason) {
		return err
	}
	for _, known := range []error{ErrInvalid, ErrNotFound, ErrForbidden, ErrUnauthenticated} {
		if errors.Is(err, known) {
			return err
		}
	}
	return ErrUnavailable
}
