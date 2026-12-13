package policystudio

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"strconv"

	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Replay of a past decision: the studio's evaluator entry for a policy input the decision
// log stored. It evaluates the input, in the sandbox and exactly as a test case is evaluated
// (the evaluator the gateway's first gate uses), against one of the tenant's published versions
// or one of its drafts, and writes nothing. Authorization and the audit row are the caller's.

// Reasons of a replay that cannot be evaluated (fixed vocabulary, the first ErrorV1 detail).
const (
	// ReasonTemplateChanged: the version was approved for template code this binary no longer
	// ships, so the gateway would not evaluate it either.
	ReasonTemplateChanged = RefusedTemplate
	// ReasonInputInvalid: the stored input is not a policy input this evaluator accepts.
	ReasonInputInvalid = "input_invalid"
)

// ReplayTarget names the policy a stored input is evaluated against: a published version
// (Version, 1 or more) or a draft (DraftID), exactly one of them.
type ReplayTarget struct {
	Version int
	DraftID string
}

// Evaluation is what the target policy answered. Policy names it: the version's audit label
// (<template_id>-v<n>@sha256:<content digest>, the label the gateway records) or
// draft:<content digest> for a draft.
type Evaluation struct {
	Outcome string
	Reasons []string
	Policy  string
	// Alternative is the tool of a steer, "" for any other outcome.
	Alternative string
	// AlternativeArgs is the steer's replacement arguments in canonical form
	// (decisionlog.CanonicalArgs), nil when it named none or the outcome is not a steer;
	// AlternativeReason its reason text, "" likewise.
	AlternativeArgs   []byte
	AlternativeReason string
}

// EvaluateStored evaluates input (a policy input document) against target in the tenant bound
// to ctx. recordedAlternative is the alternative tool the decision recorded ("" when it was not
// steered): the steer entitlement the gateway checked at decision time is not in the stored input,
// so a steer to exactly that tool is accepted and any other steer is denied
// steer_target_not_allowed. This is the evaluator entry every replay of a recorded decision uses
// (the decision replay of and the run replay of). A version must pass the control plane's own check (usable: its signature verifies with
// a configured key) and still have the template code it was approved for; a draft of any state
// is evaluated over its current overlay. Errors: ErrNotFound (no such version or draft),
// ErrPrecondition with ReasonSourceUnverified, ReasonTemplateChanged or ReasonInputInvalid,
// ErrUnavailable (ReasonNoSandbox, or the store).
func (s *Service) EvaluateStored(ctx context.Context, target ReplayTarget, input []byte, recordedAlternative string) (Evaluation, error) {
	if _, ok := tenancy.FromContext(ctx); !ok {
		return Evaluation{}, ErrUnauthenticated
	}
	if (target.Version > 0) == (target.DraftID != "") {
		return Evaluation{}, ErrInvalid
	}
	if s.sandbox == nil {
		return Evaluation{}, reasonErr(ErrUnavailable, ReasonNoSandbox)
	}
	var (
		templateID string
		overlay    []byte
		version    versionRow
		isVersion  = target.Version > 0
	)
	err := inTx(ctx, s.db, false, func(tx *sql.Tx) error {
		if isVersion {
			row, err := versionByNumber(ctx, tx, target.Version)
			if err != nil {
				return err
			}
			version, templateID, overlay = row, row.TemplateID, row.Overlay
			return nil
		}
		if !validUUID(target.DraftID) {
			return ErrNotFound
		}
		row, err := draftByID(ctx, tx, target.DraftID, false)
		if err != nil {
			return err
		}
		templateID, overlay = row.TemplateID, row.Overlay
		return nil
	})
	if err != nil {
		return Evaluation{}, err
	}
	if isVersion && !usable(s.verifier, version) {
		return Evaluation{}, reasonErr(ErrPrecondition, ReasonSourceUnverified)
	}
	source, err := derive(templateID, overlay)
	if err != nil {
		if isVersion {
			return Evaluation{}, reasonErr(ErrPrecondition, ReasonTemplateChanged)
		}
		return Evaluation{}, overlayErr(ErrPrecondition, nil, err)
	}
	label := "draft:" + source.ContentDigest
	if isVersion {
		if source.Template.Digest != version.TemplateDigest || source.ContentDigest != version.ContentDigest {
			return Evaluation{}, reasonErr(ErrPrecondition, ReasonTemplateChanged)
		}
		label = source.Template.ID + "-v" + strconv.Itoa(version.Version) + "@" + version.ContentDigest
	}
	evaluate, err := s.storedEvaluator(source, label)
	if err != nil {
		return Evaluation{}, err
	}
	return evaluate(ctx, input, recordedAlternative)
}

// storedEvaluator compiles source once (its audit label is label) and returns the evaluation of
// one stored input, with the steer rule of EvaluateStored: a run replay evaluates many
// stored inputs through it. Errors of the evaluation: ErrPrecondition with ReasonInputInvalid.
func (s *Service) storedEvaluator(source content, label string) (func(ctx context.Context, input []byte, recordedAlternative string) (Evaluation, error), error) {
	var document map[string]any
	dec := json.NewDecoder(bytes.NewReader(source.Overlay))
	dec.UseNumber()
	if err := dec.Decode(&document); err != nil {
		return nil, ErrUnavailable
	}
	// The template's modules: policy.rego and every library it lists (: tool-history imports
	// data.lib.history), exactly what the gateway compiles (toolgw/policy_version.go).
	decide, err := s.sandbox.ReplayDecider(source.ContentDigest, source.Template.Entrypoint,
		source.Template.Modules(), map[string]any{policytemplates.DataKey: document}, CaseTimeout)
	if err != nil {
		return nil, ErrUnavailable
	}
	return func(ctx context.Context, input []byte, recordedAlternative string) (Evaluation, error) {
		if !s.sandbox.ValidInput(input) {
			return Evaluation{}, reasonErr(ErrPrecondition, ReasonInputInvalid)
		}
		outcome, reasons, steer, err := decide(ctx, input, recordedAlternative)
		if err != nil {
			return Evaluation{}, reasonErr(ErrPrecondition, ReasonInputInvalid)
		}
		if reasons == nil {
			reasons = []string{}
		}
		evaluation := Evaluation{Outcome: outcome, Reasons: reasons, Policy: label, Alternative: steer.Tool, AlternativeReason: steer.Reason}
		if len(steer.Args) > 0 {
			args, ok := decisionlog.CanonicalArgs(steer.Args)
			if !ok {
				return Evaluation{}, reasonErr(ErrPrecondition, ReasonInputInvalid)
			}
			evaluation.AlternativeArgs = args
		}
		return evaluation, nil
	}, nil
}
