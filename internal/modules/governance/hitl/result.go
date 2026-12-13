package hitl

// Result of a resumed call (C5).
//
// Resume. The worker replays an approved invocation at the Tool Gateway. The call runs as the
// principal that was refused: ResumeSubject is the approval row's tenant, the stored
// envelope's principal (id and type) and the row's recorded requester, which resumeInvocation
// has just checked to be that same principal. Nothing else (no request, header, label or
// argument) can change it. A ResumeGateway receives the subject with the call; HTTPGateway
// hands it to the subject authorizer the process wiring installed (cmd/worker-temporal mints
// a local SVID there, in local only, and only for a stored envelope typed AGENT whose
// principal is the recorded requester; create admits such an envelope from an authenticated
// agent only).
//
// Output. On a 200 the gateway's response output, already sanitized and secret-scanned by the
// gateway, is stored next to the stored invocation:
//
//	tenants/<tenant>/hitl/approvals/<approval id>/result.json     (SSE AES256)
//
// through the same object.TenantKey helper and ObjectStore.Put. The object is one
// approval-result.v1 document. Size rule: the response body is read up to 1 MiB and the
// output is stored up to MaxResultOutputBytes (256 KiB); above either cap the document is
// stored without the output (state withheld, reason too_large, with the output's digest and
// size when the whole body was read). A 200 whose body is not the gateway's response shape is
// stored as withheld, reason invalid_response. The SHA-256 of the document and of the output
// go into the agp.approval.resume audit row (result_sha256, output_sha256, result_state).
// Storing never changes the state transitions: a resume that got a 200 ends resumed even if
// the object could not be written (result_state store_failed).
//
// Read. GET /v1/approvals/{id}/result returns the output to the requester, and to agent.manage
// holders subject to the withhold gate of the arguments view (confidential or above, or
// labeled PII, is withheld from everyone but the requester). 404 until the call was resumed;
// a typed 409 when there will never be a result.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/taint"
)

const (
	// ResultSchema is the schema_version of the stored document and of ApprovalResultV1.
	ResultSchema = "approval-result.v1"

	// ApprovalResultV1 states.
	ResultAvailable = "available"
	ResultWithheld  = "withheld"

	// Withheld reasons of a stored result (the reviewer gate adds the arguments view's
	// classification_unknown, classification_withheld and pii_withheld).
	ResultTooLarge        = "too_large"
	ResultInvalidResponse = "invalid_response"

	// MaxResultOutputBytes caps a stored output.
	MaxResultOutputBytes = 256 << 10
	// maxGatewayResponse caps the resumed call's response body read.
	maxGatewayResponse = 1 << 20

	// Reasons of the typed 409 of the result route.
	ResultReasonResumeFailed = "resume_failed"
	ResultReasonDenied       = "approval_denied"
	ResultReasonExpired      = "approval_expired"
	ResultReasonUnavailable  = "result_unavailable"

	// result_state values of the agp.approval.resume audit row.
	resultStored      = "stored"
	resultStoreFailed = "store_failed"
	resultNotCaptured = "not_captured"
)

// ResumeSubject is the principal a resumed call runs as: the stored envelope's principal
// (PrincipalID, PrincipalType) in the approval row's tenant, with the row's recorded requester
// beside it. A subject authorizer acts only on a subject whose two ids agree (credentialed).
type ResumeSubject struct {
	TenantID      string
	PrincipalID   string
	PrincipalType platformv1.PrincipalTypeV1
	// RequesterPrincipalID is hitl_approval_requests.requester_principal_id: the
	// authenticated principal that filed the approval.
	RequesterPrincipalID string
	// RequesterPrincipalType is the type recorded on the row when it was filed ("agent", "user",
	// "service"; "" for a row filed before governance 0029).
	RequesterPrincipalType string
}

// credentialed reports whether the subject may be given an agent credential: the stored
// envelope names an AGENT, and the approval row's recorded requester is that same principal.
// Anything else (a person's or a service's approval, a row whose requester is not the
// envelope's principal, a row whose recorded requester type is not agent, including a row
// filed before the type was recorded) gets none.
func (s ResumeSubject) credentialed() bool {
	return s.PrincipalType == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT && s.RequesterPrincipalID == s.PrincipalID &&
		s.RequesterPrincipalType == principalTypeAgent
}

// GatewayResponse is what the Tool Gateway answered to a resumed call. Body is the whole
// body when it fits maxGatewayResponse; otherwise Truncated is set and Body is empty.
type GatewayResponse struct {
	Status    int
	Body      []byte
	Truncated bool
	// unread marks a Gateway that returns no body (the plain Invoke interface).
	unread bool
}

// ResumeCall is one resumed Tool Gateway call.
type ResumeCall struct {
	Subject    ResumeSubject
	Invocation []byte
	Token      string
}

// ResumeGateway is a Gateway that takes the subject of the resumed call and returns the
// response. A Gateway without it still resumes; its output is not captured.
type ResumeGateway interface {
	Resume(ctx context.Context, call ResumeCall) (GatewayResponse, error)
}

// WithSubjectAuthorizer returns a copy of g whose Resume authorizes each call with authorize,
// which receives the request and the subject the call runs as. It replaces the authorizer
// given to NewHTTPGateway for Resume only; a nil authorize returns g unchanged.
func (g *HTTPGateway) WithSubjectAuthorizer(authorize func(*http.Request, ResumeSubject) error) *HTTPGateway {
	if g == nil || authorize == nil {
		return g
	}
	copied := *g
	copied.subject = authorize
	return &copied
}

// Resume posts the call. The subject reaches only the subject authorizer; it is never put in
// a header or the body by this client.
func (g *HTTPGateway) Resume(ctx context.Context, call ResumeCall) (GatewayResponse, error) {
	authorize := g.authorize
	if g.subject != nil {
		subject := call.Subject
		authorize = func(req *http.Request) error { return g.subject(req, subject) }
	}
	return g.post(ctx, call.Invocation, call.Token, authorize)
}

var _ ResumeGateway = (*HTTPGateway)(nil)

// resumeCall is one validated, re-issued invocation and what was read from its stored envelope.
type resumeCall struct {
	invocation []byte
	binding    Binding
	subject    ResumeSubject
	// classification labels the stored result like the stored invocation.
	classification string
	// reviewerGate is the arguments view's withhold reason for this envelope ("" serves).
	reviewerGate string
	// kill is the kill subject of the stored envelope, checked before the token is minted.
	kill kill.Subject
}

// resultClassification is the ObjectStore label Create gives the invocation.
func resultClassification(env *platformv1.ActionEnvelopeV1) string {
	if c := env.GetClassification(); len(c) > 0 {
		return c[0]
	}
	return "internal"
}

// resultReviewerGate applies the arguments view's withhold gate to the stored envelope.
func resultReviewerGate(env *platformv1.ActionEnvelopeV1) string {
	return withholdReason(append([]string{}, env.GetClassification()...), taint.LabeledPII(env))
}

// resumeAtGateway sends the resumed call with its subject.
func (s *Service) resumeAtGateway(ctx context.Context, call resumeCall, token string) (GatewayResponse, error) {
	if gw, ok := s.gateway.(ResumeGateway); ok {
		return gw.Resume(ctx, ResumeCall{Subject: call.subject, Invocation: call.invocation, Token: token})
	}
	status, err := s.gateway.Invoke(ctx, call.subject.TenantID, call.invocation, token)
	return GatewayResponse{Status: status, unread: true}, err
}

// resultRelative is the tenant-relative key of an approval's result object.
func resultRelative(approvalID string) string { return "hitl/approvals/" + approvalID + "/result.json" }

// storedResult is the approval-result.v1 document.
type storedResult struct {
	SchemaVersion  string          `json:"schema_version"`
	ApprovalID     string          `json:"approval_id"`
	TenantID       string          `json:"tenant_id"`
	State          string          `json:"state"`
	Output         json.RawMessage `json:"output"`
	WithheldReason string          `json:"withheld_reason"`
	OutputSHA256   string          `json:"output_sha256"`
	OutputBytes    int             `json:"output_bytes"`
	Redactions     int             `json:"redactions"`
	ReviewerGate   string          `json:"reviewer_gate"`
}

// resultRecord is what the resume audit row says about the result.
type resultRecord struct {
	state     string
	objectSHA string
	outputSHA string
}

// annotate adds the result fields to the resume audit payload (strings only, digests only).
func (r resultRecord) annotate(data map[string]string) {
	if r.state == "" {
		return
	}
	data["result_state"] = r.state
	if r.objectSHA != "" {
		data["result_sha256"] = r.objectSHA
	}
	if r.outputSHA != "" {
		data["output_sha256"] = r.outputSHA
	}
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// gatewayOutput reads the output of the gateway's 200 body. It accepts only the response of
// this call: the row's capability and tool version, a live call, and one JSON value as output.
func gatewayOutput(r row, body []byte) (output json.RawMessage, redactions int, ok bool) {
	var resp struct {
		Capability  string          `json:"capability"`
		ToolVersion int             `json:"tool_version"`
		DryRun      *bool           `json:"dry_run"`
		Output      json.RawMessage `json:"output"`
		Redactions  int             `json:"redactions"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, 0, false
	}
	if resp.Capability != r.Capability || resp.ToolVersion != r.ToolVersion || resp.DryRun == nil || *resp.DryRun ||
		len(resp.Output) == 0 || !json.Valid(resp.Output) || resp.Redactions < 0 {
		return nil, 0, false
	}
	return resp.Output, resp.Redactions, true
}

// marshalVerbatim encodes v without HTML escaping, so a json.RawMessage is stored byte for byte.
func marshalVerbatim(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// storeResult writes the result document of a resume the gateway answered 200. It never
// fails the resume: what happened is returned for the audit row.
func (s *Service) storeResult(ctx context.Context, r row, call resumeCall, response GatewayResponse) resultRecord {
	if response.unread {
		return resultRecord{state: resultNotCaptured}
	}
	doc := storedResult{SchemaVersion: ResultSchema, ApprovalID: r.ID, TenantID: r.TenantID, State: ResultWithheld, ReviewerGate: call.reviewerGate}
	switch output, redactions, ok := gatewayOutput(r, response.Body); {
	case response.Truncated:
		doc.WithheldReason = ResultTooLarge
	case !ok:
		doc.WithheldReason = ResultInvalidResponse
	default:
		doc.OutputSHA256, doc.OutputBytes, doc.Redactions = sha256Hex(output), len(output), redactions
		if len(output) > MaxResultOutputBytes {
			doc.WithheldReason = ResultTooLarge
		} else {
			doc.State, doc.Output = ResultAvailable, output
		}
	}
	state := resultStored
	if doc.State == ResultWithheld {
		state = ResultWithheld + "_" + doc.WithheldReason
	}
	raw, err := marshalVerbatim(doc)
	if err == nil && s.objects != nil {
		err = s.objects.Put(object.ObjectRef{TenantID: r.TenantID, Key: resultRelative(r.ID), SHA256: sha256Hex(raw), Size: int64(len(raw)),
			Classification: call.classification, Encryption: "AES256"}, raw)
	} else if err == nil {
		err = ErrUnavailable
	}
	if err != nil {
		s.logger.WarnContext(ctx, "hitl.result_store_failed", "capability", r.Capability)
		return resultRecord{state: resultStoreFailed, outputSHA: doc.OutputSHA256}
	}
	return resultRecord{state: state, objectSHA: sha256Hex(raw), outputSHA: doc.OutputSHA256}
}

// ResultError is the typed 409 of the result route: there is no result and there will not be
// one. Reason is one of the ResultReason constants and is the public message.
type ResultError struct{ Reason string }

func (e *ResultError) Error() string { return "hitl: no result: " + e.Reason }

// ApprovalResultV1 is the response of GET /v1/approvals/{id}/result. Output is non-null if
// and only if State is "available"; OutputSHA256 is the SHA-256 of the output bytes as the
// gateway returned them ("" when the output was never read whole).
type ApprovalResultV1 struct {
	SchemaVersion  string          `json:"schema_version"`
	ApprovalID     string          `json:"approval_id"`
	State          string          `json:"state"`
	Output         json.RawMessage `json:"output"`
	WithheldReason *string         `json:"withheld_reason"`
	OutputSHA256   string          `json:"output_sha256"`
	Redactions     int             `json:"redactions"`
	ResumedAt      *time.Time      `json:"resumed_at"`
}

// Result returns the stored output of approval id's resumed call. It is a read: nothing is
// written. Order: pack (404) -> identity (401) -> agent.manage, or an agent by route (403) ->
// query (400) -> row, and for an agent its own row only (404) -> state (404 or the typed 409)
// -> object (409 result_unavailable when absent or not this approval's, 503 on a store error).
func (s *Service) Result(ctx context.Context, id, rawQuery string) (ApprovalResultV1, error) {
	_, actor, err := s.authorizeAs(ctx, capability, false, true)
	if err != nil {
		return ApprovalResultV1{}, err
	}
	if rawQuery != "" {
		return ApprovalResultV1{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false, "")
	if err != nil {
		return ApprovalResultV1{}, err
	}
	defer tx.Rollback()
	r, err := rowByID(ctx, tx, id, false)
	if err != nil {
		return ApprovalResultV1{}, storeErr(err)
	}
	if !visibleTo(actor, r) {
		return ApprovalResultV1{}, ErrNotFound
	}
	if err = commit(tx); err != nil {
		return ApprovalResultV1{}, err
	}
	// The object read happens with no transaction open.
	return s.resultFor(r, actor)
}

// resultFor decides what actor gets for row r, which the caller has already authorized.
func (s *Service) resultFor(r row, actor Actor) (ApprovalResultV1, error) {
	switch {
	case r.State == StateDenied:
		return ApprovalResultV1{}, &ResultError{Reason: ResultReasonDenied}
	case r.State == StateExpired:
		return ApprovalResultV1{}, &ResultError{Reason: ResultReasonExpired}
	case r.State != StateApproved:
		return ApprovalResultV1{}, ErrNotFound
	case r.ResumeState == ResumeFailed:
		return ApprovalResultV1{}, &ResultError{Reason: ResultReasonResumeFailed}
	case r.ResumeState != ResumeResumed:
		return ApprovalResultV1{}, ErrNotFound
	}
	if s.objects == nil {
		return ApprovalResultV1{}, ErrUnavailable
	}
	// The key is built from the row's own tenant (read under RLS) and id; nothing in it comes
	// from the request.
	key, err := object.TenantKey(r.TenantID, resultRelative(r.ID))
	if err != nil {
		return ApprovalResultV1{}, ErrUnavailable
	}
	ref, raw, err := s.objects.Get(r.TenantID, key)
	if errors.Is(err, object.ErrNotFound) {
		return ApprovalResultV1{}, &ResultError{Reason: ResultReasonUnavailable}
	}
	if err != nil || ref.TenantID != r.TenantID {
		return ApprovalResultV1{}, ErrUnavailable
	}
	var doc storedResult
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&doc); err != nil || doc.SchemaVersion != ResultSchema || doc.ApprovalID != r.ID || doc.TenantID != r.TenantID {
		return ApprovalResultV1{}, &ResultError{Reason: ResultReasonUnavailable}
	}
	view := ApprovalResultV1{SchemaVersion: ResultSchema, ApprovalID: r.ID, State: ResultWithheld, OutputSHA256: doc.OutputSHA256,
		Redactions: doc.Redactions, ResumedAt: r.ResumedAt}
	withheld := func(reason string) (ApprovalResultV1, error) {
		view.WithheldReason = &reason
		return view, nil
	}
	switch {
	case doc.State == ResultWithheld && (doc.WithheldReason == ResultTooLarge || doc.WithheldReason == ResultInvalidResponse):
		return withheld(doc.WithheldReason)
	case doc.State != ResultAvailable || len(doc.Output) == 0 || len(doc.Output) != doc.OutputBytes ||
		len(doc.Output) > MaxResultOutputBytes || sha256Hex(doc.Output) != doc.OutputSHA256:
		// Not a document storeResult writes, or its output no longer matches its digest.
		return ApprovalResultV1{}, &ResultError{Reason: ResultReasonUnavailable}
	case r.RequesterPrincipalID != actor.PrincipalID && doc.ReviewerGate != "":
		return withheld(doc.ReviewerGate)
	}
	view.State, view.Output = ResultAvailable, doc.Output
	return view, nil
}

// resultRoute serves GET /v1/approvals/{id}/result.
func (s *Service) resultRoute(w http.ResponseWriter, r *http.Request) {
	view, err := s.Result(r.Context(), pathID(r), r.URL.RawQuery)
	if err != nil {
		writeError(w, r, err)
		return
	}
	raw, err := marshalVerbatim(view)
	if err != nil {
		writeError(w, r, ErrUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(raw, '\n'))
}
