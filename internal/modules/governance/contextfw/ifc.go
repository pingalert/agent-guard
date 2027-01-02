package contextfw

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

// Taint information-flow control, the control-plane half. The tenant
// registers each model/tool destination with its visibility (public or private); the
// retrieval proxy (internal/exec/contextfw DestinationGuard) asks for a flow decision
// with the joined run taint before anything is sent. The decision trusts only the
// registered visibility: an unregistered destination is a deny, and a caller-supplied
// visibility hint that disagrees with the registry is a deny. Every decision (allow or
// deny) is recorded in taint_flow_decisions with its redacted audit row and
// agp.context.flow.* event in the same transaction. The Go policy is EvaluateFlow;
// policies/governance/taint_ifc.rego encodes the same table and ifc_test.go checks parity.

const (
	eventDestinationRegistered = "agp.context.destination.registered"
	eventFlowAllowed           = "agp.context.flow.allowed"
	eventFlowDenied            = "agp.context.flow.denied"

	actionDestinationPut = "agp.context.destination.put"
	actionFlowDecide     = "agp.context.flow.decide"

	resourceDestination = "context_destination"
	resourceFlow        = "context_flow"

	maxFlowLabels = 64
)

// FlowInput is the IFC policy input: the destination kind, its registered visibility
// ("" when not registered), the run's classification levels and taint labels.
type FlowInput struct {
	Kind           string
	Visibility     string
	Classification []string
	Taint          []string
}

// EvaluateFlow is the IFC policy. It returns "" to allow or a fixed reason
// (taint.Reason*) to deny, and fails closed on anything it cannot classify. Order:
// destination kind, registration, visibility, classification, labels, flow rule.
func EvaluateFlow(in FlowInput) string {
	if in.Kind != DestinationModel && in.Kind != DestinationTool {
		return taint.ReasonDestinationInvalid
	}
	switch taint.Visibility(in.Visibility) {
	case "":
		return taint.ReasonDestinationUnknown
	case taint.VisibilityPublic, taint.VisibilityPrivate:
	default:
		return taint.ReasonVisibilityUnknown
	}
	if len(in.Classification) == 0 {
		return taint.ReasonClassificationUnknown
	}
	for _, c := range in.Classification {
		if _, err := taint.ParseClassification(c); err != nil {
			return taint.ReasonClassificationUnknown
		}
	}
	t, err := taint.NewTaint(in.Classification, in.Taint)
	if err != nil {
		return taint.ReasonTaintInvalid
	}
	return taint.CheckFlow(t, taint.Visibility(in.Visibility))
}

// optString distinguishes an absent JSON member from an explicit null.
type optString struct {
	present bool
	value   *string
}

func (o *optString) UnmarshalJSON(raw []byte) error {
	o.present = true
	if string(raw) == "null" {
		return nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return err
	}
	o.value = &s
	return nil
}

// DestinationRegistrationInput is the PUT /v1/context/destinations body; every field is
// required.
type DestinationRegistrationInput struct {
	Kind       *string `json:"kind"`
	ID         *string `json:"id"`
	Visibility *string `json:"visibility"`
}

// RegisteredDestination is a destination's registry entry. Ref is its stable UUIDv7 (the
// event subject and envelope resource id).
type RegisteredDestination struct {
	Ref        string    `json:"destination_ref"`
	Kind       string    `json:"kind"`
	ID         string    `json:"id"`
	Visibility string    `json:"visibility"`
	Version    int       `json:"version"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// FlowDestinationInput is presence-checked; visibility is an optional hint that must
// match the registry when present (null is invalid).
type FlowDestinationInput struct {
	Kind       *string   `json:"kind"`
	ID         *string   `json:"id"`
	Region     *string   `json:"region"`
	Visibility optString `json:"visibility"`
}

// FlowDecisionInput is the POST /v1/context/flow-decisions body: the destination and the
// joined run taint. taint may be [] but not absent.
type FlowDecisionInput struct {
	Destination    *FlowDestinationInput `json:"destination"`
	Classification *[]string             `json:"classification"`
	Taint          *[]string             `json:"taint"`
}

// FlowDecision is the recorded IFC decision.
type FlowDecision struct {
	ID                 string      `json:"id"`
	Decision           string      `json:"decision"`
	Reason             string      `json:"reason,omitempty"`
	Destination        Destination `json:"destination"`
	Visibility         string      `json:"visibility"`
	Level              string      `json:"level"`
	Classification     []string    `json:"classification"`
	Taint              []string    `json:"taint"`
	DestinationVersion int         `json:"destination_version"`
	CreatedAt          time.Time   `json:"created_at"`
}

type flowRequest struct {
	dest            Destination
	hint            string
	taint           taint.Taint
	classes, labels []string
}

func validDestinationID(id string) bool {
	return destIDShape.MatchString(id) && !keyLeak.MatchString(id)
}

// destinationRef is a content-free digest of a destination: it names the registration
// lock and appears in flow-decision payloads instead of the destination identifier.
func destinationRef(kind, id string) string {
	sum := sha256.Sum256([]byte("ent-harness/destination/v1:" + kind + "\x00" + id))
	return "destination-" + hex.EncodeToString(sum[:16])
}

func validateRegistration(in DestinationRegistrationInput) (RegisteredDestination, error) {
	if in.Kind == nil || in.ID == nil || in.Visibility == nil {
		return RegisteredDestination{}, ErrInvalid
	}
	if (*in.Kind != DestinationModel && *in.Kind != DestinationTool) || !validDestinationID(*in.ID) {
		return RegisteredDestination{}, ErrInvalid
	}
	if _, err := taint.ParseVisibility(*in.Visibility); err != nil {
		return RegisteredDestination{}, ErrInvalid
	}
	return RegisteredDestination{Kind: *in.Kind, ID: *in.ID, Visibility: *in.Visibility}, nil
}

func validateFlow(in FlowDecisionInput) (flowRequest, error) {
	d := in.Destination
	if d == nil || d.Kind == nil || d.ID == nil || d.Region == nil || in.Classification == nil || in.Taint == nil {
		return flowRequest{}, ErrInvalid
	}
	dest := Destination{Kind: *d.Kind, ID: *d.ID, Region: *d.Region}
	if !ValidDestination(dest) || !validDestinationID(dest.ID) {
		return flowRequest{}, ErrInvalid
	}
	req := flowRequest{dest: dest}
	if d.Visibility.present {
		if d.Visibility.value == nil {
			return flowRequest{}, ErrInvalid
		}
		v, err := taint.ParseVisibility(*d.Visibility.value)
		if err != nil {
			return flowRequest{}, ErrInvalid
		}
		req.hint = string(v)
	}
	t, err := taint.NewTaint(*in.Classification, *in.Taint)
	if err != nil || len(t.Labels) > maxFlowLabels {
		return flowRequest{}, ErrInvalid
	}
	req.taint = t
	for _, c := range t.Classes {
		req.classes = append(req.classes, string(c))
	}
	req.labels = []string{}
	for _, l := range t.Labels {
		req.labels = append(req.labels, string(l))
	}
	return req, nil
}

// PutDestination registers (version 1) or replaces (version + 1) a destination's
// visibility in the caller's tenant, with its audit row and
// agp.context.destination.registered event in the same transaction.
func (s *Service) PutDestination(ctx context.Context, in DestinationRegistrationInput) (RegisteredDestination, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return RegisteredDestination{}, err
	}
	next, err := validateRegistration(in)
	if err != nil {
		return RegisteredDestination{}, err
	}
	hash := requestHash("put_destination", next)
	tx, err := s.begin(ctx, scope, actor, true, "destination:"+destinationRef(next.Kind, next.ID))
	if err != nil {
		return RegisteredDestination{}, err
	}
	defer tx.Rollback()
	if _, done, err := replay(ctx, tx, actor.IdempotencyKey, []string{eventDestinationRegistered}, "", hash); err != nil || done {
		if err != nil {
			return RegisteredDestination{}, err
		}
		// A replay returns what this key committed (bound by request_sha256).
		current, err := destinationByKey(ctx, tx, next.Kind, next.ID, false)
		if err != nil {
			return RegisteredDestination{}, storeErr(err)
		}
		if next.Version, err = committedVersion(ctx, tx, actor.IdempotencyKey); err != nil {
			return RegisteredDestination{}, err
		}
		next.Ref, next.UpdatedAt = current.Ref, committedAt(ctx, tx, actor.IdempotencyKey, current.UpdatedAt)
		return next, commit(tx)
	}
	now := s.clock()
	current, err := destinationByKey(ctx, tx, next.Kind, next.ID, true)
	next.UpdatedAt = now
	switch {
	case errors.Is(err, ErrNotFound):
		if next.Ref, err = s.ids(); err != nil || !validPrincipal(next.Ref) {
			return RegisteredDestination{}, ErrUnavailable
		}
		next.Version = 1
		_, err = tx.ExecContext(ctx, `INSERT INTO taint_destinations (id, tenant_id, kind, destination_id, visibility, version, created_at, updated_at)
			VALUES ($1,$2,$3,$4,$5,1,$6,$6)`, next.Ref, scope.TenantID, next.Kind, next.ID, next.Visibility, now)
	case err == nil:
		next.Ref, next.Version = current.Ref, current.Version+1
		err = updateDestination(ctx, tx, next)
	}
	if err != nil {
		return RegisteredDestination{}, storeErr(err)
	}
	data := map[string]string{"destination_kind": next.Kind, "visibility": next.Visibility, "version": strconv.Itoa(next.Version), "request_sha256": hash}
	if err = s.emitIFC(ctx, tx, scope, actor, now, actionDestinationPut, "success", resourceDestination, next.Ref, eventDestinationRegistered, []string{"internal"}, data); err != nil {
		return RegisteredDestination{}, err
	}
	return next, commit(tx)
}

// DestinationPage is one page of registered destinations in destination_ref order.
// NextCursor is the last item's destination_ref when more registrations follow, else null.
type DestinationPage struct {
	Items      []RegisteredDestination `json:"items"`
	NextCursor *string                 `json:"next_cursor"`
}

// ListDestinations reads one page of the caller's tenant's destination registrations,
// optionally of one kind. It is a read: no audit row, no event and no idempotency key.
func (s *Service) ListDestinations(ctx context.Context, q ListQuery) (DestinationPage, error) {
	scope, actor, err := s.authorize(ctx, false)
	if err != nil {
		return DestinationPage{}, err
	}
	if !q.valid(true) {
		return DestinationPage{}, ErrInvalid
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return DestinationPage{}, err
	}
	defer tx.Rollback()
	found, err := listDestinations(ctx, tx, q.Kind, q.Cursor, q.Limit+1)
	if err != nil {
		return DestinationPage{}, storeErr(err)
	}
	page := DestinationPage{Items: found}
	if len(found) > q.Limit {
		page.Items = found[:q.Limit]
		next := page.Items[q.Limit-1].Ref
		page.NextCursor = &next
	}
	return page, commit(tx)
}

// DecideFlow records and returns the IFC decision for the joined run taint and a
// destination. Allow returns the FlowDecision (201); a deny is recorded and returned as
// *DeniedError (403) with the fixed reason. Nothing is decided from caller-supplied
// visibility: the registry is the only source, and a hint that disagrees is a deny.
func (s *Service) DecideFlow(ctx context.Context, in FlowDecisionInput) (FlowDecision, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return FlowDecision{}, err
	}
	req, err := validateFlow(in)
	if err != nil {
		return FlowDecision{}, err
	}
	hash := requestHash("decide_flow", map[string]any{"destination": req.dest, "hint": req.hint, "classification": req.classes, "taint": req.labels})
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return FlowDecision{}, err
	}
	defer tx.Rollback()
	if _, done, err := replay(ctx, tx, actor.IdempotencyKey, []string{eventFlowAllowed, eventFlowDenied}, "", hash); err != nil || done {
		if err != nil {
			return FlowDecision{}, err
		}
		d, err := flowDecisionByKey(ctx, tx, actor.IdempotencyKey)
		if err != nil {
			return FlowDecision{}, storeErr(err)
		}
		if err = commit(tx); err != nil {
			return FlowDecision{}, err
		}
		return flowOutcome(d)
	}
	registered, err := destinationByKey(ctx, tx, req.dest.Kind, req.dest.ID, false)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return FlowDecision{}, storeErr(err)
	}
	reason := EvaluateFlow(FlowInput{Kind: req.dest.Kind, Visibility: registered.Visibility, Classification: req.classes, Taint: req.labels})
	if reason == "" && req.hint != "" && req.hint != registered.Visibility {
		reason = taint.ReasonVisibilityMismatch
	}
	id, err := s.ids()
	if err != nil || !validPrincipal(id) {
		return FlowDecision{}, ErrUnavailable
	}
	now := s.clock()
	d := FlowDecision{ID: id, Decision: DecisionAllow, Destination: req.dest, Visibility: registered.Visibility, Level: string(req.taint.Level()),
		Classification: req.classes, Taint: req.labels, DestinationVersion: registered.Version, CreatedAt: now}
	eventType, result := eventFlowAllowed, "allowed"
	if reason != "" {
		d.Decision, d.Reason, eventType, result = DecisionDeny, reason, eventFlowDenied, "denied"
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO taint_flow_decisions (id, tenant_id, destination_kind, destination_id, destination_region,
		visibility, level, classification, labels, decision, reason, destination_version, created_at, idempotency_key)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		d.ID, scope.TenantID, d.Destination.Kind, d.Destination.ID, d.Destination.Region, d.Visibility, d.Level, pq.Array(d.Classification),
		pq.Array(d.Taint), d.Decision, d.Reason, d.DestinationVersion, now, actor.IdempotencyKey); err != nil {
		return FlowDecision{}, storeErr(err)
	}
	data := map[string]string{
		"decision": d.Decision, "reason": d.Reason, "destination_kind": d.Destination.Kind, "destination_ref": destinationRef(d.Destination.Kind, d.Destination.ID),
		"destination_region": d.Destination.Region, "visibility": d.Visibility, "level": d.Level, "classification": strings.Join(d.Classification, ","),
		"taint": strings.Join(d.Taint, ","), "destination_version": strconv.Itoa(d.DestinationVersion), "request_sha256": hash,
	}
	if err = s.emitIFC(ctx, tx, scope, actor, now, actionFlowDecide, result, resourceFlow, d.ID, eventType, d.Classification, data); err != nil {
		return FlowDecision{}, err
	}
	if err = commit(tx); err != nil {
		return FlowDecision{}, err
	}
	return flowOutcome(d)
}

func flowOutcome(d FlowDecision) (FlowDecision, error) {
	if d.Decision != DecisionAllow {
		return d, &DeniedError{Reason: d.Reason}
	}
	d.Reason = ""
	return d, nil
}

func destinationByKey(ctx context.Context, tx *sql.Tx, kind, id string, forUpdate bool) (RegisteredDestination, error) {
	query := `SELECT id::text, kind, destination_id, visibility, version, updated_at FROM taint_destinations WHERE kind = $1 AND destination_id = $2`
	if forUpdate {
		query += ` FOR UPDATE`
	}
	var d RegisteredDestination
	err := tx.QueryRowContext(ctx, query, kind, id).Scan(&d.Ref, &d.Kind, &d.ID, &d.Visibility, &d.Version, &d.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return RegisteredDestination{}, ErrNotFound
	}
	if err != nil {
		return RegisteredDestination{}, err
	}
	d.UpdatedAt = d.UpdatedAt.UTC()
	return d, nil
}

// listDestinations reads up to limit registrations of kind ("" for every kind) after
// cursor ("" for the first page) in destination_ref (row id) order.
func listDestinations(ctx context.Context, tx *sql.Tx, kind, cursor string, limit int) ([]RegisteredDestination, error) {
	var ofKind, after any
	if kind != "" {
		ofKind = kind
	}
	if cursor != "" {
		after = cursor
	}
	rows, err := tx.QueryContext(ctx, `SELECT id::text, kind, destination_id, visibility, version, updated_at FROM taint_destinations
		WHERE ($1::text IS NULL OR kind = $1) AND ($2::uuid IS NULL OR id > $2::uuid) ORDER BY id LIMIT $3`, ofKind, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RegisteredDestination{}
	for rows.Next() {
		var d RegisteredDestination
		if err := rows.Scan(&d.Ref, &d.Kind, &d.ID, &d.Visibility, &d.Version, &d.UpdatedAt); err != nil {
			return nil, err
		}
		d.UpdatedAt = d.UpdatedAt.UTC()
		out = append(out, d)
	}
	return out, rows.Err()
}

// updateDestination is a compare-and-set on version: a lost race affects no row.
func updateDestination(ctx context.Context, tx *sql.Tx, d RegisteredDestination) error {
	result, err := tx.ExecContext(ctx, `UPDATE taint_destinations SET visibility = $1, version = $2, updated_at = $3
		WHERE kind = $4 AND destination_id = $5 AND version = $2 - 1`, d.Visibility, d.Version, d.UpdatedAt, d.Kind, d.ID)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrConflict
	}
	return nil
}

func flowDecisionByKey(ctx context.Context, tx *sql.Tx, key string) (FlowDecision, error) {
	var d FlowDecision
	err := tx.QueryRowContext(ctx, `SELECT id::text, decision, reason, destination_kind, destination_id, destination_region, visibility, level,
		classification, labels, destination_version, created_at FROM taint_flow_decisions WHERE idempotency_key = $1`, key).
		Scan(&d.ID, &d.Decision, &d.Reason, &d.Destination.Kind, &d.Destination.ID, &d.Destination.Region, &d.Visibility, &d.Level,
			pq.Array(&d.Classification), pq.Array(&d.Taint), &d.DestinationVersion, &d.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return FlowDecision{}, ErrNotFound
	}
	if err != nil {
		return FlowDecision{}, err
	}
	if d.Taint == nil {
		d.Taint = []string{}
	}
	d.CreatedAt = d.CreatedAt.UTC()
	return d, nil
}

// emitIFC writes the redacted audit row and its CloudEvent in the caller's transaction
// (the IFC resources' counterpart of emit). Payloads carry strings only and never tenant,
// principal or destination identifiers.
func (s *Service) emitIFC(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, action, result, resource, subject, eventType string, classification []string, data map[string]string) error {
	actionID, err := types.NewUUIDv7()
	if err != nil {
		return ErrUnavailable
	}
	bundle, policyDigest, _ := strings.Cut(rbac.BundleID(), ":sha256:")
	score := uint32(0)
	message := &platformv1.ActionEnvelopeV1{
		Version: "1", ActionId: actionID, TenantId: scope.TenantID,
		Principal:   &platformv1.PrincipalRefV1{Id: actor.PrincipalID, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER},
		Purpose:     envelopePurpose,
		Capability:  capability,
		Resource:    &platformv1.ResourceRefV1{Type: resource, Id: subject},
		Environment: actor.Environment, Classification: classification,
		Risk:           &platformv1.RiskRefV1{Level: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW, Score: &score},
		Policy:         &platformv1.PolicyRefV1{BundleId: bundle, Version: "1", Digest: "sha256:" + policyDigest},
		Trace:          &platformv1.TraceContextV1{TraceId: actor.TraceID, SpanId: actor.SpanID},
		OccurredAt:     now.Format(time.RFC3339Nano),
		IdempotencyKey: actor.IdempotencyKey,
	}
	raw, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(message)
	if err != nil {
		return ErrUnavailable
	}
	if _, err = contracts.ParseActionEnvelopeJSON(raw); err != nil {
		return ErrUnavailable
	}
	sum := sha256.Sum256(raw)
	data["envelope_sha256"] = hex.EncodeToString(sum[:])
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	actorSum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{
		TenantID: scope.TenantID, OccurredAt: now, Actor: "principal:" + hex.EncodeToString(actorSum[:]),
		Action: action, Resource: resource, Outcome: result, RequestID: actor.RequestID,
		TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return ErrUnavailable
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return ErrUnavailable
	}
	fields := make(map[string]any, len(data))
	for key, value := range data {
		fields[key] = value
	}
	body, err := structpb.NewStruct(fields)
	if err != nil {
		return ErrUnavailable
	}
	event := &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: id, Source: eventSource, Type: eventType, Subject: subject,
		Time: now.Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: eventSchema,
		Tenantid: scope.TenantID, Idempotencykey: actor.IdempotencyKey,
		Traceparent: "00-" + actor.TraceID + "-" + actor.SpanID + "-01", Data: body,
	}
	if err = s.outbox.AddTx(ctx, tx, event); err != nil {
		return ErrUnavailable
	}
	return nil
}

// NewIFCHandler mounts the IFC API next to NewHandler (same pack, identity and ErrorV1
// contract). With agp.context off every path, known or not, is an indistinguishable 404
// (before authentication). Like NewHandler it is not mounted in cmd/control-api by this
// change.
//
//	GET  /v1/context/destinations     list registrations (kind, limit, cursor), destination_ref order
//	PUT  /v1/context/destinations     register or replace a destination's visibility
//	POST /v1/context/flow-decisions   decide an IFC flow (201 allow, 403 deny, recorded)
func NewIFCHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/context/destinations", func(w http.ResponseWriter, r *http.Request) {
		// Access before parameters, as GET /v1/context/sources.
		if _, _, err := svc.authorize(r.Context(), false); err != nil {
			writeError(w, r, err)
			return
		}
		q, err := listQuery(r, true)
		if err != nil {
			writeError(w, r, err)
			return
		}
		page, err := svc.ListDestinations(r.Context(), q)
		respond(w, r, http.StatusOK, page, err)
	})
	mux.HandleFunc("PUT /v1/context/destinations", func(w http.ResponseWriter, r *http.Request) {
		var in DestinationRegistrationInput
		if err := decodeNoQuery(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		d, err := svc.PutDestination(r.Context(), in)
		respond(w, r, http.StatusOK, d, err)
	})
	mux.HandleFunc("POST /v1/context/flow-decisions", func(w http.ResponseWriter, r *http.Request) {
		var in FlowDecisionInput
		if err := decodeNoQuery(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		d, err := svc.DecideFlow(r.Context(), in)
		respond(w, r, http.StatusCreated, d, err)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, ErrNotFound)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !svc.enabled(r.Context()) {
			writeError(w, r, ErrNotFound)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func decodeNoQuery(r *http.Request, into any) error {
	if len(r.URL.Query()) != 0 {
		return ErrInvalid
	}
	return decode(r, into)
}
