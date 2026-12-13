package hitl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
)

// unit tests: what is stored for a resumed call, what the result route returns for
// each approval state and reader, and that the object read can never leave the row's tenant.
// The store models the P0 ObjectStore's tenant prefix rule (as the campaigns export tests
// do): Put builds the key with object.TenantKey, checks the digest and refuses anything but
// server-side encryption; Get takes the full key and finds nothing for a key outside the
// caller's tenants/<tenant>/ prefix.

type prefixObjects struct {
	mu      sync.Mutex
	data    map[string][]byte
	refs    map[string]object.ObjectRef
	gets    []string
	putErr  error
	getErr  error
	ownerAs string // when set, Get reports this tenant as the object's owner
}

func newPrefixObjects() *prefixObjects {
	return &prefixObjects{data: map[string][]byte{}, refs: map[string]object.ObjectRef{}}
}

func (p *prefixObjects) Put(ref object.ObjectRef, body []byte) error {
	if p.putErr != nil {
		return p.putErr
	}
	key, err := object.TenantKey(ref.TenantID, ref.Key)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	if ref.SHA256 != hex.EncodeToString(sum[:]) || ref.Size != int64(len(body)) || ref.Encryption != "AES256" {
		return errors.New("object store rejected")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.data[key], p.refs[key] = append([]byte(nil), body...), ref
	return nil
}

func (p *prefixObjects) Get(tenantID, key string) (object.ObjectRef, []byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gets = append(p.gets, tenantID+" "+key)
	if p.getErr != nil {
		return object.ObjectRef{}, nil, p.getErr
	}
	if !strings.HasPrefix(key, "tenants/"+tenantID+"/") {
		return object.ObjectRef{}, nil, object.ErrNotFound
	}
	body, ok := p.data[key]
	if !ok {
		return object.ObjectRef{}, nil, object.ErrNotFound
	}
	owner := tenantID
	if p.ownerAs != "" {
		owner = p.ownerAs
	}
	return object.ObjectRef{TenantID: owner, Key: key}, append([]byte(nil), body...), nil
}

func resultService(objects object.ObjectStore) *Service {
	return NewService(nil, WithObjects(objects), WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
}

// resumedRow is an approved, resumed approval of unitRequester in unitTenant.
func resumedRow() row {
	at := time.Date(2026, 10, 11, 9, 0, 0, 0, time.UTC)
	return row{ApprovalRequest: ApprovalRequest{ID: unitApprovalID, TenantID: unitTenant, Capability: "billing.lookup", ToolVersion: 1,
		State: StateApproved, ResumeState: ResumeResumed, TokenState: TokenConsumed, RequesterPrincipalID: unitRequester, ResumedAt: &at}}
}

func gatewayBody(t *testing.T, capability string, version int, dryRun bool, output string, redactions int) []byte {
	t.Helper()
	// Encoded without HTML escaping, so output is on the wire byte for byte as given.
	raw, err := marshalVerbatim(map[string]any{"request_id": unitRequestID, "action_id": "01999999-0000-7000-8000-00000000c777", "capability": capability,
		"tool_version": version, "dry_run": dryRun, "decision": "allow", "output": json.RawMessage(output), "redactions": redactions})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func digestOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

const resultKeyA = "tenants/" + unitTenant + "/hitl/approvals/" + unitApprovalID + "/result.json"

// TestStoreResult: the output of a 200 is stored at the approval's result key with SSE and
// the invocation's classification, with its digest; the size cap, a truncated body and a
// body that is not this call's response are stored as withheld; a gateway without a body
// and a store failure store nothing; the audit fields say which.
func TestStoreResult(t *testing.T) {
	const output = `{"customer_id":"cus_42","plan":"team","note":"a<b & c>d"}`
	big := `"` + strings.Repeat("x", MaxResultOutputBytes-2) + `"`  // exactly the cap
	over := `"` + strings.Repeat("x", MaxResultOutputBytes-1) + `"` // one byte above it
	for _, tc := range []struct {
		name       string
		response   GatewayResponse
		state      string
		docState   string
		withheld   string
		outputSHA  string
		wantOutput string
		stored     bool
	}{
		{name: "available", response: GatewayResponse{Status: 200, Body: gatewayBody(t, "billing.lookup", 1, false, output, 2)},
			state: "stored", docState: ResultAvailable, outputSHA: digestOf(output), wantOutput: output, stored: true},
		// The gateway's encoder escapes <, > and & inside the output; the stored bytes are the
		// wire bytes, escapes included, and the digest is theirs.
		{name: "html_escaped_on_the_wire", response: GatewayResponse{Status: 200, Body: gatewayBody(t, "billing.lookup", 1, false, `{"note":"a\u003cb \u0026 c\u003ed"}`, 0)},
			state: "stored", docState: ResultAvailable, outputSHA: digestOf(`{"note":"a\u003cb \u0026 c\u003ed"}`), wantOutput: `{"note":"a\u003cb \u0026 c\u003ed"}`, stored: true},
		{name: "exactly_the_cap", response: GatewayResponse{Status: 200, Body: gatewayBody(t, "billing.lookup", 1, false, big, 0)},
			state: "stored", docState: ResultAvailable, outputSHA: digestOf(big), wantOutput: big, stored: true},
		{name: "one_byte_over_the_cap", response: GatewayResponse{Status: 200, Body: gatewayBody(t, "billing.lookup", 1, false, over, 0)},
			state: "withheld_too_large", docState: ResultWithheld, withheld: ResultTooLarge, outputSHA: digestOf(over), stored: true},
		{name: "body_truncated", response: GatewayResponse{Status: 200, Truncated: true},
			state: "withheld_too_large", docState: ResultWithheld, withheld: ResultTooLarge, stored: true},
		{name: "not_json", response: GatewayResponse{Status: 200, Body: []byte("<html>ok</html>")},
			state: "withheld_invalid_response", docState: ResultWithheld, withheld: ResultInvalidResponse, stored: true},
		{name: "empty_body", response: GatewayResponse{Status: 200},
			state: "withheld_invalid_response", docState: ResultWithheld, withheld: ResultInvalidResponse, stored: true},
		{name: "no_output", response: GatewayResponse{Status: 200, Body: []byte(`{"capability":"billing.lookup","tool_version":1,"dry_run":false}`)},
			state: "withheld_invalid_response", docState: ResultWithheld, withheld: ResultInvalidResponse, stored: true},
		{name: "another_capability", response: GatewayResponse{Status: 200, Body: gatewayBody(t, "crm.export", 1, false, output, 0)},
			state: "withheld_invalid_response", docState: ResultWithheld, withheld: ResultInvalidResponse, stored: true},
		{name: "another_version", response: GatewayResponse{Status: 200, Body: gatewayBody(t, "billing.lookup", 2, false, output, 0)},
			state: "withheld_invalid_response", docState: ResultWithheld, withheld: ResultInvalidResponse, stored: true},
		{name: "a_dry_run", response: GatewayResponse{Status: 200, Body: gatewayBody(t, "billing.lookup", 1, true, output, 0)},
			state: "withheld_invalid_response", docState: ResultWithheld, withheld: ResultInvalidResponse, stored: true},
		{name: "negative_redactions", response: GatewayResponse{Status: 200, Body: gatewayBody(t, "billing.lookup", 1, false, output, -1)},
			state: "withheld_invalid_response", docState: ResultWithheld, withheld: ResultInvalidResponse, stored: true},
		{name: "gateway_without_a_body", response: GatewayResponse{Status: 200, unread: true}, state: "not_captured"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objects := newPrefixObjects()
			rec := resultService(objects).storeResult(context.Background(), resumedRow(), resumeCall{classification: "internal"}, tc.response)
			if rec.state != tc.state || rec.outputSHA != tc.outputSHA {
				t.Fatalf("record = %+v, want state %s output sha %s", rec, tc.state, tc.outputSHA)
			}
			if !tc.stored {
				if len(objects.data) != 0 || rec.objectSHA != "" {
					t.Fatalf("something was stored: %v", objects.data)
				}
				return
			}
			raw, ok := objects.data[resultKeyA]
			if !ok || len(objects.data) != 1 {
				t.Fatalf("stored keys = %v, want only %s", keysOf(objects.data), resultKeyA)
			}
			if ref := objects.refs[resultKeyA]; ref.Encryption != "AES256" || ref.Classification != "internal" || ref.TenantID != unitTenant ||
				ref.Key != "hitl/approvals/"+unitApprovalID+"/result.json" || ref.SHA256 != rec.objectSHA || rec.objectSHA != digestOf(string(raw)) {
				t.Fatalf("object ref = %+v, record %+v", ref, rec)
			}
			var doc storedResult
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			if doc.SchemaVersion != ResultSchema || doc.ApprovalID != unitApprovalID || doc.TenantID != unitTenant || doc.State != tc.docState ||
				doc.WithheldReason != tc.withheld || doc.OutputSHA256 != tc.outputSHA {
				t.Fatalf("document = %+v", doc)
			}
			if tc.wantOutput == "" {
				if string(doc.Output) != "null" || bytes.Contains(raw, []byte("xxxx")) {
					t.Fatalf("a withheld document holds output")
				}
			} else if string(doc.Output) != tc.wantOutput || doc.OutputBytes != len(tc.wantOutput) || !bytes.Contains(raw, []byte(tc.wantOutput)) {
				t.Fatalf("stored output differs from the gateway's bytes")
			}
			data := map[string]string{}
			rec.annotate(data)
			want := map[string]string{"result_state": tc.state, "result_sha256": rec.objectSHA}
			if tc.outputSHA != "" {
				want["output_sha256"] = tc.outputSHA
			}
			if !reflect.DeepEqual(data, want) {
				t.Fatalf("audit fields = %v, want %v", data, want)
			}
		})
	}

	t.Run("store_failure_keeps_the_resume", func(t *testing.T) {
		objects := newPrefixObjects()
		objects.putErr = errors.New("store down")
		rec := resultService(objects).storeResult(context.Background(), resumedRow(), resumeCall{classification: "internal"},
			GatewayResponse{Status: 200, Body: gatewayBody(t, "billing.lookup", 1, false, output, 0)})
		if rec.state != "store_failed" || rec.objectSHA != "" || rec.outputSHA != digestOf(output) {
			t.Fatalf("record = %+v", rec)
		}
		data := map[string]string{}
		rec.annotate(data)
		if !reflect.DeepEqual(data, map[string]string{"result_state": "store_failed", "output_sha256": digestOf(output)}) {
			t.Fatalf("audit fields = %v", data)
		}
	})
	// No record, no audit field (a failed resume).
	data := map[string]string{"outcome": "failed"}
	resultRecord{}.annotate(data)
	if len(data) != 1 {
		t.Fatalf("an empty record annotated the audit row: %v", data)
	}
	// The classification and the reviewer gate come from the stored envelope.
	if got := resultClassification(&platformv1.ActionEnvelopeV1{Classification: []string{"confidential", "internal"}}); got != "confidential" {
		t.Fatalf("classification = %q", got)
	}
	if got := resultClassification(&platformv1.ActionEnvelopeV1{}); got != "internal" {
		t.Fatalf("default classification = %q", got)
	}
}

func keysOf(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// storeFor stores a result for r through storeResult and returns the store.
func storeFor(t *testing.T, r row, reviewerGate, output string) *prefixObjects {
	t.Helper()
	objects := newPrefixObjects()
	rec := resultService(objects).storeResult(context.Background(), r, resumeCall{classification: "internal", reviewerGate: reviewerGate},
		GatewayResponse{Status: 200, Body: gatewayBody(t, r.Capability, r.ToolVersion, false, output, 1)})
	if rec.objectSHA == "" {
		t.Fatalf("not stored: %+v", rec)
	}
	return objects
}

func reasonOfResult(err error) string {
	var noResult *ResultError
	if errors.As(err, &noResult) {
		return "409:" + noResult.Reason
	}
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrNotFound):
		return "404"
	case errors.Is(err, ErrUnavailable):
		return "503"
	}
	return err.Error()
}

// TestResultForStates: 404 until the call was resumed, the typed 409 when there will never
// be a result, the output once it was.
func TestResultForStates(t *testing.T) {
	const output = `{"plan":"team"}`
	requester := Actor{PrincipalID: unitRequester, PrincipalType: agentType}
	for _, tc := range []struct {
		name          string
		state, resume string
		want          string
	}{
		{"pending", StatePending, ResumeWaiting, "404"},
		{"approved_not_yet_resumed", StateApproved, ResumeWaiting, "404"},
		{"approved_resume_failed", StateApproved, ResumeFailed, "409:resume_failed"},
		{"denied", StateDenied, ResumeWaiting, "409:approval_denied"},
		{"expired", StateExpired, ResumeWaiting, "409:approval_expired"},
		{"an_unknown_state", "archived", ResumeResumed, "404"},
		{"an_unknown_resume_state", StateApproved, "replayed", "404"},
		{"denied_but_marked_resumed", StateDenied, ResumeResumed, "409:approval_denied"},
		{"resumed", StateApproved, ResumeResumed, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := resumedRow()
			objects := storeFor(t, r, "", output)
			r.State, r.ResumeState = tc.state, tc.resume
			view, err := resultService(objects).resultFor(r, requester)
			if got := reasonOfResult(err); got != tc.want {
				t.Fatalf("result = %q, want %q", got, tc.want)
			}
			if tc.want != "" {
				if view.Output != nil || len(objects.gets) != 0 {
					t.Fatalf("a state without a result read the object or returned output")
				}
				return
			}
			if view.State != ResultAvailable || string(view.Output) != output || view.WithheldReason != nil || view.OutputSHA256 != digestOf(output) ||
				view.Redactions != 1 || view.SchemaVersion != ResultSchema || view.ApprovalID != unitApprovalID || view.ResumedAt == nil {
				t.Fatalf("view = %+v", view)
			}
		})
	}
	// Resumed, but nothing was stored (a store failure, or a resume from before this change).
	if _, err := resultService(newPrefixObjects()).resultFor(resumedRow(), requester); reasonOfResult(err) != "409:result_unavailable" {
		t.Fatalf("no object: %v", err)
	}
	if _, err := NewService(nil).resultFor(resumedRow(), requester); reasonOfResult(err) != "503" {
		t.Fatalf("no object store: %v", err)
	}
	broken := newPrefixObjects()
	broken.getErr = errors.New("store down")
	if _, err := resultService(broken).resultFor(resumedRow(), requester); reasonOfResult(err) != "503" {
		t.Fatalf("store error: %v", err)
	}
}

// TestResultForReaders: the requester gets the output whatever the envelope's labels; any
// other authorized reader gets it unless the arguments view's withhold gate applies; a
// stored withheld result is withheld from everyone.
func TestResultForReaders(t *testing.T) {
	const output = `{"plan":"team"}`
	requester := Actor{PrincipalID: unitRequester, PrincipalType: agentType}
	humanRequester := Actor{PrincipalID: unitRequester, Role: "agent-owner"}
	reviewer := Actor{PrincipalID: unitApprover, Role: "operator"}
	for _, gate := range []string{"", WithheldClassification, WithheldPII, WithheldUnknown} {
		objects := storeFor(t, resumedRow(), gate, output)
		for name, actor := range map[string]Actor{"requester": requester, "human_requester": humanRequester} {
			view, err := resultService(objects).resultFor(resumedRow(), actor)
			if err != nil || view.State != ResultAvailable || string(view.Output) != output {
				t.Fatalf("gate %q, %s: %+v %v", gate, name, view, err)
			}
		}
		view, err := resultService(objects).resultFor(resumedRow(), reviewer)
		if err != nil {
			t.Fatal(err)
		}
		if gate == "" {
			if view.State != ResultAvailable || string(view.Output) != output {
				t.Fatalf("reviewer without a gate: %+v", view)
			}
			continue
		}
		if view.State != ResultWithheld || view.Output != nil || view.WithheldReason == nil || *view.WithheldReason != gate {
			t.Fatalf("gate %q: reviewer view = %+v", gate, view)
		}
		raw, _ := marshalVerbatim(view)
		if bytes.Contains(raw, []byte("team")) || !bytes.Contains(raw, []byte(`"output":null`)) {
			t.Fatalf("gate %q: the withheld view holds output: %s", gate, raw)
		}
	}
	// The gate itself is the arguments view's.
	for _, tc := range []struct {
		classification []string
		labels         map[string]string
		want           string
	}{
		{[]string{"internal"}, nil, ""},
		{[]string{"public"}, nil, ""},
		{[]string{"confidential"}, nil, WithheldClassification},
		{[]string{"internal", "secret"}, nil, WithheldClassification},
		{[]string{"not-a-class"}, nil, WithheldUnknown},
	} {
		env := &platformv1.ActionEnvelopeV1{Classification: tc.classification, Labels: tc.labels}
		if got := resultReviewerGate(env); got != tc.want {
			t.Fatalf("gate(%v) = %q, want %q", tc.classification, got, tc.want)
		}
	}
	// Too large: withheld from the requester too, with the digest of what was not kept.
	objects := newPrefixObjects()
	over := `"` + strings.Repeat("x", MaxResultOutputBytes) + `"`
	resultService(objects).storeResult(context.Background(), resumedRow(), resumeCall{classification: "internal"},
		GatewayResponse{Status: 200, Body: gatewayBody(t, "billing.lookup", 1, false, over, 0)})
	view, err := resultService(objects).resultFor(resumedRow(), requester)
	if err != nil || view.State != ResultWithheld || view.Output != nil || *view.WithheldReason != ResultTooLarge || view.OutputSHA256 != digestOf(over) {
		t.Fatalf("too large: %+v %v", view, err)
	}
}

// TestResultNeverLeavesTheRowsTenant: the object key is built from the row (its tenant and
// id) and read through the tenant prefix rule, so another tenant's result with the same
// approval id, a store that hands back another tenant's object, and a document that names
// another tenant or approval all end without output.
func TestResultNeverLeavesTheRowsTenant(t *testing.T) {
	const secret = `{"tenant_b":"only"}`
	requester := Actor{PrincipalID: unitRequester, PrincipalType: agentType}

	// Tenant B has a result for the same approval id; tenant A's row finds nothing.
	foreign := resumedRow()
	foreign.TenantID = unitOther
	objects := storeFor(t, foreign, "", secret)
	if _, err := resultService(objects).resultFor(resumedRow(), requester); reasonOfResult(err) != "409:result_unavailable" {
		t.Fatalf("tenant A read tenant B's result: %v", err)
	}
	if len(objects.gets) != 1 || objects.gets[0] != unitTenant+" "+resultKeyA {
		t.Fatalf("object reads = %v, want exactly tenant A's own key", objects.gets)
	}
	// The row's own id decides the key: a path-shaped id cannot be built into one.
	for _, id := range []string{"../../" + unitOther + "/hitl/approvals/" + unitApprovalID, unitApprovalID + "/../x", "", "%2e%2e"} {
		r := resumedRow()
		r.ID = id
		objects.gets = nil
		view, err := resultService(objects).resultFor(r, requester)
		if err == nil || view.Output != nil {
			t.Fatalf("id %q returned a result", id)
		}
		for _, got := range objects.gets {
			if !strings.HasPrefix(got, unitTenant+" tenants/"+unitTenant+"/hitl/approvals/") {
				t.Fatalf("id %q read %q", id, got)
			}
		}
	}

	// A store that answers with an object owned by another tenant: 503, no output.
	own := storeFor(t, resumedRow(), "", secret)
	own.ownerAs = unitOther
	if view, err := resultService(own).resultFor(resumedRow(), requester); reasonOfResult(err) != "503" || view.Output != nil {
		t.Fatalf("foreign owner: %+v %v", view, err)
	}

	// A document under tenant A's key that is not this approval's own.
	for name, mutate := range map[string]func(*storedResult){
		"another_tenant":   func(d *storedResult) { d.TenantID = unitOther },
		"another_approval": func(d *storedResult) { d.ApprovalID = unitRequestID },
		"another_schema":   func(d *storedResult) { d.SchemaVersion = "approval-result.v0" },
		"output_swapped":   func(d *storedResult) { d.Output = json.RawMessage(`{"plan":"swap"}`) },
		"digest_swapped":   func(d *storedResult) { d.OutputSHA256 = digestOf("other") },
		"state_unknown":    func(d *storedResult) { d.State = "ready" },
		"available_empty":  func(d *storedResult) { d.Output, d.OutputBytes, d.OutputSHA256 = nil, 0, digestOf("") },
		"withheld_unknown": func(d *storedResult) { d.State, d.WithheldReason = ResultWithheld, "because" },
	} {
		store := storeFor(t, resumedRow(), "", `{"plan":"team"}`)
		var doc storedResult
		if err := json.Unmarshal(store.data[resultKeyA], &doc); err != nil {
			t.Fatal(err)
		}
		mutate(&doc)
		store.data[resultKeyA], _ = marshalVerbatim(doc)
		view, err := resultService(store).resultFor(resumedRow(), requester)
		if reasonOfResult(err) != "409:result_unavailable" || view.Output != nil {
			t.Fatalf("%s: %+v %v", name, view, err)
		}
	}
	for name, raw := range map[string]string{"not_json": "{", "unknown_field": `{"schema_version":"approval-result.v1","approval_id":"` + unitApprovalID +
		`","tenant_id":"` + unitTenant + `","state":"available","output":1,"withheld_reason":"","output_sha256":"x","output_bytes":1,"redactions":0,"reviewer_gate":"","extra":1}`} {
		store := newPrefixObjects()
		store.data[resultKeyA] = []byte(raw)
		if _, err := resultService(store).resultFor(resumedRow(), requester); reasonOfResult(err) != "409:result_unavailable" {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// TestResultErrorOnTheWire: the typed 409 is the contract's 409 code, its message is the
// reason and details repeat it as reason=<reason>; nothing else about the approval is said.
func TestResultErrorOnTheWire(t *testing.T) {
	for _, reason := range []string{ResultReasonResumeFailed, ResultReasonDenied, ResultReasonExpired, ResultReasonUnavailable} {
		rec := httptest.NewRecorder()
		writeError(rec, httptest.NewRequest("GET", "/v1/approvals/"+unitApprovalID+"/result", nil), &ResultError{Reason: reason})
		if rec.Code != http.StatusConflict || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: status %d", reason, rec.Code)
		}
		parsed, err := contracts.ParseErrorJSON(rec.Body.Bytes())
		if err != nil || parsed.GetCode() != platformv1.ErrorCodeV1_ERROR_CODE_V1_ALREADY_EXISTS || parsed.GetMessage() != reason ||
			!reflect.DeepEqual(parsed.GetDetails(), []string{"reason=" + reason}) || contracts.HTTPStatus(parsed.GetCode()) != rec.Code {
			t.Fatalf("%s: body %s (%v)", reason, rec.Body.String(), err)
		}
	}
	// Every other error keeps an empty details list.
	for _, err := range []error{ErrInvalid, ErrForbidden, ErrNotFound, ErrConflict, ErrPrecondition, ErrUnavailable, ErrUnauthenticated} {
		if got := errorDetails(err); got == nil || len(got) != 0 {
			t.Fatalf("%v: details %v", err, got)
		}
	}
}

// TestHTTPGatewayResume: Resume hands the call's subject to the subject authorizer and to
// nothing else, returns the body up to the cap and marks a longer one truncated; Invoke keeps
// the plain authorizer and the status-only contract.
func TestHTTPGatewayResume(t *testing.T) {
	var (
		mu      sync.Mutex
		headers []http.Header
		bodies  []string
	)
	reply := []byte(`{"capability":"billing.lookup","tool_version":1,"dry_run":false,"output":{"ok":true},"redactions":0}`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		headers, bodies = append(headers, r.Header.Clone()), append(bodies, string(raw))
		body := reply
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer server.Close()

	plainCalls := 0
	base, err := NewHTTPGateway(server.URL+"/v1/tool-gateway/invoke", server.Client(), func(req *http.Request) error {
		plainCalls++
		req.Header.Set("X-Plain", "1")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if base.WithSubjectAuthorizer(nil) != base {
		t.Fatal("a nil subject authorizer changed the gateway")
	}
	var seen []ResumeSubject
	gw := base.WithSubjectAuthorizer(func(req *http.Request, subject ResumeSubject) error {
		seen = append(seen, subject)
		req.Header.Set("X-Subject", subject.PrincipalID)
		return nil
	})
	subject := ResumeSubject{TenantID: unitTenant, PrincipalID: unitRequester, PrincipalType: agentType, RequesterPrincipalID: unitRequester, RequesterPrincipalType: principalTypeAgent}
	response, err := gw.Resume(context.Background(), ResumeCall{Subject: subject, Invocation: []byte(`{"n":1}`), Token: "hitl1.a.b"})
	if err != nil || response.Status != 200 || !bytes.Equal(response.Body, reply) || response.Truncated || response.unread {
		t.Fatalf("resume = %+v %v", response, err)
	}
	if len(seen) != 1 || seen[0] != subject || plainCalls != 0 {
		t.Fatalf("subject authorizer calls = %+v, plain = %d", seen, plainCalls)
	}
	if h := headers[0]; h.Get("X-Subject") != unitRequester || h.Get("X-Plain") != "" || h.Get(TokenHeader) != "hitl1.a.b" ||
		h.Get("Content-Type") != "application/json" || bodies[0] != `{"n":1}` {
		t.Fatalf("request headers = %v body %q", h, bodies[0])
	}
	// The subject is not written anywhere by the client itself.
	for name, values := range headers[0] {
		if name != "X-Subject" && strings.Contains(strings.Join(values, ","), unitTenant) {
			t.Fatalf("header %s carries the subject", name)
		}
	}
	// The base gateway (no subject authorizer) and Invoke use the plain authorizer.
	if _, err = base.Resume(context.Background(), ResumeCall{Subject: subject, Invocation: []byte(`{}`), Token: "t"}); err != nil || plainCalls != 1 {
		t.Fatalf("base resume: %v plain=%d", err, plainCalls)
	}
	if status, err := gw.Invoke(context.Background(), unitTenant, []byte(`{}`), "t"); err != nil || status != 200 || plainCalls != 2 || len(seen) != 1 {
		t.Fatalf("invoke: %d %v plain=%d subject=%d", status, err, plainCalls, len(seen))
	}
	// An authorizer error sends nothing.
	sent := len(headers)
	refuse := base.WithSubjectAuthorizer(func(*http.Request, ResumeSubject) error { return errors.New("no credential") })
	if response, err = refuse.Resume(context.Background(), ResumeCall{Subject: subject, Invocation: []byte(`{}`), Token: "t"}); err == nil || response.Status != 0 || len(headers) != sent {
		t.Fatalf("refused authorizer: %+v %v", response, err)
	}
	// A body of exactly the cap is returned; one byte more is truncated and not kept.
	for size, truncated := range map[int]bool{maxGatewayResponse: false, maxGatewayResponse + 1: true} {
		mu.Lock()
		reply = bytes.Repeat([]byte("a"), size)
		mu.Unlock()
		response, err = gw.Resume(context.Background(), ResumeCall{Subject: subject, Invocation: []byte(`{}`), Token: "t"})
		if err != nil || response.Status != 200 || response.Truncated != truncated || (truncated && len(response.Body) != 0) || (!truncated && len(response.Body) != size) {
			t.Fatalf("size %d: status %d truncated %v body %d err %v", size, response.Status, response.Truncated, len(response.Body), err)
		}
	}
}

// plainGateway implements only the status-returning Gateway.
type plainGateway struct{ calls int }

func (p *plainGateway) Invoke(context.Context, string, []byte, string) (int, error) {
	p.calls++
	return 200, nil
}

// TestResumeAtGatewayFallsBackToInvoke: a Gateway without Resume still resumes; its output
// is recorded as not captured and nothing is stored.
func TestResumeAtGatewayFallsBackToInvoke(t *testing.T) {
	plain := &plainGateway{}
	objects := newPrefixObjects()
	svc := NewService(nil, WithGateway(plain), WithObjects(objects))
	response, err := svc.resumeAtGateway(context.Background(), resumeCall{subject: ResumeSubject{TenantID: unitTenant}}, "t")
	if err != nil || response.Status != 200 || !response.unread || plain.calls != 1 {
		t.Fatalf("fallback = %+v %v", response, err)
	}
	if rec := svc.storeResult(context.Background(), resumedRow(), resumeCall{}, response); rec.state != "not_captured" || len(objects.data) != 0 {
		t.Fatalf("record = %+v", rec)
	}
}
