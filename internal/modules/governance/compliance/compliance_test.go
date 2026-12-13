package compliance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"errors"
	"flag"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/invoke"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

var updateSnapshot = flag.Bool("update-snapshot", false, "regenerate evidence_snapshot.json from the document")

const (
	unitTenant    = "01999999-0000-7000-8000-00000000c001"
	unitPrincipal = "01999999-0000-7000-8000-00000000c002"
	unitRequest   = "01999999-0000-7000-8000-00000000c003"
)

func sampleBody() Body {
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	return Body{Version: Version, TenantID: unitTenant, Window: Window{From: t0, To: t0.Add(24 * time.Hour)},
		Decisions:  Decisions{Total: 3, ByOutcome: map[string]int64{"allowed": 2, "denied": 1, "failed": 0, "flagged": 0}},
		Approvals:  Approvals{Granted: 1, Refused: 2},
		KillEvents: KillEvents{Total: 1, ByScope: map[string]int64{"agent": 1, "agent_version": 0, "tool": 0, "purpose": 0, "tenant": 0}},
		AuditChain: AuditChain{OK: true, Events: 5, Head: strings.Repeat("a", 64)},
		EvidenceIndex: EvidenceIndex{Source: EvidenceSource, SourceSHA256: "x", Rows: []EvidenceRow{
			{Gate: "sovereign", Key: "toolchain_pin", Development: "evidenced", Staging: "not_evidenced", HybridDP: "not_evidenced", Production: "not_evidenced"}}}}
}

func TestManifestDigestIsStableAndCoversTheBody(t *testing.T) {
	a, err := seal(sampleBody(), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := seal(sampleBody(), nil)
	if a.ManifestSHA256 != b.ManifestSHA256 || len(a.ManifestSHA256) != 64 {
		t.Fatalf("digest not stable: %s %s", a.ManifestSHA256, b.ManifestSHA256)
	}
	changed := sampleBody()
	changed.Approvals.Granted++
	c, _ := seal(changed, nil)
	if c.ManifestSHA256 == a.ManifestSHA256 {
		t.Fatal("digest ignores the body")
	}
	if a.Signature != nil {
		t.Fatal("no signer, no signature")
	}
}

func TestJSONShape(t *testing.T) {
	r, _ := seal(sampleBody(), nil)
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err = json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"version", "tenant_id", "window", "decisions", "approvals", "kill_events", "attestation_failures", "audit_chain", "evidence_index", "manifest_sha256", "signature"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing %q in %s", k, raw)
		}
	}
	if string(m["signature"]) != "null" {
		t.Errorf("signature = %s", m["signature"])
	}
	// The digest is over the body only: recompute it from the JSON minus the two seal fields.
	delete(m, "manifest_sha256")
	delete(m, "signature")
	if len(m) != 9 {
		t.Errorf("body fields = %d", len(m))
	}
}

func TestCSVShape(t *testing.T) {
	r, _ := seal(sampleBody(), nil)
	var buf bytes.Buffer
	if err := WriteCSV(csv.NewWriter(&buf), r); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(rows[0], ",") != "section,name,value" {
		t.Fatalf("header = %v", rows[0])
	}
	got := map[string]string{}
	for _, row := range rows[1:] {
		if len(row) != 3 {
			t.Fatalf("row %v", row)
		}
		got[row[0]+"/"+row[1]] = row[2]
	}
	for k, want := range map[string]string{"decisions/total": "3", "decisions/allowed": "2", "decisions/flagged": "0", "approvals/granted": "1", "approvals/refused": "2",
		"kill_events/agent": "1", "audit_chain/ok": "true", "evidence_index/sovereign/toolchain_pin/development": "evidenced", "evidence_index/source": "assurance-evidence-index", "evidence_index/source_sha256": "x", "manifest/manifest_sha256": r.ManifestSHA256, "manifest/signature": ""} {
		if got[k] != want {
			t.Errorf("%s = %q, want %q", k, got[k], want)
		}
	}
}

func TestWindowBounds(t *testing.T) {
	now := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	from := now.Add(-48 * time.Hour)
	if w, err := window(time.Time{}, time.Time{}, now); err != nil || !w.To.Equal(now) || w.To.Sub(w.From) != DefaultRange {
		t.Errorf("default = %v %v", w, err)
	}
	if w, err := window(from, time.Time{}, now); err != nil || !w.To.Equal(now) || !w.From.Equal(from) {
		t.Errorf("from only = %v %v", w, err)
	}
	if w, err := window(time.Time{}, now, now); err != nil || !w.From.Equal(now.Add(-DefaultRange)) {
		t.Errorf("to only = %v %v", w, err)
	}
	if _, err := window(now, now, now); err != ErrInvalid {
		t.Errorf("empty window = %v", err)
	}
	if _, err := window(now, from, now); err != ErrInvalid {
		t.Errorf("reversed window = %v", err)
	}
	if _, err := window(now.Add(-MaxRange-time.Second), now, now); err != ErrRangeTooLarge {
		t.Errorf("too wide = %v", err)
	}
	if _, err := window(now.Add(-MaxRange), now, now); err != nil {
		t.Errorf("exactly max = %v", err)
	}
}

func TestParseQuery(t *testing.T) {
	if _, _, f, err := parseQuery(""); err != nil || f != "json" {
		t.Errorf("empty = %v %v", f, err)
	}
	if from, to, f, err := parseQuery("from=2026-10-01T00:00:00Z&to=2026-10-02T00:00:00Z&format=csv"); err != nil || f != "csv" || from.IsZero() || to.IsZero() {
		t.Errorf("full = %v %v %v %v", from, to, f, err)
	}
	for _, bad := range []string{"format=xml", "from=yesterday", "x=1", "format=csv&format=json", "from=2026-10-01", "%zz"} {
		if _, _, _, err := parseQuery(bad); err != ErrInvalid {
			t.Errorf("%q = %v", bad, err)
		}
	}
}

func unitGet(h http.Handler, ctx context.Context, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAccessOrder(t *testing.T) {
	on := func(context.Context) bool { return true }
	off := func(context.Context) bool { return false }
	base, _ := tenancy.WithTenant(context.Background(), unitTenant)
	as := func(role string) context.Context {
		return WithActor(base, Actor{PrincipalID: unitPrincipal, Role: role, RequestID: unitRequest})
	}
	const target = "/v1/compliance/report"
	cases := []struct {
		name string
		svc  *Service
		ctx  context.Context
		want int
	}{
		{"pack off", NewService(nil, WithPack(off)), as("auditor"), 404},
		{"no pack option", NewService(nil), as("auditor"), 404},
		{"anonymous", NewService(nil, WithPack(on)), base, 401},
		{"no tenant", NewService(nil, WithPack(on)), WithActor(context.Background(), Actor{PrincipalID: unitPrincipal, Role: "auditor", RequestID: unitRequest}), 401},
		{"no audit.read", NewService(nil, WithPack(on)), as("reviewer"), 403},
		{"no database", NewService(nil, WithPack(on)), as("auditor"), 503},
	}
	for _, c := range cases {
		if rec := unitGet(NewHandler(c.svc), c.ctx, target); rec.Code != c.want {
			t.Errorf("%s = %d %s", c.name, rec.Code, rec.Body.String())
		}
	}
	// Authorization precedes validation: a caller without access gets 403, not 400.
	if rec := unitGet(NewHandler(NewService(nil, WithPack(on))), as("reviewer"), target+"?format=xml"); rec.Code != 403 {
		t.Errorf("forbidden+invalid = %d", rec.Code)
	}
	if rec := unitGet(NewHandler(NewService(nil, WithPack(on))), as("auditor"), target+"?format=xml"); rec.Code != 400 {
		t.Errorf("invalid = %d", rec.Code)
	}
	if rec := unitGet(NewHandler(NewService(nil, WithPack(on))), as("auditor"), "/v1/compliance/other"); rec.Code != 404 {
		t.Errorf("other path = %d", rec.Code)
	}
}

func TestAttestationActionMatchesInvoke(t *testing.T) {
	if AttestationDeniedAction != invoke.DeniedAction {
		t.Fatalf("%q != %q", AttestationDeniedAction, invoke.DeniedAction)
	}
}

const documentPath = "../../../../docs/product/assurance-evidence-index.md"

func TestEvidenceSnapshotMatchesDocument(t *testing.T) {
	doc, err := os.ReadFile(documentPath)
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("docs/product/assurance-evidence-index.md absent (published tree)")
	}
	if err != nil {
		t.Fatal(err)
	}
	want, err := ParseEvidenceIndex(string(doc))
	if err != nil {
		t.Fatal(err)
	}
	if *updateSnapshot {
		raw, _ := json.MarshalIndent(want, "", "  ")
		if err = os.WriteFile("evidence_snapshot.json", append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	gj, _ := json.Marshal(got)
	wj, _ := json.Marshal(want)
	if string(gj) != string(wj) {
		t.Fatal("evidence_snapshot.json is out of date: run go test -run TestEvidenceSnapshotMatchesDocument -update-snapshot")
	}
	if len(got.Rows) < 20 {
		t.Fatalf("rows = %d", len(got.Rows))
	}
}

func TestFutureToIsClampedToNow(t *testing.T) {
	now := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	w, err := window(now.Add(-time.Hour), now.Add(72*time.Hour), now)
	if err != nil || !w.To.Equal(now) {
		t.Fatalf("window = %v %v", w, err)
	}
}

func TestSignedReportVerifiesWithThePublicKey(t *testing.T) {
	signer, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("5a", 32)))
	if err != nil {
		t.Fatal(err)
	}
	r, err := seal(sampleBody(), signer)
	if err != nil || r.Signature == nil {
		t.Fatalf("seal: %v signature %v", err, r.Signature)
	}
	if r.Signature.KeyID != signer.KeyID() || r.Signature.Algorithm != "ed25519" {
		t.Fatalf("signature = %+v", r.Signature)
	}
	raw, _ := canonical(r.Body)
	pub := signer.PublicKey()
	if !decisionlog.VerifyBytes(pub, SignatureDomain, raw, r.Signature.Value) {
		t.Fatal("the public key does not verify the signed report")
	}
	changed := append([]byte(nil), raw...)
	changed[len(changed)/2] ^= 0x01
	if decisionlog.VerifyBytes(pub, SignatureDomain, changed, r.Signature.Value) {
		t.Fatal("a report with one byte changed verifies")
	}
	if decisionlog.VerifyBytes(pub, "ent-harness/other/v1", raw, r.Signature.Value) {
		t.Fatal("the signature verifies under another domain")
	}
}

func TestVerifyReportReasons(t *testing.T) {
	signer, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("5a", 32)))
	if err != nil {
		t.Fatal(err)
	}
	other, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("6b", 32)))
	if err != nil {
		t.Fatal(err)
	}
	ring := decisionlog.OneKeyVerdictKeyring(signer.PublicKey())
	signed, err := seal(sampleBody(), signer)
	if err != nil {
		t.Fatal(err)
	}
	// What an auditor holds is the JSON the server returned: verify the decoded copy.
	var held Report
	raw, _ := json.Marshal(signed)
	if err = json.Unmarshal(raw, &held); err != nil {
		t.Fatal(err)
	}
	got, err := verifyReport(held, ring)
	if want := (Verification{Valid: true, KeyID: signer.KeyID(), Reason: "verified"}); err != nil || got != want {
		t.Fatalf("signed = %+v %v, want %+v", got, err, want)
	}
	tampered := held
	tampered.Decisions.Total++
	if got, _ = verifyReport(tampered, ring); got.Valid || got.Reason != ReasonManifestMismatch {
		t.Errorf("tampered body = %+v", got)
	}
	tampered = held
	tampered.ManifestSHA256 = strings.Repeat("0", 64)
	if got, _ = verifyReport(tampered, ring); got.Valid || got.Reason != ReasonManifestMismatch {
		t.Errorf("tampered manifest = %+v", got)
	}
	// A body and digest changed together still fail: the signature covers the body.
	tampered = held
	tampered.Decisions.Total++
	tampered, _ = func() (Report, error) { r, e := seal(tampered.Body, nil); return r, e }()
	tampered.Signature = held.Signature
	if got, _ = verifyReport(tampered, ring); got.Valid || got.Reason != "invalid_signature" {
		t.Errorf("rehashed body = %+v", got)
	}
	if got, _ = verifyReport(held, decisionlog.OneKeyVerdictKeyring(other.PublicKey())); got.Valid || got.Reason != "unknown_key" {
		t.Errorf("key not in the keyring = %+v", got)
	}
	unsigned, _ := seal(sampleBody(), nil)
	if got, err = verifyReport(unsigned, ring); err != nil || got.Valid || got.Reason != ReasonUnsigned || got.KeyID != "" {
		t.Errorf("unsigned = %+v %v", got, err)
	}
}

func unitPost(h http.Handler, ctx context.Context, target, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body)).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestVerifyRouteAccessOrder(t *testing.T) {
	on := func(context.Context) bool { return true }
	base, _ := tenancy.WithTenant(context.Background(), unitTenant)
	as := func(role string) context.Context {
		return WithActor(base, Actor{PrincipalID: unitPrincipal, Role: role, RequestID: unitRequest})
	}
	const target = "/v1/compliance/report/verify"
	svc := NewService(nil, WithPack(on))
	for name, c := range map[string]struct {
		svc    *Service
		ctx    context.Context
		target string
		body   string
		want   int
	}{
		"pack off":      {NewService(nil), as("auditor"), target, "{}", 404},
		"anonymous":     {svc, base, target, "{}", 401},
		"no audit.read": {svc, as("reviewer"), target, "not json", 403},
		"not json":      {svc, as("auditor"), target, "not json", 400},
		"query":         {svc, as("auditor"), target + "?x=1", "{}", 400},
		"no database":   {svc, as("auditor"), target, "{}", 503},
	} {
		if rec := unitPost(NewHandler(c.svc), c.ctx, c.target, c.body); rec.Code != c.want {
			t.Errorf("%s = %d %s", name, rec.Code, rec.Body.String())
		}
	}
	// The old GET route is gone.
	if rec := unitGet(NewHandler(svc), as("auditor"), target); rec.Code != 404 && rec.Code != 405 {
		t.Errorf("GET verify = %d", rec.Code)
	}
}

// TestVerifyPostedIsValidOnlyForTheSignedDocument: what the auditor posted must be exactly the
// document the server returned. Members the schema does not hold, duplicate or case-variant keys and a changed
// algorithm all leave every figure unchanged as Go reads it, and must still not verify.
func TestVerifyPostedIsValidOnlyForTheSignedDocument(t *testing.T) {
	signer, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("5a", 32)))
	if err != nil {
		t.Fatal(err)
	}
	ring := decisionlog.OneKeyVerdictKeyring(signer.PublicKey())
	signed, err := seal(sampleBody(), signer)
	if err != nil {
		t.Fatal(err)
	}
	served, _ := json.Marshal(signed)
	good := string(served)
	check := func(name, doc string, wantValid bool) {
		t.Helper()
		_, v, err := verifyPosted([]byte(doc), ring)
		if err != nil || v.Valid != wantValid {
			t.Errorf("%s: valid=%v reason=%s err=%v, want valid=%v", name, v.Valid, v.Reason, err, wantValid)
		}
	}
	check("the document as served", good, true)
	check("re-indented by a person", strings.Replace(good, `{"version"`, "{\n  \"version\"", 1), true)
	for name, doc := range map[string]string{
		"extra top-level member": strings.Replace(good, `{"version"`, `{"auditor_note":"all 3 decisions were denied","version"`, 1),
		"extra nested member":    strings.Replace(good, `"decisions":{`, `"decisions":{"denied_unlogged":40,`, 1),
		"duplicate key":          strings.Replace(good, `"decisions":{"total":3`, `"decisions":{"total":99,"total":3`, 1),
		"case-variant key":       strings.Replace(good, `"decisions":{"total":3`, `"decisions":{"TOTAL":99,"total":3`, 1),
		"case-variant name":      strings.Replace(good, `"granted":1`, `"GRANTED":1`, 1),
		"duplicate tenant_id":    strings.Replace(good, `"tenant_id":"`+unitTenant+`"`, `"tenant_id":"other","tenant_id":"`+unitTenant+`"`, 1),
		"changed algorithm":      strings.Replace(good, `"algorithm":"ed25519"`, `"algorithm":"none"`, 1),
		"extra signature member": strings.Replace(good, `"algorithm":"ed25519"`, `"algorithm":"ed25519","note":"x"`, 1),
	} {
		if doc == good {
			t.Fatalf("%s: the probe changed nothing", name)
		}
		check(name, doc, false)
	}
}

// TestVerifyReportKeyringReasons: a retired key still verifies while the report's window ended before its
// not_after, and does not after it (the wiring of Window.To into the keyring).
func TestVerifyReportKeyringReasons(t *testing.T) {
	retired, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("5a", 32)))
	if err != nil {
		t.Fatal(err)
	}
	active, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("6b", 32)))
	if err != nil {
		t.Fatal(err)
	}
	ring := func(notAfter string) *decisionlog.VerdictKeyring {
		entry := func(s *decisionlog.VerdictSigner, status, extra string) string {
			return `{"key_id":"` + s.KeyID() + `","public_key":"` + hex.EncodeToString(s.PublicKey()) + `","status":"` + status + `"` + extra + `}`
		}
		k, err := decisionlog.ParseVerdictKeyring([]byte(`{"keys":[` + entry(active, "active", "") + `,` + entry(retired, "retired", `,"not_after":"`+notAfter+`"`) + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	body := sampleBody() // the window ends 2026-10-02T00:00:00Z
	for name, c := range map[string]struct {
		signer   *decisionlog.VerdictSigner
		notAfter string
		reason   string
		valid    bool
	}{
		"retired, window ended before not_after": {retired, "2026-10-03T00:00:00Z", "retired_key", true},
		"retired, window ended after not_after":  {retired, "2026-10-01T12:00:00Z", "key_expired", false},
		"active":                                 {active, "2026-10-03T00:00:00Z", "verified", true},
	} {
		r, err := seal(body, c.signer)
		if err != nil {
			t.Fatal(err)
		}
		if v, err := verifyReport(r, ring(c.notAfter)); err != nil || v.Reason != c.reason || v.Valid != c.valid {
			t.Errorf("%s = %+v %v", name, v, err)
		}
	}
}

func TestEvidenceSnapshotIsPublic(t *testing.T) {
	idx, err := Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if idx.Source != EvidenceSource {
		t.Errorf("source = %q, want %q", idx.Source, EvidenceSource)
	}
	if len(idx.Rows) != 21 {
		t.Fatalf("rows = %d, want 21", len(idx.Rows))
	}
	groups := map[string]int{}
	for _, r := range idx.Rows {
		groups[r.Gate]++
		if !publicKeyPattern.MatchString(r.Key) || r.Key == "technical_gate" {
			t.Errorf("row %s/%s: key is not a public control name", r.Gate, r.Key)
		}
		statuses := [4]string{r.Development, r.Staging, r.HybridDP, r.Production}
		for _, st := range statuses {
			if st != statusEvidenced && st != statusNotEvidenced {
				t.Errorf("row %s/%s status %q", r.Gate, r.Key, st)
			}
		}
		if r.NotEvidenced != reasonFor(statuses) {
			t.Errorf("row %s/%s reason = %q, want %q", r.Gate, r.Key, r.NotEvidenced, reasonFor(statuses))
		}
		if r.Evidence != "" || r.QAAcceptance != "" || r.Task != "" {
			t.Errorf("row %s/%s: evidence %q, qa_acceptance %q, task %q must be empty", r.Gate, r.Key, r.Evidence, r.QAAcceptance, r.Task)
		}
		for _, v := range []string{r.Gate, r.Key, r.Development, r.Staging, r.HybridDP, r.Production, r.NotEvidenced} {
			for _, bad := range []string{"G-P", "QA", "bind", "acceptance", "task", "/"} {
				if strings.Contains(v, bad) {
					t.Errorf("row %s/%s: value %q contains %q", r.Gate, r.Key, v, bad)
				}
			}
		}
	}
	if groups["sovereign"] != 12 || groups["operational_readiness"] != 9 || len(groups) != 2 {
		t.Errorf("groups = %v, want 12 sovereign and 9 operational_readiness", groups)
	}
}

// TestEvidenceIndexFieldsAreSigned checks that every field of every evidence_index row is covered by the report
// signature: changing any one makes verifyReport answer manifest_mismatch.
func TestEvidenceIndexFieldsAreSigned(t *testing.T) {
	idx, err := Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("5a", 32)))
	if err != nil {
		t.Fatal(err)
	}
	ring := decisionlog.OneKeyVerdictKeyring(signer.PublicKey())
	body := sampleBody()
	body.EvidenceIndex = idx
	signed, err := seal(body, signer)
	if err != nil {
		t.Fatal(err)
	}
	var held Report
	raw, _ := json.Marshal(signed)
	if err = json.Unmarshal(raw, &held); err != nil {
		t.Fatal(err)
	}
	if v, err := verifyReport(held, ring); err != nil || !v.Valid {
		t.Fatalf("the sealed report does not verify: %+v %v", v, err)
	}
	fields := map[string]func(r *EvidenceRow){
		"gate": func(r *EvidenceRow) { r.Gate += "x" }, "key": func(r *EvidenceRow) { r.Key += "x" },
		"task": func(r *EvidenceRow) { r.Task += "x" }, "evidence": func(r *EvidenceRow) { r.Evidence += "x" },
		"qa_acceptance": func(r *EvidenceRow) { r.QAAcceptance += "x" }, "development": func(r *EvidenceRow) { r.Development += "x" },
		"staging": func(r *EvidenceRow) { r.Staging += "x" }, "hybrid_dp": func(r *EvidenceRow) { r.HybridDP += "x" },
		"production": func(r *EvidenceRow) { r.Production += "x" }, "not_evidenced_because": func(r *EvidenceRow) { r.NotEvidenced += "x" },
	}
	for i := range held.EvidenceIndex.Rows {
		for name, change := range fields {
			tampered := held
			tampered.EvidenceIndex.Rows = append([]EvidenceRow(nil), held.EvidenceIndex.Rows...)
			change(&tampered.EvidenceIndex.Rows[i])
			if v, _ := verifyReport(tampered, ring); v.Valid || v.Reason != ReasonManifestMismatch {
				t.Errorf("row %d field %s: changed report = %+v", i, name, v)
			}
		}
	}
	unsigned, _ := seal(body, nil)
	if v, _ := verifyReport(unsigned, ring); v.Reason != ReasonUnsigned {
		t.Errorf("unsigned = %+v", v)
	}
}

func evidenceFixture(rows ...string) string {
	head := "intro\n<!-- assurance-index:begin generated -->\n" +
		"| Gate | Key | Task | Evidence | Acceptance | Development | Staging | Hybrid DP | Production | Not evidenced because |\n" +
		"|---|---|---|---|---|---|---|---|---|---|\n"
	return head + strings.Join(rows, "\n") + "\n<!-- assurance-index:end -->\ntail\n"
}

// documentGroup is the assurance document's name for the group the report serves as public: the one key of
// publicGroups with that value. The tests take the document's names from the parser's own map.
func documentGroup(t *testing.T, public string) string {
	t.Helper()
	var names []string
	for name, served := range publicGroups {
		if served == public {
			names = append(names, name)
		}
	}
	if len(names) != 1 {
		t.Fatalf("publicGroups has %d document names for %q, want 1", len(names), public)
	}
	return names[0]
}

func TestParseEvidenceIndexServesPublicNames(t *testing.T) {
	sovereign, readiness := documentGroup(t, "sovereign"), documentGroup(t, "operational_readiness")
	const junk = "task-99 | `records/example/evidence.json` | `notes/example.md` | "
	rows := []string{
		"| " + sovereign + " | `toolchain_pin` | " + junk + "not_evidenced | not_evidenced | not_evidenced | not_evidenced | acceptance missing; binding open in A99 (#9999) |",
		"| " + sovereign + " | `data_placement` | " + junk + "evidenced | evidenced | not_evidenced | not_evidenced | staging only |",
		"| " + sovereign + " | `technical_gate` | " + junk + "evidenced | not_evidenced | not_evidenced | not_evidenced | blocked by #999 |",
		"| " + readiness + " | `scim` | " + junk + "evidenced | evidenced | evidenced | evidenced | |",
		"| " + readiness + " | `paging` | " + junk + "evidenced | evidenced | evidenced | not_evidenced | production pending |",
	}
	doc := evidenceFixture(rows...)
	idx, err := ParseEvidenceIndex(doc)
	if err != nil {
		t.Fatal(err)
	}
	type want struct{ gate, key, dev, stg, hyb, prod, reason string }
	wants := []want{
		{"sovereign", "toolchain_pin", "not_evidenced", "not_evidenced", "not_evidenced", "not_evidenced", "not yet evidenced in any environment"},
		{"sovereign", "data_placement", "evidenced", "evidenced", "not_evidenced", "not_evidenced", "not yet evidenced in a hybrid data plane or production"},
		{"sovereign", "technical_suite", "evidenced", "not_evidenced", "not_evidenced", "not_evidenced", "not yet evidenced in staging, a hybrid data plane or production"},
		{"operational_readiness", "scim", "evidenced", "evidenced", "evidenced", "evidenced", ""},
		{"operational_readiness", "paging", "evidenced", "evidenced", "evidenced", "not_evidenced", "not yet evidenced in production"},
	}
	if len(idx.Rows) != len(wants) {
		t.Fatalf("rows = %d", len(idx.Rows))
	}
	for i, w := range wants {
		r := idx.Rows[i]
		got := want{r.Gate, r.Key, r.Development, r.Staging, r.HybridDP, r.Production, r.NotEvidenced}
		if got != w {
			t.Errorf("row %d = %+v, want %+v", i, got, w)
		}
		if r.Evidence != "" || r.QAAcceptance != "" || r.Task != "" {
			t.Errorf("row %d: evidence %q, qa_acceptance %q, task %q must be empty", i, r.Evidence, r.QAAcceptance, r.Task)
		}
	}
	if idx.Source != "assurance-evidence-index" {
		t.Errorf("source = %q", idx.Source)
	}
	sum := sha256.Sum256([]byte(doc[strings.Index(doc, "<!-- assurance-index:begin"):strings.Index(doc, "<!-- assurance-index:end")]))
	if idx.SourceSHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("source_sha256 = %q", idx.SourceSHA256)
	}
}

func TestParseEvidenceIndexFailsClosed(t *testing.T) {
	sovereign := documentGroup(t, "sovereign")
	row := func(group, key, status string) string {
		return "| " + group + " | `" + key + "` | t | e | q | evidenced | " + status + " | not_evidenced | not_evidenced | reason |"
	}
	for _, c := range []struct{ name, row, want string }{
		{"group", row("G-X1", "scim", "evidenced"), "assurance index row names a group with no public name"},
		{"key", row(sovereign, "Bad-Key", "evidenced"), "assurance index row has a key that is not a public control name"},
		{"ticket status", row(sovereign, "scim", "#999"), "assurance index row has a status other than evidenced or not_evidenced"},
		{"partial status", row(sovereign, "scim", "partial"), "assurance index row has a status other than evidenced or not_evidenced"},
	} {
		_, err := ParseEvidenceIndex(evidenceFixture(c.row))
		if err == nil || err.Error() != c.want {
			t.Errorf("%s: error = %v, want %q", c.name, err, c.want)
		}
	}
	if _, err := ParseEvidenceIndex("no markers"); err == nil || err.Error() != "assurance index markers not found" {
		t.Errorf("no markers: %v", err)
	}
	if _, err := ParseEvidenceIndex(evidenceFixture()); err == nil || err.Error() != "assurance index has no rows" {
		t.Errorf("no rows: %v", err)
	}
	if _, err := ParseEvidenceIndex(evidenceFixture("| " + sovereign + " | `scim` | only | three |")); err == nil || err.Error() != "assurance index row has the wrong column count" {
		t.Errorf("wrong columns: %v", err)
	}
}

func TestEvidenceSnapshotKeepsMeaning(t *testing.T) {
	idx, err := Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Rows) < 21 {
		t.Fatalf("rows = %d", len(idx.Rows))
	}
	seen := map[string]bool{}
	for _, r := range idx.Rows {
		if r.Gate == "" || r.Key == "" || r.Development == "" || r.Staging == "" || r.HybridDP == "" || r.Production == "" {
			t.Errorf("row %s/%s has an empty field", r.Gate, r.Key)
		}
		for _, st := range []string{r.Development, r.Staging, r.HybridDP, r.Production} {
			if st != "evidenced" && st != "not_evidenced" {
				t.Errorf("row %s/%s status %q", r.Gate, r.Key, st)
			}
		}
		if r.Development == "not_evidenced" && r.NotEvidenced == "" {
			t.Errorf("row %s/%s has no reason", r.Gate, r.Key)
		}
		if id := r.Gate + "/" + r.Key; seen[id] {
			t.Errorf("duplicate key %s", id)
		} else {
			seen[id] = true
		}
	}
}
