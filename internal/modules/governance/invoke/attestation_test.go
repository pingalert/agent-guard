package invoke

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/qualification"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	attQual1     = "01999999-0000-7000-8000-0000000a7001"
	attQual2     = "01999999-0000-7000-8000-0000000a7002"
	attForeign   = "01999999-0000-7000-8000-0000000000f2"
	attBenchmark = "01999999-0000-7000-8000-0000000a7b01"
	attDataset   = "01999999-0000-7000-8000-0000000a7d01"
	attRubric    = "01999999-0000-7000-8000-0000000a7c01"
)

// ---- signed public evidence (built at run time: no key-shaped literal in source)

func attSeed(label string) ed25519.PrivateKey {
	sum := sha256.Sum256([]byte("agent-guard/test/invoke-attestation/" + label))
	return ed25519.NewKeyFromSeed(sum[:])
}

var (
	attTrusted   = attSeed("trusted")
	attRevoked   = attSeed("revoked")
	attUntrusted = attSeed("untrusted")
)

func attRing(t *testing.T) qualification.Keyring {
	t.Helper()
	ring := qualification.Keyring{Schema: qualification.KeyringSchema}
	for key, status := range map[*ed25519.PrivateKey]string{&attTrusted: qualification.KeyActive, &attRevoked: qualification.KeyRevoked} {
		pub := key.Public().(ed25519.PublicKey)
		ring.Keys = append(ring.Keys, qualification.KeyringKey{KeyID: qualification.KeyID(pub), PublicKey: hex.EncodeToString(pub), Status: status})
	}
	sort.Slice(ring.Keys, func(i, j int) bool { return ring.Keys[i].KeyID < ring.Keys[j].KeyID })
	raw, err := json.Marshal(ring)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := qualification.ParseKeyring(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func attDigest(label string) string {
	sum := sha256.Sum256([]byte(label))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// attSubject is the subject AGP runs in these tests.
func attSubject() qualification.Subject {
	return qualification.Subject{SubjectDigest: "sha256:" + strings.Repeat("1", 64), ConfigDigest: "sha256:" + strings.Repeat("2", 64),
		ModelDigest: attDigest("model"), PromptDigest: attDigest("prompt"), ToolDigest: attDigest("tool"), PolicyDigest: attDigest("policy")}
}

func attFingerprint(t *testing.T) string {
	t.Helper()
	fp, err := attSubject().Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

// attEvidence overrides the default attested statement (see testdata/attestation-matrix.json).
type attEvidence struct {
	Purpose       string `json:"purpose"`
	Environment   string `json:"environment"`
	Coverage      string `json:"coverage"`
	State         string `json:"state"`
	Subject       string `json:"subject"`
	Version       string `json:"version"`
	Tenant        string `json:"tenant"`
	Key           string `json:"key"`
	FlipSignature bool   `json:"flip_signature"`
	Current       *bool  `json:"current"`
	Revoked       bool   `json:"revoked"`
	IssuedIn      *int   `json:"issued_in_hours"`
	ExpiresIn     *int   `json:"expires_in_hours"`
}

func attResponse(t *testing.T, qid string, now time.Time, ev attEvidence) []byte {
	t.Helper()
	or := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	subject := attSubject()
	switch ev.Subject {
	case "model":
		subject.ModelDigest = attDigest("other-model")
	case "config":
		subject.ConfigDigest = attDigest("other-config")
	}
	version, tenant := unitVersion, unitTenant
	if ev.Version == "other" {
		version = otherVersion
	}
	if ev.Tenant == "other" {
		tenant = attForeign
	}
	issued, expires := now.Add(-time.Hour), now.Add(240*time.Hour)
	if ev.IssuedIn != nil {
		issued = now.Add(time.Duration(*ev.IssuedIn) * time.Hour)
	}
	if ev.ExpiresIn != nil {
		expires = now.Add(time.Duration(*ev.ExpiresIn) * time.Hour)
	}
	st, err := qualification.BuildStatement(qid, tenant, version, or(ev.State, qualification.StateQualified), qualification.EvidenceEnvelopeV1{
		SubjectDigest: subject.SubjectDigest, ConfigDigest: subject.ConfigDigest, ModelDigest: subject.ModelDigest,
		PromptDigest: subject.PromptDigest, ToolDigest: subject.ToolDigest, PolicyDigest: subject.PolicyDigest,
		Purpose: or(ev.Purpose, "evaluate"), Environment: or(ev.Environment, "local"), CoverageMode: or(ev.Coverage, qualification.CoverageFull),
		BenchmarkVersionID: attBenchmark, DatasetVersionID: attDataset, RubricVersionID: attRubric, GraderVersions: []string{"exact_match"},
		Issuer: qualification.DefaultIssuer, IssuedAt: issued, ExpiresAt: expires})
	if err != nil {
		t.Fatal(err)
	}
	key := attTrusted
	switch ev.Key {
	case "revoked":
		key = attRevoked
	case "untrusted":
		key = attUntrusted
	}
	att, err := qualification.Sign(st, key)
	if err != nil {
		t.Fatal(err)
	}
	sig := att.Signature
	if ev.FlipSignature {
		last := "0"
		if strings.HasSuffix(sig, "0") {
			last = "1"
		}
		sig = sig[:len(sig)-1] + last
	}
	current := true
	if ev.Current != nil {
		current = *ev.Current
	}
	resp := qualification.AttestationResponseV1{QualificationID: qid, Statement: json.RawMessage(att.Statement), Algorithm: qualification.Algorithm,
		KeyID: att.KeyID, Signature: sig, Current: current, Revoked: ev.Revoked}
	if ev.Revoked {
		at := now.Add(-time.Minute)
		resp.RevokedAt = &at
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// attServer is the public GET /v1/qualifications/{id}/attestation endpoint (and, for the
// integration test, GET /v1/qualifications?agent_version_id=).
type attServer struct {
	mu      sync.Mutex
	serve   map[string]string
	bodies  map[string][]byte
	list    []byte
	fetches map[string]int
	auth    string
}

func newAttServer(t *testing.T) (*attServer, *httptest.Server) {
	t.Helper()
	s := &attServer{serve: map[string]string{}, bodies: map[string][]byte{}, fetches: map[string]int{}}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return s, srv
}

func (s *attServer) set(qid, mode string, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.serve[qid], s.bodies[qid] = mode, body
}

func (s *attServer) count(qid string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fetches[qid]
}

func (s *attServer) total() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, v := range s.fetches {
		n += v
	}
	return n
}

func (s *attServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.auth = r.Header.Get("Authorization")
	if r.Method == http.MethodGet && r.URL.Path == "/v1/qualifications" {
		list := s.list
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(list)
		return
	}
	qid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/qualifications/"), "/attestation")
	s.fetches[qid]++
	mode, body := s.serve[qid], s.bodies[qid]
	s.mu.Unlock()
	if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/attestation") {
		http.NotFound(w, r)
		return
	}
	switch mode {
	case "ok":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	case "malformed":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"qualification_id":"` + qid + `","statement":{}}`))
	case "forbidden":
		w.WriteHeader(http.StatusForbidden)
	case "server_error":
		w.WriteHeader(http.StatusInternalServerError)
	case "hang":
		<-r.Context().Done()
	default:
		http.NotFound(w, r)
	}
}

func attClient(t *testing.T, srv *httptest.Server, now time.Time) *qualification.Client {
	t.Helper()
	client, err := qualification.NewClient(qualification.Config{BaseURL: srv.URL, HTTPClient: srv.Client(), Keyring: attRing(t),
		Authorize: func(_ context.Context, r *http.Request) error {
			r.Header.Set("Authorization", "Bearer forwarded-caller")
			return nil
		},
		Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func fixedSubject(t *testing.T) SubjectResolver {
	return SubjectResolverFunc(func(_ context.Context, req StartRequest) (qualification.Subject, error) {
		if req.AgentVersionID != unitVersion {
			t.Errorf("subject resolved for %s", req.AgentVersionID)
		}
		return attSubject(), nil
	})
}

// spyAuditDB opens the scripted SQL spy of this test (qualify_test.go), so AuditDenials runs
// its real audit append and the statement can be inspected.
func spyAuditDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("invoke-spy", t.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

type deniedRow struct {
	Action, Resource, Outcome string
	Payload                   map[string]any
}

func deniedAudits(t *testing.T, e *env) []deniedRow {
	t.Helper()
	var out []deniedRow
	for _, stmt := range e.db.inserts("audit_events") {
		if stmt.args[4].Value != DeniedAction {
			continue
		}
		row := deniedRow{Action: stmt.args[4].Value.(string), Resource: stmt.args[5].Value.(string), Outcome: stmt.args[6].Value.(string)}
		var raw []byte
		switch v := stmt.args[10].Value.(type) {
		case []byte:
			raw = v
		case string:
			raw = []byte(v)
		default:
			b, _ := json.Marshal(v)
			raw = b
		}
		if err := json.Unmarshal(raw, &row.Payload); err != nil {
			t.Fatalf("denial payload %s: %v", raw, err)
		}
		out = append(out, row)
	}
	return out
}

func runInsertCount(e *env) int {
	return len(e.db.inserts("agent_runs")) + len(e.db.inserts("outbox_events"))
}

func attRunBody(environment string) string {
	return `{"agent_version_id":"` + unitVersion + `","purpose":"evaluate","environment":"` + environment + `"}`
}

type matrixCase struct {
	Name           string      `json:"name"`
	Serve          string      `json:"serve"`
	RunEnvironment string      `json:"run_environment"`
	Evidence       attEvidence `json:"evidence"`
	WantStatus     int         `json:"want_status"`
	WantCode       string      `json:"want_code"`
	WantReason     string      `json:"want_reason"`
	WantFetches    int         `json:"want_fetches"`
}

type matrixFile struct {
	Now   time.Time    `json:"now"`
	Cases []matrixCase `json:"cases"`
}

func loadMatrix(t *testing.T) matrixFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "attestation-matrix.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m matrixFile
	if err = json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Cases) < 20 || m.Now.IsZero() {
		t.Fatal("attestation matrix is empty")
	}
	return m
}

func admitted(now time.Time, ids ...string) []Qualification {
	var out []Qualification
	for _, id := range ids {
		out = append(out, Qualification{ID: id, AgentVersionID: unitVersion, BenchmarkVersionID: attBenchmark, State: StateQualified,
			ExpiresAt: now.Add(240 * time.Hour), Current: true})
	}
	return out
}

// attEnv is the qualify_test.go spy environment with the real checker registered over the real
// public client (and its cache) against the attestation server.
func attEnv(t *testing.T, now time.Time, heads []Qualification, timeout time.Duration) (*env, *attServer) {
	t.Helper()
	e := newEnv(t, envConfig{promotion: "on", reader: "on", core: true, items: heads, now: now})
	server, srv := newAttServer(t)
	cache, err := NewCachedVerifier(attClient(t, srv, now), DefaultCacheTTL, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	checker, err := NewChecker(CheckerConfig{Verifier: cache, Subjects: fixedSubject(t), Denials: AuditDenials{DB: spyAuditDB(t)},
		Timeout: timeout, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	RegisterAttestationChecker(checker)
	return e, server
}

// TestAttestationStatusMismatchMatrixFailedPrecondition drives every matrix case through POST
// /v1/agents/{id}/runs: valid evidence starts the run; missing, stale, revoked, expired,
// unverifiable, fingerprint-, purpose-, environment- or coverage-mismatched and BLOCKED evidence
// is 412 FAILED_PRECONDITION, and evidence that cannot be fetched (error or timeout) is 503,
// before the run row, its audit row or its event is written and before the model is called.
// Each denial is audited with its reason.
func TestAttestationStatusMismatchMatrixFailedPrecondition(t *testing.T) {
	m := loadMatrix(t)
	seen := map[string]bool{}
	for _, c := range m.Cases {
		t.Run(c.Name, func(t *testing.T) {
			e, server := attEnv(t, m.Now, admitted(m.Now, attQual1), 300*time.Millisecond)
			server.set(attQual1, c.Serve, attResponse(t, attQual1, m.Now, c.Evidence))
			environment := c.RunEnvironment
			if environment == "" {
				environment = "local"
			}
			rec := callAs(t, e.runs, http.MethodPost, "/v1/agents/"+unitAgent+"/runs", "operator", "att-"+c.Name, attRunBody(environment))
			e.model.afterStart(rec)
			if c.WantStatus == http.StatusCreated {
				if rec.Code != http.StatusCreated || e.model.calls != 1 || len(e.db.inserts("agent_runs")) != 1 {
					t.Fatalf("status = %d model calls = %d body %s", rec.Code, e.model.calls, rec.Body.String())
				}
			} else {
				assertErr(t, rec, c.WantStatus, c.WantCode)
				if runInsertCount(e) != 0 || e.model.calls != 0 {
					t.Fatalf("denied start wrote %d run/event rows, model calls %d", runInsertCount(e), e.model.calls)
				}
			}
			if got := server.count(attQual1); got != c.WantFetches {
				t.Fatalf("attestation fetches = %d, want %d", got, c.WantFetches)
			}
			if server.auth != "Bearer forwarded-caller" {
				t.Fatalf("evidence fetched without the caller's credentials: %q", server.auth)
			}
			denials := deniedAudits(t, e)
			if c.WantReason == ReasonCurrent {
				if len(denials) != 0 {
					t.Fatalf("admitted start audited a denial: %+v", denials)
				}
				return
			}
			if len(denials) != 1 {
				t.Fatalf("denial audit rows = %d", len(denials))
			}
			d := denials[0]
			refs, _ := d.Payload["attestation_refs"].([]any)
			if d.Resource != "agent_run" || d.Outcome != "denied" || d.Payload["reason"] != c.WantReason || d.Payload["purpose"] != "evaluate" ||
				d.Payload["environment"] != environment || len(refs) != 1 || refs[0] != qualification.AttestationRef(unitTenant, attQual1) {
				t.Fatalf("denial audit = %+v, want reason %s", d, c.WantReason)
			}
			if raw, _ := json.Marshal(d.Payload); strings.Contains(string(raw), attQual1) || strings.Contains(string(raw), unitVersion) {
				t.Fatalf("denial audit leaks identifiers: %s", raw)
			}
			seen[c.WantReason] = true
		})
	}
	for _, reason := range []string{ReasonMissing, ReasonStale, ReasonExpired, ReasonRevoked, ReasonUnverifiable, ReasonFingerprintMismatch,
		ReasonScopeMismatch, ReasonStateNotQualified, ReasonUnavailable} {
		if !seen[reason] {
			t.Errorf("matrix has no passing denial case for %s", reason)
		}
	}
}

// TestAttestationEveryHeadAndBypasses: one current head among several admits; when none is
// current the first head's reason is reported, and an unfetchable head makes it 503.
// Break-glass and dep.promotion off never fetch evidence.
func TestAttestationEveryHeadAndBypasses(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	path := "/v1/agents/" + unitAgent + "/runs"
	t.Run("one_current_head_admits", func(t *testing.T) {
		e, server := attEnv(t, now, admitted(now, attQual1, attQual2), time.Second)
		server.set(attQual1, "ok", attResponse(t, attQual1, now, attEvidence{Revoked: true}))
		server.set(attQual2, "ok", attResponse(t, attQual2, now, attEvidence{}))
		if rec := callAs(t, e.runs, http.MethodPost, path, "operator", "heads-ok", attRunBody("local")); rec.Code != http.StatusCreated {
			t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("subject_refusal_reason_reaches_the_audit_payload", func(t *testing.T) {
		// through the spy DB, the audit_events insert of the denial carries the
		// resolver's named reason as subject_reason (the recorder-level test above stops short
		// of the written row).
		e, _ := attEnv(t, now, admitted(now, attQual1), time.Second)
		refuse := SubjectResolverFunc(func(context.Context, StartRequest) (qualification.Subject, error) {
			return qualification.Subject{}, namedRefusal{}
		})
		checker, err := NewChecker(CheckerConfig{Verifier: &fakeVerifier{}, Subjects: refuse, Denials: AuditDenials{DB: spyAuditDB(t)},
			Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		RegisterAttestationChecker(checker)
		assertErr(t, callAs(t, e.runs, http.MethodPost, path, "operator", "subject-refused", attRunBody("local")), 503, "ERROR_CODE_V1_UNAVAILABLE")
		if d := deniedAudits(t, e); len(d) != 1 || d[0].Payload["subject_reason"] != "bundle_expired" || d[0].Payload["reason"] != ReasonUnavailable {
			t.Fatalf("denials = %+v", d)
		}
	})
	t.Run("no_current_head_denies_with_first_reason", func(t *testing.T) {
		e, server := attEnv(t, now, admitted(now, attQual1, attQual2), time.Second)
		server.set(attQual1, "ok", attResponse(t, attQual1, now, attEvidence{Revoked: true}))
		server.set(attQual2, "ok", attResponse(t, attQual2, now, attEvidence{Subject: "model"}))
		assertErr(t, callAs(t, e.runs, http.MethodPost, path, "operator", "heads-deny", attRunBody("local")), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
		if d := deniedAudits(t, e); len(d) != 1 || d[0].Payload["reason"] != ReasonRevoked || len(d[0].Payload["attestation_refs"].([]any)) != 2 {
			t.Fatalf("denials = %+v", d)
		}
	})
	t.Run("unfetchable_head_is_unavailable", func(t *testing.T) {
		e, server := attEnv(t, now, admitted(now, attQual1, attQual2), time.Second)
		server.set(attQual1, "ok", attResponse(t, attQual1, now, attEvidence{Revoked: true}))
		server.set(attQual2, "server_error", nil)
		assertErr(t, callAs(t, e.runs, http.MethodPost, path, "operator", "heads-503", attRunBody("local")), 503, "ERROR_CODE_V1_UNAVAILABLE")
		if runInsertCount(e) != 0 {
			t.Fatal("unavailable evidence started a run")
		}
	})
	t.Run("break_glass_fetches_nothing", func(t *testing.T) {
		blocked := []Qualification{{ID: attQual1, AgentVersionID: unitVersion, BenchmarkVersionID: attBenchmark, State: StateBlocked, ExpiresAt: now.Add(time.Hour), Current: true}}
		e, server := attEnv(t, now, blocked, time.Second)
		rec := callAs(t, e.glass, http.MethodPost, glassPath, "operator", "glass-att", glassBody(validGlass(now)))
		if rec.Code != http.StatusCreated || server.total() != 0 || len(deniedAudits(t, e)) != 0 {
			t.Fatalf("status = %d fetches = %d body %s", rec.Code, server.total(), rec.Body.String())
		}
	})
	t.Run("promotion_off_skips_without_500", func(t *testing.T) {
		e := newEnv(t, envConfig{promotion: "off", reader: "on", core: true, now: now})
		server, srv := newAttServer(t)
		checker, err := NewChecker(CheckerConfig{Verifier: attClient(t, srv, now), Subjects: fixedSubject(t), Denials: AuditDenials{DB: spyAuditDB(t)}})
		if err != nil {
			t.Fatal(err)
		}
		RegisterAttestationChecker(checker)
		rec := callAs(t, e.runs, http.MethodPost, path, "operator", "pack-off", attRunBody("local"))
		if rec.Code != http.StatusCreated || server.total() != 0 {
			t.Fatalf("status = %d fetches = %d", rec.Code, server.total())
		}
	})
}

type fakeVerifier struct {
	mu       sync.Mutex
	evidence qualification.Evidence
	err      error
	calls    int
	block    bool
}

func (f *fakeVerifier) Verify(ctx context.Context, id string, want qualification.Expectation) (qualification.Evidence, error) {
	f.mu.Lock()
	f.calls++
	ev, err, block := f.evidence, f.err, f.block
	f.mu.Unlock()
	if block {
		<-ctx.Done()
		return qualification.Evidence{}, ctx.Err()
	}
	return ev, err
}

func goodEvidence(t *testing.T, now time.Time, mode string) qualification.Evidence {
	return qualification.Evidence{QualificationID: attQual1, AgentVersionID: unitVersion, State: qualification.StateQualified,
		Envelope: qualification.EvidenceEnvelopeV1{Fingerprint: attFingerprint(t), Purpose: "evaluate", Environment: "local", CoverageMode: mode,
			ExpiresAt: now.Add(time.Hour)}}
}

func startRequest(now time.Time) StartRequest {
	return StartRequest{TenantID: unitTenant, AgentID: unitAgent, AgentVersionID: unitVersion, Purpose: "evaluate", Environment: "local",
		PrincipalID: unitCaller, Qualifications: admitted(now, attQual1)}
}

// TestAttestationCheckerFailsClosed covers the checker's own fail-closed edges: required
// dependencies, a subject it cannot resolve, verifier errors that are not verdicts, a timeout,
// and evidence the verifier returns that does not answer what was asked.
func TestAttestationCheckerFailsClosed(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	var denials []Denial
	recorder := DenialRecorderFunc(func(_ context.Context, d Denial) error { denials = append(denials, d); return nil })
	build := func(v EvidenceVerifier, s SubjectResolver, timeout time.Duration) *Checker {
		c, err := NewChecker(CheckerConfig{Verifier: v, Subjects: s, Denials: recorder, Timeout: timeout, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for name, cfg := range map[string]CheckerConfig{
		"no_verifier": {Subjects: fixedSubject(t), Denials: recorder}, "no_subjects": {Verifier: &fakeVerifier{}, Denials: recorder},
		"no_denials":       {Verifier: &fakeVerifier{}, Subjects: fixedSubject(t)},
		"timeout_too_long": {Verifier: &fakeVerifier{}, Subjects: fixedSubject(t), Denials: recorder, Timeout: MaxCheckTimeout + time.Second},
		"timeout_negative": {Verifier: &fakeVerifier{}, Subjects: fixedSubject(t), Denials: recorder, Timeout: -time.Second},
	} {
		if _, err := NewChecker(cfg); err == nil {
			t.Errorf("%s: NewChecker accepted", name)
		}
	}
	want := func(t *testing.T, err error, sentinel error, reason string) {
		t.Helper()
		if !errors.Is(err, sentinel) {
			t.Fatalf("err = %v, want %v", err, sentinel)
		}
		if len(denials) == 0 || denials[len(denials)-1].Reason != reason {
			t.Fatalf("denials = %+v, want reason %s", denials, reason)
		}
	}
	t.Run("valid_admits", func(t *testing.T) {
		if err := build(&fakeVerifier{evidence: goodEvidence(t, now, "full")}, fixedSubject(t), 0).Check(context.Background(), startRequest(now)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("subject_refusal_is_audited_with_its_reason", func(t *testing.T) {
		v := &fakeVerifier{evidence: goodEvidence(t, now, "full")}
		s := SubjectResolverFunc(func(context.Context, StartRequest) (qualification.Subject, error) {
			return qualification.Subject{}, namedRefusal{}
		})
		want(t, build(v, s, 0).Check(context.Background(), startRequest(now)), agent.ErrUnavailable, ReasonUnavailable)
		if got := denials[len(denials)-1].SubjectReason; got != "bundle_expired" || v.calls != 0 {
			t.Fatalf("subject reason = %q, fetches = %d", got, v.calls)
		}
	})
	t.Run("subject_unresolvable", func(t *testing.T) {
		v := &fakeVerifier{evidence: goodEvidence(t, now, "full")}
		s := SubjectResolverFunc(func(context.Context, StartRequest) (qualification.Subject, error) {
			return qualification.Subject{}, errors.New("down")
		})
		want(t, build(v, s, 0).Check(context.Background(), startRequest(now)), agent.ErrUnavailable, ReasonUnavailable)
		if v.calls != 0 {
			t.Fatal("verified without a subject")
		}
	})
	t.Run("subject_invalid", func(t *testing.T) {
		s := SubjectResolverFunc(func(context.Context, StartRequest) (qualification.Subject, error) {
			return qualification.Subject{ModelDigest: "x"}, nil
		})
		want(t, build(&fakeVerifier{evidence: goodEvidence(t, now, "full")}, s, 0).Check(context.Background(), startRequest(now)), agent.ErrUnavailable, ReasonUnavailable)
	})
	t.Run("no_heads_is_missing", func(t *testing.T) {
		req := startRequest(now)
		req.Qualifications = nil
		want(t, build(&fakeVerifier{evidence: goodEvidence(t, now, "full")}, fixedSubject(t), 0).Check(context.Background(), req), agent.ErrPrecondition, ReasonMissing)
	})
	t.Run("unattestable_scope", func(t *testing.T) {
		req := startRequest(now)
		req.Environment = "prod"
		want(t, build(&fakeVerifier{evidence: goodEvidence(t, now, "full")}, fixedSubject(t), 0).Check(context.Background(), req), agent.ErrPrecondition, ReasonScopeMismatch)
	})
	t.Run("verifier_error_is_not_a_pass", func(t *testing.T) {
		want(t, build(&fakeVerifier{err: errors.New("boom")}, fixedSubject(t), 0).Check(context.Background(), startRequest(now)), agent.ErrUnavailable, ReasonUnavailable)
		want(t, build(&fakeVerifier{err: qualification.ErrUnavailable}, fixedSubject(t), 0).Check(context.Background(), startRequest(now)), agent.ErrUnavailable, ReasonUnavailable)
		want(t, build(&fakeVerifier{err: qualification.ErrInvalid}, fixedSubject(t), 0).Check(context.Background(), startRequest(now)), agent.ErrPrecondition, ReasonUnverifiable)
	})
	t.Run("timeout_fails_closed", func(t *testing.T) {
		v := &fakeVerifier{block: true}
		start := time.Now()
		want(t, build(v, fixedSubject(t), 50*time.Millisecond).Check(context.Background(), startRequest(now)), agent.ErrUnavailable, ReasonUnavailable)
		if time.Since(start) > 5*time.Second {
			t.Fatal("timeout not applied")
		}
	})
	for name, mutate := range map[string]func(*qualification.Evidence){
		"other_qualification": func(e *qualification.Evidence) { e.QualificationID = attQual2 },
		"other_version":       func(e *qualification.Evidence) { e.AgentVersionID = otherVersion },
		"other_fingerprint":   func(e *qualification.Evidence) { e.Envelope.Fingerprint = attDigest("x") },
		"other_purpose":       func(e *qualification.Evidence) { e.Envelope.Purpose = "other" },
		"other_environment":   func(e *qualification.Evidence) { e.Envelope.Environment = "ci" },
		"expired_envelope":    func(e *qualification.Evidence) { e.Envelope.ExpiresAt = now },
		"blocked_state":       func(e *qualification.Evidence) { e.State = qualification.StateBlocked },
	} {
		t.Run("inconsistent_"+name, func(t *testing.T) {
			ev := goodEvidence(t, now, "full")
			mutate(&ev)
			if err := build(&fakeVerifier{evidence: ev}, fixedSubject(t), 0).Check(context.Background(), startRequest(now)); !errors.Is(err, agent.ErrPrecondition) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	t.Run("break_glass_admits_without_fetch", func(t *testing.T) {
		v := &fakeVerifier{err: errors.New("never")}
		req := startRequest(now)
		req.BreakGlass, req.Qualifications = true, nil
		if err := build(v, fixedSubject(t), 0).Check(context.Background(), req); err != nil || v.calls != 0 {
			t.Fatalf("err = %v calls = %d", err, v.calls)
		}
	})
	t.Run("audit_failure_still_denies", func(t *testing.T) {
		c, err := NewChecker(CheckerConfig{Verifier: &fakeVerifier{err: qualification.ErrRevoked}, Subjects: fixedSubject(t),
			Denials: DenialRecorderFunc(func(context.Context, Denial) error { return errors.New("audit down") })})
		if err != nil {
			t.Fatal(err)
		}
		if err = c.Check(context.Background(), startRequest(now)); !errors.Is(err, agent.ErrPrecondition) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("audit_without_db_is_unavailable", func(t *testing.T) {
		if err := (AuditDenials{}).RecordDenial(context.Background(), Denial{}); !errors.Is(err, agent.ErrUnavailable) {
			t.Fatalf("err = %v", err)
		}
	})
}

// TestAttestationClientCache: verified evidence is reused only for exactly the same question
// within the TTL and before the envelope expires; failures are never cached; tenants never
// share an entry; the cache is bounded.
func TestAttestationClientCache(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	clock := now
	tick := func() time.Time { return clock }
	want := qualification.Expectation{TenantID: unitTenant, AgentVersionID: unitVersion, Fingerprint: attFingerprint(t), Purpose: "evaluate",
		Environment: "local", CoverageMode: "full"}
	v := &fakeVerifier{evidence: goodEvidence(t, now, "full")}
	cache, err := NewCachedVerifier(v, 10*time.Second, tick)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []time.Duration{-time.Second, MaxCacheTTL + time.Second} {
		if _, err = NewCachedVerifier(v, bad, tick); err == nil {
			t.Fatalf("ttl %v accepted", bad)
		}
	}
	if _, err = NewCachedVerifier(nil, time.Second, tick); err == nil {
		t.Fatal("nil verifier accepted")
	}
	verify := func(id string, w qualification.Expectation) {
		t.Helper()
		if _, err := cache.Verify(context.Background(), id, w); err != nil {
			t.Fatal(err)
		}
	}
	verify(attQual1, want)
	verify(attQual1, want)
	if v.calls != 1 {
		t.Fatalf("hit refetched: %d", v.calls)
	}
	for name, change := range map[string]func(*qualification.Expectation){
		"tenant":      func(w *qualification.Expectation) { w.TenantID = attForeign },
		"version":     func(w *qualification.Expectation) { w.AgentVersionID = otherVersion },
		"fingerprint": func(w *qualification.Expectation) { w.Fingerprint = attDigest("other") },
		"purpose":     func(w *qualification.Expectation) { w.Purpose = "other" },
		"environment": func(w *qualification.Expectation) { w.Environment = "ci" },
		"coverage":    func(w *qualification.Expectation) { w.CoverageMode = "partial" },
	} {
		w := want
		change(&w)
		before := v.calls
		_, _ = cache.Verify(context.Background(), attQual1, w)
		if v.calls != before+1 {
			t.Errorf("%s: a different question was answered from the cache", name)
		}
	}
	before := v.calls
	_, _ = cache.Verify(context.Background(), attQual2, want)
	if v.calls != before+1 {
		t.Fatal("another qualification was answered from the cache")
	}
	// TTL: a revocation reaches run start once the entry ages out.
	clock = now.Add(11 * time.Second)
	v.err = qualification.ErrRevoked
	if _, err = cache.Verify(context.Background(), attQual1, want); !errors.Is(err, qualification.ErrRevoked) {
		t.Fatalf("aged entry served: %v", err)
	}
	// Failures are never cached.
	v.err = nil
	verify(attQual1, want)
	// Envelope expiry ends a cached entry even inside the TTL.
	short := goodEvidence(t, now, "full")
	short.Envelope.ExpiresAt = clock.Add(2 * time.Second)
	v2 := &fakeVerifier{evidence: short}
	c2, _ := NewCachedVerifier(v2, MaxCacheTTL, tick)
	if _, err = c2.Verify(context.Background(), attQual1, want); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(3 * time.Second)
	v2.err = qualification.ErrExpired
	if _, err = c2.Verify(context.Background(), attQual1, want); !errors.Is(err, qualification.ErrExpired) {
		t.Fatalf("expired envelope served from cache: %v", err)
	}
	// Evidence that does not answer the question is returned but not cached.
	odd := goodEvidence(t, now, "full")
	odd.Envelope.Purpose = "other"
	v3 := &fakeVerifier{evidence: odd}
	c3, _ := NewCachedVerifier(v3, MaxCacheTTL, tick)
	_, _ = c3.Verify(context.Background(), attQual1, want)
	_, _ = c3.Verify(context.Background(), attQual1, want)
	if v3.calls != 2 || c3.Len() != 0 {
		t.Fatalf("mismatched evidence cached: calls %d len %d", v3.calls, c3.Len())
	}
	// Bounded: the cache never grows past MaxCacheEntries.
	big := goodEvidence(t, now, "full")
	big.Envelope.ExpiresAt = clock.Add(time.Hour)
	v4 := &fakeVerifier{evidence: big}
	c4, _ := NewCachedVerifier(v4, MaxCacheTTL, tick)
	for i := 0; i < MaxCacheEntries+10; i++ {
		w := want
		w.Purpose = "p" + strings.Repeat("x", i%7) + string(rune('a'+i%26))
		v4.evidence.Envelope.Purpose = w.Purpose
		w.Fingerprint = attDigest(string(rune(i)))
		v4.evidence.Envelope.Fingerprint = w.Fingerprint
		_, _ = c4.Verify(context.Background(), attQual1, w)
	}
	if c4.Len() > MaxCacheEntries {
		t.Fatalf("cache grew to %d", c4.Len())
	}
}

// TestInstallAttestation: a valid configuration registers the production checker; an invalid
// one is an error and leaves a checker that refuses every entitled start with 503.
func TestInstallAttestation(t *testing.T) {
	t.Cleanup(func() { RegisterAttestationChecker(nil) })
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	db := spyAuditDB(t)
	for name, cfg := range map[string]AttestationConfig{
		"no_verifier": {Subjects: fixedSubject(t), DB: db}, "no_subjects": {Verifier: &fakeVerifier{}, DB: db},
		"no_db": {Verifier: &fakeVerifier{}, Subjects: fixedSubject(t)}, "bad_ttl": {Verifier: &fakeVerifier{}, Subjects: fixedSubject(t), DB: db, CacheTTL: time.Hour},
		"bad_timeout": {Verifier: &fakeVerifier{}, Subjects: fixedSubject(t), DB: db, Timeout: time.Hour},
	} {
		RegisterAttestationChecker(nil)
		if err := InstallAttestation(cfg); err == nil {
			t.Fatalf("%s: installed", name)
		}
		checker := registeredAttestationChecker()
		if checker == nil {
			t.Fatalf("%s: enforcement dropped", name)
		}
		if err := checker.Check(context.Background(), startRequest(now)); !errors.Is(err, agent.ErrUnavailable) {
			t.Fatalf("%s: fallback checker returned %v", name, err)
		}
	}
	v := &fakeVerifier{evidence: goodEvidence(t, now, "full")}
	if err := InstallAttestation(AttestationConfig{Verifier: v, Subjects: fixedSubject(t), DB: db, Now: func() time.Time { return now }}); err != nil {
		t.Fatal(err)
	}
	checker, ok := registeredAttestationChecker().(*Checker)
	if !ok {
		t.Fatalf("registered %T", registeredAttestationChecker())
	}
	if _, cached := checker.verifier.(*CachedVerifier); !cached {
		t.Fatalf("production checker verifies through %T, not the cache", checker.verifier)
	}
	if _, audited := checker.denials.(AuditDenials); !audited {
		t.Fatalf("production denials go to %T, not the audit log", checker.denials)
	}
	for i := 0; i < 2; i++ {
		if err := checker.Check(context.Background(), startRequest(now)); err != nil {
			t.Fatal(err)
		}
	}
	if v.calls != 1 {
		t.Fatalf("production checker fetched %d times for one question", v.calls)
	}
}

func regoPath(name string) string {
	return filepath.Join("..", "..", "..", "..", "policies", "governance", name)
}

// TestAttestationPolicyParity: policies/governance/attestation.rego and the Go decision agree
// on every environment, verification outcome, state and coverage mode, and the bundle's own
// opa tests pass.
func TestAttestationPolicyParity(t *testing.T) {
	raw, err := os.ReadFile(regoPath("attestation.rego"))
	if err != nil {
		t.Fatal(err)
	}
	query, err := rego.New(rego.Query("data.governance.attestation.decision"), rego.SetRegoVersion(ast.RegoV1),
		rego.Module("attestation.rego", string(raw))).PrepareForEval(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	environments := append(append([]string{}, qualification.Environments...), "prod", "")
	outcomes := []string{ReasonCurrent, ReasonMissing, ReasonStale, ReasonExpired, ReasonRevoked, ReasonUnverifiable, ReasonFingerprintMismatch,
		ReasonScopeMismatch, ReasonUnavailable, "ok", ""}
	n := 0
	for _, env := range environments {
		for _, verification := range outcomes {
			for _, state := range []string{qualification.StateQualified, qualification.StateBlocked, "EXPIRED"} {
				for _, coverage := range []string{qualification.CoverageFull, qualification.CoveragePartial, "none"} {
					in := EvidenceInput{Environment: env, Verification: verification, State: state, CoverageMode: coverage}
					outcome, reason := EvidenceDecision(in)
					rs, err := query.Eval(context.Background(), rego.EvalInput(map[string]any{"environment": env, "verification": verification,
						"state": state, "coverage_mode": coverage}))
					if err != nil || len(rs) != 1 {
						t.Fatalf("%+v: rego %v %v", in, rs, err)
					}
					got := rs[0].Expressions[0].Value.(map[string]any)
					if got["outcome"] != outcome || got["reason"] != reason {
						t.Fatalf("%+v: go %s/%s, rego %v", in, outcome, reason, got)
					}
					n++
				}
			}
		}
	}
	for env := range acceptedCoverage {
		if !contains(qualification.Environments, env) {
			t.Fatalf("coverage table names unknown environment %s", env)
		}
	}
	if len(acceptedCoverage) != len(qualification.Environments) || AcceptedCoverage("staging")[0] != qualification.CoverageFull {
		t.Fatal("coverage table does not cover every canonical environment, strictest first")
	}
	results, err := policy.RunRegoTests(context.Background(), regoPath("attestation.rego"), regoPath("attestation_test.rego"))
	if err != nil || len(results) < 7 {
		t.Fatalf("opa tests: %v %v", results, err)
	}
	for _, r := range results {
		if !r.Pass {
			t.Fatalf("opa test %s failed", r.Name)
		}
	}
	t.Logf("parity over %d inputs", n)
}

func contains(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

type fakeRunStore struct {
	mu       sync.Mutex
	starts   []taint.Run
	renewals []taint.Run
	tenant   []string
	err      error
}

func (f *fakeRunStore) Start(_ context.Context, tenantID string, run taint.Run) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts = append(f.starts, run)
	f.tenant = append(f.tenant, tenantID)
	return f.err
}

func (f *fakeRunStore) Merge(context.Context, string, taint.Run, taint.Taint) (taint.Taint, error) {
	return taint.Taint{}, errors.New("not used")
}

func (f *fakeRunStore) Renew(_ context.Context, tenantID string, run taint.Run) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.renewals = append(f.renewals, run)
	return f.err
}

// TestRunTaintStartedOnceAtRunCreation: every created run starts its taint
// exactly once, in its tenant, with its id and lease, after the guards admitted it; a store
// failure aborts the start (503); Bind hands the runtime the same run.
func TestRunTaintStartedOnceAtRunCreation(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	for _, bad := range []time.Duration{0, -time.Minute, MaxRunLease + time.Second} {
		if _, err := NewRunTaint(&fakeRunStore{}, bad); err == nil {
			t.Fatalf("lease %v accepted", bad)
		}
	}
	if _, err := NewRunTaint(nil, time.Hour); err == nil {
		t.Fatal("nil store accepted")
	}
	build := func(t *testing.T, store *fakeRunStore, items []Qualification) http.Handler {
		rt, err := NewRunTaint(store, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		gate := NewGate(WithClock(func() time.Time { return now }), WithQualificationReader(&fakeReader{items: items}),
			WithPromotion(func(context.Context) (bool, error) { return true, nil }))
		svc := agent.NewService(spyAuditDB(t), agent.WithPack(func(context.Context) bool { return true }),
			agent.WithIDs(func() (string, error) { return unitRun, nil }), agent.WithClock(func() time.Time { return spyTime }),
			gate.StartGuard(), rt.StartHook())
		return agent.NewHandler(svc)
	}
	path := "/v1/agents/" + unitAgent + "/runs"
	t.Run("started_once", func(t *testing.T) {
		spies.Store(t.Name(), &spyDB{})
		t.Cleanup(func() { spies.Delete(t.Name()) })
		store := &fakeRunStore{}
		rec := callAs(t, build(t, store, qualifiedNow(now)), http.MethodPost, path, "operator", "taint-ok", runBody)
		if rec.Code != http.StatusCreated {
			t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
		}
		if len(store.starts) != 1 || store.tenant[0] != unitTenant || store.starts[0].ID != unitRun || !store.starts[0].LeaseUntil.Equal(spyTime.Add(time.Hour)) {
			t.Fatalf("taint starts = %+v tenants %v", store.starts, store.tenant)
		}
		rt, _ := NewRunTaint(store, time.Hour)
		bound, ok := taint.RunFrom(rt.Bind(context.Background(), agent.AgentRun{ID: unitRun, TenantID: unitTenant, StartedAt: spyTime}))
		if !ok || bound != store.starts[0] {
			t.Fatalf("bound run %+v, started %+v", bound, store.starts[0])
		}
	})
	t.Run("denied_start_starts_no_taint", func(t *testing.T) {
		spies.Store(t.Name(), &spyDB{})
		t.Cleanup(func() { spies.Delete(t.Name()) })
		store := &fakeRunStore{}
		assertErr(t, callAs(t, build(t, store, nil), http.MethodPost, path, "operator", "taint-deny", runBody), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
		if len(store.starts) != 0 {
			t.Fatal("denied start started run taint")
		}
	})
	t.Run("store_failure_aborts_start", func(t *testing.T) {
		spies.Store(t.Name(), &spyDB{})
		t.Cleanup(func() { spies.Delete(t.Name()) })
		store := &fakeRunStore{err: errors.New("valkey down")}
		assertErr(t, callAs(t, build(t, store, qualifiedNow(now)), http.MethodPost, path, "operator", "taint-err", runBody), 503, "ERROR_CODE_V1_UNAVAILABLE")
	})
}

// TestAttestationMetrics: decisions are counted with bounded labels only.
func TestAttestationMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	if err := RegisterAttestationMetrics(reg); err != nil {
		t.Fatal(err)
	}
	count := func(outcome, reason string) float64 {
		t.Helper()
		families, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range families {
			for _, m := range f.GetMetric() {
				labels := map[string]string{}
				for _, l := range m.GetLabel() {
					if l.GetName() != "outcome" && l.GetName() != "reason" {
						t.Fatalf("unbounded label %s", l.GetName())
					}
					if types.Valid(types.TenantID(l.GetValue())) {
						t.Fatalf("identifier in label %s", l.GetValue())
					}
					labels[l.GetName()] = l.GetValue()
				}
				if f.GetName() == "agp_run_attestation_checks_total" && labels["outcome"] == outcome && labels["reason"] == reason {
					return m.GetCounter().GetValue()
				}
			}
		}
		return 0
	}
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	allow, deny := count(OutcomeAllow, ReasonCurrent), count(OutcomeFailedPrecondition, ReasonRevoked)
	recorder := DenialRecorderFunc(func(context.Context, Denial) error { return nil })
	ok, _ := NewChecker(CheckerConfig{Verifier: &fakeVerifier{evidence: goodEvidence(t, now, "full")}, Subjects: fixedSubject(t), Denials: recorder, Now: func() time.Time { return now }})
	bad, _ := NewChecker(CheckerConfig{Verifier: &fakeVerifier{err: qualification.ErrRevoked}, Subjects: fixedSubject(t), Denials: recorder, Now: func() time.Time { return now }})
	_ = ok.Check(context.Background(), startRequest(now))
	_ = bad.Check(context.Background(), startRequest(now))
	if count(OutcomeAllow, ReasonCurrent) != allow+1 || count(OutcomeFailedPrecondition, ReasonRevoked) != deny+1 {
		t.Fatal("decisions not counted")
	}
}

// namedRefusal is a resolver refusal that names its reason (SubjectRefusal).
type namedRefusal struct{}

func (namedRefusal) Error() string         { return "refused" }
func (namedRefusal) SubjectReason() string { return "bundle_expired" }
