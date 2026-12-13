package agent

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	unitTenant    = "01999999-0000-7000-8000-000000000001"
	unitPrincipal = "01999999-0000-7000-8000-0000000000aa"
)

// touchedDB counts every attempt to reach the database; a deny must leave it at zero.
var touchedDB atomic.Int64

type countingDriver struct{}

func (countingDriver) Open(string) (driver.Conn, error) {
	touchedDB.Add(1)
	return nil, errors.New("database must not be reached")
}

func init() { sql.Register("agent-deny-before-side-effect", countingDriver{}) }

func unitService(t *testing.T, enabled bool) *Service {
	t.Helper()
	db, err := sql.Open("agent-deny-before-side-effect", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return NewService(db, WithPack(func(context.Context) bool { return enabled }))
}

func unitContext(t *testing.T, role string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), unitTenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: unitPrincipal, Role: role, RequestID: "01999999-0000-7000-8000-0000000000b1",
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: "unit-key", Environment: "local"})
}

type fixtureCase struct {
	Seed    map[string]any `json:"seed"`
	Request map[string]any `json:"request"`
	Status  int            `json:"status"`
	Code    string         `json:"code"`
	Message string         `json:"message"`
}

func loadDiscoveredFixture(t *testing.T) map[string]fixtureCase {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "discovered-qualify.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err = json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	cases := map[string]fixtureCase{}
	for _, name := range []string{"create", "patch", "unknown_attachment_mode"} {
		var c fixtureCase
		if err = json.Unmarshal(doc[name], &c); err != nil {
			t.Fatalf("fixture %s: %v", name, err)
		}
		cases[name] = c
	}
	return cases
}

func assertStatus(t *testing.T, err error, sentinel error, status int, code string) {
	t.Helper()
	if !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want %v", err, sentinel)
	}
	gotStatus, gotCode := StatusOf(err)
	if gotStatus != status || gotCode != code {
		t.Fatalf("status = %d %s, want %d %s", gotStatus, gotCode, status, code)
	}
}

func TestInvalidAttachmentQualifyComboRejected(t *testing.T) {
	yes, no := true, false
	for _, mode := range AttachmentModes() {
		eligible, err := ResolveQualifyEligible(mode, nil)
		if err != nil {
			t.Fatalf("%s default: %v", mode, err)
		}
		if eligible != (mode != AttachmentDiscovered) {
			t.Fatalf("%s default eligibility = %t", mode, eligible)
		}
		if eligible, err = ResolveQualifyEligible(mode, &no); err != nil || eligible {
			t.Fatalf("%s explicit opt-out = %t %v", mode, eligible, err)
		}
		eligible, err = ResolveQualifyEligible(mode, &yes)
		if mode == AttachmentDiscovered {
			assertStatus(t, err, ErrPrecondition, 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
			if !errors.Is(err, ErrDiscoveredCannotQualify) || eligible {
				t.Fatalf("discovered+qualify = %t %v", eligible, err)
			}
			continue
		}
		if err != nil || !eligible {
			t.Fatalf("%s+qualify rejected: %t %v", mode, eligible, err)
		}
	}
	for _, mode := range []string{"", "sidecar", "Hosted", "discovered "} {
		_, err := ResolveQualifyEligible(mode, &yes)
		assertStatus(t, err, ErrInvalid, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	}

	// The same combination through the service boundary is rejected before the database is reached.
	cases := loadDiscoveredFixture(t)
	svc := unitService(t, true)
	before := touchedDB.Load()
	var in AgentInput
	raw, _ := json.Marshal(cases["create"].Request)
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Create(unitContext(t, "admin"), in)
	assertStatus(t, err, ErrPrecondition, cases["create"].Status, cases["create"].Code)
	if publicMessage(err) != cases["create"].Message {
		t.Fatalf("message = %q", publicMessage(err))
	}
	var update AgentUpdate
	raw, _ = json.Marshal(cases["patch"].Request)
	if err := json.Unmarshal(raw, &update); err != nil {
		t.Fatal(err)
	}
	_, err = svc.Update(unitContext(t, "admin"), types.AgentID("01999999-0000-7000-8000-0000000000a1"), 1, update)
	assertStatus(t, err, ErrPrecondition, cases["patch"].Status, cases["patch"].Code)
	if touchedDB.Load() != before {
		t.Fatal("discovered+qualify reached the database before being denied")
	}
}

func TestDiscoveredCannotQualify(t *testing.T) {
	discovered := Agent{AttachmentMode: AttachmentDiscovered, Origin: AttachmentDiscovered}
	assertStatus(t, RequireQualifyEligible(discovered), ErrPrecondition, 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	// A corrupted or forged eligibility flag never overrides the attachment mode.
	discovered.QualifyEligible = true
	if err := RequireQualifyEligible(discovered); !errors.Is(err, ErrDiscoveredCannotQualify) {
		t.Fatalf("forged eligible discovered agent = %v", err)
	}
	optedOut := Agent{AttachmentMode: AttachmentHosted, Origin: AttachmentHosted}
	assertStatus(t, RequireQualifyEligible(optedOut), ErrPrecondition, 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	for _, mode := range []string{AttachmentHosted, AttachmentAttached, AttachmentProtocol, AttachmentExternal} {
		// Origin is provenance only: a discovered agent later attached for mediation may qualify.
		if err := RequireQualifyEligible(Agent{AttachmentMode: mode, Origin: AttachmentDiscovered, QualifyEligible: true}); err != nil {
			t.Fatalf("%s eligible agent rejected: %v", mode, err)
		}
	}
}

func TestUnknownEnumValuesRejected(t *testing.T) {
	cases := loadDiscoveredFixture(t)
	valid := AgentInput{Name: "support-agent", Origin: "hosted", AttachmentMode: "hosted", ControlMode: "enforce", ObservationTraces: "required", SponsorPrincipalID: unitPrincipal}
	if err := validateAgentInput(valid); err != nil {
		t.Fatalf("valid input rejected: %v", err)
	}
	var unknown AgentInput
	raw, _ := json.Marshal(cases["unknown_attachment_mode"].Request)
	if err := json.Unmarshal(raw, &unknown); err != nil {
		t.Fatal(err)
	}
	assertStatus(t, validateAgentInput(unknown), ErrInvalid, cases["unknown_attachment_mode"].Status, cases["unknown_attachment_mode"].Code)
	for name, mutate := range map[string]func(*AgentInput){
		"origin":             func(in *AgentInput) { in.Origin = "shadow" },
		"control_mode":       func(in *AgentInput) { in.ControlMode = "block" },
		"observation_traces": func(in *AgentInput) { in.ObservationTraces = "always" },
		"sponsor":            func(in *AgentInput) { in.SponsorPrincipalID = "not-a-uuid" },
		"sponsor_missing":    func(in *AgentInput) { in.SponsorPrincipalID = "" },
		"name_blank":         func(in *AgentInput) { in.Name = "   " },
		"name_long":          func(in *AgentInput) { in.Name = strings.Repeat("a", 257) },
	} {
		in := valid
		mutate(&in)
		if err := validateAgentInput(in); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: err = %v, want invalid", name, err)
		}
	}
	for _, digest := range []string{"", "sha256:abc", "md5:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("A", 64)} {
		if err := validateVersionInput(VersionInput{ArtifactDigest: digest, ConfigDigest: "sha256:" + strings.Repeat("b", 64)}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("digest %q accepted", digest)
		}
	}
	for _, in := range []RunInput{
		{AgentVersionID: "01999999-0000-7000-8000-0000000000c1", Purpose: "evaluate", Environment: "prod"},
		{AgentVersionID: "01999999-0000-7000-8000-0000000000c1", Purpose: "", Environment: "local"},
		{AgentVersionID: "01999999-0000-7000-8000-0000000000c1", Purpose: "Evaluate Now", Environment: "local"},
		{AgentVersionID: "bad", Purpose: "evaluate", Environment: "local"},
	} {
		if err := validateRunInput(in); !errors.Is(err, ErrInvalid) {
			t.Fatalf("run input %+v accepted", in)
		}
	}
}

func TestDenyBeforeSideEffect(t *testing.T) {
	before := touchedDB.Load()
	disabled := unitService(t, false)
	if _, err := disabled.Get(unitContext(t, "admin"), "01999999-0000-7000-8000-0000000000a1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pack-off get = %v, want not found", err)
	}
	enabled := unitService(t, true)
	if _, err := enabled.List(unitContext(t, "reviewer"), ListFilter{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("reviewer list = %v, want forbidden", err)
	}
	if _, err := enabled.List(context.Background(), ListFilter{}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("anonymous list = %v, want unauthenticated", err)
	}
	if _, err := enabled.List(unitContext(t, "admin"), ListFilter{Origin: "shadow"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown origin filter = %v, want invalid", err)
	}
	if touchedDB.Load() != before {
		t.Fatal("a denied call reached the database")
	}

	// Pack-off is an indistinguishable 404 for every route, including unknown ones.
	handler := NewHandler(disabled)
	for _, path := range []string{"/v1/agents", "/v1/agents/01999999-0000-7000-8000-0000000000a1", "/v1/agents/x/runs/y", "/v1/unknown"} {
		req := httptest.NewRequest(http.MethodGet, path, nil).WithContext(unitContext(t, "admin"))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"ERROR_CODE_V1_NOT_FOUND"`) || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("pack-off %s = %d %s", path, rec.Code, rec.Body.String())
		}
	}
	if Pack != "agp.core" {
		t.Fatalf("pack = %q, want agp.core", Pack)
	}
}

func TestStatusMapping(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{ErrInvalid, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{ErrUnauthenticated, 401, "ERROR_CODE_V1_UNAUTHENTICATED"},
		{ErrForbidden, 403, "ERROR_CODE_V1_PERMISSION_DENIED"},
		{ErrNotFound, 404, "ERROR_CODE_V1_NOT_FOUND"},
		{ErrConflict, 409, "ERROR_CODE_V1_ALREADY_EXISTS"},
		{ErrDiscoveredCannotQualify, 412, "ERROR_CODE_V1_FAILED_PRECONDITION"},
		{ErrPrecondition, 412, "ERROR_CODE_V1_FAILED_PRECONDITION"},
		{ErrUnavailable, 503, "ERROR_CODE_V1_UNAVAILABLE"},
		{errors.New("pq: detail"), 503, "ERROR_CODE_V1_UNAVAILABLE"},
	} {
		status, code := StatusOf(tc.err)
		if status != tc.status || code != tc.code {
			t.Fatalf("%v = %d %s", tc.err, status, code)
		}
	}
}

func TestDecodeRejectsUnknownFieldsAndOriginOnPatch(t *testing.T) {
	var update AgentUpdate
	req := httptest.NewRequest(http.MethodPatch, "/", bytes.NewBufferString(`{"name":"a","origin":"hosted"}`))
	if err := decode(req, &update); !errors.Is(err, ErrInvalid) {
		t.Fatalf("origin accepted on patch: %v", err)
	}
}

const (
	unitArtifact = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	unitConfig   = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	unitModel    = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
)

func digestPtr(s string) *string { return &s }

// TestVersionRuntimeDigestsValidated: a registered runtime digest must match
// the sha256 pattern; "" is invalid, nil means not registered. Invalid input is 400 before the
// database is reached.
func TestVersionRuntimeDigestsValidated(t *testing.T) {
	valid := VersionInput{ArtifactDigest: unitArtifact, ConfigDigest: unitConfig}
	if err := validateVersionInput(valid); err != nil {
		t.Fatalf("version without runtime digests refused: %v", err)
	}
	all := valid
	all.ModelDigest, all.PromptDigest, all.ToolDigest, all.PolicyDigest = digestPtr(unitModel), digestPtr(unitModel), digestPtr(unitModel), digestPtr(unitModel)
	if err := validateVersionInput(all); err != nil {
		t.Fatalf("version with all runtime digests refused: %v", err)
	}
	set := map[string]func(*VersionInput, *string){
		"model":  func(in *VersionInput, v *string) { in.ModelDigest = v },
		"prompt": func(in *VersionInput, v *string) { in.PromptDigest = v },
		"tool":   func(in *VersionInput, v *string) { in.ToolDigest = v },
		"policy": func(in *VersionInput, v *string) { in.PolicyDigest = v },
	}
	for name, apply := range set {
		for _, bad := range []string{"", "sha256:", "sha256:" + strings.Repeat("A", 64), "sha512:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("a", 63), unitModel + " "} {
			in := all
			apply(&in, digestPtr(bad))
			if err := validateVersionInput(in); !errors.Is(err, ErrInvalid) {
				t.Fatalf("%s digest %q accepted: %v", name, bad, err)
			}
			touchedDB.Store(0)
			svc := unitService(t, true)
			_, err := svc.CreateVersion(unitContext(t, "admin"), types.AgentID("01999999-0000-7000-8000-0000000000a1"), in)
			assertStatus(t, err, ErrInvalid, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
			if touchedDB.Load() != 0 {
				t.Fatalf("%s digest %q reached the database", name, bad)
			}
		}
	}
}

// TestVersionInputDecodesRuntimeDigests: the strict decoder admits the four optional keys;
// absent and JSON null both mean not registered; unknown keys stay refused.
func TestVersionInputDecodesRuntimeDigests(t *testing.T) {
	decodeBody := func(body string) (VersionInput, error) {
		var in VersionInput
		err := decode(httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(body)), &in)
		return in, err
	}
	base := `"artifact_digest":"` + unitArtifact + `","config_digest":"` + unitConfig + `"`
	in, err := decodeBody(`{` + base + `,"model_digest":"` + unitModel + `","prompt_digest":"` + unitModel + `","tool_digest":"` + unitModel + `","policy_digest":"` + unitModel + `"}`)
	if err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]*string{"model": in.ModelDigest, "prompt": in.PromptDigest, "tool": in.ToolDigest, "policy": in.PolicyDigest} {
		if got == nil || *got != unitModel {
			t.Fatalf("%s digest = %v", name, got)
		}
	}
	in, err = decodeBody(`{` + base + `,"model_digest":null}`)
	if err != nil || in.ModelDigest != nil || in.PromptDigest != nil || in.ToolDigest != nil || in.PolicyDigest != nil {
		t.Fatalf("null/absent digests = %+v, %v", in, err)
	}
	if _, err = decodeBody(`{` + base + `,"runtime_digest":"` + unitModel + `"}`); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown key accepted: %v", err)
	}
	raw, err := json.Marshal(AgentVersion{ArtifactDigest: unitArtifact, ConfigDigest: unitConfig})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"model_digest", "prompt_digest", "tool_digest", "policy_digest"} {
		if strings.Contains(string(raw), key) {
			t.Fatalf("unregistered %s rendered: %s", key, raw)
		}
	}
}
