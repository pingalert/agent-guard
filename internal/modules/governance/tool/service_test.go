package tool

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
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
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

func init() { sql.Register("tool-deny-before-side-effect", countingDriver{}) }

func unitService(t *testing.T, enabled bool) *Service {
	t.Helper()
	db, err := sql.Open("tool-deny-before-side-effect", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return NewService(db, WithPack(func(context.Context) bool { return enabled }))
}

func unitContext(t *testing.T, role, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), unitTenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: unitPrincipal, Role: role, RequestID: "01999999-0000-7000-8000-0000000000b1",
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: key, Environment: "local"})
}

// capabilityFixture is testdata/github.pr.merge.json; both the unit and the integration
// tests are driven by it, so a missing or renamed fixture fails the DoD.
type capabilityFixture struct {
	MCPServer           MCPServerInput             `json:"mcp_server"`
	Tool                ToolInput                  `json:"tool"`
	Version             VersionInput               `json:"version"`
	ValidArgs           []json.RawMessage          `json:"valid_args"`
	InvalidArgs         map[string]json.RawMessage `json:"invalid_args"`
	UnknownEnvironments map[string][]string        `json:"unknown_environments"`
	InvalidSchemas      map[string]json.RawMessage `json:"invalid_schemas"`
	Names               struct {
		Valid   []string `json:"valid"`
		Invalid []string `json:"invalid"`
	} `json:"names"`
}

func loadCapabilityFixture(t *testing.T) capabilityFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "github.pr.merge.json"))
	if err != nil {
		t.Fatalf("github.pr.merge fixture missing (DoD): %v", err)
	}
	var fx capabilityFixture
	if err = json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if fx.Tool.Name != "github.pr.merge" || !slices.Contains(fx.MCPServer.DeclaredTools, fx.Tool.Name) ||
		fx.Tool.MCPServerRef == nil || *fx.Tool.MCPServerRef != fx.MCPServer.Name {
		t.Fatalf("fixture does not describe github.pr.merge: %+v", fx.Tool)
	}
	if len(fx.ValidArgs) == 0 || len(fx.InvalidArgs) == 0 || len(fx.UnknownEnvironments) == 0 || len(fx.InvalidSchemas) == 0 {
		t.Fatal("fixture is incomplete")
	}
	return fx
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

// TestArgsSchemaValidation proves tool-call arguments are validated against the version's
// JSON schema, and that a schema which cannot be compiled safely is rejected with 400.
func TestArgsSchemaValidation(t *testing.T) {
	fx := loadCapabilityFixture(t)
	if err := ValidateSchema(fx.Version.JSONSchema); err != nil {
		t.Fatalf("github.pr.merge schema rejected: %v", err)
	}
	for i, args := range fx.ValidArgs {
		if err := ValidateArgs(fx.Version.JSONSchema, args); err != nil {
			t.Fatalf("valid args %d rejected: %v", i, err)
		}
	}
	for name, args := range fx.InvalidArgs {
		t.Run("args_"+name, func(t *testing.T) {
			err := ValidateArgs(fx.Version.JSONSchema, args)
			assertStatus(t, err, ErrInvalidArgs, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
			if !errors.Is(err, ErrInvalid) {
				t.Fatal("invalid args must be an INVALID_ARGUMENT")
			}
		})
	}
	for _, raw := range []string{``, `null`, `42`, `{"owner":`, `{"owner":"a","repo":"b","pull_number":1} {}`} {
		assertStatus(t, ValidateArgs(fx.Version.JSONSchema, json.RawMessage(raw)), ErrInvalidArgs, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	}
	for name, schema := range fx.InvalidSchemas {
		t.Run("schema_"+name, func(t *testing.T) {
			assertStatus(t, ValidateSchema(schema), ErrInvalidSchema, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
			// A stored schema that no longer compiles never validates arguments.
			assertStatus(t, ValidateArgs(schema, fx.ValidArgs[0]), ErrInvalid, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
		})
	}
	// A readable, valid local schema file is still refused: compiling never touches the filesystem.
	local := filepath.Join(t.TempDir(), "owner.json")
	if err := os.WriteFile(local, []byte(`{"type":"string"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	localRef := json.RawMessage(`{"type":"object","properties":{"owner":{"$ref":"file://` + filepath.ToSlash(local) + `"}}}`)
	assertStatus(t, ValidateSchema(localRef), ErrInvalidSchema, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	huge := `{"type":"object","description":"` + strings.Repeat("x", maxSchemaBytes) + `"}`
	assertStatus(t, ValidateSchema(json.RawMessage(huge)), ErrInvalidSchema, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	// The public message never echoes argument values.
	err := ValidateArgs(fx.Version.JSONSchema, json.RawMessage(`{"owner":"ghp_leakyleakyleakyleaky","repo":"r","pull_number":"x"}`))
	if strings.Contains(publicMessage(err), "ghp_") || publicMessage(err) != "invalid arguments" {
		t.Fatalf("args error leaks: %q", publicMessage(err))
	}

	// The service validates against the stored version and denies before any side effect.
	svc := unitService(t, true)
	before := touchedDB.Load()
	_, err = svc.CreateVersion(unitContext(t, "admin", "bad-schema"), fx.Tool.Name, VersionInput{
		JSONSchema: fx.InvalidSchemas["file_ref"], BaseRisk: "high", Reversibility: "irreversible", Environments: []string{"ci"}})
	assertStatus(t, err, ErrInvalidSchema, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	if touchedDB.Load() != before {
		t.Fatal("invalid schema reached the database")
	}
}

// TestUnknownEnvRejected proves environments are a non-empty, duplicate-free subset of the
// seven canonical topology names; anything else (legacy prod, airgap, typos) is 400.
func TestUnknownEnvRejected(t *testing.T) {
	fx := loadCapabilityFixture(t)
	canonical := []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp"}
	if got := Environments(); !slices.Equal(got, canonical) {
		t.Fatalf("environments = %v, want %v", got, canonical)
	}
	if err := ValidateEnvironments(canonical); err != nil {
		t.Fatalf("canonical set rejected: %v", err)
	}
	if err := ValidateEnvironments(fx.Version.Environments); err != nil {
		t.Fatalf("fixture environments rejected: %v", err)
	}
	for name, envs := range fx.UnknownEnvironments {
		t.Run(name, func(t *testing.T) {
			assertStatus(t, ValidateEnvironments(envs), ErrUnknownEnvironment, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
		})
	}
	for name, envs := range map[string][]string{"empty": {}, "nil": nil, "duplicate": {"ci", "ci"}} {
		t.Run(name, func(t *testing.T) {
			assertStatus(t, ValidateEnvironments(envs), ErrInvalid, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
		})
	}

	// Unknown environment is 400 before the database is reached, for every caller role that could write.
	svc := unitService(t, true)
	before := touchedDB.Load()
	in := fx.Version
	in.Environments = []string{"staging", "prod"}
	_, err := svc.CreateVersion(unitContext(t, "admin", "unknown-env"), fx.Tool.Name, in)
	assertStatus(t, err, ErrUnknownEnvironment, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	if touchedDB.Load() != before {
		t.Fatal("unknown environment reached the database")
	}
	// Over HTTP the same request is an ErrorV1 400.
	body, _ := json.Marshal(in)
	req := httptest.NewRequest(http.MethodPost, "/v1/tools/github.pr.merge/versions", bytes.NewReader(body)).WithContext(unitContext(t, "admin", "unknown-env-http"))
	rec := httptest.NewRecorder()
	NewHandler(svc).ServeHTTP(rec, req)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), `"code":"ERROR_CODE_V1_INVALID_ARGUMENT"`) || !strings.Contains(rec.Body.String(), `"message":"unknown environment"`) {
		t.Fatalf("http unknown env = %d %s", rec.Code, rec.Body.String())
	}
	if touchedDB.Load() != before {
		t.Fatal("unknown environment reached the database over HTTP")
	}
}

func TestCapabilityNamesAndEnums(t *testing.T) {
	fx := loadCapabilityFixture(t)
	for _, name := range append(fx.Names.Valid, fx.Tool.Name, fx.MCPServer.Name) {
		if !ValidName(name) {
			t.Errorf("%q rejected", name)
		}
	}
	for _, name := range append(fx.Names.Invalid, "", strings.Repeat("a.", 64)+"b") {
		if ValidName(name) {
			t.Errorf("%q accepted", name)
		}
	}
	for _, in := range []VersionInput{
		{JSONSchema: fx.Version.JSONSchema, BaseRisk: "critical", Reversibility: "reversible", Environments: []string{"ci"}},
		{JSONSchema: fx.Version.JSONSchema, BaseRisk: "low", Reversibility: "undoable", Environments: []string{"ci"}},
		{JSONSchema: fx.Version.JSONSchema, BaseRisk: "", Reversibility: "reversible", Environments: []string{"ci"}},
	} {
		assertStatus(t, validateVersionInput(in), ErrInvalid, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	}
	for _, ref := range []string{"https://mcp.example.com", "mcp:../etc", "mcp:", "mcp:a/b", "http://169.254.169.254/latest", "MCP:github"} {
		in := fx.MCPServer
		in.EndpointRef = ref
		assertStatus(t, validateMCPServerInput(in), ErrInvalid, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	}
	dup := fx.MCPServer
	dup.DeclaredTools = []string{"github.pr.merge", "github.pr.merge"}
	assertStatus(t, validateMCPServerInput(dup), ErrInvalid, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	if err := validateMCPServerInput(fx.MCPServer); err != nil {
		t.Fatalf("fixture MCP server rejected: %v", err)
	}
}

// TestToolDenyBeforeSideEffect: pack-off, unauthenticated, forbidden and unsafe idempotency
// keys are decided before the database is reached.
func TestToolDenyBeforeSideEffect(t *testing.T) {
	fx := loadCapabilityFixture(t)
	before := touchedDB.Load()
	_, err := unitService(t, false).Create(unitContext(t, "admin", "k"), fx.Tool)
	assertStatus(t, err, ErrNotFound, 404, "ERROR_CODE_V1_NOT_FOUND")
	_, err = unitService(t, true).Create(context.Background(), fx.Tool)
	assertStatus(t, err, ErrUnauthenticated, 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	_, err = unitService(t, true).Create(unitContext(t, "reviewer", "k"), fx.Tool)
	assertStatus(t, err, ErrForbidden, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	_, err = unitService(t, true).Create(unitContext(t, "admin", "token=abc"), fx.Tool)
	assertStatus(t, err, ErrInvalid, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	_, err = unitService(t, true).Create(unitContext(t, "admin", ""), fx.Tool)
	assertStatus(t, err, ErrInvalid, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	_, err = unitService(t, true).Get(unitContext(t, "admin", ""), "Not A Name")
	assertStatus(t, err, ErrNotFound, 404, "ERROR_CODE_V1_NOT_FOUND")
	if touchedDB.Load() != before {
		t.Fatal("a denied call reached the database")
	}

	// Pack off: every path, known or not, is the same 404 and nothing is decoded.
	handler := NewHandler(unitService(t, false))
	var bodies []string
	for _, target := range []string{"/v1/tools", "/v1/tools/github.pr.merge", "/v1/mcp-servers", "/v1/nothing"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil).WithContext(unitContext(t, "admin", "")))
		if rec.Code != 404 || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s pack-off = %d", target, rec.Code)
		}
		bodies = append(bodies, rec.Body.String())
	}
	for _, body := range bodies[1:] {
		if body != bodies[0] {
			t.Fatalf("pack-off bodies differ: %s vs %s", body, bodies[0])
		}
	}
	if touchedDB.Load() != before {
		t.Fatal("pack-off reached the database")
	}
}

// TestToolPatchPresence: an omitted field is left alone, an explicit null clears the MCP
// reference, and the immutable name is rejected as an unknown field.
func TestToolPatchPresence(t *testing.T) {
	var cleared ToolUpdate
	if err := decodeStrict(strings.NewReader(`{"mcp_server_ref":null}`), &cleared); err != nil {
		t.Fatal(err)
	}
	if !cleared.MCPServerRef.Set || cleared.MCPServerRef.Value != nil {
		t.Fatalf("cleared = %+v", cleared)
	}
	var set ToolUpdate
	if err := decodeStrict(strings.NewReader(`{"mcp_server_ref":"github.mcp"}`), &set); err != nil {
		t.Fatal(err)
	}
	if !set.MCPServerRef.Set || set.MCPServerRef.Value == nil || *set.MCPServerRef.Value != "github.mcp" {
		t.Fatalf("set = %+v", set)
	}
	for _, body := range []string{`{"name":"github.pr.close"}`, `{}`, `{"mcp_server_ref":"Not A Name"}`, `{"mcp_server_ref":null} {}`} {
		var in ToolUpdate
		err := decodeStrict(strings.NewReader(body), &in)
		if err == nil {
			err = validateToolUpdate(in)
		}
		assertStatus(t, err, ErrInvalid, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	}
}

// TestToolPatchRefusesDescription: the tool's description is immutable; a PATCH
// naming it is an unknown field (400), alone or next to mcp_server_ref.
func TestToolPatchRefusesDescription(t *testing.T) {
	for _, body := range []string{`{"description":"x"}`, `{"description":"x","mcp_server_ref":null}`} {
		var in ToolUpdate
		assertStatus(t, decodeStrict(strings.NewReader(body), &in), ErrInvalid, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	}
	var empty ToolUpdate
	if err := decodeStrict(strings.NewReader(`{}`), &empty); err != nil {
		t.Fatal(err)
	}
	assertStatus(t, validateToolUpdate(empty), ErrInvalid, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	var cleared ToolUpdate
	if err := decodeStrict(strings.NewReader(`{"mcp_server_ref":null}`), &cleared); err != nil {
		t.Fatal(err)
	}
	if err := validateToolUpdate(cleared); err != nil {
		t.Fatalf("mcp_server_ref null refused: %v", err)
	}
}

// TestHoldRequired: a version is held exactly when it lowers base_risk or
// reversibility against the floor: the previous version's class, or high and irreversible for
// a first version or a previous one still pending.
func TestHoldRequired(t *testing.T) {
	type tc struct {
		name     string
		previous *Previous
		next     Class
		held     bool
	}
	var cases []tc
	for _, risk := range []string{RiskLow, RiskMedium, RiskHigh} {
		for _, rev := range []string{Reversible, Compensable, Irreversible} {
			cases = append(cases, tc{"first_" + risk + "_" + rev, nil, Class{risk, rev}, risk != RiskHigh || rev != Irreversible})
		}
	}
	mc := &Previous{Class: Class{RiskMedium, Compensable}}
	pending := &Previous{Class: Class{RiskLow, Reversible}, Pending: true}
	cases = append(cases,
		tc{"same_class", mc, Class{RiskMedium, Compensable}, false},
		tc{"raises_risk", mc, Class{RiskHigh, Compensable}, false},
		tc{"raises_reversibility", mc, Class{RiskMedium, Irreversible}, false},
		tc{"lowers_risk_only", mc, Class{RiskLow, Compensable}, true},
		tc{"lowers_reversibility_only", mc, Class{RiskMedium, Reversible}, true},
		tc{"pending_previous_same_class", pending, Class{RiskLow, Reversible}, true},
		tc{"pending_previous_worst_class", pending, Class{RiskHigh, Irreversible}, false},
		tc{"unknown_risk", mc, Class{"critical", Irreversible}, true},
		tc{"unknown_reversibility", mc, Class{RiskHigh, "undoable"}, true},
		tc{"unknown_previous_is_compared_as_given", &Previous{Class: Class{RiskHigh, Irreversible}}, Class{RiskHigh, Irreversible}, false},
	)
	for _, c := range cases {
		if got := HoldRequired(c.previous, c.next); got != c.held {
			t.Errorf("%s: HoldRequired = %t, want %t", c.name, got, c.held)
		}
	}
}

// TestClassificationPendingError: the 412 classification_pending body names the
// open change request; no other error carries details.
func TestClassificationPendingError(t *testing.T) {
	const id = "01999999-0000-7000-8000-0000000000f7"
	err := error(&PendingError{ChangeRequestID: id})
	if !errors.Is(err, ErrPrecondition) {
		t.Fatal("PendingError is not a failed precondition")
	}
	render := func(err error) (int, map[string]any) {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/tools/github.pr.merge/versions", nil).WithContext(unitContext(t, "admin", "k"))
		writeError(rec, req, err)
		var body map[string]any
		if jerr := json.Unmarshal(rec.Body.Bytes(), &body); jerr != nil {
			t.Fatal(jerr)
		}
		return rec.Code, body
	}
	code, body := render(err)
	if code != 412 || body["code"] != "ERROR_CODE_V1_FAILED_PRECONDITION" || body["message"] != "classification pending" {
		t.Fatalf("pending = %d %v", code, body)
	}
	details, _ := body["details"].([]any)
	if len(details) != 2 || details[0] != "classification_pending" || details[1] != "change_request_id="+id {
		t.Fatalf("pending details = %v", body["details"])
	}
	for _, other := range []error{ErrPrecondition, errIfMatchRequired, ErrInvalid, ErrConflict, ErrNotFound, ErrUnavailable} {
		if _, body := render(other); body["details"] != nil || len(body) != 3 {
			t.Fatalf("%v body = %v, want no details", other, body)
		}
	}
}

// TestVersionInputDescription: a version's own description is at most 1024 runes
// of valid UTF-8, optional, and bound by the request hash (absent, empty and set differ).
func TestVersionInputDescription(t *testing.T) {
	fx := loadCapabilityFixture(t)
	with := func(d *string) VersionInput {
		in := fx.Version
		in.Description = d
		return in
	}
	str := func(s string) *string { return &s }
	for name, d := range map[string]*string{"too_long": str(strings.Repeat("é", 1025)), "invalid_utf8": str("bad\xff")} {
		t.Run(name, func(t *testing.T) {
			assertStatus(t, validateVersionInput(with(d)), ErrInvalid, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
		})
	}
	for name, d := range map[string]*string{"max": str(strings.Repeat("é", 1024)), "absent": nil, "empty": str("")} {
		if err := validateVersionInput(with(d)); err != nil {
			t.Fatalf("%s description refused: %v", name, err)
		}
	}
	absent, empty, x := versionHash("github.pr.merge", with(nil)), versionHash("github.pr.merge", with(str(""))), versionHash("github.pr.merge", with(str("x")))
	if absent == empty || absent == x || empty == x {
		t.Fatal("the version request hash does not bind the description")
	}
	if x != versionHash("github.pr.merge", with(str("x"))) {
		t.Fatal("the version request hash is not deterministic")
	}
	var decoded VersionInput
	if err := decodeStrict(strings.NewReader(`{"json_schema":{"type":"object"},"base_risk":"high","reversibility":"irreversible","environments":["ci"],"description":"v2"}`), &decoded); err != nil ||
		decoded.Description == nil || *decoded.Description != "v2" {
		t.Fatalf("description not decoded: %v %+v", err, decoded)
	}
}

// TestRequestHashBindsIdempotency: the replay hash covers the operation, the target and the body.
func TestRequestHashBindsIdempotency(t *testing.T) {
	fx := loadCapabilityFixture(t)
	a := requestHash("tool.create", "", fx.Tool)
	if a != requestHash("tool.create", "", fx.Tool) || len(a) != 64 {
		t.Fatal("request hash is not deterministic")
	}
	other := fx.Tool
	other.Description = "Merge something else"
	if a == requestHash("tool.create", "", other) || a == requestHash("tool.update", "", fx.Tool) || a == requestHash("tool.create", "x", fx.Tool) {
		t.Fatal("request hash ignores operation, target or body")
	}
}

// TestWorstCaseAttributes: a version without approved attributes reads as secret output that
// reads private data, ingests untrusted content and reaches an external destination, with no schema.
func TestWorstCaseAttributes(t *testing.T) {
	got, err := json.Marshal(WorstCaseAttributes())
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"state":"unset","output_classification":"secret","reads_private_data":true,"ingests_untrusted_content":true,"external_egress":true,"output_schema":null,"revision":0,"change_request_id":null,"approved_by":null,"approved_at":null}`
	if string(got) != want {
		t.Fatalf("WorstCaseAttributes =\n%s\nwant\n%s", got, want)
	}
}

// TestOutputClassificationsAreTaintLevels: the output vocabulary is the four taint levels,
// lowest first.
func TestOutputClassificationsAreTaintLevels(t *testing.T) {
	levels := OutputClassifications()
	want := []string{string(taint.Public), string(taint.Internal), string(taint.Confidential), string(taint.Secret)}
	if !slices.Equal(levels, want) {
		t.Fatalf("OutputClassifications = %v, want %v", levels, want)
	}
	for i, level := range levels {
		parsed, err := taint.ParseClassification(level)
		if err != nil || parsed.Rank() != i {
			t.Fatalf("%s: ParseClassification = %v %v, rank %d, want rank %d", level, parsed, err, parsed.Rank(), i)
		}
	}
	levels[0] = "changed"
	if OutputClassifications()[0] != "public" {
		t.Fatal("OutputClassifications returns its own backing array")
	}
}

// TestOutputAttributesFromRow (fail closed): a full row is approved with its values and schema; a
// NULL output_schema encodes as JSON null; any other NULL column reads as the worst case.
func TestOutputAttributesFromRow(t *testing.T) {
	at := time.Date(2026, 12, 2, 1, 2, 3, 0, time.FixedZone("x", 3600))
	type row struct {
		class          sql.NullString
		reads, ingests sql.NullBool
		egress         sql.NullBool
		schema         []byte
		revision       sql.NullInt64
		change, by     sql.NullString
		approvedAt     sql.NullTime
	}
	full := func() row {
		return row{sql.NullString{String: "confidential", Valid: true}, sql.NullBool{Bool: false, Valid: true}, sql.NullBool{Bool: true, Valid: true},
			sql.NullBool{Bool: false, Valid: true}, []byte(`{"type":"object"}`), sql.NullInt64{Int64: 3, Valid: true},
			sql.NullString{String: "01999999-0000-7000-8000-0000000000c1", Valid: true}, sql.NullString{String: unitPrincipal, Valid: true},
			sql.NullTime{Time: at, Valid: true}}
	}
	read := func(r row) OutputAttributes {
		return outputAttributes(r.class, r.reads, r.ingests, r.egress, r.schema, r.revision, r.change, r.by, r.approvedAt)
	}
	got, err := json.Marshal(read(full()))
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"state":"approved","output_classification":"confidential","reads_private_data":false,"ingests_untrusted_content":true,"external_egress":false,"output_schema":{"type":"object"},"revision":3,"change_request_id":"01999999-0000-7000-8000-0000000000c1","approved_by":"01999999-0000-7000-8000-0000000000aa","approved_at":"2026-12-02T00:02:03Z"}`
	if string(got) != want {
		t.Fatalf("full row =\n%s\nwant\n%s", got, want)
	}
	noSchema := full()
	noSchema.schema = nil
	attrs := read(noSchema)
	encoded, _ := json.Marshal(attrs)
	if attrs.State != AttributesApproved || !strings.Contains(string(encoded), `"output_schema":null`) {
		t.Fatalf("row without a schema = %s", encoded)
	}
	worst, _ := json.Marshal(WorstCaseAttributes())
	for name, clear := range map[string]func(*row){
		"output_classification":     func(r *row) { r.class.Valid = false },
		"reads_private_data":        func(r *row) { r.reads.Valid = false },
		"ingests_untrusted_content": func(r *row) { r.ingests.Valid = false },
		"external_egress":           func(r *row) { r.egress.Valid = false },
		"revision":                  func(r *row) { r.revision.Valid = false },
		"change_request_id":         func(r *row) { r.change.Valid = false },
		"approved_by":               func(r *row) { r.by.Valid = false },
		"approved_at":               func(r *row) { r.approvedAt.Valid = false },
	} {
		r := full()
		clear(&r)
		if got, _ := json.Marshal(read(r)); string(got) != string(worst) {
			t.Errorf("NULL %s reads %s, want the worst case %s", name, got, worst)
		}
	}
}

// TestVersionCreateRefusesAttributes: a version create body naming any output attribute is an
// unknown field (400); attributes are set only by a tool_attributes change request.
func TestVersionCreateRefusesAttributes(t *testing.T) {
	const body = `{"json_schema":{"type":"object"},"base_risk":"high","reversibility":"irreversible","environments":["ci"]`
	var valid VersionInput
	if err := decodeStrict(strings.NewReader(body+`}`), &valid); err != nil {
		t.Fatalf("valid version body refused: %v", err)
	}
	for _, extra := range []string{`"output_classification":"public"`, `"reads_private_data":false`, `"ingests_untrusted_content":false`,
		`"external_egress":false`, `"output_schema":{"type":"object"}`, `"output_attributes":{"state":"approved"}`} {
		var in VersionInput
		assertStatus(t, decodeStrict(strings.NewReader(body+`,`+extra+`}`), &in), ErrInvalid, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	}
}
