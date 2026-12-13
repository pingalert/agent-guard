package sre

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"gopkg.in/yaml.v3"
)

const (
	httpTenant  = "01999999-0000-7000-8000-000000000001"
	httpAgent   = "01999999-0000-7000-8000-0000000000c1"
	httpRun     = "01999999-0000-7000-8000-0000000000e1"
	httpActor   = "01999999-0000-7000-8000-0000000000aa"
	httpRequest = "01999999-0000-7000-8000-0000000000b1"
)

// rollupDriver answers the tenant binding and the roll-up query with fixed rows (one row per
// agent of the configured run); everything else fails.
type rollupDriver struct {
	mu   sync.Mutex
	rows map[string][][2]string // run -> (agent, micros)
}

func (d *rollupDriver) Open(string) (driver.Conn, error) { return rollupConn{d: d}, nil }

type rollupConn struct{ d *rollupDriver }

func (c rollupConn) Prepare(q string) (driver.Stmt, error) { return rollupStmt{d: c.d, q: q}, nil }
func (rollupConn) Close() error                            { return nil }
func (rollupConn) Begin() (driver.Tx, error)               { return rollupTx{}, nil }

type rollupTx struct{}

func (rollupTx) Commit() error   { return nil }
func (rollupTx) Rollback() error { return nil }

type rollupStmt struct {
	d *rollupDriver
	q string
}

func (rollupStmt) Close() error  { return nil }
func (rollupStmt) NumInput() int { return -1 }
func (s rollupStmt) Exec([]driver.Value) (driver.Result, error) {
	if strings.Contains(s.q, "set_config") {
		return driver.RowsAffected(0), nil
	}
	return nil, errors.New("fake: unsupported")
}
func (s rollupStmt) Query(args []driver.Value) (driver.Rows, error) {
	if strings.Contains(s.q, "set_config") {
		return &rollupRows{cols: []string{"set_config"}, vals: [][]driver.Value{{"x"}}}, nil
	}
	if strings.Contains(s.q, "FROM agp_sre_cost_events WHERE run_id = $1 GROUP BY agent_id") && len(args) == 1 {
		run, _ := args[0].(string)
		s.d.mu.Lock()
		defer s.d.mu.Unlock()
		out := &rollupRows{cols: []string{"agent_id", "sum"}}
		for _, r := range s.d.rows[run] {
			out.vals = append(out.vals, []driver.Value{r[0], r[1]})
		}
		return out, nil
	}
	return nil, errors.New("fake: unsupported")
}

type rollupRows struct {
	cols []string
	vals [][]driver.Value
	i    int
}

func (r *rollupRows) Columns() []string { return r.cols }
func (r *rollupRows) Close() error      { return nil }
func (r *rollupRows) Next(dest []driver.Value) error {
	if r.i >= len(r.vals) {
		return io.EOF
	}
	copy(dest, r.vals[r.i])
	r.i++
	return nil
}

var (
	rollupOnce   sync.Once
	rollupFakeDB = &rollupDriver{}
)

func fakeRollupDB(t *testing.T, rows map[string][][2]string) *sql.DB {
	t.Helper()
	rollupOnce.Do(func() { sql.Register("sre-rollup-fake", rollupFakeDB) })
	rollupFakeDB.mu.Lock()
	rollupFakeDB.rows = rows
	rollupFakeDB.mu.Unlock()
	db, err := sql.Open("sre-rollup-fake", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func rollupRequest(t *testing.T, path, role string, tenant bool) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	ctx := r.Context()
	if tenant {
		var err error
		if ctx, err = tenancy.WithTenant(ctx, httpTenant); err != nil {
			t.Fatal(err)
		}
	}
	if role != "" {
		ctx = WithActor(ctx, Actor{PrincipalID: httpActor, Role: role, RequestID: httpRequest})
	}
	return r.WithContext(ctx)
}

func on(context.Context) bool  { return true }
func off(context.Context) bool { return false }

type errorBody struct {
	Code      string   `json:"code"`
	Message   string   `json:"message"`
	RequestID string   `json:"request_id"`
	Details   []string `json:"details"`
}

// TestCostRollupHandler (F22): the roll-up route's statuses, each ErrorV1 with no-store.
func TestCostRollupHandler(t *testing.T) {
	path := "/v1/sre/cost-rollups/" + httpRun
	db := fakeRollupDB(t, map[string][][2]string{httpRun: {{httpAgent, "1234"}}})
	h := NewCostRollupHandler(Store{DB: db}, on)
	for _, tc := range []struct {
		name   string
		h      http.Handler
		req    *http.Request
		status int
		code   string
	}{
		{"ok", h, rollupRequest(t, path, "operator", true), 200, ""},
		{"auditor_ok", h, rollupRequest(t, path, "auditor", true), 200, ""},
		{"no_actor_401", h, rollupRequest(t, path, "", true), 401, "ERROR_CODE_V1_UNAUTHENTICATED"},
		{"no_tenant_401", h, rollupRequest(t, path, "operator", false), 401, "ERROR_CODE_V1_UNAUTHENTICATED"},
		{"reviewer_403", h, rollupRequest(t, path, "reviewer", true), 403, "ERROR_CODE_V1_PERMISSION_DENIED"},
		{"pack_off", NewCostRollupHandler(Store{DB: db}, off), rollupRequest(t, path, "operator", true), 404, "ERROR_CODE_V1_NOT_FOUND"},
		{"no_gate", NewCostRollupHandler(Store{DB: db}, nil), rollupRequest(t, path, "operator", true), 404, "ERROR_CODE_V1_NOT_FOUND"},
		{"unknown_run_404", h, rollupRequest(t, "/v1/sre/cost-rollups/01999999-0000-7000-8000-0000000000e9", "operator", true), 404, "ERROR_CODE_V1_NOT_FOUND"},
		{"malformed_404", h, rollupRequest(t, "/v1/sre/cost-rollups/not-a-run", "operator", true), 404, "ERROR_CODE_V1_NOT_FOUND"},
		{"other_path_404", h, rollupRequest(t, "/v1/sre/cost-rollups", "operator", true), 404, "ERROR_CODE_V1_NOT_FOUND"},
		{"query_400", h, rollupRequest(t, path+"?agent_id=x", "operator", true), 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"unavailable_503", NewCostRollupHandler(Store{}, on), rollupRequest(t, path, "operator", true), 503, "ERROR_CODE_V1_UNAVAILABLE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			tc.h.ServeHTTP(w, tc.req)
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", w.Code, tc.status, w.Body.String())
			}
			if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
				t.Fatalf("headers %v", w.Header())
			}
			if tc.status == 200 {
				var got map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
					t.Fatal(err)
				}
				want := map[string]any{"org_id": httpTenant, "agent_id": httpAgent, "run_id": httpRun, "micros": float64(1234)}
				if len(got) != len(want) {
					t.Fatalf("body %v", got)
				}
				for k, v := range want {
					if got[k] != v {
						t.Fatalf("body %v, want %v", got, want)
					}
				}
				return
			}
			var e errorBody
			dec := json.NewDecoder(strings.NewReader(w.Body.String()))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&e); err != nil || e.Code != tc.code || e.Message == "" || e.Details == nil || e.RequestID == "" {
				t.Fatalf("ErrorV1 %s: %v", w.Body.String(), err)
			}
			if strings.Contains(w.Body.String(), "not-a-run") || strings.Contains(w.Body.String(), "agent_id=x") {
				t.Fatalf("error echoes request data: %s", w.Body.String())
			}
		})
	}
}

// openapiResponses returns the response codes and the 200 required fields of the roll-up GET in
// an OpenAPI document (a fragment or platform-v1.yaml).
func openapiResponses(t *testing.T, path string) (codes []string, required []string, errorRefs int) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]struct {
			Get struct {
				Responses map[string]struct {
					Content map[string]struct {
						Schema struct {
							Ref      string   `yaml:"$ref"`
							Required []string `yaml:"required"`
						} `yaml:"schema"`
					} `yaml:"content"`
				} `yaml:"responses"`
			} `yaml:"get"`
		} `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	op, ok := doc.Paths["/v1/sre/cost-rollups/{run_id}"]
	if !ok {
		t.Fatalf("%s: roll-up path missing", path)
	}
	for code, resp := range op.Get.Responses {
		codes = append(codes, code)
		schema := resp.Content["application/json"].Schema
		if code == "200" {
			required = append(required, schema.Required...)
		} else if schema.Ref == "#/components/schemas/ErrorV1" {
			errorRefs++
		}
	}
	sort.Strings(codes)
	sort.Strings(required)
	return codes, required, errorRefs
}

// TestCostRollupOpenAPIContract (F24): the fragment and the composed platform-v1.yaml declare
// exactly the statuses the handler answers, every error as ErrorV1, and the 200 fields it writes.
func TestCostRollupOpenAPIContract(t *testing.T) {
	wantCodes := []string{"200", "400", "401", "403", "404", "503"}
	wantFields := []string{"agent_id", "micros", "org_id", "run_id"}
	root := filepath.Join("..", "..", "..", "..")
	for _, path := range []string{filepath.Join(root, "api", "openapi", "fragments", "p5-sre.yaml"), filepath.Join(root, "api", "openapi", "platform-v1.yaml")} {
		codes, fields, refs := openapiResponses(t, path)
		if strings.Join(codes, ",") != strings.Join(wantCodes, ",") {
			t.Fatalf("%s: responses %v, want %v", path, codes, wantCodes)
		}
		if strings.Join(fields, ",") != strings.Join(wantFields, ",") {
			t.Fatalf("%s: 200 required %v, want %v", path, fields, wantFields)
		}
		if refs != len(wantCodes)-1 {
			t.Fatalf("%s: %d error responses reference ErrorV1, want %d", path, refs, len(wantCodes)-1)
		}
	}
	// The handler's JSON field names are the contract's.
	raw, err := json.Marshal(rollupBody(CostRollup{OrgID: "o", AgentID: "a", RunID: "r", Micros: 1}))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k := range got {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != strings.Join(wantFields, ",") {
		t.Fatalf("handler fields %v, want %v", keys, wantFields)
	}
}
