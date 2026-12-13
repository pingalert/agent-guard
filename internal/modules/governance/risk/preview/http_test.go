package preview

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/risk"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	previewTenant    = "01900000-0000-7000-8000-000000000301"
	previewPrincipal = "01900000-0000-7000-8000-000000000302"
)

func riskMap(t *testing.T) *toolgw.RiskMap {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "..", "policies", "governance", "risk_map.rego"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := toolgw.NewRiskMap(string(src))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func on(context.Context) bool  { return true }
func off(context.Context) bool { return false }

func preview(t *testing.T, h http.Handler, role, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, PreviewRoute[len("POST "):], strings.NewReader(body))
	if role != "" {
		ctx, err := tenancy.WithTenant(r.Context(), previewTenant)
		if err != nil {
			t.Fatal(err)
		}
		r = r.WithContext(audit.WithVerifiedIdentity(ctx, role, previewPrincipal))
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

const goodPreview = `{"tool_name":"payments.refund.execute","base_risk":3,"labels":["payments"],"environment":"prod-saas","blast_radius":2,"reversible":false,"trust_score":40,"chain_depth":2}`

// TestRiskPreviewMatchesScore: the response is exactly risk.Score plus the risk_map decision.
func TestRiskPreviewMatchesScore(t *testing.T) {
	m := riskMap(t)
	h := NewHandler(m, on)
	for _, body := range []string{
		goodPreview,
		`{"tool_name":"docs.read.page","base_risk":0,"labels":[],"environment":"local","blast_radius":0,"reversible":true,"trust_score":100,"chain_depth":0}`,
		`{"tool_name":"ops.db.drop","base_risk":5,"labels":["exfil"],"environment":"prod-saas","blast_radius":5,"reversible":false,"trust_score":0,"chain_depth":4}`,
		`{"tool_name":"crm.contact.update","base_risk":2,"labels":["crm"],"environment":"staging","blast_radius":1,"reversible":true,"trust_score":70,"chain_depth":1}`,
	} {
		w := preview(t, h, "operator", body)
		if w.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", body, w.Code, w.Body.String())
		}
		var in risk.RiskInput
		if err := json.Unmarshal([]byte(body), &in); err != nil {
			t.Fatal(err)
		}
		want := risk.Score(in)
		var got PreviewResponse
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Score != want.Score || len(got.Breakdown) != len(want.Breakdown) || got.Decision != m.Decide(context.Background(), want.Score, true) {
			t.Fatalf("preview %+v, score %+v", got, want)
		}
		for i := range want.Breakdown {
			if got.Breakdown[i] != want.Breakdown[i] {
				t.Fatalf("breakdown[%d] = %+v want %+v", i, got.Breakdown[i], want.Breakdown[i])
			}
		}
		if strings.Contains(w.Body.String(), "invalid") {
			t.Fatalf("invalid marker leaked: %s", w.Body.String())
		}
	}
}

// TestRiskPreviewErrors: malformed / unknown / duplicate / case-variant / missing /
// out-of-range input is 400; pack off 404; no identity 401; no agent.manage 403; no risk map
// 503 (never a lower decision).
func TestRiskPreviewErrors(t *testing.T) {
	h := NewHandler(riskMap(t), on)
	for name, body := range map[string]string{
		"malformed":       `{"tool_name":`,
		"not an object":   `[]`,
		"missing field":   `{"tool_name":"a.b","base_risk":1,"labels":[],"environment":"local","blast_radius":0,"reversible":true,"trust_score":1}`,
		"unknown field":   strings.Replace(goodPreview, `"chain_depth":2`, `"chain_depth":2,"risk":"low"`, 1),
		"duplicate field": strings.Replace(goodPreview, `"chain_depth":2`, `"chain_depth":2,"chain_depth":0`, 1),
		"case variant":    strings.Replace(goodPreview, `"base_risk"`, `"Base_Risk"`, 1),
		"string number":   strings.Replace(goodPreview, `"base_risk":3`, `"base_risk":"3"`, 1),
		"fraction":        strings.Replace(goodPreview, `"base_risk":3`, `"base_risk":3.5`, 1),
		"null labels":     strings.Replace(goodPreview, `"labels":["payments"]`, `"labels":null`, 1),
		"string bool":     strings.Replace(goodPreview, `"reversible":false`, `"reversible":"false"`, 1),
		"out of range":    strings.Replace(goodPreview, `"base_risk":3`, `"base_risk":9`, 1),
		"bad environment": strings.Replace(goodPreview, `"prod-saas"`, `"moon"`, 1),
		"trailing data":   goodPreview + `{}`,
	} {
		if w := preview(t, h, "operator", body); w.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d %s", name, w.Code, w.Body.String())
		}
	}
	if w := preview(t, NewHandler(riskMap(t), off), "operator", goodPreview); w.Code != http.StatusNotFound {
		t.Fatalf("pack off = %d", w.Code)
	}
	if w := preview(t, NewHandler(riskMap(t), nil), "operator", goodPreview); w.Code != http.StatusNotFound {
		t.Fatalf("no pack check = %d", w.Code)
	}
	if w := preview(t, h, "", goodPreview); w.Code != http.StatusUnauthorized {
		t.Fatalf("no identity = %d", w.Code)
	}
	if w := preview(t, h, "reviewer", goodPreview); w.Code != http.StatusForbidden {
		t.Fatalf("no agent.manage = %d", w.Code)
	}
	if w := preview(t, NewHandler(nil, on), "operator", goodPreview); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("no risk map = %d", w.Code)
	}
}
