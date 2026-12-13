//go:build integration

package policy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

func TestDeniedCallWritesPolicyBundleAudit(t *testing.T) {
	source := policySource(t)
	eval := policy.New("platform-authz-v1", map[string]string{"authz.rego": source})
	sink := &auditCapture{}
	server := httptest.NewServer(policy.NewHandler(eval, sink, trustedAuth(t, "RISK_LEVEL_V1_HIGH", 90)))
	t.Cleanup(server.Close)
	envelope := envelopeWith(t, "dataset.read", "RISK_LEVEL_V1_HIGH", 90)
	raw := envelopeRaw(t, "dataset.read", "RISK_LEVEL_V1_HIGH", 90)
	request, err := http.NewRequest(http.MethodPost, server.URL+"/v1/policy:decide", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer sk_live_abcdefghijklmnopqrst")
	request.Header.Set("Content-Type", "application/json")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body := new(bytes.Buffer)
	if _, err := body.ReadFrom(response.Body); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", response.StatusCode, body.Bytes())
	}
	if _, err := contracts.ParseErrorJSON(body.Bytes()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body.String(), envelope.GetTenantId()) || strings.Contains(body.String(), "sk_live_abcdefghijklmnopqrst") {
		t.Fatalf("response leaked tenant or token: %s", body.String())
	}
	if len(sink.records) != 1 {
		t.Fatalf("audit records=%d", len(sink.records))
	}
	recorded, err := json.Marshal(sink.records[0])
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(recorded, &document); err != nil {
		t.Fatal(err)
	}
	policyDoc, _ := document["policy"].(map[string]any)
	bundle, _ := policyDoc["bundle"].(map[string]any)
	if bundle["version"] != "platform-authz-v1" || bundle["digest"] != bundleDigest(map[string]string{"authz.rego": source}) {
		t.Fatalf("audit policy.bundle=%v", bundle)
	}
	if strings.Contains(string(recorded), envelope.GetTenantId()) || strings.Contains(string(recorded), "sk_live_abcdefghijklmnopqrst") || strings.Contains(string(recorded), "session-token") {
		t.Fatalf("audit leaked tenant or token: %s", recorded)
	}
}

type auditCapture struct {
	records []policy.AuditRecord
	err     error
}

func (a *auditCapture) Record(_ context.Context, rec policy.AuditRecord) error {
	a.records = append(a.records, rec)
	return a.err
}

type fixtureAuth struct {
	trusted *policy.TrustedContext
	err     error
}

func (f fixtureAuth) Authenticate(*http.Request) (*policy.TrustedContext, error) {
	return f.trusted, f.err
}

func trustedAuth(t *testing.T, level string, score uint32) policy.Authenticator {
	t.Helper()
	env := envelopeWith(t, "dataset.read", level, int(score))
	return fixtureAuth{trusted: &policy.TrustedContext{
		TenantID: env.GetTenantId(), PrincipalID: env.GetPrincipal().GetId(),
		PrincipalType: env.GetPrincipal().GetType(), RiskLevel: env.GetRisk().GetLevel(), RiskScore: score,
	}}
}

func TestSpoofedCallerCannotAuthorize(t *testing.T) {
	source := policySource(t)
	eval := policy.New("platform-authz-v1", map[string]string{"authz.rego": source})
	env := envelopeRaw(t, "dataset.read", "RISK_LEVEL_V1_LOW", 10)
	good := trustedAuth(t, "RISK_LEVEL_V1_LOW", 10).(fixtureAuth).trusted
	for _, tc := range []struct {
		name   string
		auth   policy.Authenticator
		status int
	}{
		{"no_authenticator", nil, http.StatusUnauthorized},
		{"no_context", fixtureAuth{}, http.StatusUnauthorized},
		{"auth_error", fixtureAuth{err: errors.New("sk_live_private")}, http.StatusUnauthorized},
		{"no_risk", fixtureAuth{trusted: &policy.TrustedContext{TenantID: good.TenantID, PrincipalID: good.PrincipalID, PrincipalType: good.PrincipalType}}, http.StatusUnauthorized},
		{"foreign_tenant", fixtureAuth{trusted: &policy.TrustedContext{TenantID: "018f7777-7777-7777-8777-77777777777b", PrincipalID: good.PrincipalID, PrincipalType: good.PrincipalType, RiskLevel: good.RiskLevel, RiskScore: 10}}, http.StatusForbidden},
		{"foreign_principal", fixtureAuth{trusted: &policy.TrustedContext{TenantID: good.TenantID, PrincipalID: "018f7777-7777-7777-8777-77777777777b", PrincipalType: good.PrincipalType, RiskLevel: good.RiskLevel, RiskScore: 10}}, http.StatusForbidden},
		{"different_risk", trustedAuth(t, "RISK_LEVEL_V1_HIGH", 90), http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &auditCapture{}
			request := httptest.NewRequest(http.MethodPost, "/v1/policy:decide", bytes.NewReader(env))
			request.Header.Set("Authorization", "Bearer forged")
			response := httptest.NewRecorder()
			policy.NewHandler(eval, sink, tc.auth).ServeHTTP(response, request)
			if response.Code != tc.status || strings.Contains(response.Body.String(), "sk_live_private") {
				t.Fatalf("status=%d body=%s, want %d", response.Code, response.Body.String(), tc.status)
			}
		})
	}
}

func TestAuditUnavailableFailsClosed(t *testing.T) {
	eval := policy.New("platform-authz-v1", map[string]string{"authz.rego": policySource(t)})
	for _, level := range []string{"RISK_LEVEL_V1_LOW", "RISK_LEVEL_V1_HIGH"} {
		score := 10
		if level == "RISK_LEVEL_V1_HIGH" {
			score = 90
		}
		for _, tc := range []struct {
			name string
			sink policy.AuditSink
		}{
			{"nil", nil}, {"error", &auditCapture{err: errors.New("sensitive sink detail")}},
		} {
			t.Run(level+"/"+tc.name, func(t *testing.T) {
				response := httptest.NewRecorder()
				request := httptest.NewRequest(http.MethodPost, "/v1/policy:decide", bytes.NewReader(envelopeRaw(t, "dataset.read", level, score)))
				policy.NewHandler(eval, tc.sink, trustedAuth(t, level, uint32(score))).ServeHTTP(response, request)
				if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), "sensitive sink detail") {
					t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
				}
			})
		}
	}
}
