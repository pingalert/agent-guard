package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/runtoken"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// runTokenFiles writes a generated P-256 key (PKCS #8 PEM, or SEC1 with sec1) and a keyring in which it
// has status; no key is committed.
func runTokenFiles(t *testing.T, status string, sec1 bool) (key *ecdsa.PrivateKey, keyFile, ringFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, kind := []byte(nil), "PRIVATE KEY"
	if sec1 {
		der, err, kind = mustSEC1(t, key), nil, "EC PRIVATE KEY"
	} else {
		der, err = x509.MarshalPKCS8PrivateKey(key)
	}
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyFile, ringFile = filepath.Join(dir, "private-key.pem"), filepath.Join(dir, "keyring.json")
	if err = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	id, pub, err := runtoken.EncodePublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherID, otherPub, _ := runtoken.EncodePublicKey(&other.PublicKey)
	raw, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"key_id": id, "public_key": pub, "status": status},
		{"key_id": otherID, "public_key": otherPub, "status": runtoken.KeyActive}}})
	if err = os.WriteFile(ringFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return key, keyFile, ringFile
}

func mustSEC1(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// TestRunTokenConfig (F31): the three variables are set together, the key is a PKCS #8 P-256 key that is
// an active key of the keyring and neither the kill snapshot key, the local issuer's nor a Policy Studio
// key, the trust domain is the agents' where CONTROL_API_SPIFFE_TRUST_DOMAIN is set, and every refusal
// names its variable and never a file's content; loadConfig reads them after the other keys.
func TestRunTokenConfig(t *testing.T) {
	key, keyFile, ringFile := runTokenFiles(t, runtoken.KeyActive, false)
	_, retiredKey, retiredRing := runTokenFiles(t, runtoken.KeyRetired, false)
	_, sec1Key, sec1Ring := runTokenFiles(t, runtoken.KeyActive, true)
	pkix, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	policyFile := filepath.Join(t.TempDir(), "policy-public.pem") // the run key's public half as a Policy Studio key
	if err = os.WriteFile(policyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix}), 0o600); err != nil {
		t.Fatal(err)
	}
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	all := func(kv ...string) func(string) string {
		return env(append([]string{envRunKeyFile, keyFile, envRunKeyringFile, ringFile, envRunTrustDomain, "example.org"}, kv...)...)
	}
	for name, tc := range map[string]struct {
		getenv  func(string) string
		local   *ecdsa.PublicKey
		says    string
		agentTD string
	}{
		"keyring without key":      {env(envRunKeyringFile, ringFile), nil, "require " + envRunKeyFile, ""},
		"trust domain without key": {env(envRunTrustDomain, "example.org"), nil, "require " + envRunKeyFile, ""},
		"key without keyring":      {env(envRunKeyFile, keyFile, envRunTrustDomain, "example.org"), nil, envRunKeyringFile + " is required with", ""},
		"key without trust domain": {env(envRunKeyFile, keyFile, envRunKeyringFile, ringFile), nil, envRunTrustDomain + " must be", ""},
		"trust domain not one":     {all(envRunTrustDomain, "Example.org/x"), nil, envRunTrustDomain + " must be", ""},
		"unreadable key":           {all(envRunKeyFile, filepath.Join(t.TempDir(), "none.pem")), nil, envRunKeyFile + " is unreadable", ""},
		"SEC1 key":                 {all(envRunKeyFile, sec1Key, envRunKeyringFile, sec1Ring), nil, envRunKeyFile + ": runtoken", ""},
		"keyring is the key":       {all(envRunKeyringFile, keyFile), nil, envRunKeyringFile + ": runtoken", ""},
		"retired key":              {all(envRunKeyFile, retiredKey, envRunKeyringFile, retiredRing), nil, envRunKeyFile + " is not an active key", ""},
		"key not in the keyring":   {all(envRunKeyringFile, retiredRing), nil, envRunKeyFile + " is not an active key", ""},
		"the local issuer's key":   {all(), &key.PublicKey, "must not be the local issuer's key", ""},
		"the kill snapshot key":    {all("CONTROL_API_KILL_SIGNING_KEY_FILE", keyFile), nil, "must not be the kill snapshot key", ""},
		"a Policy Studio key":      {all("CONTROL_API_POLICY_PUBLIC_KEY_FILE", policyFile), nil, "must not be a Policy Studio key", ""},
		"another trust domain":     {all(), nil, envRunTrustDomain + " must equal CONTROL_API_SPIFFE_TRUST_DOMAIN", "other.example"},
	} {
		c := config{}
		c.agents.key = tc.local
		if tc.agentTD != "" {
			c.agents.trustDomain = spiffeid.RequireTrustDomainFromString(tc.agentTD)
		}
		err := loadRunTokenConfig(&c, tc.getenv)
		if err == nil || !strings.Contains(err.Error(), tc.says) || strings.Contains(err.Error(), "BEGIN") || c.runTokens != nil {
			t.Errorf("%s: %v (want %q)", name, err, tc.says)
		}
	}
	c := config{}
	if err := loadRunTokenConfig(&c, env()); err != nil || c.runTokens != nil {
		t.Fatalf("unset: %v", err)
	}
	if err := loadRunTokenConfig(&c, all()); err != nil || c.runTokens == nil {
		t.Fatalf("valid: %v", err)
	}
	same := config{}
	same.agents.trustDomain = spiffeid.RequireTrustDomainFromString("example.org")
	if err := loadRunTokenConfig(&same, all()); err != nil || same.runTokens == nil {
		t.Fatalf("valid, the agents' trust domain: %v", err)
	}
	_, claims, err := c.runTokens.Issue(runtoken.Subject{TenantID: "01999999-0000-7000-8000-000000000001", AgentID: "01999999-0000-7000-8000-0000000000a1",
		AgentVersionID: "01999999-0000-7000-8000-0000000000c1", RunID: "01999999-0000-7000-8000-0000000000e1"}, time.Now().Add(time.Hour))
	if err != nil || claims.SPIFFEID != "spiffe://example.org/tenant/01999999-0000-7000-8000-000000000001/agent/01999999-0000-7000-8000-0000000000a1" {
		t.Fatalf("issue: %+v %v", claims, err)
	}

	// Through loadConfig: the issuer is built, and the local issuer's key (loaded first) is refused.
	full, err := loadConfig(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": "local", envRunKeyFile: keyFile, envRunKeyringFile: ringFile, envRunTrustDomain: "example.org"}))
	if err != nil || full.runTokens == nil {
		t.Fatalf("loadConfig: %v (issuer %v)", err, full.runTokens != nil)
	}
	local := newAgentKeys(t)
	der, err := x509.MarshalPKCS8PrivateKey(local.private)
	if err != nil {
		t.Fatal(err)
	}
	localKeyFile := filepath.Join(t.TempDir(), "local-as-run-token.pem")
	if err = os.WriteFile(localKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	id, pub, _ := runtoken.EncodePublicKey(&local.private.PublicKey)
	raw, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"key_id": id, "public_key": pub, "status": runtoken.KeyActive}}})
	localRing := filepath.Join(t.TempDir(), "keyring.json")
	if err = os.WriteFile(localRing, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = loadConfig(envMap(agentEnv(local, map[string]string{envRunKeyFile: localKeyFile, envRunKeyringFile: localRing, envRunTrustDomain: agentTD}))); err == nil ||
		!strings.Contains(err.Error(), "must not be the local issuer's key") {
		t.Fatalf("loadConfig with the local issuer's key: %v", err)
	}
}

// TestRunTokenOption (F32): no key, no option; with the key the option is built, its counter is on the
// composition registry with every result from zero, and each issue is counted by result.
func TestRunTokenOption(t *testing.T) {
	d := &deps{metrics: newCompositionMetrics()}
	if opt, err := d.runTokenOption(); opt != nil || err != nil {
		t.Fatalf("without the key: %v %v", opt, err)
	}
	_, keyFile, ringFile := runTokenFiles(t, runtoken.KeyActive, false)
	d.cfg.runLease = time.Hour
	if err := loadRunTokenConfig(&d.cfg, func(k string) string {
		return map[string]string{envRunKeyFile: keyFile, envRunKeyringFile: ringFile, envRunTrustDomain: "example.org"}[k]
	}); err != nil {
		t.Fatal(err)
	}
	if opt, err := d.runTokenOption(); opt == nil || err != nil {
		t.Fatalf("with the key: %v", err)
	}
	families, err := d.metrics.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	series := 0
	for _, f := range families {
		if f.GetName() == "control_api_run_tokens_total" {
			series = len(f.GetMetric())
		}
	}
	if series != len(runTokenResults) {
		t.Fatalf("control_api_run_tokens_total has %d series before any start, want every result from zero (%d)", series, len(runTokenResults))
	}
	total, err := registerCounterVec(d.metrics.registry, prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_run_tokens_total",
		Help: "Run tokens at run start, by result: issued (signed for a start answer, counted before the commit), lease_over (no token), error (the start fails 503)."}, []string{"result"}))
	if err != nil {
		t.Fatalf("control_api_run_tokens_total is not on the composition registry: %v", err)
	}
	for _, tc := range []struct {
		err    error
		result string
	}{{nil, "issued"}, {runtoken.ErrExpired, "lease_over"}, {runtoken.ErrInvalid, "error"}} {
		before := metricValue(t, d.metrics, "control_api_run_tokens_total", "result", tc.result)
		if _, _, err := (countingRunTokens{next: stubRunTokens{err: tc.err}, total: total}).Issue(runtoken.Subject{}, time.Now()); !errors.Is(err, tc.err) {
			t.Fatalf("%s: %v", tc.result, err)
		}
		if after := metricValue(t, d.metrics, "control_api_run_tokens_total", "result", tc.result); after != before+1 {
			t.Fatalf("%s: %v -> %v", tc.result, before, after)
		}
	}
}

type stubRunTokens struct{ err error }

func (s stubRunTokens) Issue(runtoken.Subject, time.Time) (string, runtoken.Claims, error) {
	return "", runtoken.Claims{}, s.err
}
