package main

// the Policy Studio's composition. The public key is optional and boot-validated; the
// studio is mounted behind the human chain under pack agp.policy; without the maker-checker
// module or the key, proposing is a 503 and the rest answers.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policystudio"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
)

func policyKeyPEM(t *testing.T, curve elliptic.Curve) (public, private string, key *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE " + "KEY", Bytes: priv})), key
}

// TestPolicyStudioPublicKeyConfig: CONTROL_API_POLICY_PUBLIC_KEY_FILE is optional, validated
// at boot, holds public keys only, and a refusal never echoes the file's bytes.
func TestPolicyStudioPublicKeyConfig(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	getenv := func(vars map[string]string) func(string) string { return func(k string) string { return vars[k] } }
	c, err := loadConfig(getenv(map[string]string{}))
	if err != nil || c.policyVerifier != nil {
		t.Fatalf("unset: %v, verifier %v", err, c.policyVerifier != nil)
	}
	pubA, privA, keyA := policyKeyPEM(t, elliptic.P256())
	pubB, _, keyB := policyKeyPEM(t, elliptic.P256())
	c, err = loadConfig(getenv(map[string]string{"CONTROL_API_POLICY_PUBLIC_KEY_FILE": write("one.pem", pubA)}))
	idA, _ := policyversion.KeyID(&keyA.PublicKey)
	idB, _ := policyversion.KeyID(&keyB.PublicKey)
	if err != nil || c.policyVerifier == nil || len(c.policyVerifier.KeyIDs()) != 1 || c.policyVerifier.KeyIDs()[0] != idA {
		t.Fatalf("one key: %v", err)
	}
	c, err = loadConfig(getenv(map[string]string{"CONTROL_API_POLICY_PUBLIC_KEY_FILE": write("two.pem", pubA+pubB)}))
	if err != nil || len(c.policyVerifier.KeyIDs()) != 2 || idA == idB {
		t.Fatalf("two keys (rotation): %v", err)
	}
	pub384, _, _ := policyKeyPEM(t, elliptic.P384())
	for name, content := range map[string]string{"a private key": privA, "a P-384 key": pub384, "not a key": "SENTINEL-not-a-pem", "trailing text": pubA + "SENTINEL", "empty": ""} {
		_, err = loadConfig(getenv(map[string]string{"CONTROL_API_POLICY_PUBLIC_KEY_FILE": write("bad.pem", content)}))
		if err == nil || !strings.Contains(err.Error(), "CONTROL_API_POLICY_PUBLIC_KEY_FILE") || strings.Contains(err.Error(), "SENTINEL") || strings.Contains(err.Error(), "BEGIN") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err = loadConfig(getenv(map[string]string{"CONTROL_API_POLICY_PUBLIC_KEY_FILE": filepath.Join(dir, "absent")})); err == nil ||
		!strings.Contains(err.Error(), "CONTROL_API_POLICY_PUBLIC_KEY_FILE") {
		t.Fatalf("absent key file: %v", err)
	}
}

// TestPolicyStudioMounted: the studio answers behind the human chain when agp.policy is on for
// the tenant; the catalogue needs no dependency; proposing without Temporal (no maker-checker
// module) is a clear 503, and so is proposing without the public key.
func TestPolicyStudioMounted(t *testing.T) {
	if policystudio.Pack != "agp.policy" {
		t.Fatalf("pack %q", policystudio.Pack)
	}
	draft := "/v1/policy/drafts/01900000-0000-7000-8000-0000000000d1"
	details := func(body string) string {
		var out struct{ Details []string }
		_ = json.Unmarshal([]byte(body), &out)
		return strings.Join(out.Details, ",")
	}
	comp, _, ents := testComposition(t, nil)
	if comp.handlers["modules/governance/sod/policystudio.NewHandler"] == nil {
		t.Fatal("the studio is not composed")
	}
	// Pack off for the tenant: the absent route's 404.
	if w := do(comp.handler, sessionRequest(http.MethodGet, "/v1/policy/templates", "", "")); w.Code != http.StatusNotFound {
		t.Fatalf("pack off = %d", w.Code)
	}
	ents.set(tenantA, string(policystudio.Pack), "enabled")
	w := do(comp.handler, sessionRequest(http.MethodGet, "/v1/policy/templates", "", ""))
	var list struct {
		Items []struct {
			ID, Digest, Source string
			Libraries          map[string]string
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || w.Code != http.StatusOK || len(list.Items) != 4 || list.Items[0].ID != "tool-access" ||
		list.Items[1].ID != "tool-history" || list.Items[2].ID != "tool-injection" || list.Items[3].ID != "tool-steer" || len(list.Items[0].Libraries) != 0 ||
		!strings.Contains(list.Items[1].Libraries["lib/history.rego"], "package lib.history") ||
		!strings.HasPrefix(list.Items[0].Digest, "sha256:") || !strings.Contains(list.Items[0].Source, "package templates.tool_access") {
		t.Fatalf("templates = %d %s", w.Code, w.Body.String())
	}
	// A write needs the CSRF token and an Idempotency-Key like every other write of the chain.
	if w = do(comp.handler, sessionRequest(http.MethodPost, draft+"/propose", "", "")); w.Code != http.StatusForbidden {
		t.Fatalf("propose without the CSRF token = %d %s", w.Code, w.Body.String())
	}
	propose := func(h http.Handler) (int, string) {
		r := sessionRequest(http.MethodPost, draft+"/propose", "", csrfA)
		r.Header.Set("Idempotency-Key", "studio-mount-1")
		w := do(h, r)
		return w.Code, details(w.Body.String())
	}
	// No Temporal in this composition: there is no maker-checker module to file with.
	if code, reason := propose(comp.handler); code != http.StatusServiceUnavailable || reason != policystudio.ReasonChangesUnavailable {
		t.Fatalf("propose without the maker-checker module = %d %s", code, reason)
	}
	// With Temporal and no public key: publishing is not configured.
	withTemporal := func(d *deps) {
		d.objects = newStubObjects()
		d.temporal = &temporalDeps{executor: stubExecutor{}, signals: stubSignals{}, schedules: stubSchedules{}, taskQueue: "platform-workflows"}
	}
	comp, _, ents = testComposition(t, withTemporal)
	ents.set(tenantA, string(policystudio.Pack), "enabled")
	if code, reason := propose(comp.handler); code != http.StatusServiceUnavailable || reason != policystudio.ReasonSigningUnavailable {
		t.Fatalf("propose without the public key = %d %s", code, reason)
	}
	// With both, the request passes the studio's own checks and reaches the database (the
	// unit composition's database knows no policy_drafts table, so that is a 503 with no reason).
	_, _, key := policyKeyPEM(t, elliptic.P256())
	verifier, err := policyversion.NewVerifier(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	comp, _, ents = testComposition(t, func(d *deps) { withTemporal(d); d.cfg.policyVerifier = verifier })
	ents.set(tenantA, string(policystudio.Pack), "enabled")
	if code, reason := propose(comp.handler); code != http.StatusServiceUnavailable || reason != "" {
		t.Fatalf("propose with everything configured and no schema = %d %q", code, reason)
	}
}
