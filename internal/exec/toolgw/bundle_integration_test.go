//go:build integration

package toolgw

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/bundle"
)

// integration: Bad signature -> deny execute. PostgreSQL 18.6 with the real
// shared + per-module migrations (including governance 0011_policy_bundle), the Postgres
// tool registry holding payments.refund.execute (irreversible, so privileged), the
// Postgres audit chain, the real Tool Gateway with agp.hybrid on and the signed-bundle
// guard installed exactly as the process installs it (InstallBundleGuardFromEnv ->
// RegisterBundleGuard), fetching over mutual TLS from an in-process control plane
// (manifest, signature and policy archive). Bundles are signed with the cosign v3.1.3 CLI and a key pair
// generated at test time; without cosign on PATH the byte-identical in-process signer
// (proven equal by internal/shared/bundle TestVerifyAcceptsCosignBlob) is used and logged.

type cosignSigner struct {
	cli, dir, name string
	pub            []byte
	fallback       bundleSigner
}

func newCosignSigner(t *testing.T, name string) cosignSigner {
	t.Helper()
	s := cosignSigner{dir: t.TempDir(), name: name}
	cli, err := exec.LookPath("cosign")
	if err != nil {
		t.Logf("cosign not on PATH: signing %s in-process (cosign sign-blob compatible)", name)
		s.fallback = newBundleSigner(t)
		s.pub = s.fallback.pem
		return s
	}
	if out, _ := exec.Command(cli, "version").CombinedOutput(); !strings.Contains(string(out), "GitVersion:    v"+bundle.CosignVersion) {
		t.Fatalf("cosign on PATH is not v%s", bundle.CosignVersion)
	}
	s.cli = cli
	s.run(t, "generate-key-pair", "--output-key-prefix", name)
	s.pub, err = os.ReadFile(filepath.Join(s.dir, name+".pub"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (s cosignSigner) run(t *testing.T, args ...string) {
	t.Helper()
	cmd := exec.Command(s.cli, args...)
	cmd.Dir, cmd.Env = s.dir, append(os.Environ(), "COSIGN_PASSWORD=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cosign %v: %v\n%s", args, err, out)
	}
}

func (s cosignSigner) sign(t *testing.T, manifest []byte) []byte {
	t.Helper()
	if s.cli == "" {
		return s.fallback.sign(t, manifest)
	}
	blob := filepath.Join(s.dir, "blob.json")
	if err := os.WriteFile(blob, manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	s.run(t, "sign-blob", "--key", s.name+".key", "--tlog-upload=false", "--use-signing-config=false",
		"--new-bundle-format=false", "--output-signature", "blob.json.sig", "blob.json", "-y")
	sig, err := os.ReadFile(blob + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestBadSignatureDeniesPrivilegedExecute(t *testing.T) {
	resetHooks()
	resetP4Hooks()
	resetHybridHooks()
	t.Cleanup(func() { resetHooks(); resetP4Hooks(); resetHybridHooks() })
	if err := RegisterLimiter(&allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	fx := loadRefundFixture(t)
	var tools []toolFixture
	if err := json.Unmarshal(fx.Tools, &tools); err != nil {
		t.Fatal(err)
	}
	refund := fx.Cases[0]
	if refund.Capability != "payments.refund.execute" {
		t.Fatalf("fixture case 0 is %s", refund.Capability)
	}
	db := startPostgres(t)
	seedTools(t, db.app, tenantA, tools)

	// governance 0011_policy_bundle applied by the real runner, RLS forced.
	var version int
	var forced bool
	if err := db.admin.QueryRow(`SELECT max(version) FROM platform_migration_ledger WHERE module = 'governance'`).Scan(&version); err != nil || version < 11 {
		t.Fatalf("governance version %d (%v), want >= 11", version, err)
	}
	if err := db.admin.QueryRow(`SELECT relforcerowsecurity FROM pg_class WHERE relname = 'policy_bundles'`).Scan(&forced); err != nil || !forced {
		t.Fatalf("policy_bundles forced RLS = %v (%v)", forced, err)
	}

	trusted, attacker := newCosignSigner(t, "trusted"), newCosignSigner(t, "attacker")
	dir := t.TempDir()
	keyFile := filepath.Join(t.TempDir(), "cosign.pub")
	if err := os.WriteFile(keyFile, trusted.pub, 0o600); err != nil {
		t.Fatal(err)
	}
	ctl := newFakeControl(t)
	env := ctl.env(t, dir, keyFile)
	if err := InstallBundleGuardFromEnv(func(k string) string { return env[k] }); err != nil {
		t.Fatal(err)
	}
	if err := RegisterHybridPack(func(context.Context) bool { return true }); err != nil {
		t.Fatal(err)
	}
	gw, executor, listener := newDelegationGateway(t, db, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), false)
	effects := func() int64 { return executor.calls.Load() + listener.hits.Load() }
	last := func() string {
		audit := delegationAudit(t, db.admin, tenantA)
		if len(audit) == 0 {
			return ""
		}
		return audit[len(audit)-1]
	}
	call := func(key string) (int, string) {
		doc := envelopeDoc(refund.Capability, refund.Environment, "RISK_LEVEL_V1_LOW")
		doc["idempotency_key"] = key
		rec := post(t, gw, invocation(doc, 1, refund.Arguments, false))
		return rec.Code, rec.Body.String()
	}

	now := time.Now().UTC()
	fresh := mustCanonical(t, testPolicyBundle(tenantA, 1, now.Add(-time.Hour), now.Add(time.Hour)))
	expired := mustCanonical(t, testPolicyBundle(tenantA, 1, now.Add(-2*time.Hour), now.Add(-time.Minute)))

	// Control: a fresh bundle signed by the trusted key executes the refund once.
	freshSig := trusted.sign(t, fresh)
	writeBundle(t, ctl, fresh, freshSig)
	if code, body := call("bundle-int-ok"); code != 200 || effects() == 0 || last() != "agp.tool.execute:success:executed" {
		t.Fatalf("trusted fresh bundle: %d %s effects=%d audit=%s", code, body, effects(), last())
	}
	executed := effects()

	for _, c := range []struct {
		name, key, reason, code string
		manifest, sig           []byte
		status                  int
	}{
		{"signature by an untrusted key", "bundle-int-bad-key", reasonBundleSignature, "ERROR_CODE_V1_PERMISSION_DENIED", fresh, attacker.sign(t, fresh), 403},
		{"trusted signature over other bytes", "bundle-int-bad-bytes", reasonBundleSignature, "ERROR_CODE_V1_PERMISSION_DENIED", fresh, trusted.sign(t, expired), 403},
		{"unsigned", "bundle-int-unsigned", reasonBundleUnsigned, "ERROR_CODE_V1_PERMISSION_DENIED", fresh, nil, 403},
		{"stale with a valid signature", "bundle-int-stale", reasonBundleStale, "ERROR_CODE_V1_FAILED_PRECONDITION", expired, trusted.sign(t, expired), 412},
	} {
		t.Run(c.name, func(t *testing.T) {
			writeBundle(t, ctl, c.manifest, c.sig)
			code, body := call(c.key)
			if code != c.status || !strings.Contains(body, c.code) {
				t.Fatalf("status %d %s, want %d %s", code, body, c.status, c.code)
			}
			if effects() != executed {
				t.Fatalf("denied bundle executed: effects %d -> %d", executed, effects())
			}
			if got := last(); got != "agp.tool.invoke:denied:"+c.reason {
				t.Fatalf("audit = %s, want agp.tool.invoke:denied:%s", got, c.reason)
			}
		})
	}

	// Recovery: re-publishing a correctly signed bundle restores execution.
	writeBundle(t, ctl, fresh, trusted.sign(t, fresh))
	if code, body := call("bundle-int-recover"); code != 200 || effects() <= executed {
		t.Fatalf("recovered bundle: %d %s", code, body)
	}
	// No signature, manifest or key material in audit or outbox.
	var leaks int
	sig := strings.TrimSpace(string(freshSig))
	if err := db.admin.QueryRow(`SELECT (SELECT count(*) FROM audit_events WHERE strpos(payload_redacted::text, $1) > 0 OR payload_redacted::text LIKE '%PUBLIC KEY%' OR payload_redacted::text LIKE '%policy_paths%')
		+ (SELECT count(*) FROM outbox_events WHERE strpos(payload::text, $1) > 0 OR payload::text LIKE '%PUBLIC KEY%' OR payload::text LIKE '%policy_paths%')`, sig).Scan(&leaks); err != nil || leaks != 0 {
		t.Fatalf("bundle material in audit/outbox: %d %v", leaks, err)
	}
}

// TestBundleLoaderEndToEnd (integration): the data-plane Tool Gateway, its
// guard installed from the environment, fetches a cosign-signed bundle over mutual TLS from
// an httptest control plane and executes the privileged refund; it then refuses, before any
// side effect and audited, a digest mismatch, a rollback, an over-long validity window, a
// missing policy path and a denying bundle policy; with the control plane gone it keeps
// serving the verified copy until its signed expiry, then 412 bundle_stale.
func TestBundleLoaderEndToEnd(t *testing.T) {
	resetHooks()
	resetP4Hooks()
	resetHybridHooks()
	t.Cleanup(func() { resetHooks(); resetP4Hooks(); resetHybridHooks() })
	if err := RegisterLimiter(&allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	fx := loadRefundFixture(t)
	var tools []toolFixture
	if err := json.Unmarshal(fx.Tools, &tools); err != nil {
		t.Fatal(err)
	}
	refund := fx.Cases[0]
	db := startPostgres(t)
	seedTools(t, db.app, tenantA, tools)

	trusted := newCosignSigner(t, "trusted")
	dir := t.TempDir()
	keyFile := filepath.Join(t.TempDir(), "cosign.pub")
	if err := os.WriteFile(keyFile, trusted.pub, 0o600); err != nil {
		t.Fatal(err)
	}
	ctl := newFakeControl(t)
	env := ctl.env(t, dir, keyFile)
	if err := InstallBundleGuardFromEnv(func(k string) string { return env[k] }); err != nil {
		t.Fatal(err)
	}
	if err := RegisterHybridPack(func(context.Context) bool { return true }); err != nil {
		t.Fatal(err)
	}
	src := currentHybrid().guard.(*SignedBundleGuard).source.(*HTTPBundleSource)
	gw, executor, listener := newDelegationGateway(t, db, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), false)
	effects := func() int64 { return executor.calls.Load() + listener.hits.Load() }
	last := func() string {
		audit := delegationAudit(t, db.admin, tenantA)
		if len(audit) == 0 {
			return ""
		}
		return audit[len(audit)-1]
	}
	n := 0
	call := func() (int, string) {
		n++
		doc := envelopeDoc(refund.Capability, refund.Environment, "RISK_LEVEL_V1_LOW")
		doc["idempotency_key"] = "bundle-loader-e2e-" + strconv.Itoa(n)
		rec := post(t, gw, invocation(doc, 1, refund.Arguments, false))
		return rec.Code, rec.Body.String()
	}
	now := time.Now().UTC()
	publish := func(b bundle.PolicyBundleV1, archive []byte) {
		b.Digest = digestOf(archive)
		manifest := mustCanonical(t, b)
		ctl.set(SignedBundle{Manifest: manifest, Signature: trusted.sign(t, manifest), Archive: archive})
		refetch(src)
	}
	allow := defaultTestArchive(t)
	publish(testPolicyBundle(tenantA, 2, now.Add(-time.Hour), now.Add(time.Hour)), allow)
	if code, body := call(); code != 200 || last() != "agp.tool.execute:success:executed" {
		t.Fatalf("signed bundle over mTLS: %d %s audit=%s", code, body, last())
	}
	executed := effects()

	mismatch := testPolicyBundle(tenantA, 3, now.Add(-time.Hour), now.Add(time.Hour))
	mismatch.Digest = digestOf(allow)
	manifest := mustCanonical(t, mismatch)
	ctl.set(SignedBundle{Manifest: manifest, Signature: trusted.sign(t, manifest), Archive: readFixture(t, "digest-mismatch.tar.zst")})
	refetch(src)
	missingPath := testPolicyBundle(tenantA, 6, now.Add(-time.Hour), now.Add(time.Hour))
	missingPath.PolicyPaths = []string{"governance/tools.rego", "governance/absent.rego"}
	for _, c := range []struct {
		name, reason string
		status       int
		setup        func()
	}{
		{"digest mismatch", reasonDigestMismatch, 403, func() {}},
		{"rollback", reasonBundleRollback, 412, func() { publish(testPolicyBundle(tenantA, 1, now.Add(-time.Hour), now.Add(time.Hour)), allow) }},
		{"over-long validity", reasonBundleValidityLong, 412, func() {
			publish(testPolicyBundle(tenantA, 4, now.Add(-time.Hour), now.Add(72*time.Hour)), allow)
		}},
		{"missing policy path", reasonPolicyMissing, 403, func() { publish(missingPath, allow) }},
		{"bundle policy denies", reasonPolicyDenied, 403, func() {
			publish(testPolicyBundle(tenantA, 7, now.Add(-time.Hour), now.Add(time.Hour)),
				policyArchive(t, map[string]string{testPolicyPath: "package entharness.bundle\n\nallow := false\n"}))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.setup()
			code, body := call()
			if code != c.status {
				t.Fatalf("status %d %s, want %d", code, body, c.status)
			}
			if effects() != executed {
				t.Fatalf("refused bundle executed: effects %d -> %d", executed, effects())
			}
			if got := last(); got != "agp.tool.invoke:denied:"+c.reason {
				t.Fatalf("audit = %s, want agp.tool.invoke:denied:%s", got, c.reason)
			}
		})
	}

	// Disconnect: a verified v8 expiring in a few seconds keeps serving with the control plane
	// down, then is stale.
	expiry := time.Now().UTC().Truncate(time.Second).Add(4 * time.Second)
	publish(testPolicyBundle(tenantA, 8, now.Add(-time.Hour), expiry), allow)
	if code, body := call(); code != 200 {
		t.Fatalf("v8: %d %s", code, body)
	}
	ctl.setMode("down")
	refetch(src)
	if code, body := call(); code != 200 {
		t.Fatalf("control down, verified cache: %d %s", code, body)
	}
	for time.Now().Before(expiry) {
		time.Sleep(200 * time.Millisecond)
	}
	before := effects()
	refetch(src)
	if code, body := call(); code != 412 || !strings.Contains(body, "ERROR_CODE_V1_FAILED_PRECONDITION") || last() != "agp.tool.invoke:denied:"+reasonBundleStale {
		t.Fatalf("expired cache: %d %s audit=%s", code, body, last())
	}
	if effects() != before {
		t.Fatal("stale cache executed")
	}
}
