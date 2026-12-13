package toolgw

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/bundle"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// unit tests for the signed-bundle BundleGuard and its registration through
// the registrar. Keys are generated at test time; nothing is committed.

type bundleSigner struct {
	priv *ecdsa.PrivateKey
	pem  []byte
}

func newBundleSigner(t testing.TB) bundleSigner {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return bundleSigner{priv: priv, pem: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}
}

// sign writes what `cosign sign-blob --key` writes (TestVerifyAcceptsCosignBlob in
// internal/shared/bundle proves the equivalence against the cosign v3.1.3 CLI).
func (s bundleSigner) sign(t testing.TB, blob []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(blob)
	der, err := ecdsa.SignASN1(rand.Reader, s.priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return []byte(base64.StdEncoding.EncodeToString(der) + "\n")
}

func testPolicyBundle(tenant string, version int, notBefore, expiresAt time.Time, entitlements ...string) bundle.PolicyBundleV1 {
	if len(entitlements) == 0 {
		entitlements = []string{"agp.hybrid", "agp.tools"}
	}
	// the manifest binds the default allowing policy archive, so a
	// bundle is admitted only with that exact archive and its policy.
	return bundle.PolicyBundleV1{TenantID: tenant, BundleID: testBundleID, Version: version,
		Digest: digestOf(defaultArchiveBytes()), NotBefore: notBefore.UTC().Truncate(time.Second),
		ExpiresAt: expiresAt.UTC().Truncate(time.Second), Entitlements: entitlements, PolicyPaths: []string{"governance/tools.rego"}}
}

// writeBundle publishes a manifest, its signature (nil: none) and the default policy
// archive on the fake control plane, and lifts the installed source's fetch rate limit so
// the next privileged call fetches it (the data plane fetches over mTLS).
func writeBundle(t testing.TB, ctl *fakeControl, manifest, sig []byte) {
	t.Helper()
	ctl.set(SignedBundle{Manifest: manifest, Signature: sig, Archive: defaultArchiveBytes()})
	if guard, ok := currentHybrid().guard.(*SignedBundleGuard); ok {
		if src, ok := guard.source.(*HTTPBundleSource); ok {
			refetch(src)
		}
	}
}

func mustCanonical(t testing.TB, b bundle.PolicyBundleV1) []byte {
	t.Helper()
	raw, err := b.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// bundleEnv is the complete data-plane environment for ctl (adds the
// source URL, bundle id, tenant and mTLS identity to the T01 directory and key files).
func bundleEnv(t testing.TB, ctl *fakeControl, dir string, keyFiles ...string) func(string) string {
	env := ctl.env(t, dir, keyFiles...)
	return func(k string) string { return env[k] }
}

// TestBundleRegisterUsesHybridHooks (plan command 3): the signed-bundle guard reaches the
// gateway only through RegisterBundleGuard and the agp.hybrid runHybrid hook. With the
// pack on, a privileged call executes with a fresh, correctly signed bundle and is denied
// before any side effect (audited) when the bundle is badly signed, unsigned, stale, not
// yet valid, missing, foreign or not entitled; non-privileged calls and every call with the
// pack off never consult it. Misconfiguration installs nothing (deny-closed 503). The
// files and cmd/tool-gw/main.go do not reference this registrar.
func TestBundleRegisterUsesHybridHooks(t *testing.T) {
	signer := newBundleSigner(t)
	dir, keyDir := t.TempDir(), t.TempDir()
	keyFile := filepath.Join(keyDir, "cosign.pub")
	if err := os.WriteFile(keyFile, signer.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	fresh := mustCanonical(t, testPolicyBundle(tenantA, 2, now.Add(-time.Hour), now.Add(time.Hour)))

	ctl := newFakeControl(t)
	on := newHybridHarness(t, true)
	if err := InstallBundleGuardFromEnv(bundleEnv(t, ctl, dir, keyFile)); err != nil {
		t.Fatal(err)
	}
	if _, ok := currentHybrid().guard.(*SignedBundleGuard); !ok {
		t.Fatalf("registered guard = %T, want *SignedBundleGuard via RegisterBundleGuard", currentHybrid().guard)
	}
	refund := func() int {
		rec := post(t, on.gw, invocation(envelopeDoc("github.pr.merge", "staging", "RISK_LEVEL_V1_LOW"), 1, mergeArgs, false))
		return rec.Code
	}

	writeBundle(t, ctl, fresh, signer.sign(t, fresh))
	before := on.sideEffects()
	if code := refund(); code != 200 || on.sideEffects() != before+2 {
		t.Fatalf("fresh signed bundle: status=%d effects=%d", code, on.sideEffects()-before)
	}

	other := newBundleSigner(t)
	foreign := mustCanonical(t, testPolicyBundle(tenantB, 2, now.Add(-time.Hour), now.Add(time.Hour)))
	notEntitled := mustCanonical(t, testPolicyBundle(tenantA, 2, now.Add(-time.Hour), now.Add(time.Hour), "agp.tools"))
	stale := mustCanonical(t, testPolicyBundle(tenantA, 2, now.Add(-2*time.Hour), now.Add(-time.Second)))
	early := mustCanonical(t, testPolicyBundle(tenantA, 2, now.Add(time.Hour), now.Add(2*time.Hour)))
	nonCanonical := append(append([]byte(nil), fresh...), ' ')
	for _, c := range []struct {
		name     string
		manifest []byte
		sig      []byte
		missing  bool
		status   int
		code     string
		reason   string
	}{
		{"bad signature", fresh, other.sign(t, fresh), false, 403, "ERROR_CODE_V1_PERMISSION_DENIED", reasonBundleSignature},
		{"tampered manifest", []byte(strings.Replace(string(fresh), `"version":2`, `"version":3`, 1)), signer.sign(t, fresh), false, 403, "ERROR_CODE_V1_PERMISSION_DENIED", reasonBundleSignature},
		{"unsigned", fresh, nil, false, 403, "ERROR_CODE_V1_PERMISSION_DENIED", reasonBundleUnsigned},
		{"validly signed non-canonical", nonCanonical, signer.sign(t, nonCanonical), false, 403, "ERROR_CODE_V1_PERMISSION_DENIED", reasonBundleMalformed},
		{"signed for another tenant", foreign, signer.sign(t, foreign), false, 403, "ERROR_CODE_V1_PERMISSION_DENIED", reasonBundleTenantMismatch},
		{"not entitled to agp.hybrid", notEntitled, signer.sign(t, notEntitled), false, 403, "ERROR_CODE_V1_PERMISSION_DENIED", reasonBundleNotEntitled},
		{"stale", stale, signer.sign(t, stale), false, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", reasonBundleStale},
		{"not yet valid", early, signer.sign(t, early), false, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", reasonBundleNotYetValid},
		{"missing bundle", nil, nil, true, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", reasonBundleMissing},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.missing {
				ctl.setMode("missing")
				refetch(currentHybrid().guard.(*SignedBundleGuard).source.(*HTTPBundleSource))
			} else {
				writeBundle(t, ctl, c.manifest, c.sig)
			}
			before, records := on.sideEffects(), len(on.recorder.outcomes())
			rec := post(t, on.gw, invocation(envelopeDoc("github.pr.merge", "staging", "RISK_LEVEL_V1_LOW"), 1, mergeArgs, false))
			assertErrorV1(t, rec, c.status, c.code)
			if on.sideEffects() != before {
				t.Fatalf("denied bundle reached execute: effects=%d", on.sideEffects()-before)
			}
			if got := on.recorder.outcomes()[records:]; len(got) != 1 || got[0] != outcomeDenied+":"+c.reason {
				t.Fatalf("audit = %v, want denied:%s", got, c.reason)
			}
			if strings.Contains(rec.Body.String(), tenantA) || strings.Contains(rec.Body.String(), "sha256") {
				t.Fatalf("deny body discloses bundle detail: %s", rec.Body.String())
			}
		})
	}

	// Non-privileged call with a bad signature on disk: never handed to the guard.
	writeBundle(t, ctl, fresh, other.sign(t, fresh))
	before = on.sideEffects()
	if rec := post(t, on.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)); rec.Code != 200 || on.sideEffects() != before+2 {
		t.Fatalf("non-privileged call consulted the bundle guard: %d", rec.Code)
	}

	// Pack off: the same badly signed bundle is skipped entirely (skip-when-off).
	off := newHybridHarness(t, false)
	if err := InstallBundleGuardFromEnv(bundleEnv(t, ctl, dir, keyFile)); err != nil {
		t.Fatal(err)
	}
	before = off.sideEffects()
	if rec := post(t, off.gw, invocation(envelopeDoc("github.pr.merge", "staging", "RISK_LEVEL_V1_LOW"), 1, mergeArgs, false)); rec.Code != 200 || off.sideEffects() != before+2 {
		t.Fatalf("pack off consulted the bundle guard: %d", rec.Code)
	}

	// Misconfiguration never registers a guard: the hybridnoop deny-closed default (503).
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaDER, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	rsaFile := filepath.Join(keyDir, "rsa.pub")
	_ = os.WriteFile(rsaFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaDER}), 0o600)
	many := []string{keyFile, keyFile, keyFile, keyFile, keyFile}
	for name, env := range map[string]func(string) string{
		"relative dir":         bundleEnv(t, ctl, "bundles", keyFile),
		"unclean dir":          bundleEnv(t, ctl, dir+"/../x", keyFile),
		"no key files":         bundleEnv(t, ctl, dir),
		"relative key file":    bundleEnv(t, ctl, dir, "cosign.pub"),
		"missing key file":     bundleEnv(t, ctl, dir, filepath.Join(keyDir, "absent.pub")),
		"unsupported RSA key":  bundleEnv(t, ctl, dir, rsaFile),
		"one bad key in a set": bundleEnv(t, ctl, dir, keyFile, rsaFile),
		"more than four keys":  bundleEnv(t, ctl, dir, many...),
	} {
		t.Run("misconfigured/"+name, func(t *testing.T) {
			h := newHybridHarness(t, true)
			if err := InstallBundleGuardFromEnv(env); err == nil {
				t.Fatal("misconfiguration accepted")
			}
			writeBundle(t, ctl, fresh, signer.sign(t, fresh))
			before := h.sideEffects()
			rec := post(t, h.gw, invocation(envelopeDoc("github.pr.merge", "staging", "RISK_LEVEL_V1_LOW"), 1, mergeArgs, false))
			assertErrorV1(t, rec, 503, "ERROR_CODE_V1_UNAVAILABLE")
			if h.sideEffects() != before {
				t.Fatal("deny-closed default reached execute")
			}
		})
	}
	// Pack off in the environment: nothing is installed and nothing is an error.
	resetHybridHooks()
	if err := InstallBundleGuardFromEnv(func(k string) string {
		if k == "AGP_HYBRID_ENABLED" {
			return "false"
		}
		return bundleEnv(t, ctl, dir, keyFile)(k)
	}); err != nil {
		t.Fatalf("pack off install = %v", err)
	}
	if _, ok := currentHybrid().guard.(denyClosedBundleGuard); !ok {
		t.Fatalf("pack off installed %T", currentHybrid().guard)
	}

	assertRegistrarContract(t)
}

// assertRegistrarContract: bundle_register.go installs its guard only by calling
// RegisterBundleGuard (never touching hybridregistry), and none of the
// files or cmd/tool-gw/main.go reference anything this change added.
func assertRegistrarContract(t *testing.T) {
	t.Helper()
	parsed, err := parser.ParseFile(token.NewFileSet(), "bundle_register.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	calls, touchesRegistry := 0, false
	var declared []string
	ast.Inspect(parsed, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.CallExpr:
			if id, ok := v.Fun.(*ast.Ident); ok && id.Name == "RegisterBundleGuard" {
				calls++
			}
		case *ast.Ident:
			if v.Name == "hybridregistry" {
				touchesRegistry = true
			}
		case *ast.FuncDecl:
			if v.Recv == nil && v.Name.Name != "init" {
				declared = append(declared, v.Name.Name)
			}
		case *ast.TypeSpec:
			declared = append(declared, v.Name.Name)
		}
		return true
	})
	if calls != 1 || touchesRegistry {
		t.Fatalf("bundle_register.go RegisterBundleGuard calls=%d touches hybridregistry=%v", calls, touchesRegistry)
	}
	for _, file := range []string{"gateway.go", "hybridhooks.go", "hybridregister.go", "hybridnoop.go", "../../../cmd/tool-gw/main.go"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		if strings.Contains(text, "internal/shared/bundle") || strings.Contains(text, "TOOLGW_BUNDLE_") {
			t.Fatalf("%s references the signed-bundle guard", file)
		}
		for _, name := range declared {
			if strings.Contains(text, name) {
				t.Fatalf("%s references %s declared in bundle_register.go", file, name)
			}
		}
	}
}

// TestSignedBundleGuardFailsClosed: the guard itself, outside the gateway. A foreign or
// missing tenant context, an unreadable source and a rotation overlap.
func TestSignedBundleGuardFailsClosed(t *testing.T) {
	signer, next := newBundleSigner(t), newBundleSigner(t)
	now := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	manifest := mustCanonical(t, testPolicyBundle(tenantA, 5, now.Add(-time.Hour), now.Add(time.Hour)))
	src := &memBundleSource{bundles: map[string]SignedBundle{tenantA: {Manifest: manifest, Signature: next.sign(t, manifest), Archive: defaultArchiveBytes()}}}
	newGuard := func(src BundleSource, keys [][]byte, now func() time.Time) (*SignedBundleGuard, error) {
		return NewSignedBundleGuard(BundleGuardConfig{Source: src, TrustedKeys: keys, BundleID: testBundleID, FloorDir: t.TempDir(), Now: now})
	}
	guard, err := newGuard(src, [][]byte{signer.pem, next.pem}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	envelope := &platformv1.ActionEnvelopeV1{TenantId: tenantA}
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	if err = guard.Allow(ctx, envelope); err != nil {
		t.Fatalf("rotation overlap: bundle signed by the next key = %v", err)
	}
	// Boundary: exactly expires_at is stale.
	atExpiry, _ := newGuard(src, [][]byte{next.pem}, func() time.Time { return now.Add(time.Hour) })
	var precondition *PreconditionError
	if err = atExpiry.Allow(ctx, envelope); !errors.As(err, &precondition) || precondition.Reason != reasonBundleStale {
		t.Fatalf("at expires_at = %v, want 412 bundle_stale", err)
	}
	// Retired key: once only the old key is trusted, the new-key bundle is a bad signature.
	retired, _ := newGuard(src, [][]byte{signer.pem}, func() time.Time { return now })
	var denied *DeniedError
	if err = retired.Allow(ctx, envelope); !errors.As(err, &denied) || denied.Reason != reasonBundleSignature {
		t.Fatalf("untrusted key = %v, want 403 bundle_signature_invalid", err)
	}
	// Key order never turns a malformed-but-signed manifest into a signature error.
	odd := append(append([]byte(nil), manifest...), '\n')
	src.bundles[tenantA] = SignedBundle{Manifest: odd, Signature: next.sign(t, odd), Archive: defaultArchiveBytes()}
	if err = guard.Allow(ctx, envelope); !errors.As(err, &denied) || denied.Reason != reasonBundleMalformed {
		t.Fatalf("malformed with two keys = %v, want bundle_malformed", err)
	}
	// No tenant bound, or an envelope for another tenant: 503, never a guess.
	if err = guard.Allow(context.Background(), envelope); !errors.Is(err, ErrDependency) {
		t.Fatalf("no tenant = %v", err)
	}
	if err = guard.Allow(ctx, &platformv1.ActionEnvelopeV1{TenantId: tenantB}); !errors.Is(err, ErrDependency) {
		t.Fatalf("foreign envelope = %v", err)
	}
	src.err = errors.New("disk")
	if err = guard.Allow(ctx, envelope); !errors.Is(err, ErrDependency) {
		t.Fatalf("unreadable source = %v", err)
	}
	var nilGuard *SignedBundleGuard
	if err = nilGuard.Allow(ctx, envelope); !errors.Is(err, ErrDependency) {
		t.Fatalf("nil guard = %v", err)
	}
	for name, keys := range map[string][][]byte{"none": nil, "garbage": {[]byte("x")}, "five": {signer.pem, signer.pem, signer.pem, signer.pem, signer.pem}} {
		if _, err = newGuard(src, keys, nil); err == nil {
			t.Fatalf("keys %s accepted", name)
		}
	}
	if _, err = newGuard(nil, [][]byte{signer.pem}, nil); err == nil {
		t.Fatal("nil source accepted")
	}

	// DirBundleSource never builds a path from a non-canonical tenant id.
	dir := t.TempDir()
	for _, tenant := range []string{"../" + tenantA, "01999999-0000-7000-8000-00000000000A", "", tenantA + "/x", "01999999-0000-4000-8000-000000000001"} {
		if _, err = (DirBundleSource{Dir: dir}).Load(ctx, tenant); err == nil || errors.Is(err, ErrBundleMissing) {
			t.Fatalf("tenant %q = %v, want a hard error", tenant, err)
		}
	}
	if _, err = (DirBundleSource{Dir: "relative"}).Load(ctx, tenantA); err == nil || errors.Is(err, ErrBundleMissing) {
		t.Fatalf("relative dir = %v", err)
	}
	if _, err = (DirBundleSource{Dir: dir}).Load(ctx, tenantA); !errors.Is(err, ErrBundleMissing) {
		t.Fatalf("absent manifest = %v, want ErrBundleMissing", err)
	}
	_ = os.WriteFile(filepath.Join(dir, tenantA+".json"), make([]byte, bundle.MaxManifestBytes+1), 0o600)
	if _, err = (DirBundleSource{Dir: dir}).Load(ctx, tenantA); err == nil || errors.Is(err, ErrBundleMissing) {
		t.Fatalf("oversized manifest = %v", err)
	}
}

type memBundleSource struct {
	bundles map[string]SignedBundle
	err     error
}

func (m *memBundleSource) Load(_ context.Context, tenant string) (SignedBundle, error) {
	if m.err != nil {
		return SignedBundle{}, m.err
	}
	b, ok := m.bundles[tenant]
	if !ok {
		return SignedBundle{}, ErrBundleMissing
	}
	return b, nil
}

// TestBundleDenyReasonsAreFixed: every deny reason is a fixed identifier that carries no
// tenant, key or version material.
func TestBundleDenyReasonsAreFixed(t *testing.T) {
	for _, r := range []string{reasonBundleUnsigned, reasonBundleSignature, reasonBundleMalformed, reasonBundleTenantMismatch,
		reasonBundleNotEntitled, reasonBundleStale, reasonBundleNotYetValid, reasonBundleMissing,
		// loader reasons.
		reasonBundleValidityLong, reasonBundleRollback, reasonDigestMismatch, reasonArchiveInvalid, reasonPolicyMissing,
		reasonPolicyInvalid, reasonPolicyDenied} {
		if !strings.HasPrefix(r, "bundle_") || strings.ContainsAny(r, "0123456789-:/") || len(r) > 32 {
			t.Fatalf("reason %q", r)
		}
	}
}
