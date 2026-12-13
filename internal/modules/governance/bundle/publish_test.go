package bundle

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	policybundle "github.com/pingalert/agent-guard/internal/shared/bundle"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// publisher unit tests (no database): every refusal happens before the
// database or the object store is reached. The database path (idempotency, rollback 409,
// stale 412, audit/outbox atomicity, RLS 404) is in publish_integration_test.go.

const (
	tenantA   = "01999999-0000-7000-8000-000000000001"
	tenantB   = "01999999-0000-7000-8000-000000000002"
	adminID   = "01999999-0000-7000-8000-0000000000c9"
	requestID = "01999999-0000-7000-8000-0000000000b1"
	traceID   = "0123456789abcdef0123456789abcdef"
	spanID    = "0123456789abcdef"
	bundleID  = "01999999-0000-7000-8000-00000000b001"
)

var clock = time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)

type signer struct {
	priv *ecdsa.PrivateKey
	pem  []byte
}

func newSigner(t testing.TB) signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	return signer{priv: priv, pem: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}
}

// sign writes what `cosign sign-blob --key` writes (proven against the cosign v3.1.3 CLI by
// internal/shared/bundle TestVerifyAcceptsCosignBlob).
func (s signer) sign(t testing.TB, blob []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(blob)
	der, err := ecdsa.SignASN1(rand.Reader, s.priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return []byte(base64.StdEncoding.EncodeToString(der) + "\n")
}

type spyObjects struct {
	mu   sync.Mutex
	puts map[string][]byte
	fail error
}

func (s *spyObjects) Put(ref object.ObjectRef, body []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.fail
	}
	if s.puts == nil {
		s.puts = map[string][]byte{}
	}
	s.puts[ref.TenantID+"/"+ref.Key] = append([]byte(nil), body...)
	return nil
}

func (s *spyObjects) Get(tenantID, key string) (object.ObjectRef, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	body, ok := s.puts[tenantID+"/"+key]
	if !ok {
		return object.ObjectRef{}, nil, errors.New("not found")
	}
	return object.ObjectRef{TenantID: tenantID, Key: key}, body, nil
}

func (s *spyObjects) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.puts)
}

type spySecrets struct {
	inner secrets.SecretProvider
	calls int
}

func (s *spySecrets) Get(ctx context.Context, name string) ([]byte, error) {
	s.calls++
	return s.inner.Get(ctx, name)
}

type input struct {
	archive, manifest, signature []byte
	keyID                        string
}

func (in input) body() map[string]any {
	return map[string]any{"manifest": base64.StdEncoding.EncodeToString(in.manifest), "signature": base64.StdEncoding.EncodeToString(in.signature),
		"signing_key_id": in.keyID, "archive": base64.StdEncoding.EncodeToString(in.archive)}
}

func (in input) publishInput() PublishInput {
	b := in.body()
	m, s, k, a := b["manifest"].(string), b["signature"].(string), b["signing_key_id"].(string), b["archive"].(string)
	return PublishInput{Manifest: &m, Signature: &s, SigningKeyID: &k, Archive: &a}
}

func manifestFor(t testing.TB, tenant string, version int, archive []byte, notBefore, expiresAt time.Time) []byte {
	t.Helper()
	sum := sha256.Sum256(archive)
	raw, err := policybundle.PolicyBundleV1{TenantID: tenant, BundleID: bundleID, Version: version, Digest: "sha256:" + hex.EncodeToString(sum[:]),
		NotBefore: notBefore, ExpiresAt: expiresAt, Entitlements: []string{"agp.hybrid", "agp.tools"},
		PolicyPaths: []string{"governance/tools.rego"}}.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signedInput(t testing.TB, s signer, tenant string, version int) input {
	t.Helper()
	archive := []byte("policy archive " + tenant + " v" + string(rune('0'+version%10)))
	manifest := manifestFor(t, tenant, version, archive, clock.Add(-time.Hour), clock.Add(24*time.Hour))
	return input{archive: archive, manifest: manifest, signature: s.sign(t, manifest), keyID: "bundle-2026a"}
}

func actorCtx(t testing.TB, tenant, role, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: adminID, Role: role, RequestID: requestID, TraceID: traceID, SpanID: spanID, IdempotencyKey: key, Environment: "staging"})
}

type unitEnv struct {
	svc     *Service
	handler http.Handler
	objects *spyObjects
	secrets *spySecrets
}

func newUnitEnv(t testing.TB, packOn bool, keys map[string][]byte) *unitEnv {
	t.Helper()
	e := &unitEnv{objects: &spyObjects{}, secrets: &spySecrets{inner: secrets.NewLocalStub(keys)}}
	e.svc = NewService(nil, WithPack(func(context.Context) bool { return packOn }), WithClock(func() time.Time { return clock }),
		WithObjects(e.objects), WithSecrets(e.secrets))
	e.handler = NewHandler(e.svc)
	return e
}

func call(t testing.TB, h http.Handler, ctx context.Context, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var raw []byte
	switch b := body.(type) {
	case nil:
	case string:
		raw = []byte(b)
	default:
		var err error
		if raw, err = json.Marshal(b); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw)).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func assertError(t testing.TB, rec *httptest.ResponseRecorder, status int, code string, details ...string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	var body struct {
		Code      string   `json:"code"`
		Message   string   `json:"message"`
		RequestID string   `json:"request_id"`
		Details   []string `json:"details"`
	}
	dec := json.NewDecoder(bytes.NewReader(rec.Body.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		t.Fatalf("not ErrorV1: %v %s", err, rec.Body.String())
	}
	if body.Code != code || body.RequestID == "" || strings.Join(body.Details, ",") != strings.Join(details, ",") {
		t.Fatalf("ErrorV1 = %+v, want %s %v", body, code, details)
	}
	if strings.Contains(rec.Body.String(), tenantA) || strings.Contains(rec.Body.String(), tenantB) || strings.Contains(rec.Body.String(), bundleID) {
		t.Fatalf("error discloses identifiers: %s", rec.Body.String())
	}
}

// TestPublishRefusesBeforeSideEffects: pack off 404 (byte-identical for every path),
// authentication 401, RBAC 403, malformed or non-strict bodies 400, and every
// verification failure (untrusted key, bad signature, foreign tenant, archive digest
// mismatch, malformed manifest) is refused before the database or object store is reached.
// The service is built with a nil database: reaching it would be 503.
func TestPublishRefusesBeforeSideEffects(t *testing.T) {
	trusted, attacker := newSigner(t), newSigner(t)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaDER, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	keys := map[string][]byte{SecretPrefix + "bundle-2026a": trusted.pem,
		SecretPrefix + "bundle-rsa": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaDER})}
	good := signedInput(t, trusted, tenantA, 1)
	admin := actorCtx(t, tenantA, "admin", "publish-1")

	// Pack off: every path, known or unknown, is the same 404.
	off := newUnitEnv(t, false, keys)
	offPost := call(t, off.handler, admin, http.MethodPost, "/v1/policy-bundles", good.body())
	offGet := call(t, off.handler, admin, http.MethodGet, "/v1/policy-bundles/"+bundleID+"/versions/1", nil)
	offOther := call(t, off.handler, admin, http.MethodGet, "/v1/nope", nil)
	for _, rec := range []*httptest.ResponseRecorder{offPost, offGet, offOther} {
		assertError(t, rec, 404, "ERROR_CODE_V1_NOT_FOUND")
	}
	if off.secrets.calls != 0 || off.objects.count() != 0 {
		t.Fatal("pack off reached secrets or objects")
	}

	on := newUnitEnv(t, true, keys)
	noActor, _ := tenancy.WithTenant(context.Background(), tenantA)
	mutate := func(field, value string) map[string]any {
		b := good.body()
		b[field] = value
		return b
	}
	for _, c := range []struct {
		name    string
		ctx     context.Context
		body    any
		status  int
		code    string
		details []string
	}{
		{"no tenant", context.Background(), good.body(), 401, "ERROR_CODE_V1_UNAUTHENTICATED", nil},
		{"no actor", noActor, good.body(), 401, "ERROR_CODE_V1_UNAUTHENTICATED", nil},
		{"operator lacks entitlement.manage", actorCtx(t, tenantA, "operator", "k1"), good.body(), 403, "ERROR_CODE_V1_PERMISSION_DENIED", nil},
		{"bad idempotency key", actorCtx(t, tenantA, "admin", "has space"), good.body(), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"secret-like idempotency key", actorCtx(t, tenantA, "admin", "bearer-abc"), good.body(), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"missing field", admin, map[string]any{"manifest": "YQ==", "signature": "YQ==", "signing_key_id": "bundle-2026a"}, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"null field", admin, `{"manifest":null,"signature":"YQ==","signing_key_id":"bundle-2026a","archive":"YQ=="}`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"duplicate key", admin, `{"manifest":"YQ==","manifest":"YQ==","signature":"YQ==","signing_key_id":"bundle-2026a","archive":"YQ=="}`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"case-variant key", admin, `{"Manifest":"YQ==","signature":"YQ==","signing_key_id":"bundle-2026a","archive":"YQ=="}`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"case-variant duplicate", admin, `{"manifest":"YQ==","Manifest":"Yg==","signature":"YQ==","signing_key_id":"bundle-2026a","archive":"YQ=="}`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"unknown field", admin, `{"manifest":"YQ==","signature":"YQ==","signing_key_id":"bundle-2026a","archive":"YQ==","tenant_id":"x"}`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"trailing data", admin, `{"manifest":"YQ==","signature":"YQ==","signing_key_id":"bundle-2026a","archive":"YQ=="} {}`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"not an object", admin, `[]`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"non-string field", admin, `{"manifest":1,"signature":"YQ==","signing_key_id":"bundle-2026a","archive":"YQ=="}`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"bad base64 manifest", admin, mutate("manifest", "***"), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"unpadded base64 archive", admin, mutate("archive", "YQ"), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"empty archive", admin, mutate("archive", ""), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"empty signature", admin, mutate("signature", ""), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"bad key id", admin, mutate("signing_key_id", "../etc"), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"untrusted key id", admin, mutate("signing_key_id", "bundle-unknown"), 403, "ERROR_CODE_V1_PERMISSION_DENIED", []string{ReasonUntrustedKey}},
		{"stored key is not ECDSA P-256", admin, mutate("signing_key_id", "bundle-rsa"), 403, "ERROR_CODE_V1_PERMISSION_DENIED", []string{ReasonUntrustedKey}},
		{"signature by an untrusted key", admin, mutate("signature", base64.StdEncoding.EncodeToString(attacker.sign(t, good.manifest))), 403, "ERROR_CODE_V1_PERMISSION_DENIED", []string{ReasonSignatureInvalid}},
		{"signature over other bytes", admin, mutate("signature", base64.StdEncoding.EncodeToString(trusted.sign(t, []byte("other")))), 403, "ERROR_CODE_V1_PERMISSION_DENIED", []string{ReasonSignatureInvalid}},
		{"archive does not match signed digest", admin, mutate("archive", base64.StdEncoding.EncodeToString([]byte("swapped archive"))), 403, "ERROR_CODE_V1_PERMISSION_DENIED", []string{ReasonDigestMismatch}},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := call(t, on.handler, c.ctx, http.MethodPost, "/v1/policy-bundles", c.body)
			assertError(t, rec, c.status, c.code, c.details...)
			if on.objects.count() != 0 {
				t.Fatal("refused publish wrote to the object store")
			}
		})
	}

	// A manifest signed for tenant B, presented by tenant A.
	foreign := signedInput(t, trusted, tenantB, 1)
	assertError(t, call(t, on.handler, admin, http.MethodPost, "/v1/policy-bundles", foreign.body()), 403, "ERROR_CODE_V1_PERMISSION_DENIED", ReasonTenantMismatch)
	// A validly signed, non-canonical manifest.
	odd := good
	odd.manifest = append(append([]byte(nil), good.manifest...), ' ')
	odd.signature = trusted.sign(t, odd.manifest)
	assertError(t, call(t, on.handler, admin, http.MethodPost, "/v1/policy-bundles", odd.body()), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	// Query strings are refused.
	assertError(t, call(t, on.handler, admin, http.MethodPost, "/v1/policy-bundles?x=1", good.body()), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")

	// Everything verifies: only now is the (absent) database reached -> 503, nothing stored.
	calls := on.secrets.calls
	assertError(t, call(t, on.handler, admin, http.MethodPost, "/v1/policy-bundles", good.body()), 503, "ERROR_CODE_V1_UNAVAILABLE")
	if on.secrets.calls != calls+1 || on.objects.count() != 0 {
		t.Fatalf("verified publish: secrets calls %d, objects %d", on.secrets.calls-calls, on.objects.count())
	}
	// RBAC runs before the SecretProvider.
	before := on.secrets.calls
	call(t, on.handler, actorCtx(t, tenantA, "reviewer", "k2"), http.MethodPost, "/v1/policy-bundles", good.body())
	if on.secrets.calls != before {
		t.Fatal("unauthorized caller reached the SecretProvider")
	}
	// No SecretProvider configured: fail closed (503), never an unverified publish.
	bare := NewService(nil, WithPack(func(context.Context) bool { return true }), WithObjects(&spyObjects{}))
	if _, err := bare.Publish(admin, good.publishInput()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("no secrets = %v", err)
	}

	// Reads: malformed ids are a plain 404 before the database.
	for _, path := range []string{"/v1/policy-bundles/not-a-uuid/versions/1", "/v1/policy-bundles/" + bundleID + "/versions/0",
		"/v1/policy-bundles/" + bundleID + "/versions/01", "/v1/policy-bundles/" + bundleID + "/versions/x"} {
		assertError(t, call(t, on.handler, admin, http.MethodGet, path, nil), 404, "ERROR_CODE_V1_NOT_FOUND")
	}
}

// TestPublishStatusMapping pins the ErrorV1 mapping of every domain error.
func TestPublishStatusMapping(t *testing.T) {
	for err, want := range map[error]int{ErrInvalid: 400, ErrUnauthenticated: 401, ErrForbidden: 403, &DeniedError{Reason: "x"}: 403,
		ErrNotFound: 404, ErrConflict: 409, ErrPrecondition: 412, &StaleError{Reason: ReasonStale}: 412, ErrUnavailable: 503, errors.New("other"): 503} {
		if got, _ := StatusOf(err); got != want {
			t.Fatalf("StatusOf(%v) = %d, want %d", err, got, want)
		}
	}
}
