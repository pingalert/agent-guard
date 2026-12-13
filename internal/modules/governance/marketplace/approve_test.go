package marketplace

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/http"
	"testing"
	"time"
)

type approveCase struct {
	Name     string            `json:"name"`
	WithSBOM bool              `json:"with_sbom"`
	Approve  map[string]string `json:"approve"`
	Status   int               `json:"status"`
	Code     string            `json:"code"`
	Message  string            `json:"message"`
	State    string            `json:"state"`
}

type unsignedFixture struct {
	CosignVersion string            `json:"cosign_version"`
	SyftVersion   string            `json:"syft_version"`
	Agent         agentFixture      `json:"agent"`
	Version       versionFixture    `json:"version"`
	SBOMBase64    string            `json:"sbom_base64"`
	SBOMDigest    string            `json:"sbom_digest"`
	Statement     string            `json:"statement"`
	TrustedKeys   map[string]string `json:"trusted_keys"`
	Cases         []approveCase     `json:"cases"`
	ApprovedCase  approveCase       `json:"approved_case"`
}

// TestUnsignedAgentCannotListAsApproved: a listing without a verifiable Cosign
// signature and a Syft SBOM never becomes approved and never appears in the catalog.
// Every fixture signature was produced by cosign v3.1.3 sign-blob --key.
func TestUnsignedAgentCannotListAsApproved(t *testing.T) {
	var fx unsignedFixture
	loadJSON(t, "unsigned-agent.json", &fx)
	if fx.CosignVersion != "v"+CosignVersion || fx.SyftVersion != SyftVersion {
		t.Fatalf("fixture toolchain %s/%s does not match pins %s/%s", fx.CosignVersion, fx.SyftVersion, CosignVersion, SyftVersion)
	}
	h := newHarness(t, fx.TrustedKeys, true)
	source := h.registry.seed(unitTenant, fx.Agent)
	version := h.registry.seedVersion(unitTenant, source.ID, fx.Version)
	submit := func(t *testing.T, withSBOM bool) Listing {
		t.Helper()
		body := map[string]any{"agent_id": source.ID, "agent_version_id": version.ID}
		if withSBOM {
			body["sbom"] = fx.SBOMBase64
		}
		listing := decodeInto[Listing](t, h.call(http.MethodPost, "/v1/marketplace/listings", unitTenant, "", body), http.StatusCreated)
		if withSBOM && (listing.SBOMDigest == nil || *listing.SBOMDigest != fx.SBOMDigest || listing.SignedStatement != fx.Statement) {
			t.Fatalf("listing = %+v, want sbom %s statement %s", listing, fx.SBOMDigest, fx.Statement)
		}
		return listing
	}
	catalogIsEmpty := func(t *testing.T) {
		t.Helper()
		catalog := decodeInto[struct{ Items []Listing }](t, h.call(http.MethodGet, "/v1/marketplace/listings", unitTenant, "", nil), http.StatusOK)
		if len(catalog.Items) != 0 {
			t.Fatalf("unapproved listing was listed: %+v", catalog.Items)
		}
	}
	pending := func(t *testing.T) []Listing {
		t.Helper()
		return decodeInto[struct{ Items []Listing }](t, h.call(http.MethodGet, "/v1/marketplace/listings?state=pending", unitTenant, "", nil), http.StatusOK).Items
	}
	for _, c := range fx.Cases {
		t.Run(c.Name, func(t *testing.T) {
			listing := submit(t, c.WithSBOM)
			// a submitted listing is found in the pending list, never in the catalog.
			if found := pending(t); len(found) == 0 || found[len(found)-1].ID != listing.ID || found[len(found)-1].State != StatePending {
				t.Fatalf("pending list = %+v, want it to end with %s", found, listing.ID)
			}
			rec := h.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/approve", unitTenant, "", c.Approve)
			wantError(t, rec, c.Status, c.Code, c.Message)
			got := decodeInto[Listing](t, h.call(http.MethodGet, "/v1/marketplace/listings/"+listing.ID, unitTenant, "", nil), http.StatusOK)
			if got.State != StatePending || got.Signature != nil || got.ApprovedAt != nil {
				t.Fatalf("failed approval changed the listing: %+v", got)
			}
			catalogIsEmpty(t)
		})
	}
	// The positive control: the same listing with the real cosign signature is approved,
	// so the rejections above are not vacuous.
	listing := submit(t, fx.ApprovedCase.WithSBOM)
	approved := decodeInto[Listing](t, h.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/approve", unitTenant, "approve-ok", fx.ApprovedCase.Approve), fx.ApprovedCase.Status)
	if approved.State != fx.ApprovedCase.State || approved.Signature == nil || approved.SigningKeyID == nil || approved.ApprovedAt == nil {
		t.Fatalf("approved = %+v", approved)
	}
	catalog := decodeInto[struct{ Items []Listing }](t, h.call(http.MethodGet, "/v1/marketplace/listings", unitTenant, "", nil), http.StatusOK)
	if len(catalog.Items) != 1 || catalog.Items[0].ID != listing.ID {
		t.Fatalf("catalog = %+v", catalog.Items)
	}
	for _, id := range pending(t) {
		if id.ID == listing.ID {
			t.Fatalf("approved listing %s is still in the pending list", id.ID)
		}
	}
	for _, bad := range []string{"?state=", "?state=cloned", "?state=pending&state=approved", "?status=pending", "?state=pending&limit=1"} {
		wantError(t, h.call(http.MethodGet, "/v1/marketplace/listings"+bad, unitTenant, "", nil), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	}
	// Replay returns the approved listing; the key reused with another body is 409;
	// approving again under a new key is an invalid state (412).
	replay := decodeInto[Listing](t, h.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/approve", unitTenant, "approve-ok", fx.ApprovedCase.Approve), http.StatusOK)
	if replay.ID != listing.ID || replay.State != StateApproved {
		t.Fatalf("replay = %+v", replay)
	}
	wantError(t, h.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/approve", unitTenant, "approve-ok", map[string]string{}), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
	wantError(t, h.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/approve", unitTenant, "", fx.ApprovedCase.Approve), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "listing is not pending")
	// Another tenant cannot approve it: same 404 as a missing listing.
	wantError(t, h.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/approve", otherTenant, "", fx.ApprovedCase.Approve), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
}

// TestApproveFailsClosedWithoutVerifier: with no trusted keys configured nothing can
// be approved, even with a valid signature.
func TestApproveFailsClosedWithoutVerifier(t *testing.T) {
	var fx unsignedFixture
	loadJSON(t, "unsigned-agent.json", &fx)
	h := newHarness(t, nil, true)
	source := h.registry.seed(unitTenant, fx.Agent)
	version := h.registry.seedVersion(unitTenant, source.ID, fx.Version)
	listing := decodeInto[Listing](t, h.call(http.MethodPost, "/v1/marketplace/listings", unitTenant, "", map[string]any{
		"agent_id": source.ID, "agent_version_id": version.ID, "sbom": fx.SBOMBase64}), http.StatusCreated)
	wantError(t, h.call(http.MethodPost, "/v1/marketplace/listings/"+listing.ID+"/approve", unitTenant, "", fx.ApprovedCase.Approve), 412,
		"ERROR_CODE_V1_FAILED_PRECONDITION", "signing key is not trusted")
}

type brokenVerifier struct{ err error }

func (b brokenVerifier) VerifyBlob(string, []byte, []byte) error { return b.err }

func TestApproveDecisionFailsClosed(t *testing.T) {
	sbom := "sha256:66fead5a0226000956f0e3f3b3d0befc7ac62dd976fd86c91f9ae91e171bcd85"
	sig, key := base64.StdEncoding.EncodeToString([]byte("sig")), "k"
	pending := Listing{State: StatePending, ArtifactDigest: digestOf("a"), ConfigDigest: digestOf("c"), SBOMDigest: &sbom}
	now := time.Date(2026, 9, 29, 0, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		listing  Listing
		in       ApproveInput
		verifier Verifier
		want     error
	}{
		"verifier error is a failed verification": {pending, ApproveInput{Signature: &sig, SigningKeyID: &key}, brokenVerifier{errors.New("io")}, ErrBadSignature},
		"verifier success passes":                 {pending, ApproveInput{Signature: &sig, SigningKeyID: &key}, brokenVerifier{nil}, nil},
		"nil verifier is untrusted":               {pending, ApproveInput{Signature: &sig, SigningKeyID: &key}, nil, ErrUntrustedKey},
		"unsigned":                                {pending, ApproveInput{}, brokenVerifier{nil}, ErrUnsigned},
		"no sbom":                                 {Listing{State: StatePending}, ApproveInput{Signature: &sig, SigningKeyID: &key}, brokenVerifier{nil}, ErrSBOMRequired},
		"already approved":                        {Listing{State: StateApproved, SBOMDigest: &sbom}, ApproveInput{Signature: &sig, SigningKeyID: &key}, brokenVerifier{nil}, ErrNotPending},
		"unknown state":                           {Listing{State: "listed", SBOMDigest: &sbom}, ApproveInput{Signature: &sig, SigningKeyID: &key}, brokenVerifier{nil}, ErrNotPending},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := approveListing(tc.listing, tc.in, tc.verifier, now)
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if err == nil && (got.State != StateApproved || got.ApprovedAt == nil || *got.Signature != sig) {
				t.Fatalf("approved = %+v", got)
			}
			if err != nil && got.State == StateApproved && tc.listing.State != StateApproved {
				t.Fatal("rejected listing became approved")
			}
		})
	}
}

func TestKeyRingAcceptsOnlyCosignP256PublicKeys(t *testing.T) {
	var fx unsignedFixture
	loadJSON(t, "unsigned-agent.json", &fx)
	if _, err := NewKeyRing(fx.TrustedKeys); err != nil {
		t.Fatalf("cosign generate-key-pair public key rejected: %v", err)
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub := func(key any) string {
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	priv, _ := x509.MarshalECPrivateKey(p256)
	valid := pub(&p256.PublicKey)
	for name, keys := range map[string]map[string]string{
		"p384":          {"k": pub(&p384.PublicKey)},
		"rsa":           {"k": pub(&rsaKey.PublicKey)},
		"ed25519":       {"k": pub(edPub)},
		"private key":   {"k": string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priv}))},
		"garbage":       {"k": "not a key"},
		"trailing data": {"k": valid + "junk"},
		"two blocks":    {"k": valid + valid},
		"bad id":        {"Bad ID": valid},
		"empty id":      {"": valid},
		"empty":         {},
	} {
		if _, err := NewKeyRing(keys); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
