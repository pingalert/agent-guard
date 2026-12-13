package svidauth_test

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/svidauth"
	"github.com/pingalert/agent-guard/internal/shared/svidauth/testsvid"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const (
	td       = "platform.agent-guard.invalid"
	workerID = "spiffe://platform.agent-guard.invalid/ns/platform/sa/worker-temporal"
)

func mustCA(t *testing.T, domain string) *testsvid.CA {
	t.Helper()
	ca, err := testsvid.NewCA(domain)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func mustMint(t *testing.T, ca *testsvid.CA, l testsvid.Leaf) *testsvid.Minted {
	t.Helper()
	m, err := ca.Mint(l)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func testPolicy(t *testing.T) svidauth.Policy {
	t.Helper()
	p, err := svidauth.NewPolicy(spiffeid.RequireTrustDomainFromString(td), map[spiffeid.ID]svidauth.Caller{
		spiffeid.RequireFromString(workerID): {Name: "worker-temporal", Role: "review-workflow-reader", Groups: []string{"review-read"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// state is the connection state a TLS 1.3 server sees after verifying leaf against ca.
func state(leaf *x509.Certificate, ca *testsvid.CA) *tls.ConnectionState {
	return &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13,
		PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, ca.Cert}}}
}

func noIDLeak(t *testing.T, err error, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if err != nil && strings.Contains(err.Error(), strings.TrimPrefix(id, "spiffe://")) {
			t.Fatalf("error echoes the peer ID: %v", err)
		}
	}
}

// TestPolicyValidation: the policy is boot-validated and fails closed on anything it cannot
// classify; a valid policy is a copy the caller cannot mutate afterwards.
func TestPolicyValidation(t *testing.T) {
	domain := spiffeid.RequireTrustDomainFromString(td)
	worker := spiffeid.RequireFromString(workerID)
	good := svidauth.Caller{Name: "worker-temporal", Role: "review-workflow-reader", Groups: []string{"review-read"}}
	cases := map[string]struct {
		td    spiffeid.TrustDomain
		exact map[spiffeid.ID]svidauth.Caller
	}{
		"zero trust domain":       {spiffeid.TrustDomain{}, map[spiffeid.ID]svidauth.Caller{worker: good}},
		"no callers":              {domain, map[spiffeid.ID]svidauth.Caller{}},
		"zero ID":                 {domain, map[spiffeid.ID]svidauth.Caller{{}: good}},
		"foreign trust domain ID": {domain, map[spiffeid.ID]svidauth.Caller{spiffeid.RequireFromString("spiffe://other.invalid/ns/platform/sa/worker-temporal"): good}},
		"trust domain ID only":    {domain, map[spiffeid.ID]svidauth.Caller{domain.ID(): good}},
		"empty role":              {domain, map[spiffeid.ID]svidauth.Caller{worker: {Name: "w", Groups: []string{"review-read"}}}},
		"no groups":               {domain, map[spiffeid.ID]svidauth.Caller{worker: {Name: "w", Role: "review-workflow-reader"}}},
		"empty group name":        {domain, map[spiffeid.ID]svidauth.Caller{worker: {Name: "w", Role: "r", Groups: []string{""}}}},
		"duplicate group":         {domain, map[spiffeid.ID]svidauth.Caller{worker: {Name: "w", Role: "r", Groups: []string{"a", "a"}}}},
	}
	for name, tc := range cases {
		if _, err := svidauth.NewPolicy(tc.td, tc.exact); err == nil {
			t.Errorf("%s: policy accepted", name)
		}
	}
	exact := map[spiffeid.ID]svidauth.Caller{worker: {Name: "worker-temporal", Role: "review-workflow-reader", Groups: []string{"review-read"}}}
	p, err := svidauth.NewPolicy(domain, exact)
	if err != nil {
		t.Fatal(err)
	}
	// Mutating the input after validation changes nothing.
	exact[spiffeid.RequireFromString("spiffe://platform.agent-guard.invalid/ns/platform/sa/intruder")] = good
	exact[worker].Groups[0] = "everything"
	if len(p.Exact) != 1 || p.Exact[worker].Groups[0] != "review-read" {
		t.Fatalf("policy shares the caller's map: %+v", p.Exact)
	}
	// The zero policy refuses everything.
	var zero svidauth.Policy
	if err := zero.Authorizer()(worker, nil); err == nil {
		t.Fatal("zero policy authorized a peer")
	}
}

// TestSVIDWrongTrustDomain: an SVID from another trust domain fails the handshake authorizer
// and Verify with ErrTrustDomain.
func TestSVIDWrongTrustDomain(t *testing.T) {
	p := testPolicy(t)
	other := mustCA(t, "other.agent-guard.invalid")
	foreign := "spiffe://other.agent-guard.invalid/ns/platform/sa/worker-temporal"
	if err := p.Authorizer()(spiffeid.RequireFromString(foreign), nil); !errors.Is(err, svidauth.ErrTrustDomain) {
		t.Fatalf("authorizer: %v", err)
	}
	leaf := mustMint(t, other, testsvid.Leaf{ID: foreign})
	_, err := p.Verify(state(leaf.Cert, other), time.Now())
	if !errors.Is(err, svidauth.ErrTrustDomain) {
		t.Fatalf("verify: %v", err)
	}
	noIDLeak(t, err, foreign)
}

// TestSVIDWrongPath: an unlisted path in the trust domain is ErrNotAllowed.
func TestSVIDWrongPath(t *testing.T) {
	p := testPolicy(t)
	ca := mustCA(t, td)
	for _, id := range []string{
		"spiffe://platform.agent-guard.invalid/ns/platform/sa/tool-gw",
		"spiffe://platform.agent-guard.invalid/ns/tenant-a/sa/worker-temporal",
	} {
		if err := p.Authorizer()(spiffeid.RequireFromString(id), nil); !errors.Is(err, svidauth.ErrNotAllowed) {
			t.Fatalf("authorizer %s: %v", id, err)
		}
		_, err := p.Verify(state(mustMint(t, ca, testsvid.Leaf{ID: id}).Cert, ca), time.Now())
		if !errors.Is(err, svidauth.ErrNotAllowed) {
			t.Fatalf("verify %s: %v", id, err)
		}
		noIDLeak(t, err, id)
	}
}

// TestSVIDExactOnly: only the exact allowlisted ID matches: no prefix, suffix, parent path or
// case variant (there is no template or prefix matching).
func TestSVIDExactOnly(t *testing.T) {
	p := testPolicy(t)
	ca := mustCA(t, td)
	for _, id := range []string{
		"spiffe://platform.agent-guard.invalid/ns/platform/sa/worker-temporal-x",
		"spiffe://platform.agent-guard.invalid/ns/platform/sa/worker-temporal/extra",
		"spiffe://platform.agent-guard.invalid/ns/platform/sa/worker",
		"spiffe://platform.agent-guard.invalid/ns/platform",
	} {
		if err := p.Authorizer()(spiffeid.RequireFromString(id), nil); !errors.Is(err, svidauth.ErrNotAllowed) {
			t.Fatalf("authorizer %s: %v", id, err)
		}
		if _, err := p.Verify(state(mustMint(t, ca, testsvid.Leaf{ID: id}).Cert, ca), time.Now()); !errors.Is(err, svidauth.ErrNotAllowed) {
			t.Fatalf("verify %s: %v", id, err)
		}
	}
	// Upper-case path: not a valid SPIFFE ID at all (malformed), never an alias.
	if _, err := p.Verify(state(mustMint(t, ca, testsvid.Leaf{URIs: []string{"spiffe://platform.agent-guard.invalid/ns/platform/sa/Worker-Temporal"}}).Cert, ca), time.Now()); err == nil {
		t.Fatal("case variant accepted")
	}
	if err := p.Authorizer()(spiffeid.RequireFromString(workerID), nil); err != nil {
		t.Fatalf("exact ID refused at handshake: %v", err)
	}
	id, err := p.Verify(state(mustMint(t, ca, testsvid.Leaf{ID: workerID}).Cert, ca), time.Now())
	if err != nil {
		t.Fatalf("exact ID refused: %v", err)
	}
	if id.ID.String() != workerID || id.Caller.Role != "review-workflow-reader" || len(id.Caller.Groups) != 1 || id.Caller.Groups[0] != "review-read" {
		t.Fatalf("identity %+v", id)
	}
	// The returned caller is a copy.
	id.Caller.Groups[0] = "everything"
	if p.Exact[spiffeid.RequireFromString(workerID)].Groups[0] != "review-read" {
		t.Fatal("Verify returned the policy's own slice")
	}
}

// TestSVIDExpired: now outside NotBefore..NotAfter is ErrExpired.
func TestSVIDExpired(t *testing.T) {
	p := testPolicy(t)
	ca := mustCA(t, td)
	now := time.Now()
	expired := mustMint(t, ca, testsvid.Leaf{ID: workerID, NotBefore: now.Add(-20 * time.Minute), NotAfter: now.Add(-10 * time.Minute)})
	future := mustMint(t, ca, testsvid.Leaf{ID: workerID, NotBefore: now.Add(10 * time.Minute), NotAfter: now.Add(20 * time.Minute)})
	for name, leaf := range map[string]*testsvid.Minted{"expired": expired, "not yet valid": future} {
		_, err := p.Verify(state(leaf.Cert, ca), now)
		if !errors.Is(err, svidauth.ErrExpired) {
			t.Fatalf("%s: %v", name, err)
		}
		noIDLeak(t, err, workerID)
	}
	// Boundary: exactly NotAfter is still valid (x509 semantics), one second later is not.
	edge := mustMint(t, ca, testsvid.Leaf{ID: workerID, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute)})
	if _, err := p.Verify(state(edge.Cert, ca), edge.Cert.NotAfter); err != nil {
		t.Fatalf("at NotAfter: %v", err)
	}
	if _, err := p.Verify(state(edge.Cert, ca), edge.Cert.NotAfter.Add(time.Second)); !errors.Is(err, svidauth.ErrExpired) {
		t.Fatalf("after NotAfter: %v", err)
	}
}

// TestSVIDMalformed: zero or two URI SANs, or a URI SAN that is not a SPIFFE ID, is
// ErrMalformed; a state without a verified TLS 1.3 peer is ErrNoPeer.
func TestSVIDMalformed(t *testing.T) {
	p := testPolicy(t)
	ca := mustCA(t, td)
	for name, uris := range map[string][]string{
		"zero URI SANs": {},
		"two URI SANs":  {workerID, "spiffe://platform.agent-guard.invalid/ns/platform/sa/tool-gw"},
		"two same SANs": {workerID, workerID},
		"not spiffe":    {"https://platform.agent-guard.invalid/ns/platform/sa/worker-temporal"},
	} {
		leaf := mustMint(t, ca, testsvid.Leaf{URIs: uris})
		_, err := p.Verify(state(leaf.Cert, ca), time.Now())
		if !errors.Is(err, svidauth.ErrMalformed) {
			t.Fatalf("%s: %v", name, err)
		}
		noIDLeak(t, err, workerID)
	}
	good := mustMint(t, ca, testsvid.Leaf{ID: workerID})
	noPeer := map[string]*tls.ConnectionState{
		"nil state":            nil,
		"no peer certificates": {HandshakeComplete: true, Version: tls.VersionTLS13},
		"handshake incomplete": {Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{good.Cert}, VerifiedChains: [][]*x509.Certificate{{good.Cert, ca.Cert}}},
		"unverified peer":      {HandshakeComplete: true, Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{good.Cert}},
		"TLS 1.2":              {HandshakeComplete: true, Version: tls.VersionTLS12, PeerCertificates: []*x509.Certificate{good.Cert}, VerifiedChains: [][]*x509.Certificate{{good.Cert, ca.Cert}}},
		"chain of another leaf": {HandshakeComplete: true, Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{good.Cert},
			VerifiedChains: [][]*x509.Certificate{{mustMint(t, ca, testsvid.Leaf{ID: workerID}).Cert, ca.Cert}}},
	}
	for name, st := range noPeer {
		if _, err := p.Verify(st, time.Now()); !errors.Is(err, svidauth.ErrNoPeer) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	var zero svidauth.Policy
	if _, err := zero.Verify(state(good.Cert, ca), time.Now()); err == nil {
		t.Fatal("zero policy verified a peer")
	}
}

// TestTestSVIDNotInProductionBinaries: the fixture package never links into a deployable
// binary (it is imported only by tests).
func TestTestSVIDNotInProductionBinaries(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go tool not on PATH")
	}
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..", "..")
	out, err := exec.Command("go", "list", "-C", root, "-deps", "./cmd/...").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "internal/shared/svidauth/testsvid") {
		t.Fatal("a cmd/ binary links internal/shared/svidauth/testsvid")
	}
}

// TestLazySourceFailsClosed: until Set, every lookup fails and Ready is an error.
func TestLazySourceFailsClosed(t *testing.T) {
	var l svidauth.LazySource
	if l.Ready() == nil {
		t.Fatal("unset source ready")
	}
	if _, err := l.GetX509SVID(); err == nil {
		t.Fatal("unset source returned an SVID")
	}
	if _, err := l.GetX509BundleForTrustDomain(spiffeid.RequireTrustDomainFromString(td)); err == nil {
		t.Fatal("unset source returned a bundle")
	}
	ca := mustCA(t, td)
	svid, err := mustMint(t, ca, testsvid.Leaf{ID: workerID}).SVID()
	if err != nil {
		t.Fatal(err)
	}
	l.Set(testsvid.NewSource(nil, ca), testsvid.NewSource(nil, ca))
	if l.Ready() == nil {
		t.Fatal("source without an SVID ready")
	}
	src := testsvid.NewSource(svid, ca)
	l.Set(src, src)
	if err := l.Ready(); err != nil {
		t.Fatal(err)
	}
	if got, err := l.GetX509SVID(); err != nil || got.ID.String() != workerID {
		t.Fatalf("svid %v %v", got, err)
	}
	if _, err := l.GetX509BundleForTrustDomain(spiffeid.RequireTrustDomainFromString(td)); err != nil {
		t.Fatal(err)
	}
}
