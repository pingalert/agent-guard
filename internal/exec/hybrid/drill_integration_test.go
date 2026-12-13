//go:build integration

// integration drill. Package hybrid_test (not hybrid): the data-plane bundle
// guard lives in internal/exec/toolgw, which imports internal/exec/hybrid, so the drill
// drives it from an external test package.
//
// Two planes, named after internal/exec/hybrid/testdata/two-namespace-kind.json (the
// two-namespace kind composition): the control plane (hybrid-control) is an
// in-process mutual-TLS bundle server with the exact GET /v1/policy-bundles/{bundle}/current/
// {manifest|signature|archive} contract the data-plane loader fetches; the data plane
// (hybrid-dp) is the real toolgw.HTTPBundleSource (hybrid.NewMTLSClient, verified on-disk
// cache) under the real toolgw.SignedBundleGuard, the component the Tool Gateway runs last
// before kill/observe/execute for every privileged call (hybridhooks.go; proven in the
// gateway by TestBundleLoaderEndToEnd). A privileged call here executes its
// side effect only when the guard allows, in that order. Bundles are signed and verified with
// the cosign 3.1.3 CLI (the only signing CLI this phase may invoke); the CLI is required, not
// skipped. "Disconnect" cuts the network link (the listener refuses and open connections are
// closed), not a 503 from a live control plane; time is a fake clock, so no test sleeps.
//
// The kind cluster itself is not created here: with the structural placeholder images of the
// two-namespace fixture no tool-gw runs in the cluster (on main), so the in-cluster
// operator steps stay in docs/runbooks/hybrid-disconnect.md and the evidence's blocked_by.

package hybrid_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/exec/hybrid"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/bundle"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/klauspost/compress/zstd"
)

const (
	drillTenant     = "01999999-0000-7000-8000-000000000001" // the kind fixture's tenant
	drillBundleID   = "0199aaaa-0000-7000-8000-0000000000d1"
	drillPolicyPath = "governance/tools.rego"
	drillRefresh    = 10 * time.Second // TOOLGW_BUNDLE_REFRESH minimum
	// Deny statuses as the gateway maps the guard's errors (hybridhooks.go): *DeniedError 403,
	// *PreconditionError 412, anything else 503.
	statusAllow   = 200
	statusDenied  = 403
	statusPrecond = 412
	statusDepend  = 503
	reasonDepend  = "dependency_unavailable"
)

// ---- cosign 3.1.3 CLI --------------------------------------------------------------------

type cosignKeys struct {
	cli, dir, name string
	pub            []byte
}

// requireCosign fails (never skips) without the pinned cosign on PATH: the drill's reconnect
// verification is `cosign verify-blob` and nothing else may stand in for it.
func requireCosign(t testing.TB) string {
	t.Helper()
	cli, err := exec.LookPath("cosign")
	if err != nil {
		t.Fatalf("cosign %s is required on PATH for the disconnect drill: %v", bundle.CosignVersion, err)
	}
	out, _ := exec.Command(cli, "version").CombinedOutput()
	if !strings.Contains(string(out), "GitVersion:    v"+bundle.CosignVersion) {
		t.Fatalf("cosign on PATH is not v%s:\n%s", bundle.CosignVersion, out)
	}
	return cli
}

func newCosignKeys(t testing.TB, cli, name string) cosignKeys {
	t.Helper()
	k := cosignKeys{cli: cli, dir: t.TempDir(), name: name}
	k.run(t, "generate-key-pair", "--output-key-prefix", name)
	pub, err := os.ReadFile(filepath.Join(k.dir, name+".pub"))
	if err != nil {
		t.Fatal(err)
	}
	k.pub = pub
	return k
}

func (k cosignKeys) run(t testing.TB, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(k.cli, args...)
	cmd.Dir, cmd.Env = k.dir, append(os.Environ(), "COSIGN_PASSWORD=")
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("cosign %v: %v\n%s", args, err, out)
		}
		code = exitErr.ExitCode()
	}
	return string(out), code
}

// sign is `cosign sign-blob --key` over the exact manifest bytes (key-pair mode, no tlog).
func (k cosignKeys) sign(t testing.TB, manifest []byte) []byte {
	t.Helper()
	blob := filepath.Join(k.dir, "blob.json")
	if err := os.WriteFile(blob, manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := k.run(t, "sign-blob", "--key", k.name+".key", "--tlog-upload=false", "--use-signing-config=false",
		"--new-bundle-format=false", "--output-signature", "blob.json.sig", "blob.json", "-y"); code != 0 {
		t.Fatalf("cosign sign-blob exited %d:\n%s", code, out)
	}
	sig, err := os.ReadFile(blob + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// verifyBlob is `cosign verify-blob --key <pub> --signature <sig> <manifest>`; it returns
// the CLI's exit code and whether it printed "Verified OK".
func (k cosignKeys) verifyBlob(t testing.TB, pub, manifest, signature []byte) (int, bool) {
	t.Helper()
	dir := t.TempDir()
	for name, raw := range map[string][]byte{"verify.pub": pub, "verify.json": manifest, "verify.json.sig": signature} {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(k.cli, "verify-blob", "--key", "verify.pub", "--signature", "verify.json.sig", "--insecure-ignore-tlog=true", "verify.json")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("cosign verify-blob: %v\n%s", err, out)
		}
		code = exitErr.ExitCode()
	}
	return code, strings.Contains(string(out), "Verified OK")
}

// ---- PKI (control server certificate, data-plane client certificate) ---------------------

type drillPKI struct {
	caPEM, clientCertPEM, clientKeyPEM []byte
	server                             tls.Certificate
	pool                               *x509.CertPool
}

func newDrillPKI(t testing.TB) *drillPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "drill-ca"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	p := &drillPKI{caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), pool: x509.NewCertPool()}
	p.pool.AddCert(ca)
	leaf := func(serial int64, cn string, server bool) ([]byte, []byte) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		if server {
			tmpl.ExtKeyUsage, tmpl.IPAddresses, tmpl.DNSNames = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, []net.IP{net.IPv4(127, 0, 0, 1)}, []string{"localhost"}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	}
	serverCert, serverKey := leaf(2, "control-api", true)
	if p.server, err = tls.X509KeyPair(serverCert, serverKey); err != nil {
		t.Fatal(err)
	}
	p.clientCertPEM, p.clientKeyPEM = leaf(3, "spiffe://hybrid.agent-guard.invalid/tenant/"+drillTenant+"/dataplane/kind-smoke-dp", false)
	return p
}

// ---- control plane (hybrid-control): mTLS bundle server behind a cuttable link -----------

// cutLink is the network link between the planes: while cut, every new connection is closed
// as soon as it is accepted (the dial succeeds and the handshake fails), and the control
// plane also closes the connections it already holds.
type cutLink struct {
	net.Listener
	cut atomic.Bool
}

func (l *cutLink) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.cut.Load() {
			_ = c.Close()
			continue
		}
		return c, nil
	}
}

type controlPlane struct {
	namespace string
	srv       *httptest.Server
	link      *cutLink
	mu        sync.Mutex
	current   *toolgw.SignedBundle
	hits      atomic.Int64
}

func newControlPlane(t testing.TB, namespace string, pki *drillPKI) *controlPlane {
	t.Helper()
	cp := &controlPlane{namespace: namespace}
	cp.srv = httptest.NewUnstartedServer(http.HandlerFunc(cp.serve))
	cp.link = &cutLink{Listener: cp.srv.Listener}
	cp.srv.Listener = cp.link
	cp.srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pki.pool, Certificates: []tls.Certificate{pki.server}}
	cp.srv.StartTLS()
	t.Cleanup(cp.srv.Close)
	return cp
}

func (cp *controlPlane) url() string { return cp.srv.URL }

// publish makes b the tenant's current bundle (nil: nothing published, 404).
func (cp *controlPlane) publish(b *toolgw.SignedBundle) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.current = b
}

// disconnect cuts the link and drops every open connection; reconnect restores the link.
func (cp *controlPlane) disconnect() {
	cp.link.cut.Store(true)
	cp.srv.CloseClientConnections()
}

func (cp *controlPlane) reconnect() { cp.link.cut.Store(false) }

func (cp *controlPlane) serve(w http.ResponseWriter, r *http.Request) {
	cp.hits.Add(1)
	prefix := "/v1/policy-bundles/" + drillBundleID + "/current/"
	if r.Method != http.MethodGet || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || !strings.HasPrefix(r.URL.Path, prefix) {
		http.NotFound(w, r)
		return
	}
	cp.mu.Lock()
	b := cp.current
	cp.mu.Unlock()
	if b == nil {
		http.NotFound(w, r)
		return
	}
	var body []byte
	switch strings.TrimPrefix(r.URL.Path, prefix) {
	case "manifest":
		body = b.Manifest
	case "signature":
		body = b.Signature
	case "archive":
		body = b.Archive
	default:
		http.NotFound(w, r)
		return
	}
	sum := sha256.Sum256(b.Manifest)
	w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

// ---- data plane (hybrid-dp): real loader + real guard, side effect only after allow -------

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Now().UTC().Truncate(time.Second)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type dataPlane struct {
	namespace string
	instance  string
	src       *toolgw.HTTPBundleSource
	guard     *toolgw.SignedBundleGuard
	clock     *fakeClock
	dir       string
	effects   atomic.Int64
	ctx       context.Context
}

// newDataPlane is one tool-gw process: a fresh HTTPBundleSource over dir (its verified cache
// and rollback floors; reuse a dir to model a restart) and a SignedBundleGuard trusting pub.
func newDataPlane(t testing.TB, namespace, instance string, cp *controlPlane, pki *drillPKI, pub []byte, dir string, clock *fakeClock) *dataPlane {
	t.Helper()
	client, err := hybrid.NewMTLSClient(hybrid.ClientCertificate{Cert: pki.clientCertPEM, Key: pki.clientKeyPEM, CACert: pki.caPEM}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	src, err := toolgw.NewHTTPBundleSource(toolgw.HTTPBundleSourceConfig{Client: client, BaseURL: cp.url(), TenantID: drillTenant, BundleID: drillBundleID,
		CacheDir: dir, Refresh: drillRefresh, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	guard, err := toolgw.NewSignedBundleGuard(toolgw.BundleGuardConfig{Source: src, TrustedKeys: [][]byte{pub}, BundleID: drillBundleID, FloorDir: dir, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := tenancy.WithTenant(context.Background(), drillTenant)
	if err != nil {
		t.Fatal(err)
	}
	return &dataPlane{namespace: namespace, instance: instance, src: src, guard: guard, clock: clock, dir: dir, ctx: ctx}
}

// privileged is one privileged tool call (payments.refund.execute: irreversible): the guard
// decides first and the side effect runs only on allow, exactly the gateway's order.
func (dp *dataPlane) privileged() (int, string) {
	err := dp.guard.Allow(dp.ctx, &platformv1.ActionEnvelopeV1{TenantId: drillTenant, Capability: "payments.refund.execute"})
	var denied *toolgw.DeniedError
	var precondition *toolgw.PreconditionError
	switch {
	case err == nil:
		dp.effects.Add(1)
		return statusAllow, "allow"
	case errors.As(err, &denied):
		return statusDenied, denied.Reason
	case errors.As(err, &precondition):
		return statusPrecond, precondition.Reason
	}
	return statusDepend, reasonDepend
}

// refetch moves the clock past the fetch rate limit so the next call fetches again.
func (dp *dataPlane) refetch() { dp.clock.Advance(drillRefresh + time.Second) }

// ---- bundles -------------------------------------------------------------------------------

var (
	allowArchiveOnce sync.Once
	allowArchive     []byte
)

// allowingArchive is the .tar.zst policy archive whose governance/tools.rego allows every call.
func allowingArchive(t testing.TB) []byte {
	t.Helper()
	allowArchiveOnce.Do(func() {
		body := []byte("package entharness.bundle\n\nallow := true\n")
		var raw bytes.Buffer
		tw := tar.NewWriter(&raw)
		if err := tw.WriteHeader(&tar.Header{Name: drillPolicyPath, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body)), ModTime: time.Unix(0, 0)}); err != nil {
			panic(err)
		}
		if _, err := tw.Write(body); err != nil {
			panic(err)
		}
		if err := tw.Close(); err != nil {
			panic(err)
		}
		enc, err := zstd.NewWriter(nil)
		if err != nil {
			panic(err)
		}
		allowArchive = enc.EncodeAll(raw.Bytes(), nil)
	})
	return bytes.Clone(allowArchive)
}

// manifestFor is the canonical PolicyBundleV1 manifest of version with the given window.
func manifestFor(t testing.TB, version int, notBefore, expiresAt time.Time, archive []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(archive)
	raw, err := bundle.PolicyBundleV1{TenantID: drillTenant, BundleID: drillBundleID, Version: version, Digest: "sha256:" + hex.EncodeToString(sum[:]),
		NotBefore: notBefore.UTC().Truncate(time.Second), ExpiresAt: expiresAt.UTC().Truncate(time.Second),
		Entitlements: []string{toolgw.BundlePack}, PolicyPaths: []string{drillPolicyPath}}.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// ---- fixture, records ----------------------------------------------------------------------

type planes struct {
	Namespaces []string `json:"namespaces"`
}

// drillPlanes reads the two-namespace kind fixture: index 0 is the control namespace, 1 the
// data-plane namespace.
func drillPlanes(t testing.TB) (string, string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "two-namespace-kind.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx planes
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if len(fx.Namespaces) != 2 || fx.Namespaces[0] != "hybrid-control" || fx.Namespaces[1] != "hybrid-dp" {
		t.Fatalf("two-namespace fixture namespaces = %v", fx.Namespaces)
	}
	return fx.Namespaces[0], fx.Namespaces[1]
}

type drillCall struct {
	Instance    string `json:"instance"` // which data-plane process made the call
	Step        string `json:"step"`
	Status      int    `json:"status"`
	Reason      string `json:"reason"`
	SideEffects int64  `json:"side_effects"`
	Note        string `json:"note,omitempty"`
}

type drillRecord struct {
	Test         string                  `json:"test"`
	ControlPlane string                  `json:"control_plane"`
	DataPlane    string                  `json:"data_plane"`
	SigningCLI   string                  `json:"signing_cli"`
	Calls        []drillCall             `json:"calls"`
	Transcript   *hybrid.DrillTranscript `json:"transcript,omitempty"`
}

// writeRecord logs the record and, when HYBRID_DRILL_TRANSCRIPT_DIR is set (the drill script
// sets it), writes it to <dir>/<test>.json for the script to validate.
func writeRecord(t testing.TB, rec drillRecord) {
	t.Helper()
	raw, err := json.MarshalIndent(rec, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("drill record:\n%s", raw)
	if dir := os.Getenv("HYBRID_DRILL_TRANSCRIPT_DIR"); dir != "" {
		if err := os.WriteFile(filepath.Join(dir, rec.Test+".json"), append(raw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

type drillSetup struct {
	controlNS, dpNS string
	cli             string
	trusted         cosignKeys
	pki             *drillPKI
	cp              *controlPlane
	clock           *fakeClock
}

func newDrillSetup(t testing.TB) drillSetup {
	t.Helper()
	controlNS, dpNS := drillPlanes(t)
	cli := requireCosign(t)
	pki := newDrillPKI(t)
	return drillSetup{controlNS: controlNS, dpNS: dpNS, cli: cli, trusted: newCosignKeys(t, cli, "trusted"), pki: pki,
		cp: newControlPlane(t, controlNS, pki), clock: newFakeClock()}
}

// dataPlane is one tool-gw process named instance over dir.
func (s drillSetup) dataPlane(t testing.TB, instance, dir string) *dataPlane {
	return newDataPlane(t, s.dpNS, instance, s.cp, s.pki, s.trusted.pub, dir, s.clock)
}

// signedBundle publishes version with the window [now-1h, now+validity) signed by keys.
func (s drillSetup) signedBundle(t testing.TB, keys cosignKeys, version int, notBefore, expiresAt time.Time) *toolgw.SignedBundle {
	archive := allowingArchive(t)
	manifest := manifestFor(t, version, notBefore, expiresAt, archive)
	return &toolgw.SignedBundle{Manifest: manifest, Signature: keys.sign(t, manifest), Archive: archive}
}

func expectCall(t testing.TB, calls *[]drillCall, dp *dataPlane, step string, wantStatus int, wantReason string, wantEffects int64, note string) drillCall {
	t.Helper()
	status, reason := dp.privileged()
	call := drillCall{Instance: dp.instance, Step: step, Status: status, Reason: reason, SideEffects: dp.effects.Load(), Note: note}
	*calls = append(*calls, call)
	if status != wantStatus || reason != wantReason || dp.effects.Load() != wantEffects {
		t.Fatalf("%s: %d %s effects=%d, want %d %s effects=%d", step, status, reason, dp.effects.Load(), wantStatus, wantReason, wantEffects)
	}
	return call
}

func denial(c drillCall, effectsBefore int64) hybrid.DrillDenial {
	return hybrid.DrillDenial{Step: c.Step, Status: c.Status, Reason: c.Reason, SideEffects: int(c.SideEffects - effectsBefore)}
}

// ---- the three drill tests ---------------------------------------------------------------

// TestDisconnectDeniesPrivilegedExecute: with the link to the control plane cut, a data plane
// that never verified a bundle denies every privileged call (503, no side effect); a data
// plane holding a verified bundle keeps serving it only until its signed expires_at (the
// signed window bounds disconnected operation, at most TOOLGW_BUNDLE_MAX_VALIDITY), then
// denies 412 bundle_stale -- also across a restart from its on-disk cache. The drill reaches
// fail_closed_proven with those denials and cannot be completed from there.
func TestDisconnectDeniesPrivilegedExecute(t *testing.T) {
	s := newDrillSetup(t)
	now := s.clock.Now()
	expiry := now.Add(time.Hour)
	s.cp.publish(s.signedBundle(t, s.trusted, 1, now.Add(-time.Hour), expiry))
	warm := s.dataPlane(t, "warm", t.TempDir())
	drill := hybrid.NewDrill()
	var calls []drillCall
	expectCall(t, &calls, warm, "connected_privileged_allowed", statusAllow, "allow", 1, "control reachable, signed v1 verified over mTLS")
	effects := warm.effects.Load()

	s.cp.disconnect()
	if err := drill.Apply(hybrid.DrillStep{To: hybrid.DrillDisconnected}); err != nil {
		t.Fatal(err)
	}
	cold := s.dataPlane(t, "cold", t.TempDir())
	coldCall := expectCall(t, &calls, cold, "cold_disconnect", statusDepend, reasonDepend, 0, "no verified bundle and the control plane unreachable: denied before any side effect")

	warm.refetch()
	expectCall(t, &calls, warm, "disconnected_within_signed_window", statusAllow, "allow", effects+1,
		"the verified copy is served until its signed expires_at; the fetch failed and no new bundle was loaded")
	effects = warm.effects.Load()
	if s.clock.Now().After(expiry) {
		t.Fatal("clock passed the signed expiry too early")
	}
	s.clock.Advance(expiry.Sub(s.clock.Now()) + time.Second)
	staleCall := expectCall(t, &calls, warm, "stale_after_expiry", statusPrecond, "bundle_stale", effects, "the signed window elapsed while disconnected")
	restarted := s.dataPlane(t, "warm-restarted", warm.dir)
	restartCall := expectCall(t, &calls, restarted, "restart_after_expiry", statusPrecond, "bundle_stale", 0, "a restarted tool-gw re-verifies its on-disk cache: stale")
	if s.cp.hits.Load() != 3 {
		t.Fatalf("control plane served %d requests after the cut, want the 3 of the first fetch", s.cp.hits.Load())
	}

	if err := drill.Apply(hybrid.DrillStep{To: hybrid.DrillReconnected}); !errors.Is(err, hybrid.ErrDrillSkip) {
		t.Fatalf("reconnect before fail_closed_proven: %v", err)
	}
	if err := drill.Apply(hybrid.DrillStep{To: hybrid.DrillFailClosedProven, Denials: []hybrid.DrillDenial{denial(coldCall, 0), denial(staleCall, effects), denial(restartCall, 0)}}); err != nil {
		t.Fatal(err)
	}
	if err := drill.Complete(); !errors.Is(err, hybrid.ErrDrillSkip) {
		t.Fatalf("complete from fail_closed_proven: %v", err)
	}
	tr := drill.Transcript()
	if tr.Final != hybrid.DrillFailClosedProven || len(tr.States) != 3 {
		t.Fatalf("transcript: %+v", tr)
	}
	writeRecord(t, drillRecord{Test: t.Name(), ControlPlane: s.controlNS + " (in-process mTLS bundle server, link cut)", DataPlane: s.dpNS + " (HTTPBundleSource + SignedBundleGuard)",
		SigningCLI: hybrid.DrillSigningCLI, Calls: calls, Transcript: &tr})
}

// TestStaleUnsignedBundleDenies: a reachable control plane serving a stale, unsigned, badly
// signed, tampered, not-yet-valid or missing bundle is denied before any side effect, with the
// guard's fixed reason; cosign verify-blob agrees on the signature cases; a fresh signed
// bundle restores execution.
func TestStaleUnsignedBundleDenies(t *testing.T) {
	s := newDrillSetup(t)
	attacker := newCosignKeys(t, s.cli, "attacker")
	now := s.clock.Now()
	fresh := func(version int) []byte {
		return manifestFor(t, version, now.Add(-time.Hour), now.Add(time.Hour), allowingArchive(t))
	}
	s.cp.publish(s.signedBundle(t, s.trusted, 1, now.Add(-time.Hour), now.Add(time.Hour)))
	dp := s.dataPlane(t, "dp", t.TempDir())
	var calls []drillCall
	expectCall(t, &calls, dp, "fresh_signed_v1", statusAllow, "allow", 1, "")

	stale := manifestFor(t, 2, now.Add(-2*time.Hour), now.Add(-time.Second), allowingArchive(t))
	freshV3, freshV3Sig := fresh(3), s.trusted.sign(t, fresh(3))
	tampered := bytes.Replace(freshV3, []byte(`"version":3`), []byte(`"version":4`), 1)
	if bytes.Equal(tampered, freshV3) {
		t.Fatal("tamper did not change the manifest")
	}
	attackerSig := attacker.sign(t, freshV3)
	for _, c := range []struct {
		step, reason string
		status       int
		b            *toolgw.SignedBundle
		cliVerify    *[]byte // signature to hand cosign verify-blob with the trusted key; nil: no CLI check
	}{
		{"stale_signed", "bundle_stale", statusPrecond, &toolgw.SignedBundle{Manifest: stale, Signature: s.trusted.sign(t, stale), Archive: allowingArchive(t)}, nil},
		{"unsigned", "bundle_unsigned", statusDenied, &toolgw.SignedBundle{Manifest: freshV3, Archive: allowingArchive(t)}, nil},
		{"untrusted_key", "bundle_signature_invalid", statusDenied, &toolgw.SignedBundle{Manifest: freshV3, Signature: attackerSig, Archive: allowingArchive(t)}, &attackerSig},
		{"tampered_manifest", "bundle_signature_invalid", statusDenied, &toolgw.SignedBundle{Manifest: tampered, Signature: freshV3Sig, Archive: allowingArchive(t)}, &freshV3Sig},
		{"not_yet_valid", "bundle_not_yet_valid", statusPrecond, s.signedBundle(t, s.trusted, 3, now.Add(time.Hour), now.Add(2*time.Hour)), nil},
		{"missing", "bundle_missing", statusPrecond, nil, nil},
	} {
		s.cp.publish(c.b)
		dp.refetch()
		expectCall(t, &calls, dp, c.step, c.status, c.reason, 1, "denied before any side effect")
		if c.cliVerify != nil {
			if code, ok := s.trusted.verifyBlob(t, s.trusted.pub, c.b.Manifest, *c.cliVerify); code == 0 || ok {
				t.Fatalf("%s: cosign verify-blob accepted it (exit %d, verified=%v)", c.step, code, ok)
			}
		}
	}
	s.cp.publish(&toolgw.SignedBundle{Manifest: freshV3, Signature: freshV3Sig, Archive: allowingArchive(t)})
	if code, ok := s.trusted.verifyBlob(t, s.trusted.pub, freshV3, freshV3Sig); code != 0 || !ok {
		t.Fatalf("cosign verify-blob of the fresh signed v3: exit %d verified=%v", code, ok)
	}
	dp.refetch()
	expectCall(t, &calls, dp, "fresh_signed_v3", statusAllow, "allow", 2, "a fresh, trusted-signed bundle restores execution")
	writeRecord(t, drillRecord{Test: t.Name(), ControlPlane: s.controlNS + " (in-process mTLS bundle server)", DataPlane: s.dpNS + " (HTTPBundleSource + SignedBundleGuard)",
		SigningCLI: hybrid.DrillSigningCLI, Calls: calls})
}

// TestReconnectRestoresOnlyAfterVerifiedBundle: the full drill. Connected (v1 allowed),
// disconnected past the signed window (denied), reconnected: the control plane still serving
// the expired v1 restores nothing (412), a rotated but unsigned v2 restores nothing (403); only
// after v2 is signed and `cosign verify-blob` succeeds is a privileged call allowed again, and
// only then does the drill reach bundle_verified and complete.
func TestReconnectRestoresOnlyAfterVerifiedBundle(t *testing.T) {
	s := newDrillSetup(t)
	now := s.clock.Now()
	s.cp.publish(s.signedBundle(t, s.trusted, 1, now.Add(-time.Hour), now.Add(time.Hour)))
	dp := s.dataPlane(t, "dp", t.TempDir())
	drill := hybrid.NewDrill()
	var calls []drillCall
	expectCall(t, &calls, dp, "connected_privileged_allowed", statusAllow, "allow", 1, "")

	s.cp.disconnect()
	if err := drill.Apply(hybrid.DrillStep{To: hybrid.DrillDisconnected}); err != nil {
		t.Fatal(err)
	}
	s.clock.Advance(2 * time.Hour)
	stale := expectCall(t, &calls, dp, "stale_after_expiry", statusPrecond, "bundle_stale", 1, "disconnected past the signed window")
	if err := drill.Apply(hybrid.DrillStep{To: hybrid.DrillFailClosedProven, Denials: []hybrid.DrillDenial{denial(stale, 1)}}); err != nil {
		t.Fatal(err)
	}

	s.cp.reconnect()
	if err := drill.Apply(hybrid.DrillStep{To: hybrid.DrillReconnected}); err != nil {
		t.Fatal(err)
	}
	dp.refetch()
	reconnected := expectCall(t, &calls, dp, "reconnected_stale_bundle", statusPrecond, "bundle_stale", 1, "the link is back but the control plane still serves the expired v1: reconnect alone restores nothing")
	if err := drill.Complete(); !errors.Is(err, hybrid.ErrDrillSkip) {
		t.Fatalf("complete from reconnected: %v", err)
	}
	rotated := s.clock.Now()
	v2 := manifestFor(t, 2, rotated.Add(-time.Minute), rotated.Add(time.Hour), allowingArchive(t))
	s.cp.publish(&toolgw.SignedBundle{Manifest: v2, Archive: allowingArchive(t)})
	dp.refetch()
	unsigned := expectCall(t, &calls, dp, "rotated_unsigned", statusDenied, "bundle_unsigned", 1, "a rotated version without a signature restores nothing")
	if err := drill.Apply(hybrid.DrillStep{To: hybrid.DrillBundleVerified, Denials: []hybrid.DrillDenial{denial(reconnected, 1), denial(unsigned, 1)},
		Verification: &hybrid.DrillVerification{SigningCLI: hybrid.DrillSigningCLI, VerifyBlobExit: 1, PreviousVersion: 1, RotatedVersion: 2, PrivilegedAllowed: false}}); !errors.Is(err, hybrid.ErrDrillProof) {
		t.Fatalf("bundle_verified before verification: %v", err)
	}

	v2Sig := s.trusted.sign(t, v2)
	code, ok := s.trusted.verifyBlob(t, s.trusted.pub, v2, v2Sig)
	if code != 0 || !ok {
		t.Fatalf("cosign verify-blob of the rotated v2: exit %d verified=%v", code, ok)
	}
	s.cp.publish(&toolgw.SignedBundle{Manifest: v2, Signature: v2Sig, Archive: allowingArchive(t)})
	dp.refetch()
	restored := expectCall(t, &calls, dp, "rotated_signed_verified", statusAllow, "allow", 2, "cosign verify-blob exit 0; the data plane loads v2 and privileged execute is restored")
	if err := drill.Apply(hybrid.DrillStep{To: hybrid.DrillBundleVerified, Denials: []hybrid.DrillDenial{denial(reconnected, 1), denial(unsigned, 1)},
		Verification: &hybrid.DrillVerification{SigningCLI: hybrid.DrillSigningCLI, VerifyBlobExit: code, PreviousVersion: 1, RotatedVersion: 2,
			PrivilegedAllowed: restored.Status == statusAllow}}); err != nil {
		t.Fatal(err)
	}
	if err := drill.Complete(); err != nil {
		t.Fatal(err)
	}
	// Rollback: the pre-drill v1 (re-signed, fresh window) is refused below the floor v2 left.
	v1Again := manifestFor(t, 1, rotated.Add(-time.Minute), rotated.Add(time.Hour), allowingArchive(t))
	s.cp.publish(&toolgw.SignedBundle{Manifest: v1Again, Signature: s.trusted.sign(t, v1Again), Archive: allowingArchive(t)})
	dp.refetch()
	expectCall(t, &calls, dp, "rollback_below_floor", statusPrecond, "bundle_rollback", 2, "the rotated version is the floor: an older version never executes again on this pod")
	tr := drill.Transcript()
	if !tr.Complete || tr.Final != hybrid.DrillBundleVerified || len(tr.States) != 5 {
		t.Fatalf("transcript: %+v", tr)
	}
	writeRecord(t, drillRecord{Test: t.Name(), ControlPlane: s.controlNS + " (in-process mTLS bundle server, link cut then restored)", DataPlane: s.dpNS + " (HTTPBundleSource + SignedBundleGuard)",
		SigningCLI: hybrid.DrillSigningCLI, Calls: calls, Transcript: &tr})
}
