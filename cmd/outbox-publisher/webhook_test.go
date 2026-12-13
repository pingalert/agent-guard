package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/eventsub"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
)

const (
	whTenantA = "01999999-0000-7000-8000-0000000003a1"
	whTenantB = "01999999-0000-7000-8000-0000000003b1"
	whHost    = "hooks.example.com"
)

func whEnv(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

// TestWebhookConfig (F12): delivery is off unless enabled; enabled, the allow-list (https only) and an
// absolute secret directory are required, and a bad entry stops the boot.
func TestWebhookConfig(t *testing.T) {
	for _, value := range []string{"", "false", "TRUE", "yes"} {
		cfg, err := loadWebhookConfig(whEnv(map[string]string{"OUTBOX_WEBHOOKS_ENABLED": value,
			"OUTBOX_WEBHOOK_ALLOWED_HOSTS": "hooks.example.com:443", "OUTBOX_WEBHOOK_SECRET_DIR": "/var/run/secrets/webhooks"}))
		if cfg != nil || err != nil {
			t.Errorf("enabled %q: %v %v", value, cfg, err)
		}
	}
	good := map[string]string{"OUTBOX_WEBHOOKS_ENABLED": "true",
		"OUTBOX_WEBHOOK_ALLOWED_HOSTS": " hooks.example.com:443, hooks2.example.com:8443 ", "OUTBOX_WEBHOOK_SECRET_DIR": "/var/run/secrets/webhooks"}
	cfg, err := loadWebhookConfig(whEnv(good))
	if err != nil || cfg == nil {
		t.Fatalf("valid configuration: %v", err)
	}
	if cfg.secretDir != "/var/run/secrets/webhooks" {
		t.Errorf("secret dir %q", cfg.secretDir)
	}
	for raw, want := range map[string]error{
		"https://hooks.example.com/x":       nil,
		"https://hooks2.example.com:8443/x": nil,
		"http://hooks.example.com:443/x":    netutil.ErrSchemeNotAllowed,
		"https://other.example.com/x":       netutil.ErrHostNotAllowed,
	} {
		if err := cfg.egress.Permit(raw); !errors.Is(err, want) && !(want == nil && err == nil) {
			t.Errorf("Permit(%s) = %v, want %v", raw, err, want)
		}
	}
	for name, change := range map[string]map[string]string{
		"no hosts":            {"OUTBOX_WEBHOOK_ALLOWED_HOSTS": " , "},
		"private host":        {"OUTBOX_WEBHOOK_ALLOWED_HOSTS": "10.0.0.1:443"},
		"no port":             {"OUTBOX_WEBHOOK_ALLOWED_HOSTS": "hooks.example.com"},
		"upper case":          {"OUTBOX_WEBHOOK_ALLOWED_HOSTS": "Hooks.example.com:443"},
		"no secret dir":       {"OUTBOX_WEBHOOK_SECRET_DIR": ""},
		"relative secret dir": {"OUTBOX_WEBHOOK_SECRET_DIR": "secrets"},
	} {
		env := map[string]string{}
		for k, v := range good {
			env[k] = v
		}
		for k, v := range change {
			env[k] = v
		}
		if cfg, err := loadWebhookConfig(whEnv(env)); err == nil || cfg != nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestTenantSecrets (F9): only the bound tenant's references resolve, through os.Root under the directory:
// a symbolic link inside it (a Kubernetes projected volume) is followed, one that leads outside is not,
// and a secret replaced in place is read fresh.
func TestTenantSecrets(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, value string) {
		t.Helper()
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	refA := "tenants/" + whTenantA + "/event-subscriptions/hooks-signing"
	refB := "tenants/" + whTenantB + "/event-subscriptions/hooks-signing"
	write(refA, "placeholder-key-a\n")
	write(refB, "placeholder-key-b")
	write("tenants/"+whTenantA+"/event-subscriptions/empty", " \n")
	write("database-url", "placeholder-dsn")
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "stolen"), []byte("placeholder-outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "stolen"), filepath.Join(dir, "tenants", whTenantA, "event-subscriptions", "linked")); err != nil {
		t.Fatal(err)
	}
	s := tenantSecrets{dir: dir, tenant: whTenantA}
	got, err := s.Get(context.Background(), refA)
	if err != nil || string(got) != "placeholder-key-a" {
		t.Fatalf("own secret: %q %v", got, err)
	}
	for _, name := range []string{refB, "database-url", "tenants/" + whTenantA + "/event-subscriptions/missing",
		"tenants/" + whTenantA + "/event-subscriptions/empty", "tenants/" + whTenantA + "/event-subscriptions/linked",
		"tenants/" + whTenantA + "/event-subscriptions/../../" + whTenantB + "/event-subscriptions/hooks-signing", ""} {
		if b, err := s.Get(context.Background(), name); err == nil || b != nil {
			t.Errorf("%q resolved", name)
		}
	}
	if _, err := (tenantSecrets{dir: filepath.Join(dir, "absent"), tenant: whTenantA}).Get(context.Background(), refA); err == nil {
		t.Error("a missing directory resolved")
	}
	write(refA, "placeholder-key-a-rotated")
	if got, err := s.Get(context.Background(), refA); err != nil || string(got) != "placeholder-key-a-rotated" {
		t.Errorf("a secret replaced in place: %q %v", got, err)
	}
	// A projected volume: tenants -> ..data/tenants, ..data -> ..2026_12_02 (relative links inside the root).
	projected := t.TempDir()
	item := filepath.Join(projected, "..2026_12_02", filepath.FromSlash(refA))
	if err := os.MkdirAll(filepath.Dir(item), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(item, []byte("placeholder-key-projected"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..2026_12_02", filepath.Join(projected, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..data", "tenants"), filepath.Join(projected, "tenants")); err != nil {
		t.Fatal(err)
	}
	if got, err := (tenantSecrets{dir: projected, tenant: whTenantA}).Get(context.Background(), refA); err != nil || string(got) != "placeholder-key-projected" {
		t.Errorf("a projected volume: %q %v", got, err)
	}
}

type whDNS struct {
	answers map[string][]netip.Addr
	calls   int
}

func (d *whDNS) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	d.calls++
	if network != "ip" {
		return nil, errors.New("unexpected network")
	}
	if a, ok := d.answers[host]; ok {
		return a, nil
	}
	return nil, errors.New("no such host")
}

func whEgress(t *testing.T) *netutil.AllowList {
	t.Helper()
	egress, err := netutil.New(netutil.Config{AllowedHosts: []string{"hooks.example.com:443"}})
	if err != nil {
		t.Fatal(err)
	}
	return egress
}

func whPost(t *testing.T, client *http.Client, raw string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, raw, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err == nil {
		defer resp.Body.Close()
	}
	return resp, err
}

// TestWebhookClientRefusesBeforeDial (F6): an unlisted host:port, and a listed name that resolves to any
// private, loopback, link-local or metadata address, are refused with eventsub.ErrAddressRefused and
// never dialed.
func TestWebhookClientRefusesBeforeDial(t *testing.T) {
	dials := 0
	dial := func(context.Context, string, string) (net.Conn, error) { dials++; return nil, errors.New("dialed") }
	for _, address := range []string{"127.0.0.1", "10.42.0.9", "172.16.0.1", "192.168.1.5", "169.254.169.254", "100.64.0.1", "fc00::1", "fe80::1", "::ffff:127.0.0.1"} {
		dns := &whDNS{answers: map[string][]netip.Addr{whHost: {netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr(address)}}}
		_, err := whPost(t, newWebhookClient(whEgress(t), dns, dial, nil), "https://hooks.example.com/ent")
		if !errors.Is(err, eventsub.ErrAddressRefused) || dns.calls != 1 {
			t.Errorf("%s: %v (DNS %d)", address, err, dns.calls)
		}
	}
	dns := &whDNS{answers: map[string][]netip.Addr{"other.example.com": {netip.MustParseAddr("8.8.8.8")}}}
	for _, raw := range []string{"https://other.example.com/ent", "https://hooks.example.com:8443/ent"} {
		if _, err := whPost(t, newWebhookClient(whEgress(t), dns, dial, nil), raw); !errors.Is(err, eventsub.ErrAddressRefused) {
			t.Errorf("%s: %v", raw, err)
		}
	}
	if dns.calls != 0 || dials != 0 {
		t.Fatalf("refused targets reached DNS %d or a dial %d", dns.calls, dials)
	}
	if _, err := whPost(t, newWebhookClient(whEgress(t), &whDNS{}, dial, nil), "https://hooks.example.com/ent"); err == nil ||
		errors.Is(err, eventsub.ErrAddressRefused) || dials != 0 {
		t.Errorf("a DNS failure: %v (dials %d)", err, dials)
	}
}

// whTLSServer is an https receiver for hooks.example.com on the loopback listener, with its trust root.
func whTLSServer(t *testing.T, handler http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: whHost}, DNSNames: []string{whHost},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return server, roots
}

// TestWebhookClientDialsCheckedAddress (F6): a public answer is dialed (as the checked address only),
// TLS is verified against the original name, every connection resolves again (a rebinding to a private
// address is refused), and a redirect is returned, not followed.
func TestWebhookClientDialsCheckedAddress(t *testing.T) {
	requests, followed := 0, 0
	server, roots := whTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/followed" {
			followed++
			return
		}
		requests++
		if r.Host != whHost || r.TLS == nil || r.TLS.ServerName != whHost {
			t.Error("request lost the original host name")
		}
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "/followed", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	dns := &whDNS{answers: map[string][]netip.Addr{whHost: {netip.MustParseAddr("8.8.8.8")}}}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "8.8.8.8:443" {
			t.Errorf("dialed %q", address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	client := newWebhookClient(whEgress(t), dns, dial, roots)
	resp, err := whPost(t, client, "https://hooks.example.com/ent")
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("public target: %v", err)
	}
	resp, err = whPost(t, client, "https://hooks.example.com/moved")
	if err != nil || resp.StatusCode != http.StatusFound || followed != 0 {
		t.Fatalf("redirect: %v followed=%d", err, followed)
	}
	dns.answers[whHost] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	if _, err := whPost(t, client, "https://hooks.example.com/ent"); !errors.Is(err, eventsub.ErrAddressRefused) {
		t.Fatalf("rebound target: %v", err)
	}
	if requests != 2 || dns.calls != 3 {
		t.Fatalf("requests=%d DNS=%d", requests, dns.calls)
	}
}

// TestWebhookDelivererWiring (F12): the publisher's Deliverer carries the configured allow-list, a secret
// provider bound to the publisher's tenant, and the egress-checked client: a listed name that resolves to
// a loopback address is refused before any dial, and redirects are returned.
func TestWebhookDelivererWiring(t *testing.T) {
	cfg := &webhookConfig{egress: whEgress(t), secretDir: "/var/run/secrets/webhooks"}
	dns := &whDNS{answers: map[string][]netip.Addr{whHost: {netip.MustParseAddr("127.0.0.1")}}}
	var dials atomic.Int32
	dial := func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("dialed")
	}
	d := webhookDeliverer(cfg, nil, whTenantA, dns, dial)
	if d.Client == nil || d.Client.CheckRedirect == nil {
		t.Fatal("the Deliverer's client is not the webhook client") // checked first: another client would dial out
	}
	if d.Egress != cfg.egress {
		t.Error("allow-list not wired")
	}
	s, ok := d.Secrets.(tenantSecrets)
	if !ok || s.tenant != whTenantA || s.dir != cfg.secretDir {
		t.Errorf("secrets %#v", d.Secrets)
	}
	if d.Sinks.Tokens == nil || d.Sinks.EntraAuthority != "" || d.Sinks.GoogleOAuth2URL != "" {
		t.Errorf("sink options %+v: want a token cache and the public clouds' token endpoints", d.Sinks) //
	}
	if _, err := whPost(t, d.Client, "https://hooks.example.com/ent"); !errors.Is(err, eventsub.ErrAddressRefused) || dials.Load() != 0 || dns.calls != 1 {
		t.Errorf("a name resolving to loopback: %v (dials %d, DNS %d)", err, dials.Load(), dns.calls)
	}
}

// TestRunWebhooksLogsFixedLine (F18): a failed cycle logs the one fixed line and never the error;
// the loop ends when its context does.
func TestRunWebhooksLogsFixedLine(t *testing.T) {
	var buf bytes.Buffer
	flags, out := log.Flags(), log.Writer()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(out)
		log.SetFlags(flags)
	}()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runWebhooks(ctx, eventsub.Deliverer{}, 10*time.Millisecond) // no tenant: every cycle fails
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runWebhooks did not return within 1 s of cancel")
	}
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) == 0 || lines[0] == "" {
		t.Fatal("no line logged for a failed cycle")
	}
	for _, line := range lines {
		if line != "webhook delivery cycle failed" {
			t.Fatalf("logged %q", line)
		}
	}
}

// TestRunStreamsLogsFixedLine (P1): a failed audit stream cycle logs one fixed line, never the error, and
// the loop ends within a second of its context.
func TestRunStreamsLogsFixedLine(t *testing.T) {
	var buf bytes.Buffer
	flags, out := log.Flags(), log.Writer()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(out)
		log.SetFlags(flags)
	}()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runStreams(ctx, eventsub.Deliverer{}, 10*time.Millisecond) // no tenant: every cycle fails
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runStreams did not return within 1 s of cancel")
	}
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) == 0 || lines[0] == "" {
		t.Fatal("no line logged for a failed cycle")
	}
	for _, line := range lines {
		if line != "audit stream cycle failed" {
			t.Fatalf("logged %q", line)
		}
	}
}
