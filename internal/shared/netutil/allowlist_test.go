package netutil

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

type deniedCase struct {
	Name            string `json:"name"`
	URL             string `json:"url"`
	WantDevelopment string `json:"want_development"`
	WantProduction  string `json:"want_production"`
}

type permittedCase struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Development bool   `json:"development"`
	Production  bool   `json:"production"`
}

type allowFixture struct {
	SchemaVersion int             `json:"schema_version"`
	AllowedHosts  []string        `json:"allowed_hosts"`
	Denied        []deniedCase    `json:"denied"`
	Permitted     []permittedCase `json:"permitted"`
}

var errorClasses = map[string]error{
	"unparseable":        ErrUnparseable,
	"scheme_not_allowed": ErrSchemeNotAllowed,
	"address_blocked":    ErrAddressBlocked,
	"host_not_allowed":   ErrHostNotAllowed,
}

func loadFixture(t *testing.T) allowFixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/link-local-denied.json")
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var fx struct {
		allowFixture
		TaskID      string `json:"task_id"`
		Description string `json:"description"`
	}
	if err := dec.Decode(&fx); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	if fx.SchemaVersion != 1 || len(fx.AllowedHosts) == 0 || len(fx.Denied) == 0 || len(fx.Permitted) == 0 {
		t.Fatalf("fixture is incomplete: %+v", fx.allowFixture)
	}
	seen := map[string]bool{}
	for _, c := range fx.Denied {
		if c.Name == "" || seen[c.Name] {
			t.Fatalf("fixture case name %q empty or duplicated", c.Name)
		}
		seen[c.Name] = true
		if errorClasses[c.WantDevelopment] == nil || errorClasses[c.WantProduction] == nil {
			t.Fatalf("fixture case %s names an unknown error class", c.Name)
		}
	}
	return fx.allowFixture
}

func mustNew(t *testing.T, hosts []string, allowHTTP bool) *AllowList {
	t.Helper()
	al, err := New(Config{AllowedHosts: hosts, AllowHTTP: allowHTTP})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return al
}

func assertClass(t *testing.T, mode, name, raw string, got error, want string) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s %s: Permit(%q) = nil, want %s (SSRF guard failed open)", mode, name, raw, want)
	}
	if !errors.Is(got, errorClasses[want]) {
		t.Fatalf("%s %s: Permit(%q) = %v, want %s", mode, name, raw, got, want)
	}
	for class, sentinel := range errorClasses {
		if class != want && errors.Is(got, sentinel) {
			t.Fatalf("%s %s: error %v also matches %s", mode, name, got, class)
		}
	}
}

// TestLinkLocalDenied is the DoD test: every fixture URL, including every
// link-local / metadata form, is denied with the exact error class in both the
// production (https-only) and the non-production (http permitted) config.
func TestLinkLocalDenied(t *testing.T) {
	fx := loadFixture(t)
	production := mustNew(t, fx.AllowedHosts, false)
	development := mustNew(t, fx.AllowedHosts, true)
	for _, c := range fx.Denied {
		assertClass(t, "production", c.Name, c.URL, production.Permit(c.URL), c.WantProduction)
		assertClass(t, "development", c.Name, c.URL, development.Permit(c.URL), c.WantDevelopment)
	}
	for _, c := range fx.Permitted {
		if err := production.Permit(c.URL); (err == nil) != c.Production {
			t.Fatalf("production %s: Permit(%q) = %v, want permitted=%v", c.Name, c.URL, err, c.Production)
		} else if err != nil && !errors.Is(err, ErrSchemeNotAllowed) {
			t.Fatalf("production %s: Permit(%q) = %v, want scheme_not_allowed", c.Name, c.URL, err)
		}
		if err := development.Permit(c.URL); (err == nil) != c.Development {
			t.Fatalf("development %s: Permit(%q) = %v, want permitted=%v", c.Name, c.URL, err, c.Development)
		}
	}
}

// TestLinkLocalFixtureCoversSpec guards the fixture itself: removing a
// spec-mandated URL or relaxing its expected class fails the unit suite.
func TestLinkLocalFixtureCoversSpec(t *testing.T) {
	fx := loadFixture(t)
	want := map[string][2]string{
		"http://127.0.0.1/":                 {"address_blocked", "scheme_not_allowed"},
		"http://localhost/":                 {"address_blocked", "scheme_not_allowed"},
		"http://[::1]/":                     {"address_blocked", "scheme_not_allowed"},
		"http://169.254.169.254/":           {"address_blocked", "scheme_not_allowed"},
		"http://10.0.0.0/8":                 {"address_blocked", "scheme_not_allowed"},
		"http://192.168.0.0/16":             {"address_blocked", "scheme_not_allowed"},
		"file:///etc/passwd":                {"scheme_not_allowed", "scheme_not_allowed"},
		"http://hooks.example.com/callback": {"host_not_allowed", "scheme_not_allowed"},
		"https://169.254.169.254/latest/meta-data/iam/security-credentials/": {"address_blocked", "address_blocked"},
		"https://[::ffff:169.254.169.254]/":                                  {"address_blocked", "address_blocked"},
		"https://[fe80::1]/":                                                 {"address_blocked", "address_blocked"},
		"https://2852039166/":                                                {"unparseable", "unparseable"},
		"https://0251.0376.0251.0376/":                                       {"unparseable", "unparseable"},
	}
	got := map[string][2]string{}
	for _, c := range fx.Denied {
		got[c.URL] = [2]string{c.WantDevelopment, c.WantProduction}
	}
	for raw, classes := range want {
		if got[raw] != classes {
			t.Fatalf("fixture %q = %v, want %v", raw, got[raw], classes)
		}
	}
}

func TestFileSchemeDenied(t *testing.T) {
	fx := loadFixture(t)
	for _, allowHTTP := range []bool{false, true} {
		al := mustNew(t, fx.AllowedHosts, allowHTTP)
		for _, raw := range []string{
			"file:///etc/passwd",
			"file://localhost/etc/passwd",
			"file://hooks.example.com/etc/passwd",
			"FILE:///etc/passwd",
			"File:///c:/windows/win.ini",
			"file:etc/passwd",
			"file:/etc/passwd",
		} {
			err := al.Permit(raw)
			if err == nil || !errors.Is(err, ErrSchemeNotAllowed) {
				t.Fatalf("allowHTTP=%v Permit(%q) = %v, want scheme_not_allowed", allowHTTP, raw, err)
			}
		}
	}
}

func TestPermitErrorsDoNotEchoURL(t *testing.T) {
	al := mustNew(t, []string{"hooks.example.com:443"}, false)
	for _, raw := range []string{
		"https://user:s3cr3t-token@hooks.example.com/",
		"https://169.254.169.254/latest/meta-data/iam/security-credentials/role-name",
		"https://evil.example.net/?token=s3cr3t-token",
	} {
		err := al.Permit(raw)
		if err == nil {
			t.Fatalf("Permit(%q) = nil", raw)
		}
		for _, leak := range []string{"s3cr3t", "169.254", "evil.example.net", "role-name"} {
			if strings.Contains(err.Error(), leak) {
				t.Fatalf("error %q echoes %q", err, leak)
			}
		}
	}
}

func TestZeroValueAllowListDeniesAll(t *testing.T) {
	var nilList *AllowList
	var zero AllowList
	empty := mustNew(t, nil, true)
	for name, al := range map[string]*AllowList{"nil": nilList, "zero": &zero, "empty": empty} {
		for _, raw := range []string{"https://hooks.example.com/", "https://8.8.8.8/", "http://hooks.example.com/"} {
			if err := al.Permit(raw); err == nil {
				t.Fatalf("%s allow-list permitted %q", name, raw)
			}
		}
		if err := al.Permit("https://hooks.example.com/"); !errors.Is(err, ErrHostNotAllowed) {
			t.Fatalf("%s allow-list Permit = %v, want host_not_allowed", name, err)
		}
	}
}

func TestNewRejectsUnsafeAllowlistEntries(t *testing.T) {
	for _, entry := range []string{
		"",
		"hooks.example.com",
		"hooks.example.com:",
		"hooks.example.com:0",
		"hooks.example.com:0443",
		"hooks.example.com:65536",
		"Hooks.example.com:443",
		"https://hooks.example.com:443",
		"*.example.com:443",
		"hooks_example.com:443",
		"hooks.example.com.:443",
		"localhost:443",
		"api.localhost:443",
		"metadata.google.internal:443",
		"metadata:80",
		"127.0.0.1:443",
		"169.254.169.254:80",
		"10.0.0.1:443",
		"192.168.1.1:443",
		"[::1]:443",
		"[fe80::1]:443",
		"[::ffff:169.254.169.254]:443",
		"[fe80::1%en0]:443",
		"[::ffff:0:a9fe:a9fe]:443",
		"[::1:0:0:1]:443",
		"[4000::1]:443",
		"[fe00::1]:443",
		"[3fff::1]:443",
		"[2001:db8::1]:443",
		"[::ffff:100.64.0.1]:443",
		"[::ffff:198.18.0.1]:443",
		"2852039166:443",
		"0xa9fea9fe:443",
		"127.1:443",
		"::1:443",
	} {
		if _, err := New(Config{AllowedHosts: []string{"hooks.example.com:443", entry}}); err == nil {
			t.Fatalf("New accepted unsafe allow-list entry %q", entry)
		}
	}
	if _, err := New(Config{AllowedHosts: []string{"hooks.example.com:443", "[2606:4700:4700::1111]:443", "8.8.8.8:443", "[::ffff:1.1.1.1]:443"}}); err != nil {
		t.Fatalf("New rejected safe entries: %v", err)
	}
}

func TestPublicIPLiteralPermittedOnlyWhenAllowlisted(t *testing.T) {
	al := mustNew(t, []string{"8.8.8.8:443", "[2606:4700:4700::1111]:443"}, false)
	for _, raw := range []string{"https://8.8.8.8/dns-query", "https://[2606:4700:4700::1111]/dns-query"} {
		if err := al.Permit(raw); err != nil {
			t.Fatalf("Permit(%q) = %v", raw, err)
		}
	}
	if err := al.Permit("https://8.8.4.4/"); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("Permit(8.8.4.4) = %v, want host_not_allowed", err)
	}
}

// TestDialControlDeniesBlockedResolvedAddresses covers DNS rebinding: a name
// that passes Permit may still resolve to a blocked address, so the dial-time
// hook re-checks every resolved address and fails closed before connect.
func TestDialControlDeniesBlockedResolvedAddresses(t *testing.T) {
	al := mustNew(t, []string{"hooks.example.com:443"}, false)
	for _, address := range []string{
		"169.254.169.254:80",
		"169.254.169.254:443",
		"[fe80::1]:443",
		"[::ffff:169.254.169.254]:443",
		"[64:ff9b::a9fe:a9fe]:443",
		"127.0.0.1:443",
		"[::1]:443",
		"10.0.0.1:443",
		"172.16.0.1:443",
		"192.168.0.1:443",
		"100.100.100.200:80",
		"0.0.0.0:443",
		"[::]:443",
		"224.0.0.1:443",
		"[::ffff:0:a9fe:a9fe]:443",
		"[::1:0:0:1]:443",
		"[4000::1]:443",
		"[fe00::1]:443",
		"[3fff::1]:443",
		"[2001:db8::1]:443",
		"[::ffff:100.64.0.1]:443",
		"[::ffff:198.18.0.1]:443",
		"[::ffff:169.254.0.1]:443",
	} {
		if err := al.DialControl("tcp", address, nil); !errors.Is(err, ErrAddressBlocked) {
			t.Fatalf("DialControl(%q) = %v, want address_blocked", address, err)
		}
	}
	for _, address := range []string{"", "hooks.example.com:443", "169.254.169.254", "[fe80::1%en0]:443", "2852039166:443", "1.2.3.4:0x1bb"} {
		if err := al.DialControl("tcp", address, nil); !errors.Is(err, ErrUnparseable) {
			t.Fatalf("DialControl(%q) = %v, want unparseable", address, err)
		}
	}
	for _, network := range []string{"udp", "unix", "ip4:icmp", ""} {
		if err := al.DialControl(network, "8.8.8.8:443", nil); !errors.Is(err, ErrUnparseable) {
			t.Fatalf("DialControl(%s) = %v, want unparseable", network, err)
		}
	}
	// A mapped public address is classified as its IPv4 form (Unmap is
	// load-bearing: without it this would be denied as non-2000::/3 IPv6).
	for _, address := range []string{"8.8.8.8:443", "[2606:4700:4700::1111]:443", "[::ffff:8.8.8.8]:443"} {
		if err := al.DialControl("tcp", address, nil); err != nil {
			t.Fatalf("DialControl(%q) = %v", address, err)
		}
	}
	var nilList *AllowList
	if err := nilList.DialControl("tcp", "169.254.169.254:80", nil); !errors.Is(err, ErrAddressBlocked) {
		t.Fatalf("nil DialControl = %v", err)
	}
}

// TestDialControlBlocksBeforeConnect proves the hook runs after resolution and
// before any byte reaches the target: a resolver answer of loopback (the
// rebinding outcome) never produces a connection.
func TestDialControlBlocksBeforeConnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tcp := ln.(*net.TCPListener)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	al := mustNew(t, []string{"hooks.example.com:443"}, false)
	dialer := &net.Dialer{Timeout: 2 * time.Second, Control: al.DialControl}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, target := range []string{net.JoinHostPort("127.0.0.1", port), net.JoinHostPort("localhost", port)} {
		conn, err := dialer.DialContext(ctx, "tcp", target)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("dial %s succeeded through the allow-list", target)
		}
		if !errors.Is(err, ErrAddressBlocked) {
			t.Fatalf("dial %s = %v, want address_blocked", target, err)
		}
	}
	// No connection was queued by the denied dials: a non-blocking accept times out.
	if err := tcp.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := tcp.Accept(); err == nil {
		_ = conn.Close()
		t.Fatal("a denied dial reached the listener")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("accept after denied dials = %v, want timeout", err)
	}
	// Control: the same listener is reachable without the hook, so the denial
	// above is attributable to DialControl.
	plain := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := plain.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatalf("control dial: %v", err)
	}
	defer conn.Close()
	if err := tcp.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	accepted, err := tcp.Accept()
	if err != nil {
		t.Fatalf("control accept: %v", err)
	}
	_ = accepted.Close()
}
