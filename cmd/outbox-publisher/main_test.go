package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

type scriptedDNS struct {
	answers [][]netip.Addr
	calls   int
}

func (d *scriptedDNS) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	if network != "ip" || host != "sink.example.org" {
		panic("unexpected DNS lookup")
	}
	d.calls++
	if d.calls > len(d.answers) {
		panic("unexpected extra DNS lookup")
	}
	return d.answers[d.calls-1], nil
}

func TestSinkRejectsPrivateAndReboundDNSBeforeCredentials(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "10.42.0.9", "172.16.0.1", "192.168.1.5", "169.254.169.254", "100.64.0.1", "fc00::1", "fe80::1", "::ffff:127.0.0.1"} {
		t.Run(address, func(t *testing.T) {
			dns := &scriptedDNS{answers: [][]netip.Addr{{netip.MustParseAddr(address)}}}
			dials := 0
			client := newSinkClient("sink.example.org", dns, func(context.Context, string, string) (net.Conn, error) { dials++; return nil, nil }, nil)
			sink := httpSink{endpoint: "https://sink.example.org/events", token: []byte("fixture-token"), client: client}
			if err := sink.Publish(context.Background(), &platformv1.PlatformCloudEventV1{}); err == nil {
				t.Fatal("private DNS target accepted")
			}
			if dns.calls != 1 || dials != 0 {
				t.Fatalf("credentials could reach private target: DNS=%d dials=%d", dns.calls, dials)
			}
		})
	}
}

func TestSinkChecksDNSAtEveryDialAndVerifiesOriginalTLSHost(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sink.example.org"}, DNSNames: []string{"sink.example.org"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sink.example.org"}, DNSNames: []string{"sink.example.org"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	requests := 0
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Host != "sink.example.org" || r.Header.Get("Authorization") != "Bearer fixture-token" || r.TLS == nil || r.TLS.ServerName != "sink.example.org" {
			t.Error("request lost original hostname or credentials")
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{certDER}, PrivateKey: key}}}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	dns := &scriptedDNS{answers: [][]netip.Addr{{netip.MustParseAddr("8.8.8.8")}, {netip.MustParseAddr("127.0.0.1")}}}
	dials := 0
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		dials++
		if !strings.HasPrefix(address, "8.8.8.8:") {
			t.Fatalf("dial bypassed checked IP: %q", address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	client := newSinkClient("sink.example.org", dns, dial, roots)
	sink := httpSink{endpoint: "https://sink.example.org/events", token: []byte("fixture-token"), client: client}
	if err := sink.Publish(context.Background(), &platformv1.PlatformCloudEventV1{}); err != nil {
		t.Fatalf("public checked target failed TLS verification: %v", err)
	}
	if err := sink.Publish(context.Background(), &platformv1.PlatformCloudEventV1{}); err == nil {
		t.Fatal("rebound private target accepted")
	}
	if requests != 1 || dns.calls != 2 || dials != 1 {
		t.Fatalf("DNS rebinding sent credentials: requests=%d DNS=%d dials=%d", requests, dns.calls, dials)
	}
}
