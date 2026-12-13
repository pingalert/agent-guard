package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"
)

type dnsResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

type sinkDialer func(context.Context, string, string) (net.Conn, error)

var nonPublicIPv4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func publicSinkIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return false
	}
	if ip.Is4() {
		for _, blocked := range nonPublicIPv4 {
			if blocked.Contains(ip) {
				return false
			}
		}
		return true
	}
	// Reject documentation, transition/tunnel and non-global IPv6 addresses.
	return netip.MustParsePrefix("2000::/3").Contains(ip) &&
		!netip.MustParsePrefix("2001::/23").Contains(ip) &&
		!netip.MustParsePrefix("2001:db8::/32").Contains(ip) &&
		!netip.MustParsePrefix("2002::/16").Contains(ip)
}

// Each new socket resolves again; the checked IP is the only address ever dialed.
// HTTP keeps its original hostname for Host and TLS verification, not the dial IP.
func newSinkClient(allowedHost string, resolver dnsResolver, dial sinkDialer, roots *x509.CertPool) *http.Client {
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil || host != allowedHost || port == "" {
			return nil, errors.New("sink endpoint denied")
		}
		addresses, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(addresses) == 0 {
			return nil, errors.New("sink DNS unavailable")
		}
		for _, address := range addresses {
			if !publicSinkIP(address) {
				return nil, errors.New("sink address denied")
			}
		}
		return dial(ctx, network, net.JoinHostPort(addresses[0].Unmap().String(), port))
	}
	return &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: transport}
}
