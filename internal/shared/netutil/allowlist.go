// Package netutil holds shared outbound-network guards.
//
// AllowList is the SSRF egress allow-list for callback/webhook style URLs. It
// fails closed: anything it cannot parse or classify is denied. Permit checks
// the URL text (scheme, authority, literal address, host allow-list);
// DialControl re-checks every resolved address at connect time so a name that
// passes Permit cannot be rebound to a blocked address.
package netutil

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
)

var (
	// ErrUnparseable: the URL or address is malformed, ambiguous, or uses a form
	// the guard does not classify (numeric host shorthands, zones, userinfo,
	// fragments, percent-encoded authority, non-ASCII, control characters).
	ErrUnparseable = errors.New("netutil: url rejected: unparseable")
	// ErrSchemeNotAllowed: the scheme is not https (or http in a non-production config).
	ErrSchemeNotAllowed = errors.New("netutil: url rejected: scheme not allowed")
	// ErrAddressBlocked: the host is, or resolves to, a loopback, link-local,
	// private, metadata, multicast, or otherwise non-public address or name.
	ErrAddressBlocked = errors.New("netutil: url rejected: address blocked")
	// ErrHostNotAllowed: the host:port is not on the configured allow-list.
	ErrHostNotAllowed = errors.New("netutil: url rejected: host not allowed")
)

// Config configures an AllowList.
type Config struct {
	// AllowedHosts are exact lowercase "host:port" entries (IPv6 bracketed).
	// An empty list denies every URL.
	AllowedHosts []string
	// AllowHTTP additionally permits plain http. Non-production only; the zero
	// value (production) permits https alone.
	AllowHTTP bool
}

// AllowList is an immutable egress allow-list. The zero value and a nil
// pointer deny everything.
type AllowList struct {
	allowed   map[string]bool
	allowHTTP bool
}

// New validates cfg and returns an AllowList. Entries that are malformed,
// not lowercase, or name a blocked host/address are rejected.
func New(cfg Config) (*AllowList, error) {
	allowed := make(map[string]bool, len(cfg.AllowedHosts))
	for _, entry := range cfg.AllowedHosts {
		host, port, err := net.SplitHostPort(entry)
		if err != nil || entry != strings.ToLower(entry) || !validPort(port) {
			return nil, errors.New("netutil: allow-list entry must be a lowercase host:port")
		}
		if strings.HasPrefix(entry, "[") != strings.Contains(host, ":") {
			return nil, errors.New("netutil: allow-list entry must be a lowercase host:port")
		}
		canonical, err := classifyHost(host)
		if err != nil {
			return nil, errors.New("netutil: allow-list entry is not a permitted host")
		}
		allowed[net.JoinHostPort(canonical, port)] = true
	}
	return &AllowList{allowed: allowed, allowHTTP: cfg.AllowHTTP}, nil
}

// Permit returns nil only when raw is an absolute https (or, when configured,
// http) URL whose host is a public name or address on the allow-list. Errors
// wrap exactly one of the package sentinels and never echo the URL.
func (a *AllowList) Permit(raw string) error {
	if a == nil {
		return ErrHostNotAllowed
	}
	if raw == "" || !printableASCII(raw) || strings.Contains(raw, "\\") {
		return ErrUnparseable
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ErrUnparseable
	}
	defaultPort := ""
	switch {
	case u.Scheme == "https":
		defaultPort = "443"
	case u.Scheme == "http" && a.allowHTTP:
		defaultPort = "80"
	default:
		return ErrSchemeNotAllowed
	}
	authority, ok := rawAuthority(raw)
	if !ok || u.Opaque != "" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") ||
		authority == "" || strings.ContainsAny(authority, "%@") || u.Host != authority {
		return ErrUnparseable
	}
	host := u.Hostname()
	port := u.Port()
	if strings.HasSuffix(u.Host, ":") {
		return ErrUnparseable
	}
	if port == "" {
		port = defaultPort
	} else if !validPort(port) {
		return ErrUnparseable
	}
	if strings.HasPrefix(u.Host, "[") != strings.Contains(host, ":") {
		return ErrUnparseable
	}
	canonical, err := classifyHost(strings.ToLower(host))
	if err != nil {
		return err
	}
	if !a.allowed[net.JoinHostPort(canonical, port)] {
		return ErrHostNotAllowed
	}
	return nil
}

// DialControl is a net.Dialer.Control hook. It runs after name resolution and
// before connect, and denies any non-TCP network, unparseable address, or
// blocked address (DNS rebinding defence). It does not consult the host
// allow-list, which Permit enforces on the URL.
func (a *AllowList) DialControl(network, address string, _ syscall.RawConn) error {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return ErrUnparseable
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil || ap.Addr().Zone() != "" || ap.Port() == 0 {
		return ErrUnparseable
	}
	if blockedAddr(ap.Addr()) {
		return ErrAddressBlocked
	}
	if a == nil {
		return ErrAddressBlocked
	}
	return nil
}

// classifyHost returns the canonical form of a lowercase host (IP literal
// without brackets, or DNS name) or the reason it is denied.
func classifyHost(host string) (string, error) {
	if host == "" || strings.Contains(host, "%") {
		return "", ErrUnparseable
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return "", ErrUnparseable
		}
		if blockedAddr(addr) {
			return "", ErrAddressBlocked
		}
		// IPv4-mapped IPv6 canonicalizes to its IPv4 form so allow-list
		// matching sees one spelling per address.
		return addr.Unmap().String(), nil
	}
	if strings.Contains(host, ":") || !validHostname(host) {
		return "", ErrUnparseable
	}
	if blockedName(host) {
		return "", ErrAddressBlocked
	}
	return host, nil
}

// validHostname accepts strict LDH DNS names. A final label that is all
// digits or 0x-hex is rejected: resolvers may read such names as numeric IPv4
// shorthands (decimal, octal, hex, a.b / a.b.c forms) the guard never trusts.
func validHostname(host string) bool {
	if len(host) > 253 || strings.HasSuffix(host, ".") {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	if allDigits(last) || strings.HasPrefix(last, "0x") {
		return false
	}
	for _, label := range labels {
		if strings.HasPrefix(label, "0x") && allHex(label[2:]) {
			return false
		}
	}
	return true
}

var blockedNames = map[string]bool{
	"localhost":     true,
	"metadata":      true,
	"instance-data": true,
}

var blockedSuffixes = []string{".localhost", ".local", ".internal", ".home.arpa", ".localdomain"}

func blockedName(host string) bool {
	if blockedNames[host] {
		return true
	}
	for _, suffix := range blockedSuffixes {
		if strings.HasSuffix(host, suffix) || host == suffix[1:] {
			return true
		}
	}
	return false
}

var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{
		// IPv4 special-purpose (RFC 6890 and successors).
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		// IPv6: v4-compatible, NAT64, discard, IETF assignments (incl. Teredo),
		// documentation (2001:db8::/32, 3fff::/20), 6to4, ULA, link-local, site-local, multicast.
		"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32",
		"2002::/16", "3fff::/20", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

var globalUnicast6 = netip.MustParsePrefix("2000::/3")

// blockedAddr reports whether addr is anything other than a public unicast
// address. IPv4-mapped IPv6 is unmapped first; invalid input is blocked.
func blockedAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return true
	}
	// IPv6 is public only inside global unicast 2000::/3; everything else
	// (SIIT ::ffff:0:0/96, ::/8 reserved, 4000::/2, fe00::/9, ...) is denied.
	if addr.Is6() && !globalUnicast6.Contains(addr) {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// rawAuthority returns the authority text exactly as written (before any
// percent-decoding by net/url) for an absolute "scheme://" URL.
func rawAuthority(raw string) (string, bool) {
	i := strings.Index(raw, "://")
	if i <= 0 {
		return "", false
	}
	rest := raw[i+3:]
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	return rest, true
}

func validPort(port string) bool {
	if port == "" || len(port) > 5 || port[0] == '0' || !allDigits(port) {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func allHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
