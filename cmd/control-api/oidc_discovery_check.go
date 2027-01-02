package main

// --mode=check-oidc-discovery: the platform chart's pre-install/pre-upgrade hook
// Job (templates/oidc-discovery-check.yaml) runs the control-api image in this mode. It reads only
// CONTROL_API_OIDC_ISSUER, fetches <issuer>/.well-known/openid-configuration through oidc.CheckDiscovery (the sign-in
// path's own discovery rules) within discoveryCheckTimeout, prints exactly one line and exits 0 (valid) or 1. The line
// is fixed text per outcome: it never carries the issuer URL, the response body or a transport error.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/idp/oidc"
)

const (
	modeCheckOIDCDiscovery = "check-oidc-discovery"
	// discoveryCheckTimeout bounds the whole fetch, redirects and body included.
	discoveryCheckTimeout = 10 * time.Second
)

// The one line the check prints, per outcome.
const (
	discoveryCheckOK          = "oidc discovery check: ok: the issuer's discovery document is valid"
	discoveryCheckNoIssuer    = "oidc discovery check failed: CONTROL_API_OIDC_ISSUER is not set (idp.issuer)"
	discoveryCheckBadIssuer   = "oidc discovery check failed: CONTROL_API_OIDC_ISSUER is not an http(s) URL without credentials, query or fragment (idp.issuer)"
	discoveryCheckTimedOut    = "oidc discovery check failed: unreachable: no discovery document within 10s; check idp.issuer, DNS and egress from the cluster to the identity provider"
	discoveryCheckUnreachable = "oidc discovery check failed: unreachable: the discovery document could not be fetched (connection, TLS, or a redirect off the issuer's origin); check idp.issuer and egress to the identity provider"
	discoveryCheckMalformed   = "oidc discovery check failed: malformed: the answer is not an OpenID Connect discovery document (status 200, JSON, endpoints on the issuer's origin, at most 1 MiB)"
	discoveryCheckIssuer      = "oidc discovery check failed: issuer mismatch: the document's issuer is not idp.issuer (they must be equal, a trailing slash aside)"
	discoveryCheckFailed      = "oidc discovery check failed: the discovery document was refused"
)

// runOneShot runs a one-shot mode named by args and reports its exit code; ok is false for every other argument
// list, which main serves as before (the API server, or the hybrid worker).
func runOneShot(ctx context.Context, args []string, getenv func(string) string, out io.Writer) (code int, ok bool) {
	if processMode(args) != modeCheckOIDCDiscovery {
		return 0, false
	}
	return checkOIDCDiscovery(ctx, getenv, nil, discoveryCheckTimeout, out), true
}

// checkOIDCDiscovery is the check itself; client nil is http.DefaultClient (oidc.CheckDiscovery keeps redirects on the
// issuer's origin either way).
func checkOIDCDiscovery(ctx context.Context, getenv func(string) string, client *http.Client, timeout time.Duration, out io.Writer) int {
	issuer := getenv("CONTROL_API_OIDC_ISSUER")
	if issuer == "" {
		return discoveryCheckResult(out, discoveryCheckNoIssuer, 1)
	}
	if !discoveryIssuerValid(issuer) {
		return discoveryCheckResult(out, discoveryCheckBadIssuer, 1)
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	err := oidc.CheckDiscovery(cctx, client, issuer)
	switch {
	case err == nil:
		return discoveryCheckResult(out, discoveryCheckOK, 0)
	case errors.Is(err, oidc.ErrDiscoveryUnreachable) && errors.Is(cctx.Err(), context.DeadlineExceeded):
		return discoveryCheckResult(out, discoveryCheckTimedOut, 1)
	case errors.Is(err, oidc.ErrDiscoveryUnreachable):
		return discoveryCheckResult(out, discoveryCheckUnreachable, 1)
	case errors.Is(err, oidc.ErrDiscoveryMalformed):
		return discoveryCheckResult(out, discoveryCheckMalformed, 1)
	case errors.Is(err, oidc.ErrDiscoveryIssuer):
		return discoveryCheckResult(out, discoveryCheckIssuer, 1)
	default:
		return discoveryCheckResult(out, discoveryCheckFailed, 1)
	}
}

// discoveryIssuerValid accepts an absolute http or https URL with a host and no user info, query or fragment.
func discoveryIssuerValid(issuer string) bool {
	u, err := url.Parse(issuer)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && !strings.ContainsAny(issuer, " \t\r\n")
}

func discoveryCheckResult(out io.Writer, line string, code int) int {
	_, _ = fmt.Fprintln(out, line)
	return code
}
