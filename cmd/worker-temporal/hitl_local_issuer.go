package main

// The resume credential of the local demo. tool-gw admits agent SVIDs only and
// the worker has none, so a resumed call normally carries no agent credential (governance.go,
// hitlGatewayAuthorizer). In TEMPORAL_ENVIRONMENT=local the worker may be given the local
// issuer's private key; for each resumed call of an approval an agent filed it then mints a
// JWT-SVID for that agent and sends it as "Authorization: Bearer" next to the one-shot
// capability token header:
//
//	WORKER_HITL_LOCAL_ISSUER_KEY_FILE   the local issuer's private key file: one SEC1
//	                                    "EC PRIVATE KEY" or PKCS#8 "PRIVATE KEY" PEM block,
//	                                    ECDSA P-256 (the key cmd/local-svid signs with). There
//	                                    is no literal form of this setting.
//	WORKER_HITL_SPIFFE_TRUST_DOMAIN     the gateway's TOOLGW_SPIFFE_TRUST_DOMAIN
//	WORKER_HITL_SPIFFE_JWT_ISSUER       the gateway's TOOLGW_SPIFFE_JWT_ISSUER
//
// The token: sub spiffe://<trust domain>/tenant/<tenant>/agent/<agent>, aud tool-gw, the
// configured iss, lifetime 60 s, ES256 (hitl.LocalResumeAuthorizer over wim.NewLocalIssuer).
// The tenant and agent are the approval row's tenant and the stored envelope's principal,
// which the hitl service checks to be the row's recorded requester before every resume;
// nothing in a request, a workflow input or the environment can name another subject. A
// token is minted only when the stored envelope's principal type is AGENT and that principal
// is the recorded requester; any other approval is resumed without a bearer, as before. The
// type is the stored envelope's: the approval row keeps the requester's id, not its type.
// What makes it the requester's own type is control-api's create rule, which accepts an
// AGENT-typed envelope only from a caller authenticated as that agent, so an approval a
// person filed is never AGENT-typed.
//
// Local only, in three layers: the key file (or either companion) outside
// TEMPORAL_ENVIRONMENT=local is a start error, checked before any other governance setting
// (hitlLocalIssuerPrecheck); the gateway client is built with the credential only when the
// validated environment is local (hitlResumeGateway); and wim.NewLocalIssuer does not exist
// anywhere else. Without the key file, in local and everywhere else, the resumed call is
// exactly what it was before. Neither the key nor a token is logged or put in an error.

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"

	hitlwf "github.com/pingalert/agent-guard/internal/exec/temporal/hitl"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/shared/wim"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const (
	envHITLLocalIssuerFile   = "WORKER_HITL_LOCAL_ISSUER_KEY_FILE"
	envHITLLocalTrustDomain  = "WORKER_HITL_SPIFFE_TRUST_DOMAIN"
	envHITLLocalIssuerClaim  = "WORKER_HITL_SPIFFE_JWT_ISSUER"
	localIssuerEnvironment   = "local"
	hitlLocalIssuerEnabledAt = "worker.hitl_local_issuer_enabled"
)

// hitlLocalIssuerVariables are the three settings of the local resume credential.
var hitlLocalIssuerVariables = []string{envHITLLocalIssuerFile, envHITLLocalTrustDomain, envHITLLocalIssuerClaim}

// hitlLocalIssuerConfig is the validated configuration (zero: no local resume credential).
// The key is read again when the gateway client is built; only its path is kept.
type hitlLocalIssuerConfig struct {
	keyFile     string
	trustDomain spiffeid.TrustDomain
	issuer      string
}

func (c hitlLocalIssuerConfig) enabled() bool { return c.keyFile != "" }

// hitlLocalIssuerPrecheck refuses the three settings wherever they cannot take effect: any
// of them outside TEMPORAL_ENVIRONMENT=local, any of them without the HITL workflow, and a
// companion without the key file. It runs before every other governance check.
func hitlLocalIssuerPrecheck(c config, p pluginConfig) error {
	set := ""
	for _, name := range hitlLocalIssuerVariables {
		if os.Getenv(name) != "" {
			set = name
			break
		}
	}
	if set == "" {
		return nil
	}
	if !wim.LocalIssuerAllowed(c.environment) {
		return fmt.Errorf("%s is local-only: it is refused unless TEMPORAL_ENVIRONMENT=local (it is %q)", set, c.environment)
	}
	if !p.hitl {
		return fmt.Errorf("%s is set but %s is not requested in TEMPORAL_WORKFLOWS", set, hitlwf.WorkflowName)
	}
	if os.Getenv(envHITLLocalIssuerFile) == "" {
		return fmt.Errorf("%s is set but %s is not", set, envHITLLocalIssuerFile)
	}
	return nil
}

// loadHITLLocalIssuer validates the settings once the HITL workflow is requested (after
// hitlLocalIssuerPrecheck). The key file must parse now; its bytes are not kept.
func loadHITLLocalIssuer(c config) (hitlLocalIssuerConfig, error) {
	var out hitlLocalIssuerConfig
	path := os.Getenv(envHITLLocalIssuerFile)
	if path == "" {
		return out, nil
	}
	if !wim.LocalIssuerAllowed(c.environment) {
		return out, fmt.Errorf("%s is local-only: it is refused unless TEMPORAL_ENVIRONMENT=local (it is %q)", envHITLLocalIssuerFile, c.environment)
	}
	rawTD := os.Getenv(envHITLLocalTrustDomain)
	if rawTD == "" {
		return out, fmt.Errorf("%s is required with %s", envHITLLocalTrustDomain, envHITLLocalIssuerFile)
	}
	td, err := spiffeid.TrustDomainFromString(rawTD)
	if err != nil || td.IsZero() || td.Name() != rawTD {
		return out, fmt.Errorf("%s is not a valid SPIFFE trust domain", envHITLLocalTrustDomain)
	}
	issuer := os.Getenv(envHITLLocalIssuerClaim)
	if issuer == "" {
		return out, fmt.Errorf("%s is required with %s", envHITLLocalIssuerClaim, envHITLLocalIssuerFile)
	}
	if issuer == wim.FakeIssuerURI {
		return out, fmt.Errorf("%s must not be the FakeIssuer URI", envHITLLocalIssuerClaim)
	}
	if _, err = hitlLocalIssuerKey(); err != nil {
		return out, err
	}
	return hitlLocalIssuerConfig{keyFile: path, trustDomain: td, issuer: issuer}, nil
}

// hitlLocalIssuerKey reads and parses the key file. A mode open to group or others is
// reported with one WARN line naming the setting (compose mounts secret files that way) and
// the key is used all the same. Errors name the variable only.
func hitlLocalIssuerKey() (*ecdsa.PrivateKey, error) {
	raw, err := readGovernanceFile(envHITLLocalIssuerFile)
	if err != nil {
		return nil, err
	}
	key, err := wim.ParseLocalIssuerPrivateKeyPEM(raw)
	if err != nil {
		return nil, fmt.Errorf("%s must hold one SEC1 or PKCS#8 PEM block with an ECDSA P-256 private key", envHITLLocalIssuerFile)
	}
	if info, statErr := os.Stat(os.Getenv(envHITLLocalIssuerFile)); statErr == nil && info.Mode().Perm()&0o077 != 0 {
		slog.Default().Warn("worker.hitl_local_issuer_key_mode", "setting", envHITLLocalIssuerFile, "mode", fmt.Sprintf("%04o", info.Mode().Perm()))
	}
	return key, nil
}

// noRedirect stops the resume client at the first response: a credentialed call is
// never re-sent to wherever a redirect points.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// hitlResumeGateway is the Tool Gateway client of the resume activity. Without the local
// issuer configuration it is the client the worker always had: hitlGatewayAuthorizer alone.
// With it (accepted only in local, and checked again here) the resumed call of an approval an
// agent filed is authorized with a credential minted for that agent, every other resumed call
// is sent without a bearer, and redirects are not followed.
func hitlResumeGateway(c config, g governanceConfig) (*hitl.HTTPGateway, error) {
	client := &http.Client{Timeout: toolGatewayTimeout, Transport: &http.Transport{Proxy: nil}}
	gw, err := hitl.NewHTTPGateway(g.toolGatewayURL, client, hitlGatewayAuthorizer(c.environment))
	if err != nil {
		return nil, errors.New("WORKER_HITL_TOOLGW_URL rejected")
	}
	if !g.localIssuer.enabled() {
		return gw, nil
	}
	if c.environment != localIssuerEnvironment {
		return nil, fmt.Errorf("%s is local-only: it is refused unless TEMPORAL_ENVIRONMENT=local (it is %q)", envHITLLocalIssuerFile, c.environment)
	}
	key, err := hitlLocalIssuerKey()
	if err != nil {
		return nil, err
	}
	authorize, err := hitl.LocalResumeAuthorizer(c.environment, g.localIssuer.trustDomain, g.localIssuer.issuer, key, nil)
	if err != nil {
		return nil, fmt.Errorf("%s: the local resume credential was rejected", envHITLLocalIssuerFile)
	}
	client.CheckRedirect = noRedirect
	slog.Default().Warn(hitlLocalIssuerEnabledAt, "environment", c.environment)
	return gw.WithSubjectAuthorizer(authorize), nil
}
