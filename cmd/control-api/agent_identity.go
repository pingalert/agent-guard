package main

// Agent identity for the local demo. An agent whose tool call the Tool Gateway
// held for human approval files that approval itself, authenticated with its local SVID:
//
//	Authorization: Bearer <JWT-SVID>
//	sub spiffe://<trust domain>/tenant/<tenant>/agent/<agent>      aud control-api
//	iss <CONTROL_API_SPIFFE_JWT_ISSUER>      exp - iat <= 900 s      alg ES256
//
// signed by the local issuer's key (cmd/local-svid --audience control-api mints it). The
// verifier is internal/shared/wim's, the one the Tool Gateway uses, so every claims rule is
// the same; only the audience differs, and a tool-gw token is refused here.
//
//	CONTROL_API_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE   one PKIX "PUBLIC KEY" PEM block, ECDSA P-256
//	CONTROL_API_SPIFFE_TRUST_DOMAIN                   the only accepted trust domain
//	CONTROL_API_SPIFFE_JWT_ISSUER                     the required iss (not the FakeIssuer URI)
//
// Local only. The key file is a boot error unless CONTROL_API_ENVIRONMENT is set to exactly
// "local" (the unset default does not count: the bearer path needs it explicit and the key
// would otherwise be silently ignored), without the trust domain or the issuer, together
// with CONTROL_API_SERVICE_ALLOWLIST_FILE, CONTROL_API_SPIFFE_SOCKET or
// CONTROL_API_SERVICE_ADDR (the SPIRE service identity: one process never holds two workload
// verifiers on one header), or when the file is not such a key. The trust domain without the
// key file is a boot error too. Three layers refuse it outside local: loadAgentIdentityConfig
// (boot configuration), newAgentVerifier (the loader, on the validated config) and wim
// (LocalIssuerBundles and NewVerifier refuse to build there, and VerifyJWT refuses the local
// issuer's key there).
//
// What the principal is. The token's tenant and agent id become an AGENT principal. It holds
// no RBAC role (agentRole is a name rbac does not know) and is authorized by an explicit
// allowlist of route templates, agentRoutes, checked by agentGuard before anything else runs:
//
//	POST /v1/approvals                 the approval of its own refused call
//	GET  /v1/approvals/{id}            an approval it filed
//	GET  /v1/approvals/{id}/result     the output of its resumed call
//	POST /v1/agents/{id}/runs          the start of the agent's own attached run (path agent =
//	POST /v1/agents/{id}/runs/{run}/end  token agent; attached forced), and its end
//	POST /v1/chat/completions          OpenAI-compatible chat completions in the agent's own run,
//	                                   the run its run token names (chat_completions.go)
//
// Every other route behind authentication, in every plane and whatever its pack state, is
// 403 for an agent; the hitl module then binds the approval routes to the requester (another
// agent's approval and another tenant's are 404), and the agent module binds the run routes
// to the token's agent (another agent's run is 404; agent/selfrun.go). The bearer is the request's only identity: one
// that arrives with a session cookie, a local mock header or the service tenant header is
// 401, so an agent token is never combined with another credential. No token is logged.
//
// A refused agent bearer (malformed, foreign, expired, combined with another identity, or any
// bearer while both verifiers are set) is 401, counted in
// control_api_service_plaintext_refused_total{credential="agent"} (the counter of a service
// bearer refused outside local/ci, which is credential="service") and logged as one WARN line
// "control-api.bearer_refused" with credential=agent and nothing else: no token, no claim, no
// header and no route. Only this path logs: it exists in local only, while the service
// refusal is reachable by any unauthenticated request of a hosted listener.

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/wim"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const (
	envAgentIssuerKeyFile = "CONTROL_API_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE"
	envAgentTrustDomain   = "CONTROL_API_SPIFFE_TRUST_DOMAIN"
	envAgentIssuer        = "CONTROL_API_SPIFFE_JWT_ISSUER"

	// agentAudience is the only audience an agent token may carry here (serviceAudience: the
	// same name SPIRE service SVIDs use; the two verifiers never coexist).
	agentAudience = serviceAudience
	// agentRole is written into module actors for an agent principal. It is deliberately
	// not an RBAC role: rbac.Allowed answers false for it on every capability, so a module
	// that an agent somehow reached would still refuse it.
	agentRole = "agent"
)

// agentRoutes is the whole authorization of an agent principal: exact route templates of
// the human listener, method included.
var agentRoutes = map[string]bool{
	"POST /v1/approvals":            true,
	"GET /v1/approvals/{id}":        true,
	"GET /v1/approvals/{id}/result": true,
	// the start and end of the agent's own attached run; the agent module binds
	// the path agent to the token's agent and forces attached (selfrun.go).
	"POST /v1/agents/{id}/runs":           true,
	"POST /v1/agents/{id}/runs/{run}/end": true,
	// OpenAI-compatible chat completions in the agent's own run: the agent is this bearer's
	// and the run its verified run token's (chat_completions.go, internal/exec/modelgw/openai).
	"POST /v1/chat/completions": true,
}

// agentIdentityConfig is the validated local agent identity configuration (zero: off).
type agentIdentityConfig struct {
	key         *ecdsa.PublicKey
	trustDomain spiffeid.TrustDomain
	issuer      string
}

// loadAgentIdentityConfig validates the three variables against the rest of the boot
// configuration. The environment check comes first and reads the variable itself.
func loadAgentIdentityConfig(c *config, getenv func(string) string) error {
	keyFile, rawTD := getenv(envAgentIssuerKeyFile), getenv(envAgentTrustDomain)
	if keyFile == "" {
		if rawTD != "" {
			return fmt.Errorf("%s is set but %s is not", envAgentTrustDomain, envAgentIssuerKeyFile)
		}
		return nil
	}
	if environment := getenv("CONTROL_API_ENVIRONMENT"); !wim.LocalIssuerAllowed(environment) {
		return fmt.Errorf("%s is local-only: it is refused unless CONTROL_API_ENVIRONMENT is set to local (it is %q)", envAgentIssuerKeyFile, environment)
	}
	for _, other := range []string{"CONTROL_API_SERVICE_ALLOWLIST_FILE", "CONTROL_API_SPIFFE_SOCKET", "CONTROL_API_SERVICE_ADDR"} {
		if getenv(other) != "" {
			return fmt.Errorf("%s and %s are mutually exclusive", envAgentIssuerKeyFile, other)
		}
	}
	if rawTD == "" {
		return fmt.Errorf("%s is required with %s", envAgentTrustDomain, envAgentIssuerKeyFile)
	}
	td, err := spiffeid.TrustDomainFromString(rawTD)
	if err != nil || td.IsZero() || td.Name() != rawTD {
		return fmt.Errorf("%s is not a valid SPIFFE trust domain", envAgentTrustDomain)
	}
	issuer := getenv(envAgentIssuer)
	if issuer == "" {
		return fmt.Errorf("%s is required with %s", envAgentIssuer, envAgentIssuerKeyFile)
	}
	if issuer == wim.FakeIssuerURI {
		return fmt.Errorf("%s must not be the FakeIssuer URI with %s", envAgentIssuer, envAgentIssuerKeyFile)
	}
	raw, err := readBounded(keyFile)
	if err != nil {
		return fmt.Errorf("%s unreadable", envAgentIssuerKeyFile)
	}
	key, err := wim.ParseLocalIssuerPublicKeyPEM(raw)
	if err != nil {
		return fmt.Errorf("%s must hold one PEM PUBLIC KEY block with an ECDSA P-256 key", envAgentIssuerKeyFile)
	}
	c.agents = agentIdentityConfig{key: key, trustDomain: td, issuer: issuer}
	return nil
}

// agentVerifier verifies agent JWT-SVIDs of the local issuer.
type agentVerifier struct {
	verifier *wim.Verifier
}

// errAgentIdentityNotLocal is the loader's refusal of a configuration loadConfig would not
// have produced.
var errAgentIdentityNotLocal = errors.New("control-api: the local issuer agent identity is local-only")

// newAgentVerifier builds the verifier from the validated configuration (nil, nil: off). It
// repeats the local-only and exclusivity rules on the config it is given, and wim applies
// its own when the bundles and the verifier are built.
func newAgentVerifier(cfg config) (*agentVerifier, error) {
	if cfg.agents.key == nil {
		return nil, nil
	}
	if !wim.LocalIssuerAllowed(cfg.environment) || !cfg.plaintextBearer {
		return nil, fmt.Errorf("%w (environment %q)", errAgentIdentityNotLocal, cfg.environment)
	}
	if cfg.services != nil || cfg.spiffeSocket != "" || cfg.serviceAddr != "" {
		return nil, errors.New("control-api: the local issuer agent identity and the SPIRE service identity are mutually exclusive")
	}
	bundles, err := wim.LocalIssuerBundles(cfg.environment, cfg.agents.trustDomain, cfg.agents.key)
	if err != nil {
		return nil, fmt.Errorf("control-api: local issuer: %w", err)
	}
	verifier, err := wim.NewVerifier(wim.Policy{Environment: cfg.environment, TrustDomain: cfg.agents.trustDomain, Audience: agentAudience,
		Issuer: cfg.agents.issuer, MaxLifetime: wim.MaxTokenLifetime, ClockSkew: wim.DefaultClockSkew}, bundles)
	if err != nil {
		return nil, fmt.Errorf("control-api: agent identity verifier: %w", err)
	}
	return &agentVerifier{verifier: verifier}, nil
}

// otherIdentityHeaders are the headers of the listener's other identities.
var otherIdentityHeaders = []string{localTenantHeader, localPrincipalHeader, localRoleHeader, serviceTenantHeader}

// identify returns the agent principal of a request whose only credential is one valid
// agent bearer.
func (a *agentVerifier) identify(r *http.Request) (verified, bool) {
	if a == nil || a.verifier == nil {
		return verified{}, false
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
		return verified{}, false
	}
	token := strings.TrimPrefix(values[0], "Bearer ")
	if token == "" || strings.ContainsAny(token, " \t") {
		return verified{}, false
	}
	// Never combined with a session or a mock or service identity.
	if _, err := r.Cookie(sessionCookie); err == nil {
		return verified{}, false
	}
	for _, name := range otherIdentityHeaders {
		if len(r.Header.Values(name)) != 0 {
			return verified{}, false
		}
	}
	id, err := a.verifier.VerifyJWT(token)
	if err != nil || id.Kind != wim.KindJWT || !uuidV7.MatchString(id.Workload.TenantID) || !uuidV7.MatchString(id.Workload.AgentID) {
		return verified{}, false
	}
	return verified{TenantID: id.Workload.TenantID, PrincipalID: id.Workload.AgentID, Role: agentRole,
		PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, Agent: true, AgentVersionID: id.Workload.AgentVersionID}, true
}

// Values of the credential label of control_api_service_plaintext_refused_total, and the
// log line of a refused agent bearer.
const (
	bearerRefusedService  = "service"
	bearerRefusedAgent    = "agent"
	agentBearerRefusedLog = "control-api.bearer_refused"
)

// agentFound is found for the agent path: a bearer the agent verifier did not accept is
// counted and logged (agentRefused).
func (a authenticator) agentFound(v verified, ok bool) (verified, error) {
	if !ok {
		return verified{}, a.agentRefused()
	}
	return v, nil
}

// agentRefused records one refused agent bearer and returns the 401 reason. The counter and
// the log line carry the fixed credential name only, never anything of the request.
func (a authenticator) agentRefused() error {
	if a.plaintextRefused != nil {
		a.plaintextRefused.WithLabelValues(bearerRefusedAgent).Inc()
	}
	slog.Default().Warn(agentBearerRefusedLog, "credential", bearerRefusedAgent)
	return errNoIdentity
}

// isAgent reports whether v is an agent principal, by either mark (they are always set
// together; a value carrying one alone is still treated as an agent).
func (v verified) isAgent() bool {
	return v.Agent || v.PrincipalType == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT
}

// agentGuard is the first link after authenticate: an agent principal goes on only to a
// route template of agentRoutes, with that template's own method; anything else is 403
// before the bridge, the pack gate or any module runs. Other principals pass untouched.
func agentGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v, _ := verifiedFrom(r.Context()); v.isAgent() {
			if !agentRoutes[r.Pattern] || !strings.HasPrefix(r.Pattern, r.Method+" ") {
				writeError(w, r, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "forbidden")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
