package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/pingalert/agent-guard/internal/shared/svidauth"
	"github.com/pingalert/agent-guard/internal/shared/wim"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

// S3: the optional model classifier of the policy input's instruction source.
//
//	TOOLGW_INJECTION_MODEL        the control API that serves the classifier model:
//	                              https://<host>[:port] (its service listener; the classify route
//	                              /v1/governance/injection/classify is appended), http:// only with
//	                              TOOLGW_ENVIRONMENT local or ci and TOOLGW_INJECTION_CREDENTIAL
//	                              local-mock. Unset: heuristic only, and every record says method
//	                              heuristic. It is deployment-wide; its effect is per tenant (below).
//	TOOLGW_INJECTION_CREDENTIAL   spiffe (default): mutual TLS 1.3 with this process's own
//	                              X.509-SVID from TOOLGW_SPIFFE_ENDPOINT_SOCKET, to a server whose
//	                              SVID is exactly TOOLGW_INJECTION_SERVER_ID; the tenant of each call
//	                              is sent in X-Ent-Service-Tenant. local-mock (TOOLGW_ENVIRONMENT
//	                              local only, the only mode where control-api honours the mock
//	                              identity): the control API's local mock identity.
//	TOOLGW_INJECTION_SERVER_ID    the control API's exact SPIFFE ID (spiffe only).
//	TOOLGW_INJECTION_CLASSIFY_TIMEOUT
//	                              the deadline of one kind of one call (: tool_output;
//	                              retrieval for web and file), a Go duration up to 30s (default 10s);
//	                              TOOLGW_GUARDRAIL_STAGES may give a tenant's kind its own (guardrail.go).
//
// The model itself is control-api's CONTROL_API_INJECTION_MODEL: the provider keys, the tenant's
// model budget and the completion audit stay there (cmd/control-api/injection_classify.go), and
// control-api admits this process's SPIFFE ID only when its service allowlist gives it the role
// injection-classifier with a group naming the classify route.
//
// At start the route is probed (toolgw.ClassifierClient.Probe) for up to injectionProbeWait,
// long enough for the Workload API to deliver the SVID; a route that is still unreachable then
// stops tool-gw with an error naming TOOLGW_INJECTION_MODEL. The probe carries no tenant, so it
// proves the handshake and that the route is served, not this process's role, the tenant's pack,
// control-api's model or a budget. After start, the untrusted segments of each call are sent in
// one request per kind (tool_output; retrieval for web and file), each under its kind's deadline.
// A kind whose classification fails (deadline, route, budget, answer, an unusable answer for a
// segment) denies the call where the kind's fail mode is closed, the default (403, stage guardrail,
// TOOLGW_GUARDRAIL_FAIL_MODE and TOOLGW_GUARDRAIL_STAGES, guardrail.go); with open it is scored by
// the heuristic alone and says so (method heuristic, signal model_unavailable). A tenant without
// the exec.modelgw pack is never denied for it: its call is scored by the heuristic alone (signal
// model_pack_off).
const (
	envInjectionModel      = "TOOLGW_INJECTION_MODEL"
	envInjectionCredential = "TOOLGW_INJECTION_CREDENTIAL"
	envInjectionServerID   = "TOOLGW_INJECTION_SERVER_ID"
	envInjectionTimeout    = "TOOLGW_INJECTION_CLASSIFY_TIMEOUT"

	injectionCredentialSPIFFE    = "spiffe"
	injectionCredentialLocalMock = "local-mock"

	// injectionTenantHeader is the tenant a service call is for (control-api serviceTenantHeader).
	injectionTenantHeader = "X-Ent-Service-Tenant"
	// injectionMockPrincipal and injectionMockRole are the local mock identity's fixed service
	// principal (no human carries it) and its read-only role.
	injectionMockPrincipal = "00000000-0000-7000-8000-00000000c3a3"
	injectionMockRole      = "auditor"

	injectionProbeEvery = 500 * time.Millisecond
	injectionTimeout    = 30 * time.Second
)

// injectionProbeWait is how long the start-up probe waits for the route (a variable for tests).
var injectionProbeWait = 30 * time.Second

// injectionModelConfig is the validated classifier configuration; URL "" is off.
type injectionModelConfig struct {
	URL        string
	Credential string
	ServerID   spiffeid.ID
	Socket     string
	// Timeout is the classification deadline of one call (toolgw.Options.InjectionTimeout).
	Timeout time.Duration
}

// loadInjectionModelConfig validates the classifier variables (no network).
func loadInjectionModelConfig(getenv func(string) string) (injectionModelConfig, error) {
	base, credential, server, timeout := getenv(envInjectionModel), getenv(envInjectionCredential), getenv(envInjectionServerID), getenv(envInjectionTimeout)
	if base == "" {
		if credential != "" || server != "" || timeout != "" {
			return injectionModelConfig{}, fmt.Errorf("tool-gw: %s, %s and %s require %s", envInjectionCredential, envInjectionServerID, envInjectionTimeout, envInjectionModel)
		}
		return injectionModelConfig{}, nil
	}
	development := plainHTTPEnvironment(getenv(envEnvironment))
	target, err := toolgw.InjectionClassifyURL(base, development)
	if err != nil {
		return injectionModelConfig{}, fmt.Errorf("tool-gw: %s must be https://<control-api>[:port] (http:// only with %s local or ci)", envInjectionModel, envEnvironment)
	}
	cfg := injectionModelConfig{URL: target, Credential: credential, Timeout: toolgw.DefaultInjectionTimeout}
	if timeout != "" {
		if cfg.Timeout, err = time.ParseDuration(timeout); err != nil || cfg.Timeout <= 0 || cfg.Timeout > toolgw.MaxInjectionTimeout {
			return injectionModelConfig{}, fmt.Errorf("tool-gw: %s must be a duration above 0 and at most %s", envInjectionTimeout, toolgw.MaxInjectionTimeout)
		}
	}
	if cfg.Credential == "" {
		cfg.Credential = injectionCredentialSPIFFE
	}
	switch cfg.Credential {
	case injectionCredentialSPIFFE:
		if strings.HasPrefix(target, "http://") {
			return injectionModelConfig{}, fmt.Errorf("tool-gw: %s=spiffe needs an https %s (over http no identity is sent)", envInjectionCredential, envInjectionModel)
		}
		if cfg.Socket = getenv(envEndpointSocket); !strings.HasPrefix(cfg.Socket, "unix:///") {
			return injectionModelConfig{}, fmt.Errorf("tool-gw: %s with %s=spiffe needs %s (unix:///absolute/path)", envInjectionModel, envInjectionCredential, envEndpointSocket)
		}
		id, err := spiffeid.FromString(server)
		if err != nil || id.String() != server || id.Path() == "" {
			return injectionModelConfig{}, fmt.Errorf("tool-gw: %s must be the control API's exact SPIFFE ID with %s=spiffe", envInjectionServerID, envInjectionCredential)
		}
		cfg.ServerID = id
	case injectionCredentialLocalMock:
		if getenv(envEnvironment) != wim.EnvLocal {
			return injectionModelConfig{}, fmt.Errorf("tool-gw: %s=local-mock is refused unless %s is local (control-api honours the mock identity in local mode only)", envInjectionCredential, envEnvironment)
		}
		if server != "" {
			return injectionModelConfig{}, fmt.Errorf("tool-gw: %s is only for %s=spiffe", envInjectionServerID, envInjectionCredential)
		}
	default:
		return injectionModelConfig{}, fmt.Errorf("tool-gw: %s must be spiffe or local-mock", envInjectionCredential)
	}
	return cfg, nil
}

// loadInjectionModel builds the configured classifier and probes it, with its classification
// deadline: nil when none is configured, an error when the configuration is invalid or the
// route stays unreachable.
func loadInjectionModel(getenv func(string) string) (guardrail.Guardrail, time.Duration, error) {
	cfg, err := loadInjectionModelConfig(getenv)
	if err != nil || cfg.URL == "" {
		return nil, 0, err
	}
	var client *toolgw.ClassifierClient
	switch cfg.Credential {
	case injectionCredentialSPIFFE:
		src := &svidauth.LazySource{}
		watchInjectionSVID(cfg.Socket, src)
		client = &toolgw.ClassifierClient{URL: cfg.URL, Client: injectionMTLSClient(src, cfg.ServerID), Header: serviceTenantHeader}
	default:
		client = &toolgw.ClassifierClient{URL: cfg.URL, Client: injectionHTTPClient(nil), Header: localMockHeader}
	}
	model, err := probeInjectionModel(*client, injectionProbeWait)
	return model, cfg.Timeout, err
}

// probeInjectionModel probes c until it answers or wait has passed.
func probeInjectionModel(c toolgw.ClassifierClient, wait time.Duration) (guardrail.Guardrail, error) {
	deadline := time.Now().Add(wait)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := c.Probe(ctx)
		cancel()
		if err == nil {
			return c, nil
		}
		if !time.Now().Before(deadline) {
			return nil, fmt.Errorf("tool-gw: %s is set but the classify route at %s is unreachable; unset it to score instruction segments with the heuristic detector only", envInjectionModel, c.URL)
		}
		time.Sleep(injectionProbeEvery)
	}
}

// injectionHTTPClient never follows a redirect and never uses an environment proxy.
func injectionHTTPClient(tlsConfig *tls.Config) *http.Client {
	return &http.Client{Timeout: injectionTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: tlsConfig, Proxy: nil, TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 90 * time.Second, MaxIdleConnsPerHost: 4}}
}

// injectionMTLSClient presents this process's SVID and accepts only a server whose SVID is
// exactly server, over TLS 1.3.
func injectionMTLSClient(src *svidauth.LazySource, server spiffeid.ID) *http.Client {
	cfg := tlsconfig.MTLSClientConfig(src, src, tlsconfig.AuthorizeID(server))
	cfg.MinVersion = tls.VersionTLS13
	return injectionHTTPClient(cfg)
}

// watchInjectionSVID fills src from the Workload API in the background for the life of the
// process; until it answers every handshake fails (the start-up probe waits for it).
func watchInjectionSVID(socket string, src *svidauth.LazySource) {
	go func() {
		x, err := workloadapi.NewX509Source(context.Background(), workloadapi.WithClientOptions(workloadapi.WithAddr(socket)))
		if err != nil {
			return
		}
		src.Set(x, x)
	}()
}

// serviceTenantHeader names the call's tenant under mutual TLS (none for the probe).
func serviceTenantHeader(tenantID string) http.Header {
	if tenantID == "" {
		return http.Header{}
	}
	return http.Header{injectionTenantHeader: {tenantID}}
}

// localMockHeader is the control API's local mock identity for the call's tenant (none for the
// probe).
func localMockHeader(tenantID string) http.Header {
	if tenantID == "" {
		return http.Header{}
	}
	return http.Header{"X-Ent-Local-Tenant": {tenantID}, "X-Ent-Local-Principal": {injectionMockPrincipal}, "X-Ent-Local-Role": {injectionMockRole}}
}
