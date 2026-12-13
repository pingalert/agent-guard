package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/ratelimit"
	"github.com/pingalert/agent-guard/internal/shared/svidauth"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// the hosted run relay (internal/exec/toolgw/runrelay.go). A hosted agent starts and
// ends its own attached run through this gateway, which calls control-api's service listener with
// its own X.509-SVID under the reserved allowlist group agent-run-relay.
//
//	TOOLGW_RUN_RELAY             control-api's service listener, https://<host>[:port] (unset: no
//	                             relay routes). Hosted only: it needs AGP_TOOLS_ENABLED=true,
//	                             AGP_IDENTITY_ENABLED=true, TOOLGW_TLS=spiffe (so never local or ci,
//	                             where the agent starts its run with its own control-api token,
//	                            ), TOOLGW_SPIFFE_ENDPOINT_SOCKET and TOOLGW_VALKEY_ADDR (the
//	                             starts limiter's counter).
//	TOOLGW_RUN_RELAY_SERVER_ID   control-api's exact SPIFFE ID (required with TOOLGW_RUN_RELAY).
//	TOOLGW_RUN_RELAY_PER_MINUTE  run starts per tenant and agent per minute, 1..600 (default 30);
//	                             run ends are allowed twice that, on their own count.
//	TOOLGW_RUN_RELAY_TIMEOUT     the relay's one deadline over its counter and the upstream call, a Go
//	                             duration above 0 and at most 10s (default 5s).
const (
	envRunRelay          = "TOOLGW_RUN_RELAY"
	envRunRelayServerID  = "TOOLGW_RUN_RELAY_SERVER_ID"
	envRunRelayPerMinute = "TOOLGW_RUN_RELAY_PER_MINUTE"
	envRunRelayTimeout   = "TOOLGW_RUN_RELAY_TIMEOUT"
)

// runRelayConfig is the validated relay configuration; URL "" is off.
type runRelayConfig struct {
	URL       string
	ServerID  spiffeid.ID
	Socket    string
	PerMinute int
	Timeout   time.Duration
}

// runRelayOptions are the relay's test seams; production uses the zero value.
type runRelayOptions struct {
	// Client replaces the mutual-TLS client to control-api.
	Client *http.Client
	// Counter replaces the Valkey starts counter.
	Counter ratelimit.Counter
}

// loadRunRelayConfig validates the relay variables (no network).
func loadRunRelayConfig(getenv func(string) string) (runRelayConfig, error) {
	base, server, perMinute, timeout := getenv(envRunRelay), getenv(envRunRelayServerID), getenv(envRunRelayPerMinute), getenv(envRunRelayTimeout)
	if base == "" {
		if server != "" || perMinute != "" || timeout != "" {
			return runRelayConfig{}, fmt.Errorf("tool-gw: %s, %s and %s require %s", envRunRelayServerID, envRunRelayPerMinute, envRunRelayTimeout, envRunRelay)
		}
		return runRelayConfig{}, nil
	}
	if getenv("AGP_TOOLS_ENABLED") != "true" || getenv(envIdentityEnabled) != "true" {
		return runRelayConfig{}, fmt.Errorf("tool-gw: %s requires AGP_TOOLS_ENABLED=true and %s=true", envRunRelay, envIdentityEnabled)
	}
	if getenv(envTLS) != tlsModeSPIFFE {
		return runRelayConfig{}, fmt.Errorf("tool-gw: %s is hosted only: it requires %s=%s (locally the agent starts its run with its own control-api token)", envRunRelay, envTLS, tlsModeSPIFFE)
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.TrimSuffix(u.Path, "/") != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return runRelayConfig{}, fmt.Errorf("tool-gw: %s must be https://<control-api>[:port]", envRunRelay)
	}
	cfg := runRelayConfig{URL: "https://" + u.Host, PerMinute: toolgw.DefaultRunRelayPerMinute, Timeout: toolgw.DefaultRunRelayTimeout}
	id, err := spiffeid.FromString(server)
	if err != nil || id.String() != server || id.Path() == "" {
		return runRelayConfig{}, fmt.Errorf("tool-gw: %s must be the control API's exact SPIFFE ID", envRunRelayServerID)
	}
	cfg.ServerID = id
	if cfg.Socket = getenv(envEndpointSocket); !strings.HasPrefix(cfg.Socket, "unix:///") {
		return runRelayConfig{}, fmt.Errorf("tool-gw: %s needs %s (unix:///absolute/path)", envRunRelay, envEndpointSocket)
	}
	if getenv(envValkeyAddr) == "" {
		return runRelayConfig{}, fmt.Errorf("tool-gw: %s needs %s: run starts are counted per tenant and agent there", envRunRelay, envValkeyAddr)
	}
	if perMinute != "" {
		n, err := strconv.Atoi(perMinute)
		if err != nil || n < 1 || n > toolgw.MaxRunRelayPerMinute || strconv.Itoa(n) != perMinute {
			return runRelayConfig{}, fmt.Errorf("tool-gw: %s must be a whole number from 1 to %d", envRunRelayPerMinute, toolgw.MaxRunRelayPerMinute)
		}
		cfg.PerMinute = n
	}
	if timeout != "" {
		if cfg.Timeout, err = time.ParseDuration(timeout); err != nil || cfg.Timeout <= 0 || cfg.Timeout > toolgw.MaxRunRelayTimeout {
			return runRelayConfig{}, fmt.Errorf("tool-gw: %s must be a duration above 0 and at most %s", envRunRelayTimeout, toolgw.MaxRunRelayTimeout)
		}
	}
	return cfg, nil
}

// mountRunRelay mounts the relay's two routes on mux when TOOLGW_RUN_RELAY is set: the client presents
// this process's own X.509-SVID and accepts only control-api's; starts are counted on the limiter's Valkey.
func mountRunRelay(mux *http.ServeMux, cfg runRelayConfig, gates gateConfig, identity *workloadIdentity, metrics prometheus.Registerer, opts runRelayOptions) error {
	if cfg.URL == "" {
		return nil
	}
	if identity == nil || identity.Auth == nil {
		return errors.New("tool-gw: TOOLGW_RUN_RELAY requires the workload identity")
	}
	client := opts.Client
	if client == nil {
		src := &svidauth.LazySource{}
		watchInjectionSVID(cfg.Socket, src) // this process's own SVID from the Workload API, as the classifier's
		client = injectionMTLSClient(src, cfg.ServerID)
	}
	counter := opts.Counter
	if counter == nil {
		shared, err := sharedValkey(gates.Valkey, gates.ValkeyAddr, gates.ValkeyPassword)
		if err != nil {
			return fmt.Errorf("tool-gw: %s: %w", envRunRelay, err)
		}
		valkeyCounter, err := ratelimit.NewValkeyCounterWithClient(shared)
		if err != nil {
			return fmt.Errorf("tool-gw: %s: %w", envRunRelay, err)
		}
		counter = valkeyCounter
	}
	start, end, err := toolgw.NewRunRelay(identity.Auth, toolgw.RunRelayOptions{Upstream: cfg.URL, Client: client, Counter: counter,
		PerMinute: cfg.PerMinute, Timeout: cfg.Timeout, Registerer: metrics})
	if err != nil {
		return fmt.Errorf("tool-gw: %w", err)
	}
	mux.Handle(toolgw.RunRelayStartPattern, start)
	mux.Handle(toolgw.RunRelayEndPattern, end)
	return nil
}
