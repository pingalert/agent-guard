package toolgw

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/ratelimit"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/prometheus/client_golang/prometheus"
)

// The hosted run relay (the user's answer, option (c)). A hosted agent has no
// credential for control-api ((iii)), so it starts and ends its own attached run here, with the
// SVID it already presents to the Tool Gateway:
//
//	POST /v1/tool-gateway/runs      {"agent_version_id","purpose","environment"}  -> control-api's 201 run
//	POST /v1/tool-gateway/runs/end  {"run_id","state"}                           -> control-api's 200 run
//
// The caller is the verified SVID only (X.509 or JWT, the invoke route's authenticator; any other
// credential kind is 403). The relay sends control-api's service listener exactly one request,
// POST /v1/agents/{agent}/runs or /v1/agents/{agent}/runs/{run}/end, over this process's own
// X.509-SVID, naming the verified tenant and agent in X-Ent-Service-Tenant and X-Ent-Service-Agent.
// The agent in the path and both headers come from the SVID and never from the request: no
// header of the request is forwarded except its Idempotency-Key, and the body is rebuilt from a
// closed shape (attached is always true). Starts and ends are limited per tenant and agent (a
// fixed window of one minute, ratelimit.Counter), ends on their own key at twice the starts'
// ceiling, since each end costs control-api an audit row; a counter that cannot be read
// refuses the call (503). The counter and the upstream call share one deadline, the relay's own
// and the caller's: neither outlives the hook that asked. control-api's answer is passed on only
// when it is the expected 201 or 200 run (a start's: attached, of the verified tenant and the asked
// version; an end's: the named run of the verified agent), or a 4xx ErrorV1 other than 401 and 403;
// anything else is 503 (control-api unreachable or failing, with a fixed reason in the log) or 502
// (an answer the relay cannot pass on, a refusal of the relay itself included).

// The relay's routes (agp.tools, agp.identity and TOOLGW_RUN_RELAY; mounted by cmd/tool-gw).
const (
	RunRelayStartPattern = "POST /v1/tool-gateway/runs"
	RunRelayEndPattern   = "POST /v1/tool-gateway/runs/end"
)

// The relay hop's identity headers (control-api serviceTenantHeader and serviceAgentHeader).
const (
	RunRelayTenantHeader = "X-Ent-Service-Tenant"
	RunRelayAgentHeader  = "X-Ent-Service-Agent"
)

// The relay's bounds.
const (
	DefaultRunRelayPerMinute = 30
	MaxRunRelayPerMinute     = 600
	DefaultRunRelayTimeout   = 5 * time.Second
	MaxRunRelayTimeout       = 10 * time.Second

	maxRelayBody   = 4 << 10
	maxRelayAnswer = 1 << 20
	maxRelayText   = 256
	relayWindow    = time.Minute
)

// The results of toolgw_run_relay_total{route,result}.
const (
	relayRelayed          = "relayed"
	relayUnauthenticated  = "unauthenticated"
	relayForbidden        = "forbidden"
	relayInvalid          = "invalid"
	relayLimited          = "limited"
	relayLimiterDown      = "limiter_unavailable"
	relayUpstreamDown     = "upstream_unavailable"
	relayUpstreamRefused  = "upstream_refused"
	relayUpstreamRejected = "upstream_rejected" // a 4xx ErrorV1 of control-api, passed on
	relayCanceled         = "canceled"          // the caller gave up: kept out of upstream_unavailable
)

var relayResults = []string{relayRelayed, relayUnauthenticated, relayForbidden, relayInvalid, relayLimited, relayLimiterDown,
	relayUpstreamDown, relayUpstreamRefused, relayUpstreamRejected, relayCanceled}

// The fixed reasons of the WARN line toolgw.run_relay_upstream_unavailable; no URL or error
// text is ever logged. canceled and timeout win over the others.
const (
	relayReasonCanceled  = "canceled"   // the caller gave up
	relayReasonTimeout   = "timeout"    // TOOLGW_RUN_RELAY_TIMEOUT passed
	relayReasonTLS       = "tls"        // the handshake failed: a wrong TOOLGW_RUN_RELAY_SERVER_ID, or no handshake allowlist entry
	relayReasonConnect   = "connect"    // no connection: DNS, refused, reset
	relayReasonStatus5xx = "status_5xx" // control-api answered 5xx (its audit write's 503 included)
	relayReasonRead      = "read"       // the answer could not be read to its end
)

// relayEndStates are the states an agent may end its run in (control-api runEndEvents).
var relayEndStates = map[string]bool{"succeeded": true, "failed": true, "cancelled": true}

// RunRelayOptions configure NewRunRelay.
type RunRelayOptions struct {
	// Upstream is control-api's service listener, https://host[:port] with no path.
	Upstream string
	// Client presents this process's X.509-SVID and accepts only control-api's (cmd/tool-gw); it
	// must not follow redirects.
	Client *http.Client
	// Counter counts starts and ends per tenant and agent (the gateway limiter's Valkey).
	Counter ratelimit.Counter
	// PerMinute is the starts allowed per tenant and agent per minute (0: DefaultRunRelayPerMinute);
	// ends are allowed twice that.
	PerMinute int
	// Timeout is the deadline of the counter and the upstream call together (0: DefaultRunRelayTimeout).
	Timeout time.Duration
	// Logger receives fixed reasons only; nil is slog.Default.
	Logger *slog.Logger
	// Registerer receives toolgw_run_relay_total.
	Registerer prometheus.Registerer
}

type runRelay struct {
	auth      *WorkloadAuthenticator
	upstream  string
	client    *http.Client
	counter   ratelimit.Counter
	perMinute int64
	timeout   time.Duration
	logger    *slog.Logger
	total     *prometheus.CounterVec
}

// NewRunRelay returns the handlers of RunRelayStartPattern and RunRelayEndPattern.
func NewRunRelay(auth *WorkloadAuthenticator, o RunRelayOptions) (start, end http.Handler, err error) {
	if auth == nil || auth.verifier == nil {
		return nil, nil, errors.New("toolgw: run relay: workload authenticator required")
	}
	u, err := url.Parse(o.Upstream)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, nil, errors.New("toolgw: run relay: upstream must be https://host[:port]")
	}
	if o.Client == nil || o.Counter == nil || o.Registerer == nil {
		return nil, nil, errors.New("toolgw: run relay: client, counter and registerer required")
	}
	if o.PerMinute == 0 {
		o.PerMinute = DefaultRunRelayPerMinute
	}
	if o.Timeout == 0 {
		o.Timeout = DefaultRunRelayTimeout
	}
	if o.PerMinute < 1 || o.PerMinute > MaxRunRelayPerMinute || o.Timeout < 0 || o.Timeout > MaxRunRelayTimeout {
		return nil, nil, errors.New("toolgw: run relay: per-minute or timeout out of range")
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	total := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "toolgw_run_relay_total",
		Help: "Run relay requests, by route (start, end) and result."}, []string{"route", "result"})
	for _, route := range []string{"start", "end"} {
		for _, result := range relayResults {
			total.WithLabelValues(route, result)
		}
	}
	if err = o.Registerer.Register(total); err != nil {
		return nil, nil, err
	}
	rr := &runRelay{auth: auth, upstream: "https://" + u.Host, client: o.Client, counter: o.Counter, perMinute: int64(o.PerMinute),
		timeout: o.Timeout, logger: o.Logger, total: total}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rr.serve(w, r, false) }),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rr.serve(w, r, true) }), nil
}

// relayKind reports whether a verified credential may use the relay: a SPIRE SVID, X.509 or JWT.
// Any other kind (a tenant's trusted issuer) is refused.
func relayKind(kind wim.Kind) bool {
	return kind == wim.KindX509 || kind == wim.KindJWT
}

// relayText is a purpose or environment the relay forwards: 1 to 256 bytes, no control character.
func relayText(s string) bool {
	return s != "" && len(s) <= maxRelayText && !strings.ContainsFunc(s, unicode.IsControl)
}

// relayRequest reads the closed request body and returns the upstream path and body, and the fields
// control-api's answer must carry: a start's run is attached, of the verified tenant and of
// the asked version; an end's run is the named run of the verified agent. The agent is the verified
// one; the run id is a UUIDv7, so nothing of the body reaches the path but an id.
func relayRequest(r *http.Request, tenant, agent string, end bool) (string, []byte, map[string]any, bool) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRelayBody+1))
	if err != nil || len(raw) == 0 || len(raw) > maxRelayBody {
		return "", nil, nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if end {
		var in struct {
			RunID string `json:"run_id"`
			State string `json:"state"`
		}
		if dec.Decode(&in) != nil || dec.More() || !types.Valid(in.RunID) || !relayEndStates[in.State] {
			return "", nil, nil, false
		}
		body, err := json.Marshal(map[string]string{"state": in.State})
		return "/v1/agents/" + agent + "/runs/" + in.RunID + "/end", body, map[string]any{"agent_id": agent, "id": in.RunID}, err == nil
	}
	var in struct {
		AgentVersionID string `json:"agent_version_id"`
		Purpose        string `json:"purpose"`
		Environment    string `json:"environment"`
	}
	if dec.Decode(&in) != nil || dec.More() || !types.Valid(in.AgentVersionID) || !relayText(in.Purpose) || !relayText(in.Environment) {
		return "", nil, nil, false
	}
	body, err := json.Marshal(map[string]any{"agent_version_id": in.AgentVersionID, "purpose": in.Purpose,
		"environment": in.Environment, "attached": true})
	return "/v1/agents/" + agent + "/runs", body, map[string]any{"tenant_id": tenant, "agent_version_id": in.AgentVersionID, "attached": true}, err == nil
}

// relayable reports whether control-api's answer is passed on: the expected status with a JSON run
// that carries every expected field with its expected value, or a 4xx ErrorV1 that is not a refusal
// of the relay itself (401, 403).
func relayable(status, want int, contentType string, raw []byte, expect map[string]any) bool {
	mediaType, _, _ := strings.Cut(contentType, ";")
	if !strings.EqualFold(strings.TrimSpace(mediaType), "application/json") {
		return false
	}
	if status == want {
		var run map[string]any
		if json.Unmarshal(raw, &run) != nil {
			return false
		}
		for field, value := range expect {
			if run[field] != value {
				return false
			}
		}
		return true
	}
	if status < 400 || status >= 500 || status == http.StatusUnauthorized || status == http.StatusForbidden {
		return false
	}
	_, err := contracts.ParseErrorJSON(raw)
	return err == nil
}

func (rr *runRelay) serve(w http.ResponseWriter, r *http.Request, end bool) {
	route, want := "start", http.StatusCreated
	if end {
		route, want = "end", http.StatusOK
	}
	requestID, err := types.NewUUIDv7()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable", "", 0)
		return
	}
	refuse := func(result string, status int, code, message string, retryAfter time.Duration) {
		rr.total.WithLabelValues(route, result).Inc()
		writeError(w, status, code, message, requestID, retryAfter)
	}
	id, reason := rr.auth.verify(r)
	if reason != "" {
		rr.logger.WarnContext(r.Context(), "toolgw.workload_identity_rejected", "reason", reason)
		refuse(relayUnauthenticated, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required", 0)
		return
	}
	tenant, agent := id.Workload.TenantID, id.Workload.AgentID
	if !types.Valid(tenant) || !types.Valid(agent) {
		refuse(relayUnauthenticated, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required", 0)
		return
	}
	if !relayKind(id.Kind) {
		refuse(relayForbidden, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "forbidden", 0)
		return
	}
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) != 1 || !idempotencyKey.MatchString(keys[0]) || keyLeak.MatchString(keys[0]) {
		refuse(relayInvalid, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request", 0)
		return
	}
	path, body, expect, ok := relayRequest(r, tenant, agent, end)
	if !ok {
		refuse(relayInvalid, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request", 0)
		return
	}
	// One deadline for the counter and the upstream call, under the caller's context.
	ctx, cancel := context.WithTimeout(r.Context(), rr.timeout)
	defer cancel()
	// Ends are counted on their own key at twice the starts' ceiling: each costs an audit row.
	key, limit := "toolgw/run-relay/"+tenant+"/"+agent, rr.perMinute
	if end {
		key, limit = "toolgw/run-relay-end/"+tenant+"/"+agent, 2*rr.perMinute
	}
	count, ttl, err := rr.counter.IncrWindow(ctx, key, relayWindow)
	if err != nil {
		// a caller that gave up while the counter ran is canceled, never an alertable
		// limiter failure; the relay's own deadline passing stays limiter_unavailable.
		if r.Context().Err() != nil {
			rr.logger.WarnContext(r.Context(), "toolgw.run_relay_upstream_unavailable", "route", route, "reason", relayReasonCanceled)
			refuse(relayCanceled, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable", 0)
			return
		}
		refuse(relayLimiterDown, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable", 0)
		return
	}
	if count > limit {
		refuse(relayLimited, http.StatusTooManyRequests, "ERROR_CODE_V1_RESOURCE_EXHAUSTED", "rate limited", ttl)
		return
	}
	// unavailable logs one fixed reason (never the URL or the error text) and answers 503.
	unavailable := func(reason string) {
		result := relayUpstreamDown
		switch {
		case r.Context().Err() != nil:
			reason, result = relayReasonCanceled, relayCanceled
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			reason = relayReasonTimeout
		}
		rr.logger.WarnContext(r.Context(), "toolgw.run_relay_upstream_unavailable", "route", route, "reason", reason)
		refuse(result, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable", 0)
	}
	var handshakeFailed atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
		if err != nil {
			handshakeFailed.Store(true)
		}
	}})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rr.upstream+path, bytes.NewReader(body))
	if err != nil {
		unavailable(relayReasonConnect)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", keys[0])
	req.Header.Set(RunRelayTenantHeader, tenant)
	req.Header.Set(RunRelayAgentHeader, agent)
	resp, err := rr.client.Do(req)
	if err != nil {
		reason := relayReasonConnect
		if handshakeFailed.Load() {
			reason = relayReasonTLS
		}
		unavailable(reason)
		return
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRelayAnswer+1))
	switch {
	case resp.StatusCode >= 500:
		unavailable(relayReasonStatus5xx)
		return
	case err != nil:
		unavailable(relayReasonRead)
		return
	case len(raw) > maxRelayAnswer || !relayable(resp.StatusCode, want, resp.Header.Get("Content-Type"), raw, expect):
		rr.logger.WarnContext(r.Context(), "toolgw.run_relay_upstream_refused", "route", route, "status", resp.StatusCode)
		refuse(relayUpstreamRefused, http.StatusBadGateway, "ERROR_CODE_V1_UNAVAILABLE", "unavailable", 0)
		return
	}
	result := relayRelayed
	if resp.StatusCode != want {
		result = relayUpstreamRejected // a 4xx ErrorV1 passed on: the rollout check counts relayed only
	}
	rr.total.WithLabelValues(route, result).Inc()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(raw)
}
