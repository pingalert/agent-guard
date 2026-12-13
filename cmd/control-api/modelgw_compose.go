package main

// Model gateway composition. modelgw.New is composed from
// CONTROL_API_MODEL_GATEWAY_FILE (OpenAI-compatible chat-completions upstreams, coordinator
// ruling 2026-10-07) and/or the local-only in-process mock-echo model, and assigned to d.gateway,
// which the completions route (mount_shared.go) and ext_proc (extproc.go) already consume.
// Upstream keys are read from their files on every call (rotation needs no restart) and sent
// only in the Authorization header; redirects are never followed; every upstream failure is
// modelgw.ErrProviderFailed with no upstream text.
// each file model may set visibility (public or private, default public;
// mock-echo is private), and the run-taint stage reads the run taint control-api starts with
// CONTROL_API_RUN_TAINT=enabled; without it a completion that names a run is 503.
// every completion passes the kill switch over the tenant's kill_records; with no
// database every completion is 503.
// the chat completions route (chat_completions.go) reaches the same gateway; its replay
// cache is on CONTROL_API_VALKEY_ADDR, and the upstream adapter posts a chat request's canonical
// body and answers, for a chat request only, an upstream's refusal of the request with
// modelgw.ErrProviderRejected and an unusable paid answer with modelgw.ErrProviderUnusable.
// both providers stream a chat request (modelgw.StreamProvider): the upstream adapter posts it with
// stream true and reads the event stream (no overall client timeout: the header within upstreamTimeout, then
// at most streamIdleTimeout between reads, and the gateway's MaxStreamDuration), and the mock answers in
// process with one delta and its usage.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/exec/modelgw/openai"
	"github.com/pingalert/agent-guard/internal/modules/governance/sre"
	"github.com/pingalert/agent-guard/internal/shared/policy/injection"
	"github.com/pingalert/agent-guard/internal/shared/taint"
)

const (
	gatewayFileSchema     = "control-api-model-gateway.v1"
	maxGatewayModels      = 32
	maxTenantBudgetMicros = 1_000_000_000_000_000
	mockModelName         = "mock-echo"
	mockProviderID        = "mock"
	mockSecretName        = "modelgw/mock/key" // #nosec G101 -- SecretProvider key name; it resolves to the fixed non-credential bytes "mock"
	mockOnlyBudgetMicros  = 1_000_000
	upstreamTimeout       = 20 * time.Second
	maxUpstreamBody       = 1 << 20
	// streamIdleTimeout bounds the silence between two reads of a streamed answer.
	streamIdleTimeout = 30 * time.Second
)

var (
	// gatewayModelName is modelgw's model token (proxy.go).
	gatewayModelName  = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
	upstreamModelName = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)
)

// gatewayFile is a validated CONTROL_API_MODEL_GATEWAY_FILE.
type gatewayFile struct {
	tenantBudget int64
	models       map[string]gatewayModel
}

type gatewayModel struct {
	upstream, upstreamModel, keyFile string
	reserve, inputPrice, outputPrice int64
	// visibility: public unless the file marks the model private.
	visibility taint.Visibility
}

var errGatewayFile = errors.New("not a valid " + gatewayFileSchema)

// gatewayErr is a fixed-text refusal reason (never file bytes).
func gatewayErr(reason string) error { return fmt.Errorf("%w: %s", errGatewayFile, reason) }

func gatewayString(raw json.RawMessage) (string, bool) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

// gatewayInt decodes a JSON integer (a fraction or an exponent form is refused).
func gatewayInt(raw json.RawMessage) (int64, bool) {
	var n int64
	if err := json.Unmarshal(raw, &n); err != nil {
		return 0, false
	}
	return n, true
}

// parseGatewayFile validates the gateway file; httpAllowed admits http upstreams (local/ci).
func parseGatewayFile(raw []byte, httpAllowed bool) (*gatewayFile, error) {
	top, err := strictObject(raw, map[string]bool{"schema": true, "tenant_budget_micros": true, "models": true})
	if err != nil {
		return nil, gatewayErr("not a strict JSON object with exactly schema, tenant_budget_micros and models")
	}
	for _, k := range []string{"schema", "tenant_budget_micros", "models"} {
		if _, ok := top[k]; !ok {
			return nil, gatewayErr(k + " required")
		}
	}
	if s, ok := gatewayString(top["schema"]); !ok || s != gatewayFileSchema {
		return nil, gatewayErr("schema must be " + gatewayFileSchema)
	}
	budget, ok := gatewayInt(top["tenant_budget_micros"])
	if !ok || budget < 1 || budget > maxTenantBudgetMicros {
		return nil, gatewayErr("tenant_budget_micros must be an integer in 1..10^15")
	}
	models, err := strictObject(top["models"], nil)
	if err != nil {
		return nil, gatewayErr("models must be a strict JSON object")
	}
	if len(models) < 1 || len(models) > maxGatewayModels {
		return nil, gatewayErr("models must name 1..32 models")
	}
	out := &gatewayFile{tenantBudget: budget, models: map[string]gatewayModel{}}
	fields := map[string]bool{"upstream": true, "upstream_model": true, "key_file": true, "reserve_micros": true,
		"input_micros_per_token": true, "output_micros_per_token": true, "visibility": true}
	for name, entryRaw := range models {
		if !gatewayModelName.MatchString(name) || name == mockModelName {
			return nil, gatewayErr("a model name must match ^[a-z][a-z0-9._-]{0,63}$ and is not mock-echo")
		}
		entry, err := strictObject(entryRaw, fields)
		required := len(fields)
		if _, ok := entry["visibility"]; !ok {
			required-- // visibility is optional: an unmarked model is public
		}
		if err != nil || len(entry) != required {
			return nil, gatewayErr("each model needs exactly upstream, upstream_model, key_file, reserve_micros, input_micros_per_token and output_micros_per_token, and may set visibility")
		}
		var m gatewayModel
		var okU, okM, okK, okR, okI, okO bool
		m.upstream, okU = gatewayString(entry["upstream"])
		m.upstreamModel, okM = gatewayString(entry["upstream_model"])
		m.keyFile, okK = gatewayString(entry["key_file"])
		m.reserve, okR = gatewayInt(entry["reserve_micros"])
		m.inputPrice, okI = gatewayInt(entry["input_micros_per_token"])
		m.outputPrice, okO = gatewayInt(entry["output_micros_per_token"])
		if !okU || !okM || !okK || !okR || !okI || !okO {
			return nil, gatewayErr("model field of the wrong type")
		}
		if err := validUpstream(m.upstream, httpAllowed); err != nil {
			return nil, err
		}
		if !upstreamModelName.MatchString(m.upstreamModel) {
			return nil, gatewayErr("upstream_model must match ^[A-Za-z0-9._:/-]{1,128}$")
		}
		if !filepath.IsAbs(m.keyFile) {
			return nil, gatewayErr("key_file must be an absolute path")
		}
		if key, err := readSecretFile(m.keyFile); err != nil || key == "" {
			return nil, gatewayErr("key_file must be readable and non-empty")
		}
		if m.reserve <= 0 || m.inputPrice < 0 || m.outputPrice < 0 {
			return nil, gatewayErr("reserve_micros must be positive and prices non-negative")
		}
		m.visibility = taint.VisibilityPublic // a model is public until the operator marks it private
		if raw, ok := entry["visibility"]; ok {
			s, okS := gatewayString(raw)
			v, err := taint.ParseVisibility(s)
			if !okS || err != nil {
				return nil, gatewayErr("visibility must be public or private")
			}
			m.visibility = v
		}
		out.models[name] = m
	}
	return out, nil
}

func validUpstream(raw string, httpAllowed bool) error {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Opaque != "" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return gatewayErr("upstream must be an absolute URL with a host and no userinfo, query or fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !httpAllowed {
			return gatewayErr("an http upstream is accepted only in local and ci")
		}
	default:
		return gatewayErr("upstream must be https")
	}
	return nil
}

// gatewaySecrets resolves the per-model key files (re-read on every call) and the mock key.
type gatewaySecrets struct {
	files fileSecrets
	mock  bool
}

func (s gatewaySecrets) Get(ctx context.Context, name string) ([]byte, error) {
	if s.mock && name == mockSecretName {
		return []byte("mock"), nil
	}
	return s.files.Get(ctx, name)
}

// composeModelGateway builds d.gateway when a gateway file or the mock is configured.
func (d *deps) composeModelGateway() error {
	cfg := d.cfg.completion
	if cfg.gateway == nil && !cfg.gatewayMock {
		return nil
	}
	if d.objects == nil {
		return errors.New("model gateway: the object store (prompts) is not configured")
	}
	providers := map[string]modelgw.Provider{}
	models := map[string]modelgw.ModelConfig{}
	secrets := gatewaySecrets{files: fileSecrets{}, mock: cfg.gatewayMock}
	limit := int64(mockOnlyBudgetMicros)
	if cfg.gateway != nil {
		limit = cfg.gateway.tenantBudget
		names := make([]string, 0, len(cfg.gateway.models))
		for name := range cfg.gateway.models {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			m := cfg.gateway.models[name]
			provider, secret := "upstream:"+name, "modelgw/models/"+name+"/key"
			providers[provider] = newUpstreamProvider(m.upstream, m.upstreamModel)
			models[name] = modelgw.ModelConfig{Provider: provider, SecretName: secret, ReserveMicros: m.reserve,
				InputMicrosPerToken: m.inputPrice, OutputMicrosPerToken: m.outputPrice, Visibility: m.visibility}
			secrets.files[secret] = m.keyFile
		}
	}
	if cfg.gatewayMock {
		providers[mockProviderID] = mockProvider{}
		// The mock answers in process: nothing leaves control-api, so it is private.
		models[mockModelName] = modelgw.ModelConfig{Provider: mockProviderID, SecretName: mockSecretName, ReserveMicros: 1000,
			InputMicrosPerToken: 1, OutputMicrosPerToken: 1, Visibility: taint.VisibilityPrivate}
	}
	budget := d.gatewayBudget
	if budget == nil {
		// the spend is durable in Postgres model_spend_ledger, the source of truth that decides every
		// reservation; Valkey is its write-through cache. There is no Valkey-only budget in a binary.
		if d.db == nil {
			return errors.New("model gateway budget: the spend ledger needs the database (CONTROL_API_DATABASE_URL_FILE)")
		}
		client, err := d.cfg.valkeyClient()
		if err != nil {
			return fmt.Errorf("model gateway budget: %w", err)
		}
		cache, err := modelgw.NewValkeyBudgetWithClient(client, "")
		if err != nil {
			return fmt.Errorf("model gateway budget: %w", err)
		}
		ledger, err := modelgw.NewLedgerBudget(modelgw.LedgerOptions{DB: d.db, Cache: cache, Registerer: d.metrics.registry})
		if err != nil {
			return fmt.Errorf("model gateway budget: %w", err)
		}
		budget = ledger
	}
	// with a database every completion attempt writes one agp.model.complete audit
	// row; a call attributed to an agent run is linked to it and its cost is appended to the
	// agp.sre cost ledger in the same transaction.
	var recorder modelgw.Recorder
	if d.db != nil {
		recorder = modelgw.PostgresRecorder{DB: d.db, Cost: sre.Store{DB: d.db}.RecordCost}
	}
	// the run-taint stage is always installed. With CONTROL_API_RUN_TAINT=enabled it
	// reads the run taint control-api starts for every created run; without it there is no store, and a
	// completion that names a run is 503, never decided on the request's classification alone.
	runTaint, err := d.modelGatewayRunTaint()
	if err != nil {
		return err
	}
	// every completion passes the kill switch once its attribution is resolved (kill_guard.go).
	modelKill, err := d.killGuard(killPointModelGateway)
	if err != nil {
		return err
	}
	// the chat route's replay cache on the shared Valkey client; without Valkey a chat request
	// that carries an Idempotency-Key is 503 and one without is a new attempt.
	var replay modelgw.ReplayStore
	if d.cfg.valkeyAddr != "" {
		client, err := d.cfg.valkeyClient()
		if err != nil {
			return fmt.Errorf("model gateway replay: %w", err)
		}
		if replay, err = modelgw.NewValkeyReplay(client, ""); err != nil {
			return fmt.Errorf("model gateway replay: %w", err)
		}
	}
	gw, err := modelgw.New(modelgw.Options{Providers: providers, Models: models, Secrets: secrets, Prompts: d.objects, Budget: budget,
		BudgetFor: func(string) int64 { return limit }, Registerer: d.metrics.registry,
		Recorder: recorder, RunTaint: runTaint, Kill: modelKill, Replay: replay})
	if err != nil {
		return err
	}
	d.gateway = gw
	return nil
}

// modelGatewayRunTaint is the model gateway's run-taint stage: no reader with run taint off;
// with it on, the run-store override when it can read (tests), otherwise the Valkey run store on
// CONTROL_API_VALKEY_ADDR, the store control-api starts run taint in (attestation_wiring.go).
func (d *deps) modelGatewayRunTaint() (*modelgw.RunTaint, error) {
	if !d.cfg.runTaint {
		return &modelgw.RunTaint{}, nil
	}
	if reader, ok := d.runStore.(taint.RunReader); ok {
		return &modelgw.RunTaint{Reader: reader}, nil
	}
	client, err := d.cfg.valkeyClient()
	if err != nil {
		return nil, fmt.Errorf("model gateway run taint: %w", err)
	}
	store, err := taint.NewValkeyRunStoreWithClient(client)
	if err != nil {
		return nil, fmt.Errorf("model gateway run taint: %w", err)
	}
	return &modelgw.RunTaint{Reader: store}, nil
}

// upstreamProvider is an OpenAI-compatible chat-completions upstream. stream is its client for a streamed
// answer: no overall timeout, the response header within upstreamTimeout, and idle between reads.
type upstreamProvider struct {
	url, model string
	client     *http.Client
	stream     *http.Client
	idle       time.Duration
}

var (
	_ modelgw.Provider       = (*upstreamProvider)(nil)
	_ modelgw.StreamProvider = (*upstreamProvider)(nil)
)

func newUpstreamProvider(upstream, model string) *upstreamProvider {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	streaming := transport.Clone()
	streaming.ResponseHeaderTimeout = upstreamTimeout
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &upstreamProvider{url: upstream, model: model, idle: streamIdleTimeout,
		client: &http.Client{Timeout: upstreamTimeout, Transport: transport, CheckRedirect: noRedirect},
		stream: &http.Client{Transport: streaming, CheckRedirect: noRedirect}}
}

type chatRequest struct {
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Content *string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Usage *struct {
		PromptTokens     *int64 `json:"prompt_tokens"`
		CompletionTokens *int64 `json:"completion_tokens"`
	} `json:"usage"`
}

// upstreamRejects are the upstream statuses that refuse a chat request itself: a retry of the
// same request cannot succeed, so the gateway answers 400 rather than a retryable 503.
var upstreamRejects = map[int]bool{http.StatusBadRequest: true, http.StatusNotFound: true, http.StatusRequestEntityTooLarge: true,
	http.StatusUnprocessableEntity: true}

// Complete posts the prompt to the upstream: a chat request as its canonical body with the
// upstream model, any other prompt as one user message. Every failure is a sentinel with no upstream text:
// for a chat request, modelgw.ErrProviderRejected when the upstream refuses the request itself (400, 404,
// 413, 422), and modelgw.ErrProviderUnusable, with the usage the answer reports, for a 200 it cannot use;
// otherwise (a transport error or timeout, 408, 429, 5xx, a refused credential's 401 or 403, and every
// failure of a plain prompt) modelgw.ErrProviderFailed.
func (p *upstreamProvider) Complete(ctx context.Context, req modelgw.ProviderRequest) (modelgw.ProviderResponse, error) {
	chat := req.Format == modelgw.ChatFormat
	var body []byte
	var err error
	if chat {
		body, err = openai.UpstreamBody(req.Prompt, p.model)
	} else {
		body, err = json.Marshal(chatRequest{Model: p.model, Messages: []chatMessage{{Role: "user", Content: string(req.Prompt)}}})
	}
	if err != nil {
		return modelgw.ProviderResponse{}, modelgw.ErrProviderFailed
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(body))
	if err != nil {
		return modelgw.ProviderResponse{}, modelgw.ErrProviderFailed
	}
	hreq.Header.Set("Authorization", "Bearer "+string(req.APIKey))
	hreq.Header.Set("Content-Type", "application/json")
	if req.IdempotencyKey != "" {
		hreq.Header.Set("Idempotency-Key", req.IdempotencyKey)
	}
	res, err := p.client.Do(hreq) // the upstream URL is install configuration (CONTROL_API_MODEL_GATEWAY_FILE), never request input
	if err != nil {
		return modelgw.ProviderResponse{}, modelgw.ErrProviderFailed
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusOK:
	case chat && upstreamRejects[res.StatusCode]:
		return modelgw.ProviderResponse{}, modelgw.ErrProviderRejected
	default:
		return modelgw.ProviderResponse{}, modelgw.ErrProviderFailed
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxUpstreamBody+1))
	if chat {
		// A 200 was paid for: an answer the gateway cannot use keeps the usage it reports (none for an
		// unreadable or oversize body, which keeps the whole reservation).
		if err != nil || len(raw) > maxUpstreamBody {
			return modelgw.ProviderResponse{}, modelgw.ErrProviderUnusable
		}
		answer, err := openai.ParseUpstream(raw)
		if err != nil {
			return modelgw.ProviderResponse{Usage: answer.Usage}, modelgw.ErrProviderUnusable
		}
		return answer, nil
	}
	if err != nil || len(raw) > maxUpstreamBody {
		return modelgw.ProviderResponse{}, modelgw.ErrProviderFailed
	}
	var out chatResponse
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 || out.Choices[0].Message.Content == nil || out.Usage == nil ||
		out.Usage.PromptTokens == nil || out.Usage.CompletionTokens == nil || *out.Usage.PromptTokens < 0 || *out.Usage.CompletionTokens < 0 {
		return modelgw.ProviderResponse{}, modelgw.ErrProviderFailed
	}
	return modelgw.ProviderResponse{Output: *out.Choices[0].Message.Content,
		Usage: modelgw.Usage{InputTokens: *out.Usage.PromptTokens, OutputTokens: *out.Usage.CompletionTokens}}, nil
}

// Stream posts a streamed chat request and emits the upstream's chunks (openai.ReadUpstreamStream).
// Before a 200 every failure is as for Complete: modelgw.ErrProviderRejected for an upstream that refuses the
// request itself, otherwise modelgw.ErrProviderFailed. After a 200 the upstream is paid: emit's error is returned
// unchanged, and any other failure (a malformed or truncated stream, silence past idle, a lost connection) is
// modelgw.ErrProviderUnusable. No upstream text is returned.
func (p *upstreamProvider) Stream(ctx context.Context, req modelgw.ProviderRequest, emit func(modelgw.StreamEvent) error) error {
	if req.Format != modelgw.ChatFormat {
		return modelgw.ErrProviderFailed
	}
	body, err := openai.UpstreamStreamBody(req.Prompt, p.model)
	if err != nil {
		return modelgw.ErrProviderFailed
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(body))
	if err != nil {
		return modelgw.ErrProviderFailed
	}
	hreq.Header.Set("Authorization", "Bearer "+string(req.APIKey))
	hreq.Header.Set("Content-Type", "application/json")
	hreq.Header.Set("Accept", "text/event-stream")
	hreq.Header.Set("Accept-Encoding", "identity") // each event as it is sent, never a compressed buffer
	if req.IdempotencyKey != "" {
		hreq.Header.Set("Idempotency-Key", req.IdempotencyKey)
	}
	res, err := p.stream.Do(hreq) // the upstream URL is install configuration (CONTROL_API_MODEL_GATEWAY_FILE), never request input
	if err != nil {
		return modelgw.ErrProviderFailed
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusOK:
	case upstreamRejects[res.StatusCode]:
		return modelgw.ErrProviderRejected
	default:
		return modelgw.ErrProviderFailed
	}
	idle := time.AfterFunc(p.idle, cancel)
	defer idle.Stop()
	var emitted error
	err = openai.ReadUpstreamStream(idleReader{r: res.Body, timer: idle, idle: p.idle}, func(ev modelgw.StreamEvent) error {
		idle.Stop() // the idle bound is the upstream's silence: what emit takes (a caller's write, a top-up) is not counted
		if emitted = emit(ev); emitted == nil {
			idle.Reset(p.idle)
		}
		return emitted
	})
	switch {
	case err == nil:
		return nil
	case emitted != nil:
		return emitted
	}
	return modelgw.ErrProviderUnusable
}

// idleReader restarts the idle timer on every read that returns bytes.
type idleReader struct {
	r     io.Reader
	timer *time.Timer
	idle  time.Duration
}

func (i idleReader) Read(p []byte) (int, error) {
	n, err := i.r.Read(p)
	if n > 0 {
		i.timer.Reset(i.idle)
	}
	return n, err
}

// mockProvider is the local-only in-process model: no network call, a deterministic answer
// that names the prompt's digest and size and never echoes its text. The injection classify
// prompt (S3) is answered {"score": 0}, the only answer that prompt accepts, so the local demo
// can exercise the classify route.
type mockProvider struct{}

func (mockProvider) Complete(_ context.Context, req modelgw.ProviderRequest) (modelgw.ProviderResponse, error) {
	sum := sha256.Sum256(req.Prompt)
	n := int64(len(req.Prompt))
	output := fmt.Sprintf("mock-echo sha256=%s bytes=%d", hex.EncodeToString(sum[:])[:16], n)
	if bytes.HasPrefix(req.Prompt, []byte(injection.ModelPromptPrefix)) {
		output = `{"score": 0}`
	}
	return modelgw.ProviderResponse{Output: output, Usage: modelgw.Usage{InputTokens: (n + 3) / 4, OutputTokens: 8}}, nil
}

var _ modelgw.StreamProvider = mockProvider{}

// Stream answers a streamed chat request in process: the mock's answer as one assistant delta, the
// finish chunk, then its usage.
func (m mockProvider) Stream(ctx context.Context, req modelgw.ProviderRequest, emit func(modelgw.StreamEvent) error) error {
	out, err := m.Complete(ctx, req)
	if err != nil {
		return err
	}
	delta, err := json.Marshal(struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}{Role: "assistant", Content: out.Output})
	if err != nil {
		return modelgw.ErrProviderFailed
	}
	if err := emit(modelgw.StreamEvent{StreamChunk: modelgw.StreamChunk{Delta: delta}, OutputBytes: int64(len(out.Output))}); err != nil {
		return err
	}
	if err := emit(modelgw.StreamEvent{StreamChunk: modelgw.StreamChunk{Delta: json.RawMessage(`{}`), FinishReason: "stop"}}); err != nil {
		return err
	}
	usage := out.Usage
	return emit(modelgw.StreamEvent{Usage: &usage})
}
