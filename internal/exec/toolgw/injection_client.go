package toolgw

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/policy/injection"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// The model classifier's path (S3): tool-gw composes no model gateway (the provider
// keys, the tenant budget and the completion audit stay in control-api), so its guardrail
// (guardrail.Guardrail) is a client of control-api's classify route (modelgw.NewInjectionHandler):
//
//	POST <control-api>/v1/governance/injection/classify  {"segments": ["<text>", ...]}
//	200 {"model": "...", "prompt_version": "injection-classify.v1", "scores": [N, ...], "unusable": [i, ...]}
//
// unusable (omitted when empty) lists the segments the model gave no usable answer for; their
// scores entry is 0 and Inspect gives them an Unusable finding (Score NaN), so the gateway drops only
// those segments' model score.
//
// One request carries the untrusted segments of one kind of a call, under the tenant bound to ctx
// (Header names it to control-api), so control-api debits that tenant's model budget and audits
// each completion. A 404 is the tenant's pack gate (ErrModelPackOff, not entitled); anything else but
// a 200 with exactly one score in 0..100 per segment under the expected prompt version is an error,
// which the kind's fail mode decides (withInstruction).

// InjectionClassifyPath is the path of control-api's classify route (modelgw.InjectionRoute).
const InjectionClassifyPath = "/v1/governance/injection/classify"

// maxClassifyAnswer bounds the classify route's answer.
const maxClassifyAnswer = 64 << 10

// ClassifierClient is the guardrail over control-api's classify route.
type ClassifierClient struct {
	// URL is the classify route's absolute URL (InjectionClassifyURL).
	URL string
	// Client carries the caller's credential: the mutual-TLS client with tool-gw's own X.509-SVID
	// in hosted topologies. It must not follow redirects.
	Client *http.Client
	// Header is the per-call headers for the tenant: X-Ent-Service-Tenant under mutual TLS, the
	// local mock identity in local/ci. tenantID is "" for the start-up probe.
	Header func(tenantID string) http.Header
}

var _ guardrail.Guardrail = ClassifierClient{}

var errClassify = errors.New("toolgw: injection classify failed")

// InjectionClassifyURL is the classify route under base (scheme://host[:port], or the route's
// own URL). https only, unless plainHTTP (local and ci).
func InjectionClassifyURL(base string, plainHTTP bool) (string, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" ||
		(u.Scheme != "https" && (u.Scheme != "http" || !plainHTTP)) {
		return "", errors.New("not an https control-plane URL")
	}
	switch strings.TrimSuffix(u.Path, "/") {
	case "", InjectionClassifyPath:
		u.Path = InjectionClassifyPath
	default:
		return "", errors.New("unexpected path")
	}
	return u.String(), nil
}

// gatewayModelName is the model gateway's model name grammar (cmd/control-api/modelgw_compose.go): the answer's
// model, which names the classifier modelgw:<model>.
var gatewayModelName = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)

// Inspect asks control-api to classify segments, in one request under the tenant bound to ctx: the kind is
// not sent, the route has no such field. The classifier is modelgw:<the answer's model>@<its prompt version>; each
// scored segment is an injection score, each segment the answer lists as unusable an Unusable finding. A 404 is
// ErrModelPackOff (the tenant is not entitled); any other answer but a strict 200 is an error.
func (c ClassifierClient) Inspect(ctx context.Context, _ guardrail.Kind, segments []string) (guardrail.Result, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok || c.Client == nil || c.Header == nil {
		return guardrail.Result{}, errClassify
	}
	bounded := make([]string, len(segments))
	for i, text := range segments {
		bounded[i] = injection.Bound(text)
	}
	raw, err := json.Marshal(map[string][]string{"segments": bounded})
	if err != nil {
		return guardrail.Result{}, errClassify
	}
	res, err := c.post(ctx, raw, c.Header(scope.TenantID))
	if err != nil {
		return guardrail.Result{}, errClassify
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode == http.StatusNotFound {
		return guardrail.Result{}, ErrModelPackOff
	}
	if res.StatusCode != http.StatusOK {
		return guardrail.Result{}, errClassify
	}
	var answer struct {
		Model         string `json:"model"`
		PromptVersion string `json:"prompt_version"`
		Scores        []int  `json:"scores"`
		Unusable      []int  `json:"unusable"`
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxClassifyAnswer+1))
	if err != nil || len(body) > maxClassifyAnswer {
		return guardrail.Result{}, errClassify
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&answer); err != nil || dec.More() || answer.PromptVersion != injection.ModelPromptVersion || answer.Model == "" ||
		len(answer.Scores) != len(segments) {
		return guardrail.Result{}, errClassify
	}
	if !gatewayModelName.MatchString(answer.Model) {
		return guardrail.Result{}, errClassify
	}
	result := guardrail.Result{Classifier: guardrail.Identity{ID: "modelgw:" + answer.Model, Version: answer.PromptVersion},
		Findings: make([]guardrail.Finding, len(segments))}
	for i, score := range answer.Scores {
		if score < 0 || score > policy.MaxInjectionScore {
			return guardrail.Result{}, errClassify
		}
		result.Findings[i] = guardrail.Finding{Scores: map[string]int{guardrail.DetectorInjection: score}}
	}
	for _, i := range answer.Unusable {
		// An index outside the list, a repeated one, or a score the server did not zero is a contract
		// break, not a per-segment answer.
		if i < 0 || i >= len(segments) || result.Findings[i].Unusable || answer.Scores[i] != 0 {
			return guardrail.Result{}, errClassify
		}
		result.Findings[i] = guardrail.Finding{Unusable: true}
	}
	return result, nil
}

// Score asks control-api for the texts' scores (0..1), in one request: Inspect's findings, NaN for a segment without
// a usable answer.
func (c ClassifierClient) Score(ctx context.Context, texts []string) ([]float64, error) {
	result, err := c.Inspect(ctx, guardrail.KindToolOutput, texts)
	if err != nil {
		return nil, err
	}
	return findingScores(result), nil
}

// findingScores is a result's injection score per finding in 0..1, NaN for an unusable one.
func findingScores(result guardrail.Result) []float64 {
	scores := make([]float64, len(result.Findings))
	for i, f := range result.Findings {
		scores[i] = math.NaN()
		if score, ok := f.Scores[guardrail.DetectorInjection]; ok && !f.Unusable {
			scores[i] = float64(score) / policy.MaxInjectionScore
		}
	}
	return scores
}

// Probe checks at start that the classify route is served at URL over Client: it posts an empty
// list without a tenant, and any answer but a transport failure, a 404 or 405 (the route is not
// served there) or a 5xx counts as reachable (a 401 for the missing tenant proves the handshake
// and the route). It spends nothing.
func (c ClassifierClient) Probe(ctx context.Context) error {
	if c.Client == nil || c.Header == nil {
		return errClassify
	}
	res, err := c.post(ctx, []byte(`{"segments":[]}`), c.Header(""))
	if err != nil {
		return errClassify
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxClassifyAnswer))
	_ = res.Body.Close()
	if res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusMethodNotAllowed || res.StatusCode >= 500 {
		return errClassify
	}
	return nil
}

func (c ClassifierClient) post(ctx context.Context, body []byte, header http.Header) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Content-Type", "application/json")
	return c.Client.Do(req) // #nosec G704 -- URL is operator configuration (TOOLGW_INJECTION_MODEL), never request input
}
