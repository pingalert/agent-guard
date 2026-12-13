package httpguard

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/pingalert/agent-guard/internal/shared/policy/injection"
)

// Azure AI Content Safety Prompt Shields over REST, as its public REST reference describes it (spec Open
// Points: the shape is taken from the documentation, not from a live account):
//
//	POST <resource endpoint>/contentsafety/text:shieldPrompt?api-version=2024-09-01
//	Ocp-Apim-Subscription-Key: <key>
//	{"userPrompt": "<text>"}  or  {"documents": ["<text>", ...]}
//	200 {"userPromptAnalysis": {"attackDetected": bool}, "documentsAnalysis": [{"attackDetected": bool}, ...]}
//
// The answer is a verdict, not a score: attackDetected true is 100, false is 0. Kind prompt is a user prompt attack
// (detector jailbreak), one text per request as userPrompt; every other kind is a document attack (detector
// injection), up to five documents per request. A request carries at most 10,000 characters (counted as UTF-16 code
// units, the stricter count), so each segment, first cut to injection.MaxBytes, is split on rune boundaries into
// chunks; a segment's score is the highest of its chunks'. Requests are sent one after another and every one must
// answer for every text it carried, or Inspect fails. Unknown answer fields are ignored (the vendor may add some); a
// missing verdict, a second JSON value or a count that does not match is refused.

// PromptShieldsAPIVersion is the REST API version the adapter calls and the version of its classifier identity.
const PromptShieldsAPIVersion = "2024-09-01"

// PromptShieldsPath is the route under the resource endpoint.
const PromptShieldsPath = "/contentsafety/text:shieldPrompt"

const (
	maxShieldDocuments = 5
	maxShieldChars     = 10000
	maxShieldRequests  = 32
	maxShieldAnswer    = 64 << 10
)

// PromptShieldsClassifier is the classifier on the decision row.
var PromptShieldsClassifier = guardrail.Identity{ID: "azure:prompt-shields", Version: PromptShieldsAPIVersion}

// PromptShields is the guardrail over Azure Prompt Shields. It is safe for concurrent use.
type PromptShields struct {
	endpoint Endpoint
	target   string
	client   *http.Client
}

var _ guardrail.Guardrail = (*PromptShields)(nil)

// NewPromptShields checks the endpoint and builds the client. The endpoint is the resource's base URL (no path but
// "/"), on the egress allow-list, with a key reference: all are required. It is https only whatever PlainHTTP says,
// because it always carries a key and check never admits a key over http. It never touches the network.
func NewPromptShields(e Endpoint) (*PromptShields, error) {
	if e.Egress == nil || e.KeyRef == "" || e.Secrets == nil {
		return nil, ErrConfig
	}
	if err := e.check(); err != nil {
		return nil, err
	}
	u, err := url.Parse(e.URL)
	if err != nil || (u.Path != "" && u.Path != "/") {
		return nil, ErrConfig
	}
	u.Path = PromptShieldsPath
	u.RawQuery = url.Values{"api-version": {PromptShieldsAPIVersion}}.Encode()
	return &PromptShields{endpoint: e, target: u.String(), client: e.client()}, nil
}

// shieldRequest is one request: a user prompt, or documents; owners names the segment of each text it carries.
type shieldRequest struct {
	UserPrompt string   `json:"userPrompt,omitempty"`
	Documents  []string `json:"documents,omitempty"`
	owners     []int
}

type shieldVerdict struct {
	AttackDetected *bool `json:"attackDetected"`
}

type shieldAnswer struct {
	UserPromptAnalysis *shieldVerdict  `json:"userPromptAnalysis"`
	DocumentsAnalysis  []shieldVerdict `json:"documentsAnalysis"`
}

// Inspect plans every request first (a plan over maxShieldRequests sends nothing), reads the key once for the whole
// plan, then sends the requests in order; a failure of any one, the deadline included, fails the whole Inspect.
func (p *PromptShields) Inspect(ctx context.Context, kind guardrail.Kind, segments []string) (guardrail.Result, error) {
	if _, ok := guardrail.ParseKind(string(kind)); !ok || len(segments) > MaxSegments {
		return guardrail.Result{}, errRequest
	}
	detector := guardrail.DetectorInjection
	if kind == guardrail.KindPrompt {
		detector = guardrail.DetectorJailbreak
	}
	requests := planShield(kind == guardrail.KindPrompt, segments)
	if len(requests) > maxShieldRequests {
		return guardrail.Result{}, errRequest
	}
	key, err := p.endpoint.key(ctx)
	if err != nil {
		return guardrail.Result{}, err
	}
	result := guardrail.Result{Classifier: PromptShieldsClassifier, Findings: make([]guardrail.Finding, len(segments))}
	for i := range result.Findings {
		result.Findings[i] = guardrail.Finding{Scores: map[string]int{detector: 0}}
	}
	for _, req := range requests {
		body, err := json.Marshal(req)
		if err != nil {
			return guardrail.Result{}, errRequest
		}
		raw, err := post(ctx, p.client, p.target, body, "Ocp-Apim-Subscription-Key", "", key, maxShieldAnswer)
		if err != nil {
			return guardrail.Result{}, err
		}
		verdicts, err := shieldVerdicts(raw, req)
		if err != nil {
			return guardrail.Result{}, err
		}
		for j, attack := range verdicts {
			if attack {
				result.Findings[req.owners[j]].Scores[detector] = 100
			}
		}
	}
	return result, nil
}

// shieldVerdicts is the answer's verdict per text of req, in order.
func shieldVerdicts(raw []byte, req shieldRequest) ([]bool, error) {
	var answer shieldAnswer
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&answer); err != nil || dec.More() {
		return nil, errAnswer
	}
	if req.UserPrompt != "" {
		attack, ok := answer.UserPromptAnalysis.verdict()
		if !ok {
			return nil, errAnswer
		}
		return []bool{attack}, nil
	}
	if len(answer.DocumentsAnalysis) != len(req.Documents) {
		return nil, errAnswer
	}
	verdicts := make([]bool, len(req.Documents))
	for j := range answer.DocumentsAnalysis {
		attack, found := answer.DocumentsAnalysis[j].verdict()
		if !found {
			return nil, errAnswer
		}
		verdicts[j] = attack
	}
	return verdicts, nil
}

// verdict is attackDetected; false when the analysis or its verdict is missing.
func (v *shieldVerdict) verdict() (attack, ok bool) {
	if v == nil || v.AttackDetected == nil {
		return false, false
	}
	return *v.AttackDetected, true
}

// planShield splits each segment into chunks of at most maxShieldChars and packs them: one per request as the user
// prompt, or up to maxShieldDocuments documents per request within maxShieldChars in all. An empty segment sends
// nothing (it scores 0).
func planShield(prompt bool, segments []string) []shieldRequest {
	var out []shieldRequest
	var cur shieldRequest
	used := 0
	flush := func() {
		if len(cur.owners) > 0 {
			out = append(out, cur)
		}
		cur, used = shieldRequest{}, 0
	}
	for i, text := range segments {
		for _, chunk := range shieldChunks(injection.Bound(text)) {
			n := utf16Len(chunk)
			if prompt {
				out = append(out, shieldRequest{UserPrompt: chunk, owners: []int{i}})
				continue
			}
			if len(cur.Documents) == maxShieldDocuments || used+n > maxShieldChars {
				flush()
			}
			cur.Documents = append(cur.Documents, chunk)
			cur.owners = append(cur.owners, i)
			used += n
		}
	}
	flush()
	return out
}

// shieldChunks cuts text on rune boundaries into pieces of at most maxShieldChars UTF-16 code units.
func shieldChunks(text string) []string {
	var chunks []string
	start, units := 0, 0
	for i, r := range text {
		n := utf16Units(r)
		if units+n > maxShieldChars {
			chunks = append(chunks, text[start:i])
			start, units = i, 0
		}
		units += n
	}
	if start < len(text) {
		chunks = append(chunks, text[start:])
	}
	return chunks
}

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		n += utf16Units(r)
	}
	return n
}

// utf16Units is 2 for a rune outside the Basic Multilingual Plane, else 1 (an invalid byte decodes as U+FFFD).
func utf16Units(r rune) int {
	if r > 0xFFFF && r <= utf8.MaxRune {
		return 2
	}
	return 1
}
