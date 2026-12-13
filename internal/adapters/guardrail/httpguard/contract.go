package httpguard

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"

	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/pingalert/agent-guard/internal/shared/policy/injection"
)

// The generic guardrail contract: one POST per Inspect, to the endpoint's URL as configured.
//
//	POST <URL>  Authorization: Bearer <key> (only with a KeyRef)
//	{"contract": "guardrail.v1", "kind": "<kind>", "segments": ["<text>", ...]}
//	200 application/json
//	{"contract": "guardrail.v1", "classifier": {"id": "<id>", "version": "<version>"},
//	 "findings": [{"scores": {"injection": 0-100, ...}, "labels": [...], "redactions": [{"start": s, "end": e, "label": "..."}]},
//	              {"unusable": true}, ...]}
//
// One finding per segment, in order; scores are integers. Each segment is cut to injection.MaxBytes on a rune boundary
// before it is sent (the model path's bound), and redaction offsets are bytes into the text as sent: JSON replaces each
// invalid UTF-8 byte with U+FFFD (three bytes), so for such a segment guardrail.Run, which checks offsets against the
// segment as given, refuses a redaction past the segment's own length (malformed). The answer is decoded strictly: an
// unknown field, a second JSON value or another contract version is refused. The classifier is
// "contract:<id>@<version>" and must be a valid guardrail.Identity (the decision row), so a contract answer
// never names another adapter. Ranges, detector names and counts are checked again by guardrail.Run.

// ContractVersion is the contract's name in the request and the answer.
const ContractVersion = "guardrail.v1"

// maxContractAnswer bounds the answer: 16 findings of 16 scores, 16 labels and 64 redactions fit well within it.
const maxContractAnswer = 256 << 10

// Contract is the guardrail over the generic contract. It is safe for concurrent use.
type Contract struct {
	endpoint Endpoint
	client   *http.Client
}

var _ guardrail.Guardrail = (*Contract)(nil)

// NewContract checks the endpoint and builds the client. It never touches the network.
func NewContract(e Endpoint) (*Contract, error) {
	if err := e.check(); err != nil {
		return nil, err
	}
	return &Contract{endpoint: e, client: e.client()}, nil
}

type contractRequest struct {
	Contract string   `json:"contract"`
	Kind     string   `json:"kind"`
	Segments []string `json:"segments"`
}

type contractAnswer struct {
	Contract   string `json:"contract"`
	Classifier struct {
		ID      string `json:"id"`
		Version string `json:"version"`
	} `json:"classifier"`
	Findings []struct {
		Scores     map[string]int `json:"scores"`
		Labels     []string       `json:"labels"`
		Redactions []struct {
			Start int    `json:"start"`
			End   int    `json:"end"`
			Label string `json:"label"`
		} `json:"redactions"`
		Unusable bool `json:"unusable"`
	} `json:"findings"`
}

// Inspect posts the segments of one kind and maps the answer to a result.
func (c *Contract) Inspect(ctx context.Context, kind guardrail.Kind, segments []string) (guardrail.Result, error) {
	if _, ok := guardrail.ParseKind(string(kind)); !ok || len(segments) > MaxSegments {
		return guardrail.Result{}, errRequest
	}
	bounded := make([]string, len(segments))
	for i, text := range segments {
		bounded[i] = injection.Bound(text)
	}
	body, err := json.Marshal(contractRequest{Contract: ContractVersion, Kind: string(kind), Segments: bounded})
	if err != nil {
		return guardrail.Result{}, errRequest
	}
	key, err := c.endpoint.key(ctx)
	if err != nil {
		return guardrail.Result{}, err
	}
	raw, err := post(ctx, c.client, c.endpoint.URL, body, "Authorization", "Bearer ", key, maxContractAnswer)
	if err != nil {
		return guardrail.Result{}, err
	}
	var answer contractAnswer
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&answer); err != nil || dec.More() || answer.Contract != ContractVersion || len(answer.Findings) != len(segments) {
		return guardrail.Result{}, errAnswer
	}
	result := guardrail.Result{Classifier: guardrail.Identity{ID: "contract:" + answer.Classifier.ID, Version: answer.Classifier.Version},
		Findings: make([]guardrail.Finding, len(segments))}
	if !result.Classifier.Valid() {
		return guardrail.Result{}, errAnswer
	}
	for i, f := range answer.Findings {
		finding := guardrail.Finding{Scores: f.Scores, Labels: f.Labels, Unusable: f.Unusable}
		for _, r := range f.Redactions {
			finding.Redactions = append(finding.Redactions, guardrail.Redaction{Start: r.Start, End: r.End, Label: r.Label})
		}
		result.Findings[i] = finding
	}
	return result, nil
}
