package policy

import (
	"context"
	"regexp"
	"strings"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

var sensitiveInput = regexp.MustCompile(`(?i)(secret|token|password|credential|authorization|api[_-]?key|private[_-]?key|bearer\s|-----BEGIN|sk_live_|gh[pousr]_|github_pat_|xox[baprs]-|ya29\.|AKIA[0-9A-Z]{16})`)

type Input struct {
	Principal       Principal         `json:"principal"`
	DelegationChain []Principal       `json:"delegation_chain,omitempty"`
	Purpose         string            `json:"purpose,omitempty"`
	Capability      string            `json:"capability,omitempty"`
	Resource        Resource          `json:"resource"`
	Environment     string            `json:"environment,omitempty"`
	Classification  []string          `json:"classification,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
	Risk            Risk              `json:"risk"`
	// Autonomy is set only by the Tool Gateway autonomy gate,
	// for the separate data.platform.autonomy.decision entrypoint. InputFromEnvelope never
	// fills it, so no envelope, label or caller input can supply it, and the first OPA gate
	// (data.platform.authz) never sees it.
	Autonomy *AutonomyInput `json:"autonomy,omitempty"`
	// SteerTarget is set only by the Tool Gateway: it answers whether the alternative
	// tool of a steer is one the calling agent is entitled to. It is never part of the policy
	// document, and InputFromEnvelope never sets it. nil: no tool is, so every steer is denied
	// steer_target_not_allowed (fail closed).
	SteerTarget func(ctx context.Context, tool string) (bool, error) `json:"-"`
	// History is set only by the Tool Gateway (history.go): the last actions of the calling
	// agent, read from the decision log, oldest first, at most MaxHistory. InputFromEnvelope
	// never sets it. nil is absent (no agent identity the gateway could read a history for); an
	// empty, non-nil history is present as [] (a proven agent with no action in the window).
	History []HistoryEntry `json:"history,omitzero"`
	// InstructionSource and Intent are set only by the Tool Gateway (S3, instruction.go): where
	// each message segment of the call came from, its authority and injection score, and what
	// the trusted instruction asked for. InputFromEnvelope never sets them.
	InstructionSource *InstructionSource `json:"instruction_source,omitempty"`
	Intent            *Intent            `json:"intent,omitempty"`
	sensitiveDropped  bool
}

// AutonomyInput is the trusted autonomy state of one Tool Gateway call: the L3/L4 label of
// the l4-autonomy-v1 pack, the operator-declared high_consequence flag and the verified
// server-side maker-checker decision ("approved" or "absent").
type AutonomyInput struct {
	Enabled              bool   `json:"enabled"`
	Label                string `json:"label"`
	Pack                 string `json:"pack"`
	HighConsequence      bool   `json:"high_consequence"`
	MakerCheckerRequired bool   `json:"maker_checker_required"`
	MakerCheckerDecision string `json:"maker_checker_decision"`
}

type Principal struct {
	ID   string `json:"id,omitempty"`
	Type string `json:"type,omitempty"`
}

type Resource struct {
	Type string `json:"type,omitempty"`
	ID   string `json:"id,omitempty"`
}

type Risk struct {
	Level string `json:"level,omitempty"`
	Score uint32 `json:"score"`
}

func InputFromEnvelope(envelope *platformv1.ActionEnvelopeV1) Input {
	if envelope == nil {
		return Input{}
	}
	input := Input{
		Purpose:     cleanAuthorization(envelope.GetPurpose()),
		Capability:  cleanAuthorization(envelope.GetCapability()),
		Environment: cleanAuthorization(envelope.GetEnvironment()),
		Risk: Risk{
			Level: envelope.GetRisk().GetLevel().String(),
			Score: envelope.GetRisk().GetScore(),
		},
	}
	if envelope.GetPrincipal() != nil {
		input.Principal = Principal{ID: envelope.GetPrincipal().GetId(), Type: envelope.GetPrincipal().GetType().String()}
	}
	if envelope.GetResource() != nil {
		input.Resource = Resource{Type: cleanAuthorization(envelope.GetResource().GetType()), ID: envelope.GetResource().GetId()}
	}
	for _, classification := range envelope.GetClassification() {
		if clean := cleanAuthorization(classification); clean != "" {
			input.Classification = append(input.Classification, clean)
		} else if classification != "" {
			input.sensitiveDropped = true
		}
	}
	for _, principal := range envelope.GetDelegationChain() {
		if principal == nil {
			continue
		}
		input.DelegationChain = append(input.DelegationChain, Principal{ID: principal.GetId(), Type: principal.GetType().String()})
	}
	labels := map[string]string{}
	for key, value := range envelope.GetLabels() {
		if sensitiveInput.MatchString(key) || sensitiveInput.MatchString(value) {
			input.sensitiveDropped = true
			continue
		}
		labels[key] = value
	}
	if len(labels) > 0 {
		input.Labels = labels
	}
	return input
}

// Storable reports whether the input may be kept as it is (the decision log's replay input):
// nothing sensitive was dropped from it and nothing in it looks like a credential. Decide denies
// such an input (secret_in_input) before any policy runs, and it is never written anywhere.
// History tools are scanned with the credential patterns only (historyCredential), not the
// sensitive-word list, so a history holding vault.read_secret stays storable.
func (input Input) Storable() bool {
	return !input.sensitiveDropped && !sensitivePolicyInput(input) && input.Autonomy == nil && !historyCredential(input.History)
}

func cleanAuthorization(value string) string {
	if sensitiveInput.MatchString(value) {
		return ""
	}
	return value
}

func safeText(value string) string {
	if value == "" || sensitiveInput.MatchString(value) || strings.Contains(strings.ToLower(value), "tenant") {
		return "sanitized"
	}
	return value
}
