package policy

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Steer. A policy may answer "steer" with an approved alternative instead of a plain deny:
//
//	decision := {"outcome": "steer", "reasons": [...], "obligations": [],
//	             "steer": {"tool": "<tool id>", "reason": "<text>", "args": {<optional replacement arguments>}}}
//
// The original call never runs. Decide accepts the steer only when the alternative is well
// formed and Input.SteerTarget says the calling agent is entitled to that tool; anything else
// is a deny, so a policy can never use a steer to point a caller at a tool it may not call:
//
//	no steer object, no tool, args that are not an object or too large   deny steer_invalid
//	an args key or string value, or a reason, that looks sensitive
//	(sensitiveInput; an args key in SteerArgKeys excepted)                deny steer_invalid
//	a tool that is not a capability name, or that the caller is not
//	entitled to (or no SteerTarget at all)                                deny steer_target_not_allowed
//	the entitlement could not be read                                     deny evaluator_error
//
// An accepted steer carries Reasons ["steer"], the policy's reason text (bounded; dropped when
// it is not plain text) and the alternative. The alternative is only advice: the caller must
// still invoke it through the gateway, where it is decided afresh.
//
// Screening. The gateway hands the tool, the reason
// and the args to the agent as ErrorV1.details, and contracts.ParseErrorJSON rejects any detail
// with a sensitive word or a credential shape. The evaluator refuses the whole steer
// (steer_invalid) when anything that could carry a credential looks sensitive (sensitiveInput,
// which matches everything that check does and more): the reason, and every string value of
// the args at any depth. Two kinds of name are not screened that way, because they cannot carry
// a credential the policy author did not already publish:
//
//   - the tool id: it must be a member of the tenant's tool registry that the caller is entitled
//     to (SteerTarget), so it is a name the registry already holds, not free text; a tool such as
//     auth.token_refresh can be a steer target.
//   - an args key: it must look clean or be one of SteerArgKeys, ordinary model parameter names
//     that contain a sensitive word (max_tokens, ...); any other key that looks sensitive (api_key,
//     password, ...) still refuses the steer.
//
// A tool or args JSON that the details check would reject is then encoded by the gateway
// (hex, tool_hex= and args_json_hex=; internal/exec/toolgw/steer.go), so an accepted steer is
// still always a valid ErrorV1 and ParseErrorJSON is not weakened.

// OutcomeSteer is the policy outcome of a steer.
const OutcomeSteer = "steer"

// Reasons of a steer and of a refused steer.
const (
	ReasonSteer                 = "steer"
	ReasonSteerTargetNotAllowed = "steer_target_not_allowed"
	ReasonSteerInvalid          = "steer_invalid"
)

const (
	// MaxSteerToolBytes is the tool registry's bound on a capability name.
	MaxSteerToolBytes = 128
	// MaxSteerReasonRunes bounds the reason text a steer carries.
	MaxSteerReasonRunes = 256
	// MaxSteerArgsBytes bounds the replacement arguments, as JSON.
	MaxSteerArgsBytes = 16 << 10
)

// steerTool is the tool registry's capability name grammar (governance 0002 tools_name_format).
var steerTool = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`)

// SteerArgKeys are the argument names a steer may carry although they contain a sensitive word:
// model parameter names, never a place for a credential. The match is exact.
var SteerArgKeys = []string{"max_tokens", "max_input_tokens", "max_output_tokens", "max_completion_tokens", "max_new_tokens",
	"min_tokens", "token_limit", "token_budget"}

// maxSteerArgsDepth bounds how deep screenArgs walks (the args are at most MaxSteerArgsBytes).
const maxSteerArgsDepth = 32

// screenArgs reports whether a decoded args value is clean: every object key looks clean or is
// one of SteerArgKeys, every string looks clean, at any depth (arrays and objects included).
func screenArgs(value any, depth int) bool {
	if depth > maxSteerArgsDepth {
		return false
	}
	switch v := value.(type) {
	case map[string]any:
		for key, item := range v {
			if sensitiveInput.MatchString(key) && !slices.Contains(SteerArgKeys, key) {
				return false
			}
			if !screenArgs(item, depth+1) {
				return false
			}
		}
	case []any:
		for _, item := range v {
			if !screenArgs(item, depth+1) {
				return false
			}
		}
	case string:
		return !sensitiveInput.MatchString(v)
	}
	return true
}

// Alternative is the tool a steer points at and, optionally, the arguments to call it with.
type Alternative struct {
	Tool string `json:"tool"`
	// Args is a JSON object, or empty when the policy named none.
	Args json.RawMessage `json:"args,omitempty"`
}

// steerDecision turns the "steer" member of a decision whose outcome is steer into the
// decision Decide returns.
func steerDecision(ctx context.Context, bundle Bundle, value any, input Input) Decision {
	spec, ok := value.(map[string]any)
	if !ok {
		return denied(bundle, ReasonSteerInvalid)
	}
	tool, _ := spec["tool"].(string)
	if tool == "" {
		return denied(bundle, ReasonSteerInvalid)
	}
	var args json.RawMessage
	if raw, present := spec["args"]; present && raw != nil {
		object, isObject := raw.(map[string]any)
		if !isObject {
			return denied(bundle, ReasonSteerInvalid)
		}
		encoded, err := json.Marshal(object)
		if err != nil || len(encoded) > MaxSteerArgsBytes || !screenArgs(object, 0) {
			return denied(bundle, ReasonSteerInvalid)
		}
		args = encoded
	}
	reason, reasonOK := steerReason(spec["reason"])
	if !reasonOK {
		return denied(bundle, ReasonSteerInvalid)
	}
	// The tool id is not screened as text: it is accepted only as a registry member the caller
	// is entitled to (below),.
	if len(tool) > MaxSteerToolBytes || !steerTool.MatchString(tool) || input.SteerTarget == nil {
		return denied(bundle, ReasonSteerTargetNotAllowed)
	}
	entitled, err := input.SteerTarget(ctx, tool)
	if err != nil {
		return denied(bundle, "evaluator_error")
	}
	if !entitled {
		return denied(bundle, ReasonSteerTargetNotAllowed)
	}
	return Decision{
		DecisionID:  newDecisionID(),
		Outcome:     OutcomeSteer,
		Reasons:     []string{ReasonSteer},
		Obligations: []string{},
		Bundle:      bundle,
		Reason:      reason,
		Alternative: &Alternative{Tool: tool, Args: args},
	}
}

// steerReason keeps the policy's reason when it is plain text: trimmed, at most
// MaxSteerReasonRunes and no control character; anything else is dropped (""), and the steer
// stands. A reason that looks sensitive is not dropped but refused (ok false): the steer is
// then denied steer_invalid.
func steerReason(value any) (reason string, ok bool) {
	text, _ := value.(string)
	text = strings.TrimSpace(text)
	if text == "" || !utf8.ValidString(text) {
		return "", true
	}
	if sensitiveInput.MatchString(text) {
		return "", false
	}
	for _, r := range text {
		if unicode.IsControl(r) {
			return "", true
		}
	}
	if utf8.RuneCountInString(text) > MaxSteerReasonRunes {
		text = string([]rune(text)[:MaxSteerReasonRunes])
	}
	return text, true
}
