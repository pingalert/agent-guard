// Package contracts validates public v1 JSON at the boundary before proto3 defaults erase presence.
package contracts

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

var (
	uuidV7                   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	traceID                  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanID                   = regexp.MustCompile(`^[0-9a-f]{16}$`)
	traceparent              = regexp.MustCompile(`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)
	eventType                = regexp.MustCompile(`^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*){1,}$`)
	sensitive                = regexp.MustCompile(`(?i)(secret|token|password|credential|authorization|api[_-]?key|private[_-]?key|bearer\s|-----BEGIN)`)
	credentialValue          = regexp.MustCompile(`(?i)(sk_live_[a-z0-9]{12,}|ghp_[a-z0-9]{16,}|AKIA[0-9A-Z]{16})`)
	printableLabelValue      = regexp.MustCompile(`^[ -~]*$`)
	envelopeRequiredFields   = []string{"version", "action_id", "tenant_id", "principal.id", "principal.type", "purpose", "capability", "resource.type", "resource.id", "environment", "risk.level", "risk.score", "policy.bundle_id", "policy.version", "policy.digest", "trace.trace_id", "trace.span_id", "occurred_at", "idempotency_key"}
	cloudEventRequiredFields = []string{"specversion", "id", "source", "type", "subject", "time", "datacontenttype", "dataschema", "tenantid", "idempotencykey", "traceparent"}
	errorRequiredFields      = []string{"code", "message", "request_id"}
)

func present(data []byte, paths ...string) error {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	for _, path := range paths {
		part := root
		components := strings.Split(path, ".")
		for index, name := range components {
			raw, ok := part[name]
			if !ok || string(raw) == "null" {
				return fmt.Errorf("missing %s", path)
			}
			if index < len(components)-1 {
				if err := json.Unmarshal(raw, &part); err != nil {
					return fmt.Errorf("invalid %s: %w", path, err)
				}
			}
		}
	}
	return nil
}

func nonempty(values ...string) bool {
	for _, value := range values {
		if value == "" {
			return false
		}
	}
	return true
}

func utcTimestamp(value string) bool {
	_, err := time.Parse(time.RFC3339Nano, value)
	return err == nil && strings.HasSuffix(value, "Z")
}

func namedEnum(raw json.RawMessage, names map[string]int32) bool {
	if len(raw) == 0 || raw[0] != '"' {
		return false
	}
	var name string
	if err := json.Unmarshal(raw, &name); err != nil {
		return false
	}
	value, ok := names[name]
	return ok && value != 0
}

// ParseActionEnvelopeJSON enforces required presence and v1 invariants absent from proto3.
func ParseActionEnvelopeJSON(data []byte) (*platformv1.ActionEnvelopeV1, error) {
	if err := present(data, envelopeRequiredFields...); err != nil {
		return nil, err
	}
	var input struct {
		Principal struct {
			Type json.RawMessage `json:"type"`
		} `json:"principal"`
		DelegationChain []struct {
			Type json.RawMessage `json:"type"`
		} `json:"delegation_chain"`
		Risk struct {
			Level json.RawMessage `json:"level"`
			Score json.RawMessage `json:"score"`
		} `json:"risk"`
	}
	if err := json.Unmarshal(data, &input); err != nil {
		return nil, errors.New("invalid action envelope JSON")
	}
	if !namedEnum(input.Principal.Type, platformv1.PrincipalTypeV1_value) || !namedEnum(input.Risk.Level, platformv1.RiskLevelV1_value) {
		return nil, errors.New("invalid canonical action enum")
	}
	for _, principal := range input.DelegationChain {
		if !namedEnum(principal.Type, platformv1.PrincipalTypeV1_value) {
			return nil, errors.New("invalid canonical delegation enum")
		}
	}
	var score uint32
	if len(input.Risk.Score) == 0 || input.Risk.Score[0] < '0' || input.Risk.Score[0] > '9' || json.Unmarshal(input.Risk.Score, &score) != nil {
		return nil, errors.New("invalid canonical risk score")
	}
	var envelope platformv1.ActionEnvelopeV1
	if err := protojson.Unmarshal(data, &envelope); err != nil {
		return nil, errors.New("invalid action envelope JSON")
	}
	if envelope.Version != "1" || !uuidV7.MatchString(envelope.ActionId) || !uuidV7.MatchString(envelope.TenantId) || !uuidV7.MatchString(envelope.Principal.GetId()) || !uuidV7.MatchString(envelope.Resource.GetId()) || !utcTimestamp(envelope.OccurredAt) {
		return nil, errors.New("invalid action envelope identity, version, or timestamp")
	}
	if !nonempty(envelope.Purpose, envelope.Capability, envelope.Resource.GetType(), envelope.Environment, envelope.Policy.GetBundleId(), envelope.Policy.GetVersion(), envelope.Policy.GetDigest(), envelope.IdempotencyKey) || !traceID.MatchString(envelope.Trace.GetTraceId()) || !spanID.MatchString(envelope.Trace.GetSpanId()) {
		return nil, errors.New("invalid action envelope required field")
	}
	if _, ok := platformv1.PrincipalTypeV1_name[int32(envelope.Principal.GetType())]; !ok || envelope.Principal.GetType() == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_UNSPECIFIED {
		return nil, errors.New("invalid principal type")
	}
	for _, principal := range envelope.DelegationChain {
		if principal == nil || !uuidV7.MatchString(principal.Id) {
			return nil, errors.New("invalid delegation principal")
		}
		if _, ok := platformv1.PrincipalTypeV1_name[int32(principal.Type)]; !ok || principal.Type == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_UNSPECIFIED {
			return nil, errors.New("invalid delegation type")
		}
	}
	if envelope.Risk != nil {
		if _, ok := platformv1.RiskLevelV1_name[int32(envelope.Risk.Level)]; !ok || envelope.Risk.Level == platformv1.RiskLevelV1_RISK_LEVEL_V1_UNSPECIFIED || envelope.Risk.GetScore() > 100 {
			return nil, errors.New("invalid risk")
		}
	}
	if len(envelope.Labels) > 32 {
		return nil, errors.New("too many public labels")
	}
	for key, value := range envelope.Labels {
		if len(key) == 0 || len(key) > 64 || len(value) > 256 || !printableLabelValue.MatchString(value) {
			return nil, errors.New("invalid public label size")
		}
		if sensitive.MatchString(key) || sensitive.MatchString(value) || credentialValue.MatchString(value) {
			return nil, errors.New("sensitive label forbidden")
		}
	}
	return &envelope, nil
}

// ParseCloudEventJSON validates the CloudEvents 1.0 envelope and required extensions.
func ParseCloudEventJSON(data []byte) (*platformv1.PlatformCloudEventV1, error) {
	if err := present(data, cloudEventRequiredFields...); err != nil {
		return nil, err
	}
	var event platformv1.PlatformCloudEventV1
	if err := protojson.Unmarshal(data, &event); err != nil {
		return nil, errors.New("invalid CloudEvent JSON")
	}
	source, sourceErr := url.Parse(event.Source)
	schema, schemaErr := url.Parse(event.Dataschema)
	if sourceErr != nil || schemaErr != nil || source == nil || schema == nil {
		return nil, errors.New("invalid CloudEvent URI")
	}
	if event.Specversion != "1.0" || !uuidV7.MatchString(event.Id) || !uuidV7.MatchString(event.Tenantid) || !nonempty(event.Subject, event.Idempotencykey) || !utcTimestamp(event.Time) || event.Datacontenttype != "application/json" || !traceparent.MatchString(event.Traceparent) || strings.Trim(event.Traceparent[3:35], "0") == "" || strings.Trim(event.Traceparent[36:52], "0") == "" || !eventType.MatchString(event.Type) || !(source.Scheme == "urn" && source.Opaque != "" || source.Scheme == "https" && source.Host != "") || schema.Scheme != "https" || schema.Host == "" || !(strings.Contains(schema.Path, "/v1/") || strings.HasSuffix(schema.Path, "-v1.json")) {
		return nil, errors.New("invalid CloudEvents 1.0 attribute")
	}
	return &event, nil
}

// ParseErrorJSON rejects missing, unknown, and sensitive public error attributes.
func ParseErrorJSON(data []byte) (*platformv1.ErrorV1, error) {
	if err := present(data, errorRequiredFields...); err != nil {
		return nil, err
	}
	var input struct {
		Code json.RawMessage `json:"code"`
	}
	if err := json.Unmarshal(data, &input); err != nil || !namedEnum(input.Code, platformv1.ErrorCodeV1_value) {
		return nil, errors.New("invalid canonical error code")
	}
	data, err := withoutErrorExplanation(data)
	if err != nil {
		return nil, err
	}
	var result platformv1.ErrorV1
	if err := protojson.Unmarshal(data, &result); err != nil {
		return nil, errors.New("invalid error JSON")
	}
	if HTTPStatus(result.Code) == 500 || !uuidV7.MatchString(result.RequestId) || !nonempty(result.Message) || sensitive.MatchString(result.Message) || credentialValue.MatchString(result.Message) {
		return nil, errors.New("invalid public error")
	}
	for _, detail := range result.Details {
		if !SafeErrorDetail(detail) {
			return nil, errors.New("sensitive error detail forbidden")
		}
	}
	return &result, nil
}

// errorReasonClasses are the values of the optional ErrorV1 reason_class.
var errorReasonClasses = map[string]bool{
	"policy_denied": true, "kill_engaged": true, "quota": true, "identity": true, "environment": true,
	"approval_required": true, "steered": true, "dependency": true, "tenant_suspended": true,
}

// errorReasonFamilies are the values of the optional ErrorV1 reason_family: the tool gateway's
// five families.
var errorReasonFamilies = map[string]bool{
	"injection_suspected": true, "off_task": true, "peer_chain_invalid": true, "budget": true, "killed": true,
}

// errorReasonCode is the grammar of the optional ErrorV1 reason_code, and errorHexRun a run of
// 16 or more hexadecimal characters, which a code never has (it would be an id or a digest).
var (
	errorReasonCode = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	errorHexRun     = regexp.MustCompile(`[0-9a-f]{16,}`)
)

// withoutErrorExplanation validates the four optional ErrorV1 fields the generated message does not
// have yet (decision_id and reason_class, reason_family and reason_code,: error.proto is
// deferred until a buf toolchain exists) and returns the body without them. A decision_id that is not a
// UUIDv7, a reason_class or reason_family outside its closed set, or a reason_code outside its grammar,
// refused by SafeErrorDetail or holding a hexadecimal run is refused; any other unknown field still is, by
// the protojson decode that follows.
func withoutErrorExplanation(data []byte) ([]byte, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, errors.New("invalid error JSON")
	}
	_, id := root["decision_id"]
	_, class := root["reason_class"]
	_, family := root["reason_family"]
	_, code := root["reason_code"]
	if !id && !class && !family && !code {
		return data, nil
	}
	if raw, ok := root["decision_id"]; ok {
		var value string
		if json.Unmarshal(raw, &value) != nil || !uuidV7.MatchString(value) {
			return nil, errors.New("invalid error decision_id")
		}
		delete(root, "decision_id")
	}
	if raw, ok := root["reason_class"]; ok {
		var value string
		if json.Unmarshal(raw, &value) != nil || !errorReasonClasses[value] {
			return nil, errors.New("invalid error reason_class")
		}
		delete(root, "reason_class")
	}
	if raw, ok := root["reason_family"]; ok {
		var value string
		if json.Unmarshal(raw, &value) != nil || !errorReasonFamilies[value] {
			return nil, errors.New("invalid error reason_family")
		}
		delete(root, "reason_family")
	}
	if raw, ok := root["reason_code"]; ok {
		var value string
		if json.Unmarshal(raw, &value) != nil || !errorReasonCode.MatchString(value) || !SafeErrorDetail(value) || errorHexRun.MatchString(value) {
			return nil, errors.New("invalid error reason_code")
		}
		delete(root, "reason_code")
	}
	return json.Marshal(root)
}

// SafeErrorDetail reports whether ParseErrorJSON accepts detail as an ErrorV1 detail: no
// sensitive word and no credential shape. A producer uses it to choose an encoding for a value
// it has already screened (the Tool Gateway's steer details); it is the parser's own
// check, not a weaker one.
func SafeErrorDetail(detail string) bool {
	return !sensitive.MatchString(detail) && !credentialValue.MatchString(detail)
}

// HTTPStatus maps known contract errors; unknown codes fail closed as 500.
func HTTPStatus(code platformv1.ErrorCodeV1) int {
	switch code {
	case platformv1.ErrorCodeV1_ERROR_CODE_V1_INVALID_ARGUMENT:
		return 400
	case platformv1.ErrorCodeV1_ERROR_CODE_V1_UNAUTHENTICATED:
		return 401
	case platformv1.ErrorCodeV1_ERROR_CODE_V1_PERMISSION_DENIED:
		return 403
	case platformv1.ErrorCodeV1_ERROR_CODE_V1_NOT_FOUND:
		return 404
	case platformv1.ErrorCodeV1_ERROR_CODE_V1_ALREADY_EXISTS:
		return 409
	case platformv1.ErrorCodeV1_ERROR_CODE_V1_FAILED_PRECONDITION:
		return 412
	case platformv1.ErrorCodeV1_ERROR_CODE_V1_RESOURCE_EXHAUSTED:
		return 429
	case platformv1.ErrorCodeV1_ERROR_CODE_V1_UNAVAILABLE:
		return 503
	default:
		return 500
	}
}
