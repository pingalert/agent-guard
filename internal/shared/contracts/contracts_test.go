package contracts

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name + ".golden.json")
	if err != nil {
		t.Fatal(err)
	}
	return bytes.TrimSpace(data)
}

func TestActionEnvelopeJSONGolden(t *testing.T) {
	data := fixture(t, "action_envelope_v1")
	envelope, err := ParseActionEnvelopeJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	got, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	assertCanonicalJSON(t, got, data)
	defaultJSON, err := protojson.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	assertCanonicalJSON(t, defaultJSON, data)
}

func TestZeroRiskScoreRoundTrip(t *testing.T) {
	golden := []byte(strings.Replace(string(fixture(t, "action_envelope_v1")), `"score":10`, `"score":0`, 1))
	envelope, err := ParseActionEnvelopeJSON(golden)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := protojson.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	assertCanonicalJSON(t, encoded, golden)
	if _, err := ParseActionEnvelopeJSON(encoded); err != nil {
		t.Fatalf("explicit zero lost: %v", err)
	}
}

func TestCredentialValuesRejected(t *testing.T) {
	for _, value := range []string{"sk_live_1234567890123456", "ghp_12345678901234567890", "AKIA1234567890ABCDEF", "-----BEGIN PRIVATE KEY-----", "Bearer eyJhbGciOiJIUzI1NiJ9.sig"} {
		t.Run(value[:min(len(value), 8)], func(t *testing.T) {
			envelope := strings.Replace(string(fixture(t, "action_envelope_v1")), `"team":"quality"`, `"team":`+stringJSON(t, value), 1)
			if _, err := ParseActionEnvelopeJSON([]byte(envelope)); err == nil {
				t.Fatal("credential value accepted as label")
			}
			publicError := strings.Replace(string(fixture(t, "error_v1")), `"missing tenant_id"`, stringJSON(t, value), 1)
			if _, err := ParseErrorJSON([]byte(publicError)); err == nil {
				t.Fatal("credential value accepted as public detail")
			}
		})
	}
	for _, value := range []string{strings.Repeat("a", 257), "safe"} {
		labels := `"team":` + stringJSON(t, value)
		envelope := strings.Replace(string(fixture(t, "action_envelope_v1")), `"team":"quality"`, labels, 1)
		_, err := ParseActionEnvelopeJSON([]byte(envelope))
		if (err != nil) != (len(value) > 256) {
			t.Fatalf("label length %d: %v", len(value), err)
		}
	}
}

func TestLabelValueASCIIWireBound(t *testing.T) {
	golden := string(fixture(t, "action_envelope_v1"))
	for _, tc := range []struct {
		name, value string
		valid       bool
	}{
		{"ascii_256", strings.Repeat("a", 256), true},
		{"ascii_257", strings.Repeat("a", 257), false},
		{"non_ascii", "é", false},
		{"control_newline", "line\nbreak", false},
		{"control_del", "\x7f", false},
		{"printable_space", " ", true},
		{"empty", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.Replace(golden, `"team":"quality"`, `"team":`+stringJSON(t, tc.value), 1)
			if input == golden {
				t.Fatal("label mutation not applied")
			}
			_, err := ParseActionEnvelopeJSON([]byte(input))
			if (err == nil) != tc.valid {
				t.Fatalf("label value %q: valid=%t, err=%v", tc.value, tc.valid, err)
			}
		})
	}
}

func TestPublishedMinimumStringLength(t *testing.T) {
	envelope := string(fixture(t, "action_envelope_v1"))
	publicError := string(fixture(t, "error_v1"))
	for _, tc := range []struct {
		name, source, original, prefix string
		parse                          func([]byte) error
	}{
		{"purpose", envelope, `"purpose":"evaluate"`, `"purpose":`, func(data []byte) error { _, err := ParseActionEnvelopeJSON(data); return err }},
		{"resource_type", envelope, `"resource":{"type":"dataset"`, `"resource":{"type":`, func(data []byte) error { _, err := ParseActionEnvelopeJSON(data); return err }},
		{"message", publicError, `"message":"Invalid action envelope"`, `"message":`, func(data []byte) error { _, err := ParseErrorJSON(data); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, value := range []struct {
				encoded string
				valid   bool
			}{{`" "`, true}, {`""`, false}} {
				input := strings.Replace(tc.source, tc.original, tc.prefix+value.encoded, 1)
				if input == tc.source {
					t.Fatal("minLength mutation not applied")
				}
				if err := tc.parse([]byte(input)); (err == nil) != value.valid {
					t.Fatalf("input %s: valid=%t, err=%v", input, value.valid, err)
				}
			}
		})
	}
}

func TestErrorMessageCredentialValuesRejected(t *testing.T) {
	golden := string(fixture(t, "error_v1"))
	if _, err := ParseErrorJSON([]byte(golden)); err != nil {
		t.Fatalf("benign public error rejected: %v", err)
	}
	for _, value := range []string{"sk_live_1234567890123456", "ghp_12345678901234567890"} {
		t.Run(value[:3], func(t *testing.T) {
			message := strings.Replace(golden, `"message":"Invalid action envelope"`, `"message":`+stringJSON(t, value), 1)
			if message == golden {
				t.Fatal("credential mutation not applied")
			}
			if _, err := ParseErrorJSON([]byte(message)); err == nil {
				t.Fatal("credential value accepted as public error message")
			}
		})
	}
}

func TestCanonicalPublicJSONTypes(t *testing.T) {
	envelope := string(fixture(t, "action_envelope_v1"))
	for name, pair := range map[string][2]string{
		"principal_known_number":  {`"type":"PRINCIPAL_TYPE_V1_USER"`, `"type":1`},
		"delegation_known_number": {`"purpose":"evaluate"`, `"delegation_chain":[{"id":"018f7777-7777-7777-8777-777777777779","type":1}],"purpose":"evaluate"`},
		"risk_known_number":       {`"level":"RISK_LEVEL_V1_LOW"`, `"level":1`},
		"quoted_risk_score":       {`"score":10`, `"score":"10"`},
	} {
		t.Run(name, func(t *testing.T) {
			mutant := strings.Replace(envelope, pair[0], pair[1], 1)
			if mutant == envelope {
				t.Fatal("type mutation not applied")
			}
			if _, err := ParseActionEnvelopeJSON([]byte(mutant)); err == nil {
				t.Fatal("noncanonical input accepted")
			}
		})
	}
	errorGolden := string(fixture(t, "error_v1"))
	numericCode := strings.Replace(errorGolden, `"code":"ERROR_CODE_V1_INVALID_ARGUMENT"`, `"code":1`, 1)
	if numericCode == errorGolden {
		t.Fatal("error code mutation not applied")
	}
	if _, err := ParseErrorJSON([]byte(numericCode)); err == nil {
		t.Fatal("numeric error enum accepted")
	}
	if _, err := ParseActionEnvelopeJSON([]byte(envelope)); err != nil {
		t.Fatalf("canonical envelope rejected: %v", err)
	}
	if _, err := ParseErrorJSON([]byte(errorGolden)); err != nil {
		t.Fatalf("canonical error rejected: %v", err)
	}
}

func TestPublicLabelCountLimit(t *testing.T) {
	labels := map[string]string{}
	for i := range 33 {
		labels["label_"+string(rune('a'+i))] = "safe"
	}
	data, err := json.Marshal(labels)
	if err != nil {
		t.Fatal(err)
	}
	envelope := strings.Replace(string(fixture(t, "action_envelope_v1")), `"labels":{"team":"quality"}`, `"labels":`+string(data), 1)
	if _, err := ParseActionEnvelopeJSON([]byte(envelope)); err == nil {
		t.Fatal("unbounded label map accepted")
	}
}

func stringJSON(t *testing.T, value string) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestCloudEventJSONGolden(t *testing.T) {
	data := fixture(t, "platform_cloud_event_v1")
	event, err := ParseCloudEventJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	got, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	assertCanonicalJSON(t, got, data)
}

func TestOpenAPIMatchesProto(t *testing.T) {
	data, err := os.ReadFile("../../../api/openapi/platform-v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkOpenAPI(data); err != nil {
		t.Fatal(err)
	}
	for name, pair := range map[string][2]string{
		"required_tenant":             {"action_id, tenant_id, principal", "action_id, principal"},
		"tenant_type":                 {"tenant_id: {type: string", "tenant_id: {type: integer"},
		"enum_value":                  {"RISK_LEVEL_V1_HIGH]", "RISK_LEVEL_V1_UNKNOWN]"},
		"action_version_const":        {"version: {type: string, const: '1'}", "version: {type: string, const: '2'}"},
		"event_specversion_const":     {"specversion: {type: string, const: '1.0'}", "specversion: {type: string, const: '1.1'}"},
		"event_content_type_const":    {"datacontenttype: {type: string, const: application/json}", "datacontenttype: {type: string, const: text/plain}"},
		"score_minimum":               {"score: {type: integer, minimum: 0, maximum: 100}", "score: {type: integer, minimum: 1, maximum: 100}"},
		"score_maximum":               {"score: {type: integer, minimum: 0, maximum: 100}", "score: {type: integer, minimum: 0, maximum: 101}"},
		"uuid_format":                 {"id: {type: string, format: uuid, pattern:", "id: {type: string, format: uri, pattern:"},
		"uuidv7_pattern":              {"pattern: '^[0-9a-f]{8}-[0-9a-f]{4}-7", "pattern: '^[0-9a-f]{8}-[0-9a-f]{4}-4"},
		"traceparent_pattern":         {"traceparent: {type: string, pattern: '^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$'}", "traceparent: {type: string, pattern: '^01-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$'}"},
		"object_open":                 {"additionalProperties: false", "additionalProperties: true"},
		"label_max_removed":           {", maxLength: 256}", "}"},
		"label_max_512":               {"maxLength: 256", "maxLength: 512"},
		"label_ascii_pattern_removed": {"pattern: '^[ -~]*$', ", ""},
		"label_ascii_pattern_relaxed": {"pattern: '^[ -~]*$'", "pattern: '.*'"},
		"purpose_min_removed":         {"purpose: {type: string, minLength: 1}", "purpose: {type: string}"},
		"purpose_min_zero":            {"purpose: {type: string, minLength: 1}", "purpose: {type: string, minLength: 0}"},
		"message_min_removed":         {"message: {type: string, minLength: 1}", "message: {type: string}"},
		"message_min_zero":            {"message: {type: string, minLength: 1}", "message: {type: string, minLength: 0}"},
	} {
		t.Run(name, func(t *testing.T) {
			components := bytes.Index(data, []byte("\ncomponents:\n"))
			if components < 0 {
				t.Fatal("components section not found")
			}
			mutant := []byte(string(data[:components]) + strings.Replace(string(data[components:]), pair[0], pair[1], 1))
			if bytes.Equal(mutant, data) {
				t.Fatal("mutation not applied")
			}
			if err := checkOpenAPI(mutant); err == nil {
				t.Fatal("OpenAPI contract drift accepted")
			}
		})
	}
}

func assertCanonicalJSON(t *testing.T, generated, golden []byte) {
	t.Helper()
	// protojson deliberately randomizes optional whitespace; preserve exact keys, order and values.
	var compact bytes.Buffer
	if err := json.Compact(&compact, generated); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(compact.Bytes(), golden) {
		t.Fatalf("canonical golden mismatch:\n got %s\nwant %s", compact.Bytes(), golden)
	}
}

func TestEnvelopeRequiredFields(t *testing.T) {
	valid := fixture(t, "action_envelope_v1")
	for _, field := range []string{"version", "action_id", "tenant_id", "principal", "purpose", "capability", "resource", "environment", "risk", "policy", "trace", "occurred_at", "idempotency_key"} {
		t.Run("missing_"+field, func(t *testing.T) {
			removed := removeField(t, valid, field)
			if _, err := ParseActionEnvelopeJSON(removed); err == nil {
				t.Fatalf("missing %s accepted", field)
			}
		})
	}
	for name, replacement := range map[string]string{
		"unknown_principal_enum": `"type":"NOT_A_PRINCIPAL"`,
		"invalid_uuid_version":   `"action_id":"018f7777-7777-4777-8777-777777777777"`,
		"non_utc_time":           `"occurred_at":"2026-09-26T11:00:00+02:00"`,
		"secret_label":           `"labels":{"token":"raw-credential"}`,
		"unknown_numeric_enum":   `"type":999`,
	} {
		t.Run(name, func(t *testing.T) {
			original := map[string]string{
				"unknown_principal_enum": `"type":"PRINCIPAL_TYPE_V1_USER"`,
				"invalid_uuid_version":   `"action_id":"018f7777-7777-7777-8777-777777777777"`,
				"non_utc_time":           `"occurred_at":"2026-09-26T09:00:00Z"`,
				"secret_label":           `"labels":{"team":"quality"}`,
				"unknown_numeric_enum":   `"type":"PRINCIPAL_TYPE_V1_USER"`,
			}[name]
			if _, err := ParseActionEnvelopeJSON([]byte(strings.Replace(string(valid), original, replacement, 1))); err == nil {
				t.Fatalf("%s accepted", name)
			}
		})
	}
	t.Run("camelcase_optional_key", func(t *testing.T) {
		data := []byte(strings.Replace(string(valid), `"purpose":"evaluate"`, `"delegationChain":[],"purpose":"evaluate"`, 1))
		if _, err := ParseActionEnvelopeJSON(data); err == nil {
			t.Fatal("camelCase optional key accepted")
		}
	})
	for _, path := range []string{"principal.id", "principal.type", "resource.id", "resource.type", "risk.level", "risk.score", "policy.bundle_id", "policy.version", "policy.digest", "trace.trace_id", "trace.span_id"} {
		t.Run("missing_"+path, func(t *testing.T) {
			if _, err := ParseActionEnvelopeJSON(removeNestedField(t, valid, path)); err == nil {
				t.Fatalf("missing %s accepted", path)
			}
		})
	}
}

func TestCloudEventInvalid(t *testing.T) {
	valid := fixture(t, "platform_cloud_event_v1")
	for _, field := range []string{"specversion", "id", "source", "type", "subject", "time", "datacontenttype", "dataschema", "tenantid", "idempotencykey", "traceparent"} {
		t.Run("missing_"+field, func(t *testing.T) {
			if _, err := ParseCloudEventJSON(removeField(t, valid, field)); err == nil {
				t.Fatalf("missing %s accepted", field)
			}
		})
	}
	for name, pair := range map[string][2]string{
		"specversion":     {`"specversion":"1.0"`, `"specversion":"0.3"`},
		"source":          {`"source":"urn:platform:quality"`, `"source":"http://example.com"`},
		"type":            {`"type":"com.example.platform.action.v1"`, `"type":"not-reverse-dns"`},
		"time":            {`"time":"2026-09-26T09:00:00Z"`, `"time":"2026-09-26T11:00:00+02:00"`},
		"dataschema":      {`"dataschema":"https://example.com/schemas/platform/v1/action.json"`, `"dataschema":"https://example.com/schemas/action.json"`},
		"datacontenttype": {`"datacontenttype":"application/json"`, `"datacontenttype":"text/plain"`},
		"traceparent":     {`"traceparent":"00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"`, `"traceparent":"broken"`},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseCloudEventJSON([]byte(strings.Replace(string(valid), pair[0], pair[1], 1))); err == nil {
				t.Fatalf("invalid %s accepted", name)
			}
		})
	}
	for name, pair := range map[string][2]string{
		"zero_trace_id": {`0123456789abcdef0123456789abcdef-0123456789abcdef-01`, `00000000000000000000000000000000-0123456789abcdef-01`},
		"zero_span_id":  {`0123456789abcdef-0123456789abcdef-01`, `0123456789abcdef-0000000000000000-01`},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseCloudEventJSON([]byte(strings.Replace(string(valid), pair[0], pair[1], 1))); err == nil {
				t.Fatal("all-zero W3C trace attribute accepted")
			}
		})
	}
	for name, pair := range map[string][2]string{
		"short_reverse_dns": {`"type":"com.example.platform.action.v1"`, `"type":"com.example"`},
		"suffix_dataschema": {`"dataschema":"https://example.com/schemas/platform/v1/action.json"`, `"dataschema":"https://example.com/schemas/action-v1.json"`},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseCloudEventJSON([]byte(strings.Replace(string(valid), pair[0], pair[1], 1))); err != nil {
				t.Fatalf("valid CloudEvent rejected: %v", err)
			}
		})
	}
}

func TestMalformedJSONRejected(t *testing.T) {
	valid := fixture(t, "action_envelope_v1")
	for name, data := range map[string][]byte{
		"duplicate_key":     []byte(strings.Replace(string(valid), `"version":"1"`, `"version":"1","version":"1"`, 1)),
		"unknown_field":     []byte(strings.Replace(string(valid), `"version":"1"`, `"alien":"value","version":"1"`, 1)),
		"wrong_nested_type": []byte(strings.Replace(string(valid), `"principal":{"id":"018f7777-7777-7777-8777-777777777779"`, `"principal":{"id":123`, 1)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseActionEnvelopeJSON(data); err == nil {
				t.Fatal("malformed JSON accepted")
			}
		})
	}
}

func TestErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		code   platformv1.ErrorCodeV1
		status int
	}{
		{platformv1.ErrorCodeV1_ERROR_CODE_V1_INVALID_ARGUMENT, 400},
		{platformv1.ErrorCodeV1_ERROR_CODE_V1_UNAUTHENTICATED, 401},
		{platformv1.ErrorCodeV1_ERROR_CODE_V1_PERMISSION_DENIED, 403},
		{platformv1.ErrorCodeV1_ERROR_CODE_V1_NOT_FOUND, 404},
		{platformv1.ErrorCodeV1_ERROR_CODE_V1_ALREADY_EXISTS, 409},
		{platformv1.ErrorCodeV1_ERROR_CODE_V1_FAILED_PRECONDITION, 412},
		{platformv1.ErrorCodeV1_ERROR_CODE_V1_RESOURCE_EXHAUSTED, 429},
		{platformv1.ErrorCodeV1_ERROR_CODE_V1_UNAVAILABLE, 503},
	} {
		if got := HTTPStatus(tc.code); got != tc.status {
			t.Errorf("%s: got %d, want %d", tc.code, got, tc.status)
		}
	}
	if HTTPStatus(platformv1.ErrorCodeV1(999)) != 500 {
		t.Fatal("unknown error code must fail closed")
	}
	publicError, err := ParseErrorJSON(fixture(t, "error_v1"))
	if err != nil {
		t.Fatal(err)
	}
	serialized, err := protojson.Marshal(publicError)
	if err != nil {
		t.Fatal(err)
	}
	assertCanonicalJSON(t, serialized, fixture(t, "error_v1"))
}

func removeField(t *testing.T, data []byte, field string) []byte {
	t.Helper()
	return removeNestedField(t, data, field)
}

func removeNestedField(t *testing.T, data []byte, path string) []byte {
	t.Helper()
	// A raw JSON map preserves protobuf field spellings while removing presence entirely.
	var value map[string]any
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(path, ".")
	current := value
	for _, part := range parts[:len(parts)-1] {
		current = current[part].(map[string]any)
	}
	delete(current, parts[len(parts)-1])
	result, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return result
}
