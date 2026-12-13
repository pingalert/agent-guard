package contracts

import (
	"fmt"
	"slices"
	"strings"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"google.golang.org/protobuf/reflect/protoreflect"
	"gopkg.in/yaml.v3"
)

type openAPIField struct {
	Type                 string        `yaml:"type"`
	Ref                  string        `yaml:"$ref"`
	Enum                 []string      `yaml:"enum"`
	Items                *openAPIField `yaml:"items"`
	AdditionalProperties yaml.Node     `yaml:"additionalProperties"`
	Const                string        `yaml:"const"`
	Format               string        `yaml:"format"`
	Pattern              string        `yaml:"pattern"`
	Minimum              *int          `yaml:"minimum"`
	Maximum              *int          `yaml:"maximum"`
	MaxProperties        *int          `yaml:"maxProperties"`
	MinLength            *int          `yaml:"minLength"`
	MaxLength            *int          `yaml:"maxLength"`
}

type openAPISchema struct {
	Type                 string                  `yaml:"type"`
	Required             []string                `yaml:"required"`
	Properties           map[string]openAPIField `yaml:"properties"`
	AdditionalProperties yaml.Node               `yaml:"additionalProperties"`
}

func checkOpenAPI(data []byte) error {
	var document struct {
		Components struct {
			Schemas map[string]openAPISchema `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		return err
	}
	required := map[string][]string{
		"PlatformCloudEventV1": cloudEventRequiredFields,
		"ErrorV1":              errorRequiredFields,
	}
	nested := map[string]string{"principal": "PrincipalRefV1", "resource": "ResourceRefV1", "risk": "RiskRefV1", "policy": "PolicyRefV1", "trace": "TraceContextV1"}
	for _, path := range envelopeRequiredFields {
		parts := strings.SplitN(path, ".", 2)
		if len(parts) == 1 {
			required["ActionEnvelopeV1"] = append(required["ActionEnvelopeV1"], path)
		} else {
			owner, ok := nested[parts[0]]
			if !ok {
				return fmt.Errorf("unmapped validator field %s", path)
			}
			required["ActionEnvelopeV1"] = append(required["ActionEnvelopeV1"], parts[0])
			required[owner] = append(required[owner], parts[1])
		}
	}
	required["ActionEnvelopeV1"] = slices.Compact(required["ActionEnvelopeV1"])
	files := []protoreflect.FileDescriptor{platformv1.File_platform_v1_envelope_proto, platformv1.File_platform_v1_error_proto, platformv1.File_platform_v1_event_proto}
	count := 0
	for _, file := range files {
		for i := range file.Messages().Len() {
			message := file.Messages().Get(i)
			name := string(message.Name())
			count++
			schema, ok := document.Components.Schemas[name]
			if !ok || schema.Type != "object" {
				return fmt.Errorf("missing object schema %s", name)
			}
			if schema.AdditionalProperties.Tag != "!!bool" || schema.AdditionalProperties.Value != "false" {
				return fmt.Errorf("%s: public object must reject unknown JSON properties", name)
			}
			// ErrorV1 also documents decision_id and reason_class and reason_family and
			// reason_code: the proto gains them when a buf toolchain exists, and
			// ParseErrorJSON validates them meanwhile.
			extras := 0
			if name == "ErrorV1" {
				for _, extra := range []string{"decision_id", "reason_class", "reason_family", "reason_code"} {
					if _, ok := schema.Properties[extra]; ok {
						extras++
					}
				}
				if extras != 4 {
					return fmt.Errorf("ErrorV1: decision_id, reason_class, reason_family and reason_code must all be documented")
				}
			}
			if len(schema.Properties)-extras != message.Fields().Len() {
				return fmt.Errorf("%s: JSON property count differs from proto", name)
			}
			wantRequired := append([]string(nil), required[name]...)
			gotRequired := append([]string(nil), schema.Required...)
			slices.Sort(wantRequired)
			slices.Sort(gotRequired)
			wantRequired = slices.Compact(wantRequired)
			if !slices.Equal(wantRequired, gotRequired) {
				return fmt.Errorf("%s: required JSON fields %v, want validator fields %v", name, gotRequired, wantRequired)
			}
			for j := range message.Fields().Len() {
				field := message.Fields().Get(j)
				property, ok := schema.Properties[field.JSONName()]
				if !ok {
					return fmt.Errorf("%s: missing proto JSON property %s", name, field.JSONName())
				}
				if err := compareOpenAPIField(field, property); err != nil {
					return fmt.Errorf("%s.%s: %w", name, field.JSONName(), err)
				}
				if err := compareOpenAPIConstraints(name, field.JSONName(), property); err != nil {
					return fmt.Errorf("%s.%s: %w", name, field.JSONName(), err)
				}
			}
		}
	}
	if len(document.Components.Schemas) != count {
		return fmt.Errorf("unexpected or missing OpenAPI schemas: %d versus %d", len(document.Components.Schemas), count)
	}
	return nil
}

func compareOpenAPIConstraints(message, field string, got openAPIField) error {
	want := openAPIField{}
	switch field {
	case "id", "action_id", "tenant_id", "request_id", "tenantid":
		want.Format, want.Pattern = "uuid", uuidV7.String()
	case "occurred_at", "time":
		want.Format = "date-time"
	case "source", "dataschema":
		want.Format = "uri"
	case "trace_id":
		want.Pattern = traceID.String()
	case "span_id":
		want.Pattern = spanID.String()
	case "traceparent":
		want.Pattern = traceparent.String()
	}
	switch {
	case message == "ActionEnvelopeV1" && field == "version":
		want.Const = "1"
	case message == "PlatformCloudEventV1" && field == "specversion":
		want.Const = "1.0"
	case message == "PlatformCloudEventV1" && field == "datacontenttype":
		want.Const = "application/json"
	case message == "RiskRefV1" && field == "score":
		min, max := 0, 100
		want.Minimum, want.Maximum = &min, &max
	case message == "ActionEnvelopeV1" && field == "labels":
		limit := 32
		want.MaxProperties = &limit
	}
	switch message {
	case "ResourceRefV1":
		if field == "type" {
			minimum := 1
			want.MinLength = &minimum
		}
	case "PolicyRefV1":
		if field == "bundle_id" || field == "version" || field == "digest" {
			minimum := 1
			want.MinLength = &minimum
		}
	case "ActionEnvelopeV1":
		if field == "purpose" || field == "capability" || field == "environment" || field == "idempotency_key" {
			minimum := 1
			want.MinLength = &minimum
		}
	case "ErrorV1":
		if field == "message" {
			minimum := 1
			want.MinLength = &minimum
		}
	case "PlatformCloudEventV1":
		if field == "subject" || field == "idempotencykey" {
			minimum := 1
			want.MinLength = &minimum
		}
	}
	if got.Const != want.Const || got.Format != want.Format || got.Pattern != want.Pattern || !sameOptionalInt(got.Minimum, want.Minimum) || !sameOptionalInt(got.Maximum, want.Maximum) || !sameOptionalInt(got.MaxProperties, want.MaxProperties) || !sameOptionalInt(got.MinLength, want.MinLength) || !sameOptionalInt(got.MaxLength, want.MaxLength) {
		return fmt.Errorf("const/format/pattern/bounds differ from public validator for %s.%s", message, field)
	}
	return nil
}

func sameOptionalInt(got, want *int) bool {
	if got == nil || want == nil {
		return got == nil && want == nil
	}
	return *got == *want
}

func compareOpenAPIField(field protoreflect.FieldDescriptor, property openAPIField) error {
	if field.IsMap() {
		if property.Type != "object" || property.AdditionalProperties.Kind == 0 {
			return fmt.Errorf("map must have typed additionalProperties")
		}
		var value openAPIField
		if err := property.AdditionalProperties.Decode(&value); err != nil {
			return err
		}
		if value.Type != "string" {
			return fmt.Errorf("map values must be strings, got %s", value.Type)
		}
		if field.ContainingMessage().Name() == "ActionEnvelopeV1" && field.JSONName() == "labels" {
			if value.Pattern != printableLabelValue.String() || value.MaxLength == nil || *value.MaxLength != 256 || value.MinLength != nil {
				return fmt.Errorf("label values must be printable ASCII with maxLength 256 and optional empty string")
			}
		}
		return nil
	}
	if field.IsList() {
		if property.Type != "array" || property.Items == nil {
			return fmt.Errorf("repeated field must have array items")
		}
		return compareOpenAPIType(field, *property.Items)
	}
	return compareOpenAPIType(field, property)
}

func compareOpenAPIType(field protoreflect.FieldDescriptor, property openAPIField) error {
	if field.Kind() == protoreflect.MessageKind {
		if string(field.Message().FullName()) == "google.protobuf.Struct" {
			if property.Type != "object" || property.AdditionalProperties.Value != "true" {
				return fmt.Errorf("Struct must allow object properties")
			}
		} else if property.Ref != "#/components/schemas/"+string(field.Message().Name()) {
			return fmt.Errorf("wrong message reference %q", property.Ref)
		}
		return nil
	}
	if field.Kind() == protoreflect.EnumKind {
		values := field.Enum().Values()
		want := []string{}
		for i := range values.Len() {
			if values.Get(i).Number() != 0 {
				want = append(want, string(values.Get(i).Name()))
			}
		}
		got := append([]string(nil), property.Enum...)
		slices.Sort(want)
		slices.Sort(got)
		if property.Type != "string" || !slices.Equal(want, got) {
			return fmt.Errorf("enum values %v, want %v", got, want)
		}
		return nil
	}
	want := "string"
	if field.Kind() == protoreflect.Uint32Kind || field.Kind() == protoreflect.Int32Kind {
		want = "integer"
	}
	if property.Type != want || property.Ref != "" || len(property.Enum) != 0 {
		return fmt.Errorf("type %q, want %q", property.Type, want)
	}
	return nil
}
