package events

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"text/template"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"gopkg.in/yaml.v3"
)

func TestCloudEventContract(t *testing.T) {
	valid := &platformv1.PlatformCloudEventV1{Specversion: "1.0", Id: "01999999-0000-7000-8000-000000000003", Tenantid: "01999999-0000-7000-8000-000000000001", Source: "urn:platform:test", Type: "platform.event.created", Subject: "object", Time: "2026-09-27T00:00:00Z", Datacontenttype: "application/json", Dataschema: "https://example.org/v1/event.json", Idempotencykey: "key-1", Traceparent: "00-11111111111111111111111111111111-2222222222222222-01", Data: &structpb.Struct{}}
	if err := validateEvent(valid); err != nil {
		t.Fatalf("canonical event rejected: %v", err)
	}
	for _, callback := range []string{
		"https://bob:hunter2@example.org/private",
		"https://bob%3Ahunter2@example.org/private",
		"https://bob%40example.org/private",
		"https://bob%gg.example.org/private",
		"https://example.org/private?api_key=hunter2",
		"https://example.org/private#token=hunter2",
	} {
		data, err := structpb.NewStruct(map[string]any{"nested": []any{map[string]any{"callback": callback}}})
		if err != nil {
			t.Fatal(err)
		}
		badData := proto.Clone(valid).(*platformv1.PlatformCloudEventV1)
		badData.Data = data
		if err := validateEvent(badData); err == nil || strings.Contains(err.Error(), callback) {
			t.Fatal("credential-bearing event data URL accepted or leaked")
		}
	}
	plain, err := structpb.NewStruct(map[string]any{"callback": "https://example.org/private"})
	if err != nil {
		t.Fatal(err)
	}
	plainEvent := proto.Clone(valid).(*platformv1.PlatformCloudEventV1)
	plainEvent.Data = plain
	if err := validateEvent(plainEvent); err != nil {
		t.Fatalf("plain HTTPS callback was rejected: %v", err)
	}
	bad := proto.Clone(valid).(*platformv1.PlatformCloudEventV1)
	bad.Tenantid = ""
	if err := validateEvent(bad); err == nil {
		t.Fatal("missing tenant accepted")
	}
	bad = proto.Clone(valid).(*platformv1.PlatformCloudEventV1)
	bad.Idempotencykey = ""
	if err := validateEvent(bad); err == nil {
		t.Fatal("missing dedupe key accepted")
	}
	bad = proto.Clone(valid).(*platformv1.PlatformCloudEventV1)
	bad.Idempotencykey = "password=private"
	if err := validateEvent(bad); err == nil {
		t.Fatal("credential-bearing dedupe key accepted")
	}
	bad = proto.Clone(valid).(*platformv1.PlatformCloudEventV1)
	bad.Source = "https://user:pass@example.org/events"
	if err := validateEvent(bad); err == nil {
		t.Fatal("credential-bearing source URL accepted")
	}
	for _, tc := range []struct{ source, schema string }{
		{source: "https://example.org/events?foo=1"},
		{source: "urn:platform:test?token=private"},
		{source: "urn:platform:test#fragment"},
		{source: "https://example.org/events#fragment"},
		{schema: "https://user:pass@example.org/v1/event.json"},
		{schema: "https://example.org/v1/event.json?api_key=private"},
		{schema: "https://example.org/v1/event.json#token=private"},
		{schema: "https://example.org/v1/token-value.json"},
		{source: "https://example.org/events/%74oken-value"},
		{schema: "https://example.org/v1/%61pi_key-value.json"},
	} {
		bad = proto.Clone(valid).(*platformv1.PlatformCloudEventV1)
		if tc.source != "" {
			bad.Source = tc.source
		}
		if tc.schema != "" {
			bad.Dataschema = tc.schema
		}
		if err := validateEvent(bad); err == nil || strings.Contains(err.Error(), bad.Source) || strings.Contains(err.Error(), bad.Dataschema) {
			t.Fatalf("credential-bearing or ambiguous URI accepted/leaked: %v", err)
		}
	}
}

func TestOutboxRollsBackWithBusinessTx(t *testing.T) {
	if err := (OutboxWriter{}).AddTx(context.Background(), nil, nil); err == nil {
		t.Fatal("nil business transaction accepted")
	}
}

func TestPublisherMarksPublishedAfterAck(t *testing.T) {
	if !publishAcknowledged(nil, nil) || publishAcknowledged(errors.New("sink rejected"), nil) || publishAcknowledged(nil, context.DeadlineExceeded) {
		t.Fatal("publish transition allowed without a timely sink acknowledgement")
	}
	if err := (Publisher{}).PollOnce(context.Background()); err == nil {
		t.Fatal("unconfigured publisher accepted")
	}
}

func TestBackoffAndPoisonThreshold(t *testing.T) {
	if backoff(1) != time.Second || backoff(2) != 2*time.Second || backoff(20) != time.Hour {
		t.Fatal("backoff not bounded exponential")
	}
	for _, tc := range []struct {
		attempts, ceiling, wantAttempts int
		wantDelay                       time.Duration
		wantPoison                      bool
	}{
		{0, 3, 1, time.Second, false}, {1, 3, 2, 2 * time.Second, false}, {2, 3, 3, 4 * time.Second, true},
	} {
		next, delay, poison := retryOutcome(tc.attempts, tc.ceiling)
		if next != tc.wantAttempts || delay != tc.wantDelay || poison != tc.wantPoison {
			t.Fatalf("retry decision mismatch: attempts=%d ceiling=%d next=%d delay=%s poison=%v", tc.attempts, tc.ceiling, next, delay, poison)
		}
	}
}

// publisherTemplateFuncs are the functions outbox-publisher.yaml names, for a render with the publisher's webhook
// delivery off (scripts/helm/event_subscriptions_render_test.py renders delivery on with helm). include answers the
// platform.webhooks helper's off value and nothing else, so the helper's body never runs: the functions only that body
// uses fail when called. What the Deployment itself calls does its real work.
func publisherTemplateFuncs() template.FuncMap {
	funcs := template.FuncMap{
		"required": func(msg string, v any) (any, error) {
			if fmt.Sprint(v) == "" {
				return nil, fmt.Errorf("%s", msg)
			}
			return v, nil
		},
		"quote": func(v any) string { return fmt.Sprintf("%q", v) },
		"include": func(name string, _ any) (string, error) {
			if name != "platform.webhooks" {
				return "", fmt.Errorf("unexpected include %q", name)
			}
			return `{"enabled":false,"hosts":[],"ports":[],"tenant":""}`, nil
		},
		"fromJson": func(text string) (map[string]any, error) {
			var out map[string]any
			err := json.Unmarshal([]byte(text), &out)
			return out, err
		},
		"join": func(sep string, items []any) string {
			parts := make([]string, len(items))
			for i, item := range items {
				parts[i] = fmt.Sprint(item)
			}
			return strings.Join(parts, sep)
		},
	}
	for _, name := range []string{"append", "concat", "default", "dict", "fail", "has", "int", "last", "list", "splitList", "toJson", "uniq"} {
		funcs[name] = func(...any) (any, error) {
			return nil, fmt.Errorf("%s called: only the platform.webhooks helper uses it", name)
		}
	}
	return funcs
}

func TestPublisherTemplateStructure(t *testing.T) {
	values, err := os.ReadFile("../../../deploy/helm/platform/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		OutboxPublisher struct {
			Enabled         bool   `yaml:"enabled"`
			Image           string `yaml:"image"`
			SecretName      string `yaml:"secretName"`
			SinkURL         string `yaml:"sinkURL"`
			SinkAllowedHost string `yaml:"sinkAllowedHost"`
		} `yaml:"outboxPublisher"`
	}
	if err := yaml.Unmarshal(values, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.OutboxPublisher.Enabled {
		t.Fatal("publisher enabled by default")
	}
	body, err := os.ReadFile("../../../deploy/helm/platform/templates/outbox-publisher.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// missingkey: a value this test does not set fails the render instead of printing "<no value>".
	parsed, err := template.New("publisher").Option("missingkey=error").Funcs(publisherTemplateFuncs()).Parse(string(body))
	if err != nil {
		t.Fatal(err)
	}
	execute := func() string {
		t.Helper()
		var output bytes.Buffer
		if err := parsed.Execute(&output, map[string]any{"Values": map[string]any{"outboxPublisher": map[string]any{"enabled": cfg.OutboxPublisher.Enabled, "image": cfg.OutboxPublisher.Image, "secretName": cfg.OutboxPublisher.SecretName, "sinkURL": cfg.OutboxPublisher.SinkURL, "sinkAllowedHost": cfg.OutboxPublisher.SinkAllowedHost}}}); err != nil {
			t.Fatal(err)
		}
		return output.String()
	}
	if strings.TrimSpace(execute()) != "" {
		t.Fatal("disabled publisher still emits workload")
	}
	cfg.OutboxPublisher.Enabled = true
	cfg.OutboxPublisher.Image = "registry.example.org/outbox@sha256:123"
	cfg.OutboxPublisher.SecretName = "publisher-credentials"
	cfg.OutboxPublisher.SinkURL = "https://sink.example.org/events"
	cfg.OutboxPublisher.SinkAllowedHost = "sink.example.org"
	var manifest struct {
		Kind string `yaml:"kind"`
		Spec struct {
			Replicas int `yaml:"replicas"`
			Template struct {
				Spec struct {
					Containers []struct {
						Image string `yaml:"image"`
						Env   []struct {
							Name string `yaml:"name"`
						} `yaml:"env"`
					} `yaml:"containers"`
					Volumes []struct {
						Secret struct {
							SecretName string `yaml:"secretName"`
						} `yaml:"secret"`
					} `yaml:"volumes"`
				} `yaml:"spec"`
			} `yaml:"template"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal([]byte(execute()), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Kind != "Deployment" || manifest.Spec.Replicas != 1 || len(manifest.Spec.Template.Spec.Containers) != 1 || manifest.Spec.Template.Spec.Containers[0].Image != cfg.OutboxPublisher.Image || len(manifest.Spec.Template.Spec.Volumes) != 1 || manifest.Spec.Template.Spec.Volumes[0].Secret.SecretName != cfg.OutboxPublisher.SecretName {
		t.Fatal("single publisher deployment structure invalid")
	}
	for _, variable := range manifest.Spec.Template.Spec.Containers[0].Env {
		if strings.HasPrefix(variable.Name, "OUTBOX_WEBHOOK") {
			t.Fatalf("webhook delivery is off, but the publisher has %s", variable.Name)
		}
	}
}
