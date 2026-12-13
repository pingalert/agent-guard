package metering

import (
	"errors"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	testTenant    = "01999999-0000-7000-8000-000000000001"
	testPrincipal = "01999999-0000-7000-8000-0000000000aa"
	testRequest   = "01999999-0000-7000-8000-0000000000bb"
	testTrace     = "0123456789abcdef0123456789abcdef"
	testSpan      = "0123456789abcdef"
)

// Price-like words must stand alone (bounded by a non-alphanumeric character), so a
// random hex identifier such as "…bfee…" cannot trip the check while keys like
// "unit_fee" or "price_usd" still do.
var testPriceLike = regexp.MustCompile(`(?i)(^|[^a-z0-9])(price|cost|amount|currency|usd|eur|charge|invoice|billing_rate|rate_card|fee|tariff|sku)([^a-z0-9]|$)`)

func testMeta() Meta {
	return Meta{PrincipalID: testPrincipal, RequestID: testRequest, TraceID: testTrace, SpanID: testSpan, IdempotencyKey: "run-7"}
}

func testUsage(dimension Dimension) Usage {
	start := time.Date(2026, 9, 29, 10, 0, 0, 0, time.UTC)
	return Usage{Dimension: dimension, Count: 3, WindowStart: start, WindowEnd: start.Add(time.Hour)}
}

func TestUsageEventsHaveNoPrices(t *testing.T) {
	now := time.Date(2026, 9, 29, 10, 30, 0, 0, time.UTC)
	for _, dimension := range []Dimension{DimensionIngest, DimensionEval, DimensionGateway} {
		event, err := BuildEvent(testTenant, testUsage(dimension), testMeta(), now)
		if err != nil {
			t.Fatalf("%s: %v", dimension, err)
		}
		if event.Type != "platform.usage."+string(dimension) || event.Tenantid != testTenant || event.Specversion != "1.0" || event.Datacontenttype != "application/json" {
			t.Fatalf("%s: event attributes %+v", dimension, event)
		}
		if event.Idempotencykey != "run-7/usage."+string(dimension) {
			t.Fatalf("usage idempotency key %q is not derived from the caller key", event.Idempotencykey)
		}
		data := event.Data.AsMap()
		keys := make([]string, 0, len(data))
		for key, value := range data {
			keys = append(keys, key)
			if _, ok := value.(string); !ok {
				t.Fatalf("%s: data.%s is %T; audit_crypto.payload_safe accepts strings only", dimension, key, value)
			}
		}
		sort.Strings(keys)
		if strings.Join(keys, ",") != "count,dimension,tenant_id,window" {
			t.Fatalf("%s: data keys = %v, want exactly {tenant_id,dimension,count,window}", dimension, keys)
		}
		if data["count"] != "3" || data["dimension"] != string(dimension) || data["tenant_id"] != testTenant || data["window"] != "2026-09-29T10:00:00Z/2026-09-29T11:00:00Z" {
			t.Fatalf("%s: data = %v", dimension, data)
		}
		wire, err := protojson.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = contracts.ParseCloudEventJSON(wire); err != nil {
			t.Fatalf("%s: not a PlatformCloudEventV1: %v", dimension, err)
		}
		if testPriceLike.Match(wire) {
			t.Fatalf("%s: usage event carries price-like content: %s", dimension, wire)
		}
		if err = ValidateUsageEvent(event); err != nil {
			t.Fatalf("%s: valid event rejected: %v", dimension, err)
		}
		// Any price-bearing mutation is rejected before it can reach the outbox.
		for _, key := range []string{"price", "unit_price", "cost", "amount", "currency", "price_usd", "invoice_total"} {
			mutant := cloneEvent(event)
			fields := mutant.Data.AsMap()
			fields[key] = "0.01"
			mutant.Data, _ = structpb.NewStruct(fields)
			if err = ValidateUsageEvent(mutant); !errors.Is(err, ErrPriceField) {
				t.Fatalf("%s: price field %q accepted: %v", dimension, key, err)
			}
		}
		for name, mutate := range map[string]func(map[string]any){
			"missing_window": func(m map[string]any) { delete(m, "window") },
			"extra_field":    func(m map[string]any) { m["region"] = "eu" },
			"numeric_count":  func(m map[string]any) { m["count"] = 3.0 },
			"zero_count":     func(m map[string]any) { m["count"] = "0" },
			"wrong_dim":      func(m map[string]any) { m["dimension"] = "storage" },
		} {
			mutant := cloneEvent(event)
			fields := mutant.Data.AsMap()
			mutate(fields)
			mutant.Data, _ = structpb.NewStruct(fields)
			if err = ValidateUsageEvent(mutant); err == nil {
				t.Fatalf("%s: mutant %s accepted", dimension, name)
			}
		}
		wrongType := cloneEvent(event)
		wrongType.Type = "platform.billing.charge"
		if err = ValidateUsageEvent(wrongType); err == nil {
			t.Fatal("non-usage event type accepted")
		}
	}
	// The public Usage contract itself has no price-shaped field.
	typ := reflect.TypeOf(Usage{})
	for i := 0; i < typ.NumField(); i++ {
		if testPriceLike.MatchString(typ.Field(i).Name) {
			t.Fatalf("Usage has price-like field %s", typ.Field(i).Name)
		}
	}
	for name, usage := range map[string]Usage{
		"unknown_dimension": {Dimension: "storage", Count: 1, WindowStart: testUsage(DimensionEval).WindowStart, WindowEnd: testUsage(DimensionEval).WindowEnd},
		"zero_count":        {Dimension: DimensionEval, Count: 0, WindowStart: testUsage(DimensionEval).WindowStart, WindowEnd: testUsage(DimensionEval).WindowEnd},
		"negative_count":    {Dimension: DimensionEval, Count: -1, WindowStart: testUsage(DimensionEval).WindowStart, WindowEnd: testUsage(DimensionEval).WindowEnd},
		"reversed_window":   {Dimension: DimensionEval, Count: 1, WindowStart: testUsage(DimensionEval).WindowEnd, WindowEnd: testUsage(DimensionEval).WindowStart},
		"zero_window":       {Dimension: DimensionEval, Count: 1},
	} {
		if _, err := BuildEvent(testTenant, usage, testMeta(), now); !errors.Is(err, ErrInvalidUsage) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
	bad := testMeta()
	bad.IdempotencyKey = "token=abc"
	if _, err := BuildEvent(testTenant, testUsage(DimensionEval), bad, now); !errors.Is(err, ErrInvalidUsage) {
		t.Fatalf("credential-shaped idempotency key accepted: %v", err)
	}
	if _, err := BuildEvent("not-a-tenant", testUsage(DimensionEval), testMeta(), now); !errors.Is(err, ErrInvalidUsage) {
		t.Fatalf("invalid tenant accepted: %v", err)
	}
}

func cloneEvent(event *platformv1.PlatformCloudEventV1) *platformv1.PlatformCloudEventV1 {
	return proto.Clone(event).(*platformv1.PlatformCloudEventV1)
}
