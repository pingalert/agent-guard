//go:build integration

package telemetry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestRequestExportsTenantSpan(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tele, err := New(Config{Exporter: exporter})
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := tenancy.WithTenant(context.Background(), testTenant)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/api/v1/packs?prompt=secret", nil).WithContext(ctx)
	r.Header.Set("X-Tenant-ID", "untrusted")
	tele.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })).ServeHTTP(httptest.NewRecorder(), r)
	deadline := time.Now().Add(time.Second * 3)
	for len(exporter.GetSpans()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond * 10)
	}
	spans := exporter.GetSpans()
	if err := tele.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(spans) != 1 {
		t.Fatalf("exported spans=%d", len(spans))
	}
	foundTenant := false
	for _, a := range spans[0].Attributes {
		if string(a.Key) == "platform.tenant.id" && a.Value.AsString() == testTenant {
			foundTenant = true
		}
		if a.Value.AsString() == "untrusted" || a.Value.AsString() == "secret" {
			t.Fatal("untrusted data in span")
		}
	}
	if !foundTenant {
		t.Fatal("verified tenant missing from span")
	}
}

func TestRequestExportsDownstreamVerifiedIdentity(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tele, err := New(Config{Exporter: exporter})
	if err != nil {
		t.Fatal(err)
	}
	defer tele.Shutdown(context.Background())
	h := tele.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, err := tenancy.WithTenant(r.Context(), testTenant)
		if err != nil {
			t.Fatal(err)
		}
		ctx = WithPrincipal(ctx, testPrincipal)
		ctx = WithPack(ctx, "datasets")
		EnrichSpan(ctx)
		w.WriteHeader(http.StatusOK)
	}))
	r := httptest.NewRequest("GET", "/?tenant=spoof-query", nil)
	r.Header.Set("X-Tenant-ID", "spoof-header")
	r.Header.Set("X-Principal-ID", "spoof-principal")
	h.ServeHTTP(httptest.NewRecorder(), r)
	deadline := time.Now().Add(3 * time.Second)
	for len(exporter.GetSpans()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	spans := exporter.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("exported spans=%d", len(spans))
	}
	got := map[string]string{}
	for _, a := range spans[0].Attributes {
		got[string(a.Key)] = a.Value.AsString()
	}
	for key, want := range map[string]string{"platform.tenant.id": testTenant, "platform.principal.id": testPrincipal, "platform.pack.id": "datasets"} {
		if got[key] != want {
			t.Errorf("%s = %q, want %q", key, got[key], want)
		}
	}
	for _, value := range got {
		if value == "spoof-header" || value == "spoof-principal" || value == "spoof-query" {
			t.Fatalf("untrusted identity exported: %v", got)
		}
	}
}
