package telemetry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

const testTenant = "018f63ee-79b0-7000-8000-000000000001"
const testPrincipal = "018f63ee-79b0-7000-8000-000000000002"

func TestRequiredSpanAttributes(t *testing.T) {
	ctx, err := tenancy.WithTenant(context.Background(), testTenant)
	if err != nil {
		t.Fatal(err)
	}
	ctx = WithPrincipal(ctx, testPrincipal)
	ctx = WithPack(ctx, "datasets")
	attrs := RequiredSpanAttributes(ctx)
	got := map[string]string{}
	for _, a := range attrs {
		got[string(a.Key)] = a.Value.AsString()
	}
	for k, want := range map[string]string{"platform.tenant.id": testTenant, "platform.principal.id": testPrincipal, "platform.pack.id": "datasets"} {
		if got[k] != want {
			t.Errorf("%s = %q, want %q", k, got[k], want)
		}
	}
	if len(got) != 3 {
		t.Fatalf("unexpected attributes: %v", got)
	}
}

type failingExporter struct{}

func (failingExporter) ExportSpans(context.Context, []sdktrace.ReadOnlySpan) error {
	return context.DeadlineExceeded
}
func (failingExporter) Shutdown(context.Context) error { return nil }

func TestExporterOutageDoesNotFailRequests(t *testing.T) {
	tele, err := New(Config{Exporter: failingExporter{}, QueueSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	h := tele.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	for i := 0; i < 20; i++ {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		if w.Code != http.StatusNoContent {
			t.Fatalf("exporter changed request outcome: %d", w.Code)
		}
	}
	if err := tele.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	tele.Metrics().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if strings.Contains(w.Body.String(), "control_api_telemetry_dropped_spans_total 0\n") {
		t.Fatal("queue/export failures not counted")
	}
}

func TestExporterEndpointRequiresExplicitEgress(t *testing.T) {
	for _, tc := range []struct {
		endpoint, host string
		valid          bool
	}{
		{"http://127.0.0.1:4318", "127.0.0.1", true},
		{"https://collector.example.com:4318", "collector.example.com", true},
		{"http://collector.example.com:4318", "collector.example.com", false},
		{"https://collector.example.com:4318", "other.example.com", false},
		{"https://user:pass@collector.example.com:4318", "collector.example.com", false},
		{"https://collector.example.com:4318/path", "collector.example.com", false},
	} {
		err := ValidateEndpoint(tc.endpoint, tc.host)
		if (err == nil) != tc.valid {
			t.Errorf("endpoint %q host %q: error=%v valid=%v", tc.endpoint, tc.host, err, tc.valid)
		}
	}
}

func TestTelemetryRejectsSensitiveLabels(t *testing.T) {
	tele, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tele.Shutdown(context.Background()) })
	h := tele.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	r := httptest.NewRequest("GET", "/secret/object-key?prompt=private", nil)
	r.Header.Set("X-Tenant-ID", testTenant)
	r.Header.Set("Authorization", "Bearer secret-token")
	h.ServeHTTP(httptest.NewRecorder(), r)
	w := httptest.NewRecorder()
	tele.Metrics().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	for _, secret := range []string{testTenant, "secret-token", "private", "object-key", "tenant_id="} {
		if strings.Contains(w.Body.String(), secret) {
			t.Errorf("metrics contain sensitive label/value %q", secret)
		}
	}
	if !strings.Contains(w.Body.String(), "control_api_http_requests_total") {
		t.Fatal("missing request counter")
	}
}

func TestReadinessDependencyState(t *testing.T) {
	ready := true
	deps := []Dependency{{Name: "postgres", Required: true, Check: func(context.Context) error {
		if !ready {
			return context.DeadlineExceeded
		}
		return nil
	}}, {Name: "valkey", Required: false, Check: func(context.Context) error { return context.DeadlineExceeded }}}
	h := Readiness(deps)
	for _, tc := range []struct {
		healthy bool
		want    int
	}{{true, 200}, {false, 503}} {
		ready = tc.healthy
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/readyz", nil))
		if w.Code != tc.want {
			t.Errorf("ready=%v status=%d want=%d", ready, w.Code, tc.want)
		}
		if strings.Contains(w.Body.String(), "deadline") {
			t.Fatal("dependency error leaked")
		}
	}
}

// gaugeValues reads every series of the named gauge family from tele's registry, keyed by label's value.
func gaugeValues(t *testing.T, tele *Telemetry, name, label string) map[string]float64 {
	t.Helper()
	families, err := tele.Gatherer().Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, m := range family.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == label {
					out[l.GetValue()] = m.GetGauge().GetValue()
				}
			}
		}
	}
	return out
}

// TestGathererServesTheRequestFamilies: the gatherer is the registry /metrics serves, so one request through Wrap
// shows up in both request families.
func TestGathererServesTheRequestFamilies(t *testing.T) {
	tele, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tele.Shutdown(context.Background()) })
	h := tele.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	families, err := tele.Gatherer().Gather()
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, family := range families {
		found[family.GetName()] = true
	}
	for _, name := range []string{"control_api_http_requests_total", "control_api_http_request_duration_seconds"} {
		if !found[name] {
			t.Errorf("gatherer has no %s family: %v", name, found)
		}
	}
}

// TestProbeReadinessChecksEveryRequiredDependency: unlike the /readyz handler, the probe does not stop at the
// first failure; a nil Check is not ready, non-required dependencies are skipped, and a shared label gets the
// minimum.
func TestProbeReadinessChecksEveryRequiredDependency(t *testing.T) {
	tele, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tele.Shutdown(context.Background()) })
	ok := func(context.Context) error { return nil }
	fail := func(context.Context) error { return context.DeadlineExceeded }
	deps := []Dependency{
		{Name: "postgres", Required: true, Check: ok},
		{Name: "valkey", Required: true, Check: fail},
		{Name: "policy", Required: true},
		{Name: "optional", Required: false, Check: fail},
		{Name: "service_svid", Required: true, Check: ok},
		{Name: "dataplane_revocations", Required: true, Check: fail},
	}
	ready, required := tele.ProbeReadiness(context.Background(), deps)
	if ready != 2 || required != 5 {
		t.Fatalf("ProbeReadiness = (%d, %d), want (2, 5)", ready, required)
	}
	got := gaugeValues(t, tele, "control_api_dependency_ready", "dependency")
	want := map[string]float64{"postgres": 1, "valkey": 0, "policy": 0, "other": 0}
	if len(got) != len(want) {
		t.Fatalf("gauges = %v, want %v", got, want)
	}
	for k, v := range want {
		if g, present := got[k]; !present || g != v {
			t.Errorf("gauge %s = %v (present %v), want %v", k, g, present, v)
		}
	}
}
