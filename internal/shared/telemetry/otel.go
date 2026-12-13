package telemetry

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

type Config struct {
	Exporter  sdktrace.SpanExporter
	QueueSize int
}

// ValidateEndpoint requires explicit destination allowlisting and TLS off-loopback.
func ValidateEndpoint(endpoint, allowedHost string) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || u.Hostname() != allowedHost || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return fmt.Errorf("OTLP destination is not allowlisted")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()) != nil && net.ParseIP(u.Hostname()).IsLoopback())) {
		return fmt.Errorf("OTLP destination requires TLS")
	}
	if strings.ContainsAny(u.Host, " \t\r\n") {
		return fmt.Errorf("invalid OTLP destination")
	}
	return nil
}

func NewOTLPExporter(ctx context.Context, endpoint, allowedHost string) (sdktrace.SpanExporter, error) {
	if err := ValidateEndpoint(endpoint, allowedHost); err != nil {
		return nil, err
	}
	u, _ := url.Parse(endpoint)
	options := []otlptracehttp.Option{otlptracehttp.WithEndpointURL(strings.TrimSuffix(endpoint, "/") + "/v1/traces")}
	if u.Scheme == "http" {
		options = append(options, otlptracehttp.WithInsecure())
	}
	return otlptracehttp.New(ctx, options...)
}

type Telemetry struct {
	provider   *sdktrace.TracerProvider
	tracer     trace.Tracer
	registry   *prometheus.Registry
	requests   *prometheus.CounterVec
	latency    *prometheus.HistogramVec
	dropped    prometheus.Counter
	dependency *prometheus.GaugeVec
	processor  *boundedProcessor
}

// An absent exporter keeps local metrics active without attempting network egress.
func New(cfg Config) (*Telemetry, error) {
	registry := prometheus.NewRegistry()
	t := &Telemetry{registry: registry,
		requests:   prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_http_requests_total", Help: "HTTP requests by method and status class."}, []string{"method", "status_class"}),
		latency:    prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "control_api_http_request_duration_seconds", Help: "HTTP request duration in seconds.", Buckets: prometheus.DefBuckets}, []string{"method"}),
		dropped:    prometheus.NewCounter(prometheus.CounterOpts{Name: "control_api_telemetry_dropped_spans_total", Help: "Spans dropped by the bounded exporter queue."}),
		dependency: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "control_api_dependency_ready", Help: "Required dependency readiness (1 ready, 0 unavailable)."}, []string{"dependency"}),
	}
	registry.MustRegister(t.requests, t.latency, t.dropped, t.dependency)
	if cfg.Exporter != nil {
		size := cfg.QueueSize
		if size <= 0 {
			size = 256
		}
		t.processor = &boundedProcessor{exporter: cfg.Exporter, queue: make(chan sdktrace.ReadOnlySpan, size), dropped: t.dropped}
		t.processor.wg.Add(1)
		go t.processor.run()
		t.provider = sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(t.processor))
	} else {
		t.provider = sdktrace.NewTracerProvider()
	}
	t.tracer = t.provider.Tracer("agent-guard/control-api")
	return t, nil
}

func (t *Telemetry) Metrics() http.Handler {
	return promhttp.HandlerFor(t.registry, promhttp.HandlerOpts{})
}

// Gatherer returns the registry /metrics serves, so an in-process reader and a scrape see the same series.
func (t *Telemetry) Gatherer() prometheus.Gatherer { return t.registry }

func (t *Telemetry) Shutdown(ctx context.Context) error { return t.provider.Shutdown(ctx) }

type boundedProcessor struct {
	exporter sdktrace.SpanExporter
	queue    chan sdktrace.ReadOnlySpan
	dropped  prometheus.Counter
	mu       sync.Mutex
	closed   bool
	wg       sync.WaitGroup
}

func (*boundedProcessor) OnStart(context.Context, sdktrace.ReadWriteSpan) {}
func (b *boundedProcessor) OnEnd(span sdktrace.ReadOnlySpan) {
	if !span.SpanContext().IsSampled() {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	select {
	case b.queue <- span:
	default:
		b.dropped.Inc()
	}
}

func (b *boundedProcessor) run() {
	defer b.wg.Done()
	for span := range b.queue {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := b.exporter.ExportSpans(ctx, []sdktrace.ReadOnlySpan{span}); err != nil {
			b.dropped.Inc()
		}
		cancel()
	}
}

func (b *boundedProcessor) Shutdown(ctx context.Context) error {
	b.mu.Lock()
	if !b.closed {
		b.closed = true
		close(b.queue)
	}
	b.mu.Unlock()
	done := make(chan struct{})
	go func() { b.wg.Wait(); close(done) }()
	select {
	case <-done:
		return b.exporter.Shutdown(ctx)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *boundedProcessor) ForceFlush(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errors.New("flush requires shutdown of bounded telemetry queue")
}
