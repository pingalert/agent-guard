package telemetry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

type Dependency struct {
	Name     string
	Required bool
	Check    func(context.Context) error
}

func Readiness(deps []Dependency) http.Handler {
	return readiness(deps, nil)
}

func (t *Telemetry) Readiness(deps []Dependency) http.Handler {
	return readiness(deps, t.dependency)
}

func readiness(deps []Dependency, gauge *prometheus.GaugeVec) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		for _, dep := range deps {
			if !dep.Required {
				continue
			}
			name := dependencyLabel(dep.Name)
			if gauge != nil {
				gauge.WithLabelValues(name).Set(0)
			}
			if checkDependency(r.Context(), dep) != nil {
				http.Error(w, "required dependency unavailable", http.StatusServiceUnavailable)
				return
			}
			if gauge != nil {
				gauge.WithLabelValues(name).Set(1)
			}
		}
		w.WriteHeader(http.StatusOK)
	})
}

// dependencyLabel maps a dependency name onto the bounded label set of control_api_dependency_ready.
func dependencyLabel(name string) string {
	switch name {
	case "postgres", "valkey", "policy":
		return name
	default:
		return "other"
	}
}

var errNoCheck = errors.New("dependency has no check")

// checkDependency runs one dependency's Check under the 500 ms per-dependency timeout; a nil Check is not ready.
func checkDependency(ctx context.Context, dep Dependency) error {
	if dep.Check == nil {
		return errNoCheck
	}
	ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	return dep.Check(ctx)
}

// ProbeReadiness checks every required dependency (it does not stop at the first failure, unlike the /readyz
// handler), writes control_api_dependency_ready for each label (the minimum when several dependencies share a
// label), and returns how many are ready out of how many are required. Non-required dependencies are skipped.
func (t *Telemetry) ProbeReadiness(ctx context.Context, deps []Dependency) (ready, required int) {
	byLabel := map[string]float64{}
	for _, dep := range deps {
		if !dep.Required {
			continue
		}
		required++
		value := 0.0
		if checkDependency(ctx, dep) == nil {
			ready++
			value = 1
		}
		label := dependencyLabel(dep.Name)
		if prev, seen := byLabel[label]; !seen || value < prev {
			byLabel[label] = value
		}
	}
	for label, value := range byLabel {
		t.dependency.WithLabelValues(label).Set(value)
	}
	return ready, required
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}
func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the connection's Flush and deadlines (a streamed answer).
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (t *Telemetry) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		ctx, span := t.tracer.Start(r.Context(), "http.request")
		defer span.End()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r.WithContext(ctx))
		if sw.status == 0 {
			sw.status = http.StatusOK
		}
		EnrichSpan(ctx)
		method := r.Method
		switch method {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD":
		default:
			method = "OTHER"
		}
		t.requests.WithLabelValues(method, fmt.Sprintf("%dxx", sw.status/100)).Inc()
		t.latency.WithLabelValues(method).Observe(time.Since(started).Seconds())
	})
}
