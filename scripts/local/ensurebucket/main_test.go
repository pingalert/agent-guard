package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// secretValue is built at run time: no key-shaped literal in source.
var secretValue = strings.Repeat("5e", 24)

func environment(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

func complete(endpoint string) map[string]string {
	return map[string]string{
		"ENSURE_BUCKET_ENDPOINT":   endpoint,
		"ENSURE_BUCKET_NAME":       "agent-guard-local",
		"ENSURE_BUCKET_ACCESS_KEY": "local-minio",
		"ENSURE_BUCKET_SECRET_KEY": secretValue,
	}
}

// F13: missing or empty input exits 2 naming the variable, before any request; an endpoint or
// bucket the object store refuses exits 1; a store that rejects the request exits 1 with no
// secret in the output; a created or existing bucket exits 0.
func TestEnsureBucketRefusesIncompleteConfig(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != http.MethodPut || r.URL.Path != "/agent-guard-local" || !strings.Contains(r.Header.Get("Authorization"), "Credential=local-minio/") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	for _, name := range variables {
		for _, value := range []string{"", " "} {
			values := complete(server.URL)
			if value == "" {
				delete(values, name)
			} else {
				values[name] = value
			}
			var stderr bytes.Buffer
			if code := run(environment(values), &stderr); code != 2 {
				t.Fatalf("%s=%q: exit %d, want 2", name, value, code)
			}
			if !strings.Contains(stderr.String(), name) || strings.Contains(stderr.String(), secretValue) {
				t.Fatalf("%s=%q: output %q must name the variable and hold no secret", name, value, stderr.String())
			}
		}
	}
	if requests != 0 {
		t.Fatalf("incomplete configuration sent %d requests", requests)
	}

	for _, bad := range []map[string]string{
		{"ENSURE_BUCKET_ENDPOINT": "http://minio.example.invalid:9000"}, // plain HTTP off loopback
		{"ENSURE_BUCKET_NAME": "a/b"},
	} {
		values := complete(server.URL)
		for k, v := range bad {
			values[k] = v
		}
		var stderr bytes.Buffer
		if code := run(environment(values), &stderr); code != 1 || strings.Contains(stderr.String(), secretValue) {
			t.Fatalf("%v: exit %d (%q), want 1 with no secret", bad, code, stderr.String())
		}
	}

	var stderr bytes.Buffer
	if code := run(environment(complete(server.URL)), &stderr); code != 0 || requests != 1 {
		t.Fatalf("complete configuration: exit %d after %d requests (%q)", code, requests, stderr.String())
	}
	if strings.Contains(stderr.String(), secretValue) {
		t.Fatal("secret printed")
	}

	reject := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<Error>" + secretValue + "</Error>"))
	}))
	defer reject.Close()
	stderr.Reset()
	if code := run(environment(complete(reject.URL)), &stderr); code != 1 || strings.Contains(stderr.String(), secretValue) {
		t.Fatalf("rejected request: exit %d (%q), want 1 with no secret", code, stderr.String())
	}
}
