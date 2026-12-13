package telemetry

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestStatusWriterUnwraps: the telemetry wrapper's writer lets a handler move the connection's deadlines and
// flush (a streamed answer).
func TestStatusWriterUnwraps(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sw := &statusWriter{ResponseWriter: w}
		rc := http.NewResponseController(sw)
		if rc.SetReadDeadline(time.Now().Add(time.Minute)) != nil || rc.SetWriteDeadline(time.Now().Add(time.Minute)) != nil {
			sw.WriteHeader(http.StatusTeapot)
			return
		}
		_, _ = io.WriteString(sw, "data: x\n\n")
		if rc.Flush() != nil {
			_, _ = io.WriteString(sw, "not flushed")
		}
	}))
	t.Cleanup(srv.Close)
	res, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || string(raw) != "data: x\n\n" {
		t.Fatalf("%d %q", res.StatusCode, raw)
	}
}
