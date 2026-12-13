package httpguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/guardrail"
)

// timeoutError is a net.Error that reports a timeout.
type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return false }

// TestReadErrorClasses: a failed read of the answer is transport when a deadline cut it (the context
// ended, a deadline error, a network timeout), and answer when the connection was simply cut.
func TestReadErrorClasses(t *testing.T) {
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	live := context.Background()
	for _, c := range []struct {
		name string
		ctx  context.Context
		err  error
		want error
	}{
		{"context ended, connection cut", ended, io.ErrUnexpectedEOF, errTransport},
		{"live, deadline error", live, fmt.Errorf("read: %w", context.DeadlineExceeded), errTransport},
		{"live, network timeout", live, fmt.Errorf("read: %w", timeoutError{}), errTransport},
		{"live, connection cut", live, io.ErrUnexpectedEOF, errAnswer},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := readError(c.ctx, c.err); !errors.Is(got, c.want) {
				t.Fatalf("readError = %v, want %v", got, c.want)
			}
		})
	}
}

// TestTruncatedAnswerIsNotADeadline: a server that sends the first bytes of an answer longer than it then delivers,
// and drops the connection, is `answer` (reason "answer"), not `transport`, with the caller's context live.
func TestTruncatedAnswerIsNotADeadline(t *testing.T) {
	s := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"contract":`))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		panic(http.ErrAbortHandler)
	})
	g, err := NewContract(tlsEndpoint(t, s, contractHost, contractPath))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = g.Inspect(ctx, guardrail.KindToolOutput, []string{"benign text"})
	if !errors.Is(err, errAnswer) || Reason(err) != "answer" {
		t.Fatalf("a truncated answer: error %v, reason %q", err, Reason(err))
	}
}
