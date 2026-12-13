package webhook

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
)

// cutOffTransport answers every request 200 at once; its body gives out (and then ends cleanly, as a transport
// racing the deadline may report a cut-off body) only after the request's context is done. tail is what the
// body yields before that clean end.
type cutOffTransport struct{ tail string }

func (c cutOffTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Request: req,
		Body: &cutOffBody{ctx: req.Context(), tail: c.tail}}, nil
}

type cutOffBody struct {
	ctx  context.Context
	tail string
}

func (b *cutOffBody) Read(p []byte) (int, error) {
	<-b.ctx.Done()
	if b.tail == "" {
		return 0, io.EOF
	}
	n := copy(p, b.tail)
	b.tail = b.tail[n:]
	return n, nil // the next read ends the body
}

func (*cutOffBody) Close() error { return nil }

// TestTokenExchangeDeadlineBeatsACleanEnd (F1, F2): a token answer whose body ends after the exchange's deadline
// is an unreachable token service, never an answer: an empty end must not log sts_answer_invalid, and a whole,
// valid answer that arrives only after the deadline must not mint. 503, reason sts_unreachable, no callback.
func TestTokenExchangeDeadlineBeatsACleanEnd(t *testing.T) {
	for name, tail := range map[string]string{"empty end": "", "valid answer after the deadline": string(tokenAnswerJSON(stsToken, nil))} {
		t.Run(name, func(t *testing.T) {
			sts := newFakeSTS(t)
			h := newBrokerHarness(t, true, func(c *Config) { c.Credentials = []CredentialEntry{tokenEntry(sts.endpoint())} })
			b, err := newBroker(h.exec.cfg.Credentials, &http.Client{Transport: cutOffTransport{tail: tail}}, h.exec.cfg.Clock, h.exec.cfg.Random,
				h.exec.cfg.MintTTL, 50*time.Millisecond)
			if err != nil {
				t.Fatal(err)
			}
			h.exec.broker = b
			effects, logged := h.fake.sideEffects.Load(), len(h.logs.String())
			assertErrorV1(t, h.invoke(t, "deadline-1"), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
			lines := h.logs.String()[logged:]
			if h.fake.sideEffects.Load() != effects || !strings.Contains(lines, `"reason":"sts_unreachable"`) || strings.Contains(lines, stsToken) {
				t.Fatalf("callback sent, or sts_unreachable not logged, or the token logged: %s", lines)
			}
			if got := lastRecordOf(t, h); got.Outcome != "failed" || got.Decision.CredentialMode != decisionlog.CredentialModeTokenExchange {
				t.Fatalf("last row %s mode %q", got.Outcome, got.Decision.CredentialMode)
			}
		})
	}
}
