package httpguard

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/guardrail"
)

// cutOffTransport answers every request 200 with a JSON media type at once; its body gives out only once the
// request's context is done, and then ends cleanly (io.EOF), as a transport racing a deadline may report a cut-off
// body. tail is what the body yields first. calls counts the requests; reached is closed by the first.
type cutOffTransport struct {
	tail    string
	calls   atomic.Int64
	reached chan struct{}
	once    sync.Once
}

func (c *cutOffTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c.calls.Add(1)
	c.once.Do(func() { close(c.reached) })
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

// TestDeadlineBeatsACleanEnd: a body that the deadline cut, and that the transport then reports as a
// clean end, is a guardrail that did not answer in time (transport, no result), never an answer: both adapters, with
// an empty body and with the first bytes of an answer. A whole JSON value read after the deadline is a complete
// answer and is judged as any other: a valid one is kept, a refused one stays answer. The deadline is fired by the
// test, so no clock is involved.
func TestDeadlineBeatsACleanEnd(t *testing.T) {
	segments := contractSegments(t)
	documents := shieldsDocuments(t)
	adapters := []struct {
		name    string
		valid   string
		texts   []string // what the adapter sends: none of it may reach an error
		inspect func(t *testing.T, tr http.RoundTripper) func(context.Context) (guardrail.Result, error)
	}{
		{"contract", contractAnswerFor(len(segments), "5"), segments, func(t *testing.T, tr http.RoundTripper) func(context.Context) (guardrail.Result, error) {
			g, err := NewContract(tlsEndpoint(t, serve(t, http.NotFound), contractHost, contractPath))
			if err != nil {
				t.Fatal(err)
			}
			g.client = &http.Client{Transport: tr}
			return func(ctx context.Context) (guardrail.Result, error) {
				return g.Inspect(ctx, guardrail.KindToolOutput, segments)
			}
		}},
		{"prompt shields", `{"documentsAnalysis":[{"attackDetected":false},{"attackDetected":false}]}`, documents, func(t *testing.T, tr http.RoundTripper) func(context.Context) (guardrail.Result, error) {
			g := newShields(t, serve(t, http.NotFound))
			g.client = &http.Client{Transport: tr}
			return func(ctx context.Context) (guardrail.Result, error) {
				return g.Inspect(ctx, guardrail.KindRetrieval, documents)
			}
		}},
	}
	for _, a := range adapters {
		cases := []struct {
			name  string
			tail  string
			want  error // nil: the answer is kept
			fired error // what the ended context reports; nil: context.DeadlineExceeded
		}{
			{"empty end", "", errTransport, nil},
			{"first bytes only", `{"contract":`, errTransport, nil},
			{"canceled", `{"contract":`, errTransport, context.Canceled},
			{"whole answer after the deadline", a.valid, nil, nil},
			{"whole refused answer after the deadline", `{}`, errAnswer, nil},
		}
		for _, c := range cases {
			t.Run(a.name+"/"+c.name, func(t *testing.T) {
				tr := &cutOffTransport{tail: c.tail, reached: make(chan struct{})}
				fired := c.fired
				if fired == nil {
					fired = context.DeadlineExceeded
				}
				got, err := inspectWhenErr(t, tr.reached, fired, a.inspect(t, tr))
				if tr.calls.Load() != 1 {
					t.Fatalf("%d requests", tr.calls.Load())
				}
				if c.want == nil {
					if err != nil || len(got.Findings) == 0 {
						t.Fatalf("a whole answer read after the deadline: %+v, error %v", got, err)
					}
					return
				}
				if !errors.Is(err, c.want) || Reason(err) != map[error]string{errTransport: "transport", errAnswer: "answer"}[c.want] || !reflect.DeepEqual(got, guardrail.Result{}) {
					t.Fatalf("result %+v, error %v, reason %q", got, err, Reason(err))
				}
				assertNoLeak(t, err, a.texts...)
			})
		}
	}
}
