package modelgw

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/policy/injection"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// The injection classify route (S3): the Tool Gateway's path to a model for its
// prompt-injection classifier. tool-gw composes no model gateway (provider keys, the tenant
// budget and the completion audit stay in control-api), so it asks here: one completion per
// segment through this process's ModelGateway, under the caller's tenant, so every segment is
// debited from the tenant's model budget and audited (agp.model.complete, with this request's id)
// like any other completion. The segments of one request are classified at most
// injectionConcurrency at a time, all under one deadline (injectionDeadline).
//
//	POST /v1/governance/injection/classify   {"segments": ["<text>", ...]}
//	200 {"model": "<name>", "prompt_version": "injection-classify.v1", "scores": [0..100, ...], "unusable": [i, ...]}
//
// scores[i] is segments[i]'s score in hundredths. A segment whose answer is unusable (not exactly
// {"score": N}, or from another model) costs only itself: its score is 0 and its index is listed in
// unusable (omitted when empty), so the caller drops that segment's model score and keeps the
// others'. Every other failure (the provider, the budget, the deadline) is the whole request's. The prompt is fixed apart from the text
// (injection.ModelPrompt) and handed to the gateway in process: nothing is written to the object
// store. What is kept of a segment is its completion's audit row: the sha256 of the segment
// text, the score and the model, never the text. The answer must be exactly {"score": N}
// (injection.ParseModelAnswer); one that is not is never a guessed score: it is listed unusable. An empty list is
// 200 with no score and nothing spent. A 404 is only ever the pack gate's (tool-gw reads it as
// the tenant's model pack being off). Who may call it is the composition's decision
// (cmd/control-api admits only the allowlisted tool-gw service identity).

// InjectionRoute is the classify route.
const InjectionRoute = "POST /v1/governance/injection/classify"

// InjectionPurpose is the completion purpose of a classify call.
const InjectionPurpose = "governance.injection_classify"

// MaxInjectionSegments bounds the segments of one classify call (the gateway's invoke bound).
const MaxInjectionSegments = 16

const (
	// injectionPromptPrefix names a classify prompt's ref, relative to the tenant prefix; the
	// prompt is passed in process (inlinePrompt) and never stored there.
	injectionPromptPrefix = "governance/injection/inline/"
	// injectionConcurrency bounds the completions of one classify request in flight at once.
	injectionConcurrency = 4
)

// injectionDeadline bounds the time for all the completions of one classify request, under the
// server's 30 s WriteTimeout (a variable for tests).
var injectionDeadline = 25 * time.Second

// maxInjectionBody admits MaxInjectionSegments of injection.MaxBytes each, JSON-escaped.
const maxInjectionBody = MaxInjectionSegments*6*injection.MaxBytes + 4<<10

// InjectionScores is the classify answer.
type InjectionScores struct {
	Model         string `json:"model"`
	PromptVersion string `json:"prompt_version"`
	Scores        []int  `json:"scores"`
	// Unusable lists, ascending, the segments with no usable answer (their score is 0).
	Unusable []int `json:"unusable,omitempty"`
}

var errInjectionAnswer = errors.New("modelgw: injection answer unusable")

// inlinePrompt is a prompt handed to Gateway.Complete in process for exactly one ref, instead of
// a stored object: the classify route's. It is set only here, never from a request.
type inlinePrompt struct {
	ref           string
	segmentSHA256 string
	prompt        []byte
}

type inlinePromptKey struct{}

// inlinePromptFor returns the in-process prompt bound to ctx for ref.
func inlinePromptFor(ctx context.Context, ref string) ([]byte, bool) {
	in, ok := ctx.Value(inlinePromptKey{}).(inlinePrompt)
	if !ok || in.ref != ref {
		return nil, false
	}
	return in.prompt, true
}

// NewInjectionHandler serves InjectionRoute with model over gw. It expects the authentication
// middleware to have bound the tenant; a missing dependency is 503.
func NewInjectionHandler(gw ModelGateway, model string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID, err := types.NewUUIDv7()
		if err != nil || gw == nil || model == "" {
			writeError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable", requestID)
			return
		}
		scope, ok := tenancy.FromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required", requestID)
			return
		}
		var body struct {
			Segments []string `json:"segments"`
		}
		decoder := json.NewDecoder(io.LimitReader(r.Body, maxInjectionBody+1))
		decoder.DisallowUnknownFields()
		if err = decoder.Decode(&body); err != nil || decoder.More() || body.Segments == nil || len(body.Segments) > MaxInjectionSegments {
			writeError(w, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request body", requestID)
			return
		}
		for _, text := range body.Segments {
			if len(text) > injection.MaxBytes {
				writeError(w, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request body", requestID)
				return
			}
		}
		ctx, cancel := context.WithTimeout(WithAttribution(r.Context(), Attribution{RequestID: requestID}), injectionDeadline)
		defer cancel()
		scores, unusable, err := classifyAll(ctx, cancel, gw, model, scope.TenantID, requestID, body.Segments)
		if err != nil {
			status, code, message := StatusFor(err)
			if status == http.StatusNotFound {
				status, code, message = http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable"
			}
			writeError(w, status, code, message, requestID)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(InjectionScores{Model: model, PromptVersion: injection.ModelPromptVersion, Scores: scores, Unusable: unusable})
	})
}

// ClassifyInjection classifies segments in process, as InjectionRoute does, for the tenant bound to ctx (: the
// tool registry's pinned MCP definitions, composed in cmd/control-api): one completion of model per segment through
// gw under InjectionPurpose, debited from the tenant's model budget and audited like the route's, all within the
// route's deadline. A missing tenant, a missing gateway or model, more than MaxInjectionSegments segments or one
// longer than injection.MaxBytes is refused before anything is spent. Who may spend the tenant's budget this way is
// the caller's decision (the registry only for a maker's pin, under the tenant's exec.modelgw pack).
func ClassifyInjection(ctx context.Context, gw ModelGateway, model string, segments []string) (InjectionScores, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return InjectionScores{}, ErrUnauthenticated
	}
	if gw == nil || model == "" || len(segments) > MaxInjectionSegments {
		return InjectionScores{}, ErrInvalidRequest
	}
	for _, text := range segments {
		if len(text) > injection.MaxBytes {
			return InjectionScores{}, ErrInvalidRequest
		}
	}
	requestID, err := types.NewUUIDv7()
	if err != nil {
		return InjectionScores{}, ErrProviderFailed
	}
	ctx, cancel := context.WithTimeout(WithAttribution(ctx, Attribution{RequestID: requestID}), injectionDeadline)
	defer cancel()
	scores, unusable, err := classifyAll(ctx, cancel, gw, model, scope.TenantID, requestID, segments)
	if err != nil {
		return InjectionScores{}, err
	}
	return InjectionScores{Model: model, PromptVersion: injection.ModelPromptVersion, Scores: scores, Unusable: unusable}, nil
}

// classifyAll classifies texts at most injectionConcurrency at a time. A segment with an unusable
// answer (errInjectionAnswer) is listed in unusable with score 0 and does not stop the others; any
// other failure cancels the rest and is the answer.
func classifyAll(ctx context.Context, cancel context.CancelFunc, gw ModelGateway, model, tenantID, requestID string, texts []string) (scores, unusable []int, err error) {
	scores = make([]int, len(texts))
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	slots := make(chan struct{}, injectionConcurrency)
	for i, text := range texts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var (
				got int
				err error
			)
			select {
			case slots <- struct{}{}:
				got, err = classify(ctx, gw, model, tenantID, text, "injection-"+requestID+"-"+strconv.Itoa(i))
				<-slots
			case <-ctx.Done():
				err = ErrProviderFailed
			}
			mu.Lock()
			defer mu.Unlock()
			switch {
			case errors.Is(err, errInjectionAnswer):
				unusable = append(unusable, i)
			case err != nil:
				if firstErr == nil {
					firstErr = err
				}
				cancel()
			default:
				scores[i] = got
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return nil, nil, firstErr
	}
	slices.Sort(unusable)
	return scores, unusable, nil
}

// classify asks the model for one segment's score, the prompt passed in process. Every failure
// is a gateway sentinel (or errInjectionAnswer, a 503): no upstream text leaves here.
func classify(ctx context.Context, gw ModelGateway, model, tenantID, text, key string) (int, error) {
	prompt := injection.ModelPrompt(text)
	sum, segment := sha256.Sum256(prompt), sha256.Sum256([]byte(text))
	ref := injectionPromptPrefix + hex.EncodeToString(sum[:])
	ctx = context.WithValue(ctx, inlinePromptKey{}, inlinePrompt{ref: ref, segmentSHA256: hex.EncodeToString(segment[:]), prompt: prompt})
	resp, err := gw.Complete(ctx, ModelRequest{TenantID: tenantID, Purpose: InjectionPurpose, Classification: []string{"internal"},
		Model: model, PromptRef: ref, IdempotencyKey: key})
	if err != nil {
		return 0, err
	}
	if resp.Model != model {
		return 0, errInjectionAnswer
	}
	score, err := injection.ParseModelAnswer(resp.Output)
	if err != nil {
		return 0, errInjectionAnswer
	}
	return score, nil
}
