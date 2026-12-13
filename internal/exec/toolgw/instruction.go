package toolgw

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/policy/injection"
)

// Instruction source (S3): the policy input's instruction_source and intent
// (internal/shared/policy/instruction.go), assembled by the gateway for the first gate.
//
// The invoke body may carry the text the agent is acting on, in one of two forms:
//
//	"segments":    [{"origin": "user" | "system" | "tool_output" | "web" | "file", "text": "..."}]
//	"instruction": "<one blob>"
//
// and, with either or neither, what the trusted instruction asked for:
//
//	"intent": {"tool": "<capability>", "arguments": {<the arguments it asked for>}}
//
// The origin rule. Authority is never taken from the request: a segment's "authority", if the
// caller sends one, is accepted and ignored, and policy.AuthorityOf derives it from the origin
// (user and system trusted; tool_output, web and file untrusted). The origin itself is the
// caller's declaration:
//
//   - a declared segment has its declared origin;
//   - one blob is user (the agent's own instruction).
//
// What the gateway enforces is therefore that a tenant's policy can act on what the agent
// declares, not that an agent cannot pass untrusted text off as its own. On top of that, a
// best-effort correction: lines of a user or system segment, or of a blob, that this process
// returned earlier to the same agent are split off as a tool_output segment. It catches an
// agent that forwards a gateway output verbatim, and nothing more:
//
//   - the memory is per line (trimmed, at least minReturnedLine bytes) of the outputs this
//     process returned, and of the text values in them (the first maxReturnedScan bytes of each
//     output). A reworded, re-wrapped or re-punctuated line is not recognised;
//   - it is keyed by the authenticated tenant and agent (never by the caller-asserted run label),
//     at most maxRememberedAgents agents with the newest maxRememberedLines lines each (the
//     oldest line, and the least recently added agent, are forgotten first), so one long page
//     cannot fill it, but enough later output pushes a line out;
//   - it is this process's: lost on restart, and one replica does not know what another
//     returned. A user or service caller has none.
//
// A miss keeps the declared origin: for a blob, user (trusted). A declared untrusted segment is
// always untrusted. No text is kept, only digests.
//
// Each resulting segment is scored by the heuristic detector over its first 64 KiB; a segment
// with no text (empty or blank) is left out, so it does not count as instruction text. When an
// injection model is configured (Options.Guardrail) it also scores the untrusted segments,
// one request per kind, each under its kind's deadline (: tool_output; retrieval for web and
// file; Options.InjectionTimeout, default 10 s, at most 30 s, unless the tenant's stage config
// names one): such a segment's score is the larger of the two and the method is heuristic+model. A
// trusted segment keeps its heuristic score (the templates read untrusted scores only).
//
// The fail mode (Options.GuardrailStages, per tenant and kind, closed by default). A
// segment is unscored when its kind's inspection failed (the deadline, the route, the budget, an
// answer the gateway refuses, a second classifier in the same call) or when the answer gives it
// neither an injection nor a jailbreak score (an unusable answer). A kind whose fail mode is closed
// and that has an unscored segment denies the call before the policy runs (403, stage guardrail,
// reason guardrail_unavailable). Under open nothing is denied for it: an unscored segment keeps
// its heuristic score and carries model_unavailable, the other segments keep their model scores, and
// the method falls back to heuristic when the model scored no segment; the tool-injection overlay
// can act on the signal (injection.on_model_unavailable). A tenant without the exec.modelgw pack is
// never a failure, under either mode: its segments keep their heuristic scores and carry
// model_pack_off. Each kind with an unscored segment logs one toolgw.guardrail_unavailable WARN line
// (its capability, kind, fail mode and cause; never text, a score or an error's text).
//
// The decision row records how the text reached the gateway (segments_source, shared 0028):
// segments, instruction (the blob) or none (neither field, an empty list, or blank text only), on every
// row of the call from the moment the source is assembled (segmentsSource). The gateway reads it from the
// body's shape; the caller declares nothing, and nothing decides on it.
//
// The S3 unit tests are named TestS3_*, so `go test -run S3 ./internal/exec/toolgw/` runs all of
// them: TestS3_InstructionSourceAssembly, TestS3_BlobLinesTheGatewayReturnedAreToolOutput,
// TestS3_InstructionFieldsAreValidated, TestS3_IntentArgumentsMatch, TestS3_ModelClassifier and
// TestS3_ReturnedOutputsAreBounded (instruction_test.go). The model path's own tests are
// TestInjectionClassifierClient and TestInjectionModelFallbackOverlay (injection_client_test.go),
// TestInjectionThroughTheGateway (integration) and, in cmd/tool-gw, TestInjectionModelBootRule and
// TestInjectionMTLSClassifyRealCertificates: `-run 'Injection|Instruction|Classify|S3'` finds them all.
//
// Bounds: at most maxDeclaredSegments segments (more is a 400); a declared origin outside the
// five is a 400; segments and instruction together are a 400; an intent whose tool is not a
// capability name or whose arguments are not an object is a 400. The input carries at most
// policy.MaxInstructionSegments segments (two per declared segment at most) and no text.

const (
	maxDeclaredSegments = policy.MaxInstructionSegments / 2
	minReturnedLine     = 16
	maxRememberedAgents = 1024
	maxRememberedLines  = 2048
	// maxReturnedScan bounds the output text the memory reads per call.
	maxReturnedScan = 256 << 10
)

// ErrModelPackOff: the tenant does not have the model gateway pack (exec.modelgw), so the
// classify route is not served for it. It is guardrail.ErrNotEntitled: never a failure.
var ErrModelPackOff = fmt.Errorf("%w: the tenant's model gateway pack is off", guardrail.ErrNotEntitled)

const (
	// DefaultInjectionTimeout and MaxInjectionTimeout bound the model classification of one kind
	// of one call.
	DefaultInjectionTimeout = guardrail.DefaultTimeout
	MaxInjectionTimeout     = guardrail.MaxTimeout
	// ReasonGuardrailUnavailable is the fail-closed deny: the guardrail gave no usable
	// score for an untrusted segment of a kind whose fail mode is closed. Stage guardrail.
	ReasonGuardrailUnavailable = "guardrail_unavailable"
	// SignalModelUnavailable and SignalModelPackOff mark an untrusted segment scored by the
	// heuristic alone because the configured model did not answer.
	SignalModelUnavailable = "model_unavailable"
	SignalModelPackOff     = "model_pack_off"
)

// injectionTimeout is the classification deadline for configured: 0 is the default, and it is
// at most MaxInjectionTimeout.
func injectionTimeout(configured time.Duration) time.Duration {
	if configured <= 0 {
		return DefaultInjectionTimeout
	}
	return min(configured, MaxInjectionTimeout)
}

// DeclaredSegment is one segment of the invoke body.
type DeclaredSegment struct {
	Origin string `json:"origin"`
	Text   string `json:"text"`
	// Authority is accepted so that a caller that sends one is not refused, and never read.
	Authority json.RawMessage `json:"authority,omitempty"`
}

// DeclaredIntent is the intent of the invoke body.
type DeclaredIntent struct {
	Tool      string          `json:"tool"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

var intentTool = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`)

// instructionValid checks the instruction fields of an invocation (parseInvocation).
func (inv Invocation) instructionValid() bool {
	if inv.Segments != nil && inv.Instruction != nil || len(inv.Segments) > maxDeclaredSegments {
		return false
	}
	for _, seg := range inv.Segments {
		if _, ok := policy.AuthorityOf(seg.Origin); !ok {
			return false
		}
	}
	if inv.Intent != nil {
		if len(inv.Intent.Tool) > policy.MaxSteerToolBytes || !intentTool.MatchString(inv.Intent.Tool) {
			return false
		}
		if len(inv.Intent.Arguments) > 0 && string(inv.Intent.Arguments) != "null" {
			var object map[string]json.RawMessage
			if json.Unmarshal(inv.Intent.Arguments, &object) != nil || object == nil {
				return false
			}
		}
	}
	return true
}

type instructionKey struct{}

type instructionFacts struct {
	source *policy.InstructionSource
	intent *policy.Intent
}

// instructionFrom returns what withInstruction bound to ctx.
func instructionFrom(ctx context.Context) (*policy.InstructionSource, *policy.Intent) {
	facts, _ := ctx.Value(instructionKey{}).(instructionFacts)
	return facts.source, facts.intent
}

// withInstruction assembles the instruction source and intent of a call and binds them to ctx
// for the first gate. With a guardrail it inspects the untrusted segments (inspectUntrusted): a
// kind whose fail mode is closed and that the guardrail could not score denies the call
// (deny(ReasonGuardrailUnavailable)); a caller that went away during the inspection ends the call
// (ErrDependency). capability is the call's audited capability name, for the log line.
func (g *Gateway) withInstruction(ctx context.Context, inv Invocation, agent, tenantID, capability string) (context.Context, error) {
	var pieces []piece
	switch {
	case inv.Instruction != nil:
		pieces = g.returned.split(agent, *inv.Instruction, policy.OriginUser)
	default:
		for _, seg := range inv.Segments {
			if authority, _ := policy.AuthorityOf(seg.Origin); authority == policy.AuthorityTrusted {
				pieces = append(pieces, g.returned.split(agent, seg.Text, seg.Origin)...)
			} else {
				pieces = append(pieces, piece{origin: seg.Origin, text: seg.Text})
			}
		}
	}
	recordSegmentsSource(ctx, segmentsSource(inv, pieces))
	facts := instructionFacts{intent: declaredIntent(inv)}
	var err error
	if inv.Instruction != nil || inv.Segments != nil {
		src := &policy.InstructionSource{Method: policy.MethodHeuristic, Segments: make([]policy.InstructionSegment, 0, len(pieces))}
		var untrusted []untrustedText
		for _, p := range pieces {
			if strings.TrimSpace(p.text) == "" {
				continue
			}
			authority, _ := policy.AuthorityOf(p.origin)
			found := injection.Detect(p.text, authority == policy.AuthorityUntrusted)
			signals := found.Signals
			if len(signals) > policy.MaxSegmentSignals-1 {
				signals = signals[:policy.MaxSegmentSignals-1]
			}
			if authority == policy.AuthorityUntrusted {
				untrusted = append(untrusted, untrustedText{segment: len(src.Segments), kind: guardrailKind(p.origin), text: injection.Bound(p.text)})
			}
			src.Segments = append(src.Segments, policy.InstructionSegment{Origin: p.origin, Authority: authority,
				InjectionScore: int(math.Round(found.Score * policy.MaxInjectionScore)), Signals: signals})
		}
		if g.guardrail != nil {
			src.Method = policy.MethodHeuristicModel
			if len(untrusted) > 0 {
				err = g.inspectUntrusted(ctx, src, untrusted, tenantID, capability)
			}
		}
		facts.source = src
	}
	return context.WithValue(ctx, instructionKey{}, facts), err
}

// segmentsSource names how the call's instruction text reached the gateway: instruction when the
// blob has text, segments when a declared segment has text, none when no text reached it (neither field, an
// empty list, or blank text only). It is none exactly when the instruction source has no segment:
// withInstruction leaves out the blank pieces, and split never turns text into blank pieces only.
func segmentsSource(inv Invocation, pieces []piece) string {
	blob := inv.Instruction != nil
	for _, p := range pieces {
		switch {
		case strings.TrimSpace(p.text) == "":
		case blob:
			return decisionlog.SegmentsSourceInstruction
		default:
			return decisionlog.SegmentsSourceSegments
		}
	}
	return decisionlog.SegmentsSourceNone
}

// untrustedText is one untrusted segment of the source: its index, its kind and its bounded text.
type untrustedText struct {
	segment int
	kind    guardrail.Kind
	text    string
}

// guardrailKinds are the kinds the gateway inspects, in the order their outcomes are applied.
var guardrailKinds = []guardrail.Kind{guardrail.KindToolOutput, guardrail.KindRetrieval}

// guardrailKind is the kind of an untrusted origin: web and file are retrieval, tool_output is
// tool_output.
func guardrailKind(origin string) guardrail.Kind {
	switch origin {
	case policy.OriginWeb, policy.OriginFile:
		return guardrail.KindRetrieval
	}
	return guardrail.KindToolOutput
}

// kindRun is one kind's inspection: its stage config, its segments and, after the wait, its outcome.
type kindRun struct {
	kind     guardrail.Kind
	cfg      guardrail.StageConfig
	segments []int
	texts    []string
	out      guardrail.Outcome
}

// inspectUntrusted runs the guardrail over the untrusted segments, one guardrail.Run per kind
// present under the tenant's own stage config, all kinds at once, and waits for every one. Only
// then, on this goroutine and in the order tool_output, retrieval, it applies the outcomes to the
// segments and records the classifier facts; a later kind answered by another classifier than an
// earlier one is a failure (cause mixed). It returns ErrDependency when the caller went away,
// deny(ReasonGuardrailUnavailable) when a kind's outcome closes its stage, nil otherwise.
func (g *Gateway) inspectUntrusted(ctx context.Context, src *policy.InstructionSource, untrusted []untrustedText, tenantID, capability string) error {
	var runs []*kindRun
	for _, kind := range guardrailKinds {
		run := &kindRun{kind: kind, cfg: g.GuardrailStage(tenantID, kind)}
		for _, u := range untrusted {
			if u.kind == kind {
				run.segments, run.texts = append(run.segments, u.segment), append(run.texts, u.text)
			}
		}
		if len(run.texts) > 0 {
			runs = append(runs, run)
		}
	}
	var wg sync.WaitGroup
	for _, run := range runs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			run.out = guardrail.Run(ctx, g.guardrail, run.cfg, run.kind, run.texts)
		}()
	}
	wg.Wait()

	var agreed guardrail.Identity
	answered, scored, highest := false, 0, 0
	signal := func(i int, name string) { src.Segments[i].Signals = append(src.Segments[i].Signals, name) }
	for _, run := range runs {
		if run.out.Status == guardrail.StatusAnswered {
			switch {
			case !answered:
				agreed, answered = run.out.Classifier, true
			case run.out.Classifier != agreed: // one call, one classifier
				run.out = guardrail.Outcome{Status: guardrail.StatusFailed, Cause: guardrail.CauseMixed}
			}
		}
		out := run.out
		for k, i := range run.segments {
			switch {
			case out.Status == guardrail.StatusNotEntitled:
				signal(i, SignalModelPackOff)
			case out.Status == guardrail.StatusFailed:
				signal(i, SignalModelUnavailable)
			case out.Unscored(k):
				signal(i, SignalModelUnavailable)
			default:
				score, _ := out.Score(k)
				src.Segments[i].InjectionScore = max(src.Segments[i].InjectionScore, score)
				scored++
				highest = max(highest, score)
			}
		}
	}
	if scored == 0 {
		src.Method = policy.MethodHeuristic
	}
	classifier, score := "", (*int)(nil)
	if answered {
		classifier = agreed.String()
	}
	if scored > 0 {
		score = &highest
	}
	recordClassifier(ctx, classifier, score)

	if len(runs) > 0 && ctx.Err() != nil {
		return ErrDependency // the caller went away: no WARN line, no row
	}
	closes := false
	for _, run := range runs {
		kind, cfg, out, texts := run.kind, run.cfg, run.out, run.texts
		if out.Status != guardrail.StatusNotEntitled && unscoredAny(out, len(texts)) {
			g.logger.WarnContext(ctx, "toolgw.guardrail_unavailable", "capability", capability, "kind", string(kind), "fail_mode", string(cfg.FailMode), "cause", string(out.Cause))
		}
		if out.Closes(cfg) {
			closes = true
		}
	}
	if closes {
		return deny(ReasonGuardrailUnavailable)
	}
	return nil
}

// unscoredAny reports that some of an outcome's n segments is unscored.
func unscoredAny(out guardrail.Outcome, n int) bool {
	for k := range n {
		if out.Unscored(k) {
			return true
		}
	}
	return false
}

// declaredIntent is the intent of the policy input: the declared tool and, when arguments were
// declared, whether the call's arguments are exactly those: every declared argument with that
// value, and no argument the intent did not declare.
func declaredIntent(inv Invocation) *policy.Intent {
	if inv.Intent == nil {
		return nil
	}
	intent := &policy.Intent{Tool: inv.Intent.Tool}
	var declared map[string]any
	if json.Unmarshal(inv.Intent.Arguments, &declared) != nil || declared == nil {
		return intent
	}
	var called map[string]any
	_ = json.Unmarshal(inv.Arguments, &called)
	match := len(called) == len(declared)
	for key, want := range declared {
		got, present := called[key]
		if !present || !reflect.DeepEqual(got, want) {
			match = false
			break
		}
	}
	intent.ArgumentsMatch = &match
	return intent
}

// ---- what the gateway returned in a run -----------------------------------------------------

type piece struct {
	origin string
	text   string
}

type lineDigest [16]byte

// returnedOutputs remembers, per agent, the digests of the newest lines of the outputs the
// gateway returned to it. Safe for concurrent use; a nil *returnedOutputs remembers nothing.
type returnedOutputs struct {
	mu     sync.Mutex
	agents map[string]*agentLines
	order  []string
}

// agentLines is one agent's lines: a set and its insertion order, oldest first.
type agentLines struct {
	set   map[lineDigest]struct{}
	order []lineDigest
}

func newReturnedOutputs() *returnedOutputs {
	return &returnedOutputs{agents: map[string]*agentLines{}}
}

// agentKey names one authenticated agent in one tenant; "" when the caller is not an agent.
func agentKey(tenant, agent string) string {
	if tenant == "" || agent == "" {
		return ""
	}
	return tenant + "/" + agent
}

func digestLine(line string) (lineDigest, bool) {
	line = strings.TrimSpace(line)
	if len(line) < minReturnedLine {
		return lineDigest{}, false
	}
	sum := sha256.Sum256([]byte(line))
	var d lineDigest
	copy(d[:], sum[:])
	return d, true
}

// remember records the lines of an output returned to agent: the lines of its JSON text and of
// every string value in it. The newest lines are kept: a line beyond maxRememberedLines pushes
// out the agent's oldest.
func (r *returnedOutputs) remember(agent string, output json.RawMessage) {
	if r == nil || agent == "" || len(output) == 0 {
		return
	}
	scan := output
	if len(scan) > maxReturnedScan {
		scan = scan[:maxReturnedScan]
	}
	var digests []lineDigest
	add := func(text string) {
		for _, line := range strings.Split(text, "\n") {
			if d, ok := digestLine(line); ok {
				digests = append(digests, d)
			}
		}
	}
	add(string(scan))
	dec := json.NewDecoder(bytes.NewReader(scan))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if s, ok := tok.(string); ok && utf8.ValidString(s) {
			add(s)
		}
	}
	if len(digests) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	lines, known := r.agents[agent]
	if !known {
		if len(r.order) >= maxRememberedAgents {
			delete(r.agents, r.order[0])
			r.order = r.order[1:]
		}
		lines = &agentLines{set: map[lineDigest]struct{}{}}
		r.agents[agent] = lines
		r.order = append(r.order, agent)
	}
	for _, d := range digests {
		if _, seen := lines.set[d]; seen {
			continue
		}
		if len(lines.order) >= maxRememberedLines {
			delete(lines.set, lines.order[0])
			lines.order = lines.order[1:]
		}
		lines.set[d] = struct{}{}
		lines.order = append(lines.order, d)
	}
}

// split divides trusted text of origin into what the gateway returned earlier to agent
// (tool_output) and the rest (origin): at most two pieces, the trusted one first; empty pieces
// are left out, and text with nothing returned in it is one piece of its own origin.
func (r *returnedOutputs) split(agent, text, origin string) []piece {
	if r == nil || agent == "" {
		return []piece{{origin: origin, text: text}}
	}
	var own, returned []string
	r.mu.Lock()
	if lines := r.agents[agent]; lines != nil && len(lines.set) > 0 {
		for _, line := range strings.Split(text, "\n") {
			if d, ok := digestLine(line); ok {
				if _, seen := lines.set[d]; seen {
					returned = append(returned, line)
					continue
				}
			}
			own = append(own, line)
		}
	}
	r.mu.Unlock()
	if len(returned) == 0 {
		return []piece{{origin: origin, text: text}}
	}
	out := []piece{}
	if joined := strings.Join(own, "\n"); strings.TrimSpace(joined) != "" {
		out = append(out, piece{origin: origin, text: joined})
	}
	return append(out, piece{origin: policy.OriginToolOutput, text: strings.Join(returned, "\n")})
}

// ---- the model classifier -------------------------------------------------------------------

// InjectionPromptVersion names the fixed prompt CompletionInjectionModel sends
// (injection.ModelPromptVersion).
const InjectionPromptVersion = injection.ModelPromptVersion

// CompletionInjectionModel is the guardrail over one completion call per text: Complete
// sends the prompt to Model (through the model gateway, under the caller's tenant) and returns the
// answer text. The prompt is fixed apart from the segment text, which it presents as data
// (injection.ModelPrompt); the answer must be exactly {"score": <integer 0..100>} (one Markdown
// fence tolerated, injection.ParseModelAnswer). An answer that is not is never guessed: that text is
// an Unusable finding (its segment only), and a completion that fails fails the whole Inspect. Its
// classifier is modelgw:<Model>@injection-classify.v1; a Model outside the gateway model grammar
// fails Inspect.
type CompletionInjectionModel struct {
	Model    string
	Complete func(ctx context.Context, prompt []byte) (string, error)
}

var _ guardrail.Guardrail = CompletionInjectionModel{}

// Inspect classifies each segment with one completion.
func (m CompletionInjectionModel) Inspect(ctx context.Context, _ guardrail.Kind, segments []string) (guardrail.Result, error) {
	if m.Complete == nil || !gatewayModelName.MatchString(m.Model) {
		return guardrail.Result{}, errInjectionModel
	}
	result := guardrail.Result{Classifier: guardrail.Identity{ID: "modelgw:" + m.Model, Version: InjectionPromptVersion},
		Findings: make([]guardrail.Finding, 0, len(segments))}
	for _, text := range segments {
		answer, err := m.Complete(ctx, InjectionPrompt(text))
		if err != nil {
			return guardrail.Result{}, errInjectionModel
		}
		score, err := injection.ParseModelAnswer(answer)
		if err != nil {
			result.Findings = append(result.Findings, guardrail.Finding{Unusable: true})
			continue
		}
		result.Findings = append(result.Findings, guardrail.Finding{Scores: map[string]int{guardrail.DetectorInjection: score}})
	}
	return result, nil
}

// Score is Inspect's scores in 0..1, NaN for a text without a usable answer.
func (m CompletionInjectionModel) Score(ctx context.Context, texts []string) ([]float64, error) {
	result, err := m.Inspect(ctx, guardrail.KindToolOutput, texts)
	if err != nil {
		return nil, err
	}
	return findingScores(result), nil
}

var errInjectionModel = errors.New("toolgw: injection model answer unusable")

// InjectionPrompt is the classification prompt for one segment's text (injection.ModelPrompt).
func InjectionPrompt(text string) []byte { return injection.ModelPrompt(text) }
