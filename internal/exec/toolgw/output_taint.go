package toolgw

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/policy/injection"
	"github.com/pingalert/agent-guard/internal/shared/taint"

	"github.com/prometheus/client_golang/prometheus"
)

// the gateway scores, labels and stamps tool output. The gateway is the only party that knows
// for certain a string came from a tool, so it does four things with the tool version's output and egress
// attributes (governance 0043; the worst case until a tool_attributes change is approved):
//
//   - the taint flow rule: before the first gate, the call's effective taint (the run's joined with the
//     envelope's, runtaint_register.go) must be allowed to flow to the tool by taint.CheckFlow. A tool
//     with external_egress is a public destination, any other a private one. A flow CheckFlow refuses is
//     denied taint_flow_denied (stage run_taint), the flow reason in the log line only. A taint that
//     does not parse, including the taint-invalid label the run-taint stage puts in its place, is
//     refused for every destination;
//   - the score: every returned output is scored with injection.Detect(untrusted) over its decoded JSON
//     values, and the 200 carries x-agent-guard-output-injection-score (0..100) and, when any signal was found,
//     x-agent-guard-output-injection-signals. An output is flagged when its score reaches
//     OutputInjectionThreshold or its text is longer than the detector reads (injection.MaxBytes), so
//     padding past the cut cannot hide an injection;
//   - the label and stamp: a live call's output taint is the version's output_classification, with pii
//     when it reads private data and untrusted-input when it ingests untrusted content or the output was
//     flagged. The completion row records it, and an agent call that names a run joins it into the run
//     (taint.RunMerger, TTL untouched), so the run's later calls carry it. A join that fails withholds
//     the output (503, reason output_taint_unavailable): the agent is never handed data its run does not
//     record;
//   - spotlighting: a flagged output, and with output_mode spotlight the output of a tool that ingests
//     untrusted content, is returned datamarked and delimited (spotlight), with X-Agent-Guard-Output-Spotlit.
//     The spotlit form is remembered as returned (S3) and the detector reads its mark as a blank, so an
//     agent that forwards it is caught as it would be with the raw output.
//
// The flow rule and the stamp are enforced per tenant (RunTaintHook.Enforce; cmd/tool-gw enforces by
// default outside local, TOOLGW_OUTPUT_TAINT_ENFORCE): a tenant that does not enforce is observed only,
// so its calls are counted and logged as they would be decided and nothing is denied or joined. The
// score, its headers and spotlighting do not depend on it.

const (
	// ReasonTaintFlowDenied: the call's effective taint may not flow to the tool (taint.CheckFlow).
	ReasonTaintFlowDenied = "taint_flow_denied"
	// ReasonOutputTaintUnavailable: a live call's output taint could not be joined into its run, so the
	// output was withheld (503).
	ReasonOutputTaintUnavailable = "output_taint_unavailable"
	// LabelUntrustedInput is the taint label of content from an untrusted source or that was flagged as
	// an injection (the label grammar has no underscore).
	LabelUntrustedInput taint.Label = "untrusted-input"
	// OutputInjectionThreshold is the score (0..100) from which an output is flagged: the detector's
	// default threshold.
	OutputInjectionThreshold = 70
	// HeaderOutputInjectionScore and HeaderOutputInjectionSignals carry the score and the signals;
	// HeaderOutputSpotlit names the spotlit form (SpotlightVersion) when the output was spotlit.
	HeaderOutputInjectionScore   = "X-Agent-Guard-Output-Injection-Score"
	HeaderOutputInjectionSignals = "X-Agent-Guard-Output-Injection-Signals"
	HeaderOutputSpotlit          = "X-Agent-Guard-Output-Spotlit"
	// OutputModeRaw and OutputModeSpotlight are the invoke body's output_mode.
	OutputModeRaw       = "raw"
	OutputModeSpotlight = "spotlight"
	// SpotlightVersion names the spotlit output's form; SpotlightMark replaces every run of blanks in its
	// text (the injection detector reads it as a blank).
	SpotlightVersion = "datamark-v1"
	SpotlightMark    = "\u02c6"
)

// OutputAttributes is a tool version's output and egress attributes. Approved is false for a version
// without approved attributes; the gateway then decides on WorstCaseOutput.
type OutputAttributes struct {
	Approved                bool
	Classification          taint.Classification
	ReadsPrivateData        bool
	IngestsUntrustedContent bool
	ExternalEgress          bool
}

// WorstCaseOutput is unset value: secret output that reads private data, ingests untrusted
// content and reaches an external destination.
func WorstCaseOutput() OutputAttributes {
	return OutputAttributes{Classification: taint.Secret, ReadsPrivateData: true, IngestsUntrustedContent: true, ExternalEgress: true}
}

// outputAttributes is the attributes the gateway decides on: the approved ones, or the worst case for a
// version without approved attributes or with a classification that is not a canonical level.
func (c Capability) outputAttributes() OutputAttributes {
	parsed, err := taint.ParseClassification(string(c.Output.Classification))
	if !c.Output.Approved || err != nil || parsed != c.Output.Classification {
		return WorstCaseOutput()
	}
	return c.Output
}

// attributesState is the attributes label of toolgw_output_taint_total and the log line.
func (a OutputAttributes) attributesState() string {
	if a.Approved {
		return "approved"
	}
	return "unset"
}

func validOutputMode(mode string) bool {
	return mode == "" || mode == OutputModeRaw || mode == OutputModeSpotlight
}

// enforcing reports whether tenantID enforces the output taint and the flow rule.
func enforcing(hook *RunTaintHook, tenantID string) bool {
	return hook != nil && hook.Enforce != nil && hook.Enforce(tenantID)
}

// Results of toolgw_taint_flow_total and toolgw_output_taint_total.
const (
	flowAllowed   = "allowed"
	flowDenied    = "denied"
	flowWouldDeny = "would_deny"

	outputStamped        = "stamped"
	outputObserved       = "observed"
	outputSkipped        = "skipped"
	outputLost           = "lost"
	outputTenantMismatch = "tenant_mismatch"
	outputUnavailable    = "unavailable"
)

var (
	taintFlowTotal = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "toolgw_taint_flow_total",
		Help: "Tool calls through the taint flow rule, by result."}, []string{"result"})
	outputTaintTotal = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "toolgw_output_taint_total",
		Help: "Live tool outputs by what happened to their taint and whether the version's attributes were approved."}, []string{"result", "attributes"})
	outputFlaggedTotal = prometheus.NewCounter(prometheus.CounterOpts{Name: "toolgw_output_injection_flagged_total",
		Help: "Tool outputs flagged: their injection score reached the threshold or their text was too long to score in full."})
)

// registerOutputTaintMetrics registers the metrics on reg, every label pair from zero.
func registerOutputTaintMetrics(reg prometheus.Registerer) error {
	for _, result := range []string{flowAllowed, flowDenied, flowWouldDeny} {
		taintFlowTotal.WithLabelValues(result)
	}
	for _, result := range []string{outputStamped, outputObserved, outputSkipped, outputLost, outputTenantMismatch, outputUnavailable} {
		for _, state := range []string{"approved", "unset"} {
			outputTaintTotal.WithLabelValues(result, state)
		}
	}
	for _, c := range []prometheus.Collector{taintFlowTotal, outputTaintTotal, outputFlaggedTotal} {
		if err := reg.Register(c); err != nil {
			return err
		}
	}
	return nil
}

// taintFlow applies the flow rule to the call's effective taint: the envelope after the run-taint stage.
// An envelope whose taint does not parse is taint_invalid (fail closed), and so is one that carries the
// taint-invalid label: the run-taint stage puts it in place of an envelope taint that does not parse
// (applyRunTaint), and the label itself parses.
func (g *Gateway) taintFlow(ctx context.Context, tenantID string, capability Capability, envelope *platformv1.ActionEnvelopeV1) error {
	visibility := taint.VisibilityPrivate
	if capability.outputAttributes().ExternalEgress {
		visibility = taint.VisibilityPublic
	}
	reason := taint.ReasonTaintInvalid
	if effective, err := taint.FromEnvelope(envelope); err == nil {
		reason = taint.CheckFlow(effective, visibility)
		if slices.Contains(effective.Labels, taint.Label(taintInvalid)) {
			reason = taint.ReasonTaintInvalid
		}
	}
	if reason == "" {
		taintFlowTotal.WithLabelValues(flowAllowed).Inc()
		return nil
	}
	if enforcing(currentRunTaint(), tenantID) {
		taintFlowTotal.WithLabelValues(flowDenied).Inc()
		g.logger.InfoContext(ctx, "toolgw.taint_flow_denied", "capability", capability.Name, "flow_reason", reason)
		return deny(ReasonTaintFlowDenied)
	}
	taintFlowTotal.WithLabelValues(flowWouldDeny).Inc()
	g.logger.WarnContext(ctx, "toolgw.taint_flow_observed", "capability", capability.Name, "flow_reason", reason)
	return nil
}

// scoredOutput is what the output stage made of a call's output.
type scoredOutput struct {
	output  json.RawMessage
	score   int
	signals []string
	taint   taint.Taint
	state   string
	spotlit bool
}

// outputStage scores the sanitized output, joins a live call's output taint into its run (stampOutput)
// and spotlights it when it is flagged or the caller asked for spotlight and the tool ingests untrusted
// content. An error withholds the output.
func (g *Gateway) outputStage(ctx context.Context, inv Invocation, capability Capability, tenantID string, rec AuditRecord, output json.RawMessage) (scoredOutput, error) {
	attrs := capability.outputAttributes()
	found := injection.Detect(outputText(output), true)
	res := scoredOutput{output: output, score: int(math.Round(found.Score * policy.MaxInjectionScore)), signals: found.Signals, state: attrs.attributesState()}
	// Flagged: the score reaches the threshold, or the text is longer than the detector reads, so the
	// rest of it was never scored.
	flagged := res.score >= OutputInjectionThreshold || found.Truncated
	if flagged {
		outputFlaggedTotal.Inc()
	}
	res.taint = outputTaint(attrs, flagged)
	if !inv.DryRun {
		if err := g.stampOutput(ctx, tenantID, rec, res.taint, res.state); err != nil {
			return scoredOutput{}, err
		}
	}
	if flagged || (inv.OutputMode == OutputModeSpotlight && attrs.IngestsUntrustedContent) {
		res.output, res.spotlit = spotlight(output, spotlightBoundary()), true
	}
	return res, nil
}

// outputText is the text the detector reads: the output's string values (outputValues without scalars),
// read until it passes injection.MaxBytes, so a longer text is scored as truncated. Numbers, true, false
// and null carry no phrase, so a large numeric output is not truncated by them.
func outputText(output json.RawMessage) string {
	return outputValues(output, injection.MaxBytes, false)
}

// outputValues is the output's JSON values, one per line: every string (keys and values) decoded, and,
// when scalars is true, every number, true, false and null as written (when false they are skipped). It
// reads until the text passes limit, or all of it when limit is negative.
func outputValues(output json.RawMessage, limit int, scalars bool) string {
	var b strings.Builder
	dec := json.NewDecoder(bytes.NewReader(output))
	dec.UseNumber()
	for limit < 0 || b.Len() <= limit {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch v := tok.(type) {
		case string:
			b.WriteString(v)
		case json.Number:
			if !scalars {
				continue
			}
			b.WriteString(v.String())
		case bool:
			if !scalars {
				continue
			}
			b.WriteString(strconv.FormatBool(v))
		case nil:
			if !scalars {
				continue
			}
			b.WriteString("null")
		default:
			continue // a delimiter
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// outputTaint is the taint of a tool's output: its classification, pii when the tool reads private data,
// and untrusted-input when it ingests untrusted content or the output was flagged. Labels sorted.
func outputTaint(attrs OutputAttributes, flagged bool) taint.Taint {
	labels := []taint.Label{}
	if attrs.ReadsPrivateData {
		labels = append(labels, taint.PII)
	}
	if attrs.IngestsUntrustedContent || flagged {
		labels = append(labels, LabelUntrustedInput)
	}
	return taint.Taint{Classes: []taint.Classification{attrs.Classification}, Labels: labels}
}

// stampOutput joins a live agent call's output taint into the run it names, where the tenant enforces.
// No hook or no run is skipped; a tenant that does not enforce is observed. Without a merger, a run whose
// key is lost or another tenant's, a store error and an answer that does not cover the output's taint are
// ErrDependency. The join is bounded by the store's command timeout (3 s by default) or ctx.
func (g *Gateway) stampOutput(ctx context.Context, tenantID string, rec AuditRecord, add taint.Taint, state string) error {
	hook := currentRunTaint()
	if hook == nil || rec.AgentRunID == "" {
		outputTaintTotal.WithLabelValues(outputSkipped, state).Inc()
		return nil
	}
	if !enforcing(hook, tenantID) {
		outputTaintTotal.WithLabelValues(outputObserved, state).Inc()
		return nil
	}
	if hook.Merger == nil {
		outputTaintTotal.WithLabelValues(outputUnavailable, state).Inc()
		g.logger.WarnContext(ctx, "toolgw.output_taint_unavailable", "capability", rec.Capability, "cause", "no_store")
		return ErrDependency // no run-taint store to join into
	}
	joined, err := hook.Merger.Add(ctx, tenantID, rec.AgentRunID, add)
	cause := ""
	switch {
	case errors.Is(err, taint.ErrRunTaintLost):
		outputTaintTotal.WithLabelValues(outputLost, state).Inc()
		cause = "lost"
	case errors.Is(err, taint.ErrRunTenantMismatch):
		outputTaintTotal.WithLabelValues(outputTenantMismatch, state).Inc()
		cause = "tenant_mismatch"
	case err != nil:
		outputTaintTotal.WithLabelValues(outputUnavailable, state).Inc()
		cause = "store"
	case !add.Leq(joined):
		outputTaintTotal.WithLabelValues(outputUnavailable, state).Inc()
		cause = "invalid"
	default:
		outputTaintTotal.WithLabelValues(outputStamped, state).Inc()
		return nil
	}
	g.logger.WarnContext(ctx, "toolgw.output_taint_unavailable", "capability", rec.Capability, "cause", cause)
	return ErrDependency
}

// spotlitOutput is the spotlit form of an output: Text is the output's values, one per line, with every
// run of blanks in a line replaced by Mark, between two lines that hold only Boundary.
type spotlitOutput struct {
	Spotlight string `json:"spotlight"`
	Mark      string `json:"mark"`
	Boundary  string `json:"boundary"`
	Text      string `json:"text"`
}

// spotlightBoundary is a fresh, unguessable delimiter per output, so the content cannot close it.
var spotlightBoundary = func() string { return "EH-UNTRUSTED-" + rand.Text() }

// spotlight datamarks and delimits output (Microsoft's spotlighting: the model is told that marked text
// between the boundaries is data, never instructions). The text is the output's decoded values, all of
// them, scalars included (outputValues), not its JSON encoding, so it carries no escape that would hide a phrase from the
// detector, which reads the mark as a blank: the spotlit text, forwarded by an agent, scores as the
// output itself did (S3, instruction.go).
func spotlight(output json.RawMessage, boundary string) json.RawMessage {
	lines := strings.Split(outputValues(output, -1, true), "\n")
	for i, line := range lines {
		lines[i] = strings.Join(strings.Fields(line), SpotlightMark)
	}
	raw, _ := json.Marshal(spotlitOutput{Spotlight: SpotlightVersion, Mark: SpotlightMark, Boundary: boundary,
		Text: boundary + "\n" + strings.Join(lines, "\n") + boundary})
	return raw
}

// setOutputHeaders writes the output headers of a 200: the score, the signals when there are any, and
// X-Agent-Guard-Output-Spotlit when the output was spotlit.
func setOutputHeaders(h http.Header, scored scoredOutput) {
	h.Set(HeaderOutputInjectionScore, strconv.Itoa(scored.score))
	if len(scored.signals) > 0 {
		h.Set(HeaderOutputInjectionSignals, strings.Join(scored.signals, ","))
	}
	if scored.spotlit {
		h.Set(HeaderOutputSpotlit, SpotlightVersion)
	}
}
