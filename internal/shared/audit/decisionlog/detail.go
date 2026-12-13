package decisionlog

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/secretscan"
)

// DetailRoute serves one decision with what its stored policy input recorded (S3): the
// history window the policy saw and the injection evidence. The list is unchanged.
const DetailRoute = "GET /v1/policy-decisions/{id}"

const resourceDetail = "policy_decision"

// historyToolInvalid is the history tool of an action whose capability was not a registered name
// (internal/shared/policy HistoryToolInvalid).
const historyToolInvalid = "tool-invalid"

// Methods of an instruction source (internal/shared/policy MethodHeuristic, MethodHeuristicModel).
var injectionMethods = map[string]bool{"heuristic": true, "heuristic+model": true}

// HistoryItem is one action of the history window the policy saw.
type HistoryItem struct {
	Seq         int       `json:"seq"`
	Tool        string    `json:"tool"`
	Outcome     string    `json:"outcome"`
	TaintLabels []string  `json:"taint_labels"`
	At          time.Time `json:"at"`
	RunID       *string   `json:"run_id"`
}

// InjectionDetail is the list's injection object plus the method that scored the input.
type InjectionDetail struct {
	Injection
	// Method is heuristic or heuristic+model; null when the stored input names none.
	Method *string `json:"method"`
}

// DecisionDetail is one decision as the detail route returns it: every field of the list's row,
// and from the stored policy input the history window (empty when the input stored none) and
// the injection evidence, and the PeerCall guard's chain_diagnostics of a peer-call
// deny ([] for every other row, never null).
type DecisionDetail struct {
	Decision
	Injection        *InjectionDetail `json:"injection"`
	History          []HistoryItem    `json:"history"`
	ChainDiagnostics []ChainLink      `json:"chain_diagnostics"`
}

// historyScanner is the platform's credential rule set (the gateway's output scanner). History
// rows are read back from stored inputs, some of them older than the write-side scan, so the
// route scans them again on output.
var historyScanner = secretscan.NewScanner()

const detailColumns = `, d.input_json->'instruction_source'->>'method', d.input_json->'history', d.chain_diagnostics::text`

// historyOf reads the stored input's history leniently: an entry that is not in the shape the
// gateway writes is left out.
func historyOf(raw sql.NullString) []HistoryItem {
	items := []HistoryItem{}
	if !raw.Valid {
		return items
	}
	var stored []struct {
		Seq         int       `json:"seq"`
		Tool        string    `json:"tool"`
		Outcome     string    `json:"outcome"`
		TaintLabels []string  `json:"taint_labels"`
		At          time.Time `json:"at"`
		RunID       string    `json:"run_id"`
	}
	if json.Unmarshal([]byte(raw.String), &stored) != nil || len(stored) > MaxRunHistory {
		return items
	}
	for _, e := range stored {
		if e.Seq < 1 || len(e.Tool) > maxAlternativeTool || (e.Tool != historyToolInvalid && !toolName.MatchString(e.Tool)) || !outcomes[e.Outcome] || len(e.TaintLabels) > MaxTaintLabels {
			continue
		}
		labels, ok := []string{}, true
		for _, l := range e.TaintLabels {
			ok = ok && (taintLabel.MatchString(l) || l == "taint-invalid" || l == "taint-truncated")
			labels = append(labels, l)
		}
		if !ok || (e.RunID != "" && !uuidText.MatchString(e.RunID)) {
			continue
		}
		// A credential-shaped tool or label that fits the grammar is replaced by the grammar's
		// own sentinel, never returned.
		if len(historyScanner.Scan(e.Tool)) > 0 {
			e.Tool = historyToolInvalid
		}
		for i, l := range labels {
			if len(historyScanner.Scan(l)) > 0 {
				labels[i] = "taint-invalid"
			}
		}
		item := HistoryItem{Seq: e.Seq, Tool: e.Tool, Outcome: e.Outcome, TaintLabels: labels, At: e.At.UTC()}
		if e.RunID != "" {
			run := e.RunID
			item.RunID = &run
		}
		items = append(items, item)
	}
	return items
}

// chainDiagnosticsOf reads a stored chain_diagnostics all or nothing: the list only when every entry is a
// link and ValidChainDiagnostics accepts the whole of it, [] otherwise (and for NULL), never a part.
func chainDiagnosticsOf(raw sql.NullString) []ChainLink {
	links := []ChainLink{}
	if !raw.Valid {
		return links
	}
	var entries []json.RawMessage
	if json.Unmarshal([]byte(raw.String), &entries) != nil {
		return links
	}
	stored := make([]ChainLink, 0, len(entries))
	for _, entry := range entries {
		var link ChainLink
		if json.Unmarshal(entry, &link) != nil {
			return links // all or nothing: one entry that is not a link hides the whole list
		}
		stored = append(stored, link)
	}
	if !ValidChainDiagnostics(stored) {
		return links
	}
	return stored
}

// readDetail reads one decision of the bound tenant; no row is ErrNotFound.
func readDetail(ctx context.Context, tx *sql.Tx, tenantID, id string) (DecisionDetail, error) {
	row := tx.QueryRowContext(ctx, listColumns+detailColumns+listFrom+` WHERE d.tenant_id = $1::uuid AND d.id = $2::uuid`, tenantID, id)
	var method, history, chain sql.NullString
	d, err := scanDecision(row, &method, &history, &chain)
	if err != nil {
		return DecisionDetail{}, err
	}
	out := DecisionDetail{Decision: d, History: historyOf(history), ChainDiagnostics: chainDiagnosticsOf(chain)}
	if d.Injection != nil {
		out.Injection = &InjectionDetail{Injection: *d.Injection}
		if method.Valid && injectionMethods[method.String] {
			m := method.String
			out.Injection.Method = &m
		}
	}
	return out, nil
}

// Detail returns one decision of the tenant bound to ctx, with its stored history window and
// injection evidence. The read appends an audit.read row (no id in it) in the same transaction.
// Another tenant's row, an unknown id and a malformed id are the same ErrNotFound.
func (s *Service) Detail(ctx context.Context, id string) (DecisionDetail, error) {
	scope, actor, err := s.authorize(ctx)
	if err != nil {
		return DecisionDetail{}, err
	}
	if !uuidText.MatchString(id) {
		return DecisionDetail{}, ErrNotFound
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return DecisionDetail{}, err
	}
	defer func() { _ = tx.Rollback() }()
	detail, err := readDetail(ctx, tx, scope.TenantID, id)
	if err != nil {
		return DecisionDetail{}, err
	}
	if err = s.appendRead(ctx, tx, scope, actor, s.clock().UTC(), resourceDetail, map[string]string{
		"history": strconv.Itoa(len(detail.History)), "injection": strconv.FormatBool(detail.Injection != nil),
	}); err != nil {
		return DecisionDetail{}, err
	}
	return detail, nil
}
