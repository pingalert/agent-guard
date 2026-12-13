package compliance

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// EvidenceRow is one row of the assurance evidence index table.
type EvidenceRow struct {
	Gate         string `json:"gate"`
	Key          string `json:"key"`
	Task         string `json:"task"`
	Evidence     string `json:"evidence"`
	QAAcceptance string `json:"qa_acceptance"`
	Development  string `json:"development"`
	Staging      string `json:"staging"`
	HybridDP     string `json:"hybrid_dp"`
	Production   string `json:"production"`
	NotEvidenced string `json:"not_evidenced_because"`
}

// EvidenceIndex is the public assurance index: neutral groups, control names, statuses and generated reasons (task,
// evidence and qa_acceptance are served empty).
type EvidenceIndex struct {
	Source       string        `json:"source"`
	SourceSHA256 string        `json:"source_sha256"`
	Rows         []EvidenceRow `json:"rows"`
}

// EvidenceSource names the document the snapshot is generated from: a label, not a path. The snapshot carries no
// repository path and no issue reference.
const EvidenceSource = "assurance-evidence-index"

// The index is an embedded generated snapshot (evidence_snapshot.json), not read at request
// time: the control-api image does not carry docs/. TestEvidenceSnapshotMatchesDocument fails
// when the document and the snapshot differ; `go test ./internal/modules/governance/compliance
// -run TestEvidenceSnapshotMatchesDocument -update-snapshot` regenerates it.
//
//go:embed evidence_snapshot.json
var snapshotJSON []byte

// Snapshot returns the embedded evidence index.
func Snapshot() (EvidenceIndex, error) {
	var idx EvidenceIndex
	if err := json.Unmarshal(snapshotJSON, &idx); err != nil {
		return EvidenceIndex{}, err
	}
	if idx.Rows == nil {
		idx.Rows = []EvidenceRow{}
	}
	return idx, nil
}

const (
	indexBegin = "<!-- assurance-index:begin"
	indexEnd   = "<!-- assurance-index:end"
)

// ParseEvidenceIndex reads the table between the assurance-index markers and serves the public vocabulary: two group
// names, control keys matching publicKeyPattern, the status enum and a generated reason. It fails closed on a group,
// key or status outside that vocabulary.
func ParseEvidenceIndex(markdown string) (EvidenceIndex, error) {
	begin := strings.Index(markdown, indexBegin)
	end := strings.Index(markdown, indexEnd)
	if begin < 0 || end < begin {
		return EvidenceIndex{}, errors.New("assurance index markers not found")
	}
	body := markdown[begin:end]
	rows := []EvidenceRow{}
	for _, line := range strings.Split(body, "\n")[1:] {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if len(cells) != 10 {
			return EvidenceIndex{}, errors.New("assurance index row has the wrong column count")
		}
		for i := range cells {
			cells[i] = strings.Trim(strings.TrimSpace(cells[i]), "`")
		}
		if cells[0] == "Gate" || strings.HasPrefix(cells[0], "---") {
			continue
		}
		// The document's task, evidence, acceptance and reason columns are internal records and are never served: a row
		// carries a neutral group, a control name, the four statuses and a generated reason.
		group, ok := publicGroups[cells[0]]
		if !ok {
			return EvidenceIndex{}, errors.New("assurance index row names a group with no public name")
		}
		key := cells[1]
		if renamed, ok := publicKeys[key]; ok {
			key = renamed
		}
		if !publicKeyPattern.MatchString(key) {
			return EvidenceIndex{}, errors.New("assurance index row has a key that is not a public control name")
		}
		statuses := [4]string{cells[5], cells[6], cells[7], cells[8]}
		for _, s := range statuses {
			if s != statusEvidenced && s != statusNotEvidenced {
				return EvidenceIndex{}, errors.New("assurance index row has a status other than evidenced or not_evidenced")
			}
		}
		rows = append(rows, EvidenceRow{
			Gate: group, Key: key,
			Task: "", Evidence: "", QAAcceptance: "",
			Development: statuses[0], Staging: statuses[1], HybridDP: statuses[2], Production: statuses[3],
			NotEvidenced: reasonFor(statuses),
		})
	}
	if len(rows) == 0 {
		return EvidenceIndex{}, errors.New("assurance index has no rows")
	}
	sum := sha256.Sum256([]byte(body))
	return EvidenceIndex{Source: EvidenceSource, SourceSHA256: hex.EncodeToString(sum[:]), Rows: rows}, nil
}

const (
	statusEvidenced    = "evidenced"
	statusNotEvidenced = "not_evidenced"
)

// publicGroups names each group of the document as the report serves it; a row of any other group fails the parse.
var publicGroups = map[string]string{
	"G-P5":         "sovereign",
	"G-PROD-READY": "operational_readiness",
}

// publicKeys renames the control keys whose document name is not a product name; every other key is served as is.
var publicKeys = map[string]string{
	"technical_gate": "technical_suite",
}

var publicKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// environmentNames are the four status columns in order, as a reason names them.
var environmentNames = [4]string{"development", "staging", "a hybrid data plane", "production"}

// reasonFor is the served not_evidenced_because: empty when every environment is evidenced, otherwise the
// environments not yet evidenced. The document's own reason text is never served.
func reasonFor(statuses [4]string) string {
	var missing []string
	for i, s := range statuses {
		if s == statusNotEvidenced {
			missing = append(missing, environmentNames[i])
		}
	}
	switch len(missing) {
	case 0:
		return ""
	case len(statuses):
		return "not yet evidenced in any environment"
	case 1:
		return "not yet evidenced in " + missing[0]
	}
	return "not yet evidenced in " + strings.Join(missing[:len(missing)-1], ", ") + " or " + missing[len(missing)-1]
}
