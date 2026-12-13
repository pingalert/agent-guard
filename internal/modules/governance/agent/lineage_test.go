package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// unit tests: the lineage input rules, the replay comparison, a child's start
// time, the audit data of a child's start, the refusal messages and the tree depths.

const (
	lineageParent   = "01999999-0000-7000-8000-0000000029e1"
	lineageOther    = "01999999-0000-7000-8000-0000000029e2"
	lineageRoot     = "01999999-0000-7000-8000-0000000029e3"
	lineagePeerCall = "01999999-0000-7000-8000-0000000029f1"
	lineagePeerTwo  = "01999999-0000-7000-8000-0000000029f2"
)

// TestLineageInputRules (F15, F16): validateLineageInput and sameLineage.
func TestLineageInputRules(t *testing.T) {
	invalid := []RunInput{
		{ParentRunID: "run-1"},
		{PeerCallID: lineagePeerCall},
		{ParentRunID: lineageParent, PeerCallID: "peer-1"},
	}
	for _, in := range invalid {
		if err := validateLineageInput(in); err != ErrInvalid {
			t.Fatalf("validateLineageInput(%+v) = %v, want ErrInvalid", in, err)
		}
	}
	valid := []RunInput{
		{},
		{ParentRunID: lineageParent},
		{ParentRunID: lineageParent, PeerCallID: lineagePeerCall},
	}
	for _, in := range valid {
		if err := validateLineageInput(in); err != nil {
			t.Fatalf("validateLineageInput(%+v) = %v, want nil", in, err)
		}
	}

	parent, other := types.AgentRunID(lineageParent), types.AgentRunID(lineageOther)
	peerCall := lineagePeerCall
	child := AgentRun{ParentRunID: &parent, PeerCallID: &peerCall}
	same := []struct {
		run  AgentRun
		in   RunInput
		want bool
	}{
		{AgentRun{}, RunInput{}, true},
		{AgentRun{ParentRunID: &parent}, RunInput{ParentRunID: parent}, true},
		{child, RunInput{ParentRunID: parent, PeerCallID: lineagePeerCall}, true},
		{AgentRun{ParentRunID: &parent}, RunInput{ParentRunID: other}, false},
		{AgentRun{ParentRunID: &parent}, RunInput{}, false},
		{AgentRun{}, RunInput{ParentRunID: parent}, false},
		{child, RunInput{ParentRunID: parent, PeerCallID: lineagePeerTwo}, false},
		{child, RunInput{ParentRunID: parent}, false},
	}
	for i, c := range same {
		if got := sameLineage(c.run, c.in); got != c.want {
			t.Fatalf("case %d: sameLineage(%+v, %+v) = %v, want %v", i, c.run, c.in, got, c.want)
		}
	}
}

// TestLineageStartedAt (F19): a child never starts before its parent.
func TestLineageStartedAt(t *testing.T) {
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	parent := types.AgentRunID(lineageParent)
	later := lineage{parent: &parent, root: &parent, parentStarted: now.Add(5 * time.Second)}
	if got := later.startedAt(now); !got.Equal(now.Add(5 * time.Second)) {
		t.Fatalf("child of a parent started after the clock starts at %s, want the parent's start", got)
	}
	earlier := lineage{parent: &parent, root: &parent, parentStarted: now.Add(-5 * time.Second)}
	if got := earlier.startedAt(now); !got.Equal(now) {
		t.Fatalf("child of an earlier parent starts at %s, want the clock", got)
	}
	if got := (lineage{}).startedAt(now); !got.Equal(now) {
		t.Fatalf("root starts at %s, want the clock", got)
	}
}

// uuidShape matches a UUID anywhere in a value (audit payloads may not carry one).
var uuidShape = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)

// TestLineageApply (F20): the run's lineage and the start's audit and event data.
func TestLineageApply(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{"state": RunRunning, "purpose": "evaluate", "environment": "local"}
	}
	noID := func(data map[string]string) {
		t.Helper()
		for key, value := range data {
			if uuidShape.MatchString(value) {
				t.Fatalf("data %s carries an id: %q", key, value)
			}
		}
	}

	var run AgentRun
	data := base()
	(lineage{}).apply(&run, data)
	if run.ParentRunID != nil || run.RootRunID != nil || run.PeerCallID != nil || len(data) != 3 {
		t.Fatalf("root apply = %+v %v", run, data)
	}

	parent, root := types.AgentRunID(lineageParent), types.AgentRunID(lineageRoot)
	run, data = AgentRun{}, base()
	(lineage{parent: &parent, root: &root}).apply(&run, data)
	if run.ParentRunID == nil || *run.ParentRunID != parent || run.RootRunID == nil || *run.RootRunID != root || run.PeerCallID != nil {
		t.Fatalf("same-agent apply = %+v", run)
	}
	if data["lineage"] != "child" || len(data) != 4 {
		t.Fatalf("same-agent data = %v", data)
	}
	noID(data)

	peerCall := lineagePeerCall
	run, data = AgentRun{}, base()
	(lineage{parent: &parent, root: &root, peerCall: &peerCall}).apply(&run, data)
	if run.PeerCallID == nil || *run.PeerCallID != peerCall || run.RootRunID == nil || *run.RootRunID != root {
		t.Fatalf("peer-call apply = %+v", run)
	}
	if data["lineage"] != "child" || data["hop"] != "peer_call" || len(data) != 5 {
		t.Fatalf("peer-call data = %v", data)
	}
	noID(data)
}

// TestLineageMessages (F36): each lineage refusal is 412 with its own fixed message.
func TestLineageMessages(t *testing.T) {
	cases := []struct {
		err     error
		message string
	}{
		{ErrParentNotRunning, "parent run is not running"},
		{ErrParentAgentInactive, "parent agent is not active"},
		{ErrParentEnvironment, "parent run is in another environment"},
		{ErrPeerCallRequired, "peer call required"},
		{ErrPeerCallRefused, "peer call does not authorize this run"},
		{ErrNotRootRun, "run is not a root run"},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		writeError(rec, httptest.NewRequest(http.MethodGet, "/", nil), c.err)
		var body struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusPreconditionFailed || body.Code != "ERROR_CODE_V1_FAILED_PRECONDITION" || body.Message != c.message {
			t.Fatalf("%v = %d %+v, want 412 %q", c.err, rec.Code, body, c.message)
		}
	}
}

// TestTreeDepths (F31): depths follow the parents whatever the node order; a node whose parent is
// not in the list keeps a null depth.
func TestTreeDepths(t *testing.T) {
	id := func(n string) types.AgentRunID { return types.AgentRunID("01999999-0000-7000-8000-00000000290" + n) }
	node := func(self, parent string) TreeNode {
		n := TreeNode{Run: Run{ID: id(self)}}
		if parent != "" {
			p := id(parent)
			n.ParentRunID = &p
		}
		return n
	}
	// grandchild, root, great-grandchild, child
	nodes := []TreeNode{node("3", "2"), node("1", ""), node("4", "3"), node("2", "1"), node("6", "5")}
	treeDepths(nodes)
	want := []int{2, 0, 3, 1}
	for i, depth := range want {
		if nodes[i].Depth == nil || *nodes[i].Depth != depth {
			t.Fatalf("node %d depth = %v, want %d", i, nodes[i].Depth, depth)
		}
	}
	if nodes[4].Depth != nil {
		t.Fatalf("orphan depth = %d, want null", *nodes[4].Depth)
	}
}
