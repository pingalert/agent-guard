package runtime

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// TestAgentRunLineageWire: a root run marshals without any lineage key, so its wire
// shape is unchanged; a child carries exactly the keys it has.
func TestAgentRunLineageWire(t *testing.T) {
	keys := func(run AgentRun) map[string]bool {
		t.Helper()
		raw, err := json.Marshal(run)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		if err = json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, key := range []string{"parent_run_id", "root_run_id", "peer_call_id", "hop_token_id"} {
			_, got[key] = out[key]
		}
		return got
	}
	root := AgentRun{ID: "01999999-0000-7000-8000-0000000029e1", State: RunRunning, StartedAt: time.Now().UTC()}
	for key, present := range keys(root) {
		if present {
			t.Fatalf("root run marshals %s", key)
		}
	}
	parent := types.AgentRunID("01999999-0000-7000-8000-0000000029e1")
	peerCall := "01999999-0000-7000-8000-0000000029f1"
	child := root
	child.ID, child.ParentRunID, child.RootRunID, child.PeerCallID = "01999999-0000-7000-8000-0000000029e2", &parent, &parent, &peerCall
	got := keys(child)
	if !got["parent_run_id"] || !got["root_run_id"] || !got["peer_call_id"] || got["hop_token_id"] {
		t.Fatalf("child run keys = %v, want parent, root and peer call only", got)
	}
}
