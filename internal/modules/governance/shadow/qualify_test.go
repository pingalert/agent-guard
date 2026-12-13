package shadow

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"testing"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
)

type qualifyFixture struct {
	Cases []struct {
		Name            string `json:"name"`
		Via             string `json:"via"`
		QualifyEligible bool   `json:"qualify_eligible"`
		ExpectStatus    int    `json:"expect_status"`
		ExpectCode      string `json:"expect_code"`
		ExpectSQLState  string `json:"expect_sqlstate"`
	} `json:"cases"`
	ExpectQualificationWrites int `json:"expect_qualification_writes"`
	ExpectCoveragePercent     int `json:"expect_coverage_percent"`
}

func loadQualifyFixture(t *testing.T) qualifyFixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/discovered-qualify.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx qualifyFixture
	if err = json.Unmarshal(raw, &fx); err != nil || len(fx.Cases) == 0 {
		t.Fatalf("discovered-qualify.json: %v", err)
	}
	return fx
}

// TestDiscoveredBlockedFromQualifiedWrite attempts every QUALIFIED write the unit harness
// can reach for a discovered item and asserts each is rejected with 412
// FAILED_PRECONDITION before the qualification writer (the qualification HTTP client) is
// ever called. Store-level (SQL) cases run in the integration suite.
func TestDiscoveredBlockedFromQualifiedWrite(t *testing.T) {
	fx := loadQualifyFixture(t)
	feed := loadFeed(t, "cloud-agent-feed.json")
	h := newHarness(t, recorded(t, feed))
	res := decodeInto[SyncResult](t, h.call(http.MethodPost, "/v1/shadow/connectors/"+feed.Connector.ID+"/sync", unitTenant, "sync-q", ""), 200)
	if len(res.Items) == 0 {
		t.Fatal("no discovered items to qualify")
	}
	item := res.Items[0]
	if item.CoveragePercent != fx.ExpectCoveragePercent || item.QualifyEligible {
		t.Fatalf("discovered item = %+v", item)
	}
	ran := 0
	for _, tc := range fx.Cases {
		switch tc.Via {
		case "service":
			err := h.svc.Qualify(actorCtx(t, unitTenant, "admin", "qualify-svc"), item.ID)
			if !errors.Is(err, ErrDiscoveredCannotQualify) {
				t.Fatalf("%s: err = %v, want ErrDiscoveredCannotQualify", tc.Name, err)
			}
			if status, code := StatusOf(err); status != tc.ExpectStatus || code != tc.ExpectCode {
				t.Fatalf("%s: %d %s", tc.Name, status, code)
			}
		case "http":
			rec := h.call(http.MethodPost, "/v1/shadow/items/"+item.ID+"/qualify", unitTenant, "qualify-http", "")
			wantError(t, rec, tc.ExpectStatus, tc.ExpectCode, "discovered agents cannot qualify")
		case "registry_update", "registry_create":
			// The registry write rule every discovered row is created under: asking for a
			// QUALIFY-eligible discovered agent is FAILED_PRECONDITION.
			requested := tc.QualifyEligible
			_, err := agent.ResolveQualifyEligible(agent.AttachmentDiscovered, &requested)
			if status, code := agent.StatusOf(err); !errors.Is(err, agent.ErrDiscoveredCannotQualify) || status != tc.ExpectStatus || code != tc.ExpectCode {
				t.Fatalf("%s: err = %v", tc.Name, err)
			}
			if _, err = h.registry.Create(mustTenant(t, unitTenant), agent.AgentInput{Name: "x", Origin: agent.AttachmentDiscovered, AttachmentMode: agent.AttachmentDiscovered,
				ControlMode: agent.ControlObserve, ObservationTraces: agent.TracesOff, SponsorPrincipalID: unitActor, QualifyEligible: &requested}); !errors.Is(err, agent.ErrDiscoveredCannotQualify) {
				t.Fatalf("%s: registry create err = %v", tc.Name, err)
			}
		default:
			continue // SQL store cases: integration suite
		}
		ran++
	}
	if ran < 4 {
		t.Fatalf("ran %d unit cases, want at least 4", ran)
	}
	// The store refuses a qualify-eligible or covered shadow observation outright.
	ctx := actorCtx(t, unitTenant, "admin", "store-direct")
	tx, err := h.store.begin(ctx, true, "direct")
	if err != nil {
		t.Fatal(err)
	}
	flipped := item
	flipped.ID, flipped.ExternalID, flipped.QualifyEligible = "01999999-0000-7000-8000-00000000eeee", "flipped", true
	if err = tx.insertItem(flipped, "direct"); err == nil {
		t.Fatal("store accepted a qualify-eligible discovered item")
	}
	tx.rollback()
	// The guard itself: an item that claims eligibility, or an agent promoted away from
	// discovered attachment, is still refused while the item is a discovered observation.
	for label, pair := range map[string]struct {
		item ShadowItem
		a    agent.Agent
	}{
		"item claims eligible": {ShadowItem{Origin: "discovered", AttachmentMode: "discovered", QualifyEligible: true}, agent.Agent{Origin: "discovered", AttachmentMode: "discovered"}},
		"agent re-attached":    {item, agent.Agent{Origin: "discovered", AttachmentMode: "hosted", QualifyEligible: true}},
		"agent eligible flag":  {item, agent.Agent{Origin: "hosted", AttachmentMode: "hosted", QualifyEligible: true}},
		"coverage claimed":     {ShadowItem{Origin: "discovered", AttachmentMode: "discovered", CoveragePercent: 100}, agent.Agent{Origin: "hosted", AttachmentMode: "hosted", QualifyEligible: true}},
	} {
		if err := requireQualifiable(pair.item, &pair.a); !errors.Is(err, ErrDiscoveredCannotQualify) {
			t.Fatalf("%s: guard err = %v", label, err)
		}
	}
	// Unknown and foreign items stay 404 (no existence leak) and still never write.
	wantError(t, h.call(http.MethodPost, "/v1/shadow/items/"+item.ID+"/qualify", otherTenant, "q-foreign", ""), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	h.pack = false
	wantError(t, h.call(http.MethodPost, "/v1/shadow/items/"+item.ID+"/qualify", unitTenant, "q-off", ""), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	if got := h.writer.count(); got != fx.ExpectQualificationWrites {
		t.Fatalf("qualification writes = %d, want %d", got, fx.ExpectQualificationWrites)
	}
	for _, ev := range h.store.events {
		if ev.eventType != eventDiscovered && ev.eventType != eventQuarantined {
			t.Fatalf("unexpected event %s after qualify attempts", ev.eventType)
		}
	}
	var _ QualificationWriter = (*countingWriter)(nil)
}
