package toolgw

import (
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/toolgw/loadreport"
)

// TestLoadBudgetNamesEveryGatewayStage: the load scenario's budget has a share for each stage the gateway
// times, the executor's upstream call excepted, and for no other name (a renamed stage cannot go unbudgeted).
func TestLoadBudgetNamesEveryGatewayStage(t *testing.T) {
	if loadreport.ExecuteStage != latExecute {
		t.Fatalf("loadreport.ExecuteStage = %q, want %q", loadreport.ExecuteStage, latExecute)
	}
	seen := 0
	for _, stage := range latencyStages {
		_, ok := loadreport.StageBudgets[stage]
		switch {
		case stage == latExecute && ok:
			t.Errorf("stage %s has a budget share", stage)
		case stage != latExecute && !ok:
			t.Errorf("stage %s has no budget share", stage)
		case ok:
			seen++
		}
	}
	if seen != len(loadreport.StageBudgets) {
		t.Errorf("budget names %d stages, the gateway times %d of them", len(loadreport.StageBudgets), seen)
	}
}
