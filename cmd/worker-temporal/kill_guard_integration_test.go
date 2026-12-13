//go:build integration

package main

import (
	"database/sql"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/kill"
)

// govKillGuard is the kill guard control-api gives HITL create: the tenant's live
// kill_records over db, as the worker's resume reads them.
func govKillGuard(t *testing.T, db *sql.DB) *kill.Guard {
	t.Helper()
	g, err := kill.NewGuard(kill.PostgresChecker{DB: db})
	if err != nil {
		t.Fatal(err)
	}
	return g
}
