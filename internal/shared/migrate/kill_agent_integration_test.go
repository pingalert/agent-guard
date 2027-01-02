//go:build integration

package migrate

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/lib/pq"
)

// beforeKillAgent is the embedded tree as it was before shared 0021: the shared manifest
// cut before version 21 and the two 0021 files removed. Governance is the real embedded module.
func beforeKillAgent(t *testing.T) fstest.MapFS {
	t.Helper()
	fsys := fstest.MapFS{}
	if err := fs.WalkDir(migrationFiles, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := migrationFiles.ReadFile(path)
		fsys[path] = &fstest.MapFile{Data: data}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	manifest := string(fsys["manifests/shared.yaml"].Data)
	cut := strings.Index(manifest, "\n  - version: 21\n")
	if cut < 0 {
		t.Fatal("shared manifest has no version 21")
	}
	fsys["manifests/shared.yaml"] = &fstest.MapFile{Data: []byte(manifest[:cut+1])}
	gov := string(fsys["manifests/governance.yaml"].Data)
	govCut := strings.Index(gov, "\n  - version: 54\n")
	if govCut < 0 {
		t.Fatal("governance manifest has no version 54")
	}
	fsys["manifests/governance.yaml"] = &fstest.MapFile{Data: []byte(gov[:govCut+1])}
	for _, path := range []string{"sql/0021_kill_record_agent.up.sql", "sql/0021_kill_record_agent.down.sql"} {
		if _, ok := fsys[path]; !ok {
			t.Fatalf("%s is not embedded", path)
		}
		delete(fsys, path)
	}
	return fsys
}

// TestKillRecordAgentBackfill: shared 0021 gives an existing agent_version kill
// the agent of its version in the same tenant, and only a UUIDv7 agent id; a kill of another
// tenant's version, an agent kill, an unknown version and a UUIDv4 agent stay NULL. The column is
// CHECKed to agent_version kills and tenancy_app may insert it but never update it.
func TestKillRecordAgentBackfill(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	if err := (Runner{DB: db, source: beforeKillAgent(t)}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	const (
		tenantT  = "01999999-0000-7000-8000-00000000a001"
		tenantU  = "01999999-0000-7000-8000-00000000a002"
		agentA   = "01999999-0000-7000-8000-00000000a011"
		agentB   = "01999999-0000-7000-8000-00000000a012"
		agentV4  = "01999999-0000-4000-8000-00000000a013" // a UUIDv4 agent id: Validate refuses it
		versionV = "01999999-0000-7000-8000-00000000a021"
		versionW = "01999999-0000-7000-8000-00000000a022"
		versionX = "01999999-0000-7000-8000-00000000a023"
		unknown  = "01999999-0000-7000-8000-00000000a024"
		operator = "01999999-0000-7000-8000-00000000a031"
	)
	digest := "sha256:" + strings.Repeat("b", 64)
	for _, a := range []struct{ id, tenant, version string }{{agentA, tenantT, versionV}, {agentB, tenantU, versionW}, {agentV4, tenantT, versionX}} {
		if _, err := db.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode,
			observation_traces, sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
			VALUES ($1,$2,'backfill','hosted','hosted','enforce','off',$3,false,now(),now(),$4)`, a.id, a.tenant, operator, "backfill-agent-"+a.id); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest,
			config_digest, created_at, idempotency_key) VALUES ($1,$2,$3,1,$4,$4,now(),$5)`, a.version, a.tenant, a.id, digest, "backfill-version-"+a.version); err != nil {
			t.Fatal(err)
		}
	}
	kills := []struct{ id, scope, scopeID string }{
		{"01999999-0000-7000-8000-00000000a041", "agent_version", versionV}, // k1: its own tenant's version
		{"01999999-0000-7000-8000-00000000a042", "agent_version", versionW}, // k2: tenant U's version
		{"01999999-0000-7000-8000-00000000a043", "agent", agentA},           // k3: not a version kill
		{"01999999-0000-7000-8000-00000000a044", "agent_version", unknown},  // k4: no such version
		{"01999999-0000-7000-8000-00000000a045", "agent_version", versionX}, // k5: a UUIDv4 agent
	}
	for i, k := range kills {
		if _, err := db.ExecContext(ctx, `INSERT INTO kill_records (id, tenant_id, scope, scope_id, reason, actor_principal_id,
			created_at, idempotency_key, request_sha256) VALUES ($1,$2,$3,$4,'drill',$5,now(),$6,$7)`,
			k.id, tenantT, k.scope, k.scopeID, operator, "backfill-"+k.id, strings.Repeat(string(rune('0'+i)), 64)); err != nil {
			t.Fatal(err)
		}
	}

	if err := (Runner{DB: db}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{agentA, "", "", "", ""}
	for i, k := range kills {
		var agent *string
		if err := db.QueryRowContext(ctx, `SELECT agent_id::text FROM kill_records WHERE id = $1`, k.id).Scan(&agent); err != nil {
			t.Fatal(err)
		}
		got := ""
		if agent != nil {
			got = *agent
		}
		if got != want[i] {
			t.Fatalf("k%d (%s %s): agent_id = %q, want %q", i+1, k.scope, k.scopeID, got, want[i])
		}
	}

	_, err := db.ExecContext(ctx, `INSERT INTO kill_records (id, tenant_id, scope, scope_id, reason, actor_principal_id,
		created_at, idempotency_key, request_sha256, agent_id) VALUES ($1,$2,'tool','dataset.read','drill',$3,now(),'backfill-tool',$4,$5)`,
		"01999999-0000-7000-8000-00000000a046", tenantT, operator, strings.Repeat("f", 64), agentA)
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) || pqErr.Code != "23514" {
		t.Fatalf("tool kill with agent_id: %v, want a 23514 check violation", err)
	}

	var update, insert bool
	if err := db.QueryRowContext(ctx, `SELECT has_column_privilege('tenancy_app', 'kill_records', 'agent_id', 'UPDATE'),
		has_column_privilege('tenancy_app', 'kill_records', 'agent_id', 'INSERT')`).Scan(&update, &insert); err != nil {
		t.Fatal(err)
	}
	if update || !insert {
		t.Fatalf("tenancy_app on kill_records.agent_id: UPDATE %v INSERT %v, want false and true", update, insert)
	}
}
