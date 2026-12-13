//go:build integration

package migrate

// governance 0041: trusted_issuers is written only under an approved, waiting
// trusted_issuer change request made by an admin and checked by a change-approver whose payload equals
// the row; its subjects map to live agents of the tenant; a tenant holds at most 10; (issuer, audience) is
// unique across tenants; RLS isolates tenants; the directory function reads every active tenant's rows
// narrowed to live agents, and the pair function answers for the session's bound tenant only. Writes run
// as tenancy_app with app.tenant_id bound, each refused statement in its own transaction.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"
)

const (
	tiTenantT   = "01960000-0000-7000-8000-0000000000a1"
	tiTenantU   = "01960000-0000-7000-8000-0000000000a2"
	tiAgentT1   = "01960000-0000-7000-8000-0000000000b1"
	tiAgentT2   = "01960000-0000-7000-8000-0000000000b2"
	tiAgentTDel = "01960000-0000-7000-8000-0000000000b3"
	tiAgentU1   = "01960000-0000-7000-8000-0000000000b4"
	tiMaker     = "01960000-0000-7000-8000-0000000000d1"
	tiChecker   = "01960000-0000-7000-8000-0000000000d2"
)

type tiFixture struct {
	t   *testing.T
	ctx context.Context
	db  *sql.DB
	seq int
}

func (f *tiFixture) id() string {
	f.seq++
	return fmt.Sprintf("01960000-0000-7000-8000-%012x", 0x100000+f.seq)
}

// tiRow is one trusted_issuers row and the payload of the request that writes it.
type tiRow struct {
	tenant, name, issuer, audience, jwksURI, agentClaim string
	lifetime                                            int
	subjects                                            map[string]string
}

func (r tiRow) payload() map[string]any {
	return map[string]any{"action": "put", "name": r.name, "issuer": r.issuer, "audience": r.audience, "jwks_uri": r.jwksURI,
		"agent_claim": r.agentClaim, "max_lifetime_seconds": r.lifetime, "subjects": r.subjects}
}

func tiPut(tenant, name, audience string, subjects map[string]string) tiRow {
	return tiRow{tenant: tenant, name: name, issuer: "https://idp.example.com/" + name, audience: audience,
		jwksURI: "https://idp.example.com/" + name + "/keys", agentClaim: "sub", lifetime: 900, subjects: subjects}
}

// request writes a trusted_issuer change request as the owner: state approved/pending, execution waiting/executed.
func (f *tiFixture) request(tenant string, payload map[string]any, state, execution, makerRole string) string {
	f.t.Helper()
	id := f.id()
	raw, err := json.Marshal(payload)
	if err != nil {
		f.t.Fatal(err)
	}
	name, _ := payload["name"].(string)
	now := time.Now().UTC()
	var checker, checkerRole, decided, evidenceRef, evidenceSum, executed any
	if state == "approved" {
		checker, checkerRole, decided = tiChecker, "change-approver", now
		evidenceRef = "tenants/" + tenant + "/sod/" + tenant + "/" + id + ".json"
		evidenceSum = strings.Repeat("b", 64)
	}
	if execution != "waiting" {
		executed = now
	}
	if _, err = f.db.ExecContext(f.ctx, `INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest,
		maker_principal_id, maker_role, checker_principal_id, checker_role, state, execution_state, created_at, expires_at, decided_at,
		executed_at, evidence_ref, evidence_sha256, idempotency_key, request_sha256)
		VALUES ($1, $2, 'trusted_issuer', $3, $4::jsonb, repeat('a', 64), $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
		repeat('c', 64))`,
		id, tenant, "trusted-issuer:"+name, string(raw), tiMaker, makerRole, checker, checkerRole, state, execution, now, now.Add(time.Hour),
		decided, executed, evidenceRef, evidenceSum, "ti-"+id); err != nil {
		f.t.Fatalf("change request: %v", err)
	}
	return id
}

// approved is an approved, waiting request made by an admin.
func (f *tiFixture) approved(tenant string, payload map[string]any) string {
	return f.request(tenant, payload, "approved", "waiting", "admin")
}

// as runs fn as tenancy_app (with app.tenant_id bound unless tenant is empty) in one transaction,
// committed only when fn succeeds.
func (f *tiFixture) as(tenant string, fn func(*sql.Tx) error) error {
	f.t.Helper()
	tx, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.ExecContext(f.ctx, `SET LOCAL ROLE tenancy_app`); err != nil {
		f.t.Fatal(err)
	}
	if tenant != "" {
		if _, err = tx.ExecContext(f.ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenant); err != nil {
			f.t.Fatal(err)
		}
	}
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (f *tiFixture) insert(row tiRow, change string) error {
	subjects, _ := json.Marshal(row.subjects)
	return f.as(row.tenant, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(f.ctx, `INSERT INTO trusted_issuers (id, tenant_id, name, issuer, audience, jwks_uri, agent_claim,
			max_lifetime_seconds, subjects, revision, change_request_id, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, 1, $10, now(), now())`,
			f.id(), row.tenant, row.name, row.issuer, row.audience, row.jwksURI, row.agentClaim, row.lifetime, string(subjects), change)
		return err
	})
}

// put files an approved request equal to row and inserts the row under it.
func (f *tiFixture) put(row tiRow) error {
	return f.insert(row, f.approved(row.tenant, row.payload()))
}

func (f *tiFixture) mustPut(what string, row tiRow) {
	f.t.Helper()
	if err := f.put(row); err != nil {
		f.t.Fatalf("%s: %v", what, err)
	}
}

func tiCode(err error) string {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		return string(pqErr.Code)
	}
	return fmt.Sprint(err)
}

func (f *tiFixture) want(what, code string, err error) {
	f.t.Helper()
	if tiCode(err) != code {
		f.t.Fatalf("%s = %v (%s), want SQLSTATE %s", what, err, tiCode(err), code)
	}
}

// directory reads agp_trusted_issuer_directory() as tenancy_app with no tenant bound: tenant#n -> subjects.
func (f *tiFixture) directory() map[string]map[string]string {
	f.t.Helper()
	out := map[string]map[string]string{}
	if err := f.as("", func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(f.ctx, `SELECT tenant_id::text, subjects::text FROM agp_trusted_issuer_directory()`)
		if err != nil {
			return err
		}
		defer rows.Close()
		n := 0
		for rows.Next() {
			var tenant, subjects string
			if err = rows.Scan(&tenant, &subjects); err != nil {
				return err
			}
			var m map[string]string
			if err = json.Unmarshal([]byte(subjects), &m); err != nil {
				return err
			}
			n++
			out[fmt.Sprintf("%s#%d", tenant, n)] = m
		}
		return rows.Err()
	}); err != nil {
		f.t.Fatalf("directory as tenancy_app: %v", err)
	}
	return out
}

// directoryTenants counts the directory's rows per tenant.
func (f *tiFixture) directoryTenants() map[string]int {
	counts := map[string]int{}
	for key := range f.directory() {
		tenant, _, _ := strings.Cut(key, "#")
		counts[tenant]++
	}
	return counts
}

func (f *tiFixture) owner(query string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.ctx, query, args...); err != nil {
		f.t.Fatalf("%s: %v", query, err)
	}
}

func TestTrustedIssuersMigration(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	if err := (Runner{DB: db}).Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	f := &tiFixture{t: t, ctx: ctx, db: db}
	for _, tenant := range []string{tiTenantT, tiTenantU} {
		f.owner(`INSERT INTO organizations (id, name, tenant_id) VALUES ($1, $2, $1)`, tenant, "ti-"+tenant)
		f.owner(`INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $1, $2, 'active', $1)`, tenant, "ti-"+tenant)
	}
	for _, a := range []struct{ id, tenant string }{{tiAgentT1, tiTenantT}, {tiAgentT2, tiTenantT}, {tiAgentTDel, tiTenantT}, {tiAgentU1, tiTenantU}} {
		f.owner(`INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces, sponsor_principal_id,
			qualify_eligible, created_at, updated_at, idempotency_key) VALUES ($1, $2, $4, 'hosted', 'hosted', 'enforce', 'optional',
			$3, true, now(), now(), $4)`, a.id, a.tenant, tiMaker, "ti-"+a.id)
	}
	f.owner(`UPDATE agents SET deleted_at = now() WHERE id = $1`, tiAgentTDel)
	own := "tool-gw:" + tiTenantT
	one := map[string]string{"repo:acme/app:ref:refs/heads/main": tiAgentT1}

	// The kind CHECK admits trusted_issuer (request above) and an equal approved waiting request writes the row.
	base := tiPut(tiTenantT, "base", own, one)
	baseChange := f.approved(tiTenantT, base.payload())
	if err := f.insert(base, baseChange); err != nil {
		t.Fatalf("insert under an approved waiting equal request: %v", err)
	}

	// 42501: requests that do not authorize the row.
	cand := tiPut(tiTenantT, "cand", "https://github.com/acme", one)
	f.want("pending request", "42501", f.insert(cand, f.request(tiTenantT, cand.payload(), "pending", "waiting", "admin")))
	f.want("executed request", "42501", f.insert(cand, f.request(tiTenantT, cand.payload(), "approved", "executed", "admin")))
	f.want("operator-made request", "42501", f.insert(cand, f.request(tiTenantT, cand.payload(), "approved", "waiting", "operator")))
	for field, change := range map[string]func(map[string]any){
		"issuer":               func(p map[string]any) { p["issuer"] = "https://other.example.com" },
		"audience":             func(p map[string]any) { p["audience"] = "https://github.com/other" },
		"jwks_uri":             func(p map[string]any) { p["jwks_uri"] = "https://other.example.com/keys" },
		"agent_claim":          func(p map[string]any) { p["agent_claim"] = "oid" },
		"max_lifetime_seconds": func(p map[string]any) { p["max_lifetime_seconds"] = 901 },
		"subjects":             func(p map[string]any) { p["subjects"] = map[string]string{"repo:acme/other": tiAgentT1} },
	} {
		payload := cand.payload()
		change(payload)
		f.want("request whose "+field+" differs", "42501", f.insert(cand, f.approved(tiTenantT, payload)))
	}

	// 23514: subjects of a deleted agent or another tenant's agent, the agent claim oid, another tenant's reserved audience.
	f.want("subject of a deleted agent", "23514", f.put(tiPut(tiTenantT, "deleted", "https://github.com/del", map[string]string{"s": tiAgentTDel})))
	f.want("subject of another tenant's agent", "23514", f.put(tiPut(tiTenantT, "foreign", "https://github.com/foreign", map[string]string{"s": tiAgentU1})))
	oid := tiPut(tiTenantT, "oid", "https://github.com/oid", one)
	oid.agentClaim = "oid"
	f.want("agent_claim oid under an oid request", "23514", f.put(oid))
	f.want("T's row with audience tool-gw:<U>", "23514", f.put(tiPut(tiTenantT, "squat", "tool-gw:"+tiTenantU, one)))

	// A DELETE without the setting, and one naming an approved waiting put request of the same name: 42501.
	deleteBase := func(change string) error {
		return f.as(tiTenantT, func(tx *sql.Tx) error {
			if change != "" {
				if _, err := tx.ExecContext(ctx, `SELECT set_config('agp.trusted_issuer_change', $1, true)`, change); err != nil {
					return err
				}
			}
			res, err := tx.ExecContext(ctx, `DELETE FROM trusted_issuers WHERE tenant_id = $1 AND name = 'base'`, tiTenantT)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return fmt.Errorf("deleted %d rows", n)
			}
			return nil
		})
	}
	f.want("DELETE without agp.trusted_issuer_change", "42501", deleteBase(""))
	f.want("DELETE naming a put request", "42501", deleteBase(f.approved(tiTenantT, base.payload())))

	// 40001: an UPDATE that advances the revision by 2, or keeps the change request.
	replaced := base
	replaced.audience = "https://github.com/acme-replaced"
	update := func(revisionStep int, change string) error {
		subjects, _ := json.Marshal(replaced.subjects)
		return f.as(tiTenantT, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE trusted_issuers SET issuer = $1, audience = $2, jwks_uri = $3, agent_claim = $4,
				max_lifetime_seconds = $5, subjects = $6::jsonb, revision = revision + $7, change_request_id = $8, updated_at = now()
				WHERE tenant_id = $9 AND name = $10`, replaced.issuer, replaced.audience, replaced.jwksURI, replaced.agentClaim, replaced.lifetime,
				string(subjects), revisionStep, change, tiTenantT, replaced.name)
			return err
		})
	}
	replaceChange := f.approved(tiTenantT, replaced.payload())
	f.want("UPDATE advancing the revision by 2", "40001", update(2, replaceChange))
	replaced = base
	f.want("UPDATE keeping the change request", "40001", update(1, baseChange))
	replaced = base
	replaced.audience = "https://github.com/acme-replaced"
	if err := update(1, replaceChange); err != nil {
		t.Fatalf("replacement under a new approved request: %v", err)
	}
	var revision int
	if err := db.QueryRowContext(ctx, `SELECT revision FROM trusted_issuers WHERE tenant_id = $1 AND name = 'base'`, tiTenantT).Scan(&revision); err != nil || revision != 2 {
		t.Fatalf("revision after the replacement = %d %v, want 2", revision, err)
	}

	// Boundaries that insert: lifetimes 60 and 7200, 32 subjects, a 256-byte audience, a 256-byte subject key.
	low := tiPut(tiTenantT, "low", "https://github.com/low", one)
	low.lifetime = 60
	f.mustPut("lifetime 60", low)
	high := tiPut(tiTenantT, "high", "https://github.com/high", one)
	high.lifetime = 7200
	f.mustPut("lifetime 7200", high)
	many := map[string]string{}
	for i := range 32 {
		many[fmt.Sprintf("repo:acme/app-%02d", i)] = tiAgentT1
	}
	f.mustPut("32 subjects", tiPut(tiTenantT, "many", "https://github.com/many", many))
	f.mustPut("256-byte audience", tiPut(tiTenantT, "long-aud", strings.Repeat("a", 256), one))
	f.mustPut("256-byte subject key", tiPut(tiTenantT, "long-key", "https://github.com/long-key", map[string]string{strings.Repeat("k", 256): tiAgentT1}))
	f.mustPut("T's own reserved audience", tiPut(tiTenantT, "own", own, one))
	// The directory narrowing: one mapping to an agent deleted after the write.
	f.mustPut("two agents", tiPut(tiTenantT, "two", "https://github.com/two", map[string]string{"s1": tiAgentT1, "s2": tiAgentT2}))
	pair := tiPut(tiTenantT, "pair", "https://github.com/pair", one)
	f.mustPut("pair", pair)
	f.mustPut("the tenth registration", tiPut(tiTenantT, "tenth", "https://github.com/tenth", one))
	f.want("an eleventh registration", "23514", f.put(tiPut(tiTenantT, "eleventh", "https://github.com/eleventh", one)))

	// 23505: a second tenant's registration of the same (issuer, audience).
	taken := pair
	taken.tenant, taken.subjects = tiTenantU, map[string]string{"repo:u/app": tiAgentU1}
	f.want("another tenant's registration of a taken pair", "23505", f.put(taken))
	uRow := tiPut(tiTenantU, "u-ci", "tool-gw:"+tiTenantU, map[string]string{"repo:u/app": tiAgentU1})
	f.mustPut("U's registration", uRow)

	// Tenant isolation, as U: no T row is visible, updatable or deletable, and U cannot insert one carrying T.
	if err := f.as(tiTenantU, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM trusted_issuers WHERE tenant_id = $1`, tiTenantT).Scan(&n); err != nil || n != 0 {
			return fmt.Errorf("U counts %d of T's rows (%v)", n, err)
		}
		for _, q := range []string{`UPDATE trusted_issuers SET updated_at = now() WHERE tenant_id = $1`, `DELETE FROM trusted_issuers WHERE tenant_id = $1`} {
			res, err := tx.ExecContext(ctx, q, tiTenantT)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 0 {
				return fmt.Errorf("%s affected %d rows", q, n)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("tenant U against T's rows: %v", err)
	}
	crossRow := tiPut(tiTenantT, "cross", "https://github.com/cross", one)
	crossChange := f.approved(tiTenantT, crossRow.payload())
	subjects, _ := json.Marshal(crossRow.subjects)
	f.want("U inserting a row carrying T", "42501", f.as(tiTenantU, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO trusted_issuers (id, tenant_id, name, issuer, audience, jwks_uri, agent_claim,
			max_lifetime_seconds, subjects, revision, change_request_id, created_at, updated_at)
			VALUES ($1, $2, 'cross', $3, $4, $5, 'sub', 900, $6::jsonb, 1, $7, now(), now())`,
			f.id(), tiTenantT, crossRow.issuer, crossRow.audience, crossRow.jwksURI, string(subjects), crossChange)
		return err
	}))

	// The pair function: true for U's pair, false for T's own name; unbound it raises 42501.
	pairTaken := func(tenant, name, issuer, audience string) (bool, error) {
		var taken bool
		err := f.as(tenant, func(tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, `SELECT agp_trusted_issuer_pair_taken($1, $2, $3)`, name, issuer, audience).Scan(&taken)
		})
		return taken, err
	}
	if taken, err := pairTaken(tiTenantT, "u-ci", uRow.issuer, uRow.audience); err != nil || !taken {
		t.Fatalf("pair taken for U's pair = %t %v, want true", taken, err)
	}
	if taken, err := pairTaken(tiTenantT, "pair", pair.issuer, pair.audience); err != nil || taken {
		t.Fatalf("pair taken for T's own name = %t %v, want false", taken, err)
	}
	_, err := pairTaken("", "pair", pair.issuer, pair.audience)
	f.want("pair function with no tenant bound", "42501", err)

	// The directory: both tenants as tenancy_app with no tenant bound, narrowed to live agents.
	if counts := f.directoryTenants(); counts[tiTenantT] != 10 || counts[tiTenantU] != 1 {
		t.Fatalf("directory rows per tenant = %v, want T 10 and U 1", counts)
	}
	f.owner(`UPDATE agents SET deleted_at = now() WHERE id = $1`, tiAgentT2)
	narrowed := false
	for _, subjects := range f.directory() {
		if _, ok := subjects["s1"]; ok {
			if _, still := subjects["s2"]; still || len(subjects) != 1 {
				t.Fatalf("directory keeps a deleted agent's mapping: %v", subjects)
			}
			narrowed = true
		}
		for _, agent := range subjects {
			if agent == tiAgentT2 || agent == tiAgentTDel {
				t.Fatalf("directory maps a deleted agent: %v", subjects)
			}
		}
	}
	if !narrowed {
		t.Fatal("directory lacks the two-agent registration")
	}
	f.owner(`UPDATE tenants SET state = 'suspended' WHERE id = $1`, tiTenantT)
	if counts := f.directoryTenants(); counts[tiTenantT] != 0 || counts[tiTenantU] != 1 {
		t.Fatalf("directory with T suspended = %v, want only U", counts)
	}
	f.owner(`UPDATE tenants SET state = 'active' WHERE id = $1`, tiTenantT)

	// A removal under an approved remove request deletes the row.
	if err = deleteBase(f.approved(tiTenantT, map[string]any{"action": "remove", "name": "base"})); err != nil {
		t.Fatalf("removal under an approved remove request: %v", err)
	}

	// Grants and function attributes.
	for _, fn := range []string{"agp_trusted_issuer_directory()", "agp_trusted_issuer_pair_taken(text, text, text)"} {
		var public, app, definer bool
		var config string
		if err = db.QueryRowContext(ctx, `SELECT has_function_privilege('public', $1, 'EXECUTE'), has_function_privilege('tenancy_app', $1, 'EXECUTE'),
			p.prosecdef, coalesce(p.proconfig::text, '') FROM pg_proc p WHERE p.oid = $1::regprocedure`, fn).Scan(&public, &app, &definer, &config); err != nil {
			t.Fatal(err)
		}
		if public || !app || !definer || config != "{search_path=pg_catalog}" {
			t.Fatalf("%s: public %t, tenancy_app %t, prosecdef %t, proconfig %q", fn, public, app, definer, config)
		}
	}

	// Offboarded: T moved active -> offboarding -> offboarded drops out; U stays.
	f.owner(`UPDATE tenants SET state = 'offboarding' WHERE id = $1`, tiTenantT)
	f.owner(`UPDATE tenants SET state = 'offboarded' WHERE id = $1`, tiTenantT)
	if counts := f.directoryTenants(); counts[tiTenantT] != 0 || counts[tiTenantU] != 1 {
		t.Fatalf("directory with T offboarded = %v, want only U", counts)
	}
}
