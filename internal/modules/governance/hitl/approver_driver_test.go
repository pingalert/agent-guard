package hitl

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lib/pq"
)

// A scripted database/sql driver for the approver tests: it answers the statements of co-approve, approve, the view
// and the Tool Gateway's lookup from tables in memory, for more than one tenant. The held-call rows follow the bound
// tenant, as row-level security makes them. The directory, the agents, the runs and the approver records do not: they
// are filtered only as far as the statement itself names the tenant, so a read that leaves it out finds another
// tenant's row. A transaction that does not commit leaves nothing. The consequence flags are read by the real source.

type personRow struct{ tenant, id, kind, externalID, userName string }

type agentRow struct{ tenant, id, sponsor, run string }

type heldRow struct {
	r      ApprovalRequest
	issued bool
}

type coRow struct{ tenant, approval, approver, digest string }

type approverRow struct {
	tenant, approval, approver, step string
	entries                          []string
	matched                          string
}

type flagRow struct {
	tenant  string
	version int64
	high    bool
}

type eventRow struct{ tenant, kind, key, hash string }

type approverTables struct {
	people    []personRow
	agents    []agentRow
	held      []heldRow
	co        []coRow
	approvers []approverRow
	events    []eventRow
	audits    []string
	flags     []flagRow
}

func (a approverTables) clone() approverTables {
	return approverTables{slices.Clone(a.people), slices.Clone(a.agents), slices.Clone(a.held), slices.Clone(a.co),
		slices.Clone(a.approvers), slices.Clone(a.events), slices.Clone(a.audits), slices.Clone(a.flags)}
}

type approverDB struct {
	mu sync.Mutex
	approverTables
	// inactive lists the entries SCIM has deactivated; only a statement that asks for active ones leaves them out.
	inactive []string
	// fail makes every statement containing it an error ("" none).
	fail string
	// stall makes every query containing it wait for the end of its context ("" none).
	stall string
	// unknown lists the statements the driver has no answer for.
	unknown []string
}

func (d *approverDB) open() *sql.DB { return sql.OpenDB(approverConnector{d}) }

type approverConnector struct{ db *approverDB }

func (c approverConnector) Connect(context.Context) (driver.Conn, error) {
	return &approverConn{db: c.db}, nil
}
func (c approverConnector) Driver() driver.Driver { return approverDriver(c) }

type approverDriver struct{ db *approverDB }

func (d approverDriver) Open(string) (driver.Conn, error) { return &approverConn{db: d.db}, nil }

type approverConn struct {
	db    *approverDB
	bound string
	saved approverTables
	wrote bool
}

func (c *approverConn) Prepare(query string) (driver.Stmt, error) {
	return &approverStmt{conn: c, query: query}, nil
}
func (c *approverConn) Close() error { return nil }
func (c *approverConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}
func (c *approverConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.db.mu.Lock()
	defer c.db.mu.Unlock()
	c.saved, c.bound, c.wrote = c.db.clone(), "", false
	return approverTx{c}, nil
}

type approverTx struct{ conn *approverConn }

func (approverTx) Commit() error { return nil }
func (t approverTx) Rollback() error {
	t.conn.db.mu.Lock()
	defer t.conn.db.mu.Unlock()
	if t.conn.wrote {
		t.conn.db.approverTables = t.conn.saved
	}
	return nil
}

type approverStmt struct {
	conn  *approverConn
	query string
}

func (s *approverStmt) Close() error  { return nil }
func (s *approverStmt) NumInput() int { return -1 }

var errScripted = errors.New("scripted read failure")

func (s *approverStmt) has(fragment string) bool { return strings.Contains(s.query, fragment) }

// QueryContext waits out the context of a stalled statement, as a read behind a lock or on a slow disk does.
func (s *approverStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	s.conn.db.mu.Lock()
	stalled := s.conn.db.stall != "" && s.has(s.conn.db.stall)
	s.conn.db.mu.Unlock()
	if stalled {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Second):
			return nil, errors.New("a stalled read had no time limit")
		}
	}
	values := make([]driver.Value, len(args))
	for i, a := range args {
		values[i] = a.Value
	}
	return s.Query(values)
}

func (s *approverStmt) failing() bool { return s.conn.db.fail != "" && s.has(s.conn.db.fail) }

func argText(v driver.Value) string {
	switch t := v.(type) {
	case string:
		return t
	case []byte:
		return string(t)
	}
	return ""
}

// argList is a text or uuid array argument.
func argList(v driver.Value) []string {
	var out []string
	if err := pq.Array(&out).Scan(v); err != nil {
		return nil
	}
	return out
}

func (s *approverStmt) Exec(args []driver.Value) (driver.Result, error) {
	db := s.conn.db
	db.mu.Lock()
	defer db.mu.Unlock()
	if s.failing() {
		return nil, errScripted
	}
	s.conn.wrote = s.conn.wrote || s.has("INSERT INTO") || s.has("UPDATE ")
	switch {
	case s.has("set_config('app.tenant_id'"):
		s.conn.bound = argText(args[0])
	case s.has("pg_advisory_xact_lock"):
	case s.has("INSERT INTO audit_events"):
		db.audits = append(db.audits, argText(args[4]))
	case s.has("INSERT INTO outbox_events"):
		var event struct {
			Data map[string]string `json:"data"`
		}
		if err := json.Unmarshal([]byte(argText(args[5])), &event); err != nil {
			return nil, err
		}
		db.events = append(db.events, eventRow{argText(args[1]), argText(args[2]), argText(args[6]), event.Data["request_sha256"]})
	case s.has("INSERT INTO hitl_approval_co_approvals"):
		db.co = append(db.co, coRow{argText(args[0]), argText(args[1]), argText(args[2]), argText(args[3])})
	case s.has("INSERT INTO hitl_approval_approvers"):
		row := approverRow{argText(args[0]), argText(args[1]), argText(args[2]), argText(args[3]), argList(args[4]), argText(args[5])}
		if slices.ContainsFunc(db.approvers, func(a approverRow) bool {
			return a.tenant == row.tenant && a.approval == row.approval && a.approver == row.approver && a.step == row.step
		}) {
			return nil, &pq.Error{Code: "23505"}
		}
		db.approvers = append(db.approvers, row)
	case s.has("UPDATE hitl_approval_requests SET state = $1"):
		for i := range db.held {
			if r := &db.held[i].r; r.ID == argText(args[3]) && r.TenantID == s.conn.bound && r.State == StatePending {
				decider, at := argText(args[1]), args[2].(time.Time)
				r.State, r.DeciderPrincipalID, r.DecidedAt = argText(args[0]), &decider, &at
				return driver.RowsAffected(1), nil
			}
		}
		return driver.RowsAffected(0), nil
	default:
		db.unknown = append(db.unknown, s.query)
		return nil, errScripted
	}
	return driver.RowsAffected(1), nil
}

func (s *approverStmt) Query(args []driver.Value) (driver.Rows, error) {
	db := s.conn.db
	db.mu.Lock()
	defer db.mu.Unlock()
	if s.failing() {
		return nil, errScripted
	}
	out := &approverRows{}
	add := func(values ...driver.Value) { out.rows = append(out.rows, values) }
	switch {
	case s.has("current_setting('app.tenant_id'"):
		add(s.conn.bound)
	case s.has("SHOW transaction_isolation"):
		add("read committed")
	case s.has("SELECT event_hash FROM audit_events"):
		out.columns = 1
	case s.has("FROM outbox_events WHERE idempotency_key = $1"):
		out.columns = 2
		for _, e := range db.events {
			if e.tenant == s.conn.bound && e.key == argText(args[0]) {
				add(e.kind, e.hash)
			}
		}
	case s.has("FROM tool_high_consequence WHERE"):
		out.columns = 1
		for _, f := range db.flags {
			if f.tenant == s.conn.bound && f.version == args[1].(int64) && argText(args[0]) == apTool {
				add(f.high)
			}
		}
	case s.has("SELECT state::text FROM agent_runs"):
		add("running")
	case s.has("resume_state = 'waiting' AND expires_at > $5"): // the Tool Gateway's lookup
		out.columns = 8
		for _, h := range db.held {
			if r := h.r; r.TenantID == s.conn.bound && r.State == StateApproved && h.issued && r.AgentRunID == argText(args[0]) {
				add(r.ID, r.TenantID, r.AgentRunID, r.Capability, int64(r.ToolVersion), r.ArgsSHA256, r.RequesterPrincipalID, *r.DeciderPrincipalID)
			}
		}
	case s.has("FROM hitl_approval_requests"):
		out.columns = 25
		for _, h := range db.held {
			if r := h.r; r.TenantID == s.conn.bound && (r.ID == argText(args[0]) || s.has("LIMIT $1")) {
				decider, decided := "", driver.Value(nil)
				if r.DeciderPrincipalID != nil {
					decider, decided = *r.DeciderPrincipalID, *r.DecidedAt
				}
				add(r.ID, r.TenantID, r.Kind, r.AgentRunID, r.Capability, int64(r.ToolVersion), r.Resource.Type, r.Resource.ID, r.Environment,
					r.ArgsRef, r.ArgsSHA256, int64(r.RiskScore), "[]", r.State, r.RequesterPrincipalID, decider, r.CreatedAt, r.ExpiresAt,
					decided, r.TokenState, "", r.ResumeState, nil, "agent", true)
			}
		}
	case s.has("a.id::text, a.name"): // the view's agent
		out.columns = 3
		ids, runs, tenants := argList(args[0]), argList(args[1]), argList(args[2])
		for i := range ids {
			for _, a := range db.agents {
				if a.run == runs[i] && a.tenant == tenants[i] {
					add(ids[i], a.id, "held-agent")
				}
			}
		}
	case s.has("a.sponsor_principal_id"):
		s.owners(args, out)
	case s.has("FROM hitl_approval_co_approvals"): // the gateway's co-approvers
		out.columns = 1
		for _, c := range db.co {
			if c.approval == argText(args[0]) && c.digest == argText(args[1]) && c.tenant == argText(args[2]) {
				add(c.approver)
			}
		}
	case s.has("JOIN hitl_approval_co_approvals"): // the view's co-approvers
		out.columns = 2
		ids, tenants, digests := argList(args[0]), argList(args[1]), argList(args[2])
		for i := range ids {
			for _, c := range db.co {
				if c.approval == ids[i] && c.tenant == tenants[i] && c.digest == digests[i] {
					add(c.approval, c.approver)
				}
			}
		}
	case s.has("JOIN hitl_approval_approvers a"):
		out.columns = 3
		ids, tenants := argList(args[0]), argList(args[1])
		for i := range ids {
			for _, a := range db.approvers {
				if a.approval == ids[i] && (a.tenant == tenants[i] || !s.has("a.tenant_id = q.tenant")) {
					for _, entry := range a.entries {
						add(a.approval, a.approver, entry)
					}
				}
			}
		}
	case s.has("FROM principals p WHERE"):
		s.entries(args, out)
	default:
		db.unknown = append(db.unknown, s.query)
		return nil, errScripted
	}
	return out, nil
}

// owners answers both owner reads: by requester and run (two scalars) and for the view (four arrays). The column that
// says whether a sponsor is a person of the directory is answered only to a statement that asks for it; the scalar read
// finds another tenant's agent or run when it does not name the tenant.
func (s *approverStmt) owners(args []driver.Value, out *approverRows) {
	ids, requesters, runs, tenants := []string{""}, []string{argText(args[0])}, []string{argText(args[1])}, []string{""}
	batched := len(args) == 4
	if batched {
		ids, requesters, runs, tenants = argList(args[0]), argList(args[1]), argList(args[2]), argList(args[3])
	}
	asks := s.has("'listed'")
	sameTenant := s.has("p.tenant_id = s.tenant")
	for i := range ids {
		for _, a := range s.conn.db.agents {
			byRequester, byRun := a.id == requesters[i], a.run == runs[i]
			if batched {
				byRequester, byRun = byRequester && a.tenant == tenants[i], byRun && a.tenant == tenants[i]
			} else {
				byRequester = byRequester && (!s.has("a.tenant_id = $3::uuid") || a.tenant == argText(args[2]))
				byRun = byRun && (!s.has("ar.tenant_id = $3::uuid") || a.tenant == argText(args[2]))
			}
			if !byRequester && !byRun {
				continue
			}
			row := []driver.Value{a.sponsor}
			if batched {
				row = []driver.Value{ids[i], a.sponsor}
			}
			if asks {
				listed := ""
				for _, p := range s.conn.db.people {
					if p.id == a.sponsor && (p.tenant == a.tenant || !sameTenant) && p.kind == "user" {
						listed = "listed"
					}
				}
				row = append(row, listed)
			}
			out.rows = append(out.rows, row)
		}
	}
	out.columns = 1
	if batched {
		out.columns++
	}
	if asks {
		out.columns++
	}
}

// entries answers approverEntriesQuery as far as its text goes: each way to match only when it is in the statement.
func (s *approverStmt) entries(args []driver.Value, out *approverRows) {
	tenant, id, subject, name := argText(args[0]), argText(args[1]), argText(args[2]), argText(args[3])
	out.columns = 2
	const space = " \t\r\n"
	same := func(stored, sent, statement string) bool {
		if s.has("lower(btrim(p.user_name, E' \\t\\r\\n')) = lower(btrim(" + statement) {
			stored, sent = strings.Trim(stored, space), strings.Trim(sent, space)
		} else if !s.has("lower(p.user_name) = lower(" + statement) {
			return false
		}
		return sent != "" && strings.EqualFold(stored, sent)
	}
	var byName [][]driver.Value
	for _, p := range s.conn.db.people {
		if (p.tenant != tenant && s.has("p.tenant_id = $1::uuid")) || (p.kind != "user" && s.has("p.kind = 'user'")) {
			continue
		}
		if s.has("p.active") && slices.Contains(s.conn.db.inactive, p.id) {
			continue
		}
		switch {
		case p.id == id, s.has("OR ($3::text <> '' AND (p.external_id = $3::text") && subject != "" && p.externalID == subject:
			out.rows = append(out.rows, []driver.Value{p.id, "external_id"})
		case same(p.userName, subject, "$3::text"), same(p.userName, name, "$4::text"):
			byName = append(byName, []driver.Value{p.id, "user_name"})
		}
	}
	out.rows = append(out.rows, byName...)
	if limit := int(args[4].(int64)); len(out.rows) > limit {
		out.rows = out.rows[:limit]
	}
}

type approverRows struct {
	columns int
	rows    [][]driver.Value
	next    int
}

func (r *approverRows) Columns() []string {
	n := r.columns
	if n == 0 && len(r.rows) > 0 {
		n = len(r.rows[0])
	}
	return make([]string, n)
}
func (r *approverRows) Close() error { return nil }
func (r *approverRows) Next(dest []driver.Value) error {
	if r.next >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.next])
	r.next++
	return nil
}
