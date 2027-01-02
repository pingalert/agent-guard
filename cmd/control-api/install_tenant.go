package main

// The install tenant: a self-hosted install owns one tenant. CONTROL_API_INSTALL_TENANT_ID names
// it (the chart renders it from tenant.id, or derives it from the release and the IdP app), control-api
// creates its row at boot when the database holds no other tenant's data, and every sign-in from the
// configured OIDC issuer belongs to it. Without the variable the token's tenant_id claim decides, which
// only local and ci allow.

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	// defaultInstallOrganization names the install tenant's organization when
	// CONTROL_API_INSTALL_ORGANIZATION_NAME is not set.
	defaultInstallOrganization = "Default organization"
	// installTenantSlug is the install tenant's slug.
	installTenantSlug = "default"
	// installTenantActor is the audit actor of the install tenant's creation.
	installTenantActor = "system:control-api"
	// installTenantLock serializes the replicas that start together.
	installTenantLock = "control-api:install-tenant"
)

// installTenantTimeout bounds the boot's install-tenant transaction: connection, lock wait and queries together.
// A variable so a test can shorten it.
var installTenantTimeout = 30 * time.Second

var (
	errInstallTenantOthers = errors.New("CONTROL_API_INSTALL_TENANT_ID: no tenant has this id and the database already " +
		"holds data of another tenant; set tenant.id to that tenant's id (the install notes say how to find it)")
	errInstallTenantFailed  = errors.New("CONTROL_API_INSTALL_TENANT_ID: the install tenant could not be created or read")
	errInstallIssuerNeedsID = errors.New("CONTROL_API_OIDC_ISSUER needs CONTROL_API_INSTALL_TENANT_ID outside local and ci")
)

// installTenantError is errInstallTenantFailed with the step that failed (connect, lock, read, insert, audit)
// and a bounded cause class (timeout, unreachable, not_migrated, permission, other). It never carries the
// underlying error's text, a value or an id.
type installTenantError struct{ phase, cause string }

func (e installTenantError) Error() string {
	return errInstallTenantFailed.Error() + " (phase: " + e.phase + ", cause: " + e.cause + ")"
}

func (e installTenantError) Is(target error) bool { return target == errInstallTenantFailed }

// installTenantFailure classifies err, which happened in phase under ctx.
func installTenantFailure(ctx context.Context, phase string, err error) error {
	return installTenantError{phase: phase, cause: installTenantCause(ctx, err)}
}

func installTenantCause(ctx context.Context, err error) string {
	var pqErr *pq.Error
	var netErr net.Error
	switch {
	case ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
		return "timeout"
	case errors.As(err, &pqErr):
		switch {
		case pqErr.Code == "57014":
			return "timeout"
		case pqErr.Code == "42P01" || pqErr.Code == "3F000" || pqErr.Code == "42883":
			return "not_migrated"
		case pqErr.Code == "42501":
			return "permission"
		case pqErr.Code.Class() == "08" || pqErr.Code == "57P03":
			return "unreachable"
		}
		return "other"
	case errors.As(err, &netErr) || errors.Is(err, driver.ErrBadConn):
		return "unreachable"
	}
	return "other"
}

// tenantRefusalReasons are the label values of control_api_login_tenant_refusals_total.
var tenantRefusalReasons = []string{"tenant_claim", "issuer"}

// loadInstallTenant reads CONTROL_API_INSTALL_TENANT_ID and CONTROL_API_INSTALL_ORGANIZATION_NAME. The id is a
// lowercase UUIDv7 and needs the database; the name needs the id and is 1 to 256 printable characters with no
// leading or trailing space. Outside local and ci an OIDC issuer needs the id: the claim rule is not offered there.
// Errors name the variable, never its value. installOrganization stays empty when the name is not set.
func loadInstallTenant(c *config, getenv func(string) string) error {
	id := getenv("CONTROL_API_INSTALL_TENANT_ID")
	name := getenv("CONTROL_API_INSTALL_ORGANIZATION_NAME")
	if id == "" {
		if name != "" {
			return errors.New("CONTROL_API_INSTALL_ORGANIZATION_NAME needs CONTROL_API_INSTALL_TENANT_ID")
		}
		if c.oidcIssuer != "" && c.environment != "local" && c.environment != "ci" {
			return errInstallIssuerNeedsID
		}
		return nil
	}
	if !types.Valid(types.TenantID(id)) {
		return errors.New("CONTROL_API_INSTALL_TENANT_ID: not a lowercase UUIDv7")
	}
	if c.databaseURLFile == "" {
		return errors.New("CONTROL_API_INSTALL_TENANT_ID needs CONTROL_API_DATABASE_URL_FILE")
	}
	if name != "" && !validOrganizationName(name) {
		return errors.New("CONTROL_API_INSTALL_ORGANIZATION_NAME: 1 to 256 printable characters, no leading or trailing space")
	}
	c.installTenantID, c.installOrganization = id, name
	return nil
}

func validOrganizationName(name string) bool {
	if name == "" || strings.TrimSpace(name) != name || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 256 {
		return false
	}
	for _, r := range name {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// ensureInstallTenant creates the install tenant's organization and tenant rows, audited, when no tenant has
// the configured id and the database holds no other tenant's data (tenancy.holds_other_tenant: a tenants row, a
// kill record or an audit event). A row with the id is adopted as it is, in any lifecycle state. An id without a
// row beside another tenant's data stops the boot (errInstallTenantOthers): that is a changed or wrong tenant.id,
// or an upgrade of an install that signed in by claim, and creating a tenant then would strand that data and open
// tenant creation to every edition. Any other failure stops the boot with errInstallTenantFailed and its phase and
// cause; the pod restarts and the next boot retries. It runs before the role-mapping seed, so a new install tenant
// is seeded at the same boot.
func (d *deps) ensureInstallTenant(ctx context.Context, logger *slog.Logger) error {
	if d.cfg.installTenantID == "" {
		return nil
	}
	if d.db == nil {
		return installTenantError{phase: "connect", cause: "other"}
	}
	ctx, cancel := context.WithTimeout(ctx, installTenantTimeout)
	defer cancel()
	organization := d.cfg.installOrganization
	if organization == "" {
		organization = defaultInstallOrganization
	}
	created, err := createInstallTenant(ctx, d.db, d.cfg.installTenantID, organization, time.Now())
	if err != nil {
		return err
	}
	switch {
	case created:
		logger.Info("install_tenant.created", "variable", "CONTROL_API_INSTALL_TENANT_ID")
	case d.cfg.installOrganization != "":
		logger.Info("install_tenant.name_ignored", "variable", "CONTROL_API_INSTALL_ORGANIZATION_NAME")
	}
	return nil
}

// createInstallTenant is ensureInstallTenant's transaction, bound to the install tenant under FORCE RLS. It is
// READ COMMITTED whatever the server's default, so the reads after the lock see a peer's committed creation (and
// the audit trigger requires it). Errors are errInstallTenantOthers or an installTenantError.
func createInstallTenant(ctx context.Context, db *sql.DB, tenantID, organization string, now time.Time) (bool, error) {
	tctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return false, installTenantFailure(ctx, "connect", err)
	}
	tx, err := db.BeginTx(tctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return false, installTenantFailure(ctx, "connect", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(tctx, tx); err != nil {
		return false, installTenantFailure(ctx, "connect", err)
	}
	if _, err = tx.ExecContext(tctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", installTenantLock); err != nil {
		return false, installTenantFailure(ctx, "lock", err)
	}
	var exists bool
	if err = tx.QueryRowContext(tctx, "SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1 AND tenant_id = $1)", tenantID).Scan(&exists); err != nil {
		return false, installTenantFailure(ctx, "read", err)
	}
	if exists {
		if err = tx.Commit(); err != nil {
			return false, installTenantFailure(ctx, "read", err)
		}
		return false, nil
	}
	var others bool
	if err = tx.QueryRowContext(tctx, "SELECT tenancy.holds_other_tenant($1::uuid)", tenantID).Scan(&others); err != nil {
		return false, installTenantFailure(ctx, "read", err)
	}
	if others {
		return false, errInstallTenantOthers
	}
	at := now.UTC().Truncate(time.Microsecond)
	orgID, err := types.NewUUIDv7()
	if err != nil {
		return false, installTenantFailure(ctx, "insert", err)
	}
	if _, err = tx.ExecContext(tctx, "INSERT INTO organizations (id, name, tenant_id) VALUES ($1, $2, $3)", orgID, organization, tenantID); err != nil {
		return false, installTenantFailure(ctx, "insert", err)
	}
	if _, err = tx.ExecContext(tctx, `INSERT INTO tenants (id, organization_id, slug, state, tenant_id, lifecycle_revision, state_changed_at)
		VALUES ($1, $2, $3, 'active', $1, 1, $4)`, tenantID, orgID, installTenantSlug, at); err != nil {
		return false, installTenantFailure(ctx, "insert", err)
	}
	payload, err := json.Marshal(map[string]string{"source": "install", "state": "active"})
	if err != nil {
		return false, installTenantFailure(ctx, "audit", err)
	}
	if _, err = (audit.AuditWriter{}).AppendTx(tctx, tx, audit.Event{TenantID: tenantID, OccurredAt: at, Actor: installTenantActor,
		Action: "tenant.install_created", Resource: "tenant", Outcome: "success", PolicyBundle: rbac.BundleID(), Payload: payload}); err != nil {
		return false, installTenantFailure(ctx, "audit", err)
	}
	if err = tx.Commit(); err != nil {
		return false, installTenantFailure(ctx, "insert", err)
	}
	return true, nil
}

// installAdmit refuses, at every request, a session of another tenant when the install tenant is set: a session
// minted by the claim rule before the upgrade, or one written by anything else, ends at once instead of on expiry.
// next is the deployment's other admission check (nil: none).
func (d *deps) installAdmit(next func(context.Context, identity.Session) error) func(context.Context, identity.Session) error {
	install := d.cfg.installTenantID
	if install == "" {
		return next
	}
	return func(ctx context.Context, session identity.Session) error {
		if session.TenantID != install {
			if d.sessions != nil {
				_ = d.sessions.DeleteSession(ctx, session.ID)
			}
			return identity.ErrUnauthenticated
		}
		if next == nil {
			return nil
		}
		return next(ctx, session)
	}
}

// loginTenant is the sign-in's tenant resolver: the install tenant for the configured OIDC issuer when
// CONTROL_API_INSTALL_TENANT_ID is set, else the token's tenant_id claim. Refusals are counted and logged by
// reason only, never with the claim or the issuer.
func (d *deps) loginTenant() identity.TenantResolver {
	var next identity.TenantResolver = identity.ClaimTenant{}
	if d.cfg.installTenantID != "" {
		next = identity.InstallTenant{Issuer: strings.TrimRight(d.cfg.oidcIssuer, "/"), TenantID: d.cfg.installTenantID}
	}
	counted := countedTenants{next: next, logger: slog.Default()}
	if d.metrics != nil {
		counted.refusals = d.metrics.loginTenantRefusals
	}
	return counted
}

// countedTenants counts and logs the refusals of the resolver it wraps.
type countedTenants struct {
	next     identity.TenantResolver
	refusals *prometheus.CounterVec
	logger   *slog.Logger
}

func (c countedTenants) ResolveTenant(ctx context.Context, claims identity.IdentityClaims) (string, error) {
	tenant, err := c.next.ResolveTenant(ctx, claims)
	if err == nil {
		return tenant, nil
	}
	reason := ""
	switch {
	case errors.Is(err, identity.ErrTenantClaim):
		reason = "tenant_claim"
	case errors.Is(err, identity.ErrTenantIssuer):
		reason = "issuer"
	default:
		return "", err
	}
	if c.refusals != nil {
		c.refusals.WithLabelValues(reason).Inc()
	}
	if c.logger != nil {
		c.logger.Warn("identity.login_tenant_refused", "reason", reason)
	}
	return "", err
}
