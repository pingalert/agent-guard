package shadow

// the tenant-scoped connector registry. A tenant administrator records an observe-only
// inventory connector in shadow_connectors (governance 0050): its kind, a name, whether it is enabled, the kind's
// non-secret settings and the SecretProvider name of its credential, never the credential. RegistryResolver is the
// ConnectorResolver cmd/control-api gives the on-demand sync route; EnabledConnectors is the read
// scheduled job will use. http_inventory is accepted (its transport, the SaaS inventory adapter, passes the egress guard
// on every dial), and since the vendor registry kinds the installation lists (KindBuilder, built through the
// guarded route client of vendor.go); cloud_agent, unusual_sa and mcp_list are never recorded.

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	// MaxConnectorsPerTenant caps a tenant's live (not deleted) connectors; governance 0050's insert trigger
	// enforces it, and it bounds what one resolution builds.
	MaxConnectorsPerTenant = 50
	// DefaultConnectorPage and MaxConnectorPage bound a list page (limit and cursor, as role bindings page).
	DefaultConnectorPage = 20
	MaxConnectorPage     = 100

	maxConnectorName = 128
	maxEndpointBytes = 2048
	authNamespace    = "/shadow-connectors/"
)

var (
	// ErrConnectorLimit: the tenant already has MaxConnectorsPerTenant live connectors. The registry's routes answer
	// it 429 RESOURCE_EXHAUSTED (registryStatus), as eventsub's ErrLimit and the SIEM export's ErrExportLimit.
	ErrConnectorLimit = errors.New("connector limit reached")

	authName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	tokenRun = regexp.MustCompile(`[A-Za-z0-9]{16,}`)
)

// ConnectorSettings is the non-secret configuration of a connector: an http_inventory connector's feed endpoint; a
// vendor registry's endpoint (derived from the rest) with its region (aws_agent_registry) or project and location
// (google_agent_registry). Every other field of a kind stays empty, so an http_inventory row stores {"endpoint"} only.
type ConnectorSettings struct {
	Endpoint string `json:"endpoint"`
	Region   string `json:"region,omitempty"`
	Project  string `json:"project,omitempty"`
	Location string `json:"location,omitempty"`
}

var (
	awsRegion      = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$`)
	googleProject  = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	googleLocation = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
)

// googleRegistryEndpoint is the one google_agent_registry endpoint.
const googleRegistryEndpoint = "https://agentregistry.googleapis.com"

// badSettings is without the allow-list: the kind's fields and patterns, the other fields empty, and a vendor's
// endpoint exactly the derivation (governance 0053's shadow_connectors_config holds the same rule). It names each
// setting that breaks it, in the body's order; none means the settings have the kind's shape. An aws endpoint is
// judged only when its region is one, since the region is what it is derived from.
func badSettings(kind string, s ConnectorSettings) []string {
	var endpoint, region, project, location bool
	switch kind {
	case KindHTTPInventory:
		endpoint, region, project, location = true, s.Region == "", s.Project == "", s.Location == "" // ValidEndpoint judges the endpoint
	case KindAWSAgentRegistry:
		region, project, location = awsRegion.MatchString(s.Region), s.Project == "", s.Location == ""
		endpoint = !region || s.Endpoint == "https://agent-registry-control."+s.Region+".api.aws"
	case KindGoogleAgentRegistry:
		region, project, location = s.Region == "", googleProject.MatchString(s.Project), googleLocation.MatchString(s.Location)
		endpoint = s.Endpoint == googleRegistryEndpoint
	}
	var bad []string
	for _, setting := range []struct {
		ok   bool
		name string
	}{{endpoint, "config.endpoint"}, {region, "config.region"}, {project, "config.project"}, {location, "config.location"}} {
		if !setting.ok {
			bad = append(bad, setting.name)
		}
	}
	return bad
}

// ValidVendorSettings reports whether s is a valid settings value of kind under egress: for a vendor kind the
// region (or project and location) patterns, the empty fields of the other vendor, the endpoint exactly the
// derivation and on the allow-list; http_inventory settings must leave the three vendor fields empty (its endpoint
// is ValidEndpoint's).
func ValidVendorSettings(egress *netutil.AllowList, kind string, s ConnectorSettings) bool {
	if len(badSettings(kind, s)) != 0 {
		return false
	}
	if kind == KindHTTPInventory {
		return true
	}
	return egress.Permit(s.Endpoint) == nil
}

// ConnectorConfig is one registry row. AuthRef is the full SecretProvider name of the credential.
type ConnectorConfig struct {
	ID        string            `json:"id"`
	Kind      string            `json:"kind"`
	Name      string            `json:"name"`
	Enabled   bool              `json:"enabled"`
	Config    ConnectorSettings `json:"config"`
	AuthRef   string            `json:"auth_ref"`
	CreatedBy string            `json:"created_by"`
	CreatedAt time.Time         `json:"created_at"`
	UpdatedBy string            `json:"updated_by"`
	UpdatedAt time.Time         `json:"updated_at"`
	DeletedAt *time.Time        `json:"deleted_at,omitempty"`
}

// ConnectorInput is a create body, presence-checked; enabled may be absent (false). AuthRef is one plain name in the
// tenant's namespace.
type ConnectorInput struct {
	Kind    *string            `json:"kind"`
	Name    *string            `json:"name"`
	Enabled *bool              `json:"enabled"`
	Config  *ConnectorSettings `json:"config"`
	AuthRef *string            `json:"auth_ref"`
}

// ConnectorPatch is an update body: a name, enabled, or both. Kind, settings and credential never change: another
// feed or credential is another connector.
type ConnectorPatch struct {
	Name    *string `json:"name,omitempty"`
	Enabled *bool   `json:"enabled,omitempty"`
}

// ConnectorPage is one page of live connectors by id: next_cursor is the last id of this page when more rows exist,
// null otherwise.
type ConnectorPage struct {
	Items      []ConnectorConfig `json:"items"`
	NextCursor *string           `json:"next_cursor"`
}

// WithRegistryEgress supplies the operator's allow-list a connector's endpoint must pass; without it (nil) every
// connector create is refused.
func WithRegistryEgress(egress *netutil.AllowList) Option {
	return func(s *Service) { s.egress = egress }
}

// AuthRef returns the SecretProvider name of the tenant's credential called name, or false when name is not one plain
// lowercase name: every name lands under tenants/<tenant>/shadow-connectors/, so a connector can never name another
// tenant's credential or a platform secret (governance 0050 checks the same prefix).
func AuthRef(tenantID, name string) (string, bool) {
	if !types.Valid(types.TenantID(tenantID)) || !authName.MatchString(name) || strings.Contains(name, "..") ||
		keyLeak.MatchString(name) {
		return "", false
	}
	return "tenants/" + tenantID + authNamespace + name, true
}

// ValidAuthRef reports whether ref is an AuthRef of tenantID.
func ValidAuthRef(tenantID, ref string) bool {
	name, ok := strings.CutPrefix(ref, "tenants/"+tenantID+authNamespace)
	if !ok {
		return false // another tenant's namespace, or a platform secret
	}
	_, ok = AuthRef(tenantID, name)
	return ok
}

// ValidEndpoint reports whether raw may be an http_inventory endpoint under egress (nil denies everything): the
// descriptor's rules (https, a host, no user, query or fragment), no percent-encoding, no credential-shaped text, no
// capability token in the path, at most 2048 bytes, and netutil's Permit (a public name or address whose host:port is
// on the operator's allow-list). A name that resolves to a blocked address is refused at dial time (the adapter's
// DialControl). The endpoint is returned to every agent.manage reader, so it must carry no secret (eventsub's
// ValidEndpoint).
func ValidEndpoint(egress *netutil.AllowList, raw string) bool {
	return endpointShape(raw) && egress.Permit(raw) == nil
}

// endpointShape is ValidEndpoint without the allow-list: false for every endpoint no allow-list could admit because it
// does not parse (a bad port, a host that is no name). A blocked address is well formed.
func endpointShape(raw string) bool {
	if len(raw) > maxEndpointBytes || keyLeak.MatchString(raw) {
		return false
	}
	if strings.Contains(raw, "%") {
		return false // percent-encoding (%74oken, a token split by %37) would hide text from both checks; one decode is not enough
	}
	u, err := endpointURL(raw)
	if err != nil || capabilityToken(u.EscapedPath()) {
		return false // a capability URL carries its secret in the path; the credential belongs in auth_ref
	}
	var noHosts netutil.AllowList
	return !errors.Is(noHosts.Permit(raw), netutil.ErrUnparseable)
}

// capabilityToken: a run of 16 or more letters and digits that mixes both is a credential carried in the URL
// (webhook tokens, hex and base64url keys). Copied from eventsub (the module boundary forbids the import); like
// eventsub's, it also refuses a vendor's mixed id of 16 or more characters in the path. The host is not checked:
// each host:port is vetted on the operator's allow-list.
func capabilityToken(s string) bool {
	for _, run := range tokenRun.FindAllString(s, -1) {
		if strings.ContainsAny(run, "0123456789") && strings.Trim(run, "0123456789") != "" {
			return true
		}
	}
	return false
}

func validName(name string) bool {
	return name != "" && name == strings.TrimSpace(name) && utf8.RuneCountInString(name) <= maxConnectorName &&
		strings.IndexFunc(name, unicode.IsControl) < 0
}

// validateConnector checks a create body against the tenant and the allow-list before any database work, with no
// vendor kind available.
func validateConnector(tenantID string, egress *netutil.AllowList, in ConnectorInput) (ConnectorConfig, error) {
	return validateConnectorKinds(tenantID, egress, nil, in)
}

// validateConnectorKinds is validateConnector with the vendor kinds available: http_inventory as always; a
// vendor kind only when available admits it (nil admits none) and its settings are (ErrInvalid), with the
// derived endpoint on the allow-list (ErrEgressNotAllowed). cloud_agent, unusual_sa and mcp_list are never recorded:
// their transport has no dial-time egress guard. A refusal is a RefusedError naming every field it refuses; the
// settings are judged only for a kind that can be recorded.
func validateConnectorKinds(tenantID string, egress *netutil.AllowList, available func(kind string) bool, in ConnectorInput) (ConnectorConfig, error) {
	refused := &RefusedError{cause: ErrInvalid}
	vendor := in.Kind != nil && VendorOf(*in.Kind) != ""
	kindOK := in.Kind != nil && (*in.Kind == KindHTTPInventory || vendor && available != nil && available(*in.Kind))
	if !kindOK {
		refused.fields = append(refused.fields, "kind")
	}
	if in.Name == nil || !validName(*in.Name) {
		refused.fields = append(refused.fields, "name")
	}
	switch {
	case in.Config == nil:
		refused.fields = append(refused.fields, "config")
	case kindOK:
		bad := badSettings(*in.Kind, *in.Config)
		// A vendor's endpoint follows from its other settings, so the allow-list judges it once those hold.
		if !vendor || len(bad) == 0 {
			shaped := vendor || endpointShape(in.Config.Endpoint)
			if !shaped || egress.Permit(in.Config.Endpoint) != nil {
				refused.cause = ErrEgressNotAllowed
				bad = append([]string{"config.endpoint"}, bad...)
			}
			if shaped && refused.cause == ErrEgressNotAllowed {
				refused.reason = reasonEndpointNotAllowed // the allow-list refuses it, not its shape
			}
		}
		refused.fields = append(refused.fields, bad...)
	}
	ref := ""
	if in.AuthRef != nil {
		ref, _ = AuthRef(tenantID, *in.AuthRef)
	}
	if ref == "" {
		refused.fields = append(refused.fields, "auth_ref")
	}
	if len(refused.fields) > 0 {
		return ConnectorConfig{}, refused
	}
	return ConnectorConfig{Kind: *in.Kind, Name: *in.Name, Enabled: in.Enabled != nil && *in.Enabled,
		Config: *in.Config, AuthRef: ref}, nil
}

// validatePatch: at least one field, and a valid name when one is given.
func validatePatch(p ConnectorPatch) error {
	if p.Name == nil && p.Enabled == nil {
		return ErrInvalid
	}
	if p.Name != nil && !validName(*p.Name) {
		return &RefusedError{cause: ErrInvalid, fields: []string{"name"}}
	}
	return nil
}

// registryPermitted: a write (create, update, delete) needs entitlement.manage, as every outbound integration of the
// tenant does (event subscriptions, the hybrid registry, bundle publish); a read needs agent.manage, as every shadow
// read does.
func registryPermitted(role string, write bool) bool {
	if write {
		return rbac.Allowed(role, rbac.EntitlementManage)
	}
	return rbac.Allowed(role, rbac.AgentManage)
}

// AuthDir is a mounted Secret directory as a SecretProvider: the reference tenants/<tenant>/shadow-connectors/<name>
// is the file <tenant>.<name> (a Secret's key). No other name resolves, the file is read through os.DirFS (which
// refuses "..", absolute and rooted names; it follows a symlink, so the directory is trusted as the operator's
// mount), and an empty file resolves nothing.
type AuthDir string

var _ secrets.SecretProvider = AuthDir("")

func (d AuthDir) Get(_ context.Context, name string) ([]byte, error) {
	tenant, rest, ok := strings.Cut(strings.TrimPrefix(name, "tenants/"), authNamespace)
	if d == "" || !ok || !ValidAuthRef(tenant, name) {
		return nil, secrets.ErrNotFound
	}
	raw, err := fs.ReadFile(os.DirFS(string(d)), tenant+"."+rest)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil, secrets.ErrNotFound
	}
	return raw, nil
}

// RegistryRuntime is what registry rows are built with: the database they are read from, the allow-list every
// endpoint must still pass, the SecretProvider that resolves AuthRef and the roots that verify the feed's server
// certificate (nil: the system roots).
type RegistryRuntime struct {
	DB      *sql.DB
	Egress  *netutil.AllowList
	Secrets secrets.SecretProvider
	RootCAs *x509.CertPool
	// Kinds are the vendor kinds this installation builds; a vendor row of a kind not listed is not built.
	Kinds []KindBuilder

	// testDial replaces the guarded dialer (package tests only, as SaaSConfig's).
	testDial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Build turns a row of tenantID into its connector, the SaaS inventory adapter, which re-checks the endpoint against
// the allow-list and guards every dial. A disabled or deleted row, a row of another kind, outside the tenant's
// credential namespace, or whose endpoint the allow-list no longer admits is not built. EnabledConnectors chooses the
// rows; Build refuses a disabled or deleted one as well, whoever the caller (job among them).
func (c ConnectorConfig) Build(tenantID string, rt RegistryRuntime) (Connector, error) {
	if !c.Enabled || c.DeletedAt != nil {
		return nil, ErrInvalid
	}
	if !ValidAuthRef(tenantID, c.AuthRef) {
		return nil, ErrInvalid
	}
	if c.Kind != KindHTTPInventory {
		return c.buildVendor(rt)
	}
	adapter, err := NewSaaSInventoryAdapter(SaaSInventoryAdapterV1{ID: c.ID, Endpoint: c.Config.Endpoint, AuthRef: c.AuthRef,
		ObserveOnly: true}, SaaSConfig{Secrets: rt.Secrets, Egress: rt.Egress, RootCAs: rt.RootCAs, testDial: rt.testDial})
	if err != nil {
		return nil, err
	}
	return adapter, nil
}

// buildVendor builds a vendor registry row with the builder rt lists for its kind, after its settings are checked
// again against and the allow-list. No builder listed for the kind (or a kind that is no vendor's) is ErrInvalid.
func (c ConnectorConfig) buildVendor(rt RegistryRuntime) (Connector, error) {
	if VendorOf(c.Kind) == "" {
		return nil, ErrInvalid
	}
	var builder *KindBuilder
	for i := range rt.Kinds {
		if rt.Kinds[i].Kind == c.Kind {
			builder = &rt.Kinds[i]
			break
		}
	}
	if builder == nil || builder.Build == nil || !ValidVendorSettings(rt.Egress, c.Kind, c.Config) {
		return nil, ErrInvalid
	}
	return builder.Build(c, rt)
}

// RegistryResolver resolves a tenant's connectors from the registry: its enabled, live rows, read in a read-only
// transaction bound to the tenant of ctx (forced row-level security is the only tenant filter), each built by Build
// for tenantID. A row that is not built is left out, so its sync is the usual 404.
func RegistryResolver(rt RegistryRuntime) ConnectorResolver {
	return func(ctx context.Context, tenantID string) ([]Connector, error) {
		if rt.DB == nil {
			return nil, ErrUnavailable
		}
		tx, err := rt.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return nil, ErrUnavailable
		}
		defer func() { _ = tx.Rollback() }()
		if err = tenancy.BindTx(ctx, tx); err != nil {
			return nil, ErrUnavailable
		}
		rows, err := EnabledConnectors(ctx, tx)
		if err != nil {
			return nil, err
		}
		if err = tx.Commit(); err != nil {
			return nil, ErrUnavailable
		}
		out := make([]Connector, 0, len(rows))
		for _, row := range rows {
			if c, err := row.Build(tenantID, rt); err == nil {
				out = append(out, c)
			}
		}
		return out, nil
	}
}

// EnabledConnectors returns the enabled, live connectors of the transaction's tenant, by id. tx must be bound to the
// tenant (tenancy.BindTx): the binding is also a predicate, so a connection that bypasses row-level security cannot
// widen it, and an unbound transaction reads nothing.
func EnabledConnectors(ctx context.Context, tx *sql.Tx) ([]ConnectorConfig, error) {
	rows, err := queryConnectors(ctx, tx, connectorSelect+` WHERE tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
		AND enabled AND deleted_at IS NULL ORDER BY id LIMIT `+strconv.Itoa(MaxConnectorsPerTenant))
	if err != nil {
		return nil, ErrUnavailable
	}
	return rows, nil
}

// --- storage: every query runs in a tenant-bound transaction; FORCE RLS is the tenant filter ---------------------

const connectorSelect = `SELECT id::text, kind::text, name, enabled, config, auth_ref, created_by::text, created_at,
	updated_by::text, updated_at, deleted_at FROM shadow_connectors`

const connectorReturning = ` RETURNING id::text, kind::text, name, enabled, config, auth_ref, created_by::text, created_at,
	updated_by::text, updated_at, deleted_at`

func scanConnector(row interface{ Scan(...any) error }) (ConnectorConfig, error) {
	var c ConnectorConfig
	var config []byte
	var deleted sql.NullTime
	err := row.Scan(&c.ID, &c.Kind, &c.Name, &c.Enabled, &config, &c.AuthRef, &c.CreatedBy, &c.CreatedAt, &c.UpdatedBy,
		&c.UpdatedAt, &deleted)
	if errors.Is(err, sql.ErrNoRows) {
		return ConnectorConfig{}, ErrNotFound
	}
	if err != nil {
		return ConnectorConfig{}, err
	}
	if err = json.Unmarshal(config, &c.Config); err != nil {
		return ConnectorConfig{}, err
	}
	c.CreatedAt, c.UpdatedAt = c.CreatedAt.UTC(), c.UpdatedAt.UTC()
	if deleted.Valid {
		at := deleted.Time.UTC()
		c.DeletedAt = &at
	}
	return c, nil
}

func queryConnectors(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]ConnectorConfig, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConnectorConfig{}
	for rows.Next() {
		c, err := scanConnector(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func insertConnector(ctx context.Context, tx *sql.Tx, tenantID string, c ConnectorConfig) error {
	config, err := json.Marshal(c.Config)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO shadow_connectors (id, tenant_id, kind, name, enabled, config, auth_ref, created_by,
		created_at, updated_by, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $8, $9)`,
		c.ID, tenantID, c.Kind, c.Name, c.Enabled, config, c.AuthRef, c.CreatedBy, c.CreatedAt)
	return err
}

func connectorByID(ctx context.Context, tx *sql.Tx, id string) (ConnectorConfig, error) {
	return scanConnector(tx.QueryRowContext(ctx, connectorSelect+` WHERE id = $1::uuid`, id))
}

// liveConnectors is one page of live connectors after cursor ("" for the first), by id, one more than limit.
func liveConnectors(ctx context.Context, tx *sql.Tx, cursor string, limit int) ([]ConnectorConfig, error) {
	return queryConnectors(ctx, tx, connectorSelect+` WHERE deleted_at IS NULL
		AND id > coalesce(nullif($1::text, '')::uuid, '00000000-0000-0000-0000-000000000000'::uuid) ORDER BY id LIMIT $2`,
		cursor, limit+1)
}

// updateConnector changes a live row's name and enabled; no row (unknown, foreign or deleted) is ErrNotFound.
func updateConnector(ctx context.Context, tx *sql.Tx, id string, p ConnectorPatch, by string, at time.Time) (ConnectorConfig, error) {
	return scanConnector(tx.QueryRowContext(ctx, `UPDATE shadow_connectors SET name = coalesce($2::text, name),
		enabled = coalesce($3::boolean, enabled), updated_by = $4, updated_at = $5
		WHERE deleted_at IS NULL AND id = $1::uuid`+connectorReturning, id, p.Name, p.Enabled, by, at))
}

// deleteConnector is a compare-and-set live -> deleted (and disabled); no row is ErrNotFound.
func deleteConnector(ctx context.Context, tx *sql.Tx, id, by string, at time.Time) (ConnectorConfig, error) {
	return scanConnector(tx.QueryRowContext(ctx, `UPDATE shadow_connectors SET enabled = false, deleted_at = $2,
		updated_by = $3, updated_at = $2 WHERE id = $1::uuid AND deleted_at IS NULL`+connectorReturning, id, at, by))
}
