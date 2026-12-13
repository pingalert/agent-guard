package toolgw

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// Capability is the registry metadata the gateway needs for one pinned tool version.
// Public tool identity is the dotted capability name, which is also the envelope's
// capability.
type Capability struct {
	Name          string
	ToolVersion   int
	JSONSchema    json.RawMessage
	BaseRisk      string // low | medium | high
	Reversibility string // reversible | compensable | irreversible
	Environments  []string
	// Output is the version's output and egress attributes (governance 0043) as the registry
	// read them; the gateway decides on outputAttributes(), which is the worst case unless they were
	// approved (output_taint.go).
	Output OutputAttributes
	// Upstream is the upstream MCP definition the version pins (governance 0047); the zero value for a
	// version no server serves. Quarantined: the gateway found that definition changed (mcp_tool_quarantines), and
	// the version is refused 409 tool_definition_changed.
	Upstream    UpstreamTool
	Quarantined bool
	// Pending: the version is held for classification without an approval (governance 0034), so it reads as
	// high and irreversible. A pending version that pins an upstream MCP definition is refused 409
	// tool_definition_pending_approval until its tool_classification change request is approved.
	Pending bool
	// OutputSchema is the version's approved output_schema (governance 0043), as the registry stored it; nil
	// when none was approved (no approved attributes, or approved with a null schema). The webhook executor checks a
	// webhook tool's result against it only when its Config.CheckWebhookOutputSchema is on.
	OutputSchema json.RawMessage
}

// CapabilityLookup resolves a capability in the tenant bound to ctx. A missing tool, a
// soft-deleted tool and a missing version are all ErrCapabilityNotFound; lookups never
// take a tenant from the caller.
type CapabilityLookup interface {
	Lookup(ctx context.Context, name string, toolVersion int) (Capability, error)
}

// ErrCapabilityNotFound is the no-capability deny (403).
var ErrCapabilityNotFound = errors.New("toolgw: capability not registered")

// PostgresCapabilities is a narrow, read-only view of the tool registry tables
// (migrations/modules/governance/0002_agp_tools). internal/exec may not import
// internal/modules, so the gateway cannot call internal/modules/governance/tool; it
// reads the registry's tables directly in a read-only transaction bound to the tenant
// with tenancy.BindTx, so RLS on tools/tool_versions is the isolation boundary. It never
// writes registry state. A version held for classification and not yet approved (
// governance 0034) reads as high and irreversible, and counts as privileged. Drift risk: a
// registry schema change must keep this query (and the integration test that seeds through
// the real migration) green.
type PostgresCapabilities struct {
	DB *sql.DB
}

// capabilityQuery reads a version held for classification (governance 0034: classification 'held' with
// no approval row) as high and irreversible until its tool_classification change request is approved
//: the risk gate, delegation, HITL, autonomy and observe checks then see the worst class.
//
// it also reads the version's output and egress attributes (governance 0043) by provided
// rule: the approved row when there is one, otherwise the worst case (secret output that reads private data,
// ingests untrusted content and reaches an external destination).
//
// and the approved output_schema of those attributes (NULL when none), which the webhook executor may
// check a webhook tool's result against.
//
// and the upstream MCP definition the version pins, with whether it is quarantined (governance 0047).
//
// and whether the version is held without an approval (pending), which the gateway refuses for a pinned version.
const capabilityQuery = `SELECT t.name, v.ordinal, v.json_schema,
	CASE WHEN v.classification = 'held' AND c.ordinal IS NULL THEN 'high' ELSE v.base_risk::text END,
	CASE WHEN v.classification = 'held' AND c.ordinal IS NULL THEN 'irreversible' ELSE v.reversibility::text END,
	v.environments, a.output_schema,
	a.ordinal IS NOT NULL, coalesce(a.output_classification, 'secret'), coalesce(a.reads_private_data, true),
	coalesce(a.ingests_untrusted_content, true), coalesce(a.external_egress, true),
	coalesce(m.server_name, ''), coalesce(m.upstream_name, ''), coalesce(m.definition_sha256, ''), q.ordinal IS NOT NULL,
	v.classification = 'held' AND c.ordinal IS NULL AS pending
	FROM tools t JOIN tool_versions v ON v.tool_id = t.id AND v.tenant_id = t.tenant_id
	LEFT JOIN tool_version_classifications c ON c.tenant_id = v.tenant_id AND c.tool_id = v.tool_id AND c.ordinal = v.ordinal
	LEFT JOIN tool_version_attributes a ON a.tenant_id = v.tenant_id AND a.tool_id = v.tool_id AND a.ordinal = v.ordinal
	LEFT JOIN tool_version_mcp_definitions m ON m.tenant_id = v.tenant_id AND m.tool_id = v.tool_id AND m.ordinal = v.ordinal
	LEFT JOIN mcp_tool_quarantines q ON q.tenant_id = v.tenant_id AND q.tool_id = v.tool_id AND q.ordinal = v.ordinal
	WHERE t.name = $1 AND v.ordinal = $2 AND t.deleted_at IS NULL`

func (p PostgresCapabilities) Lookup(ctx context.Context, name string, toolVersion int) (Capability, error) {
	if p.DB == nil {
		return Capability{}, ErrDependency
	}
	if _, ok := tenancy.FromContext(ctx); !ok {
		return Capability{}, tenancy.ErrTenantContextRequired
	}
	tx, err := p.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Capability{}, ErrDependency
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return Capability{}, ErrDependency
	}
	var capability Capability
	var schema []byte
	var class string
	var outputSchema []byte
	err = tx.QueryRowContext(ctx, capabilityQuery, name, toolVersion).Scan(&capability.Name, &capability.ToolVersion, &schema,
		&capability.BaseRisk, &capability.Reversibility, pq.Array(&capability.Environments), &outputSchema,
		&capability.Output.Approved, &class, &capability.Output.ReadsPrivateData, &capability.Output.IngestsUntrustedContent, &capability.Output.ExternalEgress,
		&capability.Upstream.Server, &capability.Upstream.Name, &capability.Upstream.Digest, &capability.Quarantined,
		&capability.Pending)
	capability.Output.Classification = taint.Classification(class)
	if errors.Is(err, sql.ErrNoRows) {
		return Capability{}, ErrCapabilityNotFound
	}
	if err != nil {
		return Capability{}, ErrDependency
	}
	capability.JSONSchema = schema
	capability.OutputSchema = outputSchema
	if err = tx.Commit(); err != nil {
		return Capability{}, ErrDependency
	}
	return capability, nil
}

// CapabilityCacheTTL bounds how long the gateway answers a capability lookup from memory.
// A registry change reaches every gateway within it: a soft-deleted tool is refused no_capability,
// and a held version approved through its tool_classification change request reads its approved
// class (one that pins an upstream MCP definition is no longer refused tool_definition_pending_approval,
//), and a quarantined pinned version (governance 0047) is refused tool_definition_changed, at
// most CapabilityCacheTTL after the change commits; until then each call of that version still re-reads the
// upstream's definition before tools/call. Tool versions are immutable, and a deleted tool's name is never
// reused in its tenant, so nothing else changes a lookup's answer.
const CapabilityCacheTTL = 5 * time.Second

// The cache's size bounds: entries of one tenant, and entries of every tenant together. A lookup
// that finds its tenant's part or the whole cache full of live entries is answered uncached.
const (
	capabilityCachePerTenant = 512
	capabilityCacheMax       = 8192
)

// CachedCapabilities answers repeated lookups of one tenant's capability from memory for at most
// CapabilityCacheTTL. It is keyed by the tenant bound to ctx, the name and the version,
// so no entry is ever served to another tenant. Only found capabilities are cached: a deny
// (ErrCapabilityNotFound) or an error always reads the registry again, so a new version is
// callable at once. An entry's age counts from the start of the lookup that filled it, so a
// change committed after that start is served stale for at most CapabilityCacheTTL. Concurrent
// misses of one key each read the registry (no singleflight), never more than one read per call.
// A full part is swept for expired entries at most once per TTL/2.
type CachedCapabilities struct {
	inner     CapabilityLookup
	now       func() time.Time
	ttl       time.Duration
	perTenant int
	max       int

	mu              sync.Mutex
	tenants         map[string]map[capabilityKey]capabilityEntry
	size            int
	nextSweep       time.Time            // the whole cache is swept again no earlier than this
	nextTenantSweep map[string]time.Time // a tenant's part is swept again no earlier than this
	sweeps          int                  // sweeps run (tests)
}

type capabilityKey struct {
	name    string
	version int
}

type capabilityEntry struct {
	capability Capability
	stored     time.Time // the start of the lookup that filled it
}

// NewCachedCapabilities caches inner; now is the cache's clock (nil: time.Now).
func NewCachedCapabilities(inner CapabilityLookup, now func() time.Time) (*CachedCapabilities, error) {
	if inner == nil {
		return nil, errors.New("toolgw: capability cache needs a lookup")
	}
	if now == nil {
		now = time.Now
	}
	return &CachedCapabilities{inner: inner, now: now, ttl: CapabilityCacheTTL, perTenant: capabilityCachePerTenant,
		max: capabilityCacheMax, tenants: map[string]map[capabilityKey]capabilityEntry{}, nextTenantSweep: map[string]time.Time{}}, nil
}

// Lookup resolves a capability in the tenant bound to ctx, from memory when a lookup of the same
// tenant, name and version found it less than CapabilityCacheTTL ago.
func (c *CachedCapabilities) Lookup(ctx context.Context, name string, toolVersion int) (Capability, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return Capability{}, tenancy.ErrTenantContextRequired
	}
	key := capabilityKey{name: name, version: toolVersion}
	started := c.now()
	if found, hit := c.get(scope.TenantID, key, started); hit {
		return found, nil
	}
	found, err := c.inner.Lookup(ctx, name, toolVersion)
	if err != nil {
		return Capability{}, err // a deny or an error is never cached
	}
	if found.Name == name && found.ToolVersion == toolVersion {
		c.put(scope.TenantID, key, found, started)
	}
	return cloneCapability(found), nil
}

func (c *CachedCapabilities) expired(e capabilityEntry, now time.Time) bool {
	age := now.Sub(e.stored)
	return age < 0 || age >= c.ttl
}

func (c *CachedCapabilities) get(tenant string, key capabilityKey, now time.Time) (Capability, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.tenants[tenant][key]
	if !ok {
		return Capability{}, false
	}
	if c.expired(e, now) {
		c.drop(tenant, key)
		return Capability{}, false
	}
	return cloneCapability(e.capability), true
}

func (c *CachedCapabilities) put(tenant string, key capabilityKey, found Capability, started time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.drop(tenant, key)
	now := c.now()
	if len(c.tenants[tenant]) >= c.perTenant && !now.Before(c.nextTenantSweep[tenant]) {
		c.sweep(tenant, now)
		c.sweeps++
		c.nextTenantSweep[tenant] = now.Add(c.ttl / 2)
	}
	if c.size >= c.max && !now.Before(c.nextSweep) {
		for other := range c.tenants {
			c.sweep(other, now)
		}
		c.sweeps++
		c.nextSweep = now.Add(c.ttl / 2)
	}
	if len(c.tenants[tenant]) >= c.perTenant || c.size >= c.max {
		return // full of live entries: answered uncached
	}
	entries := c.tenants[tenant]
	if entries == nil {
		entries = map[capabilityKey]capabilityEntry{}
		c.tenants[tenant] = entries
	}
	entries[key] = capabilityEntry{capability: cloneCapability(found), stored: started}
	c.size++
}

// drop removes one entry, and the tenant's map and sweep mark once it is empty.
func (c *CachedCapabilities) drop(tenant string, key capabilityKey) {
	entries := c.tenants[tenant]
	if _, ok := entries[key]; !ok {
		return
	}
	delete(entries, key)
	c.size--
	if len(entries) == 0 {
		delete(c.tenants, tenant)
		delete(c.nextTenantSweep, tenant)
	}
}

// sweep drops the tenant's expired entries.
func (c *CachedCapabilities) sweep(tenant string, now time.Time) {
	for key, e := range c.tenants[tenant] {
		if c.expired(e, now) {
			c.drop(tenant, key)
		}
	}
}

// cloneCapability copies the slices, so no caller shares a cached entry's memory.
func cloneCapability(c Capability) Capability {
	c.JSONSchema = append(json.RawMessage(nil), c.JSONSchema...)
	c.Environments = append([]string(nil), c.Environments...)
	c.OutputSchema = append(json.RawMessage(nil), c.OutputSchema...) //
	return c
}

// The steer interfaces pass through the cache, uncached: steerTarget asserts them on the
// gateway's CapabilityLookup, so a cache without them would refuse every tenant-policy steer.
var (
	_ ToolEntitlements = (*CachedCapabilities)(nil)
	_ ToolPrivilege    = (*CachedCapabilities)(nil)
)

// Entitled asks the wrapped lookup's ToolEntitlements, uncached. A wrapped lookup without one
// entitles no steer target, as a gateway whose lookup cannot answer.
func (c *CachedCapabilities) Entitled(ctx context.Context, name, environment string) (bool, error) {
	if entitlements, ok := c.inner.(ToolEntitlements); ok {
		return entitlements.Entitled(ctx, name, environment)
	}
	return false, nil
}

// Privileged asks the wrapped lookup's ToolPrivilege, uncached. A wrapped lookup without one
// makes every target privileged (fail closed, as steerTarget assumes).
func (c *CachedCapabilities) Privileged(ctx context.Context, name, environment string) (bool, error) {
	if privilege, ok := c.inner.(ToolPrivilege); ok {
		return privilege.Privileged(ctx, name, environment)
	}
	return true, nil
}

// Argument validation mirrors the registry's contract (tool.ValidateArgs): a
// self-contained draft 2020-12 schema (only the 2020-12 $schema, depth <= 64, <= 64 KiB)
// whose root is an object, compiled with a loader
// that refuses every external reference (no SSRF or file disclosure), and arguments that
// are a single JSON object of bounded size.

const (
	maxSchemaBytes = 64 << 10
	maxArgsBytes   = 512 << 10
	schemaResource = "urn:pingalert:agentguard:agp:tool-args-schema"
	schemaDraftURL = "https://json-schema.org/draft/2020-12/schema"
	maxSchemaDepth = 64
)

// withinDepth mirrors the registry's schema nesting limit.
func withinDepth(value any, level int) bool {
	if level > maxSchemaDepth {
		return false
	}
	switch typed := value.(type) {
	case map[string]any:
		for _, child := range typed {
			if !withinDepth(child, level+1) {
				return false
			}
		}
	case []any:
		for _, child := range typed {
			if !withinDepth(child, level+1) {
				return false
			}
		}
	}
	return true
}

// ErrInvalidArguments is a 400 that never echoes argument values.
var ErrInvalidArguments = errors.New("toolgw: invalid arguments")

type denyLoader struct{}

func (denyLoader) Load(string) (any, error) {
	return nil, errors.New("external schema references are not allowed")
}

func decodeStrict(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data")
	}
	return value, nil
}

// ValidateArguments checks args against the capability's pinned JSON schema. A schema
// that does not compile denies the call rather than skipping validation.
func ValidateArguments(capability Capability, args json.RawMessage) error {
	if len(capability.JSONSchema) == 0 || len(capability.JSONSchema) > maxSchemaBytes {
		return ErrDependency
	}
	doc, err := decodeStrict(capability.JSONSchema)
	if err != nil {
		return ErrDependency
	}
	object, ok := doc.(map[string]any)
	if !ok || object["type"] != "object" || !withinDepth(doc, 0) {
		return ErrDependency
	}
	if meta, present := object["$schema"]; present && meta != schemaDraftURL && meta != schemaDraftURL+"#" {
		return ErrDependency
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(denyLoader{})
	compiler.DefaultDraft(jsonschema.Draft2020)
	if err = compiler.AddResource(schemaResource, doc); err != nil {
		return ErrDependency
	}
	schema, err := compiler.Compile(schemaResource)
	if err != nil {
		return ErrDependency
	}
	if len(args) == 0 || len(args) > maxArgsBytes {
		return ErrInvalidArguments
	}
	value, err := decodeStrict(args)
	if err != nil {
		return ErrInvalidArguments
	}
	if _, ok := value.(map[string]any); !ok {
		return ErrInvalidArguments
	}
	if schema.Validate(value) != nil {
		return ErrInvalidArguments
	}
	return nil
}
