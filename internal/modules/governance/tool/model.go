// Package tool is the AGP tool registry: Tool, immutable ToolVersion
// capability metadata (JSON schema for arguments, base risk, reversibility, canonical
// environments) and the tenant's upstream MCP servers, gated by the agp.tools pack. A version of a tool bound to an
// MCP server may pin the server's definition of the tool: the Tool Gateway then executes it on that server.
//
// A version that lowers base_risk or reversibility against the previous version's effective
// class, or a first version below high and irreversible, is held: it is reported
// pending_classification until a tool_classification change request naming exactly that version
// and class is approved by a change-approver, and the Tool Gateway reads it as high and
// irreversible until then. Each version carries its own immutable description. Each version also reports
// its output and egress attributes, set only by an approved tool_attributes change request and
// read as the worst case (WorstCaseAttributes) until then.
//
// Public tool identity is the dotted capability name (github.pr.merge style). There is
// deliberately no ToolID in internal/shared/types. Other planes (the Tool Gateway, UI,
// SDKs) consume this module through its public HTTP API and events only.
package tool

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// Pack gates every tool route; with it off every path is an indistinguishable 404.
const Pack kernel.PackID = "agp.tools"

const (
	RiskLow    = "low"
	RiskMedium = "medium"
	RiskHigh   = "high"

	Reversible   = "reversible"
	Compensable  = "compensable"
	Irreversible = "irreversible"

	maxNameBytes   = 128
	maxDescription = 1024
	maxSchemaBytes = 64 << 10
	maxArgsBytes   = 512 << 10
	maxSchemaDepth = 64
	maxDeclared    = 256
	schemaResource = "urn:pingalert:agentguard:agp:tool-args-schema"
	schemaDraftURL = "https://json-schema.org/draft/2020-12/schema"
)

var (
	ErrNotFound        = errors.New("not found")
	ErrConflict        = errors.New("conflict")
	ErrPrecondition    = errors.New("failed precondition")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrUnavailable     = errors.New("unavailable")
	ErrInvalid         = errors.New("invalid request")

	// ErrUnknownEnvironment is INVALID_ARGUMENT for an environment outside the canonical set.
	ErrUnknownEnvironment = fmt.Errorf("unknown environment: %w", ErrInvalid)
	// ErrInvalidSchema is INVALID_ARGUMENT for a json_schema that cannot be compiled safely.
	ErrInvalidSchema = fmt.Errorf("invalid json schema: %w", ErrInvalid)
	// ErrInvalidArgs is INVALID_ARGUMENT for tool-call arguments that fail the version schema.
	ErrInvalidArgs = fmt.Errorf("invalid arguments: %w", ErrInvalid)
)

var (
	// capabilityName is the public tool identity: at least two dotted lowercase segments.
	capabilityName = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`)
	// endpointRef is an opaque scheme:name reference resolved elsewhere; never a URL or path.
	endpointRef = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}:[a-z0-9][a-z0-9._-]{0,127}$`)

	// environments are the canonical behavioral topologies. Legacy "prod" and "airgap"
	// (a later P6 obligation) are not tool environments.
	environments  = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp"}
	baseRisks     = []string{RiskLow, RiskMedium, RiskHigh}
	reversibility = []string{Reversible, Compensable, Irreversible}
)

// Environments returns the closed, ordered environment vocabulary.
func Environments() []string { return append([]string(nil), environments...) }

// Tool is the mutable registry entry for one capability name.
type Tool struct {
	TenantID     string  `json:"tenant_id"`
	Name         string  `json:"name"`
	Description  string  `json:"description"`
	MCPServerRef *string `json:"mcp_server_ref"`
	// Version is the optimistic-concurrency token sent back as If-Match.
	Version   int        `json:"version"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	id        string     // row key; envelope/event resource id only
	deletedAt *time.Time // soft delete; never serialized
}

// ToolVersion is immutable capability metadata once created. Classification is legacy, declared,
// pending_classification (the gateway reads it as high and irreversible) or approved.
type ToolVersion struct {
	TenantID                      string          `json:"tenant_id"`
	Name                          string          `json:"name"`
	Ordinal                       int             `json:"ordinal"`
	Description                   *string         `json:"description"`
	JSONSchema                    json.RawMessage `json:"json_schema"`
	BaseRisk                      string          `json:"base_risk"`
	Reversibility                 string          `json:"reversibility"`
	Environments                  []string        `json:"environments"`
	Classification                string          `json:"classification"`
	ClassifiedBy                  *string         `json:"classified_by"`
	ApprovedBy                    *string         `json:"approved_by"`
	ClassificationChangeRequestID *string         `json:"classification_change_request_id"`
	// OutputAttributes are the version's effective output and egress attributes.
	OutputAttributes OutputAttributes `json:"output_attributes"`
	// MCPDefinition is the upstream MCP tool definition the version pins; nil for every other version.
	MCPDefinition *MCPDefinition `json:"mcp_definition"`
	CreatedAt     time.Time      `json:"created_at"`
	id            string
}

// MCPDefinition is the definition of the tool an upstream MCP server lists, pinned to one version (
// governance 0047): the server, the tool's name there, the canonical definition and its digest
// (internal/shared/mcpdef). The Tool Gateway calls the version on that server only while the server lists exactly
// this definition; once it finds another, the version is quarantined for good and a new version re-pins it.
type MCPDefinition struct {
	Server     string          `json:"server"`
	Name       string          `json:"name"`
	Definition json.RawMessage `json:"definition"`
	Digest     string          `json:"digest"`
	// Quarantine is nil until the gateway finds the upstream's definition changed.
	Quarantine *MCPQuarantine `json:"quarantine"`
	// Injection is the definition's prompt-injection score.
	Injection MCPInjection `json:"injection"`
}

// MCPInjection is a pinned definition's prompt-injection score: the injection detector's score (0..100)
// and signals over every string of the definition (mcpdef.ScoreInjection) and, when a model classifier was composed
// at pin time, the model's answer. Flagged when the detector flags the definition or the model scored it
// mcpdef.InjectionThreshold or more. A flagged definition is pinned held like every other; the change-approver who
// approves the version's tool_classification change request accepts it. ScoredAt is when the version was pinned and
// scored; nil for a pin made before governance 0049, whose stored definition is scored on every read (no model).
type MCPInjection struct {
	Score    int            `json:"score"`
	Signals  []string       `json:"signals"`
	Flagged  bool           `json:"flagged"`
	ScoredAt *time.Time     `json:"scored_at"`
	Model    *MCPModelScore `json:"model"`
}

// MCPModelScore is the model classifier's answer at pin time: Status is ModelScored (Classifier
// and Score set), ModelUnusable, ModelUnavailable or ModelNotEntitled. It never refuses the pin: the version is held
// for a change-approver either way, who reads it here.
type MCPModelScore struct {
	Status     string  `json:"status"`
	Classifier *string `json:"classifier"`
	Score      *int    `json:"score"`
}

// Model classifier states (governance 0049 tool_version_mcp_scores.model_status).
const (
	ModelScored      = "scored"       // the model scored the definition
	ModelUnusable    = "unusable"     // the model answered, but not with a usable score
	ModelUnavailable = "unavailable"  // the classifier failed or did not answer in DefinitionClassifyTimeout
	ModelNotEntitled = "not_entitled" // the tenant's exec.modelgw pack is off: nothing was asked
)

// ModelScore is a model classifier's score of a definition's text: Classifier names it (modelgw:<model>@<prompt
// version>, at most 128 bytes), Score is 0..100.
type ModelScore struct {
	Classifier string
	Score      int
}

// The DefinitionClassifier's refusals that are not failures.
var (
	ErrClassifierNotEntitled = errors.New("tool: definition classifier not entitled")
	ErrClassifierUnusable    = errors.New("tool: definition classifier answer unusable")
)

// DefinitionClassifyTimeout bounds one model classification at pin time.
const DefinitionClassifyTimeout = 10 * time.Second

// MCPQuarantine is when the gateway found a pinned definition changed, and the digest it found (nil when the
// upstream no longer listed the tool, or listed it twice or unreadably).
type MCPQuarantine struct {
	ObservedDigest *string   `json:"observed_digest"`
	QuarantinedAt  time.Time `json:"quarantined_at"`
}

// Classification as stored in tool_versions.classification (governance 0034).
const (
	ClassLegacy   = "legacy"   // recorded before governance 0034: keeps its stored class
	ClassDeclared = "declared" // does not lower the previous class: the maker's class stands
	ClassHeld     = "held"     // lowers it: pending until a tool_classification change request is approved
)

// Classification as the API reports it.
const (
	StateLegacy   = "legacy"
	StateDeclared = "declared"
	StatePending  = "pending_classification"
	StateApproved = "approved"
)

// Output attribute states: unset until a tool_attributes change request is approved and executed.
const (
	AttributesUnset    = "unset"
	AttributesApproved = "approved"
)

// MaxOutputSchemaBytes bounds an output_schema in its compact JSON form: it travels in a
// tool_attributes change request, whose stored payload is at most 16 KiB (governance 0016).
const MaxOutputSchemaBytes = 8 << 10

// outputClassifications are the levels a tool's output may carry, lowest first: the taint levels of
// internal/shared/taint (TestOutputClassificationsAreTaintLevels).
var outputClassifications = []string{"public", "internal", "confidential", "secret"}

// OutputClassifications returns the output classification vocabulary, lowest first.
func OutputClassifications() []string { return append([]string(nil), outputClassifications...) }

// OutputAttributes are one tool version's output and egress attributes, set only by an approved
// tool_attributes change request (governance 0043). OutputSchema is null when none was approved.
type OutputAttributes struct {
	State                   string          `json:"state"`
	OutputClassification    string          `json:"output_classification"`
	ReadsPrivateData        bool            `json:"reads_private_data"`
	IngestsUntrustedContent bool            `json:"ingests_untrusted_content"`
	ExternalEgress          bool            `json:"external_egress"`
	OutputSchema            json.RawMessage `json:"output_schema"`
	Revision                int             `json:"revision"`
	ChangeRequestID         *string         `json:"change_request_id"`
	ApprovedBy              *string         `json:"approved_by"`
	ApprovedAt              *time.Time      `json:"approved_at"`
}

// WorstCaseAttributes is what a version without approved attributes reads as (fail closed): its
// output is secret, it reads private data, ingests untrusted content and reaches an external destination.
func WorstCaseAttributes() OutputAttributes {
	return OutputAttributes{State: AttributesUnset, OutputClassification: "secret", ReadsPrivateData: true,
		IngestsUntrustedContent: true, ExternalEgress: true}
}

// ReasonClassificationPending is the fixed ErrorV1 detail of PendingError.
const ReasonClassificationPending = "classification_pending"

// PendingError is 412 classification_pending: a version that needs a classification review while another
// version of the tool has a pending tool_classification change request (one review per tool at a time).
type PendingError struct{ ChangeRequestID string }

func (e *PendingError) Error() string        { return "tool: " + ReasonClassificationPending }
func (e *PendingError) Is(target error) bool { return target == ErrPrecondition }

// Class is one version's base risk and reversibility.
type Class struct{ BaseRisk, Reversibility string }

// Previous is the latest earlier version of a tool: its stored class, and whether it is held without an
// approval (it then counts as high and irreversible).
type Previous struct {
	Class
	Pending bool
}

var (
	riskRank          = map[string]int{RiskLow: 1, RiskMedium: 2, RiskHigh: 3}
	reversibilityRank = map[string]int{Reversible: 1, Compensable: 2, Irreversible: 3}
)

// HoldRequired reports whether next lowers base_risk or reversibility against the floor: the previous
// version's class, or high and irreversible for a first version or a previous one still pending
// (governance 0034's insert guard applies the same rule). An unknown value is held.
func HoldRequired(previous *Previous, next Class) bool {
	floor := Class{BaseRisk: RiskHigh, Reversibility: Irreversible}
	if previous != nil && !previous.Pending {
		floor = previous.Class
	}
	return riskRank[next.BaseRisk] < riskRank[floor.BaseRisk] || reversibilityRank[next.Reversibility] < reversibilityRank[floor.Reversibility]
}

// MCPServer is an upstream MCP server of the tenant. The registry never dials it: the Tool Gateway resolves
// its URL and access token through its own SecretProvider (toolgw/mcp/<tenant>/<name>/url and access-token) and
// calls it only for a tool version that pins a definition on it (VersionInput.MCPDefinition).
type MCPServer struct {
	TenantID      string    `json:"tenant_id"`
	Name          string    `json:"name"`
	EndpointRef   string    `json:"endpoint_ref"`
	DeclaredTools []string  `json:"declared_tools"`
	CreatedAt     time.Time `json:"created_at"`
	id            string
}

func oneOf(value string, allowed []string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

// ValidName reports whether name is a dotted capability name (github.pr.merge style).
func ValidName(name string) bool {
	return len(name) <= maxNameBytes && capabilityName.MatchString(name)
}

// ValidateEnvironments accepts a non-empty, duplicate-free subset of Environments().
// Unknown names are ErrUnknownEnvironment (400).
func ValidateEnvironments(envs []string) error {
	seen := map[string]bool{}
	for _, env := range envs {
		if !oneOf(env, environments) {
			return ErrUnknownEnvironment
		}
		if seen[env] {
			return ErrInvalid
		}
		seen[env] = true
	}
	if len(envs) == 0 {
		return ErrInvalid
	}
	return nil
}

// denyLoader refuses every external resource: schemas may only reference themselves, so
// compiling one never reads a file or dials a URL (no SSRF or local file disclosure).
type denyLoader struct{}

func (denyLoader) Load(string) (any, error) {
	return nil, errors.New("external schema references are not allowed")
}

func decodeJSON(raw []byte) (any, error) {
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

func depth(value any, level int) bool {
	if level > maxSchemaDepth {
		return false
	}
	switch typed := value.(type) {
	case map[string]any:
		for _, child := range typed {
			if !depth(child, level+1) {
				return false
			}
		}
	case []any:
		for _, child := range typed {
			if !depth(child, level+1) {
				return false
			}
		}
	}
	return true
}

func compileSchema(raw json.RawMessage) (*jsonschema.Schema, error) {
	if len(raw) == 0 || len(raw) > maxSchemaBytes {
		return nil, ErrInvalidSchema
	}
	doc, err := decodeJSON(raw)
	if err != nil {
		return nil, ErrInvalidSchema
	}
	object, ok := doc.(map[string]any)
	// Tool arguments are always a JSON object.
	if !ok || object["type"] != "object" || !depth(doc, 0) {
		return nil, ErrInvalidSchema
	}
	if meta, present := object["$schema"]; present && meta != schemaDraftURL && meta != schemaDraftURL+"#" {
		return nil, ErrInvalidSchema
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(denyLoader{})
	compiler.DefaultDraft(jsonschema.Draft2020)
	if err = compiler.AddResource(schemaResource, doc); err != nil {
		return nil, ErrInvalidSchema
	}
	schema, err := compiler.Compile(schemaResource)
	if err != nil {
		return nil, ErrInvalidSchema
	}
	return schema, nil
}

// ValidateSchema reports whether raw is a self-contained draft 2020-12 JSON schema for an
// argument object. Remote or file $ref/$schema, non-object roots and oversize or overly
// deep documents are ErrInvalidSchema (400).
func ValidateSchema(raw json.RawMessage) error {
	_, err := compileSchema(raw)
	return err
}

// ValidateArgs validates tool-call arguments against a version's JSON schema. It is the
// check a gateway must pass before any execute. Failures are ErrInvalidArgs (400) and never
// echo argument values; a schema that does not compile is ErrInvalidSchema.
func ValidateArgs(schema json.RawMessage, args json.RawMessage) error {
	compiled, err := compileSchema(schema)
	if err != nil {
		return err
	}
	if len(args) == 0 || len(args) > maxArgsBytes {
		return ErrInvalidArgs
	}
	value, err := decodeJSON(args)
	if err != nil {
		return ErrInvalidArgs
	}
	if _, ok := value.(map[string]any); !ok {
		return ErrInvalidArgs
	}
	if err = compiled.Validate(value); err != nil {
		return ErrInvalidArgs
	}
	return nil
}

// StatusOf maps a domain error to its HTTP status and ErrorV1 code.
func StatusOf(err error) (int, string) {
	switch {
	case errors.Is(err, ErrInvalid):
		return 400, "ERROR_CODE_V1_INVALID_ARGUMENT"
	case errors.Is(err, ErrUnauthenticated):
		return 401, "ERROR_CODE_V1_UNAUTHENTICATED"
	case errors.Is(err, ErrForbidden):
		return 403, "ERROR_CODE_V1_PERMISSION_DENIED"
	case errors.Is(err, ErrNotFound):
		return 404, "ERROR_CODE_V1_NOT_FOUND"
	case errors.Is(err, ErrConflict):
		return 409, "ERROR_CODE_V1_ALREADY_EXISTS"
	case errors.Is(err, ErrPrecondition):
		return 412, "ERROR_CODE_V1_FAILED_PRECONDITION"
	default:
		return 503, "ERROR_CODE_V1_UNAVAILABLE"
	}
}
