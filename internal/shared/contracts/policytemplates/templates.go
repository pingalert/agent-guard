// Package policytemplates is the policy template catalogue (Policy Studio): the
// policy code the product ships, embedded in every binary that needs it. A tenant never writes
// policy code; it supplies an overlay (structured settings) that a template reads as data.
//
// The canonical files live under policies/templates/<id>/ so that `opa test ./policies` runs
// their Rego tests with the rest of the tree:
//
//	policy.rego          the policy module, in its own package
//	policy_test.rego     its Rego tests
//	overlay.schema.json  the JSON schema (draft 2020-12) of its overlay; the schema's root
//	                     "default" is the template's default overlay
//	template.json        id, title, description, version, entrypoint and list_keys
//
// go:embed cannot reach outside a package's directory, so files/<id>/ holds a byte-identical
// copy (the arrangement of the migrations: migrations/ and internal/shared/migrate/sql/).
//
// The shared policy library lives under policies/lib/<name>.rego, with its Rego tests
// beside it, and lib/<name>.rego here is its byte-identical copy. A template that uses a library
// names it in template.json ("libraries": ["history"]); the library's module is then one of the
// template's decision modules (Modules, TestModules), compiled with policy.rego wherever the
// template is evaluated, and its source is part of the template's digest (below).
// TestEmbeddedCopiesEqualTheCanonicalFiles fails on any difference and
// `go test ./internal/shared/contracts/policytemplates -run TestEmbeddedCopies -update-embedded`
// rewrites the copies.
//
// The package is under internal/shared/contracts, with internal/shared/contracts/policyversion,
// because the two are the contract between the control plane, which publishes a version, and
// the Tool Gateway, which will evaluate it, and because that tree is already a build input of
// every image that needs them (the local Dockerfiles copy an enumerated list of directories,
// pinned to each binary's import closure by scripts/test_local_compose.py).
//
// A template's digest is "sha256:" + hex(SHA-256(policy.rego)): it changes exactly when the
// code that decides changes, and not when a test, the schema or a description does. For a
// template that uses libraries the code that decides is policy.rego and those library modules,
// so the hashed bytes are policy.rego followed, for each library module in name order, by a NUL,
// the module name (lib/<name>.rego), a NUL and its source. A template without a library keeps
// the digest of policy.rego alone, so no published version changes. The
// package imports no evaluator: it validates overlays and hands out sources; evaluation is
// internal/shared/policy's sandbox.
package policytemplates

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed files lib
var embedded embed.FS

const (
	// DataKey is where an evaluator loads a tenant's overlay: the base document data.overlay.
	DataKey = "overlay"
	// ModuleName and TestModuleName name a template's two modules when they are compiled.
	ModuleName     = "policy.rego"
	TestModuleName = "policy_test.rego"
	// MaxOverlayBytes bounds an overlay, as received and in canonical form (64 KiB, the most
	// policyversion.CanonicalJSON takes).
	MaxOverlayBytes = policyversion.MaxCanonicalBytes
	// MaxViolations bounds the schema violations Validate reports.
	MaxViolations = 16

	schemaFile   = "overlay.schema.json"
	manifestFile = "template.json"
	// libraryDir holds the shared policy library's modules, lib/<name>.rego; a module is
	// compiled under that same name.
	libraryDir  = "lib"
	schemaDraft = "https://json-schema.org/draft/2020-12/schema"
)

var (
	// ErrUnknown: no template has that id.
	ErrUnknown = errors.New("templates: unknown template")
	// ErrOverlay: the overlay is not canonicalisable JSON, is too large, or violates the
	// template's schema or its list keys.
	ErrOverlay = errors.New("templates: invalid overlay")
	// ErrCatalogue: an embedded template is unusable (a build fault; the tests prevent it).
	ErrCatalogue = errors.New("templates: invalid embedded template")

	entrypointPattern = regexp.MustCompile(`^data(\.[a-z_][a-z0-9_]*){2,8}$`)
	propertyPattern   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	libraryPattern    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
)

// Template is one shipped policy template. Treat it as read-only.
type Template struct {
	ID          string
	Title       string
	Description string
	// Version is the template's own revision number, for people; Digest identifies the code.
	Version int
	// Entrypoint is the decision query, e.g. data.templates.tool_access.decision.
	Entrypoint string
	// ListKeys names, for an overlay property that is a list of objects, the fields that
	// identify an item. Two items of such a list may not share their key fields, and a diff
	// pairs items by them.
	ListKeys map[string][]string
	// Source and Tests are policy.rego and policy_test.rego.
	Source string
	Tests  string
	// Libraries are the shared library modules the template names in template.json, by module
	// name (lib/<name>.rego); empty for a template that uses none.
	Libraries map[string]string
	// Schema is overlay.schema.json as shipped; DefaultOverlay is its root "default" in
	// canonical form.
	Schema         json.RawMessage
	DefaultOverlay json.RawMessage
	// Digest is "sha256:" + hex(SHA-256(Source)).
	Digest string

	schema *jsonschema.Schema
}

// denyLoader refuses every external schema reference: compiling a schema reads no file and
// dials no URL.
type denyLoader struct{}

func (denyLoader) Load(string) (any, error) {
	return nil, errors.New("external schema references are not allowed")
}

var (
	loadOnce  sync.Once
	catalogue []Template
	loadErr   error
)

// All returns every template, sorted by id.
func All() ([]Template, error) {
	loadOnce.Do(func() { catalogue, loadErr = load(embedded, "files") })
	if loadErr != nil {
		return nil, loadErr
	}
	return slices.Clone(catalogue), nil
}

// Get returns one template; ErrUnknown when there is none with that id.
func Get(id string) (Template, error) {
	all, err := All()
	if err != nil {
		return Template{}, err
	}
	for _, t := range all {
		if t.ID == id {
			return t, nil
		}
	}
	return Template{}, ErrUnknown
}

func load(files fs.FS, root string) ([]Template, error) {
	entries, err := fs.ReadDir(files, root)
	if err != nil {
		return nil, ErrCatalogue
	}
	var out []Template
	for _, entry := range entries {
		if !entry.IsDir() {
			return nil, ErrCatalogue
		}
		t, err := loadOne(files, root+"/"+entry.Name(), entry.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil, ErrCatalogue
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

type manifest struct {
	ID          string              `json:"id"`
	Title       string              `json:"title"`
	Description string              `json:"description"`
	Version     int                 `json:"version"`
	Entrypoint  string              `json:"entrypoint"`
	ListKeys    map[string][]string `json:"list_keys"`
	Libraries   []string            `json:"libraries"`
}

func loadOne(files fs.FS, dir, name string) (Template, error) {
	read := func(file string) ([]byte, error) {
		raw, err := fs.ReadFile(files, dir+"/"+file)
		if err != nil || len(raw) == 0 {
			return nil, ErrCatalogue
		}
		return raw, nil
	}
	rawManifest, err := read(manifestFile)
	if err != nil {
		return Template{}, err
	}
	var m manifest
	dec := json.NewDecoder(bytes.NewReader(rawManifest))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&m); err != nil {
		return Template{}, ErrCatalogue
	}
	if m.ID != name || !policyversion.ValidTemplateID(m.ID) || strings.TrimSpace(m.Title) == "" || strings.TrimSpace(m.Description) == "" ||
		m.Version < 1 || !entrypointPattern.MatchString(m.Entrypoint) {
		return Template{}, ErrCatalogue
	}
	for property, keys := range m.ListKeys {
		if !propertyPattern.MatchString(property) || len(keys) == 0 {
			return Template{}, ErrCatalogue
		}
		for _, key := range keys {
			if !propertyPattern.MatchString(key) {
				return Template{}, ErrCatalogue
			}
		}
	}
	source, err := read(ModuleName)
	if err != nil {
		return Template{}, err
	}
	libraries, digested, err := loadLibraries(files, m.Libraries, source)
	if err != nil {
		return Template{}, err
	}
	tests, err := read(TestModuleName)
	if err != nil {
		return Template{}, err
	}
	rawSchema, err := read(schemaFile)
	if err != nil {
		return Template{}, err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(rawSchema))
	if err != nil {
		return Template{}, ErrCatalogue
	}
	root, ok := doc.(map[string]any)
	if !ok || root["type"] != "object" || root["$schema"] != schemaDraft || root["additionalProperties"] != false {
		return Template{}, ErrCatalogue
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(denyLoader{})
	compiler.DefaultDraft(jsonschema.Draft2020)
	resource := "urn:ent-harness:policy-template:" + m.ID + ":overlay"
	if err = compiler.AddResource(resource, doc); err != nil {
		return Template{}, ErrCatalogue
	}
	compiled, err := compiler.Compile(resource)
	if err != nil {
		return Template{}, ErrCatalogue
	}
	t := Template{ID: m.ID, Title: m.Title, Description: m.Description, Version: m.Version, Entrypoint: m.Entrypoint, ListKeys: m.ListKeys,
		Source: string(source), Tests: string(tests), Libraries: libraries, Schema: rawSchema, Digest: policyversion.SourceDigest(digested), schema: compiled}
	rawDefault, err := json.Marshal(root["default"])
	if err != nil || root["default"] == nil {
		return Template{}, ErrCatalogue
	}
	canonical, violations, err := t.Validate(rawDefault)
	if err != nil || len(violations) != 0 {
		return Template{}, ErrCatalogue
	}
	t.DefaultOverlay = canonical
	return t, nil
}

// loadLibraries reads the library modules a manifest names and returns them by module name with
// the bytes the template's digest covers: source alone without a library, otherwise source and,
// for each module in name order, NUL, name, NUL, module source.
func loadLibraries(files fs.FS, names []string, source []byte) (map[string]string, []byte, error) {
	if len(names) == 0 {
		return nil, source, nil
	}
	modules := make(map[string]string, len(names))
	for _, name := range names {
		module := libraryDir + "/" + name + ".rego"
		if !libraryPattern.MatchString(name) || modules[module] != "" {
			return nil, nil, ErrCatalogue
		}
		raw, err := fs.ReadFile(files, module)
		if err != nil || len(raw) == 0 {
			return nil, nil, ErrCatalogue
		}
		modules[module] = string(raw)
	}
	digested := slices.Clone(source)
	for _, module := range slices.Sorted(maps.Keys(modules)) {
		digested = append(digested, 0)
		digested = append(digested, module...)
		digested = append(digested, 0)
		digested = append(digested, modules[module]...)
	}
	return modules, digested, nil
}

// Modules returns the modules a decision of the template compiles: policy.rego and the library
// modules it uses. The map is the caller's.
func (t Template) Modules() map[string]string {
	modules := map[string]string{ModuleName: t.Source}
	maps.Copy(modules, t.Libraries)
	return modules
}

// TestModules returns Modules with the template's tests, policy_test.rego.
func (t Template) TestModules() map[string]string {
	modules := t.Modules()
	modules[TestModuleName] = t.Tests
	return modules
}

// Validate checks an overlay against the template: it must be canonicalisable JSON
// (policyversion.CanonicalJSON: no duplicate key, integers only) of at most MaxOverlayBytes,
// satisfy the template's JSON schema, and hold no two items of a keyed list with the same key
// fields. It returns the canonical form, which is what is stored, digested and evaluated.
//
// On a schema or key violation the error is ErrOverlay and violations lists up to
// MaxViolations JSON pointers into the overlay ("/capabilities/0/max_risk"), sorted. A pointer
// is built from property names and indices only, never from a value.
func (t Template) Validate(overlay []byte) (canonical []byte, violations []string, err error) {
	if t.schema == nil {
		return nil, nil, ErrCatalogue
	}
	if len(overlay) == 0 || len(overlay) > MaxOverlayBytes {
		return nil, nil, ErrOverlay
	}
	canonical, err = policyversion.CanonicalJSON(overlay)
	if err != nil || len(canonical) > MaxOverlayBytes {
		return nil, nil, ErrOverlay
	}
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(canonical))
	if err != nil {
		return nil, nil, ErrOverlay
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, []string{"/"}, ErrOverlay
	}
	if verr := t.schema.Validate(value); verr != nil {
		found := map[string]bool{}
		var failure *jsonschema.ValidationError
		if errors.As(verr, &failure) {
			collect(failure, found)
		}
		if len(found) == 0 {
			found["/"] = true
		}
		return nil, bounded(found), ErrOverlay
	}
	found := map[string]bool{}
	for property, keys := range t.ListKeys {
		items, _ := object[property].([]any)
		seen := map[string]bool{}
		for i, item := range items {
			fields, _ := item.(map[string]any)
			var id strings.Builder
			for _, key := range keys {
				part, _ := json.Marshal(fields[key])
				id.Write(part)
				id.WriteByte(0)
			}
			if seen[id.String()] {
				found["/"+property+"/"+itoa(i)] = true
			}
			seen[id.String()] = true
		}
	}
	if len(found) != 0 {
		return nil, bounded(found), ErrOverlay
	}
	return canonical, nil, nil
}

// collect gathers the instance locations of the leaves of a validation error tree.
func collect(e *jsonschema.ValidationError, into map[string]bool) {
	if len(e.Causes) == 0 {
		into[pointer(e.InstanceLocation)] = true
		return
	}
	for _, cause := range e.Causes {
		collect(cause, into)
	}
}

func pointer(location []string) string {
	if len(location) == 0 {
		return "/"
	}
	var b strings.Builder
	for _, token := range location {
		b.WriteByte('/')
		b.WriteString(strings.ReplaceAll(strings.ReplaceAll(token, "~", "~0"), "/", "~1"))
	}
	// An overlay property name that is not a schema property can be any string: report its
	// parent instead of echoing it. Schema-defined names and indices match the pattern.
	for _, token := range location {
		if !propertyPattern.MatchString(token) && !isIndex(token) {
			return "/"
		}
	}
	return b.String()
}

func isIndex(token string) bool {
	if token == "" || len(token) > 6 {
		return false
	}
	for _, r := range token {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func itoa(i int) string {
	raw, _ := json.Marshal(i)
	return string(raw)
}

func bounded(found map[string]bool) []string {
	out := make([]string, 0, len(found))
	for p := range found {
		out = append(out, p)
	}
	slices.Sort(out)
	if len(out) > MaxViolations {
		out = out[:MaxViolations]
	}
	return out
}
