package contracts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	// formatOCSF marks an entry whose schema is an OCSF record delivered without a CloudEvent envelope.
	formatOCSF   = "ocsf"
	catalogueDir = "../../../api/events"
	repoRootDir  = "../../.."
	schemaIDBase = "https://schemas.agentguard.pingalert.io/v1/events/"
)

type catalogueEntry struct {
	Type        string   `json:"type"`
	Version     int      `json:"version"`
	Format      string   `json:"format,omitempty"`
	Schema      string   `json:"schema"`
	Dataschema  string   `json:"dataschema"`
	Emitters    []string `json:"emitters"`
	Description string   `json:"description"`
}

type catalogueDoc struct {
	Version  int              `json:"version"`
	Envelope string           `json:"envelope"`
	Events   []catalogueEntry `json:"events"`
}

// notEmitted holds event-named constants that no code in this repository emits, each with the reason.
var notEmitted = map[string]string{
	"agent.version.qualified": "internal/shared/qualification: read by VerifyEvent, produced outside this repository",
	"agent.version.blocked":   "internal/shared/qualification: read by VerifyEvent, produced outside this repository",
	"run.started":             "internal/exec/runtime/spi.go: SSE stream EventType values, not CloudEvents",
	"run.resumed":             "internal/exec/runtime/spi.go: SSE stream EventType values, not CloudEvents",
	"run.succeeded":           "internal/exec/runtime/spi.go: SSE stream EventType values, not CloudEvents",
	"run.failed":              "internal/exec/runtime/spi.go: SSE stream EventType values, not CloudEvents",
	"run.cancelled":           "internal/exec/runtime/spi.go: SSE stream EventType values, not CloudEvents",
	"run.output":              "internal/exec/runtime/spi.go: SSE stream EventType values, not CloudEvents",
}

// composedTypes are emitted from a constant the scan cannot see by name, or built by concatenation. Each lists the
// literals that must stay in the emitter package.
var composedTypes = map[string]struct {
	dir   string
	parts []string
}{
	"agp.hybrid.work.expired": {"internal/modules/governance/hybrid", []string{"agp.hybrid.work.expired"}},
	"platform.usage.ingest":   {"internal/shared/metering", []string{"platform.usage.", "ingest"}},
	"platform.usage.eval":     {"internal/shared/metering", []string{"platform.usage.", "eval"}},
	"platform.usage.gateway":  {"internal/shared/metering", []string{"platform.usage.", "gateway"}},
}

type sourceScan struct {
	named    map[string]bool
	literals map[string]map[string]bool
	emitDirs map[string]bool
}

func scanSources(t *testing.T) sourceScan {
	t.Helper()
	scan := sourceScan{named: map[string]bool{}, literals: map[string]map[string]bool{}, emitDirs: map[string]bool{}}
	for _, top := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(repoRootDir, top), func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if parseErr != nil {
				return parseErr
			}
			rel, relErr := filepath.Rel(repoRootDir, filepath.Dir(path))
			if relErr != nil {
				return relErr
			}
			collectSource(&scan, filepath.ToSlash(rel), file)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return scan
}

func collectSource(scan *sourceScan, dir string, file *ast.File) {
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.BasicLit:
			if value, ok := stringLiteral(node); ok {
				if scan.literals[dir] == nil {
					scan.literals[dir] = map[string]bool{}
				}
				scan.literals[dir][value] = true
			}
		case *ast.CompositeLit:
			if buildsEvent(node) {
				scan.emitDirs[dir] = true
			}
		case *ast.ValueSpec:
			for i, name := range node.Names {
				if i < len(node.Values) && strings.Contains(strings.ToLower(name.Name), "event") {
					addNamedTypes(scan, node.Values[i])
				}
			}
		}
		return true
	})
}

func stringLiteral(lit *ast.BasicLit) (string, bool) {
	if lit.Kind != token.STRING {
		return "", false
	}
	value, err := strconv.Unquote(lit.Value)
	return value, err == nil
}

func addNamedTypes(scan *sourceScan, value ast.Expr) {
	switch v := value.(type) {
	case *ast.BasicLit:
		if s, ok := stringLiteral(v); ok && eventType.MatchString(s) {
			scan.named[s] = true
		}
	case *ast.CompositeLit:
		for _, el := range v.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				if lit, ok := kv.Value.(*ast.BasicLit); ok {
					if s, ok := stringLiteral(lit); ok && eventType.MatchString(s) {
						scan.named[s] = true
					}
				}
			}
		}
	}
}

// buildsEvent reports a PlatformCloudEventV1 literal that sets Type: the emission sites, not unmarshal targets.
func buildsEvent(lit *ast.CompositeLit) bool {
	sel, ok := lit.Type.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "PlatformCloudEventV1" {
		return false
	}
	for _, el := range lit.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "Type" {
				return true
			}
		}
	}
	return false
}

func emittedTypes(scan sourceScan) map[string]bool {
	out := map[string]bool{}
	for typ := range scan.named {
		if _, skip := notEmitted[typ]; !skip {
			out[typ] = true
		}
	}
	for typ := range composedTypes {
		out[typ] = true
	}
	return out
}

func holdsAll(have map[string]bool, parts []string) bool {
	for _, part := range parts {
		if !have[part] {
			return false
		}
	}
	return true
}

func holdsType(e catalogueEntry, literals map[string]map[string]bool) bool {
	parts := []string{e.Type}
	if composed, ok := composedTypes[e.Type]; ok {
		parts = composed.parts
	}
	for _, dir := range e.Emitters {
		if holdsAll(literals[dir], parts) {
			return true
		}
	}
	return false
}

func holdsDataschema(e catalogueEntry, literals map[string]map[string]bool) bool {
	for _, dir := range e.Emitters {
		if literals[dir][e.Dataschema] {
			return true
		}
	}
	return false
}

// driftFindings compares what the code emits with what the catalogue lists.
func driftFindings(emitted map[string]bool, entries []catalogueEntry, emitDirs map[string]bool, literals map[string]map[string]bool) []string {
	var out []string
	listed := map[string]bool{}
	listedDirs := map[string]bool{}
	for _, e := range entries {
		listed[e.Type] = true
		for _, dir := range e.Emitters {
			listedDirs[dir] = true
		}
		switch {
		case !emitted[e.Type]:
			out = append(out, fmt.Sprintf("catalogue type %q is emitted by no code", e.Type))
		case !holdsType(e, literals):
			out = append(out, fmt.Sprintf("catalogue type %q is not found in its emitters %v", e.Type, e.Emitters))
		}
		if !holdsDataschema(e, literals) {
			out = append(out, fmt.Sprintf("catalogue type %q: dataschema %q is not used by its emitters %v", e.Type, e.Dataschema, e.Emitters))
		}
	}
	for typ := range emitted {
		if !listed[typ] {
			out = append(out, fmt.Sprintf("emitted type %q has no catalogue entry and no schema", typ))
		}
	}
	for dir := range emitDirs {
		if !listedDirs[dir] {
			out = append(out, fmt.Sprintf("package %s builds CloudEvents but no catalogue entry names it as an emitter", dir))
		}
	}
	sort.Strings(out)
	return out
}

// entryFindings checks the shape of the entry list and that every schema file on disk belongs to an entry.
func entryFindings(entries []catalogueEntry, onDisk []string) []string {
	var out []string
	listed := map[string]bool{}
	for i, e := range entries {
		switch {
		case !eventType.MatchString(e.Type):
			out = append(out, fmt.Sprintf("type %q does not match the CloudEvent type grammar (lowercase, dots, hyphens)", e.Type))
		case i > 0 && entries[i-1].Type >= e.Type:
			out = append(out, fmt.Sprintf("type %q is out of order or repeated: keep entries sorted and unique", e.Type))
		}
		if e.Format != "" && e.Format != formatOCSF {
			out = append(out, fmt.Sprintf("type %q: format %q, want none (a CloudEvent) or %q", e.Type, e.Format, formatOCSF))
		}
		if e.Version != 1 {
			out = append(out, fmt.Sprintf("type %q: version %d, want 1 (a new version needs a ruling)", e.Type, e.Version))
		}
		if e.Schema != "schemas/"+e.Type+".schema.json" {
			out = append(out, fmt.Sprintf("type %q: schema path %q is not schemas/<type>.schema.json", e.Type, e.Schema))
		}
		if strings.TrimSpace(e.Description) == "" || len(e.Emitters) == 0 {
			out = append(out, fmt.Sprintf("type %q needs a description and at least one emitter", e.Type))
		}
		listed[e.Schema] = true
	}
	for _, rel := range onDisk {
		if !listed[rel] {
			out = append(out, fmt.Sprintf("schema file %s belongs to no catalogue entry", rel))
		}
	}
	sort.Strings(out)
	return out
}

func loadCatalogue(t *testing.T) catalogueDoc {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(catalogueDir, "catalogue.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc catalogueDoc
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("catalogue.json: %v", err)
	}
	return doc
}

func schemaFilesOnDisk(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(catalogueDir, "schemas", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range paths {
		rel, relErr := filepath.Rel(catalogueDir, p)
		if relErr != nil {
			t.Fatal(relErr)
		}
		out = append(out, filepath.ToSlash(rel))
	}
	return out
}

func TestEventCatalogueMatchesEmittedTypes(t *testing.T) {
	cat := loadCatalogue(t)
	scan := scanSources(t)
	if len(scan.named) < 50 {
		t.Fatalf("the source scan found %d event type constants; the scan is broken", len(scan.named))
	}
	for _, finding := range driftFindings(emittedTypes(scan), cat.Events, scan.emitDirs, scan.literals) {
		t.Error(finding)
	}
}

func TestCatalogueDriftFindings(t *testing.T) {
	entry := catalogueEntry{Type: "platform.a.b", Dataschema: "https://x.example/v1/a.json", Emitters: []string{"pkg/a"}}
	literals := map[string]map[string]bool{"pkg/a": {"platform.a.b": true, "https://x.example/v1/a.json": true}}
	usage := catalogueEntry{Type: "platform.usage.ingest", Dataschema: "https://x.example/v1/u.json", Emitters: []string{"internal/shared/metering"}}
	usageLits := map[string]map[string]bool{"internal/shared/metering": {"platform.usage.": true, "ingest": true, "https://x.example/v1/u.json": true}}
	cases := []struct {
		name     string
		emitted  []string
		entries  []catalogueEntry
		dirs     []string
		literals map[string]map[string]bool
		want     string
	}{
		{"in step", []string{"platform.a.b"}, []catalogueEntry{entry}, []string{"pkg/a"}, literals, ""},
		{"emitted type without an entry", []string{"platform.a.b", "platform.a.c"}, []catalogueEntry{entry}, []string{"pkg/a"}, literals, "has no catalogue entry"},
		{"entry for a type no code emits", nil, []catalogueEntry{entry}, []string{"pkg/a"}, literals, "is emitted by no code"},
		{"entry whose literal left its emitter", []string{"platform.a.b"}, []catalogueEntry{entry}, []string{"pkg/a"}, map[string]map[string]bool{"pkg/a": {"https://x.example/v1/a.json": true}}, "is not found in its emitters"},
		{"dataschema not used", []string{"platform.a.b"}, []catalogueEntry{{Type: "platform.a.b", Dataschema: "https://x.example/v1/other.json", Emitters: []string{"pkg/a"}}}, []string{"pkg/a"}, literals, "dataschema"},
		{"emitter package not listed", []string{"platform.a.b"}, []catalogueEntry{entry}, []string{"pkg/a", "pkg/new"}, literals, "builds CloudEvents"},
		{"composed type present", []string{"platform.usage.ingest"}, []catalogueEntry{usage}, []string{"internal/shared/metering"}, usageLits, ""},
		{"composed type part gone", []string{"platform.usage.ingest"}, []catalogueEntry{usage}, []string{"internal/shared/metering"}, map[string]map[string]bool{"internal/shared/metering": {"platform.usage.": true, "https://x.example/v1/u.json": true}}, "is not found in its emitters"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			emitted := map[string]bool{}
			for _, typ := range tc.emitted {
				emitted[typ] = true
			}
			dirs := map[string]bool{}
			for _, dir := range tc.dirs {
				dirs[dir] = true
			}
			got := driftFindings(emitted, tc.entries, dirs, tc.literals)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("findings %v, want none", got)
				}
				return
			}
			if len(got) != 1 || !strings.Contains(got[0], tc.want) {
				t.Fatalf("findings %v, want exactly one containing %q", got, tc.want)
			}
		})
	}
}

func TestCatalogueEntryFindings(t *testing.T) {
	good := func(typ string) catalogueEntry {
		return catalogueEntry{Type: typ, Version: 1, Schema: "schemas/" + typ + ".schema.json", Dataschema: "https://x.example/v1/a.json", Emitters: []string{"pkg/a"}, Description: "d"}
	}
	withVersion := good("platform.a.b")
	withVersion.Version = 2
	withPath := good("platform.a.b")
	withPath.Schema = "schemas/other.schema.json"
	noDescription := good("platform.a.b")
	noDescription.Description = " "
	withFormat := good("platform.a.b")
	withFormat.Format = "avro"
	cases := []struct {
		name    string
		entries []catalogueEntry
		onDisk  []string
		want    string
	}{
		{"sound", []catalogueEntry{good("platform.a.b"), good("platform.a.c")}, []string{"schemas/platform.a.b.schema.json", "schemas/platform.a.c.schema.json"}, ""},
		{"underscore in a type", []catalogueEntry{good("platform.a_b.c")}, nil, "grammar"},
		{"unsorted", []catalogueEntry{good("platform.a.c"), good("platform.a.b")}, nil, "out of order"},
		{"repeated", []catalogueEntry{good("platform.a.b"), good("platform.a.b")}, nil, "out of order or repeated"},
		{"version two", []catalogueEntry{withVersion}, nil, "version 2"},
		{"wrong schema path", []catalogueEntry{withPath}, nil, "schema path"},
		{"no description", []catalogueEntry{noDescription}, nil, "needs a description"},
		{"unknown format", []catalogueEntry{withFormat}, nil, "format \"avro\""},
		{"stale schema file", []catalogueEntry{good("platform.a.b")}, []string{"schemas/platform.a.b.schema.json", "schemas/platform.gone.x.schema.json"}, "belongs to no catalogue entry"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := entryFindings(tc.entries, tc.onDisk)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("findings %v, want none", got)
				}
				return
			}
			if len(got) == 0 || !strings.Contains(strings.Join(got, "\n"), tc.want) {
				t.Fatalf("findings %v, want one containing %q", got, tc.want)
			}
		})
	}
}

func TestCollectSource(t *testing.T) {
	parse := func(src string) sourceScan {
		file, err := parser.ParseFile(token.NewFileSet(), "p.go", src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		scan := sourceScan{named: map[string]bool{}, literals: map[string]map[string]bool{}, emitDirs: map[string]bool{}}
		collectSource(&scan, "pkg/p", file)
		return scan
	}
	scan := parse(`package p
import platformv1 "x/gen/platform/v1"
const eventMade = "platform.a.made"
const other = "platform.a.other"
const eventSource = "urn:x:y"
var endEvents = map[string]string{"a": "agp.a.ended"}
func f() any {
	_ = platformv1.PlatformCloudEventV1{}
	return &platformv1.PlatformCloudEventV1{Type: eventMade}
}
`)
	for _, typ := range []string{"platform.a.made", "agp.a.ended"} {
		if !scan.named[typ] {
			t.Errorf("event type %q not found by name", typ)
		}
	}
	if scan.named["platform.a.other"] || scan.named["urn:x:y"] || len(scan.named) != 2 {
		t.Errorf("named = %v, want only the two event-named types", scan.named)
	}
	if !scan.literals["pkg/p"]["platform.a.other"] || !scan.emitDirs["pkg/p"] {
		t.Errorf("literals %v, emitDirs %v: want the literal kept and the emitting package found", scan.literals, scan.emitDirs)
	}
	empty := parse(`package p
import platformv1 "x/gen/platform/v1"
func f() any {
	return &platformv1.PlatformCloudEventV1{}
}
`)
	if len(empty.emitDirs) != 0 {
		t.Errorf("a literal that sets no Type is an emission site: %v", empty.emitDirs)
	}
	other := parse(`package p
import platformv1 "x/gen/platform/v1"
func f() any {
	return &platformv1.PlatformCloudEventV1{Subject: "s"}
}
`)
	if len(other.emitDirs) != 0 {
		t.Errorf("a literal that sets only another key is an emission site: %v", other.emitDirs)
	}
}

type refuseLoader struct{}

func (refuseLoader) Load(url string) (any, error) {
	return nil, fmt.Errorf("remote schema %s is not loaded: every schema is added by its $id", url)
}

func readSchemaJSON(t *testing.T, name string) any {
	t.Helper()
	f, err := os.Open(filepath.Join(catalogueDir, name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	doc, err := jsonschema.UnmarshalJSON(f)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return doc
}

func schemaID(doc any) string {
	m, _ := doc.(map[string]any)
	id, _ := m["$id"].(string)
	return id
}

func TestEventCatalogueSchemas(t *testing.T) {
	cat := loadCatalogue(t)
	if cat.Version != 1 || cat.Envelope != "envelope.schema.json" {
		t.Fatalf("catalogue version %d envelope %q, want version 1 and envelope.schema.json", cat.Version, cat.Envelope)
	}
	for _, finding := range entryFindings(cat.Events, schemaFilesOnDisk(t)) {
		t.Error(finding)
	}
	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft2020)
	compiler.UseLoader(refuseLoader{})
	add := func(name, id string) any {
		doc := readSchemaJSON(t, name)
		if got := schemaID(doc); got != id {
			t.Fatalf("%s: $id is %q, want %q", name, got, id)
		}
		if err := compiler.AddResource(id, doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return doc
	}
	add(cat.Envelope, schemaIDBase+"envelope.json")
	docs := map[string]any{}
	for _, e := range cat.Events {
		docs[e.Type] = add(e.Schema, schemaIDBase+e.Type+".json")
	}
	ocsfNegatives := map[string]func(map[string]any){
		"another class":     func(m map[string]any) { m["class_uid"] = 1001 },
		"no metadata":       func(m map[string]any) { delete(m, "metadata") },
		"no chain position": func(m map[string]any) { delete(m, "unmapped") },
	}
	negatives := map[string]func(map[string]any){
		"another type":      func(m map[string]any) { m["type"] = "platform.other.created" },
		"no data":           func(m map[string]any) { delete(m, "data") },
		"tenant not a uuid": func(m map[string]any) { m["tenantid"] = "tenant-1" },
		"extra attribute":   func(m map[string]any) { m["extra"] = "x" },
	}
	for _, e := range cat.Events {
		sch, err := compiler.Compile(schemaIDBase + e.Type + ".json")
		if err != nil {
			t.Errorf("%s: %v", e.Type, err)
			continue
		}
		doc, _ := docs[e.Type].(map[string]any)
		examples, _ := doc["examples"].([]any)
		if len(examples) == 0 {
			t.Errorf("%s: the schema has no example", e.Type)
			continue
		}
		for n, raw := range examples {
			label := fmt.Sprintf("%s example %d", e.Type, n)
			ex, ok := raw.(map[string]any)
			if !ok {
				t.Errorf("%s: not an object", label)
				continue
			}
			if err := sch.Validate(ex); err != nil {
				t.Errorf("%s: the schema refuses its own example: %v", label, err)
			}
			if e.Format == formatOCSF {
				for name, mutate := range ocsfNegatives {
					bad := maps.Clone(ex)
					mutate(bad)
					if sch.Validate(bad) == nil {
						t.Errorf("%s: the schema accepts a record with %s", label, name)
					}
				}
				continue // an OCSF record has no CloudEvent envelope or dataschema attribute
			}
			encoded, err := json.Marshal(ex)
			if err != nil {
				t.Errorf("%s: %v", label, err)
				continue
			}
			if _, err := ParseCloudEventJSON(encoded); err != nil {
				t.Errorf("%s: the Go contract refuses it: %v", label, err)
			}
			if ex["dataschema"] != e.Dataschema {
				t.Errorf("%s: dataschema %v, catalogue says %q", label, ex["dataschema"], e.Dataschema)
			}
			for name, mutate := range negatives {
				bad := maps.Clone(ex)
				mutate(bad)
				if sch.Validate(bad) == nil {
					t.Errorf("%s: the schema accepts an event with %s", label, name)
				}
			}
		}
	}
}
