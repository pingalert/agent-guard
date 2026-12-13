// Package placement reads the P0 data-placement matrix (the DataPlacementMatrix document)
// against its JSON schema and decides whether an observed egress flow
// is declared by it. It is the Go reader used by the Sovereign/BYOC conformance suite
//; it never writes the matrix or the schema, and it fails closed on anything
// it cannot parse or classify.
package placement

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ErrInvalidMatrix wraps every parse, schema and semantic failure.
var ErrInvalidMatrix = errors.New("placement: invalid data-placement matrix")

// Topologies are the five topologies every data class must place.
var Topologies = []string{"pooled", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}

// allowedPlanes mirrors scripts/security/validate_data_placement.py ALLOWED_PLANES.
var allowedPlanes = map[string]string{
	"pooled":         "vendor-pooled",
	"dedicated":      "vendor-dedicated",
	"hybrid-control": "vendor-control-plane",
	"hybrid-dp":      "customer-data-plane",
	"airgap":         "customer-site",
}

// maxSupportHours mirrors MAX_SUPPORT_HOURS in the P0 validator.
const maxSupportHours = 8

var jsonFence = regexp.MustCompile("(?s)```json\n(.*?)\n```")

// Matrix is the typed view of the machine-readable matrix.
type Matrix struct {
	SchemaVersion string              `json:"schema_version"`
	TaskID        string              `json:"task_id"`
	MatrixVersion string              `json:"matrix_version"`
	Status        string              `json:"status"`
	Approvals     []Approval          `json:"approvals"`
	Topologies    map[string]Topology `json:"topologies"`
	Stores        []Store             `json:"stores"`
	DataClasses   []DataClass         `json:"data_classes"`
	Gaps          []Gap               `json:"gaps"`

	// HelmValuePaths is read from the strictly decoded tree (the schema leaves it open).
	HelmValuePaths map[string]HelmValuePath `json:"-"`
	digest         string
}

type Approval struct {
	Role     string `json:"role"`
	Owner    string `json:"owner"`
	Decision string `json:"decision"`
}

type Topology struct {
	Operator      string        `json:"operator"`
	HelmValues    string        `json:"helm_values"`
	HelmTopology  string        `json:"helm_topology"`
	NetworkEgress string        `json:"network_egress"`
	Destinations  []Destination `json:"destinations"`
}

type Destination struct {
	ID         string   `json:"id"`
	Boundary   string   `json:"boundary"`
	Hosts      []string `json:"hosts"`
	ValuePaths []string `json:"value_paths"`
}

type Store struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}

type DataClass struct {
	ID             string               `json:"id"`
	Category       string               `json:"category"`
	Classification string               `json:"classification"`
	Implementation string               `json:"implementation"`
	GapRefs        []string             `json:"gap_refs"`
	Placements     map[string]Placement `json:"placements"`
}

type Placement struct {
	Location struct {
		Plane  string   `json:"plane"`
		Stores []string `json:"stores"`
	} `json:"location"`
	Egress     []EgressEntry `json:"egress"`
	Encryption struct {
		InTransit string `json:"in_transit"`
		AtRest    string `json:"at_rest"`
	} `json:"encryption"`
	KeyOwner string `json:"key_owner"`
	Rotation struct {
		Mode string `json:"mode"`
	} `json:"rotation"`
	Revocation struct {
		Behavior           string `json:"behavior"`
		RevokedKeyFallback *bool  `json:"revoked_key_fallback"`
	} `json:"revocation"`
	Retention struct {
		Policy string `json:"policy"`
	} `json:"retention"`
	SupportAccess struct {
		Mode        string `json:"mode"`
		MaxDuration string `json:"max_duration"`
		Approval    string `json:"approval"`
		Audited     *bool  `json:"audited"`
	} `json:"support_access"`
	GapRefs []string `json:"gap_refs"`
}

type EgressEntry struct {
	Destination string   `json:"destination"`
	Fields      []string `json:"fields"`
}

type Gap struct {
	ID        string `json:"id"`
	OwnerTask string `json:"owner_task"`
}

type HelmValuePath struct {
	Kind        string
	Destination string
}

// ExtractJSON returns the body of the single ```json fence of the matrix document. Zero or
// more than one fence is an error: the machine-readable block is authoritative and must be
// unambiguous.
func ExtractJSON(markdown []byte) ([]byte, error) {
	fences := jsonFence.FindAllSubmatchIndex(markdown, -1)
	if len(fences) != 1 {
		return nil, fmt.Errorf("%w: expected exactly one json fence, found %d", ErrInvalidMatrix, len(fences))
	}
	return markdown[fences[0][2]:fences[0][3]], nil
}

// Parse reads the matrix Markdown, strictly decodes its JSON block (no duplicate keys, no
// trailing data), validates it against schemaJSON (exact-case, closed objects) and then
// applies the semantic rules the schema cannot express.
func Parse(markdown, schemaJSON []byte) (*Matrix, error) {
	body, err := ExtractJSON(markdown)
	if err != nil {
		return nil, err
	}
	tree, err := decodeStrict(body)
	if err != nil {
		return nil, fmt.Errorf("%w: matrix: %v", ErrInvalidMatrix, err)
	}
	schemaTree, err := decodeStrict(schemaJSON)
	if err != nil {
		return nil, fmt.Errorf("%w: schema: %v", ErrInvalidMatrix, err)
	}
	schema, ok := schemaTree.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: schema root is not an object", ErrInvalidMatrix)
	}
	v := &schemaValidator{root: schema}
	v.validate(schema, tree, "$")
	if len(v.errs) > 0 {
		return nil, fmt.Errorf("%w: schema: %s", ErrInvalidMatrix, strings.Join(v.errs, "; "))
	}
	// Every object decoded into a struct below is closed by the schema (additionalProperties
	// false with exact-case property names), so the case-insensitive struct decoder cannot be
	// fooled by a case variant: the schema pass above has already rejected it.
	var m Matrix
	if err = json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidMatrix, err)
	}
	m.HelmValuePaths, err = helmValuePaths(tree.(map[string]any)["helm_value_paths"])
	if err != nil {
		return nil, err
	}
	if errs := m.semanticErrors(); len(errs) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrInvalidMatrix, strings.Join(errs, "; "))
	}
	m.digest, err = canonicalDigest(tree)
	if err != nil {
		return nil, fmt.Errorf("%w: digest: %v", ErrInvalidMatrix, err)
	}
	return &m, nil
}

// Approved reports whether the matrix is approved by security, privacy and platform, and
// otherwise which roles are still pending. Conformance is only ever claimed against an
// approved matrix.
func (m *Matrix) Approved() (bool, []string) {
	var pending []string
	for _, role := range []string{"security", "privacy", "platform"} {
		ok := false
		for _, a := range m.Approvals {
			if a.Role == role && a.Decision == "approved" {
				ok = true
			}
		}
		if !ok {
			pending = append(pending, role)
		}
	}
	return m.Status == "approved" && len(pending) == 0, pending
}

// Digest is "sha256:" over the canonical JSON (sorted keys, no whitespace, ASCII-escaped)
// of the matrix: the same value validate_data_placement.py computes as the policy digest.
func (m *Matrix) Digest() string { return m.digest }

func (m *Matrix) class(id string) (DataClass, bool) {
	for _, c := range m.DataClasses {
		if c.ID == id {
			return c, true
		}
	}
	return DataClass{}, false
}

func (t Topology) destination(id string) (Destination, bool) {
	for _, d := range t.Destinations {
		if d.ID == id {
			return d, true
		}
	}
	return Destination{}, false
}

func (m *Matrix) semanticErrors() []string {
	var errs []string
	stores := map[string]bool{}
	for _, s := range m.Stores {
		stores[s.ID] = true
	}
	gaps := map[string]bool{}
	for _, g := range m.Gaps {
		gaps[g.ID] = true
	}
	if m.Status == "approved" {
		if ok, pending := m.Approved(); !ok {
			errs = append(errs, "status approved without approvals: "+strings.Join(pending, ","))
		}
	}
	for _, topo := range Topologies {
		t, ok := m.Topologies[topo]
		if !ok {
			errs = append(errs, "missing topology "+topo)
			continue
		}
		if t.Operator == "" || t.NetworkEgress == "" || t.Destinations == nil {
			errs = append(errs, "incomplete topology "+topo)
		}
		seen := map[string]bool{}
		for _, d := range t.Destinations {
			if seen[d.ID] {
				errs = append(errs, "duplicate destination "+topo+"/"+d.ID)
			}
			seen[d.ID] = true
			if t.NetworkEgress == "none" && d.Boundary != "in-plane" {
				errs = append(errs, "air-gap network egress "+topo+"/"+d.ID)
			}
		}
	}
	classSeen := map[string]bool{}
	for _, c := range m.DataClasses {
		if c.ID == "" || c.Placements == nil {
			errs = append(errs, "incomplete data class "+c.ID)
			continue
		}
		if classSeen[c.ID] {
			errs = append(errs, "duplicate data class "+c.ID)
		}
		classSeen[c.ID] = true
		for _, ref := range c.GapRefs {
			if !gaps[ref] {
				errs = append(errs, "unresolved gap "+c.ID+" "+ref)
			}
		}
		for _, topo := range Topologies {
			p, ok := c.Placements[topo]
			if !ok {
				errs = append(errs, "missing placement "+c.ID+"/"+topo)
				continue
			}
			errs = append(errs, placementErrors(c.ID+"/"+topo, topo, p, m.Topologies[topo], stores, gaps)...)
		}
	}
	return errs
}

func placementErrors(label, topo string, p Placement, t Topology, stores, gaps map[string]bool) []string {
	var errs []string
	present := p.Location.Plane != "not-present"
	if p.Location.Plane != allowedPlanes[topo] && present {
		errs = append(errs, "unknown location plane "+label+" "+p.Location.Plane)
	}
	for _, s := range p.Location.Stores {
		if !stores[s] {
			errs = append(errs, "unknown location store "+label+" "+s)
		}
	}
	if present && len(p.Location.Stores) == 0 {
		errs = append(errs, "location without store "+label)
	}
	if !present && (len(p.Location.Stores) > 0 || len(p.Egress) > 0) {
		errs = append(errs, "absent data with store or egress "+label)
	}
	if present && (p.KeyOwner == "" || p.KeyOwner == "not-applicable") {
		errs = append(errs, "missing key owner "+label)
	}
	if present && (p.Rotation.Mode == "not-applicable" || p.Revocation.Behavior == "not-applicable") {
		errs = append(errs, "missing rotation or revocation "+label)
	}
	if p.Revocation.RevokedKeyFallback == nil || *p.Revocation.RevokedKeyFallback {
		errs = append(errs, "revoked_key_fallback "+label)
	}
	if strings.TrimSpace(p.Retention.Policy) == "" {
		errs = append(errs, "missing retention "+label)
	}
	if p.Egress == nil {
		errs = append(errs, "missing egress list "+label)
	}
	for _, e := range p.Egress {
		d, ok := t.destination(e.Destination)
		if !ok {
			errs = append(errs, "undeclared egress "+label+" -> "+e.Destination)
			continue
		}
		if contains(e.Fields, "*") && (len(e.Fields) != 1 || d.Boundary != "in-plane") {
			errs = append(errs, "wildcard egress fields off-plane "+label+" -> "+d.ID)
		}
		if t.NetworkEgress == "none" && d.Boundary != "in-plane" {
			errs = append(errs, "air-gap network egress "+label+" -> "+d.ID)
		}
	}
	s := p.SupportAccess
	if s.Audited == nil || !*s.Audited {
		errs = append(errs, "support access not audited "+label)
	}
	switch s.Mode {
	case "customer-approved-time-bound":
		h, ok := strings.CutPrefix(s.MaxDuration, "PT")
		n, err := strconv.Atoi(strings.TrimSuffix(h, "H"))
		if !ok || !strings.HasSuffix(h, "H") || err != nil || n < 1 || n > maxSupportHours {
			errs = append(errs, "support access not time-bound "+label)
		}
		if strings.TrimSpace(s.Approval) == "" || s.Approval == "not-applicable" {
			errs = append(errs, "support access without approval "+label)
		}
		if t.Operator == "customer" {
			errs = append(errs, "vendor support access into customer plane "+label)
		}
	case "none", "customer-operated":
		if s.MaxDuration != "none" {
			errs = append(errs, "support access duration without time-bound mode "+label)
		}
	default:
		errs = append(errs, "missing support_access rule "+label)
	}
	for _, ref := range p.GapRefs {
		if !gaps[ref] {
			errs = append(errs, "unresolved gap "+label+" "+ref)
		}
	}
	return errs
}

func helmValuePaths(raw any) (map[string]HelmValuePath, error) {
	obj, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: helm_value_paths is not an object", ErrInvalidMatrix)
	}
	out := make(map[string]HelmValuePath, len(obj))
	for path, spec := range obj {
		fields, ok := spec.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: helm_value_paths.%s is not an object", ErrInvalidMatrix, path)
		}
		kind, _ := fields["kind"].(string)
		dest, _ := fields["destination"].(string)
		for key := range fields {
			switch key {
			case "kind", "destination", "when", "reason":
			default:
				return nil, fmt.Errorf("%w: helm_value_paths.%s: unknown key %q", ErrInvalidMatrix, path, key)
			}
		}
		switch {
		case kind == "egress" && dest != "":
		case (kind == "inbound" || kind == "image-pull") && dest == "":
		default:
			return nil, fmt.Errorf("%w: helm_value_paths.%s: unclassified", ErrInvalidMatrix, path)
		}
		out[path] = HelmValuePath{Kind: kind, Destination: dest}
	}
	return out, nil
}

// ---- strict JSON ------------------------------------------------------------------------

// decodeStrict decodes one JSON value into map[string]any / []any / string / json.Number /
// bool / nil, rejecting duplicate object keys and any trailing data.
func decodeStrict(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := decodeValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err = dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON value")
	}
	return v, nil
}

func decodeValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := map[string]any{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key := keyTok.(string)
				if _, dup := obj[key]; dup {
					return nil, fmt.Errorf("duplicate key %q", key)
				}
				if obj[key], err = decodeValue(dec); err != nil {
					return nil, err
				}
			}
			_, err = dec.Token()
			return obj, err
		case '[':
			arr := []any{}
			for dec.More() {
				item, err := decodeValue(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, item)
			}
			_, err = dec.Token()
			return arr, err
		}
		return nil, fmt.Errorf("unexpected delimiter %v", t)
	default:
		return t, nil
	}
}

// canonicalDigest reproduces Python's json.dumps(sort_keys=True, separators=(",", ":"))
// (ensure_ascii=True) and hashes it.
func canonicalDigest(v any) (string, error) {
	var b strings.Builder
	if err := writeCanonical(&b, v); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func writeCanonical(b *strings.Builder, v any) error {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(t))
	case json.Number:
		if _, err := strconv.ParseInt(string(t), 10, 64); err != nil {
			return fmt.Errorf("non-integer number %s has no canonical form here", t)
		}
		b.WriteString(string(t))
	case string:
		writeASCIIString(b, t)
	case []any:
		b.WriteByte('[')
		for i, item := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, item); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys) // byte order of UTF-8 is code-point order, as Python sorts str keys
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeASCIIString(b, k)
			b.WriteByte(':')
			if err := writeCanonical(b, t[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("unsupported JSON value %T", v)
	}
	return nil
}

func writeASCIIString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r >= 0x20 && r <= 0x7e:
			b.WriteRune(r)
		case r >= 0x10000:
			r1, r2 := surrogates(r)
			fmt.Fprintf(b, `\u%04x\u%04x`, r1, r2)
		default:
			fmt.Fprintf(b, `\u%04x`, r)
		}
	}
	b.WriteByte('"')
}

func surrogates(r rune) (rune, rune) {
	r -= 0x10000
	return 0xd800 + (r>>10)&0x3ff, 0xdc00 + r&0x3ff
}

// ---- JSON schema subset -----------------------------------------------------------------

// annotationKeywords carry no validation semantics.
var annotationKeywords = map[string]bool{"$schema": true, "$id": true, "title": true, "description": true, "$comment": true, "$defs": true}

// schemaValidator implements exactly the keywords the P0 schema uses; any other keyword is a
// validation error (fail closed), never ignored.
type schemaValidator struct {
	root map[string]any
	errs []string
}

func (v *schemaValidator) fail(path, format string, args ...any) {
	if len(v.errs) < 50 {
		v.errs = append(v.errs, path+": "+fmt.Sprintf(format, args...))
	}
}

func (v *schemaValidator) validate(schema map[string]any, value any, path string) {
	if ref, ok := schema["$ref"].(string); ok {
		name, found := strings.CutPrefix(ref, "#/$defs/")
		defs, _ := v.root["$defs"].(map[string]any)
		target, ok := defs[name].(map[string]any)
		if !found || !ok {
			v.fail(path, "unresolvable $ref %q", ref)
			return
		}
		v.validate(target, value, path)
		return
	}
	keys := make([]string, 0, len(schema))
	for k := range schema {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, kw := range keys {
		arg := schema[kw]
		switch kw {
		case "type":
			if !typeMatches(arg, value) {
				v.fail(path, "type %v expected", arg)
				return
			}
		case "required":
			obj, ok := value.(map[string]any)
			list, lok := arg.([]any)
			if !lok {
				v.fail(path, "malformed required")
				continue
			}
			for _, r := range list {
				name, _ := r.(string)
				if ok {
					if _, has := obj[name]; !has {
						v.fail(path, "missing required %s", name)
					}
				}
			}
		case "properties":
			props, ok := arg.(map[string]any)
			obj, isObj := value.(map[string]any)
			if !ok {
				v.fail(path, "malformed properties")
				continue
			}
			if isObj {
				for name, sub := range props {
					if child, has := obj[name]; has {
						subSchema, ok := sub.(map[string]any)
						if !ok {
							v.fail(path, "malformed property schema %s", name)
							continue
						}
						v.validate(subSchema, child, path+"."+name)
					}
				}
			}
		case "additionalProperties":
			obj, isObj := value.(map[string]any)
			if !isObj {
				continue
			}
			props, _ := schema["properties"].(map[string]any)
			for name, child := range obj {
				if _, declared := props[name]; declared {
					continue
				}
				switch ap := arg.(type) {
				case bool:
					if !ap {
						v.fail(path, "unknown key %q", name)
					}
				case map[string]any:
					v.validate(ap, child, path+"."+name)
				default:
					v.fail(path, "malformed additionalProperties")
				}
			}
		case "items":
			sub, ok := arg.(map[string]any)
			arr, isArr := value.([]any)
			if !ok {
				v.fail(path, "malformed items")
				continue
			}
			if isArr {
				for i, item := range arr {
					v.validate(sub, item, fmt.Sprintf("%s[%d]", path, i))
				}
			}
		case "minItems":
			if arr, ok := value.([]any); ok && len(arr) < intArg(arg) {
				v.fail(path, "fewer than %d items", intArg(arg))
			}
		case "minLength":
			if s, ok := value.(string); ok && utf8.RuneCountInString(s) < intArg(arg) {
				v.fail(path, "shorter than %d", intArg(arg))
			}
		case "pattern":
			p, _ := arg.(string)
			re, err := regexp.Compile(p)
			if err != nil {
				v.fail(path, "uncompilable pattern %q", p)
				continue
			}
			if s, ok := value.(string); ok && !re.MatchString(s) {
				v.fail(path, "value %q does not match %s", s, p)
			}
		case "enum":
			list, _ := arg.([]any)
			found := false
			for _, e := range list {
				if jsonEqual(e, value) {
					found = true
				}
			}
			if !found {
				v.fail(path, "value %v not in enum", value)
			}
		case "const":
			if !jsonEqual(arg, value) {
				v.fail(path, "value %v is not const %v", value, arg)
			}
		default:
			if !annotationKeywords[kw] {
				v.fail(path, "unsupported schema keyword %s", kw)
			}
		}
	}
}

func intArg(arg any) int {
	n, ok := arg.(json.Number)
	if !ok {
		return 1 << 30 // a malformed bound fails closed
	}
	i, err := n.Int64()
	if err != nil {
		return 1 << 30
	}
	return int(i)
}

func typeMatches(arg, value any) bool {
	switch t := arg.(type) {
	case string:
		return typeName(t, value)
	case []any:
		for _, item := range t {
			if s, ok := item.(string); ok && typeName(s, value) {
				return true
			}
		}
	}
	return false
}

func typeName(name string, value any) bool {
	switch name {
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "array":
		_, ok := value.([]any)
		return ok
	case "string":
		_, ok := value.(string)
		return ok
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "null":
		return value == nil
	case "integer":
		n, ok := value.(json.Number)
		if !ok {
			return false
		}
		_, err := n.Int64()
		return err == nil
	case "number":
		_, ok := value.(json.Number)
		return ok
	}
	return false
}

func jsonEqual(a, b any) bool {
	switch x := a.(type) {
	case json.Number:
		y, ok := b.(json.Number)
		return ok && x == y
	case string, bool, nil:
		return a == b
	}
	return false
}

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}
