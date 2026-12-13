// Package mcpdef pins the definition of a tool an upstream MCP server lists.
//
// A pinned definition is the canonical JSON of six members of the upstream's tool object: name, title,
// description, inputSchema, outputSchema and annotations, each only when the upstream sends it. Every other
// member (_meta, icons, execution and any later addition) is ignored. Canonical JSON is the members decoded
// with exact numbers and encoded again with sorted object keys, no insignificant space and no HTML escaping, so
// the same definition always has the same bytes whatever the upstream's spacing, key order or string escapes.
// Its digest is "sha256:" and the lowercase hex SHA-256 of those bytes.
//
// The tool registry computes the digest when a version pins a definition (governance 0047) and the Tool
// Gateway computes it again from the upstream's live tools/list before every call; both use Parse, so the two
// agree byte for byte. A number is kept as the upstream wrote it (1.0 and 1 differ).
package mcpdef

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
)

// MaxDefinitionBytes bounds a canonical definition: two schemas of at most 64 KiB each, a description, a
// title and annotations.
const MaxDefinitionBytes = 192 << 10

// maxDepth bounds how deeply a definition nests.
const maxDepth = 64

// ErrInvalid is a tool object that cannot be pinned: not one JSON object, a name outside NameForm, a title or
// description that is not a string, an inputSchema missing or not an object, an outputSchema or annotations
// that is not an object, too deep, or a canonical form above MaxDefinitionBytes.
var ErrInvalid = errors.New("mcpdef: invalid tool definition")

// NameForm is an upstream tool name the gateway accepts: what an Mcp-Name header carries as it is.
var NameForm = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// Definition is a pinned definition: the upstream tool name, the canonical JSON of the pinned members, the
// input schema and the output schema (nil when the upstream sends none) as canonical JSON, the description
// (nil when absent) and the digest.
type Definition struct {
	Name         string
	Description  *string
	InputSchema  json.RawMessage
	OutputSchema json.RawMessage
	Canonical    json.RawMessage
	Digest       string
}

// Parse reads one tool object of an upstream's tools/list (or what a registry maker submits) and returns its
// pinned definition.
func Parse(raw []byte) (Definition, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var object map[string]any
	if err := dec.Decode(&object); err != nil || object == nil {
		return Definition{}, ErrInvalid
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Definition{}, ErrInvalid
	}
	pinned := map[string]any{}
	var def Definition
	name, ok := object["name"].(string)
	if !ok || !NameForm.MatchString(name) {
		return Definition{}, ErrInvalid
	}
	def.Name, pinned["name"] = name, name
	for _, member := range []string{"title", "description"} {
		value, present := object[member]
		if !present {
			continue
		}
		text, ok := value.(string)
		if !ok {
			return Definition{}, ErrInvalid
		}
		pinned[member] = text
		if member == "description" {
			def.Description = &text
		}
	}
	input, ok := object["inputSchema"].(map[string]any)
	if !ok {
		return Definition{}, ErrInvalid
	}
	pinned["inputSchema"] = input
	for _, member := range []string{"outputSchema", "annotations"} {
		value, present := object[member]
		if !present {
			continue
		}
		if _, ok := value.(map[string]any); !ok {
			return Definition{}, ErrInvalid
		}
		pinned[member] = value
	}
	if !shallow(pinned, 0) {
		return Definition{}, ErrInvalid
	}
	canonical, err := encode(pinned)
	if err != nil || len(canonical) > MaxDefinitionBytes {
		return Definition{}, ErrInvalid
	}
	if def.InputSchema, err = encode(input); err != nil {
		return Definition{}, ErrInvalid
	}
	if output, present := pinned["outputSchema"]; present {
		if def.OutputSchema, err = encode(output); err != nil {
			return Definition{}, ErrInvalid
		}
	}
	sum := sha256.Sum256(canonical)
	def.Canonical, def.Digest = canonical, "sha256:"+hex.EncodeToString(sum[:])
	return def, nil
}

// encode is canonical JSON: sorted keys (encoding/json sorts map keys), exact numbers, no HTML escaping and no
// trailing newline.
func encode(value any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, err
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

// shallow reports whether value nests at most maxDepth levels below level.
func shallow(value any, level int) bool {
	if level > maxDepth {
		return false
	}
	switch typed := value.(type) {
	case map[string]any:
		for _, child := range typed {
			if !shallow(child, level+1) {
				return false
			}
		}
	case []any:
		for _, child := range typed {
			if !shallow(child, level+1) {
				return false
			}
		}
	}
	return true
}
