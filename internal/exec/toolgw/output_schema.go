package toolgw

import (
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// an upstream MCP tool's structured result is checked against the outputSchema its version pins. The
// executor checks it (webhook/mcp_executor.go) with ValidateOutput when the operator turns the check on
// (webhook Config.CheckOutputSchema, off by default: the validator has no work budget of its own), against the outputSchema of the live definition
// whose digest it has just compared with the pinned one, so the schema is the pinned one byte for byte. A result that
// does not conform is never returned: the call fails with ErrOutputSchemaMismatch, the gateway writes a failed
// decision row with ReasonOutputSchemaMismatch and answers 503 as for any executor failure (the tool ran, so the
// caller must not take the refusal for "nothing happened").

// ReasonOutputSchemaMismatch is the failed decision row's reason of a call whose upstream result did not conform to
// the pinned outputSchema.
const ReasonOutputSchemaMismatch = "output_schema_mismatch"

// ErrOutputSchemaMismatch is an upstream MCP result whose structuredContent is missing, not one JSON object, nests
// deeper than the schema limit, needs more schema applications than one validation may make (maxOutputChecks) or more
// passes over its text (maxOutputTextSteps), holds (or its pinned outputSchema holds) a number too long to compare
// cheaply (maxNumberBytes, maxNumberExponent), or does not conform to the pinned outputSchema, or whose pinned
// outputSchema's patterns would cost more to compile than maxSchemaPatternSize. The tool ran; its result is withheld.
var ErrOutputSchemaMismatch = errors.New("toolgw: output does not conform to the pinned output schema")

// outputSchemaResource is the compiler's name for a pinned outputSchema.
const outputSchemaResource = "urn:pingalert:agentguard:agp:tool-output-schema"

// outputCheckResource validates content against outputSchemaResource as the validator's boolean check (not of not):
// it stops at the first failure and keeps no error locations, so a failing result costs no error tree.
const outputCheckResource = "urn:pingalert:agentguard:agp:tool-output-check"

// ValidateOutput checks structuredContent against a pinned outputSchema under the rules the registry pinned it with
// (tool.ValidateSchema) and ValidateArguments applies to an argument schema: draft 2020-12 (the only $schema
// accepted), an object root of at most maxSchemaBytes nesting at most maxSchemaDepth levels, every external reference
// refused at compile time. A schema that breaks them is ErrDependency (the registry would not have pinned it).
// structuredContent must be one JSON object, nesting at most maxSchemaDepth levels, that the schema accepts;
// otherwise ErrOutputSchemaMismatch. Before validating, the subschemas the schema may apply, their product with the
// content's values and the passes they make over the content's text are bounded (schemaNodes), and so is the length of
// every number in the schema and the content (numberWithinBound), and so are the comparisons uniqueItems would make
// between items whose hashes collide (uniqueCompares): the validator has no budget of its own. Before compiling, so
// are the instructions the schema's patterns compile to (schemaPatterns). Past the bound the content is
// ErrOutputSchemaMismatch, as content nested too deeply is. The content is validated in the validator's boolean mode
// (outputCheckResource), so a failing result keeps no error tree. Neither error carries the content.
func ValidateOutput(schema, structuredContent json.RawMessage) error {
	if len(schema) == 0 || len(schema) > maxSchemaBytes {
		return ErrDependency
	}
	doc, err := decodeStrict(schema)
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
	if _, _, _, numbersWithin := contentShape(doc); !numbersWithin {
		return ErrOutputSchemaMismatch // the schema holds a number too long to compare cheaply (compiling parses it too)
	}
	walk := &schemaWalk{open: map[*jsonschema.Schema]int{}, patterns: map[string]int{}}
	if walk.schemaPatterns(doc, 0) > maxSchemaPatternSize {
		return ErrOutputSchemaMismatch // compiling would build more regexp instructions than it may cost
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(denyLoader{})
	compiler.DefaultDraft(jsonschema.Draft2020)
	if err = compiler.AddResource(outputSchemaResource, doc); err != nil {
		return ErrDependency
	}
	compiled, err := compiler.Compile(outputSchemaResource)
	if err != nil {
		return ErrDependency
	}
	if err = compiler.AddResource(outputCheckResource, map[string]any{"not": map[string]any{"not": map[string]any{"$ref": outputSchemaResource}}}); err != nil {
		return ErrDependency
	}
	check, err := compiler.Compile(outputCheckResource)
	if err != nil {
		return ErrDependency
	}
	if len(structuredContent) == 0 {
		return ErrOutputSchemaMismatch
	}
	value, err := decodeStrict(structuredContent)
	if err != nil {
		return ErrOutputSchemaMismatch
	}
	if _, ok := value.(map[string]any); !ok || !withinDepth(value, 0) {
		return ErrOutputSchemaMismatch
	}
	values, depth, text, within := contentShape(value)
	if !within {
		return ErrOutputSchemaMismatch // a number too long to compare cheaply
	}
	values *= 2 + depth/32 // failing branches keep a little each, and deep in the content each application copies its path
	limit := min(maxOutputSchemaNodes, maxOutputChecks/values)
	nodes := schemaNodes(compiled, limit, depth+1, 0, walk)
	if nodes > limit {
		return ErrOutputSchemaMismatch // more schema applications than one validation may make (validation has no budget of its own)
	}
	if walk.unique > 0 {
		compares := 0
		uniqueCompares(value, &compares)
		if compares > (maxOutputChecks-nodes*values)/walk.unique {
			return ErrOutputSchemaMismatch // uniqueItems would compare items whose hashes collide
		}
	}
	if walk.scans > maxOutputTextSteps/text*(maxOutputChecks-nodes*values)/maxOutputChecks {
		return ErrOutputSchemaMismatch // more passes over the result's text than the applications leave time for
	}
	if check.Validate(value) != nil {
		return ErrOutputSchemaMismatch
	}
	return nil
}

// The validator has no work budget: a schema whose applicators fan out through references (anyOf, oneOf or allOf of
// the same definitions, recursively) costs exponential time on any content, and a wide in-place applicator or enum
// costs its width per value. ValidateOutput therefore bounds, before validating, the subschemas one value may meet
// (maxOutputSchemaNodes) and that count times the content's values (maxOutputChecks), each number in both counted by
// its weight (numberWeight). Every subschema applied to a string also copies it, and patterns, lengths, uniqueness,
// enums and formats walk it again: their passes, in bytes copied (about 0.12 ns each), times the content's text bytes
// are bounded by maxOutputTextSteps, less the share of maxOutputChecks the applications use. Every value counts twice:
// in boolean mode the failing branches of anyOf and oneOf, and the fresh validations propertyNames starts, still keep
// about 130 bytes each (up to about 250 MB at the bound). The worst case measured within the bound is about 2 to
// 3.5 s depending on load.
const (
	maxOutputSchemaNodes = 1 << 16
	maxOutputChecks      = 1 << 22
	maxOutputTextSteps   = 1 << 34
)

// Compiling the schema parses and compiles every pattern and patternProperties name it holds, at each occurrence and
// twice (checking the schema against its meta-schema, then building it). Unbounded, three patterns of three million
// instructions took 1.3 to 1.7 s and about 1.4 GB, and 64 KiB of \pL about 0.5 s and 1.3 GB allocated (each Unicode
// class copies its table, about 20 KB, at every parse). ValidateOutput therefore refuses, before compiling, a schema
// whose patterns add up to more than maxSchemaPatternSize: each pattern's estimated program (patternWeight), plus
// unicodeClassWeight for each \p or \P in its text. At the cap compiling costs up to about 50 ms and 32 MB of heap
// (measured); 120 identifier and date patterns (about 130 and 30 instructions each) count about 9,500.
const (
	maxSchemaPatternSize = 1 << 17
	unicodeClassWeight   = 256
)

// The validator parses a number as an exact fraction on every enum, const, integer, minimum, maximum and multipleOf
// check, at a cost that grows with its digits and exponent: 19 enum values of 3,000 digits on 102,298 values took
// 1 min 49 s, and 1e1000000 takes 16 ms to parse. ValidateOutput therefore refuses, before validating, content or a
// schema holding a number longer than maxNumberBytes or with an exponent past maxNumberExponent either way. At those
// caps one parse costs up to about 6 microseconds (a four-digit number about 0.3).
const (
	maxNumberBytes    = 64
	maxNumberExponent = 400
)

// numberWeight is what parsing a number costs, in parses of a short number. Measured, a parse costs about 0.3
// microseconds, more for every 8 bytes and for every 16 of exponent past one machine word (up to about 5 microseconds
// at the caps), so counting 1 + len/8 + |exponent|/16 keeps any number within about 1.5 times a four-digit number's
// cost per count.
func numberWeight(number string) int {
	weight := 1 + len(number)/8
	if i := strings.IndexAny(number, "eE"); i >= 0 {
		if exponent, err := strconv.Atoi(number[i+1:]); err == nil {
			weight += max(exponent, -exponent) / 16
		}
	}
	return weight
}

// numberWithinBound reports whether a JSON number is at most maxNumberBytes long with an exponent (after e or E, if
// any) within maxNumberExponent either way.
func numberWithinBound(number json.Number) bool {
	if len(number) > maxNumberBytes {
		return false
	}
	if i := strings.IndexAny(string(number), "eE"); i >= 0 {
		exponent, err := strconv.Atoi(string(number[i+1:]))
		return err == nil && exponent >= -maxNumberExponent && exponent <= maxNumberExponent
	}
	return true
}

// schemaWalk is what schemaNodes carries through one walk of a schema.
type schemaWalk struct {
	open     map[*jsonschema.Schema]int // how often each schema is being unfolded on the current path
	scans    int                        // the passes over the content's text, in bytes copied (maxOutputTextSteps)
	patterns map[string]int             // patternWeight of each pattern met, computed once (one parse, no compile)
	unique   int                        // the uniqueItems subschemas met
}

// schemaNodes counts the subschemas validation may apply at one value of s, each reference followed wherever it is
// used and a recursive one unfolded at most unfold times (the content's depth), stopping once the count passes
// limit. inPlace is how many subschemas above s apply to the same value: the validator walks back over them for a
// reference cycle at every one. The values an enum lists and a const (twice each, by their weight), the bounds a number
// is compared with (by their weight), the names required, dependentRequired and dependencies list or look up, and the
// comparisons uniqueItems may make count as applications too. It adds to walk.scans the passes the subschemas make
// over the content's text. A $dynamicRef or $recursiveRef, whose target is chosen while validating, and a regex
// format, which compiles every string, count as past the limit.
func schemaNodes(s *jsonschema.Schema, limit, unfold, inPlace int, walk *schemaWalk) int {
	if s == nil {
		return 0
	}
	if s.DynamicRef != nil || s.RecursiveRef != nil {
		return limit + 1
	}
	if s.Format != nil && s.Format.Name == "regex" {
		return limit + 1 // asserted only in a draft-04 to draft-07 resource: compiles each string as a regexp
	}
	if walk.open[s] >= unfold {
		return 0 // the content nests no deeper
	}
	walk.open[s]++
	defer func() { walk.open[s]-- }()
	n := 1 + inPlace/128 // the cycle check steps back over each subschema applied in place above (about 1.5 ns a step)
	walk.scans++         // validating a string copies it, at every subschema applied to it
	if s.Enum != nil {
		for _, item := range s.Enum.Values {
			weight, _, _, _ := contentShape(item)
			n += 2 * weight // each listed value is compared in turn: two parses of a number, about twice an anyOf branch
		}
		walk.scans += len(s.Enum.Values) // each listed string may be compared with the whole of one of the same length
	}
	if s.Const != nil {
		constWeight, _, _, _ := contentShape(*s.Const)
		n += 2 * constWeight // compared as one enum value is
	}
	if s.Types != nil && slices.Contains(s.Types.ToStrings(), "integer") {
		n++ // a number is parsed to check that it is an integer
	}
	for _, bound := range []*big.Rat{s.Minimum, s.Maximum, s.ExclusiveMinimum, s.ExclusiveMaximum, s.MultipleOf} {
		if bound != nil {
			n += numberWeight(bound.RatString()) // compared with every number it applies to, as its exact fraction
		}
	}
	if s.Pattern != nil {
		walk.scans += 64 * walk.patternWeight(s.Pattern.String()) // steps its program over each byte of the string
	}
	for pattern := range s.PatternProperties {
		walk.scans += 64 * walk.patternWeight(pattern.String()) // steps its program over each property name
	}
	if s.MinLength != nil || s.MaxLength != nil {
		walk.scans += 16 // counts the string's runes: up to about 11 bytes copied a byte, for two-byte runes
	}
	if s.UniqueItems {
		walk.unique++
		n += 19          // up to 20 items are compared pairwise: each value in them parsed up to 19 times
		walk.scans += 19 // and each string in them compared up to 19 times (more items are hashed: uniqueCompares)
	}
	if s.Format != nil {
		walk.scans += 256 // a format parses the string: up to about 100 bytes copied a byte (json-pointer)
	}
	n += len(s.Required)
	n += len(s.DependentRequired) + len(s.Dependencies) // each name is looked up in every object it applies to
	for _, names := range s.DependentRequired {
		n += len(names)
	}
	visit := func(above int, children ...*jsonschema.Schema) {
		for _, child := range children {
			if n > limit {
				return
			}
			n += schemaNodes(child, limit-n, unfold, above, walk)
		}
	}
	visitAny := func(above int, child any) {
		switch typed := child.(type) {
		case *jsonschema.Schema:
			visit(above, typed)
		case []*jsonschema.Schema:
			visit(above, typed...)
		case []string:
			n += len(typed) // the names a dependency requires
		}
	}
	here := inPlace + 1 // applied to the same value as s
	visit(here, s.Ref, s.RecursiveRef, s.Not, s.If, s.Then, s.Else)
	visit(here, s.AllOf...)
	visit(here, s.AnyOf...)
	visit(here, s.OneOf...)
	for _, child := range s.DependentSchemas {
		visit(here, child)
	}
	for _, child := range s.Dependencies {
		visitAny(here, child)
	}
	visit(0, s.PropertyNames, s.UnevaluatedProperties, s.Contains, s.Items2020, s.UnevaluatedItems, s.ContentSchema)
	visit(0, s.PrefixItems...)
	for _, child := range s.Properties {
		visit(0, child)
	}
	for _, child := range s.PatternProperties {
		visit(0, child)
	}
	visitAny(0, s.AdditionalProperties)
	visitAny(0, s.Items)
	visitAny(0, s.AdditionalItems)
	return n
}

// schemaPatterns adds to total the estimated program size (patternWeight) and Unicode classes (unicodeClassWeight) of
// every pattern compiling value builds: each string a "pattern" member holds and each name in a "patternProperties"
// object, anywhere in the document (more places than the compiler looks), counted at every occurrence (each is
// compiled). A pattern that does not parse counts nothing more: compiling refuses it. Past maxSchemaPatternSize it
// parses nothing more.
func (walk *schemaWalk) schemaPatterns(value any, total int) int {
	count := func(pattern string) {
		total += unicodeClassWeight * (strings.Count(pattern, `\p`) + strings.Count(pattern, `\P`))
		if total > maxSchemaPatternSize {
			return // refused: nothing more is parsed
		}
		if weight := walk.patternWeight(pattern); weight < maxOutputTextSteps {
			total += weight
		}
	}
	switch typed := value.(type) {
	case map[string]any:
		for name, child := range typed {
			if pattern, ok := child.(string); ok && name == "pattern" {
				count(pattern)
			}
			if object, ok := child.(map[string]any); ok && name == "patternProperties" {
				for pattern := range object {
					count(pattern)
				}
			}
			total = walk.schemaPatterns(child, total)
		}
	case []any:
		for _, child := range typed {
			total = walk.schemaPatterns(child, total)
		}
	}
	return total
}

// patternWeight is patternWeight(pattern), computed once a walk.
func (walk *schemaWalk) patternWeight(pattern string) int {
	weight, ok := walk.patterns[pattern]
	if !ok {
		weight = patternWeight(pattern)
		walk.patterns[pattern] = weight
	}
	return weight
}

// uniqueCompares returns value's hash input as the validator's uniqueItems writes it (writeHash: a tag byte a value,
// strings and a number's numerator and denominator bytes undelimited, signs dropped, names sorted), its exact value
// (unambiguous) and its weight. To *compares it adds what the hashed path of uniqueItems (arrays of more than 20
// items) compares: each item against every earlier item of its array with the same hash input and a different exact
// value (they share the hash whatever its seed), at the item's weight, twice (each number is parsed on both sides).
func uniqueCompares(value any, compares *int) (input, exact string, weight int) {
	var in, ex strings.Builder
	weight = 1
	switch typed := value.(type) {
	case map[string]any:
		in.WriteByte(0)
		ex.WriteByte('{')
		for _, name := range slices.Sorted(maps.Keys(typed)) {
			i, e, w := uniqueCompares(typed[name], compares)
			in.WriteByte(4)
			in.WriteString(name)
			in.WriteString(i)
			ex.WriteString(strconv.Quote(name))
			ex.WriteString(e)
			weight += w
		}
	case []any:
		in.WriteByte(1)
		ex.WriteByte('[')
		seen := map[string]map[string]bool{}
		for _, item := range typed {
			i, e, w := uniqueCompares(item, compares)
			if len(typed) > 20 {
				*compares += 2 * w * len(seen[i])
				if seen[i] == nil {
					seen[i] = map[string]bool{}
				}
				seen[i][e] = true
			}
			in.WriteString(i)
			ex.WriteString(e)
			ex.WriteByte(',')
			weight += w
		}
	case nil:
		in.WriteByte(2)
		ex.WriteString("null")
	case bool:
		in.WriteByte(3)
		if typed {
			in.WriteByte(1)
		} else {
			in.WriteByte(0)
		}
		ex.WriteString(strconv.FormatBool(typed))
	case string:
		in.WriteByte(4)
		in.WriteString(typed)
		ex.WriteString(strconv.Quote(typed))
	case json.Number:
		in.WriteByte(5)
		weight = numberWeight(string(typed))
		if number, ok := new(big.Rat).SetString(string(typed)); ok {
			in.Write(number.Num().Bytes())
			in.Write(number.Denom().Bytes())
			ex.WriteString(number.RatString())
		}
	}
	return in.String(), ex.String(), weight
}

// contentShape is the number of values in a document decoded with UseNumber, each number counted by its weight
// (numberWeight), how deeply it nests, its text (one byte a value, plus the bytes of each string and property name)
// and whether every number in it is within the bound (numberWithinBound).
// ValidateOutput walks the schema with it too.
func contentShape(value any) (values, depth, text int, within bool) {
	values, text, within = 1, 1, true
	switch typed := value.(type) {
	case map[string]any:
		for name, child := range typed {
			n, d, x, w := contentShape(child)
			values, depth, text, within = values+n, max(depth, d+1), text+x+len(name), within && w
		}
	case []any:
		for _, child := range typed {
			n, d, x, w := contentShape(child)
			values, depth, text, within = values+n, max(depth, d+1), text+x, within && w
		}
	case string:
		text += len(typed)
	case json.Number:
		values, within = numberWeight(string(typed)), numberWithinBound(typed)
	}
	return values, depth, text, within
}

// patternWeight is at least the size of a pattern's compiled program, estimated from its parse tree without compiling:
// Go's regexp may step every instruction for each byte it reads, at about 7.6 ns a step (64 bytes copied). A pattern
// that does not parse counts as past any budget.
func patternWeight(pattern string) int {
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return maxOutputTextSteps
	}
	return 2 + programSize(parsed) // and the program's fail and match instructions
}

// programSize is at least the instructions syntax.Compile builds for re once simplified, counted as the parser's own
// size check counts them: a literal one a rune; a capture or a star its child and two; a plus or a quest its child
// and one; a concatenation its children; an alternation its children and one a branch past the first; x{n,m} m
// copies of x and m-n quests, x{n,} n copies and a plus, x{0,} a star; anything else (a class, an empty-width
// assertion) one. At least one, at most maxOutputTextSteps.
func programSize(re *syntax.Regexp) int {
	size := 0
	switch re.Op {
	case syntax.OpLiteral:
		size = len(re.Rune)
	case syntax.OpCapture, syntax.OpStar:
		size = 2 + programSize(re.Sub[0])
	case syntax.OpPlus, syntax.OpQuest:
		size = 1 + programSize(re.Sub[0])
	case syntax.OpConcat, syntax.OpAlternate:
		for _, sub := range re.Sub {
			size += programSize(sub)
		}
		if re.Op == syntax.OpAlternate {
			size += len(re.Sub) - 1
		}
	case syntax.OpRepeat:
		sub := programSize(re.Sub[0])
		switch {
		case re.Max >= 0:
			size = re.Max*sub + re.Max - re.Min
		case re.Min > 0:
			size = re.Min*sub + 1
		default:
			size = 2 + sub
		}
	}
	return min(max(size, 1), maxOutputTextSteps)
}
