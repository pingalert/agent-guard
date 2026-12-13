package toolgw

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp/syntax"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestValidateOutput: structuredContent that conforms to the pinned outputSchema passes; content that does
// not, that is not one JSON object, nests too deeply or is missing is ErrOutputSchemaMismatch; a schema the registry
// would not pin (another draft, an external reference, a root that is not an object, too large or too deep, not JSON)
// is ErrDependency, never a pass; a reference to a local file is never read; a schema that may apply more subschemas,
// or make more passes over the content's text, than the bound on the validator's work, or content or a schema holding
// a number too long to compare cheaply, is ErrOutputSchemaMismatch before validating, as is a schema whose patterns
// cost more to compile than the cap, before compiling; a recursive or wide schema within the bound is validated.
func TestValidateOutput(t *testing.T) {
	schema := json.RawMessage(`{"type":"object","required":["total"],"additionalProperties":false,` +
		`"properties":{"total":{"type":"integer","minimum":0},"items":{"type":"array","items":{"type":"string","maxLength":8}}}}`)
	if err := ValidateOutput(schema, json.RawMessage(`{"total":3,"items":["a","b"]}`)); err != nil {
		t.Fatalf("conforming content: %v", err)
	}
	if err := ValidateOutput(json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}`), json.RawMessage(`{}`)); err != nil {
		t.Fatalf("the 2020-12 $schema: %v", err)
	}
	deep := strings.Repeat(`{"a":`, 70) + `1` + strings.Repeat(`}`, 70)
	if err := ValidateOutput(json.RawMessage(`{"type":"object"}`), json.RawMessage(deep)); !errors.Is(err, ErrOutputSchemaMismatch) {
		t.Errorf("content nesting 70 levels under an open schema: err = %v, want ErrOutputSchemaMismatch", err)
	}
	for name, content := range map[string]string{
		"missing member":     `{"items":[]}`,
		"wrong type":         `{"total":"3"}`,
		"below minimum":      `{"total":-1}`,
		"extra member":       `{"total":1,"note":"x"}`,
		"item too long":      `{"total":1,"items":["abcdefghi"]}`,
		"an array":           `[{"total":1}]`,
		"null":               `null`,
		"empty":              ``,
		"not json":           `{"total":`,
		"trailing data":      `{"total":1} {"total":2}`,
		"exact number kept":  `{"total":1.5}`,
		"duplicate key last": `{"total":1,"total":"x"}`,
	} {
		if err := ValidateOutput(schema, json.RawMessage(content)); !errors.Is(err, ErrOutputSchemaMismatch) {
			t.Errorf("%s: err = %v, want ErrOutputSchemaMismatch", name, err)
		}
	}
	// the validator has no work budget, so a schema that may apply more subschemas than the bound is a
	// mismatch before validating, though the content would pass: a fan-out of references (2^17 paths, through anyOf or
	// oneOf), a $dynamicRef or $recursiveRef and a regex format on any content, a recursive fan-out on deep content, a
	// wide anyOf or a wide enum on many values. A recursive schema is unfolded only as deep as the content, every value
	// counts twice, and once more for every 32 levels the content nests. A number longer than 64 bytes or with an exponent past
	// 400, in the content or the schema, is a mismatch too: the validator parses it on every numeric check.
	fanout := `{"type":"object","$ref":"#/$defs/d0","$defs":{`
	for i := range 17 {
		fanout += `"d` + strconv.Itoa(i) + `":{"anyOf":[{"$ref":"#/$defs/d` + strconv.Itoa(i+1) + `"},{"$ref":"#/$defs/d` + strconv.Itoa(i+1) + `"}]},`
	}
	fanout += `"d17":{}}}`
	wide := `{"type":"object","properties":{"r":{"type":"array","items":{"anyOf":[` + strings.TrimSuffix(strings.Repeat(`{"type":"string"},`, 1000), ",") + `]}}}}`
	many := `{"r":[` + strings.TrimSuffix(strings.Repeat(`"a",`, 5000), ",") + `]}`
	enumValues := make([]string, 2000)
	for i := range enumValues {
		enumValues[i] = strconv.Itoa(1000 + i)
	}
	wideEnum := `{"type":"object","properties":{"r":{"type":"array","items":{"enum":[` + strings.Join(enumValues, ",") + `]}}}}`
	manyNumbers := `{"r":[` + strings.TrimSuffix(strings.Repeat(`1000,`, 5000), ",") + `]}`
	oneOfFanout := `{"type":"object","$ref":"#/$defs/d0","$defs":{`
	for i := range 17 {
		oneOfFanout += `"d` + strconv.Itoa(i) + `":{"oneOf":[{"$ref":"#/$defs/d` + strconv.Itoa(i+1) + `"},{"$ref":"#/$defs/d` + strconv.Itoa(i+1) + `","required":["absent"]}]},`
	}
	oneOfFanout += `"d17":{}}}`
	recursive := `{"type":"object","properties":{"v":{"$ref":"#/$defs/n"}},"$defs":{"n":{"anyOf":[{"type":"object","properties":{"a":{"$ref":"#/$defs/n"}}},{"type":"object","properties":{"a":{"$ref":"#/$defs/n"}}}]}}}`
	deepValue := `{"v":` + strings.Repeat(`{"a":`, 16) + `{}` + strings.Repeat(`}`, 16) + `}`
	integer := `{"type":"object","properties":{"n":{"type":"integer"}}}`
	digits65 := strings.Repeat("9", 65)
	// Each number counts by what parsing it costs (its length and exponent), in the content and in the schema's enum,
	// const and bounds; a const counts as an enum value does and a type integer as one more parse: each of these
	// passes the unweighted bound.
	anyOf300 := func(branch string) string {
		return `{"type":"object","properties":{"r":{"type":"array","items":{"anyOf":[` + strings.TrimSuffix(strings.Repeat(branch+`,`, 300), ",") + `]}}}}`
	}
	array := func(number string, n int) string {
		return `{"r":[` + strings.TrimSuffix(strings.Repeat(number+`,`, n), ",") + `]}`
	}
	longEnum := make([]string, 300)
	for i := range longEnum {
		longEnum[i] = strings.Repeat("9", 60) + strconv.Itoa(1000+i)
	}
	longEnum[0] = "1000"
	// A pattern walks each string it applies to (and each property name, for patternProperties) once per instruction
	// of its program, and a length or uniqueness keyword walks it once: both count against the content's text bytes.
	longNames := make([]string, 300)
	for i := range longNames {
		longNames[i] = `"` + strings.Repeat("a", 996) + strconv.Itoa(1000+i) + `":1`
	}
	// Every subschema applied to a string copies it, and an enum compares each listed string with it, a format parses
	// it and uniqueItems compares up to 20 items pairwise; the validator steps back over every subschema applied in
	// place for a reference cycle and looks up every name dependentRequired or dependencies holds.
	long := strings.Repeat("a", 1<<20)
	chain := `{"type":"object","properties":{"r":{"type":"array","items":{"$ref":"#/$defs/c0"}}},"$defs":{`
	for i := range 600 {
		chain += `"c` + strconv.Itoa(i) + `":{"$ref":"#/$defs/c` + strconv.Itoa(i+1) + `"},`
	}
	chain += `"c600":{}}}`
	emptyNames, names := make([]string, 2000), make([]string, 2000)
	for i := range emptyNames {
		emptyNames[i], names[i] = `"k`+strconv.Itoa(i)+`":[]`, `"k`+strconv.Itoa(i)+`"`
	}
	objects := func(object string, n int) string {
		return `{"r":[` + strings.TrimSuffix(strings.Repeat(object+`,`, n), ",") + `]}`
	}
	nearlyEqual := make([]string, 20)
	for i := range nearlyEqual {
		nearlyEqual[i] = `[` + strings.Repeat("1,", 1999) + strconv.Itoa(i) + `]`
	}
	listed := make([]string, 60)
	for i := range listed {
		listed[i] = `"x` + strings.Repeat("y", i) + `"`
	}
	listed[0] = `"x"`
	distinct := make([]string, 21)
	for i := range distinct {
		distinct[i] = `"` + strconv.Itoa(1000+i) + strings.Repeat("a", (1<<20)/21) + `"`
	}
	draft7 := `"$id":"urn:example:s","$schema":"http://json-schema.org/draft-07/schema#"`
	deepDefs, deepContent := `{"type":"object","properties":{"v":{"$ref":"#/$defs/d0"}},"$defs":{`, array("1", 12800)
	for i := range 61 {
		deepDefs += `"d` + strconv.Itoa(i) + `":{"type":"object","additionalProperties":{"$ref":"#/$defs/d` + strconv.Itoa(i+1) + `"}},`
		deepContent = `{"a":` + deepContent + `}`
	}
	deepDefs += `"d61":{"type":"object","properties":{"r":{"type":"array","items":{"anyOf":[` + strings.TrimSuffix(strings.Repeat(`{"type":"number"},`, 10), ",") + `]}}}}}}`
	// Compiling builds every pattern's program, wherever the schema holds it and however often: patterns whose
	// programs together pass the cap are refused before compiling, however small the content.
	huge := `"` + strings.Repeat(`[a-z0-9]{1000}x`, 300) + `"`
	repeated := `{"type":"object","properties":{"s":{"allOf":[` + strings.TrimSuffix(strings.Repeat(`{"pattern":"[ab]{1000}c"},`, 300), ",") + `]}}}`
	patternNames := make([]string, 300)
	for i := range patternNames {
		patternNames[i] = `"[ab]{1000}` + strconv.Itoa(1000+i) + `":{}`
	}
	// uniqueItems hashes the items of an array of more than 20, and the hash input delimits no string: arrays that
	// split one string at different places share a hash whatever its seed, and every pair of them is compared.
	run := func(n int) string { return strings.TrimSuffix(strings.Repeat(`a\u0004`, n), `\u0004`) }
	collisions := make([]string, 0, 300)
	for i := 0; i < 20; i++ {
		for j := i + 1; j < 20; j++ {
			for k := j + 1; k < 20 && len(collisions) < 300; k++ {
				collisions = append(collisions, `[`+strings.Repeat("1,", 60)+`"`+run(i+1)+`","`+run(j-i)+`","`+run(k-j)+`","`+run(20-k)+`"]`)
			}
		}
	}
	for name, tc := range map[string]struct{ schema, content string }{
		"reference fan-out":                {fanout, `{"total":1}`},
		"oneOf fan-out":                    {oneOfFanout, `{"total":1}`},
		"dynamic reference":                {`{"type":"object","$dynamicAnchor":"x","properties":{"a":{"$dynamicRef":"#x"}}}`, `{"total":1}`},
		"recursive fan-out, deep value":    {recursive, deepValue},
		"wide on many values":              {wide, many},
		"wide enum on many values":         {wideEnum, manyNumbers},
		"content number of 65 digits":      {integer, `{"n":` + digits65 + `}`},
		"content exponent past 400":        {integer, `{"n":1e401}`},
		"schema enum value of 65 digits":   {`{"type":"object","properties":{"n":{"enum":[` + digits65 + `]}}}`, `{"total":1}`},
		"schema minimum exponent past 400": {`{"type":"object","properties":{"n":{"minimum":1e401}}}`, `{"total":1}`},
		"const counted as an enum value":   {anyOf300(`{"const":1000}`), array("1000", 4000)},
		"content numbers of 64 digits":     {anyOf300(`{"type":"number"}`), array(strings.Repeat("9", 64), 5000)},
		"content numbers of exponent 400":  {anyOf300(`{"type":"number"}`), array("1e400", 5000)},
		"schema enum values of 64 digits":  {`{"type":"object","properties":{"r":{"type":"array","items":{"enum":[` + strings.Join(longEnum, ",") + `]}}}}`, array("1000", 2000)},
		"schema bounds of 301 digits":      {anyOf300(`{"maximum":1e300}`), array("1000", 2000)},
		"integer counted as a parse":       {anyOf300(`{"type":"integer"}`), array("1000", 4000)},
		"pattern on a long string": {`{"type":"object","properties":{"s":{"type":"string","pattern":"[ab]{1000}c"}}}`,
			`{"s":"` + strings.Repeat("a", 300<<10) + `c"}`},
		"string length fan-out": {`{"type":"object","properties":{"s":{"allOf":[` + strings.TrimSuffix(strings.Repeat(`{"maxLength":2000000},`, 1000), ",") + `]}}}`,
			`{"s":"` + long + `"}`},
		"patternProperties on long names": {`{"type":"object","properties":{"o":{"type":"object","patternProperties":{"[ab]{1000}c":{}}}}}`,
			`{"o":{` + strings.Join(longNames, ",") + `}}`},
		"strings copied at every subschema": {`{"type":"object","properties":{"s":{"allOf":[` + strings.TrimSuffix(strings.Repeat(`{},`, 16500), ",") + `]}}}`,
			`{"s":"` + long + `"}`},
		"enum strings compared": {`{"type":"object","properties":{"s":{"allOf":[` + strings.TrimSuffix(strings.Repeat(`{"$ref":"#/$defs/e"},`, 300), ",") + `]}},` +
			`"$defs":{"e":{"enum":[` + strings.Join(listed, ",") + `]}}}`, `{"s":"x","t":"` + long + `"}`},
		"uniqueItems on long strings": {`{"type":"object","properties":{"r":{"allOf":[` + strings.TrimSuffix(strings.Repeat(`{"uniqueItems":true},`, 900), ",") + `]}}}`,
			`{"r":[` + strings.Join(distinct, ",") + `]}`},
		"uniqueItems compares up to 20 items": {`{"type":"object","properties":{"r":{"allOf":[` + strings.TrimSuffix(strings.Repeat(`{"uniqueItems":true},`, 6), ",") + `]}}}`,
			`{"r":[` + strings.Join(nearlyEqual, ",") + `]}`},
		"format in a draft-07 resource": {`{"type":"object","properties":{"s":{` + draft7 + `,"allOf":[` + strings.TrimSuffix(strings.Repeat(`{"format":"uri"},`, 70), ",") + `]}}}`,
			`{"s":"http://a/` + long + `"}`},
		"regex format in a draft-07 resource": {`{"type":"object","properties":{"s":{` + draft7 + `,"format":"regex"}}}`, `{"s":"a"}`},
		"recursive reference":                 {`{"type":"object","properties":{"a":{"$recursiveRef":"#"}}}`, `{"total":1}`},
		"reference chain in place":            {chain, array("1", 3000)},
		"dependentRequired keys":              {`{"type":"object","properties":{"r":{"type":"array","items":{"dependentRequired":{` + strings.Join(emptyNames, ",") + `}}}}}`, objects(`{}`, 3000)},
		"dependencies keys":                   {`{"type":"object","properties":{"r":{"type":"array","items":{"dependencies":{` + strings.Join(emptyNames, ",") + `}}}}}`, objects(`{}`, 3000)},
		"numbers and patterns share one budget": {`{"type":"object","properties":{"r":{"type":"array","items":{"enum":[` + strings.Join(enumValues[:300], ",") + `]}},` +
			`"s":{"pattern":"[ab]{500}"}}}`, `{"r":[` + strings.TrimSuffix(strings.Repeat(`1000,`, 3000), ",") + `],"s":"` + strings.Repeat("a", 100<<10) + `"}`},
		"deep content counts its depth": {deepDefs, `{"v":` + deepContent + `}`},
		"dependencies names": {`{"type":"object","properties":{"r":{"type":"array","items":{"dependencies":{"a":[` + strings.Join(names, ",") + `]}}}}}`,
			objects(`{}`, 3000)},
		"patterns compiled past the cap": {`{"type":"object","properties":{"a":{"pattern":` + huge + `},"b":{"pattern":` + huge + `},` +
			`"c":{"$defs":{"d":{"pattern":` + huge + `}}}}}`, `{"total":1}`},
		"a pattern repeated past the cap":      {repeated, `{"total":1}`},
		"Unicode classes past the cap":         {`{"type":"object","properties":{"s":{"pattern":"` + strings.Repeat(`\\pL\\PN`, 300) + `"}}}`, `{"total":1}`},
		"patternProperties names past the cap": {`{"type":"object","patternProperties":{` + strings.Join(patternNames, ",") + `}}`, `{"total":1}`},
		"uniqueItems hash collisions":          {`{"type":"object","properties":{"a":{"uniqueItems":true}}}`, `{"a":[` + strings.Join(collisions, ",") + `]}`},
	} {
		if err := ValidateOutput(json.RawMessage(tc.schema), json.RawMessage(tc.content)); !errors.Is(err, ErrOutputSchemaMismatch) {
			t.Errorf("%s: err = %v, want ErrOutputSchemaMismatch", name, err)
		}
	}
	// A failing result is checked in the validator's boolean mode, so its failing applications keep no error tree; the
	// failing branches of anyOf (and fresh validations under propertyNames) still keep a little each, so every value
	// counts twice: a wide anyOf on many values is refused before validating, a wide allOf fails at its first branch.
	allOf1000 := `{"type":"object","properties":{"a":{"items":{"allOf":[` + strings.TrimSuffix(strings.Repeat(`{"type":"string"},`, 1000), ",") + `]}}}}`
	for name, tc := range map[string]struct{ schema, content string }{
		"failing branches keep no error tree": {wide, array("1", 4000)},
		"a failing allOf keeps no error tree": {allOf1000, `{"a":[` + strings.TrimSuffix(strings.Repeat(`1,`, 2000), ",") + `]}`},
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		err := ValidateOutput(json.RawMessage(tc.schema), json.RawMessage(tc.content))
		runtime.ReadMemStats(&after)
		if !errors.Is(err, ErrOutputSchemaMismatch) {
			t.Errorf("%s: err = %v, want ErrOutputSchemaMismatch", name, err)
		}
		if grown := after.TotalAlloc - before.TotalAlloc; grown >= 64<<20 {
			t.Errorf("%s: %d MB allocated, want under 64 MB", name, grown>>20)
		}
	}
	jsonValue := `{"type":"object","properties":{"v":{"$ref":"#/$defs/json"}},"$defs":{"json":{"anyOf":[{"type":"string"},{"type":"number"},` +
		`{"type":"array","items":{"$ref":"#/$defs/json"}},{"type":"object","additionalProperties":{"$ref":"#/$defs/json"}}]}}}`
	if err := ValidateOutput(json.RawMessage(jsonValue), json.RawMessage(`{"v":{"a":[1,"x",{"b":[2,{"c":"d"}]}]}}`)); err != nil {
		t.Errorf("a recursive schema on shallow content: %v", err)
	}
	if err := ValidateOutput(json.RawMessage(wide), json.RawMessage(`{"r":["a","b"]}`)); err != nil {
		t.Errorf("a wide anyOf on few values: %v", err)
	}
	ordinary := make([]string, 3000)
	for i := range ordinary {
		ordinary[i] = enumValues[i%36]
	}
	thousands, hundreds := `{"r":[`+strings.Join(ordinary, ",")+`]}`, `{"r":[`+strings.Join(enumValues[:300], ",")+`]}`
	records := make([]string, 3000)
	for i := range records {
		records[i] = `{"id":"rec-` + strconv.Itoa(i) + `","note":"` + strings.Repeat("n", 300) + `"}`
	}
	for name, tc := range map[string]struct{ items, content string }{
		"a few thousand numbers under an enum of 36": {`{"enum":[` + strings.Join(enumValues[:36], ",") + `]}`, thousands},
		"a few thousand numbers under bounds":        {`{"type":"integer","minimum":0,"exclusiveMaximum":1000000,"multipleOf":0.5}`, thousands},
		"a few hundred numbers under an enum of 300": {`{"enum":[` + strings.Join(enumValues[:300], ",") + `]}`, hundreds},
		"a few thousand records under an id pattern": {`{"type":"object","properties":{"id":{"type":"string","pattern":"^[a-z0-9-]{1,40}$"},"note":{"type":"string"}}}`,
			`{"r":[` + strings.Join(records, ",") + `]}`},
	} {
		if err := ValidateOutput(json.RawMessage(`{"type":"object","properties":{"r":{"type":"array","items":`+tc.items+`}}}`), json.RawMessage(tc.content)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// uniqueItems on a few thousand distinct rows, and repeated numbers that share a hash (a sign is not hashed) in an
	// array uniqueItems does not apply to, compare nothing past the bound.
	rows, signs := make([]string, 3000), make([]string, 1000)
	for i := range rows {
		rows[i] = `{"id":"row-` + strconv.Itoa(10000+i) + `","tags":["alpha","beta","gamma-` + strconv.Itoa(i%7) + `"]}`
	}
	for i := range signs {
		signs[i] = strconv.Itoa(5 - 10*(i%2))
	}
	if err := ValidateOutput(json.RawMessage(`{"type":"object","properties":{"rows":{"type":"array","uniqueItems":true,"items":{"type":"object",`+
		`"properties":{"id":{"type":"string"},"tags":{"type":"array","uniqueItems":true,"items":{"type":"string"}}}}},"signs":{"type":"array","items":{"type":"number"}}}}`),
		json.RawMessage(`{"rows":[`+strings.Join(rows, ",")+`],"signs":[`+strings.Join(signs, ",")+`]}`)); err != nil {
		t.Errorf("a few thousand unique rows and repeated numbers: %v", err)
	}
	identifiers, identified := make([]string, 60), make([]string, 60)
	for i := range identifiers {
		identifiers[i] = `"id` + strconv.Itoa(i) + `":{"type":"string","pattern":"^[A-Za-z][A-Za-z0-9_.-]{0,63}$"},` +
			`"on` + strconv.Itoa(i) + `":{"type":"string","pattern":"^\\d{4}-\\d{2}-\\d{2}(T\\d{2}:\\d{2}:\\d{2}Z)?$"}`
		identified[i] = `"id` + strconv.Itoa(i) + `":"rec_` + strconv.Itoa(i) + `","on` + strconv.Itoa(i) + `":"2026-12-05T10:00:00Z"`
	}
	if err := ValidateOutput(json.RawMessage(`{"type":"object","properties":{`+strings.Join(identifiers, ",")+`}}`),
		json.RawMessage(`{`+strings.Join(identified, ",")+`}`)); err != nil {
		t.Errorf("120 identifier and date patterns: %v", err)
	}
	// The cap and the text budget count a pattern by its estimated program size, from the parse tree alone: never
	// fewer instructions than regexp compiles from it.
	for _, pattern := range []string{"", "a", "abc", "(?i)abc", "[a-z]+", "^[a-z0-9-]{1,40}$", "(a|b|c)*", "(?:a*)*",
		"(a?){5,9}", "x{3,}", "x{1,}", "x{0}", "x{0,}", "(?:ab|cd|ef){2,4}", `\d{4}-\d{2}-\d{2}`, "(?:a|)*", "(|a)+",
		`[^\n]*?`, "(?s).{3}", `\pL+`, "(?:x*y*)+", `\b\B^$\A\z`, "(?:[a-z0-9]{10}x){10}", "(?:a{2}){3}",
		"((a)(b(c)))", "(?U)a+b*", "[ab]{1000}c", "abc|abd|xyz", "(?:)", "(?:a+|b*){2,}", "(?:a?b?){0,3}", "[^a]",
		"(?:(?:a|b)?c{2,5}){3,7}?", "(?m)^a$|^b", `(?:\pL|\d){4,}`, "(?:a{3,5}){0,1}"} {
		parsed, err := syntax.Parse(pattern, syntax.Perl)
		if err != nil {
			t.Fatalf("%q: %v", pattern, err)
		}
		program, err := syntax.Compile(parsed.Simplify())
		if err != nil {
			t.Fatalf("%q: %v", pattern, err)
		}
		if weight := patternWeight(pattern); weight < len(program.Inst) {
			t.Errorf("patternWeight(%q) = %d, below the %d instructions it compiles to", pattern, weight, len(program.Inst))
		}
	}
	if err := ValidateOutput(json.RawMessage(`{"type":"object","additionalProperties":{"type":"number"}}`),
		json.RawMessage(`{"a":`+strings.Repeat("9", 64)+`,"b":1e400,"c":-1E-400}`)); err != nil {
		t.Errorf("numbers at the bound: %v", err)
	}
	local := filepath.Join(t.TempDir(), "total.json")
	if err := os.WriteFile(local, []byte(`{"type":"string"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"file reference":     `{"type":"object","properties":{"total":{"$ref":"` + (&url.URL{Scheme: "file", Path: filepath.ToSlash(local)}).String() + `"}}}`,
		"another draft":      `{"$schema":"http://json-schema.org/draft-07/schema#","type":"object"}`,
		"external reference": `{"type":"object","properties":{"total":{"$ref":"https://schemas.example.invalid/total.json"}}}`,
		"array root":         `{"type":"array"}`,
		"no type":            `{"properties":{}}`,
		"not json":           `{"type":`,
		"too large":          `{"type":"object","description":"` + strings.Repeat("x", maxSchemaBytes) + `"}`,
		"too deep":           `{"type":"object","properties":` + strings.Repeat(`{"a":`, 70) + `{}` + strings.Repeat(`}`, 70) + `}`,
		"empty":              ``,
		"invalid pattern":    `{"type":"object","properties":{"total":{"pattern":"(a"}}}`,
	} {
		if err := ValidateOutput(json.RawMessage(bad), json.RawMessage(`{"total":1}`)); !errors.Is(err, ErrDependency) {
			t.Errorf("schema %s: err = %v, want ErrDependency", name, err)
		}
	}
}
