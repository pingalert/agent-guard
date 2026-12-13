// Package toolchainpin parses the toolchain pin file, deploy/toolchain.toml: exact tool and platform
// versions, image references, source identities and checksums. The file is a strict subset of TOML that Python's
// tomllib reads to the same values: [table] lines, "key" = "value" lines with both sides double-quoted and no
// escape, whole-line # comments and blank lines.
package toolchainpin

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Path is the pin file, relative to the repository root.
const Path = "deploy/toolchain.toml"

// Pins maps a table name to the table's keys and values.
type Pins map[string]map[string]string

var (
	tableLine   = regexp.MustCompile(`^\[([a-z][a-z0-9_]*)\]$`)
	entryLine   = regexp.MustCompile(`^"([^"\\\x00-\x1f\x7f]+)" = "([^"\\\x00-\x1f\x7f]+)"$`)
	commentLine = regexp.MustCompile(`^#[^\x00-\x1f\x7f]*$`)
)

// Parse reads a pin file. A line of any other form, a key before the first table, a repeated table or key, invalid
// UTF-8 or a missing final newline is an error.
func Parse(data []byte) (Pins, error) {
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("toolchainpin: not UTF-8")
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return nil, fmt.Errorf("toolchainpin: the file must end with a newline")
	}
	pins := Pins{}
	var table map[string]string
	for index, line := range strings.Split(string(data[:len(data)-1]), "\n") {
		number := index + 1
		if line == "" || commentLine.MatchString(line) {
			continue
		}
		if m := tableLine.FindStringSubmatch(line); m != nil {
			if _, dup := pins[m[1]]; dup {
				return nil, fmt.Errorf("toolchainpin: line %d: table [%s] repeated", number, m[1])
			}
			table = map[string]string{}
			pins[m[1]] = table
			continue
		}
		e := entryLine.FindStringSubmatch(line)
		if e == nil {
			return nil, fmt.Errorf("toolchainpin: line %d: not a [table], a \"key\" = \"value\" pair, a comment or blank", number)
		}
		if table == nil {
			return nil, fmt.Errorf("toolchainpin: line %d: key before the first table", number)
		}
		if _, dup := table[e[1]]; dup {
			return nil, fmt.Errorf("toolchainpin: line %d: key %q repeated", number, e[1])
		}
		table[e[1]] = e[2]
	}
	return pins, nil
}
