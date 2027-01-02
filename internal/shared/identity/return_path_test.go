package identity_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/identity"
)

// returnPathCase is one row of testdata/return_paths.json, the table the console's safeReturnPath test reads too.
type returnPathCase struct {
	Name  string `json:"name"`
	Raw   string `json:"raw"`
	Pad   string `json:"pad"`
	Times int    `json:"times"`
	Safe  bool   `json:"safe"`
}

// input is the return value the case sends: raw, then pad repeated times.
func (c returnPathCase) input() string { return c.Raw + strings.Repeat(c.Pad, c.Times) }

// want is what both checks must give for the case: the input unchanged when it is safe, else "/".
func (c returnPathCase) want() string {
	if c.Safe {
		return c.input()
	}
	return "/"
}

func returnPathCases(t *testing.T) []returnPathCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/return_paths.json")
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Cases []returnPathCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	if len(table.Cases) == 0 {
		t.Fatal("no return path cases")
	}
	return table.Cases
}

func TestSafeReturnPath(t *testing.T) {
	cases := returnPathCases(t)
	refused := map[string]bool{}
	for _, c := range cases {
		if got := identity.SafeReturnPath(c.input()); got != c.want() {
			t.Errorf("%s: SafeReturnPath(%q) = %q, want %q", c.Name, c.input(), got, c.want())
		}
		if !c.Safe {
			refused[c.input()] = true
		}
	}
	// The open-redirect inputs the console design names stay in the shared table, refused.
	for _, input := range []string{"//evil.example", `\\evil.example`, `/\evil`, "https://evil.example",
		"/%2F%2Fevil.example", "/%5Cevil", "javascript:alert(1)", "/a\r\nb", "/%0D%0ALocation:%20//evil.example",
		"/" + strings.Repeat("a", 2048)} {
		if !refused[input] {
			t.Errorf("table lost the refused input %q", input)
		}
	}
	// Only Go can be handed bytes that are not UTF-8; a JSON table cannot hold them.
	for _, c := range []struct{ name, raw string }{
		{"raw byte that is not UTF-8", "/a\xffb"},
		{"raw byte completed by an escape", "/caf\xc3%A9"},
	} {
		if got := identity.SafeReturnPath(c.raw); got != "/" {
			t.Errorf("%s: SafeReturnPath(%q) = %q, want \"/\"", c.name, c.raw, got)
		}
	}
}
