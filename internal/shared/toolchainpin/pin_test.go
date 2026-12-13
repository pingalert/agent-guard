package toolchainpin

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseReadsTablesAndPairs(t *testing.T) {
	text := "# a comment\n\n[one]\n\"k\" = \"v1\"\n\"x y\" = \"a b\"\n\n# another\n[two]\n\"k\" = \"v2\"\n"
	got, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	want := Pins{"one": {"k": "v1", "x y": "a b"}, "two": {"k": "v2"}}
	if len(got) != len(want) {
		t.Fatalf("tables = %v, want %v", got, want)
	}
	for name, table := range want {
		if !maps.Equal(got[name], table) {
			t.Fatalf("table %s = %v, want %v", name, got[name], table)
		}
	}
}

func TestParseRefusesMalformedPins(t *testing.T) {
	cases := map[string]struct {
		text string
		want string
	}{
		"no final newline":       {"[a]\n\"k\" = \"v\"", "newline"},
		"crlf":                   {"[a]\r\n\"k\" = \"v\"\r\n", "line 1"},
		"invalid utf-8":          {"[a]\n\"k\" = \"\xff\"\n", "UTF-8"},
		"unquoted key":           {"[a]\nGo = \"1.27.5\"\n", "line 2"},
		"unquoted value":         {"[a]\n\"Go\" = 1.27\n", "line 2"},
		"empty value":            {"[a]\n\"Go\" = \"\"\n", "line 2"},
		"escaped quote":          {"[a]\n\"G\\\"o\" = \"x\"\n", "line 2"},
		"inline comment":         {"[a]\n\"Go\" = \"1\" # c\n", "line 2"},
		"dotted table":           {"[a.b]\n", "line 1"},
		"array table":            {"[[a]]\n", "line 1"},
		"key before any table":   {"\"k\" = \"v\"\n", "before the first table"},
		"table twice":            {"[a]\n[a]\n", "repeated"},
		"key twice in one table": {"[a]\n\"k\" = \"1\"\n\"k\" = \"1\"\n", `key "k" repeated`},
		"comment with a tab":     {"[a]\n# a\tb\n", "line 2"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(c.text))
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), "toolchainpin:") || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error = %v, want toolchainpin: and %q", err, c.want)
			}
		})
	}
}

func TestRealPinFileParses(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", Path))
	if err != nil {
		t.Fatal(err)
	}
	pins, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	wantTables := []string{"gvisor", "gvisor_linux_amd64", "gvisor_linux_arm64", "images", "minio_source",
		"scanner_gitleaks", "scanner_gosec", "scanner_govulncheck", "scanner_zap", "versions"}
	var tables []string
	for name := range pins {
		tables = append(tables, name)
	}
	slices.Sort(tables)
	if !slices.Equal(tables, wantTables) {
		t.Fatalf("tables = %v, want %v", tables, wantTables)
	}
	if len(pins["versions"]) != 43 || len(pins["images"]) != 18 || len(pins["minio_source"]) != 5 {
		t.Fatalf("counts = %d versions, %d images, %d minio fields; want 43, 18, 5",
			len(pins["versions"]), len(pins["images"]), len(pins["minio_source"]))
	}
}
