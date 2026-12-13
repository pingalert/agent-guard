package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// testRemovedRoots are the data-plane roots that left agent-guard; each must give
// dataplane-removed from any importer.
var testRemovedRoots = []string{
	"github.com/pingalert/agent-guard/internal/modules/dataeval",
	"github.com/pingalert/agent-guard/internal/exec/sandbox",
	"github.com/pingalert/agent-guard/internal/exec/temporal/eval",
	"github.com/pingalert/agent-guard/internal/exec/temporal/review",
	"github.com/pingalert/agent-guard/internal/exec/temporal/publish",
	"github.com/pingalert/agent-guard/internal/exec/temporal/qualify",
	"github.com/pingalert/agent-guard/internal/exec/temporal/fixtures",
}

// testModule is the module path of this repository, read from go.mod at run time, so the tests hold in
// the public export (where the exporter rewrites the module path).
var testModule = func() string {
	module, err := modulePath(filepath.Join("..", ".."))
	if err != nil {
		panic(err)
	}
	return module
}()

func TestImporterPathUsesModuleFromGoMod(t *testing.T) {
	if got := importerPath("example.com/pub/mod", "internal/shared/kernel"); got != "example.com/pub/mod/internal/shared/kernel" {
		t.Fatalf("importer path = %q: it must start with the module path read from go.mod", got)
	}
}

func TestModulePathReadsTheModuleLine(t *testing.T) {
	for name, tc := range map[string]struct{ gomod, want string }{
		"plain":    {"module example.com/a/b\n\ngo 1.27.1\n", "example.com/a/b"},
		"comment":  {"// c\nmodule example.com/a/b // trailing\n", "example.com/a/b"},
		"quoted":   {"module \"example.com/a/b\"\n", "example.com/a/b"},
		"crlf":     {"module example.com/a/b\r\ngo 1.27.1\r\n", "example.com/a/b"},
		"bare":     {"module agent-guard\n", "agent-guard"},
		"required": {"go 1.27.1\nrequire example.com/x v1.0.0\n", ""},
	} {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte(tc.gomod), 0644); err != nil {
			t.Fatal(err)
		}
		got, err := modulePath(root)
		if tc.want == "" {
			if err == nil {
				t.Fatalf("%s: a go.mod with no module line must be an error, got %q", name, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("%s: modulePath = %q, %v; want %q", name, got, err, tc.want)
		}
	}
	if _, err := modulePath(t.TempDir()); err == nil {
		t.Fatal("a missing go.mod must be an error")
	}
}

func TestImportBoundaries(t *testing.T) {
	type boundaryCase struct {
		name, importer, source, imported, rule string
	}
	cases := []boundaryCase{
		{"dataplane-import-fixture", "github.com/pingalert/agent-guard/internal/modules/governance/private", "invalid_dataplane_import.go", "github.com/pingalert/agent-guard/internal/modules/dataeval/leftover", "dataplane-removed"},
		{"module-shared-fixture", "github.com/pingalert/agent-guard/internal/modules/governance", "valid_module_shared.go", "", ""},
		{"shared-modules", "github.com/pingalert/agent-guard/internal/shared/kernel", "", "github.com/pingalert/agent-guard/internal/modules/governance", "shared-import"},
		{"shared-exec", "github.com/pingalert/agent-guard/internal/shared/kernel", "", "github.com/pingalert/agent-guard/internal/exec/worker", "shared-import"},
		{"exec-modules", "github.com/pingalert/agent-guard/internal/exec/worker", "", "github.com/pingalert/agent-guard/internal/modules/governance", "exec-import"},
		{"name-prefix-not-boundary", "github.com/pingalert/agent-guard/internal/shared/kernel", "", "github.com/pingalert/agent-guard/internal/modules-extra/dataeval", ""},
		{"dataeval-name-prefix", "github.com/pingalert/agent-guard/internal/modules/governance", "", "github.com/pingalert/agent-guard/internal/modules/dataevalx", ""},
		{"dataeval-name-prefix-cmd", "github.com/pingalert/agent-guard/cmd/x", "", "github.com/pingalert/agent-guard/internal/modules/dataevalx/y", ""},
		{"temporal-eval-name-prefix", "github.com/pingalert/agent-guard/cmd/x", "", "github.com/pingalert/agent-guard/internal/exec/temporal/evaluation", ""},
		{"temporal-kept-package", "github.com/pingalert/agent-guard/internal/modules/governance", "", "github.com/pingalert/agent-guard/internal/exec/temporal/hitl", ""},
	}
	for _, root := range testRemovedRoots {
		for _, importer := range []string{"github.com/pingalert/agent-guard/internal/modules/governance", "github.com/pingalert/agent-guard/cmd/x", "github.com/pingalert/agent-guard/internal/exec/hybrid"} {
			cases = append(cases, boundaryCase{"removed " + root + " from " + importer, importer, "", root, "dataplane-removed"})
		}
		cases = append(cases, boundaryCase{"removed " + root + " subpackage", "github.com/pingalert/agent-guard/internal/modules/governance/agent", "", root + "/sub", "dataplane-removed"})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var source []byte
			var err error
			if tc.source != "" {
				source, err = os.ReadFile(filepath.Join("testdata", tc.source))
				if err != nil {
					t.Fatal(err)
				}
			} else {
				source = []byte("package fixture\nimport _ \"" + tc.imported + "\"\n")
			}
			violations, err := checkFile(tc.importer, "fixture.go", source)
			if err != nil {
				t.Fatal(err)
			}
			if tc.rule == "" {
				if len(violations) != 0 {
					t.Fatalf("unexpected violations: %v", violations)
				}
				return
			}
			if len(violations) != 1 || violations[0].Imported != tc.imported || !strings.Contains(violations[0].Error(), tc.importer) || !strings.HasPrefix(violations[0].Rule, tc.rule+":") || !strings.Contains(violations[0].Error(), "github.com/pingalert/agent-guard/internal/") {
				t.Fatalf("expected importer %s, imported %s, rule %s: %v", tc.importer, tc.imported, tc.rule, violations)
			}
		})
	}
}

// writeModule writes a temporary agent-guard module with the given files (relative path -> source).
func writeModule(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	files["go.mod"] = "module " + testModule + "\n\ngo 1.27.1\n"
	for name, source := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func runImportcheck(t *testing.T, root string) (string, error) {
	t.Helper()
	output, err := exec.Command("go", "run", ".", "-root", root, "./...").CombinedOutput()
	return string(output), err
}

func TestImportBoundariesCLI(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("testdata", "invalid_dataplane_import.go"))
	if err != nil {
		t.Fatal(err)
	}
	root := writeModule(t, map[string]string{
		"internal/modules/dataeval/leftover/leftover.go":   "package leftover\n",
		"internal/modules/governance/consumer/consumer.go": strings.Replace(string(fixture), "package fixture", "package consumer", 1),
	})
	output, err := runImportcheck(t, root)
	want := "importer " + testModule + "/internal/modules/governance/consumer imports " + testModule + "/internal/modules/dataeval/leftover: dataplane-removed"
	if err == nil || !strings.Contains(output, want) {
		t.Fatalf("expected nonzero CLI boundary violation %q, err=%v output=%s", want, err, output)
	}
}

// TestImportBoundariesRemovedPackageFailsClosed: a data-plane package re-added with
// no importer fails by itself: the package rule names its directory.
func TestImportBoundariesRemovedPackageFailsClosed(t *testing.T) {
	root := writeModule(t, map[string]string{"internal/modules/dataeval/leftover/leftover.go": "package leftover\n"})
	output, err := runImportcheck(t, root)
	want := filepath.Join("internal", "modules", "dataeval", "leftover") + ": importer " + testModule + "/internal/modules/dataeval/leftover imports " + testModule + "/internal/modules/dataeval: dataplane-removed"
	if err == nil || !strings.Contains(output, want) {
		t.Fatalf("removed package must fail with its directory %q: err=%v output=%s", want, err, output)
	}
}

// TestImportBoundariesRemovedTaggedPackageFailsClosed: a data-plane package whose only
// file is build-tagged is not listed by go list; the filesystem walk names the file.
func TestImportBoundariesRemovedTaggedPackageFailsClosed(t *testing.T) {
	root := writeModule(t, map[string]string{
		"valid.go": "package fixture\n",
		"internal/modules/dataeval/leftover/x_test.go": "//go:build integration\n\npackage leftover\n",
	})
	output, err := runImportcheck(t, root)
	want := filepath.Join("internal", "modules", "dataeval", "leftover", "x_test.go") + ": importer " + testModule + "/internal/modules/dataeval/leftover imports " + testModule + "/internal/modules/dataeval: dataplane-removed"
	if err == nil || !strings.Contains(output, want) {
		t.Fatalf("tag-only removed package must fail naming its file %q: err=%v output=%s", want, err, output)
	}
}

// TestImportBoundariesTaggedImportFailsClosed: a build-tagged file of a kept package
// that imports a removed root fails, though no removed-root directory exists.
func TestImportBoundariesTaggedImportFailsClosed(t *testing.T) {
	root := writeModule(t, map[string]string{
		"internal/modules/governance/consumer/c.go":      "package consumer\n",
		"internal/modules/governance/consumer/c_test.go": "//go:build integration\n\npackage consumer\n\nimport _ \"github.com/pingalert/agent-guard/internal/exec/sandbox\"\n",
	})
	output, err := runImportcheck(t, root)
	want := "importer " + testModule + "/internal/modules/governance/consumer imports " + testModule + "/internal/exec/sandbox: dataplane-removed"
	if err == nil || !strings.Contains(output, want) {
		t.Fatalf("tagged import of a removed root must fail %q: err=%v output=%s", want, err, output)
	}
}

func TestImportBoundariesMissingPackageFailsClosed(t *testing.T) {
	command := exec.Command("go", "run", ".", "-root", filepath.Join("..", ".."), "./internal/nonexistent")
	output, err := command.CombinedOutput()
	if err == nil || !strings.Contains(string(output), "internal/nonexistent") || !strings.Contains(string(output), "go list") {
		t.Fatalf("missing package must fail with path and go list diagnostic: err=%v output=%s", err, output)
	}
}

func TestImportBoundariesEmptyPackageResultFailsClosed(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module "+testModule+"\n\ngo 1.27.1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("go", "run", ".", "-root", root, "./...")
	output, err := command.CombinedOutput()
	if err == nil || !strings.Contains(string(output), "no packages") {
		t.Fatalf("empty package scan must fail closed: err=%v output=%s", err, output)
	}
}

func TestImportBoundariesNestedInternalModuleFailsClosed(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "internal", "shared", "hidden")
	if err := os.MkdirAll(path, 0755); err != nil {
		t.Fatal(err)
	}
	for name, source := range map[string]string{
		filepath.Join(root, "go.mod"):   "module " + testModule + "\n\ngo 1.27.1\n",
		filepath.Join(root, "valid.go"): "package fixture\n",
		filepath.Join(path, "go.mod"):   "module " + testModule + "/internal/shared/hidden\n\ngo 1.27.1\n",
		filepath.Join(path, "bad.go"):   "package hidden\nimport _ \"github.com/pingalert/agent-guard/internal/modules/governance/private\"\n",
	} {
		if err := os.WriteFile(name, []byte(source), 0644); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.Command("go", "run", ".", "-root", root, "./...")
	output, err := command.CombinedOutput()
	if err == nil || !strings.Contains(string(output), "internal/shared/hidden/go.mod") || !strings.Contains(string(output), "nested Go module") {
		t.Fatalf("nested internal module must fail despite root go list skip: err=%v output=%s", err, output)
	}
}
