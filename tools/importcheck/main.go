package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// modulePath reads the module path from root/go.mod, so the check holds under any module name (the public
// export rewrites it).
func modulePath(root string) (string, error) {
	raw, err := fs.ReadFile(os.DirFS(root), "go.mod")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if comment := strings.Index(line, "//"); comment >= 0 {
			line = line[:comment]
		}
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "module" {
			return strings.Trim(fields[1], "\"`"), nil
		}
	}
	return "", fmt.Errorf("%s has no module line", filepath.Join(root, "go.mod"))
}

// importerPath is the import path of the package in the directory relativeDir of the module.
func importerPath(module, relativeDir string) string {
	return module + "/" + relativeDir
}

func checkPackages(root string, patterns []string) ([]violation, error) {
	var violations []violation
	module, err := modulePath(root)
	if err != nil {
		return nil, err
	}
	internal := filepath.Join(root, "internal")
	if _, err := os.Stat(internal); err == nil {
		// The walk reads no file: a nested go.mod fails closed, and every .go file under a removed
		// data-plane root (any build tag, testdata, _ and . directories included) is a violation.
		err = filepath.WalkDir(internal, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			if entry.Name() == "go.mod" && !entry.IsDir() {
				return fmt.Errorf("unsupported nested Go module %s", filepath.ToSlash(relative))
			}
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".go") {
				importer := importerPath(module, filepath.ToSlash(filepath.Dir(relative)))
				if removed := removedRoot(importer); removed != "" {
					violations = append(violations, violation{Importer: importer, Imported: removed, Rule: ruleRemoved, File: path})
				}
			}
			return nil
		})
		if err != nil {
			return violations, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	args := append([]string{"list", "-e", "-mod=readonly", "-json"}, patterns...)
	command := exec.Command("go", args...) // #nosec G204 -- dev/CI tool; fixed `go list` argv with the caller's package patterns, no shell
	command.Dir = root
	output, err := command.Output()
	if err != nil {
		return violations, fmt.Errorf("go list: %w", err)
	}
	var packageErrors []string
	packages := 0
	decoder := json.NewDecoder(bytes.NewReader(output))
	for {
		var pkg struct {
			ImportPath     string
			Dir            string
			GoFiles        []string
			CgoFiles       []string
			TestGoFiles    []string
			XTestGoFiles   []string
			IgnoredGoFiles []string
			Incomplete     bool
			Error          *struct{ Err string }
			DepsErrors     []struct{ Err string }
		}
		if err := decoder.Decode(&pkg); err == io.EOF {
			break
		} else if err != nil {
			return violations, fmt.Errorf("decode go list: %w", err)
		}
		packages++
		if pkg.Error != nil {
			packageErrors = append(packageErrors, fmt.Sprintf("go list %s: %s", pkg.ImportPath, pkg.Error.Err))
		}
		for _, dep := range pkg.DepsErrors {
			packageErrors = append(packageErrors, fmt.Sprintf("go list %s: %s", pkg.ImportPath, dep.Err))
		}
		if pkg.Incomplete && pkg.Error == nil && len(pkg.DepsErrors) == 0 {
			packageErrors = append(packageErrors, fmt.Sprintf("go list %s: incomplete package", pkg.ImportPath))
		}
		// A package under a removed root is a violation by itself, even with no importer.
		if removed := removedRoot(pkg.ImportPath); removed != "" {
			violations = append(violations, violation{Importer: pkg.ImportPath, Imported: removed, Rule: ruleRemoved, File: pkg.Dir})
		}
		files := append(append(append(pkg.GoFiles, pkg.CgoFiles...), pkg.TestGoFiles...), pkg.XTestGoFiles...)
		// Build-tagged files (IgnoredGoFiles) are checked for data-plane imports only; the
		// shared-import and exec-import rules keep the untagged file set.
		untagged := len(files)
		files = append(files, pkg.IgnoredGoFiles...)
		for index, name := range files {
			path := filepath.Join(pkg.Dir, name)
			source, err := os.ReadFile(path) // #nosec G304 -- dev/CI tool; path is a source file that `go list` reported for a package
			if err != nil {
				return violations, err
			}
			found, err := checkFile(pkg.ImportPath, path, source)
			if err != nil {
				return violations, err
			}
			for _, item := range found {
				if index < untagged || item.Rule == ruleRemoved {
					violations = append(violations, item)
				}
			}
		}
	}
	if packages == 0 {
		return violations, fmt.Errorf("go list %s: no packages returned", strings.Join(patterns, " "))
	}
	if len(packageErrors) > 0 {
		return violations, fmt.Errorf("%s", strings.Join(packageErrors, "\n"))
	}
	return violations, nil
}

func main() {
	root := flag.String("root", ".", "module directory to inspect")
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: importcheck [-root directory] ./...")
		os.Exit(2)
	}
	violations, err := checkPackages(*root, flag.Args())
	for _, item := range violations {
		fmt.Fprintln(os.Stderr, item)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if len(violations) > 0 {
		os.Exit(1)
	}
}
