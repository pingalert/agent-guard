package main

import (
	"fmt"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

type violation struct {
	Importer string
	Imported string
	Rule     string
	File     string
}

func (v violation) Error() string {
	return fmt.Sprintf("%s: importer %s imports %s: %s", v.File, v.Importer, v.Imported, v.Rule)
}

func within(path, root string) bool {
	return path == root || strings.HasPrefix(path, root+"/")
}

// ruleRemoved is the rule for anything of the data plane, which left agent-guard: an
// import of a removed root, a package under one, or a Go file under one.
const ruleRemoved = "dataplane-removed: the data plane is not part of this module"

// removedRoots are the data-plane package roots deleted from agent-guard.
var removedRoots = []string{
	"github.com/pingalert/agent-guard/internal/modules/dataeval",
	"github.com/pingalert/agent-guard/internal/exec/sandbox",
	"github.com/pingalert/agent-guard/internal/exec/temporal/eval",
	"github.com/pingalert/agent-guard/internal/exec/temporal/review",
	"github.com/pingalert/agent-guard/internal/exec/temporal/publish",
	"github.com/pingalert/agent-guard/internal/exec/temporal/qualify",
	"github.com/pingalert/agent-guard/internal/exec/temporal/fixtures",
}

// removedRoot returns the removed root path is within, or "".
func removedRoot(path string) string {
	for _, root := range removedRoots {
		if within(path, root) {
			return root
		}
	}
	return ""
}

func checkFile(importer, file string, source []byte) ([]violation, error) {
	parsed, err := parser.ParseFile(token.NewFileSet(), file, source, parser.ImportsOnly)
	if err != nil {
		return nil, err
	}
	var violations []violation
	for _, item := range parsed.Imports {
		imported, err := strconv.Unquote(item.Path.Value)
		if err != nil {
			return nil, err
		}
		shared := "github.com/pingalert/agent-guard/internal/shared"
		modules := "github.com/pingalert/agent-guard/internal/modules"
		exec := "github.com/pingalert/agent-guard/internal/exec"
		rule := ""
		switch {
		case removedRoot(imported) != "":
			rule = ruleRemoved
		case within(importer, shared) && (within(imported, modules) || within(imported, exec)):
			rule = "shared-import: shared cannot import modules or exec"
		case within(importer, exec) && within(imported, modules):
			rule = "exec-import: exec cannot import modules"
		}
		if rule != "" {
			violations = append(violations, violation{Importer: importer, Imported: imported, Rule: rule, File: file})
		}
	}
	return violations, nil
}
