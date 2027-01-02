package rbac

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// repoRoot is the repository root, seen from this package's directory.
const repoRoot = "../../.."

// callSite is one row of the call-site inventory (spec Scope In F): a function of a
// directory and the set of rbac.matrix.v2 actions its authorization calls name.
type callSite struct {
	inventory string // the spec inventory row
	dir       string // relative to the repository root
	function  string // Receiver.Function or Function
	actions   []string
}

// callSites is the "Pinned by CSI" column of the spec inventory, one row per function.
// I76 and I77 are conditional rows (spec Scope In J): neither task was on main
// at this change's step 0, so the task that merges second adds them.
var callSites = []callSite{
	{"I3", "internal/modules/governance/hitl", "Service.Create", []string{AgentManage}},
	{"I4", "internal/modules/governance/hitl", "Service.Get", []string{AgentManage}},
	{"I5", "internal/modules/governance/hitl", "Service.List", []string{AgentManage}},
	{"I6", "internal/modules/governance/hitl", "Service.Arguments", []string{AgentManage}},
	{"I7", "internal/modules/governance/hitl", "Service.Result", []string{AgentManage}},
	{"I8", "internal/modules/governance/hitl", "Service.decideHTTP", []string{ApprovalDecide, ApprovalDeny}},
	{"I9", "internal/modules/governance/hitl", "Service.CoApprove", []string{ApprovalDecide}},
	{"I13", "internal/modules/governance/delegation", "Service.Create", []string{DelegationGrant}},
	{"I14", "internal/modules/governance/delegation", "Service.Get", []string{AgentManage}},
	{"I14", "internal/modules/governance/delegation", "Service.List", []string{AgentManage}},
	{"I15", "internal/modules/governance/delegation", "Service.Revoke", []string{DelegationRevoke}},
	{"I18", "internal/modules/governance/riskcontext", "NewHandler", []string{AgentManage}},
	{"I19", "internal/modules/governance/riskcontext", "Service.ListProposals", []string{AgentManage}},
	{"I20", "internal/modules/governance/riskcontext", "Service.Propose", []string{AgentManage}},
	{"I21", "internal/modules/governance/riskcontext", "Service.decide", []string{RiskContextApprove, RiskContextReject}},
	{"I22", "internal/modules/governance/riskcontext", "Service.AgentTrust", []string{AgentManage}},
	{"I22", "internal/modules/governance/riskcontext", "Service.ToolBlast", []string{AgentManage}},
	{"I24", "internal/modules/governance/tool", "read", []string{AgentManage}},
	{"I24", "internal/modules/governance/tool", "Service.Get", []string{AgentManage}},
	{"I24", "internal/modules/governance/tool", "Service.ListVersions", []string{AgentManage}},
	{"I24", "internal/modules/governance/tool", "Service.GetVersion", []string{AgentManage}},
	{"I24", "internal/modules/governance/tool", "Service.GetMCPServer", []string{AgentManage}},
	{"I25", "internal/modules/governance/tool", "Service.Create", []string{ToolRegister}},
	{"I25", "internal/modules/governance/tool", "Service.Update", []string{ToolRegister}},
	{"I25", "internal/modules/governance/tool", "Service.Delete", []string{ToolRegister}},
	{"I26", "internal/modules/governance/tool", "Service.CreateVersion", []string{ToolRegister}},
	{"I27", "internal/modules/governance/tool", "Service.CreateMCPServer", []string{MCPRegister}},
	{"I29", "internal/modules/governance/a2a", "Service.Create", []string{A2AGrant}},
	{"I29", "internal/modules/governance/a2a", "Service.Revoke", []string{A2AGrant}},
	{"I30", "internal/modules/governance/a2a", "Service.Get", []string{AgentManage}},
	{"I30", "internal/modules/governance/a2a", "Service.List", []string{AgentManage}},
	{"I30", "internal/modules/governance/a2a", "Service.Coverage", []string{AgentManage}},
	{"I32", "internal/modules/governance/marketplace", "Service.ListState", []string{AgentManage}},
	{"I32", "internal/modules/governance/marketplace", "Service.Get", []string{AgentManage}},
	{"I32", "internal/modules/governance/marketplace", "Service.submit", []string{AgentManage}},
	{"I32", "internal/modules/governance/marketplace", "Service.Clone", []string{AgentManage}},
	{"I33", "internal/modules/governance/marketplace", "Service.Approve", []string{MarketplaceApprove}},
	{"I34", "internal/modules/governance/sod/policystudio", "Service.authorize", []string{AgentManage, AuditRead, ChangeRequestDecide, PolicyDraft}},
	{"I36", "internal/modules/governance/sod/policystudio", "Service.AmendDraftTx", []string{PolicyDraft}},
	{"I39", "internal/modules/governance/sod/policyadvisor", "Service.authorize", []string{AgentManage, AuditRead, PolicyDraft}},
	{"I43", "internal/modules/governance/sod", "CheckChecker", []string{BreakGlassApproveBeyondCap, ChangeRequestDecide}},
	{"I45", "internal/modules/governance/agent", "Service.authorize", []string{AgentManage}},
	{"I47", "internal/modules/governance/agent", "Service.authorizeRunRead", []string{AgentManage, AuditRead}},
	{"I48", "internal/modules/governance/agent", "sponsorAdmin", []string{AgentSponsor}},
	{"I50", "internal/modules/governance/invoke", "Gate.breakGlass", []string{AgentManage, ApprovalDecide}},
	{"I51", "internal/shared/kill", "operatorRole", []string{KillEngage}},
	{"I53", "internal/shared/directory", "authorize", []string{DirectoryRead}},
	{"I55", "cmd/control-api", "serviceGuard.wrap", []string{AuditRead}},
	{"I58", "internal/modules/governance/contextfw", "Service.authorize", []string{AgentManage}},
	{"I59", "internal/modules/governance/shadow", "Service.authorize", []string{AgentManage}},
	{"I60", "internal/modules/governance/graph", "Service.authorize", []string{AgentManage}},
	{"I61", "internal/modules/governance/verdicts", "Service.authorize", []string{AgentManage, AuditRead}},
	{"I62", "internal/modules/governance/autonomy", "NewHandler", []string{AgentManage, AuditRead}},
	{"I63", "internal/modules/governance/sre", "NewCostRollupHandler", []string{AgentManage, AuditRead}},
	{"I64", "internal/modules/governance/risk/preview", "NewHandler", []string{AgentManage}},
	{"I65", "internal/exec/runtime", "Manager.authorize", []string{AgentManage}},
	{"I66", "internal/exec/modelgw", "mayAttribute", []string{AgentManage}},
	{"I67", "internal/shared/audit/decisionlog", "Service.authorize", []string{AgentManage, AuditRead}},
	{"I68", "internal/shared/audit", "NewHandler", []string{AuditRead}},
	{"I69", "internal/shared/audit/archive", "authorize", []string{AuditRead}},
	{"I70", "internal/shared/tenancy", "Lifecycle.authorize", []string{EntitlementManage}},
	{"I71", "internal/shared/entitlement", "Store.Set", []string{EntitlementManage}},
	{"I72", "internal/modules/governance/bundle", "Service.authorize", []string{EntitlementManage}},
	{"I73", "internal/modules/governance/compliance", "Service.authorize", []string{AuditRead}},
	{"I74", "internal/modules/governance/hybrid", "Service.authorizeAdmin", []string{EntitlementManage}},
	{"I75", "internal/modules/governance/eventsub", "permitted", []string{AuditRead, EntitlementManage}},
	{"I76", "internal/shared/audit/archive", "exportPermitted", []string{AuditRead, EntitlementManage}},
	{"I77", "internal/modules/governance/trustedissuer", "Service.authorize", []string{EntitlementManage}},
	{"I78", "internal/modules/governance/agent", "mayResumeTaint", []string{KillEngage}},
	{"I79", "internal/shared/rbac/binding", "permitted", []string{AuditRead, EntitlementManage}},
	{"I80", "internal/modules/governance/shadow", "registryPermitted", []string{AgentManage, EntitlementManage}}, //
	{"I81", "internal/shared/identity", "service.manager", []string{SessionManage}},                              // console P0-3
	{"I82", "internal/shared/identity/scim", "tokenPermitted", []string{EntitlementManage}},
	{"I83", "internal/shared/rbac/rolemap", "readPermitted", []string{DirectoryRead, EntitlementManage}},
	{"I84", "internal/shared/identity/setup", "permitted", []string{EntitlementManage}}, // console P0-5
}

// retiredLiterals are the data-plane actions rbac.matrix.v2 retires.
var retiredLiterals = []string{"dataset.read", "dataset.write", "review.submit", "adjudication.publish"}

// parseDir parses the non-test .go files of dir (build-constrained files included) and fails,
// naming the file, on one that does not parse.
func parseDir(t *testing.T, fset *token.FileSet, dir string) []*ast.File {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(repoRoot, dir))
	if err != nil {
		t.Fatalf("%s: %v", dir, err)
	}
	var files []*ast.File
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(repoRoot, dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("%s/%s does not parse: %v", dir, name, err)
		}
		files = append(files, f)
	}
	return files
}

// actionConstants maps each action constant of authorizer.go to its value, read from its AST.
func actionConstants(t *testing.T) map[string]string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "authorizer.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("authorizer.go does not parse: %v", err)
	}
	out := map[string]string{}
	for _, decl := range f.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, name := range vs.Names {
				if i < len(vs.Values) {
					if value, ok := stringLit(vs.Values[i]); ok && slices.Contains(Actions(), value) {
						out[name.Name] = value
					}
				}
			}
		}
	}
	return out
}

func stringLit(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	value, err := strconv.Unquote(lit.Value)
	return value, err == nil
}

// namer resolves an argument to the action it names (spec Scope In F), within one directory.
type namer struct {
	rbacConsts map[string]string
	values     map[string]ast.Expr   // package-level const and var values of the directory
	slices     map[string][]ast.Expr // package-level slice literals of the directory
}

func newNamer(rbacConsts map[string]string, files []*ast.File) namer {
	n := namer{rbacConsts: rbacConsts, values: map[string]ast.Expr{}, slices: map[string][]ast.Expr{}}
	for _, f := range files {
		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || (gen.Tok != token.CONST && gen.Tok != token.VAR) {
				continue
			}
			for _, spec := range gen.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, name := range vs.Names {
					if i >= len(vs.Values) {
						continue
					}
					n.values[name.Name] = vs.Values[i]
					if lit, ok := vs.Values[i].(*ast.CompositeLit); ok {
						n.slices[name.Name] = lit.Elts
					}
				}
			}
		}
	}
	return n
}

// direct names a string literal in Actions() or a selector rbac.X of an action constant.
func (n namer) direct(e ast.Expr) (string, bool) {
	if value, ok := stringLit(e); ok {
		return value, slices.Contains(Actions(), value)
	}
	if sel, ok := e.(*ast.SelectorExpr); ok {
		if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "rbac" {
			value, ok := n.rbacConsts[sel.Sel.Name]
			return value, ok
		}
	}
	return "", false
}

func (n namer) name(e ast.Expr) (string, bool) {
	if value, ok := n.direct(e); ok {
		return value, true
	}
	switch x := e.(type) {
	case *ast.Ident:
		if value, ok := n.values[x.Name]; ok {
			return n.direct(value)
		}
	case *ast.IndexExpr:
		id, ok := x.X.(*ast.Ident)
		lit, isLit := x.Index.(*ast.BasicLit)
		if !ok || !isLit || lit.Kind != token.INT {
			return "", false
		}
		k, err := strconv.Atoi(lit.Value)
		elems, found := n.slices[id.Name]
		if err != nil || !found || k < 0 || k >= len(elems) {
			return "", false
		}
		return n.direct(elems[k])
	}
	return "", false
}

// authorizationCall reports whether call's callee is rbac.Allowed, rbac.AllowedScoped or a
// function or method whose name starts with authorize.
func authorizationCall(call *ast.CallExpr) (rbacAllowed, ok bool) {
	switch fun := call.Fun.(type) {
	case *ast.SelectorExpr:
		if pkg, isIdent := fun.X.(*ast.Ident); isIdent && pkg.Name == "rbac" && (fun.Sel.Name == "Allowed" || fun.Sel.Name == "AllowedScoped") {
			return true, true
		}
		return false, strings.HasPrefix(fun.Sel.Name, "authorize")
	case *ast.Ident:
		return false, strings.HasPrefix(fun.Name, "authorize")
	}
	return false, false
}

// funcName is Receiver.Function for a method (pointer and type parameters dropped) or Function.
func funcName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	typ := fn.Recv.List[0].Type
	if star, ok := typ.(*ast.StarExpr); ok {
		typ = star.X
	}
	switch x := typ.(type) {
	case *ast.IndexExpr:
		typ = x.X
	case *ast.IndexListExpr:
		typ = x.X
	}
	if id, ok := typ.(*ast.Ident); ok {
		return id.Name + "." + fn.Name.Name
	}
	return "?." + fn.Name.Name
}

// TestCallSiteInventory (spec Scope In F): each pinned function is found exactly once in
// its directory, and the actions named by the arguments of its rbac.Allowed and authorize* calls
// are exactly its row's set.
func TestCallSiteInventory(t *testing.T) {
	rbacConsts := actionConstants(t)
	type parsed struct {
		files []*ast.File
		namer namer
	}
	byDir := map[string]parsed{}
	fset := token.NewFileSet()
	for _, row := range callSites {
		p, ok := byDir[row.dir]
		if !ok {
			files := parseDir(t, fset, row.dir)
			p = parsed{files: files, namer: newNamer(rbacConsts, files)}
			byDir[row.dir] = p
		}
		var found []*ast.FuncDecl
		for _, f := range p.files {
			for _, decl := range f.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil && funcName(fn) == row.function {
					found = append(found, fn)
				}
			}
		}
		if len(found) != 1 {
			t.Errorf("%s: %s %s found %d times, want exactly once", row.inventory, row.dir, row.function, len(found))
			continue
		}
		collected := map[string]bool{}
		ast.Inspect(found[0].Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			if _, auth := authorizationCall(call); auth {
				for _, arg := range call.Args {
					if action, ok := p.namer.name(arg); ok {
						collected[action] = true
					}
				}
			}
			return true
		})
		var got []string
		for action := range collected {
			got = append(got, action)
		}
		sort.Strings(got)
		want := slices.Clone(row.actions)
		sort.Strings(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %s %s checks %v, want %v", row.inventory, row.dir, row.function, got, want)
		}
	}
}

// TestNoRetiredActionInCode: no non-test Go file under cmd/ or internal/ names a
// retired action, and outside internal/shared/rbac no string literal that is not an action is
// passed as the action of rbac.Allowed or to an authorize* call (a typo denies silently).
func TestNoRetiredActionInCode(t *testing.T) {
	fset := token.NewFileSet()
	checked := 0
	for _, top := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(repoRoot, path)
			rel = filepath.ToSlash(rel)
			f, perr := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if perr != nil {
				t.Errorf("%s does not parse: %v", rel, perr)
				return nil
			}
			checked++
			inRBAC := strings.HasPrefix(rel, "internal/shared/rbac/")
			ast.Inspect(f, func(node ast.Node) bool {
				switch x := node.(type) {
				case *ast.BasicLit:
					if value, ok := stringLit(x); ok && slices.Contains(retiredLiterals, value) {
						t.Errorf("%s:%d names retired action %q", rel, fset.Position(x.Pos()).Line, value)
					}
				case *ast.CallExpr:
					rbacAllowed, auth := authorizationCall(x)
					if !auth || inRBAC {
						return true
					}
					for i, arg := range x.Args {
						if rbacAllowed && i != 1 {
							continue
						}
						if value, ok := stringLit(arg); ok && !slices.Contains(Actions(), value) {
							t.Errorf("%s:%d passes %q, which is not an rbac.matrix.v2 action", rel, fset.Position(arg.Pos()).Line, value)
						}
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked < 100 {
		t.Fatalf("walked only %d files", checked)
	}
}

// scopedCallers are the functions that name a scoped action in an authorization call. Each
// checks binding.Covers on its resource; a new one joins this list only with its coverage check.
var scopedCallers = []string{
	"internal/modules/governance/delegation Service.Revoke",
	"internal/modules/governance/hitl Service.decideHTTP",
	"internal/modules/governance/riskcontext Service.decide",
}

// TestScopedActionsAreCovered: over every non-test Go file under cmd/ and internal/, the functions
// whose rbac.Allowed, rbac.AllowedScoped or authorize* calls name an action of ScopedActions() are exactly
// scopedCallers, and each calls a function or method named Covers or covers.
func TestScopedActionsAreCovered(t *testing.T) {
	rbacConsts := actionConstants(t)
	fset := token.NewFileSet()
	dirs := map[string]bool{}
	for _, top := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
				rel, _ := filepath.Rel(repoRoot, filepath.Dir(path))
				dirs[filepath.ToSlash(rel)] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for dir := range dirs {
		files := parseDir(t, fset, dir)
		n := newNamer(rbacConsts, files)
		for _, f := range files {
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				scoped, covers := false, false
				ast.Inspect(fn.Body, func(node ast.Node) bool {
					call, ok := node.(*ast.CallExpr)
					if !ok {
						return true
					}
					switch fun := call.Fun.(type) {
					case *ast.SelectorExpr:
						covers = covers || fun.Sel.Name == "Covers" || fun.Sel.Name == "covers"
					case *ast.Ident:
						covers = covers || fun.Name == "Covers" || fun.Name == "covers"
					}
					if _, auth := authorizationCall(call); auth {
						for _, arg := range call.Args {
							if action, ok := n.name(arg); ok && slices.Contains(ScopedActions(), action) {
								scoped = true
							}
						}
					}
					return true
				})
				if !scoped {
					continue
				}
				name := dir + " " + funcName(fn)
				got = append(got, name)
				if !covers {
					t.Errorf("%s names a scoped action and never calls Covers", name)
				}
			}
		}
	}
	sort.Strings(got)
	if !slices.Equal(got, scopedCallers) {
		t.Errorf("functions naming a scoped action = %v, want %v", got, scopedCallers)
	}
}
