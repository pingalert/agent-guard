// Package temporal is the Temporal execution baseline: the workflow
// registry and plugin API that later workflow packages register through, the worker
// supervisor behind cmd/worker-temporal, and the tenant-scoped workflow starter.
//
// Registration is fail closed: a workflow is registered on the worker only when the
// exec.temporal pack AND the workflow's own pack are enabled; unknown names,
// unparseable entitlements and duplicate names are errors, never silently skipped.
package temporal

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"sync"

	"github.com/pingalert/agent-guard/internal/shared/kernel"

	sdktemporal "go.temporal.io/sdk/temporal"
)

// PackID gates every Temporal worker; each workflow is additionally gated by its own pack.
const PackID kernel.PackID = "exec.temporal"

// ServerVersion is the program-pinned Temporal Server version the worker requires.
const ServerVersion = "1.32.0"

// SearchAttributeTenantID is the keyword search attribute set on every workflow start.
const SearchAttributeTenantID = "TenantID"

// TenantIDKey is the typed key for SearchAttributeTenantID.
var TenantIDKey = sdktemporal.NewSearchAttributeKeyKeyword(SearchAttributeTenantID)

var (
	ErrInvalidWorkflow   = errors.New("temporal: invalid workflow definition")
	ErrDuplicateWorkflow = errors.New("temporal: duplicate workflow name")
	ErrUnknownWorkflow   = errors.New("temporal: unknown workflow")
	ErrEntitlementLookup = errors.New("temporal: entitlement lookup failed")
)

var workflowName = regexp.MustCompile(`^[a-z][a-z0-9-]*(\.[a-zA-Z][a-zA-Z0-9-]*)+$`)

// WorkflowDefinition is one workflow a plugin contributes.
type WorkflowDefinition struct {
	Name string        // Temporal workflow type name; unique across the worker
	Pack kernel.PackID // pack that must be enabled for the workflow to be registered/started
	Func interface{}   // workflow function
}

// Plugin is how workflow packages contribute workflows without editing the worker entrypoint.
type Plugin interface {
	Workflows() []WorkflowDefinition
}

// Registry holds every known workflow definition; entitlement filtering happens per call.
type Registry struct {
	mu   sync.RWMutex
	defs map[string]WorkflowDefinition
}

func NewRegistry() *Registry { return &Registry{defs: map[string]WorkflowDefinition{}} }

func validate(def WorkflowDefinition) error {
	if !workflowName.MatchString(def.Name) || len(def.Name) > 200 {
		return fmt.Errorf("%w: name %q", ErrInvalidWorkflow, def.Name)
	}
	if def.Pack == "" || def.Pack == PackID {
		return fmt.Errorf("%w: %s: workflow pack must be a non-empty product pack", ErrInvalidWorkflow, def.Name)
	}
	if def.Func == nil || reflect.TypeOf(def.Func).Kind() != reflect.Func {
		return fmt.Errorf("%w: %s: workflow must be a function", ErrInvalidWorkflow, def.Name)
	}
	return nil
}

// Register adds one definition; a duplicate name is an error and leaves the registry unchanged.
func (r *Registry) Register(def WorkflowDefinition) error {
	if r == nil {
		return fmt.Errorf("%w: nil registry", ErrInvalidWorkflow)
	}
	return r.add([]WorkflowDefinition{def})
}

// RegisterPlugin adds every definition of p atomically (all or none).
func (r *Registry) RegisterPlugin(p Plugin) error {
	if r == nil || p == nil || (reflect.ValueOf(p).Kind() == reflect.Ptr && reflect.ValueOf(p).IsNil()) {
		return fmt.Errorf("%w: nil registry or plugin", ErrInvalidWorkflow)
	}
	defs := p.Workflows()
	if len(defs) == 0 {
		return fmt.Errorf("%w: plugin contributes no workflows", ErrInvalidWorkflow)
	}
	return r.add(defs)
}

func (r *Registry) add(defs []WorkflowDefinition) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.defs == nil {
		r.defs = map[string]WorkflowDefinition{}
	}
	seen := map[string]bool{}
	for _, def := range defs {
		if err := validate(def); err != nil {
			return err
		}
		if _, exists := r.defs[def.Name]; exists || seen[def.Name] {
			return fmt.Errorf("%w: %s", ErrDuplicateWorkflow, def.Name)
		}
		seen[def.Name] = true
	}
	for _, def := range defs {
		r.defs[def.Name] = def
	}
	return nil
}

// Names returns every registered workflow name, sorted.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.defs))
	for name := range r.defs {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func validEntitlements(ents kernel.Entitlements) error {
	if ents == nil {
		return fmt.Errorf("%w: no entitlements", ErrEntitlementLookup)
	}
	for id, state := range ents {
		if id == "" {
			return fmt.Errorf("%w: empty pack id", ErrEntitlementLookup)
		}
		if state != kernel.PackOff && state != kernel.PackLicensed && state != kernel.PackEnabled {
			return fmt.Errorf("%w: invalid state for pack %q", ErrEntitlementLookup, id)
		}
	}
	return nil
}

// Entitled returns, sorted by name, the definitions the worker may register: requested names
// (all registered names when empty) whose pack is enabled while exec.temporal is enabled.
// An unknown or duplicate requested name, or unparseable entitlements, is an error.
func (r *Registry) Entitled(ents kernel.Entitlements, requested []string) ([]WorkflowDefinition, error) {
	if err := validEntitlements(ents); err != nil {
		return nil, err
	}
	if r == nil {
		return nil, fmt.Errorf("%w: nil registry", ErrUnknownWorkflow)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := requested
	if len(names) == 0 {
		names = make([]string, 0, len(r.defs))
		for name := range r.defs {
			names = append(names, name)
		}
	}
	seen := map[string]bool{}
	var plan []WorkflowDefinition
	for _, name := range names {
		def, ok := r.defs[name]
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrUnknownWorkflow, name)
		}
		if seen[name] {
			return nil, fmt.Errorf("%w: requested twice: %s", ErrDuplicateWorkflow, name)
		}
		seen[name] = true
		if ents[PackID] == kernel.PackEnabled && ents[def.Pack] == kernel.PackEnabled {
			plan = append(plan, def)
		}
	}
	sort.Slice(plan, func(i, j int) bool { return plan[i].Name < plan[j].Name })
	return plan, nil
}

// DesiredWorkloads is the worker replica count: 1 when at least one registered workflow is
// entitled, otherwise 0. Any lookup/validation failure yields 0 (fail closed).
func DesiredWorkloads(ents kernel.Entitlements, r *Registry) int {
	if r == nil {
		return 0
	}
	plan, err := r.Entitled(ents, nil)
	if err != nil || len(plan) == 0 {
		return 0
	}
	return 1
}
