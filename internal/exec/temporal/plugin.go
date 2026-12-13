package temporal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/api/operatorservice/v1"
	"go.temporal.io/api/serviceerror"
	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/client"
	sdktemporal "go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"
	"google.golang.org/protobuf/types/known/durationpb"
)

var (
	ErrVersionMismatch        = errors.New("temporal: server version mismatch")
	ErrNamespaceMissing       = errors.New("temporal: namespace missing")
	ErrSearchAttributeMissing = errors.New("temporal: TenantID keyword search attribute missing")
	ErrNotReady               = errors.New("temporal: worker not ready")
	ErrTenantMismatch         = errors.New("temporal: workflow input tenant does not match authenticated tenant")
	ErrWorkflowNotEntitled    = errors.New("temporal: workflow not entitled")
	ErrInvalidWorkflowID      = errors.New("temporal: invalid workflow id")
)

// environments are the canonical topologies that run a Temporal worker (airgap is excluded).
var environments = map[string]bool{"local": true, "ci": true, "staging": true, "prod-saas": true, "dedicated": true, "hybrid-control": true, "hybrid-dp": true}

// NamespaceFor returns the isolated namespace of one environment: platform-<environment>.
// The namespace is derived, never free-form, so environments cannot share one.
func NamespaceFor(environment string) (string, error) {
	if !environments[environment] {
		return "", fmt.Errorf("%w: unsupported environment %q", ErrNamespaceMissing, environment)
	}
	return "platform-" + environment, nil
}

// Inspector reads the server facts the worker must verify before polling.
type Inspector interface {
	ServerVersion(ctx context.Context) (string, error)
	NamespaceRegistered(ctx context.Context, namespace string) (bool, error)
	SearchAttributes(ctx context.Context, namespace string) (map[string]enumspb.IndexedValueType, error)
}

// Preflight fails closed unless the server runs exactly the expected version, the namespace is
// registered, and TenantID is a keyword search attribute in it.
func Preflight(ctx context.Context, in Inspector, namespace, expectedVersion string) error {
	if in == nil {
		return fmt.Errorf("%w: no inspector", ErrVersionMismatch)
	}
	version, err := in.ServerVersion(ctx)
	if err != nil {
		return fmt.Errorf("%w: version lookup: %v", ErrVersionMismatch, err)
	}
	if version != expectedVersion {
		return fmt.Errorf("%w: server %q, required %q", ErrVersionMismatch, version, expectedVersion)
	}
	ok, err := in.NamespaceRegistered(ctx, namespace)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrNamespaceMissing, namespace, err)
	}
	if !ok {
		return fmt.Errorf("%w: %s", ErrNamespaceMissing, namespace)
	}
	attrs, err := in.SearchAttributes(ctx, namespace)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSearchAttributeMissing, err)
	}
	if attrs[SearchAttributeTenantID] != enumspb.INDEXED_VALUE_TYPE_KEYWORD {
		return ErrSearchAttributeMissing
	}
	return nil
}

// Poller is the subset of the SDK worker.Worker the supervisor drives.
type Poller interface {
	RegisterWorkflowWithOptions(w interface{}, options workflow.RegisterOptions)
	Start() error
	Stop()
}

// Supervisor keeps exactly one worker polling for the currently entitled workflow plan and
// reports readiness. Any failure (entitlement lookup, unknown workflow, preflight) stops
// polling and leaves the worker unready; a pack switched off stops polling (a clean idle
// state) before the chart scales the Deployment to zero. It never terminates or deletes
// workflows, so histories remain for re-enable or authorized termination.
type Supervisor struct {
	Registry        *Registry
	Workflows       []string // requested names; empty means every registered workflow
	Namespace       string
	ExpectedVersion string // defaults to ServerVersion
	Inspector       Inspector
	Entitlements    func(context.Context) (kernel.Entitlements, error)
	NewPoller       func() (Poller, error)
	Ticks           <-chan struct{} // each receive triggers a reconcile
	Reconciled      chan<- error    // optional: receives each Run reconcile result
	Logger          *slog.Logger

	mu      sync.Mutex
	poller  Poller
	planKey string
	ready   atomic.Bool
}

// Ready reports whether the worker is polling a verified, entitled plan.
func (s *Supervisor) Ready() bool { return s.ready.Load() }

func (s *Supervisor) stopLocked() {
	s.ready.Store(false)
	if s.poller != nil {
		s.poller.Stop()
		s.poller, s.planKey = nil, ""
	}
}

// Stop stops polling and drops readiness.
func (s *Supervisor) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked()
}

// Reconcile evaluates entitlements and server state once and converges the worker.
func (s *Supervisor) Reconcile(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Entitlements == nil {
		s.stopLocked()
		return fmt.Errorf("%w: no entitlement source", ErrEntitlementLookup)
	}
	ents, err := s.Entitlements(ctx)
	if err != nil {
		s.stopLocked()
		if errors.Is(err, ErrEntitlementLookup) {
			return err
		}
		return fmt.Errorf("%w: %v", ErrEntitlementLookup, err)
	}
	plan, err := s.Registry.Entitled(ents, s.Workflows)
	if err != nil {
		s.stopLocked()
		return err
	}
	if len(plan) == 0 {
		s.stopLocked()
		return nil
	}
	expected := s.ExpectedVersion
	if expected == "" {
		expected = ServerVersion
	}
	if err := Preflight(ctx, s.Inspector, s.Namespace, expected); err != nil {
		s.stopLocked()
		return err
	}
	names := make([]string, len(plan))
	for i, def := range plan {
		names[i] = def.Name
	}
	key := strings.Join(names, "\n")
	if s.poller != nil && key == s.planKey {
		s.ready.Store(true)
		return nil
	}
	s.stopLocked()
	if s.NewPoller == nil {
		return fmt.Errorf("%w: no worker factory", ErrNotReady)
	}
	p, err := s.NewPoller()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotReady, err)
	}
	for _, def := range plan {
		p.RegisterWorkflowWithOptions(def.Func, workflow.RegisterOptions{Name: def.Name})
	}
	if err := p.Start(); err != nil {
		p.Stop()
		return fmt.Errorf("%w: %v", ErrNotReady, err)
	}
	s.poller, s.planKey = p, key
	s.ready.Store(true)
	return nil
}

// Run reconciles immediately and on every tick until ctx is done, then stops polling.
func (s *Supervisor) Run(ctx context.Context) error {
	defer s.Stop()
	step := func() {
		err := s.Reconcile(ctx)
		if err != nil && s.Logger != nil {
			s.Logger.Warn("temporal worker not ready", "reason", err.Error())
		}
		if s.Reconciled != nil {
			select {
			case s.Reconciled <- err:
			case <-ctx.Done():
			}
		}
	}
	step()
	for {
		select {
		case <-ctx.Done():
			return nil
		case _, ok := <-s.Ticks:
			if !ok {
				return nil
			}
			step()
		}
	}
}

// WorkflowExecutor is satisfied by client.Client.
type WorkflowExecutor interface {
	ExecuteWorkflow(ctx context.Context, options client.StartWorkflowOptions, workflow interface{}, args ...interface{}) (client.WorkflowRun, error)
}

// TenantInput is implemented by every workflow input: it names the tenant it belongs to.
type TenantInput interface {
	WorkflowTenantID() string
}

var workflowIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$`)

// Starter is the only sanctioned way to start platform workflows: the tenant comes from the
// authenticated context, must match the input, and is set as the TenantID search attribute;
// the workflow must be entitled at start time.
type Starter struct {
	Executor     WorkflowExecutor
	TaskQueue    string
	Registry     *Registry
	Entitlements func(context.Context) (kernel.Entitlements, error)
}

func (s Starter) Start(ctx context.Context, workflowName, workflowID string, input TenantInput) (client.WorkflowRun, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return nil, tenancy.ErrTenantContextRequired
	}
	if input == nil || input.WorkflowTenantID() != scope.TenantID {
		return nil, ErrTenantMismatch
	}
	if !workflowIDPattern.MatchString(workflowID) {
		return nil, ErrInvalidWorkflowID
	}
	if s.Entitlements == nil {
		return nil, ErrEntitlementLookup
	}
	ents, err := s.Entitlements(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEntitlementLookup, err)
	}
	plan, err := s.Registry.Entitled(ents, []string{workflowName})
	if err != nil {
		return nil, err
	}
	if len(plan) != 1 {
		return nil, ErrWorkflowNotEntitled
	}
	if s.Executor == nil || s.TaskQueue == "" {
		return nil, ErrNotReady
	}
	return s.Executor.ExecuteWorkflow(ctx, client.StartWorkflowOptions{
		ID:                    scope.TenantID + "/" + workflowID,
		TaskQueue:             s.TaskQueue,
		TypedSearchAttributes: sdktemporal.NewSearchAttributes(TenantIDKey.ValueSet(scope.TenantID)),
	}, workflowName, input)
}

const maxEntitlementFile = 64 << 10

// EntitlementFile reads trusted boot entitlements (a mounted ConfigMap: a JSON object of
// pack id to state) on every call. Anything it cannot parse exactly is ErrEntitlementLookup.
func EntitlementFile(path string) func(context.Context) (kernel.Entitlements, error) {
	return func(context.Context) (kernel.Entitlements, error) {
		f, err := os.Open(path) // #nosec G304 -- path is the operator-configured entitlements ConfigMap file, not request input
		if err != nil {
			return nil, fmt.Errorf("%w: open", ErrEntitlementLookup)
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, maxEntitlementFile+1))
		if err != nil || len(raw) > maxEntitlementFile {
			return nil, fmt.Errorf("%w: read", ErrEntitlementLookup)
		}
		return parseEntitlements(raw)
	}
}

func parseEntitlements(raw []byte) (kernel.Entitlements, error) {
	bad := fmt.Errorf("%w: malformed entitlements", ErrEntitlementLookup)
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, bad
	}
	ents := kernel.Entitlements{}
	for dec.More() {
		k, err := dec.Token()
		key, ok := k.(string)
		if err != nil || !ok || key == "" {
			return nil, bad
		}
		v, err := dec.Token()
		state, ok := v.(string)
		if err != nil || !ok {
			return nil, bad
		}
		if _, dup := ents[kernel.PackID(key)]; dup {
			return nil, bad
		}
		ents[kernel.PackID(key)] = kernel.PackState(state)
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, bad
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, bad
	}
	if err := validEntitlements(ents); err != nil {
		return nil, err
	}
	return ents, nil
}

// NewInspector adapts an SDK client to Inspector.
func NewInspector(c client.Client, namespaces client.NamespaceClient) Inspector {
	return clientInspector{c: c, ns: namespaces}
}

type clientInspector struct {
	c  client.Client
	ns client.NamespaceClient
}

func (i clientInspector) ServerVersion(ctx context.Context) (string, error) {
	resp, err := i.c.WorkflowService().GetSystemInfo(ctx, &workflowservice.GetSystemInfoRequest{})
	if err != nil {
		return "", err
	}
	return resp.GetServerVersion(), nil
}

func (i clientInspector) NamespaceRegistered(ctx context.Context, namespace string) (bool, error) {
	_, err := i.ns.Describe(ctx, namespace)
	var notFound *serviceerror.NamespaceNotFound
	if errors.As(err, &notFound) {
		return false, nil
	}
	return err == nil, err
}

func (i clientInspector) SearchAttributes(ctx context.Context, namespace string) (map[string]enumspb.IndexedValueType, error) {
	resp, err := i.c.OperatorService().ListSearchAttributes(ctx, &operatorservice.ListSearchAttributesRequest{Namespace: namespace})
	if err != nil {
		return nil, err
	}
	return resp.GetCustomAttributes(), nil
}

// Bootstrap idempotently registers the environment namespace and the TenantID keyword search
// attribute, retrying (bounded) while the new namespace propagates. It only creates; it never
// updates or deletes existing namespaces, attributes or workflows.
func Bootstrap(ctx context.Context, c client.Client, namespaces client.NamespaceClient, namespace string, retention time.Duration, attempts int, wait time.Duration) error {
	err := namespaces.Register(ctx, &workflowservice.RegisterNamespaceRequest{
		Namespace:                        namespace,
		WorkflowExecutionRetentionPeriod: durationpb.New(retention),
	})
	var exists *serviceerror.NamespaceAlreadyExists
	if err != nil && !errors.As(err, &exists) {
		return fmt.Errorf("%w: register %s: %v", ErrNamespaceMissing, namespace, err)
	}
	in := NewInspector(c, namespaces)
	var last error
	for attempt := 0; attempt < attempts; attempt++ {
		attrs, err := in.SearchAttributes(ctx, namespace)
		if err == nil {
			switch attrs[SearchAttributeTenantID] {
			case enumspb.INDEXED_VALUE_TYPE_KEYWORD:
				// The frontend's namespace cache must also map the attribute before starts
				// that set it succeed; a TenantID visibility query proves the mapping is live.
				_, err = c.ListWorkflow(ctx, &workflowservice.ListWorkflowExecutionsRequest{
					Namespace: namespace,
					PageSize:  1,
					Query:     SearchAttributeTenantID + " = '00000000-0000-7000-8000-000000000000'",
				})
				if err == nil {
					return nil
				}
			case enumspb.INDEXED_VALUE_TYPE_UNSPECIFIED:
				_, err = c.OperatorService().AddSearchAttributes(ctx, &operatorservice.AddSearchAttributesRequest{
					Namespace:        namespace,
					SearchAttributes: map[string]enumspb.IndexedValueType{SearchAttributeTenantID: enumspb.INDEXED_VALUE_TYPE_KEYWORD},
				})
			default:
				return fmt.Errorf("%w: TenantID exists with another type", ErrSearchAttributeMissing)
			}
		}
		last = err
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	return fmt.Errorf("%w: %v", ErrSearchAttributeMissing, last)
}
