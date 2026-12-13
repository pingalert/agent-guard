// Package spireentries provisions per-agent SPIRE registration entries (N4).
//
// The upstream spire-controller-manager turns ClusterSPIFFEID objects of class
// agent-guard into SPIRE entries. This package derives exactly one ClusterSPIFFEID per active
// agent of the governance agent registry, bound to its tenant's runtime namespace, its own
// ServiceAccount (agent-<agent_id>) and its own pod label (agentguard.pingalert.io/agent-id), and
// creates, updates and deletes those objects over plain HTTP against the Kubernetes API
// (kubeclient.go; no client-go). Anything the registry does not justify is refused,
// and objects without the managed-by label or the agent-guard-agent- name prefix (including
// agent-guard-platform-* objects) are never written.
//
// It imports nothing from internal/exec.
package spireentries

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"sort"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Object identity and the §2 spec constants.
const (
	APIVersion       = "spire.spiffe.io/v1alpha1"
	Kind             = "ClusterSPIFFEID"
	NamePrefix       = "agent-guard-agent-"
	ManagedByLabel   = "agentguard.pingalert.io/managed-by"
	ManagedByValue   = "agent-spire-entries"
	TenantLabel      = "agentguard.pingalert.io/tenant-id"
	AgentLabel       = "agentguard.pingalert.io/agent-id"
	ClassName        = "agent-guard"
	NamespaceNameKey = "kubernetes.io/metadata.name"
	X509TTL          = "600s"
	JWTTTL           = "300s"
	// SVIDTTLCap is the verifier's long-lived-credential cap; both TTLs stay inside it.
	SVIDTTLCap = 900 * time.Second
)

// Errors. Every refusal matches ErrRefused.
var (
	ErrRefused         = errors.New("spireentries: object refused (not justified by the registry and namespace map)")
	ErrNamespaceMap    = errors.New("spireentries: invalid tenant namespace map")
	ErrDuplicateAgent  = errors.New("spireentries: agent listed twice")
	ErrInvalidIdentity = errors.New("spireentries: tenant or agent ID is not a canonical UUIDv7")
)

// AgentRef is one active agent of the governance registry.
type AgentRef struct {
	TenantID string
	AgentID  string
}

// NamespaceMap is the closed, boot-validated tenant_id -> runtime namespace map.
type NamespaceMap map[string]string

// Config is the writer's static configuration.
type Config struct {
	// ReleaseNamespace is the platform's own namespace; it is never a tenant runtime namespace.
	ReleaseNamespace string
}

// LabelSelector is the Kubernetes label selector subset the CRD accepts.
type LabelSelector struct {
	MatchLabels      map[string]string          `json:"matchLabels,omitempty"`
	MatchExpressions []LabelSelectorRequirement `json:"matchExpressions,omitempty"`
}

// LabelSelectorRequirement is one selector expression.
type LabelSelectorRequirement struct {
	Key      string   `json:"key"`
	Operator string   `json:"operator"`
	Values   []string `json:"values,omitempty"`
}

// Spec is every field of the v0.7.0 ClusterSPIFFEID spec (vendored CRD), so a decoded object
// is compared in full: a field the writer never sets must be zero.
type Spec struct {
	ClassName                 string         `json:"className,omitempty"`
	SPIFFEIDTemplate          string         `json:"spiffeIDTemplate"`
	NamespaceSelector         *LabelSelector `json:"namespaceSelector,omitempty"`
	PodSelector               *LabelSelector `json:"podSelector,omitempty"`
	WorkloadSelectorTemplates []string       `json:"workloadSelectorTemplates,omitempty"`
	TTL                       string         `json:"ttl,omitempty"`
	JWTTTL                    string         `json:"jwtTtl,omitempty"`
	Hint                      string         `json:"hint,omitempty"`
	DNSNameTemplates          []string       `json:"dnsNameTemplates,omitempty"`
	FederatesWith             []string       `json:"federatesWith,omitempty"`
	Admin                     bool           `json:"admin,omitempty"`
	Downstream                bool           `json:"downstream,omitempty"`
	AutoPopulateDNSNames      bool           `json:"autoPopulateDNSNames,omitempty"`
	Fallback                  bool           `json:"fallback,omitempty"`
}

// ObjectMeta is the metadata the writer reads and writes. The remaining server-set fields are
// listed so a strict decode accepts a real API object; their values are ignored.
type ObjectMeta struct {
	Name                       string            `json:"name"`
	Labels                     map[string]string `json:"labels,omitempty"`
	ResourceVersion            string            `json:"resourceVersion,omitempty"`
	Annotations                map[string]string `json:"annotations,omitempty"`
	UID                        string            `json:"uid,omitempty"`
	Generation                 int64             `json:"generation,omitempty"`
	CreationTimestamp          string            `json:"creationTimestamp,omitempty"`
	DeletionTimestamp          string            `json:"deletionTimestamp,omitempty"`
	DeletionGracePeriodSeconds *int64            `json:"deletionGracePeriodSeconds,omitempty"`
	Finalizers                 []string          `json:"finalizers,omitempty"`
	OwnerReferences            json.RawMessage   `json:"ownerReferences,omitempty"`
	ManagedFields              json.RawMessage   `json:"managedFields,omitempty"`
	GenerateName               string            `json:"generateName,omitempty"`
	Namespace                  string            `json:"namespace,omitempty"`
	SelfLink                   string            `json:"selfLink,omitempty"`
}

// ClusterSPIFFEID is the spire-controller-manager object (cluster-scoped).
type ClusterSPIFFEID struct {
	APIVersion string          `json:"apiVersion"`
	Kind       string          `json:"kind"`
	Metadata   ObjectMeta      `json:"metadata"`
	Spec       Spec            `json:"spec"`
	Status     json.RawMessage `json:"status,omitempty"`
}

var (
	dnsLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	reserved = map[string]bool{"kube-system": true, "kube-public": true}
)

// ParseNamespaceMap strictly decodes the SPIRE_ENTRIES_TENANT_NAMESPACES_FILE content: one JSON
// object of canonical UUIDv7 tenant IDs to DNS-label namespaces. Duplicate keys, a namespace
// shared by two tenants, a reserved namespace (kube-system, kube-public, the release
// namespace) and anything else malformed are boot errors.
func ParseNamespaceMap(raw []byte, cfg Config) (NamespaceMap, error) {
	if !dnsLabel.MatchString(cfg.ReleaseNamespace) {
		return nil, fmt.Errorf("%w: the release namespace is not a DNS label", ErrNamespaceMap)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, fmt.Errorf("%w: not a JSON object", ErrNamespaceMap)
	}
	out := NamespaceMap{}
	owner := map[string]string{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: malformed", ErrNamespaceMap)
		}
		tenant, _ := keyTok.(string)
		var ns string
		if err := dec.Decode(&ns); err != nil {
			return nil, fmt.Errorf("%w: every namespace must be a string", ErrNamespaceMap)
		}
		if _, dup := out[tenant]; dup {
			return nil, fmt.Errorf("%w: tenant %s listed twice", ErrNamespaceMap, tenant)
		}
		if !types.Valid(types.TenantID(tenant)) {
			return nil, fmt.Errorf("%w: key %q is not a canonical UUIDv7 tenant ID", ErrNamespaceMap, tenant)
		}
		if !dnsLabel.MatchString(ns) {
			return nil, fmt.Errorf("%w: namespace %q is not a DNS label", ErrNamespaceMap, ns)
		}
		if reserved[ns] || ns == cfg.ReleaseNamespace {
			return nil, fmt.Errorf("%w: namespace %q is reserved", ErrNamespaceMap, ns)
		}
		if other, shared := owner[ns]; shared {
			return nil, fmt.Errorf("%w: namespace %q is mapped to tenants %s and %s", ErrNamespaceMap, ns, other, tenant)
		}
		owner[ns] = tenant
		out[tenant] = ns
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, fmt.Errorf("%w: malformed", ErrNamespaceMap)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data", ErrNamespaceMap)
	}
	return out, nil
}

// Tenants returns the mapped tenants in a stable order.
func (m NamespaceMap) Tenants() []string {
	out := make([]string, 0, len(m))
	for tenant := range m {
		out = append(out, tenant)
	}
	sort.Strings(out)
	return out
}

// ObjectName is the object name of an agent.
func ObjectName(agentID string) string { return NamePrefix + agentID }

// ServiceAccountName is the agent runtime pod's required ServiceAccount.
func ServiceAccountName(agentID string) string { return "agent-" + agentID }

// build is the §2 object for one agent in namespace ns. Tenant and agent IDs are written
// literally; nothing is taken from pod metadata.
func build(tenantID, agentID, ns string) ClusterSPIFFEID {
	return ClusterSPIFFEID{
		APIVersion: APIVersion,
		Kind:       Kind,
		Metadata: ObjectMeta{
			Name:   ObjectName(agentID),
			Labels: map[string]string{ManagedByLabel: ManagedByValue, TenantLabel: tenantID},
		},
		Spec: Spec{
			ClassName:                 ClassName,
			SPIFFEIDTemplate:          "spiffe://{{ .TrustDomain }}/tenant/" + tenantID + "/agent/" + agentID,
			NamespaceSelector:         &LabelSelector{MatchLabels: map[string]string{NamespaceNameKey: ns}},
			PodSelector:               &LabelSelector{MatchLabels: map[string]string{AgentLabel: agentID}},
			WorkloadSelectorTemplates: []string{"k8s:sa:" + ServiceAccountName(agentID)},
			TTL:                       X509TTL,
			JWTTTL:                    JWTTTL,
			Hint:                      "agent-guard:agent:" + tenantID + ":" + agentID,
		},
	}
}

// Managed reports whether the writer may touch an object with this name and these labels: the
// agent-guard-agent- prefix AND the managed-by label. Everything else (platform objects,
// hand-made objects) is never created, updated or deleted.
func Managed(name string, labels map[string]string) bool {
	return len(name) > len(NamePrefix) && name[:len(NamePrefix)] == NamePrefix && labels[ManagedByLabel] == ManagedByValue
}

// Validate is the refusal check applied before any write: obj must be exactly the §2 object
// for the agent its name names, the tenant its label names, and that tenant's mapped runtime
// namespace. Any other SPIFFE ID, namespace, selector, TTL or extra field is ErrRefused.
func Validate(obj ClusterSPIFFEID, nsMap NamespaceMap, cfg Config) error {
	if !Managed(obj.Metadata.Name, obj.Metadata.Labels) {
		return fmt.Errorf("%w: %q is not a managed agent object", ErrRefused, obj.Metadata.Name)
	}
	agentID := obj.Metadata.Name[len(NamePrefix):]
	tenantID := obj.Metadata.Labels[TenantLabel]
	if !types.Valid(types.TenantID(tenantID)) || !types.Valid(types.AgentID(agentID)) {
		return fmt.Errorf("%w: %w", ErrRefused, ErrInvalidIdentity)
	}
	ns, ok := nsMap[tenantID]
	if !ok {
		return fmt.Errorf("%w: tenant %s has no runtime namespace", ErrRefused, tenantID)
	}
	if !dnsLabel.MatchString(ns) || reserved[ns] || ns == cfg.ReleaseNamespace {
		return fmt.Errorf("%w: namespace %q is not a tenant runtime namespace", ErrRefused, ns)
	}
	want := build(tenantID, agentID, ns)
	if obj.APIVersion != want.APIVersion || obj.Kind != want.Kind || !reflect.DeepEqual(obj.Metadata.Labels, want.Metadata.Labels) {
		return fmt.Errorf("%w: %s identity or labels differ from the registry", ErrRefused, obj.Metadata.Name)
	}
	if !SpecEqual(obj.Spec, want.Spec) {
		return fmt.Errorf("%w: %s spec (SPIFFE ID, namespace, selectors or TTL) is outside the agent contract", ErrRefused, obj.Metadata.Name)
	}
	return nil
}

// SpecEqual compares two specs field by field; TTLs compare as durations (the API server may
// return an equivalent spelling).
func SpecEqual(a, b Spec) bool {
	if !sameDuration(a.TTL, b.TTL) || !sameDuration(a.JWTTTL, b.JWTTTL) {
		return false
	}
	a.TTL, b.TTL, a.JWTTTL, b.JWTTTL = "", "", "", ""
	return reflect.DeepEqual(normalize(a), normalize(b))
}

func sameDuration(a, b string) bool {
	if a == b {
		return true
	}
	da, errA := time.ParseDuration(a)
	db, errB := time.ParseDuration(b)
	return errA == nil && errB == nil && da == db
}

// normalize maps empty slices and maps to nil so a decoded [] equals an omitted field.
func normalize(s Spec) Spec {
	sel := func(l *LabelSelector) *LabelSelector {
		if l == nil {
			return nil
		}
		out := *l
		if len(out.MatchLabels) == 0 {
			out.MatchLabels = nil
		}
		if len(out.MatchExpressions) == 0 {
			out.MatchExpressions = nil
		}
		return &out
	}
	s.NamespaceSelector, s.PodSelector = sel(s.NamespaceSelector), sel(s.PodSelector)
	for _, p := range []*[]string{&s.WorkloadSelectorTemplates, &s.DNSNameTemplates, &s.FederatesWith} {
		if len(*p) == 0 {
			*p = nil
		}
	}
	return s
}
