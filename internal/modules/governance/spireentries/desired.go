package spireentries

import (
	"errors"
	"fmt"
	"sort"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Desired derives the ClusterSPIFFEID objects the registry justifies: exactly one per active
// agent whose tenant has a runtime namespace in nsMap, never one per namespace (a single
// label-templated object would hand a retired agent's label an SVID). A tenant with no mapped
// namespace gets no objects. A malformed registry row or a duplicate agent ID is refused (the
// caller treats the whole tenant as unreadable, so nothing is created or deleted for it), and
// every derived object passes Validate before it is returned. Desired is pure.
func Desired(agents []AgentRef, nsMap NamespaceMap, cfg Config) ([]ClusterSPIFFEID, error) {
	seen := map[string]bool{}
	var out []ClusterSPIFFEID
	var refused []error
	for _, a := range agents {
		if !types.Valid(types.TenantID(a.TenantID)) || !types.Valid(types.AgentID(a.AgentID)) {
			refused = append(refused, fmt.Errorf("%w: %w", ErrRefused, ErrInvalidIdentity))
			continue
		}
		if seen[a.AgentID] {
			return nil, fmt.Errorf("%w: %s", ErrDuplicateAgent, a.AgentID)
		}
		seen[a.AgentID] = true
		ns, ok := nsMap[a.TenantID]
		if !ok {
			continue
		}
		obj := build(a.TenantID, a.AgentID, ns)
		if err := Validate(obj, nsMap, cfg); err != nil {
			refused = append(refused, err)
			continue
		}
		out = append(out, obj)
	}
	if len(refused) > 0 {
		return nil, errors.Join(refused...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Metadata.Name < out[j].Metadata.Name })
	return out, nil
}
