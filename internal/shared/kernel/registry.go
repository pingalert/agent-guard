package kernel

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

type Registry struct {
	Packs        []Pack
	Entitlements Entitlements
}

type Resolution struct {
	Order            []PackID
	Enabled          []PackID
	Digest           string
	Routes           []string
	UI               []string
	Workflows        []string
	Consumers        []string
	DesiredWorkloads []Workload
}

// Resolve validates the whole DAG before calling any pack registration method.
func (r Registry) Resolve() (Resolution, error) {
	packs := make(map[PackID]Pack, len(r.Packs))
	ids := make([]PackID, 0, len(r.Packs))
	for _, pack := range r.Packs {
		if pack == nil || pack.ID() == "" {
			return Resolution{}, fmt.Errorf("pack ID must be nonempty")
		}
		id := pack.ID()
		if _, exists := packs[id]; exists {
			return Resolution{}, fmt.Errorf("duplicate pack ID %q", id)
		}
		packs[id] = pack
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for id, state := range r.Entitlements {
		if _, exists := packs[id]; !exists {
			return Resolution{}, fmt.Errorf("unknown entitlement pack %q", id)
		}
		if state != PackOff && state != PackLicensed && state != PackEnabled {
			return Resolution{}, fmt.Errorf("invalid state %q for pack %q", state, id)
		}
	}
	dependencies := make(map[PackID][]PackID, len(packs))
	for _, id := range ids {
		deps := append([]PackID(nil), packs[id].Dependencies()...)
		sort.Slice(deps, func(i, j int) bool { return deps[i] < deps[j] })
		for i, dep := range deps {
			if _, exists := packs[dep]; !exists {
				return Resolution{}, fmt.Errorf("pack %q: missing dependency %q", id, dep)
			}
			if i > 0 && dep == deps[i-1] {
				return Resolution{}, fmt.Errorf("pack %q: duplicate dependency %q", id, dep)
			}
		}
		dependencies[id] = deps
	}
	colors := make(map[PackID]uint8, len(packs))
	order := make([]PackID, 0, len(packs))
	var visit func(PackID) error
	visit = func(id PackID) error {
		if colors[id] == 1 {
			return fmt.Errorf("pack dependency cycle at %q", id)
		}
		if colors[id] == 2 {
			return nil
		}
		colors[id] = 1
		for _, dep := range dependencies[id] {
			if err := visit(dep); err != nil {
				return err
			}
		}
		colors[id] = 2
		order = append(order, id)
		return nil
	}
	for _, id := range ids {
		if err := visit(id); err != nil {
			return Resolution{}, err
		}
	}
	for _, id := range order {
		if r.Entitlements[id] != PackEnabled {
			continue
		}
		for _, dep := range dependencies[id] {
			if r.Entitlements[dep] != PackEnabled {
				state := r.Entitlements[dep]
				if state == "" {
					state = PackOff
				}
				return Resolution{}, fmt.Errorf("enabled pack %q: dependency %q is %s", id, dep, state)
			}
		}
	}
	var graph strings.Builder
	result := Resolution{Order: order}
	for _, id := range order {
		fmt.Fprintf(&graph, "%s:%s:%s\n", id, r.Entitlements[id], strings.Join(packIDs(dependencies[id]), ","))
		if r.Entitlements[id] != PackEnabled {
			continue
		}
		registration := new(Registration)
		packs[id].Register(registration)
		result.Enabled = append(result.Enabled, id)
		result.Routes = append(result.Routes, registration.Routes...)
		result.UI = append(result.UI, registration.UI...)
		result.Workflows = append(result.Workflows, registration.Workflows...)
		result.Consumers = append(result.Consumers, registration.Consumers...)
		result.DesiredWorkloads = append(result.DesiredWorkloads, registration.Workloads...)
	}
	sum := sha256.Sum256([]byte(graph.String()))
	result.Digest = hex.EncodeToString(sum[:])
	return result, nil
}

func packIDs(ids []PackID) []string {
	result := make([]string, len(ids))
	for i, id := range ids {
		result[i] = string(id)
	}
	return result
}
