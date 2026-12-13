package placement

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
)

// Reason is why an egress flow is not declared by the matrix. The names match the reasons
// of policies/egress/data_placement.rego so a Go decision and an OPA decision on the same
// flow can be compared.
type Reason string

const (
	ReasonUnknownTopology       Reason = "unknown_topology"
	ReasonUnclassifiedData      Reason = "unclassified_data"
	ReasonUndeclaredDestination Reason = "undeclared_destination"
	ReasonUndeclaredHost        Reason = "undeclared_host"
	ReasonFieldsMissing         Reason = "fields_missing"
	ReasonUndeclaredField       Reason = "undeclared_field"
	ReasonAirgapNetworkEgress   Reason = "airgap_network_egress"
	ReasonKeyRevoked            Reason = "key_revoked"
	ReasonKeyStateUnknown       Reason = "key_state_unknown"
)

// ErrUndeclaredHost is returned when a host is not a declared host of the topology.
var ErrUndeclaredHost = errors.New("placement: host is not a declared destination host")

// Flow is one observed or requested egress: data of DataClass leaving to Destination in
// Topology, carrying Fields, protected by a key in KeyState. Host is optional for flows
// classified at the destination level; when set it must be a declared host.
type Flow struct {
	Topology    string   `json:"topology"`
	DataClass   string   `json:"data_class"`
	Destination string   `json:"destination"`
	Host        string   `json:"host,omitempty"`
	Fields      []string `json:"fields"`
	KeyState    string   `json:"key_state"`
}

// Violation is one undeclared flow and its reasons.
type Violation struct {
	Flow    Flow     `json:"flow"`
	Reasons []Reason `json:"reasons"`
}

// Check returns nil when f is declared, otherwise every reason it is not (sorted). Anything
// it cannot classify is a reason: it never allows by default.
func (m *Matrix) Check(f Flow) []Reason {
	set := map[Reason]bool{}
	topo, topoOK := m.Topologies[f.Topology]
	if !topoOK {
		set[ReasonUnknownTopology] = true
	}
	class, classOK := m.class(f.DataClass)
	var placement Placement
	if classOK {
		placement, classOK = class.Placements[f.Topology]
	}
	if !classOK {
		set[ReasonUnclassifiedData] = true
	}
	var entry *EgressEntry
	var dest Destination
	if topoOK && classOK {
		for i := range placement.Egress {
			if placement.Egress[i].Destination == f.Destination {
				if d, ok := topo.destination(f.Destination); ok {
					entry, dest = &placement.Egress[i], d
				}
			}
		}
	}
	if entry == nil {
		set[ReasonUndeclaredDestination] = true
	}
	if len(f.Fields) == 0 {
		set[ReasonFieldsMissing] = true
	}
	if entry != nil {
		wildcard := len(entry.Fields) == 1 && entry.Fields[0] == "*" && dest.Boundary == "in-plane"
		for _, field := range f.Fields {
			if !wildcard && !contains(entry.Fields, field) {
				set[ReasonUndeclaredField] = true
			}
		}
		if f.Host != "" {
			if host, err := canonicalHost(f.Host); err != nil || !contains(dest.Hosts, host) {
				set[ReasonUndeclaredHost] = true
			}
		}
		if topo.NetworkEgress == "none" && dest.Boundary != "in-plane" {
			set[ReasonAirgapNetworkEgress] = true
		}
	}
	switch f.KeyState {
	case "active", "rotating":
	case "revoked":
		set[ReasonKeyRevoked] = true
	default:
		set[ReasonKeyStateUnknown] = true
	}
	if len(set) == 0 {
		return nil
	}
	out := make([]Reason, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// ValidateObserved checks every captured flow and returns the undeclared ones in capture
// order. An empty result is the only conformant outcome.
func (m *Matrix) ValidateObserved(flows []Flow) []Violation {
	var out []Violation
	for _, f := range flows {
		if reasons := m.Check(f); len(reasons) > 0 {
			out = append(out, Violation{Flow: f, Reasons: reasons})
		}
	}
	return out
}

// DestinationForHost maps a host, host:port or URL to the destination of topology that
// declares it. Hosts are compared exactly after lowercase-free canonicalization (a host in
// another case is not declared); an unparseable value or undeclared host is
// ErrUndeclaredHost.
func (m *Matrix) DestinationForHost(topology, value string) (string, error) {
	topo, ok := m.Topologies[topology]
	if !ok {
		return "", fmt.Errorf("%w: unknown topology %q", ErrUndeclaredHost, topology)
	}
	host, err := canonicalHost(value)
	if err != nil {
		return "", err
	}
	for _, d := range topo.Destinations {
		if contains(d.Hosts, host) {
			return d.ID, nil
		}
	}
	return "", fmt.Errorf("%w: %s", ErrUndeclaredHost, host)
}

// canonicalHost extracts the host of a URL, host:port or bare host. Upper case is not
// folded: declared hosts are lowercase, so a case variant is undeclared.
func canonicalHost(value string) (string, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return "", fmt.Errorf("%w: empty host", ErrUndeclaredHost)
	}
	if strings.Contains(v, "://") {
		u, err := url.Parse(v)
		if err != nil || u.Hostname() == "" {
			return "", fmt.Errorf("%w: unparseable URL", ErrUndeclaredHost)
		}
		return u.Hostname(), nil
	}
	if h, _, err := net.SplitHostPort(v); err == nil {
		v = h
	}
	if strings.ContainsAny(v, "/?#@ ") {
		return "", fmt.Errorf("%w: unparseable host", ErrUndeclaredHost)
	}
	return v, nil
}

// ExpectedDestination is the reviewed view of one declared destination of a topology: its
// boundary, hosts and, per data class, the fields that class may carry to it.
type ExpectedDestination struct {
	ID       string              `json:"id"`
	Boundary string              `json:"boundary"`
	Hosts    []string            `json:"hosts"`
	Classes  map[string][]string `json:"classes"`
}

// Expected derives the expected destinations of topology from the matrix, sorted by ID.
func (m *Matrix) Expected(topology string) ([]ExpectedDestination, error) {
	topo, ok := m.Topologies[topology]
	if !ok {
		return nil, fmt.Errorf("%w: unknown topology %q", ErrInvalidMatrix, topology)
	}
	out := make([]ExpectedDestination, 0, len(topo.Destinations))
	for _, d := range topo.Destinations {
		e := ExpectedDestination{ID: d.ID, Boundary: d.Boundary, Hosts: append([]string{}, d.Hosts...), Classes: map[string][]string{}}
		for _, c := range m.DataClasses {
			for _, entry := range c.Placements[topology].Egress {
				if entry.Destination == d.ID {
					e.Classes[c.ID] = append([]string{}, entry.Fields...)
				}
			}
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// LoadExpected strictly decodes an expected-destinations fixture: a topology -> destination
// list object with no duplicate, unknown or case-variant keys.
func LoadExpected(raw []byte) (map[string][]ExpectedDestination, error) {
	tree, err := decodeStrict(raw)
	if err != nil {
		return nil, fmt.Errorf("placement: expected destinations: %w", err)
	}
	root, ok := tree.(map[string]any)
	if !ok {
		return nil, errors.New("placement: expected destinations root is not an object")
	}
	allowed := map[string]bool{"id": true, "boundary": true, "hosts": true, "classes": true}
	for topo, list := range root {
		items, ok := list.([]any)
		if !ok {
			return nil, fmt.Errorf("placement: expected destinations %s is not a list", topo)
		}
		for _, item := range items {
			obj, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("placement: expected destinations %s item is not an object", topo)
			}
			for key := range allowed {
				if _, has := obj[key]; !has {
					return nil, fmt.Errorf("placement: expected destinations %s: missing %s", topo, key)
				}
			}
			for key := range obj {
				if !allowed[key] {
					return nil, fmt.Errorf("placement: expected destinations %s: unknown key %q", topo, key)
				}
			}
		}
	}
	var out map[string][]ExpectedDestination
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("placement: expected destinations: %w", err)
	}
	return out, nil
}
