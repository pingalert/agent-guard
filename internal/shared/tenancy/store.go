package tenancy

import (
	"context"
	"errors"
)

var ErrNotFound = errors.New("not found")

type Topology string

const (
	TopologyPooled            Topology = "pooled"
	TopologyDedicatedSchema   Topology = "dedicated-schema"
	TopologyDedicatedDatabase Topology = "dedicated-database"
)

type Organization struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Tenant struct {
	ID             string `json:"id"`
	OrganizationID string `json:"organization_id"`
	Slug           string `json:"slug"`
	State          string `json:"state"`
}

type TenantStore interface {
	Topology() Topology
	GetTenant(ctx context.Context, id string) (Tenant, error)
}

func knownTopology(topology Topology) error {
	switch topology {
	case TopologyPooled, TopologyDedicatedSchema, TopologyDedicatedDatabase:
		return nil
	default:
		return errors.New("unknown tenant topology")
	}
}
