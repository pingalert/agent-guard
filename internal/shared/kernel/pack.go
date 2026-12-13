package kernel

type PackID string

type PackState string

const (
	PackOff      PackState = "off"
	PackLicensed PackState = "licensed"
	PackEnabled  PackState = "enabled"
)

// Entitlements are resolved by trusted boot configuration, never by an HTTP request.
type Entitlements map[PackID]PackState

type Workload struct {
	Name string
}

// Registration is populated only by enabled packs during boot.
type Registration struct {
	Routes    []string
	UI        []string
	Workflows []string
	Consumers []string
	Workloads []Workload
}

type Pack interface {
	ID() PackID
	Dependencies() []PackID
	Register(*Registration)
}

type Health struct {
	Ready bool
}
