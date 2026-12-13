package ratelimit

// DefaultWeight is the weight assigned to a tenant with no explicit override:
// its full, unscaled edition capacity.
const DefaultWeight = 1.0

// Fairness bounds how much of a dimension's edition capacity a single tenant
// may draw. Limiter already keys every tenant's counter separately
// (rl/{tenant_id}/{dim}), so tenants can never share or exhaust one another's
// window by construction; Fairness makes that isolation explicit and lets an
// operator grant a specific tenant more or less than its edition's base
// capacity (weight > 1 or weight < 1) without editing the shared edition table.
type Fairness struct {
	// Weights maps tenant_id to its weight. A tenant absent from this map, or
	// with a weight <= 0, gets DefaultWeight (its unscaled edition capacity).
	Weights map[string]float64
}

// Weight returns tenantID's configured weight, or DefaultWeight if unset.
func (f Fairness) Weight(tenantID string) float64 {
	if f.Weights != nil {
		if w, ok := f.Weights[tenantID]; ok && w > 0 {
			return w
		}
	}
	return DefaultWeight
}

// Capacity returns tenantID's share of a dimension's base (edition) capacity:
// weight * base, floored at zero. No tenant may consume more than its own
// weight's share of that capacity, and — because every tenant's Valkey
// counter key is disjoint — no tenant's consumption can ever reduce another
// tenant's remaining share: a weight-1 tenant always gets its full edition
// capacity regardless of how hard any other tenant bursts.
func (f Fairness) Capacity(tenantID string, base int) int {
	if base <= 0 {
		return 0
	}
	scaled := int(float64(base) * f.Weight(tenantID))
	if scaled < 0 {
		return 0
	}
	return scaled
}
