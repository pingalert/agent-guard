package svidauth

import (
	"crypto/sha256"
	"fmt"
)

// ServicePrincipalID is the stable UUIDv7-shaped principal of a platform SPIFFE ID (module
// actors and telemetry need a UUIDv7 principal). It is derived from the verified ID, never
// taken from a request. It is pure and equals C1's derivation in cmd/control-api
// (servicePrincipalID); TestServicePrincipalIDParity pins the two with shared vectors
//.
func ServicePrincipalID(spiffeID string) string {
	sum := sha256.Sum256([]byte("ent-harness/service-principal/v1:" + spiffeID))
	b := sum[:16]
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
