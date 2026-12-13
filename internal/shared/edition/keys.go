package edition

import "errors"

// productionPublicKeys is the production trust root: PKIX PEM P-256 public keys of the licence signing key, compiled
// into the binary. It holds one key, the production licence signing key of PingAlert.IO (key id
// sha256-28b16d772b21fac3f4d649a7e6026e8d); its private half is never in the repository. A licence it signed
// verifies in every build. Tests replace this variable to inject a key (or a malformed entry).
var productionPublicKeys = []string{
	`-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE1aEbfEg1O5rascGm0Iv7kdpJSJCn
Y4Lq6K1lqMr8VPNTFHTeheap3R7dim8hctNK6kmeDBWhv6ab7cyhBzdH3Q==
-----END PUBLIC KEY-----
`,
}

var errKeyring = errors.New("edition: the embedded production keyring is malformed")

// ProductionKeyring parses productionPublicKeys. It never panics; a malformed entry is an error (Load then reports
// Status invalid with reason keyring).
func ProductionKeyring() (Keyring, error) {
	ring := Keyring{}
	for _, entry := range productionPublicKeys {
		pub, err := ParsePublicKeyPEM([]byte(entry))
		if err != nil {
			return nil, errKeyring
		}
		id, err := KeyID(pub)
		if err != nil {
			return nil, errKeyring
		}
		ring[id] = pub
	}
	return ring, nil
}
