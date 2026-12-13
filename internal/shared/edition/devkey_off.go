//go:build !devlicence

package edition

// DevLicenceBuild reports a development build: compiled with the Go tag devlicence (the local stack and the tagged
// test runs), so DevKeyAllowed may trust the development key. Release images are built without it (devkey_on.go).
const DevLicenceBuild = false
