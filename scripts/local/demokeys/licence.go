package main

// licence writes the local stack's development licence (docs/product/editions.md):
//
//	.env.licence-public.pem  the PKIX PEM P-256 public key control-api trusts as its development root
//	                         (PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE, honoured only in a devlicence build with CONTROL_API_ENVIRONMENT local or ci)
//	.env.licence.json        an ent-harness.licence.v1 licence: edition development, licensee "Local development",
//	                         every feature, not_before now (whole second), expires_at 365 days later, max_tenants 0
//
// The signing key is generated and held in memory only: it is never written, and nothing printed holds key bytes.
// Both files are created exclusively with mode 0600 and synced; the command refuses, writing nothing, when either
// exists (a symlink counts, even a dangling one). It reads both back and verifies the licence against that one key,
// removing what it created on any failure. To renew, remove both files and run init-env.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/edition"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	licenceCommand    = "licence"
	licenceUsage      = "usage: demokeys licence --dir <directory>"
	licenceFile       = ".env.licence.json"
	licencePublicFile = ".env.licence-public.pem"
	licenceLicensee   = "Local development"
	licenceValidity   = 365 * 24 * time.Hour
)

// mintLicence is the licence command (see above).
func mintLicence(args []string, stderr io.Writer, now func() time.Time) int {
	flags := flag.NewFlagSet("demokeys licence", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("dir", "", "directory of the key files")
	if err := flags.Parse(args); err != nil || *dir == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, licenceUsage)
		return 2
	}
	root, err := os.OpenRoot(*dir)
	if err != nil {
		fmt.Fprintln(stderr, "demokeys: the target directory is unavailable")
		return 1
	}
	defer root.Close()
	names := []string{licencePublicFile, licenceFile}
	if existing := present(root, names); len(existing) != 0 {
		fmt.Fprintf(stderr, "demokeys: %s exists; nothing was written (remove both licence files to regenerate them)\n", existing[0])
		return 1
	}
	pubPEM, licence, err := signDevelopmentLicence(now())
	if err != nil {
		fmt.Fprintln(stderr, "demokeys: licence generation failed")
		return 1
	}
	var created []string
	for _, f := range []struct {
		name string
		data []byte
	}{{licencePublicFile, pubPEM}, {licenceFile, licence}} {
		if err := create(root, f.name, f.data); err != nil {
			fmt.Fprintf(stderr, "demokeys: %s: %v\n", f.name, err)
			if !errors.Is(err, fs.ErrExist) {
				created = append(created, f.name)
			}
			removeCreated(root, created)
			return 1
		}
		created = append(created, f.name)
	}
	if err := checkLicence(root); err != nil {
		fmt.Fprintf(stderr, "demokeys: written files do not verify: %v\n", err)
		removeCreated(root, created)
		return 1
	}
	fmt.Fprintf(stderr, "demokeys: created %s, %s (0600)\n", licencePublicFile, licenceFile)
	return 0
}

// signDevelopmentLicence generates a P-256 key in memory and returns its public PEM and the signed licence; the key is
// dropped on return.
func signDevelopmentLicence(at time.Time) (pubPEM, licence []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return nil, nil, err
	}
	start := at.UTC().Truncate(time.Second)
	licence, err = edition.Sign(edition.Licence{LicenceID: id, Licensee: licenceLicensee, Edition: edition.EditionDevelopment,
		Features: edition.Ascending(edition.Features), NotBefore: start, ExpiresAt: start.Add(licenceValidity)}, key)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), licence, nil
}

// checkLicence reads both files back and verifies the licence against the written key: a development licence of
// every feature.
func checkLicence(root *os.Root) error {
	pubRaw, err := readPrivate(root, licencePublicFile)
	if err != nil {
		return fmt.Errorf("%s %w", licencePublicFile, err)
	}
	pub, err := edition.ParsePublicKeyPEM(pubRaw)
	if err != nil {
		return fmt.Errorf("%s: %w", licencePublicFile, err)
	}
	id, err := edition.KeyID(pub)
	if err != nil {
		return fmt.Errorf("%s: %w", licencePublicFile, err)
	}
	raw, err := readPrivate(root, licenceFile)
	if err != nil {
		return fmt.Errorf("%s %w", licenceFile, err)
	}
	l, err := edition.Verify(raw, edition.Keyring{id: pub})
	if err != nil {
		return fmt.Errorf("%s: %w", licenceFile, err)
	}
	if l.Edition != edition.EditionDevelopment || !slices.Equal(l.Features, edition.Ascending(edition.Features)) {
		return fmt.Errorf("%s is not a development licence of every feature", licenceFile)
	}
	return nil
}
