// Command demokeys generates the local demo stack's key files (coordinator ruling
// 3; adds the Tool Gateway's, the Policy Studio's, the marketplace's, the
// verdict key): the
// kill-snapshot signing key, the public half of the kill key that tool-gw verifies snapshots
// with, the local issuer key pair (cmd/local-svid signs agent tokens with the private half,
// tool-gw verifies them with the public half), the policy signing key pair (worker-temporal signs
// a tenant's published policy version with the private half; control-api and tool-gw read only
// the public half) and the marketplace publisher key pair (control-api verifies a listing's
// signature with the public half; no container gets the private half) and the verdict key
// (tool-gw signs every decision row with it, control-api serves its public half and verifies the
// rows) with its verdict public keyring.
// scripts/local_compose.py init-env runs it with `go run ./scripts/local/demokeys --dir deploy/local`
// when any of the files is absent, so the local stack needs no host tool beyond Docker and Go.
//
//	demokeys --dir <directory>
//	demokeys sign-listing --dir <directory>   (the listing statement on standard input)
//
// It writes five groups of files, each file created exclusively with mode 0600 and synced.
//
// The base group:
//
//	.env.kill-signing.pem          one SEC1 "EC PRIVATE KEY" PEM block of a fresh P-256 key
//
// The gateway group:
//
//	.env.kill-public.pem           one PKIX "PUBLIC KEY" PEM block: the public half of
//	                               .env.kill-signing.pem (derived from it, never generated)
//	.env.local-issuer.pem          one SEC1 "EC PRIVATE KEY" PEM block of a fresh P-256 key
//	.env.local-issuer-public.pem   one PKIX "PUBLIC KEY" PEM block: its public half
//
// The policy group:
//
//	.env.policy-signing.pem         one SEC1 "EC PRIVATE KEY" PEM block of a fresh P-256 key
//	.env.policy-signing-public.pem  one PKIX "PUBLIC KEY" PEM block: its public half
//
// The marketplace group:
//
//	.env.marketplace-signing.pem   one SEC1 "EC PRIVATE KEY" PEM block of a fresh P-256 key: the
//	                               demo publisher's key, the kind `cosign generate-key-pair` makes
//	.env.marketplace-verifier.pem  one PKIX "PUBLIC KEY" PEM block: its public half, the one key
//	                               control-api trusts for listing approvals
//
// The verdict group:
//
//	.env.verdict-signing-seed      64 lowercase hex of a fresh Ed25519 seed (no newline): the
//	                               verdict key
//	.env.verdict-public-keyring.json
//	                               the verdict public keyring with one active key, the seed's
//	                               public key ({"keys":[{"key_id","public_key","status"}]},
//	                               decisionlog.ParseVerdictKeyring); derived from the seed, never
//	                               generated
//
// and then reads each back and checks it with the repository's own parsers
// (kill.ParsePrivateKeyPEM and ParsePublicKeyPEM, qualification.ParseSeed for the verdict seed,
// wim.ParseLocalIssuerPrivateKeyPEM and ParseLocalIssuerPublicKeyPEM, policyversion.ParsePrivateKeyPEM
// and ParsePublicKeysPEM; the marketplace pair with the standard library, since its verifier
// lives in a module this helper does not import, and the helper's test verifies a signature with
// that verifier; the verdict keyring's active key is the seed's, each public file is the public
// half of its private file and the four P-256 keys differ). The key material comes
// from the Go standard library (no primitive is implemented here). Every name is ignored by
// .gitignore and .dockerignore (".env.*").
//
// A group is written only when all of its files are absent. A directory that holds the base
// group from before keeps it byte for byte and gains the gateway group,
// whose kill public key is derived from the existing signing key; a directory from before
// keeps its four files byte for byte and gains the policy group. It never touches an existing
// file: when nothing is left to write, or a group is only partly present (a symlink counts as
// present, even a dangling one), it exits 1 naming an existing file and writes nothing. Remove
// a whole group to regenerate it (and the gateway group with the base group, since it holds the
// base group's public key); a partial group is refused because its files must agree. The policy
// group and the marketplace group each depend on no other group: a directory from before
// keeps its six files byte for byte and gains the marketplace pair, and one from before keeps
// its eight and gains the verdict seed and keyring; one whose verdict seed predates the keyring keeps
// the seed and gains the keyring derived from it (a keyring without its seed is refused). A usage
// error exits 2.
// Files a directory holds under a name this helper no longer writes (the attestation seed and
// keyring and the manifest seed, which left with the data plane) are never read, written,
// refused or deleted: tooling never deletes key material.
// Nothing it prints holds key bytes.
//
// verdict-rotation writes the verdict rotation overlay beside the verdict group, for the
// compose demo's two-key keyring (scripts/local_compose.py with LOCAL_VERDICT_ROTATION=1,
// deploy/local/docker-compose.verdict-rotation.yml):
//
//	.env.verdict-rotation-seed          64 lowercase hex of a fresh Ed25519 seed: the new signing key
//	.env.verdict-rotation-keyring.json  two keys: the new key active, and the base verdict key
//	                                    (.env.verdict-signing-seed, which must exist) retired with
//	                                    not_after set to the moment of this command
//
// A row the base key signed before the command was decided before that not_after, so it verifies
// as retired_key under the overlay; a row the new key signs verifies as verified. Both files are
// created exclusively with mode 0600; the command refuses, writing nothing, when either exists
// or the base seed is missing. It reads the files back with the repository's keyring parser,
// checks that the retired key still verifies a row decided just before its not_after and refuses
// one decided just after, and never prints key bytes.
//
// hybrid writes the local hybrid mutual-TLS set for one data plane: see hybrid.go.
//
// sign-listing signs one marketplace listing statement (the `signed_statement` of a listing,
// internal/modules/governance/marketplace.Statement) the way `cosign sign-blob --key` does: an
// ASN.1 DER ECDSA signature over SHA-256 of the exact bytes read from standard input, written to
// standard output as one line of standard base64 (what POST /v1/marketplace/listings/{id}/approve
// takes as "signature"). The private key is read from .env.marketplace-signing.pem in the
// directory, which must be a 0600 regular file; it is never an argument, and nothing but the
// signature is written to standard output. Anything that is not a listing statement (another
// document, more than maxStatementBytes, an unknown or missing field) is refused with exit 1 and
// nothing is signed: this key signs listing statements and nothing else.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/qualification"
	"github.com/pingalert/agent-guard/internal/shared/wim"
)

const (
	killFile         = ".env.kill-signing.pem"
	killPublicFile   = ".env.kill-public.pem"
	issuerFile       = ".env.local-issuer.pem"
	issuerPublicFile = ".env.local-issuer-public.pem"
	policyFile       = ".env.policy-signing.pem"
	policyPublicFile = ".env.policy-signing-public.pem"
	// The marketplace pair. The public file is named for what control-api does with it.
	marketplaceFile       = ".env.marketplace-signing.pem"
	marketplacePublicFile = ".env.marketplace-verifier.pem"
	// The verdict key: an Ed25519 seed.
	verdictFile = ".env.verdict-signing-seed"
	// The verdict public keyring (rotation): the seed's public key, active.
	verdictKeyringFile = ".env.verdict-public-keyring.json"
	// The verdict rotation overlay: a second seed that becomes the active signing key,
	// and a two-key keyring (the new key active, the base verdict key retired with a not_after).
	rotationSeedFile    = ".env.verdict-rotation-seed"
	rotationKeyringFile = ".env.verdict-rotation-keyring.json"
	rotationCommand     = "verdict-rotation"
	usage               = "usage: demokeys --dir <directory>\n       demokeys sign-listing --dir <directory>   (the listing statement on standard input)"
	rotationUsage       = "usage: demokeys verdict-rotation --dir <directory>"

	signCommand = "sign-listing"
	// statementType is marketplace.StatementType: the "_type" of the one document sign-listing signs.
	statementType = "https://ent-harness.example/marketplace/listing/v1"
	// maxStatementBytes bounds a statement: the five fields with at most 16 component digests are
	// under 2 KiB.
	maxStatementBytes = 4096
)

var (
	// baseTargets, gatewayTargets, policyTargets and marketplaceTargets are the four groups, each
	// in creation order.
	baseTargets        = []string{killFile}
	gatewayTargets     = []string{killPublicFile, issuerFile, issuerPublicFile}
	policyTargets      = []string{policyFile, policyPublicFile}
	marketplaceTargets = []string{marketplaceFile, marketplacePublicFile}
	verdictTargets     = []string{verdictFile, verdictKeyringFile}
	// targets are all the files, in creation order.
	targets = append(append(append(append(append([]string{}, baseTargets...), gatewayTargets...), policyTargets...), marketplaceTargets...),
		verdictTargets...)

	statementDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

func run(args []string, stderr io.Writer) int {
	if len(args) > 0 && args[0] == signCommand {
		return signListing(args[1:], os.Stdin, os.Stdout, stderr)
	}
	if len(args) > 0 && args[0] == rotationCommand {
		return verdictRotation(args[1:], stderr, time.Now)
	}
	if len(args) > 0 && args[0] == hybridCommand {
		return hybridPKI(args[1:], stderr, time.Now)
	}
	if len(args) > 0 && args[0] == licenceCommand {
		return mintLicence(args[1:], stderr, time.Now)
	}
	flags := flag.NewFlagSet("demokeys", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("dir", "", "directory for the key files")
	if err := flags.Parse(args); err != nil || *dir == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	root, err := os.OpenRoot(*dir)
	if err != nil {
		fmt.Fprintln(stderr, "demokeys: the target directory is unavailable")
		return 1
	}
	defer root.Close()
	base, gateway, policy, market := present(root, baseTargets), present(root, gatewayTargets), present(root, policyTargets), present(root, marketplaceTargets)
	verdict := present(root, verdictTargets)
	refuse := func(name string) int {
		fmt.Fprintf(stderr, "demokeys: %s exists; nothing was written (remove a whole group of key files to regenerate it)\n", name)
		return 1
	}
	switch {
	case len(base) != 0 && len(base) != len(baseTargets): // a partial base group
		return refuse(base[0])
	case len(gateway) != 0 && len(gateway) != len(gatewayTargets): // a partial gateway group
		return refuse(gateway[0])
	case len(policy) != 0 && len(policy) != len(policyTargets): // a partial policy group
		return refuse(policy[0])
	case len(market) != 0 && len(market) != len(marketplaceTargets): // a partial marketplace group
		return refuse(market[0])
	case len(base) == 0 && len(gateway) != 0: // a public key whose signing key is gone
		return refuse(gateway[0])
	case len(verdict) == 1 && verdict[0] == verdictKeyringFile: // a keyring whose seed is gone
		return refuse(verdict[0])
	case len(base) != 0 && len(gateway) != 0 && len(policy) != 0 && len(market) != 0 && len(verdict) == len(verdictTargets): // nothing left to write
		return refuse(base[0])
	}
	var (
		contents = map[string][]byte{}
		signing  *ecdsa.PrivateKey
		wanted   []string
	)
	if len(base) == 0 {
		if signing, err = generateBase(contents); err != nil {
			fmt.Fprintln(stderr, "demokeys: key generation failed")
			return 1
		}
		wanted = append(wanted, baseTargets...)
	} else if len(gateway) == 0 {
		if signing, err = existingSigningKey(root); err != nil {
			fmt.Fprintf(stderr, "demokeys: %s: %v; nothing was written\n", killFile, err)
			return 1
		}
	}
	if len(gateway) == 0 {
		if err = generateGateway(contents, signing); err != nil {
			fmt.Fprintln(stderr, "demokeys: key generation failed")
			return 1
		}
		wanted = append(wanted, gatewayTargets...)
	}
	if len(policy) == 0 {
		if err = generatePolicy(contents); err != nil {
			fmt.Fprintln(stderr, "demokeys: key generation failed")
			return 1
		}
		wanted = append(wanted, policyTargets...)
	}
	if len(market) == 0 {
		if err = generatePair(contents, marketplaceFile, marketplacePublicFile); err != nil {
			fmt.Fprintln(stderr, "demokeys: key generation failed")
			return 1
		}
		wanted = append(wanted, marketplaceTargets...)
	}
	if len(verdict) == 0 {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Fprintln(stderr, "demokeys: key generation failed")
			return 1
		}
		contents[verdictFile] = []byte(hex.EncodeToString(priv.Seed()))
		wanted = append(wanted, verdictFile)
	}
	if len(verdict) < len(verdictTargets) {
		// The keyring is derived from the seed: the fresh one, or one written before the keyring.
		seed := contents[verdictFile]
		if seed == nil {
			if seed, err = readPrivate(root, verdictFile); err != nil {
				fmt.Fprintf(stderr, "demokeys: %s %v; nothing was written\n", verdictFile, err)
				return 1
			}
		}
		ring, err := verdictKeyring(seed)
		if err != nil {
			fmt.Fprintf(stderr, "demokeys: %s: is not an Ed25519 seed; nothing was written\n", verdictFile)
			return 1
		}
		contents[verdictKeyringFile] = ring
		wanted = append(wanted, verdictKeyringFile)
	}
	var created []string
	for _, name := range wanted {
		if err := create(root, name, contents[name]); err != nil {
			fmt.Fprintf(stderr, "demokeys: %s: %v\n", name, err)
			if !errors.Is(err, fs.ErrExist) {
				created = append(created, name)
			}
			removeCreated(root, created)
			return 1
		}
		created = append(created, name)
	}
	if err := check(root); err != nil {
		fmt.Fprintf(stderr, "demokeys: written files do not parse: %v\n", err)
		removeCreated(root, created)
		return 1
	}
	fmt.Fprintf(stderr, "demokeys: created %s (0600)\n", strings.Join(created, ", "))
	return 0
}

// present returns the names of group that exist in root (a symlink exists, even a dangling one).
func present(root *os.Root, group []string) []string {
	var found []string
	for _, name := range group {
		if _, err := root.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			found = append(found, name)
		}
	}
	return found
}

// generateBase adds the base group's bytes to contents and returns the kill signing key.
func generateBase(contents map[string][]byte) (*ecdsa.PrivateKey, error) {
	signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(signing)
	if err != nil {
		return nil, err
	}
	contents[killFile] = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	return signing, nil
}

// verdictKeyring is the one-key verdict public keyring of seed: its public key, active.
func verdictKeyring(seed []byte) ([]byte, error) {
	signer, err := decisionlog.ParseVerdictSeed(seed)
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string][]decisionlog.VerdictKeyringKey{"keys": {{
		KeyID: signer.KeyID(), PublicKey: hex.EncodeToString(signer.PublicKey()), Status: decisionlog.VerdictKeyActive,
	}}})
}

// generateGateway adds the gateway group's bytes to contents: the public half of signing (the
// kill signing key, fresh or existing) and a fresh local issuer key pair.
func generateGateway(contents map[string][]byte, signing *ecdsa.PrivateKey) error {
	killPublic, err := publicPEM(&signing.PublicKey)
	if err != nil {
		return err
	}
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalECPrivateKey(issuer)
	if err != nil {
		return err
	}
	issuerPublic, err := publicPEM(&issuer.PublicKey)
	if err != nil {
		return err
	}
	contents[killPublicFile] = killPublic
	contents[issuerFile] = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	contents[issuerPublicFile] = issuerPublic
	return nil
}

// generatePolicy adds the policy group's bytes to contents: a fresh policy signing key pair, in
// the forms of the local issuer's (SEC1 private key, PKIX public key).
func generatePolicy(contents map[string][]byte) error {
	return generatePair(contents, policyFile, policyPublicFile)
}

// generatePair adds a fresh P-256 key pair to contents: the SEC1 private key under private and
// its PKIX public half under public.
func generatePair(contents map[string][]byte, private, public string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	half, err := publicPEM(&key.PublicKey)
	if err != nil {
		return err
	}
	contents[private] = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	contents[public] = half
	return nil
}

// publicPEM is one PKIX "PUBLIC KEY" PEM block, the form kill.ParsePublicKeyPEM,
// wim.ParseLocalIssuerPublicKeyPEM and policyversion.ParsePublicKeysPEM read.
func publicPEM(pub *ecdsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// existingSigningKey reads the kill signing key of a base group written by an earlier run. Its
// errors never hold key bytes.
func existingSigningKey(root *os.Root) (*ecdsa.PrivateKey, error) {
	raw, err := readPrivate(root, killFile)
	if err != nil {
		return nil, err
	}
	key, err := kill.ParsePrivateKeyPEM(raw)
	if err != nil {
		return nil, errors.New("is not a P-256 private key PEM")
	}
	return key, nil
}

// create writes name exclusively (never following or replacing anything) with mode 0600.
func create(root *os.Root, name string, data []byte) error {
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

// readPrivate reads name, which must be a 0600 regular file.
func readPrivate(root *os.Root, name string) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return nil, errors.New("is not a 0600 regular file")
	}
	return root.ReadFile(name)
}

// check reads every file back and parses it with the repository's parsers.
func check(root *os.Root) error {
	read := func(name string) ([]byte, error) {
		raw, err := readPrivate(root, name)
		if err != nil {
			return nil, fmt.Errorf("%s %w", name, err)
		}
		return raw, nil
	}
	raw, err := read(killFile)
	if err != nil {
		return err
	}
	signing, err := kill.ParsePrivateKeyPEM(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", killFile, err)
	}
	if raw, err = read(killPublicFile); err != nil {
		return err
	}
	killPublic, err := kill.ParsePublicKeyPEM(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", killPublicFile, err)
	}
	if !killPublic.Equal(&signing.PublicKey) {
		return fmt.Errorf("%s is not the public half of %s", killPublicFile, killFile)
	}
	if raw, err = read(issuerFile); err != nil {
		return err
	}
	issuer, err := wim.ParseLocalIssuerPrivateKeyPEM(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", issuerFile, err)
	}
	if raw, err = read(issuerPublicFile); err != nil {
		return err
	}
	issuerPublic, err := wim.ParseLocalIssuerPublicKeyPEM(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", issuerPublicFile, err)
	}
	if !issuerPublic.Equal(&issuer.PublicKey) {
		return fmt.Errorf("%s is not the public half of %s", issuerPublicFile, issuerFile)
	}
	if issuer.Equal(signing) {
		return errors.New("the local issuer key must not be the kill signing key")
	}
	if raw, err = read(policyFile); err != nil {
		return err
	}
	policy, err := policyversion.ParsePrivateKeyPEM(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", policyFile, err)
	}
	if raw, err = read(policyPublicFile); err != nil {
		return err
	}
	policyPublic, err := policyversion.ParsePublicKeysPEM(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", policyPublicFile, err)
	}
	if len(policyPublic) != 1 || !policyPublic[0].Equal(&policy.PublicKey) {
		return fmt.Errorf("%s is not the public half of %s", policyPublicFile, policyFile)
	}
	if policy.Equal(signing) || policy.Equal(issuer) {
		return errors.New("the policy signing key must be a key of its own")
	}
	if raw, err = read(marketplaceFile); err != nil {
		return err
	}
	market, err := parseP256Private(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", marketplaceFile, err)
	}
	if raw, err = read(marketplacePublicFile); err != nil {
		return err
	}
	marketPublic, err := parseP256Public(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", marketplacePublicFile, err)
	}
	if !marketPublic.Equal(&market.PublicKey) {
		return fmt.Errorf("%s is not the public half of %s", marketplacePublicFile, marketplaceFile)
	}
	if market.Equal(signing) || market.Equal(issuer) || market.Equal(policy) {
		return errors.New("the marketplace signing key must be a key of its own")
	}
	if raw, err = read(verdictFile); err != nil {
		return err
	}
	verdict, err := qualification.ParseSeed(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", verdictFile, err)
	}
	if raw, err = read(verdictKeyringFile); err != nil {
		return err
	}
	verdictRing, err := decisionlog.ParseVerdictKeyring(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", verdictKeyringFile, err)
	}
	verdictSigner, err := decisionlog.ParseVerdictSeed(verdict.Seed())
	if err != nil {
		return fmt.Errorf("%s: %w", verdictFile, err)
	}
	if err = verdictRing.RequireActive(verdictSigner, time.Now()); err != nil || len(verdictRing.Keys("")) != 1 {
		return fmt.Errorf("%s must hold exactly the verdict seed's key, active", verdictKeyringFile)
	}
	return nil
}

// parseP256Private reads exactly one SEC1 "EC PRIVATE KEY" PEM block holding a P-256 key. Its
// errors never hold key bytes.
func parseP256Private(raw []byte) (*ecdsa.PrivateKey, error) {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "EC PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("is not one EC PRIVATE KEY PEM block")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil || key.Curve != elliptic.P256() {
		return nil, errors.New("is not a P-256 private key")
	}
	return key, nil
}

// parseP256Public reads exactly one PKIX "PUBLIC KEY" PEM block holding a P-256 key, the form
// control-api's marketplace verifier accepts (marketplace.NewKeyRing).
func parseP256Public(raw []byte) (*ecdsa.PublicKey, error) {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("is not one PUBLIC KEY PEM block")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("is not a PKIX public key")
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("is not a P-256 public key")
	}
	return key, nil
}

// signListing is `demokeys sign-listing --dir <directory>`: it reads one listing statement from
// stdin and writes its signature to stdout as one line of standard base64. Exit 0 signed, 1
// refused (not a listing statement, or the key file is missing or unsafe), 2 usage. Nothing it
// writes to stderr holds key bytes or the statement.
func signListing(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(signCommand, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("dir", "", "directory of the key files")
	if err := flags.Parse(args); err != nil || *dir == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	statement, err := io.ReadAll(io.LimitReader(stdin, maxStatementBytes+1))
	if err != nil || len(statement) > maxStatementBytes {
		fmt.Fprintln(stderr, "demokeys: the statement is unreadable or too long; nothing was signed")
		return 1
	}
	if err := checkStatement(statement); err != nil {
		fmt.Fprintf(stderr, "demokeys: standard input is not a marketplace listing statement (%v); nothing was signed\n", err)
		return 1
	}
	root, err := os.OpenRoot(*dir)
	if err != nil {
		fmt.Fprintln(stderr, "demokeys: the key directory is unavailable")
		return 1
	}
	defer root.Close()
	raw, err := readPrivate(root, marketplaceFile)
	if err != nil {
		fmt.Fprintf(stderr, "demokeys: %s %v (scripts/local_compose.py init-env generates it)\n", marketplaceFile, err)
		return 1
	}
	key, err := parseP256Private(raw)
	if err != nil {
		fmt.Fprintf(stderr, "demokeys: %s %v\n", marketplaceFile, err)
		return 1
	}
	sum := sha256.Sum256(statement)
	signature, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		fmt.Fprintln(stderr, "demokeys: signing failed")
		return 1
	}
	if _, err := fmt.Fprintln(stdout, base64.StdEncoding.EncodeToString(signature)); err != nil {
		fmt.Fprintln(stderr, "demokeys: the signature could not be written")
		return 1
	}
	return 0
}

// checkStatement accepts exactly the document marketplace.Statement builds: one compact JSON
// object with the five fields in their order, the listing statement type, three sha256 digests
// (a listing without an SBOM has none and can never be approved, so it is not signed either) and
// component digests. The bytes must be the canonical encoding, so what is signed is what a reader
// of the fields sees.
func checkStatement(raw []byte) error {
	var doc struct {
		Type           *string   `json:"_type"`
		ArtifactDigest *string   `json:"artifact_digest"`
		ConfigDigest   *string   `json:"config_digest"`
		SBOMDigest     *string   `json:"sbom_digest"`
		Components     *[]string `json:"components"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return errors.New("not one JSON object with the statement's fields")
	}
	if doc.Type == nil || doc.ArtifactDigest == nil || doc.ConfigDigest == nil || doc.SBOMDigest == nil || doc.Components == nil {
		return errors.New("a field is missing")
	}
	if *doc.Type != statementType {
		return errors.New("another statement type")
	}
	for _, digest := range append([]string{*doc.ArtifactDigest, *doc.ConfigDigest, *doc.SBOMDigest}, *doc.Components...) {
		if !statementDigest.MatchString(digest) {
			return errors.New("a digest is not sha256:<64 hex>")
		}
	}
	canonical, err := json.Marshal(struct {
		Type           string   `json:"_type"`
		ArtifactDigest string   `json:"artifact_digest"`
		ConfigDigest   string   `json:"config_digest"`
		SBOMDigest     string   `json:"sbom_digest"`
		Components     []string `json:"components"`
	}{*doc.Type, *doc.ArtifactDigest, *doc.ConfigDigest, *doc.SBOMDigest, *doc.Components})
	if err != nil || !bytes.Equal(canonical, raw) {
		return errors.New("not the canonical encoding")
	}
	return nil
}

// removeCreated removes only the files this run created.
func removeCreated(root *os.Root, created []string) {
	for _, name := range created {
		_ = root.Remove(name)
	}
}

// verdictRotation writes the verdict rotation overlay of dir (see the command's documentation).
func verdictRotation(args []string, stderr io.Writer, now func() time.Time) int {
	flags := flag.NewFlagSet("demokeys verdict-rotation", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("dir", "", "directory of the key files")
	if err := flags.Parse(args); err != nil || *dir == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, rotationUsage)
		return 2
	}
	root, err := os.OpenRoot(*dir)
	if err != nil {
		fmt.Fprintln(stderr, "demokeys: the target directory is unavailable")
		return 1
	}
	defer root.Close()
	if existing := present(root, []string{rotationSeedFile, rotationKeyringFile}); len(existing) != 0 {
		fmt.Fprintf(stderr, "demokeys: %s exists; nothing was written (remove both rotation files to regenerate them)\n", existing[0])
		return 1
	}
	baseSeed, err := readPrivate(root, verdictFile)
	if err != nil {
		fmt.Fprintf(stderr, "demokeys: %s %v; nothing was written (run init-env first)\n", verdictFile, err)
		return 1
	}
	base, err := decisionlog.ParseVerdictSeed(baseSeed)
	if err != nil {
		fmt.Fprintf(stderr, "demokeys: %s: is not an Ed25519 seed; nothing was written\n", verdictFile)
		return 1
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintln(stderr, "demokeys: key generation failed")
		return 1
	}
	seed := []byte(hex.EncodeToString(priv.Seed()))
	next, err := decisionlog.ParseVerdictSeed(seed)
	if err != nil {
		fmt.Fprintln(stderr, "demokeys: key generation failed")
		return 1
	}
	retiredAt := now().UTC().Truncate(time.Second).Format(time.RFC3339)
	ring, err := json.Marshal(map[string][]decisionlog.VerdictKeyringKey{"keys": {
		{KeyID: next.KeyID(), PublicKey: hex.EncodeToString(next.PublicKey()), Status: decisionlog.VerdictKeyActive},
		{KeyID: base.KeyID(), PublicKey: hex.EncodeToString(base.PublicKey()), Status: decisionlog.VerdictKeyRetired, NotAfter: &retiredAt},
	}})
	if err != nil {
		fmt.Fprintln(stderr, "demokeys: key generation failed")
		return 1
	}
	var created []string
	for _, f := range []struct {
		name string
		data []byte
	}{{rotationSeedFile, seed}, {rotationKeyringFile, ring}} {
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
	if err := checkRotation(root, baseSeed, now()); err != nil {
		fmt.Fprintf(stderr, "demokeys: written files do not parse: %v\n", err)
		removeCreated(root, created)
		return 1
	}
	fmt.Fprintf(stderr, "demokeys: created %s (0600)\n", strings.Join(created, ", "))
	return 0
}

// checkRotation reads the overlay back with the repository's parsers: the new seed is the one
// active key of a two-key keyring whose other key is the base seed's, retired with a not_after
// that is not in the future; the retired key still verifies a row decided a second before its
// not_after (retired_key) and refuses one decided a second after it (key_expired).
func checkRotation(root *os.Root, baseSeed []byte, now time.Time) error {
	seedRaw, err := readPrivate(root, rotationSeedFile)
	if err != nil {
		return fmt.Errorf("%s: %w", rotationSeedFile, err)
	}
	next, err := decisionlog.ParseVerdictSeed(seedRaw)
	if err != nil {
		return fmt.Errorf("%s: %w", rotationSeedFile, err)
	}
	base, err := decisionlog.ParseVerdictSeed(baseSeed)
	if err != nil {
		return fmt.Errorf("%s: %w", verdictFile, err)
	}
	if next.KeyID() == base.KeyID() {
		return errors.New("the rotation key must differ from the base verdict key")
	}
	ringRaw, err := readPrivate(root, rotationKeyringFile)
	if err != nil {
		return fmt.Errorf("%s: %w", rotationKeyringFile, err)
	}
	ring, err := decisionlog.ParseVerdictKeyring(ringRaw)
	if err != nil {
		return fmt.Errorf("%s: %w", rotationKeyringFile, err)
	}
	if err = ring.RequireActive(next, now); err != nil || len(ring.Keys("")) != 2 || !ring.Has(base.KeyID()) {
		return fmt.Errorf("%s must hold the rotation key active and the base verdict key", rotationKeyringFile)
	}
	var notAfter time.Time
	for _, k := range ring.Keys(next.KeyID()) {
		if k.KeyID == base.KeyID() {
			if k.Status != decisionlog.VerdictKeyRetired || k.NotAfter == nil {
				return errors.New("the base verdict key must be retired with a not_after")
			}
			if notAfter, err = time.Parse(time.RFC3339, *k.NotAfter); err != nil || notAfter.After(now) {
				return errors.New("the base verdict key's not_after must not be in the future")
			}
		}
	}
	probe := func(at time.Time) string {
		v := decisionlog.NewVerdict("01999999-0000-7000-8000-0000000000d1", "01999999-0000-7000-8000-0000000000a1", at, nil, "probe", decisionlog.OutcomeDenied, "", "")
		sig, err := base.Sign(v)
		if err != nil {
			return err.Error()
		}
		return ring.Verify(v, base.KeyID(), sig)
	}
	if got := probe(notAfter.Add(-time.Second)); got != decisionlog.VerdictRetiredKey {
		return fmt.Errorf("a row decided before not_after verifies as %s, not retired_key", got)
	}
	if got := probe(notAfter.Add(time.Second)); got != decisionlog.VerdictKeyExpired {
		return fmt.Errorf("a row decided after not_after verifies as %s, not key_expired", got)
	}
	return nil
}
