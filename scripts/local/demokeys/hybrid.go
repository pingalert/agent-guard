package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/hybrid/localpki"
)

// hybrid writes the local hybrid mutual-TLS set beside the other key files:
//
//	demokeys hybrid --dir <directory> --tenant <tenant_id> --dataplane <dataplane_id>
//	                [--trust-domain hybrid.local.agent-guard.invalid] [--control-host control-api]
//
//	.env.hybrid-ca.pem              the throwaway authority's certificate (its key is never written)
//	.env.hybrid-control.pem         control-api's data-plane listener certificate (control-host,
//	                                localhost, 127.0.0.1; server use)
//	.env.hybrid-control-key.pem     its SEC1 "EC PRIVATE KEY"
//	.env.hybrid-dataplane.pem       the data plane's client certificate: CN and URI SAN
//	                                spiffe://<trust-domain>/tenant/<tenant_id>/dataplane/<dataplane_id>
//	.env.hybrid-dataplane-key.pem   its SEC1 "EC PRIVATE KEY"
//
// minted by internal/exec/hybrid/localpki, each created exclusively with mode 0600 and synced, then
// read back and checked with localpki.Check. It writes nothing when any of the five exists (remove
// all five to regenerate them: they are one set, and the authority that issued them is gone), and
// removes what it created when a write or the check fails. Nothing it prints holds key bytes.
const (
	hybridCommand          = "hybrid"
	hybridUsage            = "usage: demokeys hybrid --dir <directory> --tenant <tenant_id> --dataplane <dataplane_id> [--trust-domain <td>] [--control-host <host>]"
	hybridCAFile           = ".env.hybrid-ca.pem"
	hybridControlFile      = ".env.hybrid-control.pem"
	hybridControlKeyFile   = ".env.hybrid-control-key.pem"
	hybridDataplaneFile    = ".env.hybrid-dataplane.pem"
	hybridDataplaneKeyFile = ".env.hybrid-dataplane-key.pem"
	// The defaults: the local stack's data-plane trust domain and the Compose service name of control-api.
	hybridTrustDomain = "hybrid.local.agent-guard.invalid"
	hybridControlHost = "control-api"
)

// hybridTargets is the set, in creation order.
var hybridTargets = []string{hybridCAFile, hybridControlFile, hybridControlKeyFile, hybridDataplaneFile, hybridDataplaneKeyFile}

// hybridPKI writes the hybrid set of dir (see the command's documentation).
func hybridPKI(args []string, stderr io.Writer, now func() time.Time) int {
	flags := flag.NewFlagSet("demokeys hybrid", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("dir", "", "directory of the key files")
	tenant := flags.String("tenant", "", "the data plane's tenant id")
	dataplane := flags.String("dataplane", "", "the data plane id")
	trustDomain := flags.String("trust-domain", hybridTrustDomain, "the data-plane listener's trust domain")
	controlHost := flags.String("control-host", hybridControlHost, "the DNS name of control-api")
	if err := flags.Parse(args); err != nil || *dir == "" || *tenant == "" || *dataplane == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, hybridUsage)
		return 2
	}
	cfg := localpki.Config{TrustDomain: *trustDomain, TenantID: *tenant, DataplaneID: *dataplane, ControlHost: *controlHost, Now: now()}
	set, err := localpki.Mint(cfg)
	if err != nil {
		fmt.Fprintln(stderr, "demokeys: the tenant, data plane, trust domain or control host is invalid; nothing was written")
		return 2
	}
	root, err := os.OpenRoot(*dir)
	if err != nil {
		fmt.Fprintln(stderr, "demokeys: the target directory is unavailable")
		return 1
	}
	defer root.Close()
	if existing := present(root, hybridTargets); len(existing) != 0 {
		fmt.Fprintf(stderr, "demokeys: %s exists; nothing was written (remove all five hybrid files to regenerate them)\n", existing[0])
		return 1
	}
	contents := map[string][]byte{hybridCAFile: set.CACert, hybridControlFile: set.ControlCert, hybridControlKeyFile: set.ControlKey,
		hybridDataplaneFile: set.DataplaneCert, hybridDataplaneKeyFile: set.DataplaneKey}
	var created []string
	for _, name := range hybridTargets {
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
	if err := checkHybrid(root, cfg); err != nil {
		fmt.Fprintf(stderr, "demokeys: written files do not parse: %v\n", err)
		removeCreated(root, created)
		return 1
	}
	fmt.Fprintf(stderr, "demokeys: created %s (0600)\n", strings.Join(created, ", "))
	return 0
}

// checkHybrid reads the five files back (each a 0600 regular file) and checks them as one set.
func checkHybrid(root *os.Root, cfg localpki.Config) error {
	read := make([][]byte, len(hybridTargets))
	for i, name := range hybridTargets {
		raw, err := readPrivate(root, name)
		if err != nil {
			return fmt.Errorf("%s %v", name, err)
		}
		read[i] = raw
	}
	set := localpki.PKI{CACert: read[0], ControlCert: read[1], ControlKey: read[2], DataplaneCert: read[3], DataplaneKey: read[4]}
	if err := localpki.Check(set, cfg, cfg.Now); err != nil {
		return errors.New("the hybrid set is not one valid set")
	}
	return nil
}
