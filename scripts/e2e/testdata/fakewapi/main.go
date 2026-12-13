//go:build ignore

// Command fakewapi is a TEST-ONLY SPIFFE Workload API for TestPlatformToolGwKind
// (spec §Integration). It is never part of a product image: the kind test
// builds it statically, packages it FROM scratch and runs it as a DaemonSet in place of the
// SPIRE agent, serving the same Unix socket path the SPIRE agent uses.
//
// It serves, from PEM files the test generates at run time (a test X.509 authority for the
// chart fragment's trust domain):
//
//	FetchX509SVID     the gateway's server X.509-SVID (svid.pem, svid-key.pem) and the bundle
//	FetchX509Bundles  the X.509 bundle (bundle.pem) keyed by the trust domain's SPIFFE ID
//	FetchJWTBundles   an EMPTY JWT authority set for the trust domain (trusts no JWT-SVID),
//	                  unless -jwt-bundles=false, which withholds it: go-spiffe's bundle source
//	                  then never completes, so tool-gw stays unready (sub-test
//	                  jwt_bundles_required)
//
// FetchJWTSVID and ValidateJWTSVID are unimplemented: the hosted listener accepts X.509-SVIDs
// only.
package main

import (
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"

	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"google.golang.org/grpc"
)

type server struct {
	workload.UnimplementedSpiffeWorkloadAPIServer
	td         string
	svidID     string
	svid       []byte // DER chain, leaf first
	key        []byte // PKCS#8 DER
	bundle     []byte // DER CA certificates
	jwtBundles bool
}

func (s *server) FetchX509SVID(_ *workload.X509SVIDRequest, stream grpc.ServerStreamingServer[workload.X509SVIDResponse]) error {
	if err := stream.Send(&workload.X509SVIDResponse{Svids: []*workload.X509SVID{{
		SpiffeId: s.svidID, X509Svid: s.svid, X509SvidKey: s.key, Bundle: s.bundle,
	}}}); err != nil {
		return err
	}
	<-stream.Context().Done()
	return nil
}

func (s *server) FetchX509Bundles(_ *workload.X509BundlesRequest, stream grpc.ServerStreamingServer[workload.X509BundlesResponse]) error {
	if err := stream.Send(&workload.X509BundlesResponse{Bundles: map[string][]byte{"spiffe://" + s.td: s.bundle}}); err != nil {
		return err
	}
	<-stream.Context().Done()
	return nil
}

func (s *server) FetchJWTBundles(_ *workload.JWTBundlesRequest, stream grpc.ServerStreamingServer[workload.JWTBundlesResponse]) error {
	if s.jwtBundles {
		if err := stream.Send(&workload.JWTBundlesResponse{Bundles: map[string][]byte{"spiffe://" + s.td: []byte(`{"keys":[]}`)}}); err != nil {
			return err
		}
	}
	<-stream.Context().Done()
	return nil
}

// derBlocks reads a PEM file and concatenates the DER bytes of every block of the given type.
func derBlocks(path, blockType string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []byte
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			break
		}
		if block.Type == blockType {
			out = append(out, block.Bytes...)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no %s block", path, blockType)
	}
	return out, nil
}

func main() {
	socket := flag.String("socket", "/run/spire/agent-sockets/spire-agent.sock", "Unix socket path")
	dir := flag.String("dir", "/etc/fakewapi", "directory holding svid.pem, svid-key.pem, bundle.pem")
	td := flag.String("trust-domain", "", "trust domain (required)")
	svidID := flag.String("svid-id", "", "SPIFFE ID of the served server SVID (required)")
	jwt := flag.Bool("jwt-bundles", true, "serve the (empty) JWT bundle for the trust domain")
	flag.Parse()
	if *td == "" || *svidID == "" {
		log.Fatal("fakewapi: -trust-domain and -svid-id are required")
	}
	s := &server{td: *td, svidID: *svidID, jwtBundles: *jwt}
	var err error
	if s.svid, err = derBlocks(filepath.Join(*dir, "svid.pem"), "CERTIFICATE"); err != nil {
		log.Fatal(err)
	}
	if s.key, err = derBlocks(filepath.Join(*dir, "svid-key.pem"), "PRIVATE KEY"); err != nil {
		log.Fatal(err)
	}
	if s.bundle, err = derBlocks(filepath.Join(*dir, "bundle.pem"), "CERTIFICATE"); err != nil {
		log.Fatal(err)
	}
	if err = os.Remove(*socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Fatal(err)
	}
	ln, err := net.Listen("unix", *socket)
	if err != nil {
		log.Fatal(err)
	}
	// The gateway runs as a non-root user; the socket must be connectable by it.
	if err = os.Chmod(*socket, 0o666); err != nil {
		log.Fatal(err)
	}
	g := grpc.NewServer()
	workload.RegisterSpiffeWorkloadAPIServer(g, s)
	log.Printf("fakewapi: serving %s trust_domain=%s svid=%s jwt_bundles=%t", *socket, *td, *svidID, *jwt)
	log.Fatal(g.Serve(ln))
}
