package toolgw

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/klauspost/compress/zstd"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

// policy archive loading (spec §2 steps 6-9). The archive named by a signed
// PolicyBundleV1 is bundles/{tenant}/{bundle}/{version}.tar.zst. It is only ever handled in
// memory: its SHA-256 must equal the signed manifest digest before a single byte is decoded,
// the zstd decoder is bounded (16 MiB memory, 8 MiB window, one goroutine), decompressed
// bytes are counted through a LimitReader (the tar header Size is never trusted), and only
// regular entries with clean relative names are accepted. Exactly the manifest's
// policy_paths are taken from the result; the listed .rego modules are compiled with OPA
// (rego v1, the risk_register.go pattern) and data.entharness.bundle.allow must be
// exactly true for a privileged call. Nothing is written to disk.

const (
	// MaxArchiveBytes bounds the compressed archive (the control plane's publish bound).
	MaxArchiveBytes = 8 << 20

	maxExtractedBytes    = 8 << 20
	maxArchiveEntries    = 256
	zstdMaxMemory        = 16 << 20
	zstdMaxWindow        = 8 << 20
	bundlePolicyQuery    = "data.entharness.bundle.allow"
	bundlePolicyTimeout  = time.Second
	bundlePolicySuffix   = ".rego"
	reasonDigestMismatch = "bundle_digest_mismatch"
	reasonArchiveInvalid = "bundle_archive_invalid"
	reasonPolicyMissing  = "bundle_policy_missing"
	reasonPolicyInvalid  = "bundle_policy_invalid"
	reasonPolicyDenied   = "bundle_policy_denied"
)

// bundleUnsafeBuiltins are refused at compile time: a bundle policy decides on its input
// alone and may never reach the network, the process environment or the wall clock.
var bundleUnsafeBuiltins = map[string]struct{}{
	"http.send": {}, "net.lookup_ip_addr": {}, "net.cidr_expand": {}, "opa.runtime": {},
	"time.now_ns": {}, "rand.intn": {}, "uuid.rfc4122": {}, "trace": {}, "print": {},
}

var (
	errArchiveInvalid = errors.New("toolgw: policy archive invalid")
	errPolicyMissing  = errors.New("toolgw: listed policy path missing from the archive")
	errPolicyInvalid  = errors.New("toolgw: listed policy does not compile")
)

// archiveDigestMatches reports whether sha256(archive) is the signed "sha256:<hex>" digest.
func archiveDigestMatches(archive []byte, digest string) bool {
	sum := sha256.Sum256(archive)
	want := "sha256:" + hex.EncodeToString(sum[:])
	return len(archive) > 0 && subtle.ConstantTimeCompare([]byte(want), []byte(digest)) == 1
}

// countingReader counts what the tar reader consumed from the bounded decoder.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// extractArchive decodes a .tar.zst policy archive into memory. Every violation of the
// bounds or of the entry rules is errArchiveInvalid.
func extractArchive(archive []byte) (map[string][]byte, error) {
	if len(archive) == 0 || len(archive) > MaxArchiveBytes {
		return nil, errArchiveInvalid
	}
	dec, err := zstd.NewReader(bytes.NewReader(archive), zstd.WithDecoderMaxMemory(zstdMaxMemory),
		zstd.WithDecoderMaxWindow(zstdMaxWindow), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, errArchiveInvalid
	}
	defer dec.Close()
	counted := &countingReader{r: io.LimitReader(dec, maxExtractedBytes+1)}
	tr := tar.NewReader(counted)
	files := map[string][]byte{}
	for entries := 0; ; entries++ {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || entries >= maxArchiveEntries || hdr.Typeflag != tar.TypeReg || !cleanEntryName(hdr.Name) {
			return nil, errArchiveInvalid
		}
		if _, dup := files[hdr.Name]; dup {
			return nil, errArchiveInvalid
		}
		body, err := io.ReadAll(tr)
		if err != nil || counted.n > maxExtractedBytes {
			return nil, errArchiveInvalid
		}
		files[hdr.Name] = body
	}
	if counted.n > maxExtractedBytes {
		return nil, errArchiveInvalid
	}
	return files, nil
}

// cleanEntryName accepts only a clean, relative, traversal-free name. The tar reader has
// already applied any PAX or GNU long-name record, so this is the effective name.
func cleanEntryName(name string) bool {
	if name == "" || strings.ContainsAny(name, "\x00\\") || path.Clean(name) != name || path.IsAbs(name) {
		return false
	}
	return !slices.Contains(strings.Split(name, "/"), "..")
}

// bundlePolicy is the prepared data.entharness.bundle.allow query of one verified bundle.
type bundlePolicy struct {
	prepared rego.PreparedEvalQuery
}

// loadBundlePolicy takes exactly the manifest's policy_paths from the extracted archive
// (unlisted entries are ignored) and compiles the listed .rego modules.
func loadBundlePolicy(files map[string][]byte, policyPaths []string) (*bundlePolicy, error) {
	options := []func(*rego.Rego){rego.Query(bundlePolicyQuery), rego.SetRegoVersion(ast.RegoV1),
		rego.UnsafeBuiltins(bundleUnsafeBuiltins), rego.StrictBuiltinErrors(true)}
	for _, p := range policyPaths {
		source, ok := files[p]
		if !ok {
			return nil, errPolicyMissing
		}
		if strings.HasSuffix(p, bundlePolicySuffix) {
			options = append(options, rego.Module(p, string(source)))
		}
	}
	prepared, err := rego.New(options...).PrepareForEval(context.Background())
	if err != nil {
		return nil, errPolicyInvalid
	}
	return &bundlePolicy{prepared: prepared}, nil
}

// allow evaluates the bundle policy on the call's authorization input
// (policy.InputFromEnvelope, the document the platform authz policy sees). Only a single
// boolean true allows; undefined, false, any other value and any error deny.
func (p *bundlePolicy) allow(ctx context.Context, envelope *platformv1.ActionEnvelopeV1) bool {
	if p == nil || envelope == nil || ctx.Err() != nil {
		return false
	}
	raw, err := json.Marshal(policy.InputFromEnvelope(envelope))
	if err != nil {
		return false
	}
	var input map[string]any
	if err = json.Unmarshal(raw, &input); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, bundlePolicyTimeout)
	defer cancel()
	results, err := p.prepared.Eval(ctx, rego.EvalInput(input))
	if err != nil || len(results) != 1 || len(results[0].Expressions) != 1 {
		return false
	}
	allowed, ok := results[0].Expressions[0].Value.(bool)
	return ok && allowed
}
