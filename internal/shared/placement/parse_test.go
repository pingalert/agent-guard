package placement

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestCanonicalDigestMatchesPythonJSONDumps: Digest serializes exactly like Python's
// json.dumps(sort_keys=True, separators=(",", ":")) with ensure_ascii (sorted keys,
// \uXXXX escapes for non-ASCII and DEL, surrogate pairs above the BMP, no HTML escaping), so
// the Go reader and data_placement.rego agree on the policy digest. The expected bytes were
// produced by Python 3 json.dumps on the same input; no evidence file is read (the suite
// must pass in a clean checkout).
func TestCanonicalDigestMatchesPythonJSONDumps(t *testing.T) {
	in := []byte(`{"z":[1,true,null,"caf\u00e9 \u2603 \ud83d\ude00"],"a":{"b\"q":"tab\tnl\n","A":"<&>"},"m":"\u007f\u0001","n":-42}`)
	const python = `{"a":{"A":"<&>","b\"q":"tab\tnl\n"},"m":"\u007f\u0001","n":-42,"z":[1,true,null,"caf\u00e9 \u2603 \ud83d\ude00"]}`
	tree, err := decodeStrict(in)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err = writeCanonical(&b, tree); err != nil {
		t.Fatal(err)
	}
	if b.String() != python {
		t.Fatalf("canonical form\n got %s\nwant %s", b.String(), python)
	}
	digest, err := canonicalDigest(tree)
	if err != nil || digest != "sha256:b0793f2260ff200930cca345f5d2704866376f54b3c8ad13f5b9a9609003c677" {
		t.Fatalf("digest %s, %v", digest, err)
	}
	if _, err = canonicalDigest(map[string]any{"x": json.Number("1.5")}); err == nil {
		t.Fatal("non-integer number canonicalized (Python float formatting is not reproduced; must fail closed)")
	}
}
