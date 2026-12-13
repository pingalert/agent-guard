package policytemplates

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// schemaPins records, per template, the overlay.schema.json each template digest shipped with
//. A template's Digest covers policy.rego (and its library modules), not its schema;
// it is kept that way so that a binary that changes nothing about a template does not move
// the digest every stored policy version is bound to (the gateway refuses a version whose
// template digest differs, see TestToolHistoryTemplate). So a schema change must also change
// policy.rego, and this pin makes that a test failure instead of a convention: a schema-only
// change fails here, because the digest it ships under is already pinned to another schema.
//
// When a template changes on purpose, change policy.rego too (a comment naming the change is
// enough) and add the new digest with its schema below; never edit a pinned pair.
var schemaPins = map[string]map[string]string{
	"tool-access": {
		"sha256:af9c9ca434df0880765f72d87526daa1b2d8b7b6c1249d8fee574bc6999f490f": "sha256:6bfc5d6f02c0f2b89fc4ce76dc72853ea1d77f319584c561dfc4e4336d51b747",
	},
	"tool-history": {
		"sha256:c932891dd313e6c5b2c2ed9d027efd082f28ec1f5d45dc7995e479be0d51fa94": "sha256:1f554f02f1590f476c1db196c026cbb1c24a35f2e2de55aea9080a0837c15c9c",
	},
	"tool-injection": {
		"sha256:8b2eab82c24a191cf169886e93b6adfaf39e9f2664c325a9977a205ea6f42f62": "sha256:d1a22c74de0cb08fbea29a1a3402446bbb1597cbfd601c1e85f80c6b9bd47b81",
	},
	"tool-steer": {
		"sha256:c8d2aa36f29a28a273fa400bf80e1f59d4203eb03717f31a927214a9954d606c": "sha256:7fb963c899bbb0608cf44ab22cf97a133998d1a4748c6c52d5a7432419570ce2",
	},
}

func schemaDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// checkSchemaPin is the pin rule for one template: its digest must be pinned, and pinned to
// exactly the schema it ships.
func checkSchemaPin(pins map[string]map[string]string, tpl Template) string {
	byDigest, ok := pins[tpl.ID]
	if !ok {
		return "template " + tpl.ID + " has no schema pin: add it to schemaPins"
	}
	pinned, ok := byDigest[tpl.Digest]
	if !ok {
		return "template " + tpl.ID + " ships a new digest " + tpl.Digest + ": add it with its schema " + schemaDigest(tpl.Schema) + " to schemaPins"
	}
	if pinned != schemaDigest(tpl.Schema) {
		return "template " + tpl.ID + ": overlay.schema.json changed but policy.rego did not, so the template digest " + tpl.Digest +
			" would name two schemas; change policy.rego too, then pin the new digest"
	}
	return ""
}

// TestSchemaChangeMovesTheTemplateDigest: every shipped template's digest is pinned
// to the schema it ships, and a schema-only change is refused.
func TestSchemaChangeMovesTheTemplateDigest(t *testing.T) {
	all, err := All()
	if err != nil {
		t.Fatal(err)
	}
	for _, tpl := range all {
		if msg := checkSchemaPin(schemaPins, tpl); msg != "" {
			t.Error(msg)
		}
	}
	// The rule itself: a schema-only change is caught, a change of both is a new pin.
	tpl := all[0]
	changed := tpl
	changed.Schema = append(append([]byte(nil), tpl.Schema...), '\n')
	if msg := checkSchemaPin(schemaPins, changed); msg == "" {
		t.Fatal("a schema-only change passed the pin")
	}
	changed.Digest = "sha256:" + schemaDigest([]byte("another policy.rego"))[7:]
	if msg := checkSchemaPin(schemaPins, changed); msg == "" {
		t.Fatal("an unpinned new digest passed the pin")
	}
}
