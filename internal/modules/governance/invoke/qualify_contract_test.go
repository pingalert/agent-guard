package invoke

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The qualification list is served by the data plane, which left this repository: the
// contract is consumed from outside and pinned here. testdata/qualification-list.schema.json is
// the JSON of paths./v1/qualifications.get.responses.200.content.application/json.schema of
// api/openapi/platform-v1.yaml at commit 064bcb001d0510c48e148ceda9c79b156674afbd (main before
//), with aliases resolved and no $ref.
const qualificationListSchema = "qualification-list.schema.json"

// TestRecordedQualificationListsMatchPinnedContract proves the recorded DEP answers the reader is
// tested against are valid bodies of the pinned qualification-list contract.
func TestRecordedQualificationListsMatchPinnedContract(t *testing.T) {
	validateRecorded(t, loadFixture(t).Recorded)
}

// validateRecorded proves each recorded response is a valid 200 body of the pinned public
// GET /v1/qualifications contract (real-server proof of the recordings: see blocked_by).
func validateRecorded(t *testing.T, recorded map[string]json.RawMessage) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", qualificationListSchema))
	if err != nil {
		t.Fatal(err)
	}
	schemaDoc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft2020)
	if err = compiler.AddResource("qualification-list.json", schemaDoc); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile("qualification-list.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"blocked", "qualified", "empty"} {
		instance, err := jsonschema.UnmarshalJSON(strings.NewReader(string(recorded[name])))
		if err != nil {
			t.Fatal(err)
		}
		if err = schema.Validate(instance); err != nil {
			t.Fatalf("recorded %s violates the public contract: %v", name, err)
		}
	}
	// The schema is closed: an unknown field must not validate (guards against a vacuous schema).
	bogus, _ := jsonschema.UnmarshalJSON(strings.NewReader(`{"items":[],"extra":true}`))
	if schema.Validate(bogus) == nil {
		t.Fatal("contract schema accepted an unknown property")
	}
}
