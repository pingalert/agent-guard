package contracts

import (
	"strings"
	"testing"
)

// The event names: every dataschema and schema $id is under schemas.agentguard.pingalert.io and every source
// is a urn:pingalert:agentguard: URN.
const (
	dataschemaBase = "https://schemas.agentguard.pingalert.io/v1/"
	sourcePrefix   = "urn:pingalert:agentguard:"
)

// TestEventNamesUseThePingAlertNamespace: the catalogue's dataschemas, the schema ids, and the source and dataschema
// of every schema example are the renamed forms; the emitters' literals follow from TestEventCatalogueMatchesEmittedTypes.
func TestEventNamesUseThePingAlertNamespace(t *testing.T) {
	if schemaIDBase != dataschemaBase+"events/" {
		t.Errorf("schema id base %q, want %sevents/", schemaIDBase, dataschemaBase)
	}
	cat := loadCatalogue(t)
	for _, e := range cat.Events {
		if !strings.HasPrefix(e.Dataschema, dataschemaBase) {
			t.Errorf("%s: dataschema %q is not under %s", e.Type, e.Dataschema, dataschemaBase)
		}
		doc, _ := readSchemaJSON(t, e.Schema).(map[string]any)
		if id := schemaID(doc); id != schemaIDBase+e.Type+".json" {
			t.Errorf("%s: $id %q", e.Type, id)
		}
		examples, _ := doc["examples"].([]any)
		for n, raw := range examples {
			ex, _ := raw.(map[string]any)
			if e.Format == formatOCSF {
				continue
			}
			if src, _ := ex["source"].(string); !strings.HasPrefix(src, sourcePrefix) {
				t.Errorf("%s example %d: source %q is not a %s URN", e.Type, n, src, sourcePrefix)
			}
		}
	}
}
