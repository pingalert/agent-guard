package placement

import "testing"

// TestLoadExpectedStrict: the fixture loader rejects duplicate and case-variant keys.
func TestLoadExpectedStrict(t *testing.T) {
	for name, raw := range map[string]string{
		"duplicate":    `{"hybrid-dp":[],"hybrid-dp":[]}`,
		"case variant": `{"hybrid-dp":[{"id":"x","ID":"y","boundary":"in-plane","hosts":[],"classes":{}}]}`,
		"unknown":      `{"hybrid-dp":[{"id":"x","boundary":"in-plane","hosts":[],"classes":{},"extra":1}]}`,
		"trailing":     `{} {}`,
	} {
		if _, err := LoadExpected([]byte(raw)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}
