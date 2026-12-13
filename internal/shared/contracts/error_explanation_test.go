package contracts

import (
	"strings"
	"testing"
)

// TestParseErrorJSONExplanation: ErrorV1 may carry decision_id, reason_class,
// reason_family and reason_code before error.proto has them; each is validated, any other unknown field is still
// refused, and the body is validated whichever of the four it carries alone.
func TestParseErrorJSONExplanation(t *testing.T) {
	valid := fixture(t, "error_v1")
	with := func(extra string) []byte {
		return []byte(strings.Replace(string(valid), `"code"`, extra+`"code"`, 1))
	}
	id := `"decision_id":"018f7777-7777-7777-8777-777777777779",`
	accepted := map[string][]byte{
		"both":          with(id + `"reason_class":"kill_engaged",`),
		"id":            with(id),
		"class":         with(`"reason_class":"tenant_suspended",`),
		"all four":      with(id + `"reason_class":"kill_engaged","reason_family":"killed","reason_code":"kill_switch",`),
		"code alone":    with(`"reason_code":"policy_risk_high",`),
		"family alone":  with(`"reason_family":"budget",`),
		"64-char code":  with(`"reason_code":"` + "a" + strings.Repeat("b_", 31) + "c" + `",`),
		"15-hex run":    with(`"reason_code":"a` + strings.Repeat("0", 14) + `",`),
		"digits inside": with(`"reason_code":"policy_v2_rule",`),
	}
	for _, family := range []string{"injection_suspected", "off_task", "peer_chain_invalid", "budget", "killed"} {
		accepted["family "+family] = with(id + `"reason_class":"policy_denied","reason_family":"` + family + `",`)
	}
	if n := len(`a` + strings.Repeat("b_", 31) + `c`); n != 64 {
		t.Fatalf("setup: the 64-character code is %d characters", n)
	}
	for name, data := range accepted {
		if _, err := ParseErrorJSON(data); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	for name, data := range map[string][]byte{
		"id not a uuid":          with(`"decision_id":"not-a-uuid",`),
		"id not v7":              with(`"decision_id":"018f7777-7777-4777-8777-777777777779",`),
		"id not a string":        with(`"decision_id":7,`),
		"id null":                with(`"decision_id":null,`),
		"class outside set":      with(`"reason_class":"because_policy_x_scored_91",`),
		"class not a string":     with(`"reason_class":["quota"],`),
		"other unknown field":    with(id + `"alien":"value",`),
		"family outside set":     with(id + `"reason_family":"prompt_injection",`),
		"family alone, unknown":  with(`"reason_family":"threshold_91",`),
		"family not a string":    with(`"reason_family":["budget"],`),
		"family null":            with(`"reason_family":null,`),
		"family empty":           with(`"reason_family":"",`),
		"65-char code":           with(`"reason_code":"` + "a" + strings.Repeat("b_", 31) + "cd" + `",`),
		"code with upper case":   with(`"reason_code":"Policy_risk_high",`),
		"code with a space":      with(`"reason_code":"policy risk",`),
		"code with a dash":       with(`"reason_code":"policy-risk",`),
		"code starts with digit": with(`"reason_code":"9policy",`),
		"code empty":             with(`"reason_code":"",`),
		"code not a string":      with(`"reason_code":7,`),
		"code null":              with(`"reason_code":null,`),
		"credential-shaped code": with(`"reason_code":"policy_secret_in_input",`),
		"token-shaped code":      with(`"reason_code":"approval_token_reused",`),
		"code with a 32-hex run": with(`"reason_code":"policy_` + strings.Repeat("0123456789abcdef", 2) + `",`),
		"code with a 16-hex run": with(`"reason_code":"a` + strings.Repeat("f", 15) + `",`),
		"code and an alien":      with(`"reason_code":"kill_switch","alien":"value",`),
	} {
		if _, err := ParseErrorJSON(data); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
