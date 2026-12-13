package platform.authz_test

import rego.v1

import data.platform.authz

test_allow if {
	decision := authz.decision with input as {
		"capability": "dataset.read",
		"principal": {"type": "PRINCIPAL_TYPE_V1_USER"},
		"risk": {"level": "RISK_LEVEL_V1_LOW"},
		"labels": {"team": "quality"},
	}
	decision.outcome == "allow"
	decision.reasons == ["capability_allowed"]
}

test_deny if {
	decision := authz.decision with input as {
		"capability": "dataset.read",
		"principal": {"type": "PRINCIPAL_TYPE_V1_USER"},
		"risk": {"level": "RISK_LEVEL_V1_HIGH"},
	}
	decision.outcome == "deny"
	decision.reasons == ["risk_high"]
}

test_require_approval if {
	decision := authz.decision with input as {
		"capability": "dataset.write",
		"principal": {"type": "PRINCIPAL_TYPE_V1_USER"},
		"risk": {"level": "RISK_LEVEL_V1_MEDIUM"},
	}
	decision.outcome == "require_approval"
	decision.reasons == ["risk_medium"]
	decision.obligations == ["human_approval"]
}
