// a deny whose gateway named a reason class reads back to the model with the fixed remediation hint and
// the decision id; a deny without one reads exactly as before (an older gateway).
import { describe, it, expect } from "vitest";
import { PermissionDenied, PolicyDenied, REMEDIATION } from "@pingalert/agent-guard-attach";
import { verdictText, type Verdict } from "../src";

const DECISION = "01999999-0000-7000-8000-0000000000f1";
const CODE = "ERROR_CODE_V1_PERMISSION_DENIED";

describe("deny verdict text", () => {
  it("a named class adds the hint and the decision id", () => {
    const error = new PolicyDenied(403, CODE, "risk_high", "r3");
    error.reasonClass = "policy_denied";
    error.decisionId = DECISION;
    const v: Verdict = { kind: "deny", capability: "a", message: "risk_high", reason: "", error };
    expect(verdictText(v)).toBe(`Denied by policy: risk_high. ${REMEDIATION.policy_denied} Decision id: ${DECISION}.`);
    error.decisionId = undefined;
    expect(verdictText(v)).toBe(`Denied by policy: risk_high. ${REMEDIATION.policy_denied}`);
  });

  it("no class leaves the text as it was", () => {
    const error = new PermissionDenied(403, CODE, "risk_high", "r3");
    expect(verdictText({ kind: "deny", capability: "a", message: "risk_high", reason: "", error })).toBe("Denied by policy: risk_high.");
    expect(verdictText({ kind: "deny", capability: "a", message: "", reason: "" })).toBe("Denied by policy: not permitted.");
    expect(verdictText({ kind: "deny", capability: "a", message: "m", reason: "", error: new Error("plain") })).toBe("Denied by policy: m.");
  });
});
