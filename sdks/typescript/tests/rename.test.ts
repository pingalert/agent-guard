// PingAlert Agent Guard naming: the client package is @pingalert/agent-guard-attach.
import { describe, it, expect } from "vitest";
import { AgentGuardClient, ErrorV1 } from "@pingalert/agent-guard-attach";
import * as attach from "@pingalert/agent-guard-attach";
import * as guard from "../middleware/src";
import pkg from "../package.json";

describe("package naming", () => {
  it("imports the client from @pingalert/agent-guard-attach", () => {
    expect(typeof AgentGuardClient).toBe("function");
    expect(typeof ErrorV1).toBe("function");
  });
  it("no public export of either SDK starts with Agp", () => {
    expect(Object.keys(attach).filter((n) => n.startsWith("Agp"))).toEqual([]);
    expect(Object.keys(guard).filter((n) => n.startsWith("Agp"))).toEqual([]);
    expect(typeof (attach as any).AgentGuardClient).toBe("function");
  });
  it("is named @pingalert/agent-guard-attach", () => {
    expect(pkg.name).toBe("@pingalert/agent-guard-attach");
  });
});
