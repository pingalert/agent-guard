import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";

const here = (p: string) => new URL(p, import.meta.url);
const pkg = JSON.parse(readFileSync(here("../package.json"), "utf8"));
const INTERNAL = /\b(AH-\d|AR-\d|F-0\d|KF-\d|R\d{2,})|ent-?harness/i;

describe("@pingalert/agent-guard packaging", () => {
  it("is public at the first beta with the decided entry points", () => {
    expect(pkg.private).toBeUndefined();
    expect(pkg.version).toBe("0.1.0-beta.1");
    expect(pkg.license).toBe("Apache-2.0");
    expect(pkg.type).toBe("module");
    expect(pkg.main).toBe("./dist/index.js");
    expect(pkg.types).toBe("./dist/index.d.ts");
    expect(pkg.exports).toEqual({ ".": { types: "./dist/index.d.ts", import: "./dist/index.js" } });
    expect(pkg.files).toEqual(["dist", "README.md", "LICENSE"]);
    expect(pkg.engines).toEqual({ node: ">=20" });
    expect(pkg.scripts.build).toBe("tsc -p tsconfig.build.json");
  });

  it("depends on the exact published client version, not a local path", () => {
    expect(pkg.dependencies).toEqual({ "@pingalert/agent-guard-attach": "0.1.0-beta.1" });
  });

  it("points at the public repository and runs no install-time script", () => {
    expect(pkg.repository).toEqual({ type: "git", url: "git+https://github.com/pingalert/agent-guard.git", directory: "sdks/typescript/middleware" });
    expect(pkg.homepage).toBe("https://github.com/pingalert/agent-guard");
    for (const s of ["prepare", "prepack", "postinstall", "preinstall", "install"]) expect(pkg.scripts[s]).toBeUndefined();
  });

  it("ships the root licence byte for byte and a clean README with the install line", () => {
    expect(readFileSync(here("../LICENSE")).equals(readFileSync(here("../../../../LICENSE")))).toBe(true);
    const readme = readFileSync(here("../README.md"), "utf8");
    expect(readme).toContain("npm install @pingalert/agent-guard@beta");
    expect(readme).not.toMatch(INTERNAL);
    expect(JSON.stringify(pkg)).not.toMatch(INTERNAL);
  });
});
