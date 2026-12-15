import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { auditPath, installPreCommitHook, isTestOrFixturePath } from "../src/auditor.js";

describe("repoguard v0.5.0 real-world noise reduction & pre-commit hook", () => {
  it("skips test/fixture files by default and includes them with includeTests: true", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rg-v050-"));
    fs.mkdirSync(path.join(tmp, "tests"), { recursive: true });
    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "tests", "exploit.test.ts"), "eval(userInput);\n");
    fs.writeFileSync(path.join(tmp, "src", "clean.ts"), "export const ok = true;\n");

    const defaultReport = auditPath(tmp);
    expect(defaultReport.totalFindings).toBe(0);
    expect(defaultReport.score).toBe(100);

    const withTests = auditPath(tmp, { includeTests: true });
    expect(withTests.totalFindings).toBeGreaterThan(0);
    expect(isTestOrFixturePath("src/__tests__/foo.ts")).toBe(true);
    expect(isTestOrFixturePath("src/auth.ts")).toBe(false);
  });

  it("respects .repoguardignore patterns", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rg-ignore-"));
    fs.mkdirSync(path.join(tmp, "generated"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".repoguardignore"), "# ignore generated code\ngenerated/\n");
    fs.writeFileSync(path.join(tmp, "generated", "legacy.ts"), "eval(x);\n");

    const report = auditPath(tmp);
    expect(report.totalFindings).toBe(0);
  });

  it("installs and idempotently preserves pre-commit hook", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rg-hook-"));
    fs.mkdirSync(path.join(tmp, ".git", "hooks"), { recursive: true });

    const first = installPreCommitHook(tmp, "high");
    expect(first.status).toBe("created");
    expect(fs.readFileSync(first.hookPath, "utf8")).toContain("@farryq/repoguard --staged --fail-on high");

    const second = installPreCommitHook(tmp, "high");
    expect(second.status).toBe("already_installed");
  });
});
