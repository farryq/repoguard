import { describe, expect, it } from "vitest";
import { auditFileContent, generateCiWorkflow } from "../src/auditor.js";

describe("repoguard v0.4.0 rules & --init-ci", () => {
  it("flags K8s hostNetwork/hostPID", () => {
    const yaml = "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n";
    expect(auditFileContent(yaml, "k8s/pod.yaml").some((f) => f.rule === "RG026-K8S-HOST-NAMESPACE")).toBe(true);
  });

  it("flags Dockerfile ADD remote URL", () => {
    const df = "FROM node:22-alpine\nADD https://example.com/app.tar.gz /app/\nUSER node\n";
    expect(auditFileContent(df, "Dockerfile").some((f) => f.rule === "RG027-DOCKER-ADD-REMOTE-URL")).toBe(true);
  });

  it("flags dynamic eval()", () => {
    const js = "export function run(input: string) { return eval(input); }\n";
    expect(auditFileContent(js, "src/run.ts").some((f) => f.rule === "RG028-DYNAMIC-CODE-EXEC")).toBe(true);
  });

  it("flags Helm default credentials", () => {
    const vals = "auth:\n  adminPassword: changeme\n";
    expect(auditFileContent(vals, "charts/app/values.yaml").some((f) => f.rule === "RG029-HELM-DEFAULT-SECRET")).toBe(true);
  });

  it("flags committed .env secret values but ignores .env.example", () => {
    const env = "DATABASE_URL=postgres://admin:supersecret@db.internal:5432/app\n";
    expect(auditFileContent(env, ".env.production").some((f) => f.rule === "RG030-ENV-COMMITTED-SECRET")).toBe(true);
    expect(auditFileContent(env, ".env.example").some((f) => f.rule === "RG030-ENV-COMMITTED-SECRET")).toBe(false);
  });

  it("generates a valid GitHub Actions SARIF workflow", () => {
    const wf = generateCiWorkflow(85);
    expect(wf).toContain("--min-score 85");
    expect(wf).toContain("github/codeql-action/upload-sarif@v3");
    expect(wf).toContain("timeout-minutes: 10");
  });
});
