import { describe, expect, it } from "vitest";
import { auditFileContent, buildReport } from "../src/auditor.js";

describe("repoguard v0.2.0 expanded 20-rule coverage", () => {
  it("detects CORS wildcard+creds, ReDoS, cron storm, unprotected Redis, missing img alt & .gitignore .env", () => {
    const f = [
      ...auditFileContent('app.use(cors({ origin: "*", credentials: true }));\nconst r = /(a+)+/;\n', "src/app.ts"),
      ...auditFileContent('schedule: "* * * * *"\n', ".github/workflows/cron.yml"),
      ...auditFileContent("protected-mode no\nbind 0.0.0.0\n", "redis.conf"),
      ...auditFileContent('<img src="/x.png" />\n', "src/Logo.tsx"),
      ...auditFileContent("node_modules/\ndist/\n", ".gitignore"),
    ];
    const rep = buildReport(f, 5);
    const rules = new Set(rep.findings.map((x) => x.rule));
    expect(rules.has("RG015-CORS-WILDCARD-CREDENTIALS")).toBe(true);
    expect(rules.has("RG016-REDOS-NESTED-QUANTIFIER")).toBe(true);
    expect(rules.has("RG017-CRON-STORM-OR-IMPOSSIBLE")).toBe(true);
    expect(rules.has("RG018-REDIS-UNPROTECTED")).toBe(true);
    expect(rules.has("RG019-A11Y-MISSING-IMG-ALT")).toBe(true);
    expect(rules.has("RG020-GITIGNORE-MISSING-ENV")).toBe(true);
    expect(rep.recommendedClis).toContain("@farryq/corslint");
    expect(rep.recommendedClis).toContain("@farryq/regexguard");
    expect(rep.recommendedClis).toContain("@farryq/gitguard");
  });
});
