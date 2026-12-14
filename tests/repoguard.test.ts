import { describe, expect, it } from "vitest";
import { buildDemoReport } from "../src/auditor.js";
import { renderMarkdown, renderSarif, renderTerminal } from "../src/reporter.js";

describe("repoguard flagship meta-auditor", () => {
  it("audits Docker, Terraform, GitHub Actions, JWT, SQLi & logs with score, grade & CLI recommendations", () => {
    const rep = buildDemoReport();
    expect(rep.totalFindings).toBeGreaterThanOrEqual(7);
    expect(rep.score).toBeLessThan(100);
    expect(rep.recommendedClis).toContain("@farryq/docklint");
    expect(rep.recommendedClis).toContain("@farryq/iacguard");
    expect(rep.recommendedClis).toContain("@farryq/sqllint");
    expect(renderTerminal(rep)).toContain("Recommended deep-dive @farryq CLIs");
    expect(renderMarkdown(rep)).toContain("repoguard Full-Stack Audit");
    expect(JSON.parse(renderSarif(rep)).version).toBe("2.1.0");
  });
});
