import { describe, expect, it } from "vitest";
import { buildDemoReport } from "../src/auditor.js";
import { renderHtml, renderSarif, renderSummary } from "../src/reporter.js";

describe("repoguard v0.6.0", () => {
  it("renders dark-mode HTML dashboard, one-line summary, and updated SARIF version", () => {
    const report = buildDemoReport();
    const html = renderHtml(report, "Demo Dashboard");
    expect(html).toContain("<!doctype html>");
    expect(html).toContain("Demo Dashboard");
    expect(html).toContain(`Grade ${report.grade}`);

    const summary = renderSummary(report);
    expect(summary).toContain(`repoguard: ${report.score}/100 (Grade ${report.grade})`);

    const sarif = JSON.parse(renderSarif(report));
    expect(sarif.runs[0].tool.driver.version).toBe("0.6.0");
  });
});
