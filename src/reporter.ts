import type { AuditReport, Finding, Severity } from "./auditor.js";

const SEV_ICON: Record<Severity, string> = {
  critical: "[CRIT]",
  high: "[HIGH]",
  medium: "[MED ]",
  low: "[LOW ]",
};

export function renderTerminal(report: AuditReport): string {
  const lines = [
    `repoguard — Score: ${report.score}/100 (Grade ${report.grade}) | ${report.scannedFiles} file(s), ${report.totalFindings} finding(s)`,
    `  critical=${report.bySeverity.critical}  high=${report.bySeverity.high}  medium=${report.bySeverity.medium}  low=${report.bySeverity.low}`,
    "",
  ];
  if (report.findings.length === 0) {
    lines.push("OK: Clean repository! Score 100/100 (Grade A).");
    return lines.join("\n");
  }
  for (const f of report.findings) {
    lines.push(`${SEV_ICON[f.severity]} ${f.rule} [${f.category}]  ${f.file}:${f.line}`);
    lines.push(`       ${f.message}`);
    lines.push(`       Fix: ${f.fix} (Deep audit: npx ${f.deepDiveCli})`);
  }
  if (report.recommendedClis.length > 0) {
    lines.push("");
    lines.push("Recommended deep-dive @farryq CLIs for this repo:");
    for (const cli of report.recommendedClis) {
      lines.push(`  - npx ${cli} .`);
    }
  }
  return lines.join("\n");
}

export function renderSarif(report: AuditReport): string {
  const levelMap: Record<Severity, "error" | "warning" | "note"> = {
    critical: "error",
    high: "error",
    medium: "warning",
    low: "note",
  };
  return JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "repoguard",
              version: "0.1.0",
              informationUri: "https://github.com/farryq/repoguard",
            },
          },
          results: report.findings.map((f: Finding) => ({
            ruleId: f.rule,
            level: levelMap[f.severity],
            message: { text: `[${f.category}] ${f.message} Fix: ${f.fix}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.file },
                  region: { startLine: Math.max(1, f.line) },
                },
              },
            ],
          })),
        },
      ],
    },
    null,
    2
  );
}

export function renderMarkdown(report: AuditReport): string {
  const header = [
    `### repoguard Full-Stack Audit — **${report.score}/100 (Grade ${report.grade})**`,
    `- **Files scanned**: ${report.scannedFiles}`,
    `- **Findings**: ${report.totalFindings} (critical: ${report.bySeverity.critical}, high: ${report.bySeverity.high}, medium: ${report.bySeverity.medium}, low: ${report.bySeverity.low})`,
    "",
  ];
  if (report.findings.length === 0) {
    header.push("✅ Clean repository! No security or DevSecOps issues found.");
    return header.join("\n");
  }
  header.push("| Severity | Category | Rule | Location | Message | Deep-Dive CLI |");
  header.push("| :--- | :--- | :--- | :--- | :--- | :--- |");
  for (const f of report.findings) {
    header.push(`| **${f.severity.toUpperCase()}** | ${f.category} | \`${f.rule}\` | \`${f.file}:${f.line}\` | ${f.message.replace(/\|/g, "\\|")} | \`npx ${f.deepDiveCli}\` |`);
  }
  return header.join("\n");
}
