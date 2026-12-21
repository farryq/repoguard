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
              version: "0.6.0",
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

function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

export function renderSummary(report: AuditReport): string {
  return `repoguard: ${report.score}/100 (Grade ${report.grade}) | ${report.bySeverity.critical} critical, ${report.bySeverity.high} high, ${report.bySeverity.medium} medium, ${report.bySeverity.low} low | ${report.scannedFiles} file(s)`;
}

export function renderHtml(report: AuditReport, title = "repoguard Security Dashboard"): string {
  const gradeColor =
    report.grade === "A" ? "#22c55e" : report.grade === "B" ? "#84cc16" : report.grade === "C" ? "#eab308" : "#ef4444";
  const sevColor: Record<Severity, string> = {
    critical: "#ef4444",
    high: "#f97316",
    medium: "#eab308",
    low: "#60a5fa",
  };
  const rows = report.findings
    .map(
      (f) => `<tr>
        <td><span class="badge" style="background:${sevColor[f.severity]}22;color:${sevColor[f.severity]};border:1px solid ${sevColor[f.severity]}55">${f.severity.toUpperCase()}</span></td>
        <td><code>${escapeHtml(f.rule)}</code></td>
        <td>${escapeHtml(f.category)}</td>
        <td><code>${escapeHtml(f.file)}:${f.line}</code></td>
        <td>${escapeHtml(f.message)}<div class="fix">Fix: ${escapeHtml(f.fix)}</div></td>
      </tr>`,
    )
    .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>${escapeHtml(title)}</title>
<style>
  body{margin:0;background:#0b0f17;color:#e2e8f0;font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;padding:32px}
  .wrap{max-width:1100px;margin:0 auto}
  .hero{display:flex;justify-content:space-between;align-items:center;background:#111827;border:1px solid #1f2937;border-radius:14px;padding:24px;margin-bottom:20px}
  .score{font-size:44px;font-weight:800;color:${gradeColor}}
  .cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:20px}
  .card{background:#111827;border:1px solid #1f2937;border-radius:10px;padding:14px;text-align:center}
  .card .num{font-size:26px;font-weight:700}
  table{width:100%;border-collapse:collapse;background:#111827;border:1px solid #1f2937;border-radius:12px;overflow:hidden}
  th,td{text-align:left;padding:12px 14px;border-bottom:1px solid #1f2937;vertical-align:top;font-size:13px}
  th{color:#94a3b8;font-weight:600;background:#0f172a}
  code{background:#1e293b;padding:2px 6px;border-radius:5px;font-size:12px;color:#c4b5fd}
  .badge{padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}
  .fix{color:#94a3b8;margin-top:4px;font-size:12px}
  .empty{text-align:center;padding:36px;color:#22c55e;font-weight:600}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <h1 style="margin:0 0 6px 0;font-size:22px">${escapeHtml(title)}</h1>
      <div style="color:#94a3b8;font-size:13px">${report.scannedFiles} files scanned · ${report.totalFindings} finding(s)</div>
    </div>
    <div style="text-align:right">
      <div class="score">${report.score}/100</div>
      <div style="color:${gradeColor};font-weight:700">Grade ${report.grade}</div>
    </div>
  </div>
  <div class="cards">
    <div class="card"><div class="num" style="color:#ef4444">${report.bySeverity.critical}</div><div style="color:#94a3b8;font-size:12px">Critical</div></div>
    <div class="card"><div class="num" style="color:#f97316">${report.bySeverity.high}</div><div style="color:#94a3b8;font-size:12px">High</div></div>
    <div class="card"><div class="num" style="color:#eab308">${report.bySeverity.medium}</div><div style="color:#94a3b8;font-size:12px">Medium</div></div>
    <div class="card"><div class="num" style="color:#60a5fa">${report.bySeverity.low}</div><div style="color:#94a3b8;font-size:12px">Low</div></div>
  </div>
  ${
    report.findings.length === 0
      ? `<div class="card empty">Clean repository — no security or DevSecOps issues detected.</div>`
      : `<table><thead><tr><th>Severity</th><th>Rule</th><th>Category</th><th>Location</th><th>Finding</th></tr></thead><tbody>${rows}</tbody></table>`
  }
</div>
</body>
</html>`;
}
