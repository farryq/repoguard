import fs from "node:fs";
import path from "node:path";
import { auditPath, buildDemoReport, buildReport, generateCiWorkflow, installPreCommitHook, type Severity } from "./auditor.js";
import { applyInlineSuppressions, filterFindings, getStagedFiles, loadBaseline, loadToolConfig, saveBaseline } from "./baseline.js";
import { renderHtml, renderMarkdown, renderSarif, renderSummary, renderTerminal } from "./reporter.js";

function argValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  return idx >= 0 ? args[idx + 1] : undefined;
}

function main(): void {
  const args = process.argv.slice(2);
  if (args.includes("-v") || args.includes("--version")) {
    console.log("0.6.0");
    return;
  }
  if (args.includes("-h") || args.includes("--help")) {
    console.log(`repoguard v0.6.0 — Zero-dependency full-stack security auditor (30 rules)

Usage:
  repoguard [path] [--json | --sarif | --markdown | --summary | --html <report.html>]
               [--include-tests] [--save-baseline <file>] [--baseline <file>]
               [--staged] [--quiet] [--min-score <0-100>] [--ignore-rules R1,R2] [--output <file>] [--fail-on critical|high|medium|low]
  repoguard --init-ci [--min-score <0-100>] [--output .github/workflows/repoguard.yml]
  repoguard --init-hook [--fail-on critical|high|medium|low]
  repoguard --demo`);
    return;
  }

  if (args.includes("--init-hook")) {
    const hookFail = (argValue(args, "--fail-on") ?? "high") as Severity;
    const res = installPreCommitHook(process.cwd(), hookFail);
    console.log(`Pre-commit hook ${res.status} at ${res.hookPath} (--staged --fail-on ${hookFail})`);
    return;
  }

  if (args.includes("--init-ci")) {
    const minScoreArg = argValue(args, "--min-score");
    const minScoreNum = minScoreArg !== undefined && Number.isFinite(Number(minScoreArg)) ? Number(minScoreArg) : 80;
    const wfOut = argValue(args, "--output") ?? ".github/workflows/repoguard.yml";
    const resolved = path.resolve(wfOut);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, generateCiWorkflow(minScoreNum), "utf8");
    console.log(`Generated GitHub Actions workflow at ${wfOut} (min-score: ${minScoreNum})`);
    return;
  }

  const isDemo = args.includes("--demo");
  const isJson = args.includes("--json");
  const isSarif = args.includes("--sarif");
  const isMarkdown = args.includes("--markdown");
  const isSummary = args.includes("--summary");
  const isStaged = args.includes("--staged");
  const isQuiet = args.includes("--quiet");
  const includeTests = args.includes("--include-tests");
  const htmlPath = argValue(args, "--html");
  const saveBaselinePath = argValue(args, "--save-baseline");
  const outputPath = argValue(args, "--output");
  const minScoreRaw = argValue(args, "--min-score");
  const minScore = minScoreRaw !== undefined ? Number(minScoreRaw) : undefined;
  const target = args.find((a, i) => !a.startsWith("-") && !["--save-baseline", "--baseline", "--ignore-rules", "--output", "--html", "--fail-on", "--min-score", "--expr", "--pattern", "--token"].includes(args[i - 1] ?? "")) ?? ".";

  const config = isDemo ? {} : loadToolConfig(process.cwd());
  const baselinePath = argValue(args, "--baseline") ?? config.baseline;
  const ignoreRules = [
    ...(config.ignoreRules ?? []),
    ...(argValue(args, "--ignore-rules")?.split(",").filter(Boolean) ?? []),
  ];
  const failOn = argValue(args, "--fail-on") ?? config.failOn;

  let report = isDemo ? buildDemoReport() : auditPath(target, { includeTests });

  if (isStaged && !isDemo) {
    const staged = getStagedFiles(process.cwd());
    const mergedFindings = [];
    for (const fp of staged) {
      const sub = auditPath(fp);
      mergedFindings.push(...sub.findings);
    }
    report = buildReport(mergedFindings, staged.length);
  }

  if (!isDemo && report.findings.length > 0 && fs.existsSync(target)) {
    const absTarget = path.resolve(target);
    const baseDir = fs.statSync(absTarget).isDirectory() ? absTarget : path.dirname(absTarget);
    const contentMap = new Map<string, string>();
    for (const f of report.findings) {
      if (contentMap.has(f.file)) continue;
      const candidate = fs.statSync(absTarget).isFile() ? absTarget : path.join(baseDir, f.file);
      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        contentMap.set(f.file, fs.readFileSync(candidate, "utf8"));
      }
    }
    const afterInline = applyInlineSuppressions(report.findings, contentMap);
    if (afterInline.suppressedCount > 0) {
      report = buildReport(afterInline.findings, report.scannedFiles);
    }
  }

  if (saveBaselinePath) {
    saveBaseline(saveBaselinePath, report.findings);
  }

  if (baselinePath || ignoreRules.length > 0) {
    const baseline = baselinePath ? loadBaseline(baselinePath) : undefined;
    const filtered = filterFindings(report.findings, { baseline, ignoreRules });
    report = buildReport(filtered.findings, report.scannedFiles);
  }

  if (htmlPath) {
    const dest = path.resolve(htmlPath);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, renderHtml(report), "utf8");
    console.log(`Wrote HTML security dashboard to ${htmlPath}`);
  }

  const rendered = isSarif
    ? renderSarif(report)
    : isMarkdown
      ? renderMarkdown(report)
      : isSummary
        ? renderSummary(report)
        : isJson
          ? JSON.stringify(report, null, 2)
          : renderTerminal(report);

  if (outputPath) {
    fs.writeFileSync(outputPath, rendered + "\n", "utf8");
  } else if (!htmlPath && (!isQuiet || report.totalFindings > 0)) {
    console.log(rendered);
  }

  if (!isDemo && minScore !== undefined && Number.isFinite(minScore) && report.score < minScore) {
    process.exitCode = 1;
  }

  if (!isDemo && failOn) {
    const order = ["low", "medium", "high", "critical"];
    const threshold = order.indexOf(failOn);
    if (threshold >= 0 && report.findings.some((f) => order.indexOf(f.severity) >= threshold)) {
      process.exitCode = 1;
    }
  }
}

main();
