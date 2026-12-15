import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium" | "low";

export interface Finding {
  file: string;
  line: number;
  rule: string;
  category: string;
  deepDiveCli: string;
  severity: Severity;
  message: string;
  fix: string;
}

export interface AuditReport {
  scannedFiles: number;
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  detectedCategories: string[];
  recommendedClis: string[];
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  findings: Finding[];
}

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".venv", "__pycache__", ".next", "target", "coverage"]);
const TEST_DIRS = new Set(["test", "tests", "__tests__", "__mocks__", "fixtures", "__fixtures__", "e2e"]);
const SCANNABLE_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".tf", ".yml", ".yaml", ".json", ".conf", ".sql", ".graphql", ".gql"]);

export interface AuditOptions {
  includeTests?: boolean;
  ignorePatterns?: string[];
}

export function isTestOrFixturePath(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, "/");
  const segments = norm.split("/");
  if (segments.some((s) => TEST_DIRS.has(s.toLowerCase()))) return true;
  const base = path.basename(norm).toLowerCase();
  return /\.(?:test|spec|fixture|mock)\.[^.]+$/.test(base);
}

export function loadIgnorePatterns(rootDir: string): string[] {
  const ignoreFile = path.join(rootDir, ".repoguardignore");
  if (!fs.existsSync(ignoreFile)) return [];
  return fs
    .readFileSync(ignoreFile, "utf8")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith("#"));
}

function matchesIgnore(relPath: string, patterns: string[]): boolean {
  const norm = relPath.replace(/\\/g, "/");
  for (const pat of patterns) {
    const clean = pat.replace(/^\/+|\/+$/g, "");
    if (!clean) continue;
    if (norm === clean || norm.startsWith(`${clean}/`) || norm.includes(`/${clean}/`) || norm.endsWith(`/${clean}`)) {
      return true;
    }
    if (clean.includes("*")) {
      const re = new RegExp("^" + clean.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + "$");
      if (re.test(norm) || re.test(path.basename(norm))) return true;
    }
  }
  return false;
}

export function auditFileContent(content: string, fileLabel: string): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);
  const base = path.basename(fileLabel).toLowerCase();

  // 1. Dockerfile checks (-> @farryq/docklint)
  if (base === "dockerfile" || base.startsWith("dockerfile.")) {
    lines.forEach((raw, idx) => {
      if (/^\s*FROM\s+\S+:latest\b/i.test(raw)) {
        findings.push({ file: fileLabel, line: idx + 1, rule: "RG001-DOCKER-LATEST-TAG", category: "Docker", deepDiveCli: "@farryq/docklint", severity: "high", message: "Dockerfile uses mutable :latest base image.", fix: "Pin an immutable version tag or SHA256 digest." });
      }
      if (/^\s*ADD\s+https?:\/\//i.test(raw)) {
        findings.push({ file: fileLabel, line: idx + 1, rule: "RG027-DOCKER-ADD-REMOTE-URL", category: "Docker", deepDiveCli: "@farryq/docklint", severity: "high", message: "Dockerfile uses ADD with a remote URL (no checksum verification, bloats layer).", fix: "Use RUN curl -fsSL with SHA256 verification instead of ADD." });
      }
    });
    if (!/^\s*USER\s+/im.test(content)) {
      findings.push({ file: fileLabel, line: 1, rule: "RG002-DOCKER-ROOT-USER", category: "Docker", deepDiveCli: "@farryq/docklint", severity: "high", message: "Dockerfile omits USER directive (container runs as root).", fix: "Add a non-root USER instruction." });
    }
  }

  // 2. Terraform checks (-> @farryq/iacguard)
  if (base.endsWith(".tf")) {
    lines.forEach((raw, idx) => {
      if (/\bacl\s*=\s*["']public-read(?:-write)?["']/.test(raw) || /\bpublicly_accessible\s*=\s*true\b/.test(raw)) {
        findings.push({ file: fileLabel, line: idx + 1, rule: "RG003-IAC-PUBLIC-EXPOSURE", category: "Terraform", deepDiveCli: "@farryq/iacguard", severity: "critical", message: "Terraform resource grants public internet access (S3/RDS).", fix: "Restrict public access and place databases in private subnets." });
      }
      if (/\bcidr_blocks\s*=\s*\[[^\]]*["']0\.0\.0\.0\/0["']/.test(raw)) {
        findings.push({ file: fileLabel, line: idx + 1, rule: "RG004-IAC-OPEN-CIDR", category: "Terraform", deepDiveCli: "@farryq/iacguard", severity: "high", message: "Security group opens 0.0.0.0/0 to the internet.", fix: "Scope CIDR blocks to VPC or corporate IP ranges." });
      }
    });
  }

  // 3. GitHub Actions checks (-> @farryq/ghalint & @farryq/ciquotaguard)
  if (fileLabel.includes(".github/workflows") && /\.ya?ml$/i.test(base)) {
    if (/\bjobs\s*:/.test(content) && !/\btimeout-minutes\s*:/.test(content)) {
      findings.push({ file: fileLabel, line: 1, rule: "RG005-CI-MISSING-TIMEOUT", category: "CI/CD", deepDiveCli: "@farryq/ciquotaguard", severity: "medium", message: "GitHub Actions workflow omits timeout-minutes (risks 6h hung-runner bill).", fix: "Set timeout-minutes: 15 on every job." });
    }
    if (/pull_request_target/.test(content)) {
      findings.push({ file: fileLabel, line: 1, rule: "RG006-GHA-PULL-REQUEST-TARGET", category: "CI/CD", deepDiveCli: "@farryq/ghalint", severity: "critical", message: "Workflow uses pull_request_target (pwn-request risk if checking out PR head).", fix: "Use pull_request or avoid executing untrusted PR code with write tokens." });
    }
  }

  // 4. Kubernetes YAML checks (-> @farryq/k8slint)
  if (/\.ya?ml$/i.test(base) && /\bkind:\s*(?:Deployment|Pod|DaemonSet|StatefulSet)\b/.test(content)) {
    lines.forEach((raw, idx) => {
      if (/\bprivileged\s*:\s*true\b/.test(raw)) {
        findings.push({ file: fileLabel, line: idx + 1, rule: "RG007-K8S-PRIVILEGED", category: "Kubernetes", deepDiveCli: "@farryq/k8slint", severity: "critical", message: "Kubernetes container runs with privileged: true.", fix: "Set securityContext.privileged: false." });
      }
      if (/\b(?:hostNetwork|hostPID)\s*:\s*true\b/.test(raw)) {
        findings.push({ file: fileLabel, line: idx + 1, rule: "RG026-K8S-HOST-NAMESPACE", category: "Kubernetes", deepDiveCli: "@farryq/k8slint", severity: "critical", message: "Kubernetes pod shares hostNetwork or hostPID namespace.", fix: "Disable hostNetwork and hostPID to isolate workloads from the node." });
      }
    });
  }

  // 4b. Helm values default credentials (-> @farryq/helmlint)
  if (/values(?:\.[a-z0-9_-]+)?\.ya?ml$/i.test(base)) {
    lines.forEach((raw, idx) => {
      if (/^\s*(?:password|adminPassword|rootPassword|jwtSecret)\s*:\s*["']?(?:admin|password|changeme|secret|default|root)["']?\s*$/i.test(raw)) {
        findings.push({ file: fileLabel, line: idx + 1, rule: "RG029-HELM-DEFAULT-SECRET", category: "Helm", deepDiveCli: "@farryq/helmlint", severity: "critical", message: "Helm values file contains a weak/default credential literal.", fix: "Inject secrets via existingSecret or External Secrets Operator." });
      }
    });
  }

  // 4c. Committed .env secret values (-> @farryq/envguard)
  if (/^\.env(?:\.(?!example|sample|template)[a-z0-9_-]+)?$/i.test(base)) {
    lines.forEach((raw, idx) => {
      if (/^\s*(?:DATABASE_URL|REDIS_URL|MONGO_URI)\s*=\s*["']?[a-z+]+:\/\/[^:\s]+:[^@\s]+@/i.test(raw) || /^\s*[A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|PRIVATE_KEY)\s*=\s*["']?[A-Za-z0-9_\-\/+]{16,}/i.test(raw)) {
        findings.push({ file: fileLabel, line: idx + 1, rule: "RG030-ENV-COMMITTED-SECRET", category: "Env/Secrets", deepDiveCli: "@farryq/envguard", severity: "critical", message: "Committed .env file contains a credential or secret value.", fix: "Remove .env from git history, rotate credentials, and commit only .env.example." });
      }
    });
  }

  // 5. package.json supply-chain checks (-> @farryq/depshield & @farryq/licenselint)
  if (base === "package.json") {
    if (/"(?:pre|post)?install"\s*:\s*"[^"]*(?:curl|wget|bash|sh\s+-c)/i.test(content)) {
      findings.push({ file: fileLabel, line: 1, rule: "RG008-NPM-SUSPICIOUS-INSTALL", category: "Supply-Chain", deepDiveCli: "@farryq/depshield", severity: "critical", message: "package.json lifecycle script fetches/executes shell code.", fix: "Remove network/shell execution from install scripts." });
    }
  }

  // 5b. .gitignore hygiene (-> @farryq/gitguard)
  if (base === ".gitignore" && !/^\.env/m.test(content)) {
    findings.push({ file: fileLabel, line: 1, rule: "RG020-GITIGNORE-MISSING-ENV", category: "Git Hygiene", deepDiveCli: "@farryq/gitguard", severity: "high", message: ".gitignore does not ignore .env secret files.", fix: "Add .env and .env.* to .gitignore." });
  }

  // 5c. Redis config (-> @farryq/redisguard)
  if (base.includes("redis") && base.endsWith(".conf") && (/^protected-mode\s+no\b/im.test(content) || /^bind\s+.*0\.0\.0\.0\b/im.test(content))) {
    findings.push({ file: fileLabel, line: 1, rule: "RG018-REDIS-UNPROTECTED", category: "Redis", deepDiveCli: "@farryq/redisguard", severity: "critical", message: "Redis config disables protected-mode or binds to 0.0.0.0.", fix: "Enable protected-mode yes and bind strictly to private interfaces." });
  }

  // 5d. CORS wildcard + credentials (-> @farryq/corslint)
  if (
    (/Access-Control-Allow-Origin['":\s=]+['"]?\*['"]?/i.test(content) || /\borigin\s*:\s*(?:['"]\*['"]|true\b)/.test(content)) &&
    (/Access-Control-Allow-Credentials['":\s=]+['"]?true['"]?/i.test(content) || /\b(?:credentials|allow_credentials)\s*[:=]\s*true\b/i.test(content))
  ) {
    findings.push({ file: fileLabel, line: 1, rule: "RG015-CORS-WILDCARD-CREDENTIALS", category: "CORS/Headers", deepDiveCli: "@farryq/corslint", severity: "critical", message: "Wildcard CORS origin combined with credentials: true exposes authenticated endpoints.", fix: "Use an explicit allowlist of trusted origins when credentials are enabled." });
  }

  // 5e. Webhook handler without HMAC verification (-> @farryq/webhooklint)
  if (/\/webhooks?\b|stripe-signature|x-hub-signature/i.test(content) && !/createHmac|constructEvent|timingSafeEqual|compare_digest/i.test(content)) {
    findings.push({ file: fileLabel, line: 1, rule: "RG024-WEBHOOK-MISSING-SIGNATURE", category: "Webhooks", deepDiveCli: "@farryq/webhooklint", severity: "critical", message: "Webhook route lacks HMAC signature verification.", fix: "Verify provider webhook HMAC signature using timing-safe comparison." });
  }

  // 5f. Nginx off-by-slash alias traversal (-> @farryq/nginxguard)
  if (base.endsWith(".conf") && /location\s+\/[A-Za-z0-9_.-]+\s*\{[\s\S]{0,120}\balias\s+\/[^;]+\/\s*;/.test(content)) {
    findings.push({ file: fileLabel, line: 1, rule: "RG022-NGINX-ALIAS-TRAVERSAL", category: "Nginx", deepDiveCli: "@farryq/nginxguard", severity: "critical", message: "Nginx location without trailing '/' paired with alias ending in '/' enables path traversal.", fix: "Add a trailing slash to the location directive." });
  }

  // 6. Source-code AppSec checks (Secrets, TLS, JWT, SQLi, SSRF, Logs, CORS)
  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#")) return;

    if (/\b(?:AKIA[0-9A-Z]{16}|sk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|whsec_[A-Za-z0-9]{16,})\b/.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RG009-HARDCODED-SECRET", category: "Secrets", deepDiveCli: "@farryq/piiscrub", severity: "critical", message: "Hardcoded API key or secret detected in source.", fix: "Move secrets to environment variables / secret manager and rotate immediately." });
    }
    if (/\brejectUnauthorized\s*:\s*false\b|\bverify\s*=\s*False\b|\bInsecureSkipVerify\s*:\s*true\b/.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RG010-TLS-VERIFY-DISABLED", category: "TLS/SSL", deepDiveCli: "@farryq/ssllint", severity: "critical", message: "TLS certificate verification is disabled (MITM risk).", fix: "Enable TLS verification and configure trusted CA certificates." });
    }
    if (/\bjwt\.decode\s*\(/.test(raw) && !/verify/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RG011-JWT-UNVERIFIED-DECODE", category: "Auth/JWT", deepDiveCli: "@farryq/jwtlint", severity: "critical", message: "jwt.decode() parses unverified JWT claims without signature verification.", fix: "Use jwt.verify() with an explicit algorithms allowlist." });
    }
    if (/`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{[^}]+\}[^`]*`/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RG012-SQL-TEMPLATE-INJECTION", category: "SQL/DB", deepDiveCli: "@farryq/sqllint", severity: "critical", message: "SQL query interpolates variable via template literal (${...}).", fix: "Use parameterized queries ($1 / ?)." });
    }
    if (/\b(?:fetch|axios\.get|requests\.get)\s*\(\s*(?:req\.(?:query|body|params)|request\.args)/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RG013-SSRF-DYNAMIC-URL", category: "SSRF", deepDiveCli: "@farryq/ssrfguard", severity: "critical", message: "Outbound HTTP call consumes user-controlled URL directly (SSRF risk).", fix: "Validate URL scheme/host against an allowlist and block private IPs." });
    }
    if (/\b(?:console\.log|logger\.\w+)\s*\([^)]*(?:process\.env|req\.headers\.authorization|\bpassword\b)/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RG014-SENSITIVE-LOG-LEAK", category: "Logging", deepDiveCli: "@farryq/logscrub", severity: "high", message: "Log statement may leak secrets, Authorization headers, or passwords.", fix: "Redact sensitive fields before logging." });
    }
    if (/\(\s*(?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*]/.test(raw) && /\/[^/\n]+\/|RegExp|re\.compile/.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RG016-REDOS-NESTED-QUANTIFIER", category: "ReDoS", deepDiveCli: "@farryq/regexguard", severity: "critical", message: "Regex contains nested quantifiers capable of exponential ReDoS backtracking.", fix: "Flatten nested quantifiers into linear character classes." });
    }
    if (/(?:cron|schedule)\s*:\s*['"](?:\*\s+\*\s+\*\s+\*\s+\*|0\s+0\s+31\s+2\s+\*)['"]/.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RG017-CRON-STORM-OR-IMPOSSIBLE", category: "Cron", deepDiveCli: "@farryq/cronguard", severity: "high", message: "Dangerous every-minute cron storm (* * * * *) or impossible date (Feb 31).", fix: "Use a valid, jittered schedule interval." });
    }
    if (/\.(?:tsx|jsx|html|htm|vue)$/i.test(base) && /<img\b[^>]*>/i.test(raw) && !/\balt\s*=/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RG019-A11Y-MISSING-IMG-ALT", category: "Accessibility", deepDiveCli: "@farryq/a11ylint", severity: "medium", message: "<img> element is missing an alt attribute.", fix: 'Add descriptive alt="..." (or alt="" for decorative images).' });
    }
    if (/\bACL\s*[:=]\s*['"]public-read(?:-write)?['"]/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RG021-S3-PUBLIC-ACL", category: "Cloud Storage", deepDiveCli: "@farryq/s3guard", severity: "critical", message: "Cloud object upload sets public-read/public-read-write ACL.", fix: "Use private ACLs with CDN OAC or short-lived presigned URLs." });
    }
    if (/\.(?:graphql|gql)$/i.test(base) && /^\s*(?:password|passwordHash|secretKey|apiKey|privateKey)\s*:/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RG023-GRAPHQL-SENSITIVE-FIELD", category: "GraphQL", deepDiveCli: "@farryq/graphlint", severity: "critical", message: "GraphQL schema exposes sensitive credential field directly on a type.", fix: "Remove sensitive credential fields from public GraphQL types." });
    }
    if (/\bskipFailedRequests\s*:\s*true\b/.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RG025-RATELIMIT-SKIP-FAILED", category: "Rate Limit", deepDiveCli: "@farryq/ratelint", severity: "high", message: "Rate limiter sets skipFailedRequests: true, permitting unlimited brute-force guesses.", fix: "Set skipFailedRequests: false on auth/API rate limiters." });
    }
    if (/\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(base) && /\b(?:eval|new\s+Function)\s*\(\s*[^"'`\s)]/.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RG028-DYNAMIC-CODE-EXEC", category: "Code Injection", deepDiveCli: "@farryq/repoguard", severity: "critical", message: "Dynamic eval() or new Function() executes runtime input as code.", fix: "Replace dynamic code execution with safe parsers (JSON.parse or allowlisted dispatch)." });
    }
  });

  return findings;
}

export function buildReport(findings: Finding[], scannedFiles: number): AuditReport {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  const cats = new Set<string>();
  const clis = new Set<string>();
  for (const f of findings) {
    bySeverity[f.severity]++;
    cats.add(f.category);
    clis.add(f.deepDiveCli);
  }
  const penalty = bySeverity.critical * 20 + bySeverity.high * 10 + bySeverity.medium * 5 + bySeverity.low * 2;
  const score = Math.max(0, 100 - penalty);
  const grade: AuditReport["grade"] = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  return {
    scannedFiles,
    score,
    grade,
    detectedCategories: Array.from(cats).sort(),
    recommendedClis: Array.from(clis).sort(),
    totalFindings: findings.length,
    bySeverity,
    findings,
  };
}

export function auditPath(targetPath: string, options: AuditOptions = {}): AuditReport {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  const baseDir = stat.isDirectory() ? abs : path.dirname(abs);
  const ignorePatterns = [...loadIgnorePatterns(baseDir), ...(options.ignorePatterns ?? [])];
  const files: string[] = [];
  if (stat.isFile()) files.push(abs);
  else {
    const walk = (dir: string) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SKIP_DIRS.has(e.name)) continue;
        const full = path.join(dir, e.name);
        const rel = path.relative(baseDir, full).replace(/\\/g, "/");
        if (matchesIgnore(rel, ignorePatterns)) continue;
        if (!options.includeTests && e.isDirectory() && TEST_DIRS.has(e.name.toLowerCase())) continue;
        if (e.isDirectory()) walk(full);
        else if (e.isFile()) {
          if (!options.includeTests && isTestOrFixturePath(rel)) continue;
          const lower = e.name.toLowerCase();
          if (lower === "dockerfile" || lower.startsWith("dockerfile.") || lower === ".gitignore" || lower === ".env" || lower.startsWith(".env.") || SCANNABLE_EXTS.has(path.extname(lower))) {
            files.push(full);
          }
        }
      }
    };
    walk(abs);
  }
  const findings: Finding[] = [];
  for (const fp of files.sort()) {
    const rel = path.relative(baseDir, fp).replace(/\\/g, "/") || path.basename(fp);
    findings.push(...auditFileContent(fs.readFileSync(fp, "utf8"), rel));
  }
  return buildReport(findings, files.length);
}

export function installPreCommitHook(repoRoot: string, failOn: Severity = "high"): { hookPath: string; status: "created" | "appended" | "already_installed" } {
  const gitDir = path.join(repoRoot, ".git");
  if (!fs.existsSync(gitDir)) {
    throw new Error(`No .git directory found at ${repoRoot}. Run inside a git repository.`);
  }
  const hooksDir = path.join(gitDir, "hooks");
  fs.mkdirSync(hooksDir, { recursive: true });
  const hookPath = path.join(hooksDir, "pre-commit");
  const marker = "# repoguard-pre-commit";
  const snippet = `${marker}\nnpx -y @farryq/repoguard --staged --fail-on ${failOn}\n`;
  if (fs.existsSync(hookPath)) {
    const existing = fs.readFileSync(hookPath, "utf8");
    if (existing.includes(marker)) return { hookPath, status: "already_installed" };
    fs.writeFileSync(hookPath, `${existing.trimEnd()}\n\n${snippet}`, { mode: 0o755 });
    return { hookPath, status: "appended" };
  }
  fs.writeFileSync(hookPath, `#!/bin/sh\nset -e\n\n${snippet}`, { mode: 0o755 });
  return { hookPath, status: "created" };
}

export function generateCiWorkflow(minScore = 80): string {
  const safeMin = Math.max(0, Math.min(100, Math.round(minScore)));
  return `name: RepoGuard Security Audit

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  repoguard:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
      - name: Run RepoGuard audit
        run: npx -y @farryq/repoguard . --sarif --output repoguard.sarif --min-score ${safeMin}
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: repoguard.sarif
`;
}

export function buildDemoReport(): AuditReport {
  const findings = [
    ...auditFileContent("FROM node:latest\nWORKDIR /app\n", "Dockerfile"),
    ...auditFileContent('resource "aws_s3_bucket" "b" { acl = "public-read" }\n', "infra/main.tf"),
    ...auditFileContent("on: pull_request_target\njobs:\n  ci:\n    runs-on: ubuntu-latest\n", ".github/workflows/ci.yml"),
    ...auditFileContent('const u = jwt.decode(tok);\nconst q = `SELECT * FROM users WHERE id = ${id}`;\nconsole.log(process.env);\n', "src/server.ts"),
  ];
  return buildReport(findings, 4);
}
