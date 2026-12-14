# 🛡️ repoguard

[![npm version](https://img.shields.io/npm/v/@farryq/repoguard)](https://www.npmjs.com/package/@farryq/repoguard)
[![npm downloads](https://img.shields.io/npm/dm/@farryq/repoguard)](https://www.npmjs.com/package/@farryq/repoguard)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**One-command, zero-dependency full-stack repository security, DevSecOps & FinOps auditor** — the unified entry point to the **40-tool `@farryq/*` open-source CLI suite**.

Automatically detects and audits **Dockerfiles, Terraform (`.tf`), Kubernetes YAML, GitHub Actions, `package.json`, Secrets, TLS/SSL, JWT, SQLi, SSRF, and Logging** — producing a **0–100 Grade (A–F)**, **SARIF 2.1.0**, **Baseline PR Diffing**, **`--staged` pre-commit mode**, and targeted recommendations to deep-dive `@farryq/*` CLIs.

## Quick Start

```bash
# Instant demo
npx @farryq/repoguard --demo

# Audit your repository
npx @farryq/repoguard . --fail-on high

# Git pre-commit hook (staged files only)
npx @farryq/repoguard --staged --fail-on high

# SARIF 2.1.0 for GitHub Code Scanning
npx @farryq/repoguard . --sarif --output repoguard.sarif
```

## GitHub Action

```yaml
- uses: farryq/repoguard@v0.1.0
  with:
    path: .
    fail-on: high
    sarif-file: repoguard.sarif
```

## Related Deep-Dive CLIs in the `@farryq` Suite
- **Containers & Cloud**: [`@farryq/docklint`](https://github.com/farryq/docklint) · [`@farryq/k8slint`](https://github.com/farryq/k8slint) · [`@farryq/helmlint`](https://github.com/farryq/helmlint) · [`@farryq/iacguard`](https://github.com/farryq/iacguard) · [`@farryq/s3guard`](https://github.com/farryq/s3guard)
- **AppSec & APIs**: [`@farryq/sqllint`](https://github.com/farryq/sqllint) · [`@farryq/ssrfguard`](https://github.com/farryq/ssrfguard) · [`@farryq/jwtlint`](https://github.com/farryq/jwtlint) · [`@farryq/corslint`](https://github.com/farryq/corslint) · [`@farryq/ssllint`](https://github.com/farryq/ssllint) · [`@farryq/logscrub`](https://github.com/farryq/logscrub)
- **CI/CD & Supply Chain**: [`@farryq/ghalint`](https://github.com/farryq/ghalint) · [`@farryq/ciquotaguard`](https://github.com/farryq/ciquotaguard) · [`@farryq/depshield`](https://github.com/farryq/depshield) · [`@farryq/licenselint`](https://github.com/farryq/licenselint) · [`@farryq/envguard`](https://github.com/farryq/envguard)
- **AI Agents & LLMs**: [`@farryq/mcpweigh`](https://github.com/mcpweigh/mcpweigh) · [`@farryq/ruleweigh`](https://github.com/farryq/ruleweigh) · [`@farryq/tokendiff`](https://github.com/farryq/tokendiff) · [`@farryq/llmbill`](https://github.com/farryq/llmbill) · [`@farryq/mcpshield`](https://github.com/farryq/mcpshield) · [`@farryq/piiscrub`](https://github.com/farryq/piiscrub)

## License
MIT
