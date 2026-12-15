# @farryq/repoguard

[![npm version](https://img.shields.io/npm/v/@farryq/repoguard)](https://www.npmjs.com/package/@farryq/repoguard)
[![CI](https://github.com/farryq/repoguard/actions/workflows/ci.yml/badge.svg)](https://github.com/farryq/repoguard/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**1-command zero-dependency full-stack repository security, DevSecOps & FinOps auditor — 30 cross-stack rules across Docker, Terraform, Kubernetes, Helm, GitHub Actions, `package.json`, `.env`, SQL, JWT, CORS, SSRF, ReDoS, Cron, S3, Nginx, GraphQL, Webhooks & logs with a 0–100 score, SARIF 2.1.0, `--init-ci`, and `--init-hook`.**

## Quick Start (Zero Config)

```bash
# Audit current repo (automatically skips tests/mocks to avoid false positives)
npx @farryq/repoguard .

# Install a local Git pre-commit hook to block secrets & high-severity bugs before commit
npx @farryq/repoguard --init-hook --fail-on high

# Generate a ready-to-commit GitHub Actions Code Scanning (SARIF) workflow
npx @farryq/repoguard --init-ci --min-score 80

# Gate CI on minimum security score or SARIF output
npx @farryq/repoguard . --min-score 80 --sarif --output repoguard.sarif
```

## Real Terminal Output (`--demo`)

```text
repoguard — Score: 0/100 (Grade F) | 4 file(s), 9 finding(s)
  critical=5  high=3  medium=1  low=0

[HIGH] RG001-DOCKER-LATEST-TAG [Docker]  Dockerfile:1
       Dockerfile uses mutable :latest base image.
       Fix: Pin an immutable version tag or SHA256 digest. (Deep audit: npx @farryq/docklint)
[CRIT] RG003-IAC-PUBLIC-EXPOSURE [Terraform]  infra/main.tf:1
       Terraform resource grants public internet access (S3/RDS).
       Fix: Restrict public access and place databases in private subnets. (Deep audit: npx @farryq/iacguard)
[CRIT] RG006-GHA-PULL-REQUEST-TARGET [CI/CD]  .github/workflows/ci.yml:1
       Workflow uses pull_request_target (pwn-request risk if checking out PR head).
       Fix: Use pull_request or avoid executing untrusted PR code with write tokens. (Deep audit: npx @farryq/ghalint)
[CRIT] RG011-JWT-UNVERIFIED-DECODE [Auth/JWT]  src/server.ts:1
       jwt.decode() parses unverified JWT claims without signature verification.
       Fix: Use jwt.verify() with an explicit algorithms allowlist. (Deep audit: npx @farryq/jwtlint)
[CRIT] RG012-SQL-TEMPLATE-INJECTION [SQL/DB]  src/server.ts:2
       SQL query interpolates variable via template literal (${...}).
       Fix: Use parameterized queries ($1 / ?). (Deep audit: npx @farryq/sqllint)

Recommended deep-dive @farryq CLIs for this repo:
  - npx @farryq/ciquotaguard .  ·  npx @farryq/docklint .  ·  npx @farryq/ghalint .
  - npx @farryq/iacguard .      ·  npx @farryq/jwtlint .   ·  npx @farryq/logscrub .
  - npx @farryq/s3guard .       ·  npx @farryq/sqllint .
```

## Noise Control & Ignoring Paths

- Test and fixture files (`tests/`, `__tests__/`, `*.test.*`, `*.spec.*`, `fixtures/`) are **skipped by default** (pass `--include-tests` to scan them).
- Add a `.repoguardignore` file at your repo root (one path prefix or glob per line) to ignore generated or vendor directories.
- Use `--save-baseline .repoguard-baseline.json` + `--baseline .repoguard-baseline.json` to gate **only new findings** in PRs.

## Free Offline Browser Companions

Need a quick visual check without installing anything? Try our 100% client-side developer tools:
- [SafeParse — AI PII Redactor](https://safeparse.qufengyu.com) · [JWTLens — Offline JWT Inspector](https://jwt.qufengyu.com) · [RegexSnap — ReDoS Tester](https://regex.qufengyu.com) · [CronExplain — Cron Translator](https://cron.qufengyu.com) · [DiffSnap — Offline Diff](https://diff.qufengyu.com) · [ContrastKit — WCAG Checker](https://color.qufengyu.com)
