import { describe, expect, it } from "vitest";
import { auditFileContent, buildReport } from "../src/auditor.js";

describe("repoguard v0.3.0 25-rule coverage", () => {
  it("detects S3 public ACL, Nginx alias traversal, GraphQL secret field, unsigned webhook & skipFailedRequests", () => {
    const f = [
      ...auditFileContent('await s3.send(new PutObjectCommand({ ACL: "public-read" }));\n', "src/s3.ts"),
      ...auditFileContent("location /files {\n  alias /var/www/files/;\n}\n", "nginx.conf"),
      ...auditFileContent("type User {\n  passwordHash: String!\n}\n", "schema.graphql"),
      ...auditFileContent('app.post("/webhook/stripe", (req, res) => res.sendStatus(200));\n', "src/wh.ts"),
      ...auditFileContent("rateLimit({ max: 10, skipFailedRequests: true });\n", "src/rate.ts"),
    ];
    const rep = buildReport(f, 5);
    const rules = new Set(rep.findings.map((x) => x.rule));
    expect(rules.has("RG021-S3-PUBLIC-ACL")).toBe(true);
    expect(rules.has("RG022-NGINX-ALIAS-TRAVERSAL")).toBe(true);
    expect(rules.has("RG023-GRAPHQL-SENSITIVE-FIELD")).toBe(true);
    expect(rules.has("RG024-WEBHOOK-MISSING-SIGNATURE")).toBe(true);
    expect(rules.has("RG025-RATELIMIT-SKIP-FAILED")).toBe(true);
    expect(rep.recommendedClis).toContain("@farryq/s3guard");
    expect(rep.recommendedClis).toContain("@farryq/nginxguard");
    expect(rep.recommendedClis).toContain("@farryq/graphlint");
  });
});
