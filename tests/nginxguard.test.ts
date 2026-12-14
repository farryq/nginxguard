import { describe, expect, it } from "vitest";
import { buildDemoReport } from "../src/auditor.js";
import { renderSarif } from "../src/reporter.js";

describe("nginxguard", () => {
  it("catches off-by-slash alias traversal, SSRF proxy_pass, autoindex, server_tokens, weak TLS & missing headers", () => {
    const rep = buildDemoReport();
    const rules = new Set(rep.findings.map((f) => f.rule));
    expect(rules.has("NGX001-SERVER-TOKENS-ON")).toBe(true);
    expect(rules.has("NGX002-AUTOINDEX-ON")).toBe(true);
    expect(rules.has("NGX003-ALIAS-PATH-TRAVERSAL")).toBe(true);
    expect(rules.has("NGX004-PROXY-PASS-SSRF")).toBe(true);
    expect(rules.has("NGX006-WEAK-SSL-PROTOCOLS")).toBe(true);
    expect(rules.has("NGX008-MISSING-SECURITY-HEADERS")).toBe(true);
    expect(JSON.parse(renderSarif(rep)).version).toBe("2.1.0");
  });
});
