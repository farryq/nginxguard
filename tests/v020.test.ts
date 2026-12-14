import { describe, expect, it } from "vitest";
import { lintNginxConfig } from "../src/auditor.js";

describe("nginxguard v0.2.0 rules", () => {
  it("flags NGX009-UNBOUNDED-BODY-SIZE and NGX010-CLICKJACKING-ALLOWALL", () => {
    const f = lintNginxConfig('client_max_body_size 0;\nadd_header X-Frame-Options "ALLOWALL";\n', "nginx.conf");
    expect(f.some((x) => x.rule === "NGX009-UNBOUNDED-BODY-SIZE")).toBe(true);
    expect(f.some((x) => x.rule === "NGX010-CLICKJACKING-ALLOWALL")).toBe(true);
  });
});
