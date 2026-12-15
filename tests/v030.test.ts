import { describe, expect, it } from "vitest";
import { generateHardenedNginxSnippet, lintNginxConfig } from "../src/auditor.js";

describe("nginxguard v0.3.0 hardened Nginx generator", () => {
  it("generates a hardened Nginx server block with 0 lint findings", () => {
    const conf = generateHardenedNginxSnippet("api.acme.dev");
    expect(conf).toContain("server_name api.acme.dev;");
    expect(conf).toContain("server_tokens off;");
    expect(lintNginxConfig(conf, "nginx.conf")).toHaveLength(0);
  });
});
