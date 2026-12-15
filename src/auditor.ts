import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium" | "low";
export interface Finding { file: string; line: number; rule: string; severity: Severity; message: string; fix: string; }
export interface AuditReport { scannedFiles: number; totalFindings: number; bySeverity: Record<Severity, number>; findings: Finding[]; }

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".venv"]);

export function lintNginxConfig(content: string, fileLabel = "nginx.conf"): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);

  let lastLocationNoSlash = false;

  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) return;

    if (/\bserver_tokens\s+on\s*;/i.test(trimmed)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "NGX001-SERVER-TOKENS-ON", severity: "low", message: "server_tokens on exposes exact Nginx version in HTTP headers and error pages.", fix: "Set server_tokens off; in the http block." });
    }
    if (/\bautoindex\s+on\s*;/i.test(trimmed)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "NGX002-AUTOINDEX-ON", severity: "high", message: "autoindex on exposes full directory listings to the public internet.", fix: "Set autoindex off; unless intentionally serving public static mirrors." });
    }
    if (/^location\s+\/[A-Za-z0-9_.-]+\s*\{/.test(trimmed)) {
      lastLocationNoSlash = true;
    } else if (trimmed === "}") {
      lastLocationNoSlash = false;
    }
    if (lastLocationNoSlash && /\balias\s+\/[^;]+\/\s*;/.test(trimmed)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "NGX003-ALIAS-PATH-TRAVERSAL", severity: "critical", message: "location without trailing '/' paired with alias ending in '/' enables off-by-slash directory traversal.", fix: "Add a trailing slash to the location directive (e.g. location /static/ { alias /var/www/static/; })." });
    }
    if (/\bproxy_pass\s+https?:\/\/\$[a-z_][a-z0-9_]*/i.test(trimmed)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "NGX004-PROXY-PASS-SSRF", severity: "critical", message: "proxy_pass uses a dynamic variable host, risking SSRF if user-controlled.", fix: "Use a static upstream block or validate the host against an allowlist map." });
    }
    if (/\badd_header\s+Access-Control-Allow-Origin\s+['"]?\*['"]?\s*;/i.test(trimmed)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "NGX005-CORS-WILDCARD", severity: "medium", message: "Nginx sets wildcard Access-Control-Allow-Origin *.", fix: "Restrict CORS origin to trusted domains via an allowlist map." });
    }
    if (/\bssl_protocols\b[^;]*(?:SSLv2|SSLv3|TLSv1(?:\.0|\.1)?)\b(?!\.[23])/i.test(trimmed)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "NGX006-WEAK-SSL-PROTOCOLS", severity: "high", message: "Deprecated SSL/TLS protocol enabled in ssl_protocols.", fix: "Set ssl_protocols TLSv1.2 TLSv1.3;." });
    }
        if (/\bclient_max_body_size\s+(?:0|[5-9]\d{2,}m|\d+g)\s*;/i.test(trimmed)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "NGX009-UNBOUNDED-BODY-SIZE", severity: "high", message: "Nginx client_max_body_size is unlimited (0) or dangerously huge.", fix: "Set a sane upload cap (e.g. client_max_body_size 10m;)." });
    }
    if (/\badd_header\s+X-Frame-Options\s+['"]?ALLOWALL['"]?/i.test(trimmed)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "NGX010-CLICKJACKING-ALLOWALL", severity: "medium", message: "X-Frame-Options ALLOWALL exposes the site to clickjacking.", fix: 'Use X-Frame-Options "DENY" or CSP frame-ancestors.' });
    }
if (/\bproxy_set_header\s+Host\s+\$http_host\s*;/i.test(trimmed) && !/server_name/i.test(content)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "NGX007-HOST-HEADER-INJECTION", severity: "medium", message: "Forwarding raw $http_host without explicit server_name validation risks Host header injection.", fix: "Define explicit server_name directives and use $host." });
    }
  });

  if (/\bserver\s*\{/.test(content) && !/X-Content-Type-Options/i.test(content)) {
    findings.push({ file: fileLabel, line: 1, rule: "NGX008-MISSING-SECURITY-HEADERS", severity: "medium", message: "Nginx server block lacks X-Content-Type-Options / X-Frame-Options security headers.", fix: 'Add: add_header X-Content-Type-Options "nosniff" always; add_header X-Frame-Options "DENY" always;' });
  }

  return findings;
}

export function buildReport(findings: Finding[], scannedFiles: number): AuditReport {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySeverity[f.severity]++;
  return { scannedFiles, totalFindings: findings.length, bySeverity, findings };
}

export function auditPath(targetPath: string): AuditReport {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  const files: string[] = [];
  if (stat.isFile()) files.push(abs);
  else {
    const walk = (dir: string) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SKIP_DIRS.has(e.name)) continue;
        const full = path.join(dir, e.name);
        if (e.isDirectory()) walk(full);
        else if (e.isFile() && (/\.conf$/i.test(e.name) || e.name.toLowerCase().includes("nginx"))) files.push(full);
      }
    };
    walk(abs);
  }
  const baseDir = stat.isDirectory() ? abs : path.dirname(abs);
  const findings: Finding[] = [];
  for (const fp of files.sort()) {
    findings.push(...lintNginxConfig(fs.readFileSync(fp, "utf8"), path.relative(baseDir, fp) || path.basename(fp)));
  }
  return buildReport(findings, files.length);
}

export function generateHardenedNginxSnippet(domain = "example.com"): string {
  return `server {
  listen 443 ssl http2;
  server_name ${domain};

  server_tokens off;
  autoindex off;
  client_max_body_size 10m;

  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_prefer_server_ciphers off;

  add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
  add_header X-Content-Type-Options "nosniff" always;
  add_header X-Frame-Options "DENY" always;
  add_header Referrer-Policy "strict-origin-when-cross-origin" always;

  location / {
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_pass http://127.0.0.1:3000;
  }
}
`;
}

export function buildDemoReport(): AuditReport {
  const demo = `server {
  server_tokens on;
  autoindex on;
  ssl_protocols TLSv1 TLSv1.2;
  location /files {
    alias /var/www/files/;
  }
  location /proxy {
    proxy_pass http://$arg_target;
  }
}`;
  return buildReport(lintNginxConfig(demo, "nginx.conf"), 1);
}
