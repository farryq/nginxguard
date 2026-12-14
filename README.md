# nginxguard

Zero-dependency local **Nginx Config (`nginx.conf`) Security Auditor** — catches off-by-slash `alias` path traversal, `proxy_pass` SSRF, `autoindex on`, `server_tokens on`, weak `ssl_protocols`, and missing security headers with SARIF 2.1.0, Baseline PR Diffing, `--staged`, and `action.yml`.

```bash
npx @farryq/nginxguard --demo
npx @farryq/nginxguard . --sarif --output nginxguard.sarif
```

## License
MIT
