# x402 Domain Intel

Deterministic **Paid Remote MCP Server & x402 v2 API** (`eip155:8453`, Base Mainnet USDC) for pre-flight domain trust, RDAP registration age, email anti-spoofing (SPF/DMARC/MTA-STS), and TLS Certificate Transparency (CT-log) auditing.

- **Live Base URL**: `https://x402-domain-intel.xiaolin-tools.workers.dev`
- **Remote MCP Endpoint (Streamable HTTP)**: `https://x402-domain-intel.xiaolin-tools.workers.dev/mcp`
- **Discovery Manifests**: `/.well-known/x402`, `/openapi.json`, `/.well-known/mcp/server-card.json`, `/.well-known/agent-card.json`, `/llms.txt`

## Endpoints & Pricing (Base Mainnet USDC)

| Endpoint | MCP Tool | Price | Purpose |
| :--- | :--- | :---: | :--- |
| `GET /v1/domain/dns-check?domain=base.org` | `check_domain_dns` | **FREE** | Live Cloudflare DoH A/AAAA/NS/MX/TXT, DNSSEC & SPF/DMARC check |
| `GET /v1/domain/trust-audit?domain=base.org` | `audit_domain_trust` | **\$0.008** | RDAP registration age (`<30d` spoof detection), expiry, hold flags, punycode/IDN & trust score |
| `GET /v1/domain/email-security?domain=base.org` | `audit_email_security` | **\$0.008** | MX provider fingerprint, SPF (`-all`/`~all`/`+all`), DMARC policy, MTA-STS & spoof risk |
| `GET /v1/domain/ssl-footprint?domain=x402.org` | `audit_ssl_footprint` | **\$0.012** | Public CT logs (`crt.sh`), CA issuers, wildcard detection, SAN footprint & CAA alignment |

## Quick MCP Client Config

```json
{
  "mcpServers": {
    "x402-domain-intel": {
      "url": "https://x402-domain-intel.xiaolin-tools.workers.dev/mcp"
    }
  }
}
```

## Run Tests Locally

```bash
node test_domain_intel.mjs
```
