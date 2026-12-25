import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  BASE_NETWORK,
  BASE_USDC,
  PAY_TO,
  VERSION,
  analyzeEmailSecurity,
  extractApexDomain,
  handleRequest,
  normalizeDomain,
  parseRdapSummary,
  summarizeCtLogs,
} from "./worker.js";

function b64Json(obj) {
  return btoa(JSON.stringify(obj));
}

async function runTests() {
  // 1. Health, exact Base USDC constant, and /llms.txt
  const rHealth = await handleRequest(new Request("https://domain.example/health"));
  assert.equal(rHealth.status, 200);
  const hJson = await rHealth.json();
  assert.equal(hJson.service, "x402-domain-intel");
  assert.equal(hJson.network, BASE_NETWORK);
  assert.equal(hJson.payTo, PAY_TO);
  assert.equal(BASE_USDC, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");

  const rLlms = await handleRequest(new Request("https://domain.example/llms.txt"));
  assert.equal(rLlms.status, 200);
  assert.ok((await rLlms.text()).includes("/v1/domain/trust-audit"));

  // 2. Domain normalization, URL extraction, public suffix & SSRF/local blocks
  const d1 = normalizeDomain("https://docs.base.org/docs/x402?foo=1");
  assert.equal(d1.ok, true);
  assert.equal(d1.domain, "docs.base.org");
  assert.equal(d1.apex, "base.org");
  assert.equal(extractApexDomain("shop.example.co.uk"), "example.co.uk");

  const dEmail = normalizeDomain("alerts@sub.example.com");
  assert.equal(dEmail.ok, true);
  assert.equal(dEmail.domain, "sub.example.com");

  assert.equal(normalizeDomain("127.0.0.1").ok, false);
  assert.equal(normalizeDomain("localhost").ok, false);
  assert.equal(normalizeDomain("metadata.internal").ok, false);
  assert.equal(normalizeDomain("file:///etc/passwd").ok, false);

  // 3. Bare URL 402 discovery + pre-settlement 400 validation
  for (const path of ["/v1/domain/trust-audit", "/v1/domain/email-security", "/v1/domain/ssl-footprint"]) {
    const rBare402 = await handleRequest(new Request(`https://domain.example${path}`));
    assert.equal(rBare402.status, 402);
    assert.ok(rBare402.headers.get("PAYMENT-REQUIRED"));
  }
  assert.equal((await handleRequest(new Request("https://domain.example/v1/domain/trust-audit?domain=127.0.0.1"))).status, 400);
  assert.equal(
    (
      await handleRequest(
        new Request("https://domain.example/v1/domain/trust-audit", {
          headers: { "PAYMENT-SIGNATURE": b64Json({ sig: "mock" }) },
        })
      )
    ).status,
    400
  );

  // 4. Canonical unpaid 402 payload & Bazaar Draft 2020-12 schema
  const r402 = await handleRequest(new Request("https://domain.example/v1/domain/trust-audit?domain=base.org"));
  assert.equal(r402.status, 402);
  const body402 = await r402.json();
  assert.equal(body402.x402Version, 2);
  assert.equal(body402.resource.url, "https://domain.example/v1/domain/trust-audit");
  assert.equal(body402.accepts[0].amount, "8000");
  assert.equal(body402.accepts[0].asset, BASE_USDC);
  assert.ok(body402.extensions.bazaar.info.description.includes("Use this when"));

  // 5. Full mockFetch integration for Free DNS, Trust Audit, Email Security, SSL Footprint & @x402/mcp v2
  const nowMs = Date.now();
  const fiveYearsAgoIso = new Date(nowMs - 5 * 365 * 86_400_000).toISOString();
  const twoYearsAheadIso = new Date(nowMs + 2 * 365 * 86_400_000).toISOString();
  const recentCertIso = new Date(nowMs - 10 * 86_400_000).toISOString();
  let seenSettleBody = null;

  const mockFetch = async (url, init) => {
    const u = String(url);
    if (u.endsWith("/verify")) return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    if (u.endsWith("/settle")) {
      seenSettleBody = JSON.parse(init.body);
      return new Response(JSON.stringify({ success: true, transaction: "0xmocktx" }), { status: 200 });
    }
    if (u.startsWith("https://cloudflare-dns.com/dns-query?")) {
      const parsed = new URL(u);
      const qName = parsed.searchParams.get("name");
      const qType = parsed.searchParams.get("type");
      if (qName === "_dmarc.base.org" && qType === "TXT") {
        return new Response(JSON.stringify({ Status: 0, AD: true, Answer: [{ type: 16, data: '"v=DMARC1; p=reject; rua=mailto:dmarc@base.org"' }] }), { status: 200 });
      }
      if (qName === "_mta-sts.base.org" && qType === "TXT") {
        return new Response(JSON.stringify({ Status: 0, AD: true, Answer: [{ type: 16, data: '"v=STSv1; id=20261201"' }] }), { status: 200 });
      }
      if (qType === "A") {
        return new Response(JSON.stringify({ Status: 0, AD: true, Answer: [{ type: 1, data: "104.18.12.34" }] }), { status: 200 });
      }
      if (qType === "AAAA") {
        return new Response(JSON.stringify({ Status: 0, AD: true, Answer: [{ type: 28, data: "2606:4700::6812:c22" }] }), { status: 200 });
      }
      if (qType === "NS") {
        return new Response(JSON.stringify({ Status: 0, AD: true, Answer: [{ type: 2, data: "ns1.cloudflare.com." }] }), { status: 200 });
      }
      if (qType === "MX") {
        return new Response(JSON.stringify({ Status: 0, AD: true, Answer: [{ type: 15, data: "10 aspmx.l.google.com." }] }), { status: 200 });
      }
      if (qType === "TXT") {
        return new Response(JSON.stringify({ Status: 0, AD: true, Answer: [{ type: 16, data: '"v=spf1 include:_spf.google.com -all"' }] }), { status: 200 });
      }
      if (qType === "CAA") {
        return new Response(JSON.stringify({ Status: 0, AD: true, Answer: [{ type: 257, data: '0 issue "letsencrypt.org"' }] }), { status: 200 });
      }
      return new Response(JSON.stringify({ Status: 0, AD: false, Answer: [] }), { status: 200 });
    }
    if (u.startsWith("https://rdap.org/domain/")) {
      return new Response(
        JSON.stringify({
          ldhName: "base.org",
          status: ["client transfer prohibited"],
          secureDNS: { delegationSigned: true },
          events: [
            { eventAction: "registration", eventDate: fiveYearsAgoIso },
            { eventAction: "expiration", eventDate: twoYearsAheadIso },
          ],
          entities: [{ roles: ["registrar"], vcardArray: ["vcard", [["fn", {}, "text", "MarkMonitor Inc."]]] }],
        }),
        { status: 200 }
      );
    }
    if (u.startsWith("https://crt.sh/")) {
      return new Response(
        JSON.stringify([
          { issuer_name: "C=US, O=Google Trust Services, CN=WE1", name_value: "base.org\n*.base.org", not_before: recentCertIso },
          { issuer_name: "C=US, O=Let's Encrypt, CN=E6", name_value: "docs.base.org", not_before: recentCertIso },
        ]),
        { status: 200 }
      );
    }
    throw new Error(`Unexpected fetch: ${u}`);
  };

  // Free DNS check
  const rDns = await handleRequest(new Request("https://domain.example/v1/domain/dns-check?domain=base.org"), {}, mockFetch);
  assert.equal(rDns.status, 200);
  const dnsJson = await rDns.json();
  assert.equal(dnsJson.dnssec_validated, true);
  assert.equal(dnsJson.has_spf, true);
  assert.equal(dnsJson.has_dmarc, true);

  // Paid trust audit
  const rTrust = await handleRequest(
    new Request("https://domain.example/v1/domain/trust-audit?domain=base.org", {
      headers: { "PAYMENT-SIGNATURE": b64Json({ sig: "mock" }) },
    }),
    {},
    mockFetch
  );
  assert.equal(rTrust.status, 200);
  assert.ok(seenSettleBody && seenSettleBody.serverExtensions && seenSettleBody.serverExtensions.bazaar);
  const trustJson = await rTrust.json();
  assert.equal(trustJson.result.verdict, "TRUSTED");
  assert.equal(trustJson.result.trust_score, 100);
  assert.equal(trustJson.result.rdap.registrar, "MarkMonitor Inc.");

  // Paid email security
  const rEmail = await handleRequest(
    new Request("https://domain.example/v1/domain/email-security?domain=base.org", {
      headers: { "PAYMENT-SIGNATURE": b64Json({ sig: "mock" }) },
    }),
    {},
    mockFetch
  );
  assert.equal(rEmail.status, 200);
  const emailJson = await rEmail.json();
  assert.equal(emailJson.result.mx_provider, "Google Workspace");
  assert.equal(emailJson.result.spoof_risk, "LOW");
  assert.equal(emailJson.result.email_security_score, 100);

  // Paid SSL footprint
  const rSsl = await handleRequest(
    new Request("https://domain.example/v1/domain/ssl-footprint?domain=base.org", {
      headers: { "PAYMENT-SIGNATURE": b64Json({ sig: "mock" }) },
    }),
    {},
    mockFetch
  );
  assert.equal(rSsl.status, 200);
  const sslJson = await rSsl.json();
  assert.equal(sslJson.result.certificates_analyzed, 2);
  assert.equal(sslJson.result.has_wildcard_cert, true);
  assert.equal(sslJson.result.distinct_san_count, 3);

  // 6. @x402/mcp v2 unpaid + paid
  const rMcpV2Unpaid = await handleRequest(
    new Request("https://domain.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "audit_email_security", arguments: { domain: "base.org" }, _meta: { "x402/mcp-v2": true } },
      }),
    })
  );
  assert.equal(rMcpV2Unpaid.status, 200);
  assert.equal((await rMcpV2Unpaid.json()).result.isError, true);

  const rMcpPaid = await handleRequest(
    new Request("https://domain.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "audit_domain_trust",
          arguments: { domain: "base.org" },
          _meta: { "x402/payment": { sig: "mock" } },
        },
      }),
    }),
    {},
    mockFetch
  );
  assert.equal(rMcpPaid.status, 200);
  const mcpPaidJson = await rMcpPaid.json();
  assert.ok(mcpPaidJson.result._meta["x402/payment-response"].success);
  assert.equal(mcpPaidJson.result.structuredContent.verdict, "TRUSTED");

  // 7. Discovery manifests, server.json <= 100 chars, GET /mcp -> 405
  const rOpenapi = await handleRequest(new Request("https://domain.example/openapi.json"));
  assert.equal(rOpenapi.status, 200);
  assert.equal((await rOpenapi.json()).paths["/v1/domain/trust-audit"].get["x-payment-info"].price.amount, "0.008");
  assert.equal((await (await handleRequest(new Request("https://domain.example/.well-known/x402"))).json()).resources.length, 3);
  assert.equal(
    (await (await handleRequest(new Request("https://domain.example/.well-known/mcp/server-card.json"))).json()).name,
    "io.github.importecuadorsa-maker/x402-domain-intel"
  );
  assert.equal((await (await handleRequest(new Request("https://domain.example/.well-known/agent-card.json"))).json()).skills.length, 3);
  assert.equal((await handleRequest(new Request("https://domain.example/mcp", { method: "GET" }))).status, 405);

  const srvJson = JSON.parse(readFileSync(new URL("./server.json", import.meta.url), "utf8"));
  assert.ok(srvJson.description.length <= 100);
  assert.equal(srvJson.version, VERSION);

  // 8. Pure risk-scoring edge tests: freshly registered high-abuse punycode domain + open SPF +all
  const freshRdap = parseRdapSummary(
    {
      status: ["clientHold"],
      events: [{ eventAction: "registration", eventDate: new Date(nowMs - 5 * 86_400_000).toISOString() }],
    },
    nowMs
  );
  assert.equal(freshRdap.domain_age_days, 5);
  const badEmail = analyzeEmailSecurity("evil.xyz", [], ["v=spf1 +all"], [], [], []);
  assert.equal(badEmail.spoof_risk, "HIGH");
  assert.ok(badEmail.risk_flags.includes("DANGEROUS_SPF_PLUS_ALL"));
  assert.ok(badEmail.risk_flags.includes("MISSING_DMARC"));

  const emptyCt = summarizeCtLogs("new.xyz", [], [], [], [], "ok", nowMs);
  assert.ok(emptyCt.risk_flags.includes("NO_PUBLIC_CT_CERTS_FOUND"));

  // 9. Automatic Cert Spotter fallback when crt.sh returns 502
  const fallbackFetch = async (url, init) => {
    const u = String(url);
    if (u.startsWith("https://crt.sh/")) return new Response("Bad Gateway", { status: 502 });
    if (u.startsWith("https://api.certspotter.com/v1/issuances")) {
      return new Response(
        JSON.stringify([
          {
            issuer: { friendly_name: "Let's Encrypt" },
            dns_names: ["x402.org", "*.x402.org"],
            not_before: recentCertIso,
          },
        ]),
        { status: 200 }
      );
    }
    return mockFetch(url, init);
  };
  const rSslFallback = await handleRequest(
    new Request("https://domain.example/v1/domain/ssl-footprint?domain=x402.org", {
      headers: { "PAYMENT-SIGNATURE": b64Json({ sig: "mock" }) },
    }),
    {},
    fallbackFetch
  );
  assert.equal(rSslFallback.status, 200);
  const sslFallbackJson = await rSslFallback.json();
  assert.equal(sslFallbackJson.result.ct_provider, "certspotter");
  assert.equal(sslFallbackJson.result.ct_source_status, "ok");
  assert.equal(sslFallbackJson.result.certificates_analyzed, 1);
  assert.equal(sslFallbackJson.result.has_wildcard_cert, true);

  console.log("ALL 9 x402-domain-intel TESTS PASSED");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
