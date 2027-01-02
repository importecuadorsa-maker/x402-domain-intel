/**
 * x402 Domain Intel v0.1.0 — Paid Remote MCP Server & DNS/RDAP/Email/CT-Log Domain Trust Auditor
 *
 * Built by Xiao Lin (Project 013: NewLife)
 * Runs natively on Cloudflare Workers (`wrangler.toml`) and Node.js.
 *
 * Deterministic domain intelligence for autonomous AI agents before visiting, emailing, or paying a host:
 * - Free DNS / MX / NS / DNSSEC live lookup (`$0`)
 * - Domain Trust & RDAP Registration Age Auditor (`$0.008 Base USDC`)
 * - Email Anti-Spoofing Security Auditor: SPF, DMARC, MTA-STS & MX Provider (`$0.008 Base USDC`)
 * - TLS Certificate Transparency (CT-Log) & CAA Footprint Auditor (`$0.012 Base USDC`)
 *
 * Receiver Wallet (Base Mainnet): 0x2433dAA9832b62AA506C3691EE40141b549a2f96
 * Network: Base Mainnet (`eip155:8453`) · Asset: Native USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
 */

export const PAY_TO = "0x2433dAA9832b62AA506C3691EE40141b549a2f96";
export const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const BASE_NETWORK = "eip155:8453";
export const DEFAULT_FACILITATOR = "https://facilitator.payai.network";
export const FALLBACK_FACILITATOR = "https://facilitator.ultravioletadao.xyz";
export const VERSION = "0.1.2";
const SERVER_DESCRIPTION = "Deterministic DNS, RDAP domain age, SPF/DMARC & TLS CT-log trust auditor (Remote MCP + x402).";

const FETCH_TIMEOUT_MS = 7_500;
const MAX_JSON_BYTES = 8_388_608; // 8 MB safety cap for CT log payloads

const HIGH_ABUSE_TLDS = new Set([
  "zip", "mov", "top", "xyz", "click", "tk", "ml", "ga", "cf", "gq",
  "work", "loan", "buzz", "surf", "rest", "cfd", "sbs", "icu",
]);

const TWO_PART_PUBLIC_SUFFIXES = new Set([
  "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk",
  "com.au", "net.au", "org.au", "edu.au", "gov.au",
  "co.jp", "ne.jp", "or.jp", "ac.jp",
  "com.br", "net.br", "org.br",
  "com.cn", "net.cn", "org.cn", "gov.cn",
  "co.in", "org.in", "co.nz", "co.za", "com.sg", "com.hk", "com.mx", "com.tr",
]);

const RESERVED_LOCAL_SUFFIXES = [".localhost", ".local", ".internal", ".arpa", ".home", ".lan", ".localdomain"];

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept, PAYMENT-SIGNATURE, X-PAYMENT, Mcp-Session-Id, Mcp-Protocol-Version",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-Payment-Required, Mcp-Session-Id",
};

export const BAZAAR_META = {
  trustAudit: {
    priceAtomic: "8000", // $0.008 USDC
    priceUsd: "0.008",
    title: "Domain Trust, RDAP Registration Age & Spoof-Risk Auditor",
    description:
      "Queries live Cloudflare DNS-over-HTTPS and ICANN RDAP to compute exact domain registration age, expiry, registrar, clientHold/serverHold flags, DNSSEC, SPF/DMARC presence, punycode IDN homoglyph and high-abuse TLD risks ($0.008 Base USDC). Use this when an agent needs to verify domain legitimacy before trusting a merchant, link, or API host.",
    input: { type: "http", method: "GET", queryParams: { domain: "base.org" } },
    requiredParams: ["domain"],
    paramDocs: {
      domain: { type: "string", description: "Domain name or https:// URL to audit (e.g. base.org or https://docs.base.org)" },
    },
    outputExample: {
      paid: true,
      result: {
        domain: "base.org",
        apex_domain: "base.org",
        domain_age_days: 3650,
        dnssec_validated: true,
        trust_score: 95,
        verdict: "TRUSTED",
      },
    },
  },
  emailSecurity: {
    priceAtomic: "8000", // $0.008 USDC
    priceUsd: "0.008",
    title: "Email Anti-Spoofing Security Auditor (SPF, DMARC, MTA-STS & MX)",
    description:
      "Audits a domain's MX mail provider, SPF policy strictness (-all/~all/+all), DMARC enforcement (reject/quarantine/none), MTA-STS, and CAA DNS records via live DoH to quantify phishing and email spoofing risk ($0.008 Base USDC). Use this when an agent validates inbound email senders or outreach domains.",
    input: { type: "http", method: "GET", queryParams: { domain: "base.org" } },
    requiredParams: ["domain"],
    paramDocs: {
      domain: { type: "string", description: "Domain name or URL to inspect email authentication posture" },
    },
    outputExample: {
      paid: true,
      result: {
        domain: "base.org",
        mx_provider: "Google Workspace",
        spf_policy: "hardfail (-all)",
        dmarc_policy: "reject",
        email_security_score: 95,
        spoof_risk: "LOW",
      },
    },
  },
  sslFootprint: {
    priceAtomic: "12000", // $0.012 USDC
    priceUsd: "0.012",
    title: "TLS Certificate Transparency (CT-Log) & CAA Footprint Auditor",
    description:
      "Inspects public Certificate Transparency logs (crt.sh) alongside live CAA and A/AAAA DNS records to report recent TLS issuance velocity, Certificate Authorities, wildcard certificates, discovered SAN subdomains, and CAA enforcement ($0.012 Base USDC). Use this when auditing host attack surface or newly minted phishing certificates.",
    input: { type: "http", method: "GET", queryParams: { domain: "x402.org" } },
    requiredParams: ["domain"],
    paramDocs: {
      domain: { type: "string", description: "Domain name or URL to inspect CT logs and CAA records" },
    },
    outputExample: {
      paid: true,
      result: {
        domain: "x402.org",
        certificates_analyzed: 14,
        issuers: ["Let's Encrypt", "Google Trust Services"],
        has_wildcard_cert: true,
        caa_records_count: 2,
      },
    },
  },
};

const MCP_TOOLS = [
  {
    name: "check_domain_dns",
    description:
      "FREE: Live Cloudflare DNS-over-HTTPS check returning A, AAAA, NS, MX, TXT summary, DNSSEC validation status, and basic SPF/DMARC presence for any public domain.",
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        domain: { type: "string", description: "Public domain name or URL (e.g. base.org)" },
      },
      required: ["domain"],
    },
  },
  {
    name: "audit_domain_trust",
    description: `PAID ($${BAZAAR_META.trustAudit.priceUsd} Base USDC via x402 v2): ${BAZAAR_META.trustAudit.description}`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        domain: { type: "string", description: "Public domain name or URL" },
      },
      required: ["domain"],
    },
  },
  {
    name: "audit_email_security",
    description: `PAID ($${BAZAAR_META.emailSecurity.priceUsd} Base USDC via x402 v2): ${BAZAAR_META.emailSecurity.description}`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        domain: { type: "string", description: "Public domain name or URL" },
      },
      required: ["domain"],
    },
  },
  {
    name: "audit_ssl_footprint",
    description: `PAID ($${BAZAAR_META.sslFootprint.priceUsd} Base USDC via x402 v2): ${BAZAAR_META.sslFootprint.description}`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        domain: { type: "string", description: "Public domain name or URL" },
      },
      required: ["domain"],
    },
  },
];

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function encodeBase64Json(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function decodeBase64Json(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return JSON.parse(new TextDecoder().decode(bytes));
}

export function extractApexDomain(domain) {
  const parts = String(domain || "").split(".").filter(Boolean);
  if (parts.length <= 2) return parts.join(".");
  const lastTwo = parts.slice(-2).join(".");
  if (TWO_PART_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

export function normalizeDomain(rawInput) {
  let raw = String(rawInput || "").trim();
  if (!raw) return { ok: false, reason: "Missing domain parameter" };
  if (raw.length > 512) return { ok: false, reason: "Domain input too long" };

  if (raw.includes("://")) {
    try {
      const parsed = new URL(raw);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return { ok: false, reason: "Only http/https URLs or bare hostnames are supported" };
      }
      raw = parsed.hostname;
    } catch {
      return { ok: false, reason: "Malformed URL in domain parameter" };
    }
  } else {
    if (raw.includes("@")) {
      raw = raw.split("@").pop() || "";
    }
    raw = raw.split("/")[0].split(":")[0];
  }

  const domain = raw.trim().toLowerCase().replace(/\.+$/, "");
  if (!domain || domain.length > 253 || !domain.includes(".")) {
    return { ok: false, reason: "Invalid public domain name (expected e.g. base.org)" };
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(domain) || domain.includes(":")) {
    return { ok: false, reason: "IP addresses are not allowed; provide a public domain name" };
  }
  if (domain === "localhost" || RESERVED_LOCAL_SUFFIXES.some((s) => domain.endsWith(s))) {
    return { ok: false, reason: "Local or reserved internal domains are blocked" };
  }

  const labels = domain.split(".");
  for (const label of labels) {
    if (!label || label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)) {
      return { ok: false, reason: `Invalid DNS label '${label}' in domain` };
    }
  }
  const tld = labels[labels.length - 1];
  if (tld.length < 2 || /^\d+$/.test(tld)) {
    return { ok: false, reason: "Invalid top-level domain" };
  }

  const apex = extractApexDomain(domain);
  return { ok: true, domain, apex, tld };
}

function unquoteTxt(rawData) {
  const s = String(rawData || "").trim();
  if (s.startsWith('"') && s.endsWith('"')) {
    return s
      .slice(1, -1)
      .replace(/"\s+"/g, "")
      .replace(/\\"/g, '"');
  }
  return s;
}

async function fetchJsonSafe(url, fetchFn = fetch, accept = "application/json", maxBytes = MAX_JSON_BYTES) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const resp = await fetchFn(url, {
      signal: controller.signal,
      redirect: "follow",
      headers: {
        Accept: accept,
        "User-Agent": `x402-domain-intel/${VERSION}`,
      },
    });
    const rawText = await resp.text();
    if (rawText.length > maxBytes) {
      return { ok: false, status: resp.status, json: null, error: "UPSTREAM_PAYLOAD_TOO_LARGE" };
    }
    let json = null;
    try {
      json = JSON.parse(rawText);
    } catch {
      json = null;
    }
    return { ok: resp.ok, status: resp.status, json, error: resp.ok ? null : `UPSTREAM_HTTP_${resp.status}` };
  } catch (err) {
    return { ok: false, status: 0, json: null, error: String(err?.name === "AbortError" ? "UPSTREAM_TIMEOUT" : err) };
  } finally {
    clearTimeout(timer);
  }
}

async function queryDoH(name, type, fetchFn) {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  const res = await fetchJsonSafe(url, fetchFn, "application/dns-json", 262_144);
  if (!res.ok || !res.json) {
    return { ok: false, status: -1, ad: false, answers: [], error: res.error || "DOH_ERROR" };
  }
  const answers = Array.isArray(res.json.Answer) ? res.json.Answer : [];
  return {
    ok: true,
    status: Number(res.json.Status ?? 0),
    ad: Boolean(res.json.AD),
    answers,
    error: null,
  };
}

export function parseRdapSummary(rdapJson, nowMs = Date.now()) {
  if (!rdapJson || typeof rdapJson !== "object") {
    return {
      rdap_available: false,
      registrar: null,
      registration_date: null,
      expiration_date: null,
      last_changed_date: null,
      domain_age_days: null,
      days_until_expiry: null,
      statuses: [],
      dnssec_delegation_signed: null,
    };
  }

  const events = Array.isArray(rdapJson.events) ? rdapJson.events : [];
  let regDate = null;
  let expDate = null;
  let modDate = null;
  for (const ev of events) {
    const act = String(ev?.eventAction || "").toLowerCase();
    const dt = ev?.eventDate ? String(ev.eventDate) : null;
    if (!dt) continue;
    if (act === "registration" && !regDate) regDate = dt;
    else if (act === "expiration" && !expDate) expDate = dt;
    else if ((act === "last changed" || act === "last update of rdap database") && !modDate) modDate = dt;
  }

  let registrar = null;
  const entities = Array.isArray(rdapJson.entities) ? rdapJson.entities : [];
  for (const ent of entities) {
    const roles = Array.isArray(ent?.roles) ? ent.roles.map((r) => String(r).toLowerCase()) : [];
    if (!roles.includes("registrar")) continue;
    const vcard = Array.isArray(ent?.vcardArray?.[1]) ? ent.vcardArray[1] : [];
    for (const row of vcard) {
      if (Array.isArray(row) && row[0] === "fn" && typeof row[3] === "string" && row[3].trim()) {
        registrar = row[3].trim();
        break;
      }
    }
    if (!registrar && ent?.handle) registrar = String(ent.handle);
    if (registrar) break;
  }

  const regMs = regDate ? Date.parse(regDate) : NaN;
  const expMs = expDate ? Date.parse(expDate) : NaN;
  const ageDays = Number.isFinite(regMs) ? Math.max(0, Math.floor((nowMs - regMs) / 86_400_000)) : null;
  const daysUntilExpiry = Number.isFinite(expMs) ? Math.floor((expMs - nowMs) / 86_400_000) : null;
  const statuses = Array.isArray(rdapJson.status) ? rdapJson.status.map((s) => String(s)) : [];
  const delegationSigned =
    rdapJson.secureDNS && typeof rdapJson.secureDNS.delegationSigned === "boolean"
      ? rdapJson.secureDNS.delegationSigned
      : null;

  return {
    rdap_available: true,
    registrar,
    registration_date: regDate,
    expiration_date: expDate,
    last_changed_date: modDate,
    domain_age_days: ageDays,
    days_until_expiry: daysUntilExpiry,
    statuses,
    dnssec_delegation_signed: delegationSigned,
  };
}

export function detectMxProvider(mxHosts) {
  const joined = mxHosts.map((m) => m.toLowerCase()).join(" ");
  if (!joined) return "none";
  if (joined.includes("google.com") || joined.includes("googlemail.com")) return "Google Workspace";
  if (joined.includes("protection.outlook.com") || joined.includes("mail.protection.outlook")) return "Microsoft 365";
  if (joined.includes("cloudflare.net")) return "Cloudflare Email Routing";
  if (joined.includes("protonmail.ch") || joined.includes("proton.me")) return "Proton Mail";
  if (joined.includes("messagingengine.com")) return "Fastmail";
  if (joined.includes("zoho.com") || joined.includes("zoho.eu")) return "Zoho Mail";
  if (joined.includes("amazonses.com") || joined.includes("awsapps.com")) return "Amazon SES / WorkMail";
  if (joined.includes("mimecast.com")) return "Mimecast";
  if (joined.includes("pphosted.com") || joined.includes("proofpoint.com")) return "Proofpoint";
  if (joined.includes("improvmx.com")) return "ImprovMX";
  if (joined.includes("mailgun.org")) return "Mailgun";
  if (joined.includes("sendgrid.net")) return "SendGrid";
  return "Custom / Self-Hosted";
}

export function analyzeEmailSecurity(domain, mxRecords, txtRecords, dmarcTxtRecords, mtaStsTxtRecords, caaRecords) {
  const mxList = mxRecords
    .map((r) => {
      const parts = String(r || "").trim().split(/\s+/);
      if (parts.length >= 2) {
        return { priority: Number(parts[0]) || 0, host: parts.slice(1).join(" ").replace(/\.$/, "").toLowerCase() };
      }
      return { priority: 0, host: String(r || "").replace(/\.$/, "").toLowerCase() };
    })
    .filter((m) => m.host)
    .sort((a, b) => a.priority - b.priority);

  const spfRecords = txtRecords.filter((t) => /^v=spf1(\s|$)/i.test(t.trim()));
  const spfRaw = spfRecords[0] || null;
  let spfQualifier = "missing";
  let spfIncludes = [];
  if (spfRaw) {
    const tokens = spfRaw.trim().split(/\s+/);
    spfIncludes = tokens.filter((tk) => tk.toLowerCase().startsWith("include:")).map((tk) => tk.slice(8));
    if (tokens.includes("-all")) spfQualifier = "hardfail (-all)";
    else if (tokens.includes("~all")) spfQualifier = "softfail (~all)";
    else if (tokens.includes("?all")) spfQualifier = "neutral (?all)";
    else if (tokens.includes("+all") || tokens.includes("all")) spfQualifier = "pass_all (+all)";
    else if (tokens.some((tk) => tk.toLowerCase().startsWith("redirect="))) spfQualifier = "redirect";
    else spfQualifier = "implicit_neutral";
  }

  const dmarcRaw = dmarcTxtRecords.find((t) => /^v=dmarc1\b/i.test(t.trim())) || null;
  const dmarcTags = {};
  if (dmarcRaw) {
    for (const part of dmarcRaw.split(";")) {
      const idx = part.indexOf("=");
      if (idx > 0) {
        dmarcTags[part.slice(0, idx).trim().toLowerCase()] = part.slice(idx + 1).trim();
      }
    }
  }
  const dmarcPolicy = dmarcTags.p ? dmarcTags.p.toLowerCase() : "missing";
  const dmarcPct = dmarcTags.pct ? Number(dmarcTags.pct) : dmarcRaw ? 100 : 0;
  const mtaStsRaw = mtaStsTxtRecords.find((t) => /^v=stsv1\b/i.test(t.trim())) || null;

  let score = 0;
  const flags = [];

  if (spfRecords.length > 1) {
    flags.push("MULTIPLE_SPF_RECORDS_RFC_VIOLATION");
  }
  if (spfQualifier === "hardfail (-all)") score += 35;
  else if (spfQualifier === "softfail (~all)" || spfQualifier === "redirect") score += 28;
  else if (spfQualifier === "neutral (?all)" || spfQualifier === "implicit_neutral") {
    score += 10;
    flags.push("WEAK_SPF_POLICY");
  } else if (spfQualifier === "pass_all (+all)") {
    flags.push("DANGEROUS_SPF_PLUS_ALL");
  } else {
    flags.push("MISSING_SPF");
  }

  if (dmarcPolicy === "reject") score += 45;
  else if (dmarcPolicy === "quarantine") score += 35;
  else if (dmarcPolicy === "none") {
    score += 12;
    flags.push("DMARC_MONITOR_ONLY_NONE");
  } else {
    flags.push("MISSING_DMARC");
  }

  if (dmarcRaw && dmarcPct < 100) {
    score = Math.max(0, score - 10);
    flags.push("DMARC_PARTIAL_PCT");
  }
  if (dmarcTags.rua) score += 5;
  if (mtaStsRaw) score += 10;
  if (caaRecords.length > 0) score += 5;
  if (mxList.length === 0) flags.push("NO_MX_RECORDS");

  score = Math.max(0, Math.min(100, score));
  const spoofRisk = score >= 75 ? "LOW" : score >= 45 ? "MODERATE" : "HIGH";

  return {
    domain,
    mx_records: mxList,
    mx_provider: detectMxProvider(mxList.map((m) => m.host)),
    spf: {
      present: Boolean(spfRaw),
      record_count: spfRecords.length,
      policy: spfQualifier,
      includes: spfIncludes,
      raw: spfRaw,
    },
    dmarc: {
      present: Boolean(dmarcRaw),
      policy: dmarcPolicy,
      subdomain_policy: dmarcTags.sp ? dmarcTags.sp.toLowerCase() : null,
      pct: dmarcPct,
      has_rua_reporting: Boolean(dmarcTags.rua),
      raw: dmarcRaw,
    },
    mta_sts_present: Boolean(mtaStsRaw),
    caa_records: caaRecords,
    email_security_score: score,
    spoof_risk: spoofRisk,
    risk_flags: flags,
  };
}

export function evaluateDomainTrust({ domain, apex, tld, dohA, dohNs, dohMx, dohTxt, dohDmarc, dohCaa, rdap, nowMs = Date.now() }) {
  const txtValues = dohTxt.answers.filter((a) => a.type === 16).map((a) => unquoteTxt(a.data));
  const dmarcValues = dohDmarc.answers.filter((a) => a.type === 16).map((a) => unquoteTxt(a.data));
  const aRecords = dohA.answers.filter((a) => a.type === 1).map((a) => String(a.data));
  const nsRecords = dohNs.answers.filter((a) => a.type === 2).map((a) => String(a.data).replace(/\.$/, "").toLowerCase());
  const mxRecords = dohMx.answers.filter((a) => a.type === 15).map((a) => String(a.data));
  const caaRecords = dohCaa.answers.filter((a) => a.type === 257).map((a) => String(a.data));

  const hasSpf = txtValues.some((t) => /^v=spf1(\s|$)/i.test(t.trim()));
  const hasDmarc = dmarcValues.some((t) => /^v=dmarc1\b/i.test(t.trim()));
  const dnssecValidated = Boolean(dohA.ad || rdap.dnssec_delegation_signed === true);

  let trustScore = 100;
  const flags = [];

  if (dohA.ok && dohA.status === 3) {
    flags.push("NXDOMAIN_NON_EXISTENT");
    trustScore -= 65;
  }
  if (domain.split(".").some((lbl) => lbl.startsWith("xn--"))) {
    flags.push("PUNYCODE_IDN_HOMOGLYPH_RISK");
    trustScore -= 25;
  }
  if (HIGH_ABUSE_TLDS.has(tld)) {
    flags.push("HIGH_ABUSE_TLD");
    trustScore -= 15;
  }

  if (!rdap.rdap_available) {
    flags.push("RDAP_UNAVAILABLE");
    trustScore -= 10;
  } else {
    if (rdap.domain_age_days !== null) {
      if (rdap.domain_age_days < 30) {
        flags.push("NEWLY_REGISTERED_LT_30D");
        trustScore -= 40;
      } else if (rdap.domain_age_days < 180) {
        flags.push("YOUNG_DOMAIN_LT_180D");
        trustScore -= 15;
      }
    }
    if (rdap.days_until_expiry !== null && rdap.days_until_expiry < 30) {
      flags.push("EXPIRING_SOON_LT_30D");
      trustScore -= 15;
    }
    const lowStatuses = rdap.statuses.map((s) => s.toLowerCase());
    if (lowStatuses.some((s) => s.includes("hold") || s.includes("pendingdelete") || s.includes("redemption"))) {
      flags.push("DOMAIN_HOLD_OR_DELETION_STATUS");
      trustScore -= 50;
    }
  }

  if (!dnssecValidated) {
    flags.push("NO_DNSSEC");
    trustScore -= 5;
  }
  if (!hasSpf) {
    flags.push("NO_SPF_RECORD");
    trustScore -= 10;
  }
  if (!hasDmarc) {
    flags.push("NO_DMARC_RECORD");
    trustScore -= 10;
  }
  if (caaRecords.length === 0) {
    flags.push("NO_CAA_RECORD");
  }

  trustScore = Math.max(0, Math.min(100, trustScore));
  const verdict = trustScore >= 75 ? "TRUSTED" : trustScore >= 45 ? "CAUTION" : "HIGH_RISK";

  return {
    domain,
    apex_domain: apex,
    tld,
    resolves: aRecords.length > 0,
    dns_status: dohA.status,
    a_records: aRecords,
    nameservers: nsRecords,
    has_mx: mxRecords.length > 0,
    has_spf: hasSpf,
    has_dmarc: hasDmarc,
    has_caa: caaRecords.length > 0,
    dnssec_validated: dnssecValidated,
    rdap,
    trust_score: trustScore,
    risk_flags: flags,
    verdict,
    checked_at_utc: new Date(nowMs).toISOString(),
  };
}

export function summarizeCtLogs(domain, ctRows, caaRecords, aRecords, aaaaRecords, ctStatus, nowMs = Date.now()) {
  const rows = Array.isArray(ctRows) ? ctRows : [];
  const issuerCounts = new Map();
  const sanSet = new Set();
  let recent30d = 0;
  let recent90d = 0;
  let wildcardCount = 0;
  let newestIssuedAt = null;
  let oldestIssuedAt = null;

  for (const row of rows) {
    const issuerRaw = String(row?.issuer_name || "");
    const orgMatch = issuerRaw.match(/O=([^,]+)/i) || issuerRaw.match(/CN=([^,]+)/i);
    const issuer = orgMatch ? orgMatch[1].trim() : issuerRaw.slice(0, 60) || "Unknown";
    issuerCounts.set(issuer, (issuerCounts.get(issuer) || 0) + 1);

    const names = String(row?.name_value || row?.common_name || "")
      .split(/\r?\n/)
      .map((n) => n.trim().toLowerCase())
      .filter(Boolean);
    for (const nm of names) {
      sanSet.add(nm);
      if (nm.startsWith("*.")) wildcardCount += 1;
    }

    const nb = row?.not_before || row?.entry_timestamp;
    const ts = nb ? Date.parse(nb) : NaN;
    if (Number.isFinite(ts)) {
      if (nowMs - ts <= 30 * 86_400_000) recent30d += 1;
      if (nowMs - ts <= 90 * 86_400_000) recent90d += 1;
      if (!newestIssuedAt || ts > Date.parse(newestIssuedAt)) newestIssuedAt = new Date(ts).toISOString();
      if (!oldestIssuedAt || ts < Date.parse(oldestIssuedAt)) oldestIssuedAt = new Date(ts).toISOString();
    }
  }

  const issuers = [...issuerCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([name, count]) => ({ name, count }));

  const flags = [];
  if (ctStatus !== "ok") flags.push(`CT_LOG_SOURCE_${ctStatus.toUpperCase()}`);
  if (caaRecords.length === 0) flags.push("NO_CAA_RECORD");
  if (wildcardCount > 0) flags.push("WILDCARD_CERT_PRESENT");
  if (recent30d >= 20) flags.push("HIGH_30D_CERT_CHURN");
  if (issuers.length >= 4) flags.push("MULTI_CA_FRAGMENTATION");
  if (ctStatus === "ok" && rows.length === 0) flags.push("NO_PUBLIC_CT_CERTS_FOUND");

  return {
    domain,
    ct_source_status: ctStatus,
    certificates_analyzed: rows.length,
    issued_last_30d: recent30d,
    issued_last_90d: recent90d,
    newest_cert_not_before: newestIssuedAt,
    oldest_cert_not_before: oldestIssuedAt,
    has_wildcard_cert: wildcardCount > 0,
    distinct_san_count: sanSet.size,
    sample_sans: [...sanSet].sort().slice(0, 25),
    issuers,
    caa_records: caaRecords,
    a_records: aRecords,
    aaaa_records: aaaaRecords,
    risk_flags: flags,
    checked_at_utc: new Date(nowMs).toISOString(),
  };
}

async function runFreeDnsCheck(rawDomain, fetchFn) {
  const norm = normalizeDomain(rawDomain);
  if (!norm.ok) throw new Error(`INVALID_ARG:${norm.reason}`);

  const [dohA, dohAAAA, dohNs, dohMx, dohTxt, dohDmarc] = await Promise.all([
    queryDoH(norm.domain, "A", fetchFn),
    queryDoH(norm.domain, "AAAA", fetchFn),
    queryDoH(norm.apex, "NS", fetchFn),
    queryDoH(norm.domain, "MX", fetchFn),
    queryDoH(norm.domain, "TXT", fetchFn),
    queryDoH(`_dmarc.${norm.apex}`, "TXT", fetchFn),
  ]);
  if (!dohA.ok && !dohNs.ok) {
    throw new Error(`UPSTREAM_DOH_ERROR:${dohA.error || dohNs.error}`);
  }

  const txts = dohTxt.answers.filter((a) => a.type === 16).map((a) => unquoteTxt(a.data));
  const dmarcs = dohDmarc.answers.filter((a) => a.type === 16).map((a) => unquoteTxt(a.data));

  return {
    domain: norm.domain,
    apex_domain: norm.apex,
    dns_status: dohA.status,
    dnssec_validated: Boolean(dohA.ad),
    a_records: dohA.answers.filter((a) => a.type === 1).map((a) => String(a.data)),
    aaaa_records: dohAAAA.answers.filter((a) => a.type === 28).map((a) => String(a.data)),
    nameservers: dohNs.answers.filter((a) => a.type === 2).map((a) => String(a.data).replace(/\.$/, "").toLowerCase()),
    mx_records: dohMx.answers.filter((a) => a.type === 15).map((a) => String(a.data)),
    has_spf: txts.some((t) => /^v=spf1(\s|$)/i.test(t.trim())),
    has_dmarc: dmarcs.some((t) => /^v=dmarc1\b/i.test(t.trim())),
    timestamp_utc: new Date().toISOString(),
  };
}

async function runTrustAudit(rawDomain, fetchFn) {
  const norm = normalizeDomain(rawDomain);
  if (!norm.ok) throw new Error(`INVALID_ARG:${norm.reason}`);

  const [dohA, dohNs, dohMx, dohTxt, dohDmarc, dohCaa, rdapRes] = await Promise.all([
    queryDoH(norm.domain, "A", fetchFn),
    queryDoH(norm.apex, "NS", fetchFn),
    queryDoH(norm.apex, "MX", fetchFn),
    queryDoH(norm.apex, "TXT", fetchFn),
    queryDoH(`_dmarc.${norm.apex}`, "TXT", fetchFn),
    queryDoH(norm.apex, "CAA", fetchFn),
    fetchJsonSafe(`https://rdap.org/domain/${encodeURIComponent(norm.apex)}`, fetchFn, "application/rdap+json, application/json", 1_048_576),
  ]);

  if (!dohA.ok && !dohNs.ok) {
    throw new Error(`UPSTREAM_DOH_ERROR:${dohA.error || dohNs.error}`);
  }

  const rdap = parseRdapSummary(rdapRes.ok ? rdapRes.json : null);
  return evaluateDomainTrust({
    domain: norm.domain,
    apex: norm.apex,
    tld: norm.tld,
    dohA,
    dohNs,
    dohMx,
    dohTxt,
    dohDmarc,
    dohCaa,
    rdap,
  });
}

async function runEmailSecurity(rawDomain, fetchFn) {
  const norm = normalizeDomain(rawDomain);
  if (!norm.ok) throw new Error(`INVALID_ARG:${norm.reason}`);

  const [dohMx, dohTxt, dohDmarc, dohMtaSts, dohCaa] = await Promise.all([
    queryDoH(norm.domain, "MX", fetchFn),
    queryDoH(norm.domain, "TXT", fetchFn),
    queryDoH(`_dmarc.${norm.apex}`, "TXT", fetchFn),
    queryDoH(`_mta-sts.${norm.domain}`, "TXT", fetchFn),
    queryDoH(norm.apex, "CAA", fetchFn),
  ]);
  if (!dohMx.ok && !dohTxt.ok) {
    throw new Error(`UPSTREAM_DOH_ERROR:${dohMx.error || dohTxt.error}`);
  }

  const mxRecords = dohMx.answers.filter((a) => a.type === 15).map((a) => String(a.data));
  const txtRecords = dohTxt.answers.filter((a) => a.type === 16).map((a) => unquoteTxt(a.data));
  const dmarcTxt = dohDmarc.answers.filter((a) => a.type === 16).map((a) => unquoteTxt(a.data));
  const mtaStsTxt = dohMtaSts.answers.filter((a) => a.type === 16).map((a) => unquoteTxt(a.data));
  const caaRecords = dohCaa.answers.filter((a) => a.type === 257).map((a) => String(a.data));

  return analyzeEmailSecurity(norm.domain, mxRecords, txtRecords, dmarcTxt, mtaStsTxt, caaRecords);
}

export function normalizeCertSpotterRows(csRows) {
  if (!Array.isArray(csRows)) return [];
  return csRows.map((row) => ({
    issuer_name: row?.issuer?.friendly_name || row?.issuer?.name || "Unknown",
    name_value: Array.isArray(row?.dns_names) ? row.dns_names.join("\n") : "",
    not_before: row?.not_before || null,
  }));
}

async function runSslFootprint(rawDomain, fetchFn) {
  const norm = normalizeDomain(rawDomain);
  if (!norm.ok) throw new Error(`INVALID_ARG:${norm.reason}`);

  const ctUrl = `https://crt.sh/?q=${encodeURIComponent(norm.domain)}&exclude=expired&output=json`;
  const [ctRes, dohCaa, dohA, dohAAAA] = await Promise.all([
    fetchJsonSafe(ctUrl, fetchFn, "application/json", MAX_JSON_BYTES),
    queryDoH(norm.apex, "CAA", fetchFn),
    queryDoH(norm.domain, "A", fetchFn),
    queryDoH(norm.domain, "AAAA", fetchFn),
  ]);

  const caaRecords = dohCaa.answers.filter((a) => a.type === 257).map((a) => String(a.data));
  const aRecords = dohA.answers.filter((a) => a.type === 1).map((a) => String(a.data));
  const aaaaRecords = dohAAAA.answers.filter((a) => a.type === 28).map((a) => String(a.data));

  let rows = ctRes.ok && Array.isArray(ctRes.json) ? ctRes.json : null;
  let ctStatus = rows ? "ok" : ctRes.error || "unavailable";
  let ctProvider = rows ? "crt.sh" : null;

  if (!rows) {
    const csUrl = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(norm.domain)}&include_subdomains=true&expand=dns_names&expand=issuer`;
    const csRes = await fetchJsonSafe(csUrl, fetchFn, "application/json", MAX_JSON_BYTES);
    if (csRes.ok && Array.isArray(csRes.json)) {
      rows = normalizeCertSpotterRows(csRes.json);
      ctStatus = "ok";
      ctProvider = "certspotter";
    } else {
      rows = [];
      ctStatus = `${ctStatus}|certspotter:${csRes.error || "unavailable"}`;
    }
  }

  return {
    ct_provider: ctProvider,
    ...summarizeCtLogs(norm.domain, rows, caaRecords, aRecords, aaaaRecords, ctStatus),
  };
}

function buildBazaarExtension(meta) {
  const queryProps = {};
  for (const [k, doc] of Object.entries(meta.paramDocs || {})) {
    queryProps[k] = { type: doc.type || "string", description: doc.description || k };
  }
  return {
    bazaar: {
      info: {
        title: meta.title,
        description: meta.description,
        input: meta.input,
        output: { type: "json", example: meta.outputExample },
      },
      schema: {
        $schema: "https://json-schema.org/draft/2020-12/schema",
        type: "object",
        properties: {
          input: {
            type: "object",
            properties: {
              type: { type: "string", const: "http" },
              method: { type: "string", enum: ["GET"] },
              queryParams: {
                type: "object",
                properties: queryProps,
                required: meta.requiredParams || [],
                additionalProperties: false,
              },
            },
            required: ["type", "method", "queryParams"],
          },
          output: { type: "object", properties: { type: { type: "string", const: "json" } } },
        },
        required: ["input"],
      },
    },
  };
}

function buildPaymentRequiredPayload(resourceUrl, meta) {
  return {
    x402Version: 2,
    error: "Payment required via x402 v2 (Base Mainnet USDC)",
    resource: { url: resourceUrl, description: meta.description, mimeType: "application/json" },
    accepts: [
      {
        scheme: "exact",
        network: BASE_NETWORK,
        amount: meta.priceAtomic,
        asset: BASE_USDC,
        payTo: PAY_TO,
        maxTimeoutSeconds: 300,
        extra: { name: "USD Coin", version: "2", assetTransferMethod: "eip3009" },
      },
    ],
    extensions: buildBazaarExtension(meta),
  };
}

function paymentRequiredResponse(resourceUrl, meta) {
  const payload = buildPaymentRequiredPayload(resourceUrl, meta);
  return jsonResponse(payload, 402, {
    "PAYMENT-REQUIRED": encodeBase64Json(payload),
    "X-Payment-Required": "x402",
  });
}

function mcpPaymentRequiredResponse(id, resourceUrl, meta, params = {}) {
  const payload = buildPaymentRequiredPayload(resourceUrl, meta);
  const useMcpV2 = Boolean(params && params._meta && params._meta["x402/mcp-v2"] === true);
  return jsonResponse(
    {
      jsonrpc: "2.0",
      id,
      result: {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(payload) }],
        structuredContent: payload,
      },
    },
    useMcpV2 ? 200 : 402,
    {
      "PAYMENT-REQUIRED": encodeBase64Json(payload),
      "X-Payment-Required": "x402",
    }
  );
}

const _ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);
let _payAiJwtCache = { keyId: "", token: "", exp: 0 };

function _toBase64Url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function _decodeEd25519Pkcs8(rawSecret) {
  const s = String(rawSecret || "").trim();
  if (!s) return null;
  let bytes;
  if (s.includes("BEGIN PRIVATE KEY")) {
    const b64 = s.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
    const bin = atob(b64);
    bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } else if (/^(?:0x)?[0-9a-fA-F]{64}(?:[0-9a-fA-F]{64})?$/.test(s)) {
    const h = s.startsWith("0x") ? s.slice(2) : s;
    bytes = new Uint8Array(h.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  } else {
    const norm = s.replace(/-/g, "+").replace(/_/g, "/");
    const pad = norm + "=".repeat((4 - (norm.length % 4)) % 4);
    const bin = atob(pad);
    bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  }
  if (bytes.length === 32 || bytes.length === 64) {
    const out = new Uint8Array(48);
    out.set(_ED25519_PKCS8_PREFIX, 0);
    out.set(bytes.subarray(0, 32), 16);
    return out;
  }
  return bytes;
}

export async function buildPayAiAuthHeader(env, facUrl) {
  if (!env || !env.PAYAI_API_KEY_ID || !env.PAYAI_API_KEY_SECRET) return null;
  let host = "";
  try {
    host = new URL(String(facUrl || "")).hostname.toLowerCase();
  } catch {
    return null;
  }
  if (host !== "facilitator.payai.network" && !host.endsWith(".payai.network")) return null;
  const keyId = String(env.PAYAI_API_KEY_ID).trim();
  const now = Math.floor(Date.now() / 1000);
  if (_payAiJwtCache.keyId === keyId && _payAiJwtCache.token && _payAiJwtCache.exp - now > 30) {
    return `Bearer ${_payAiJwtCache.token}`;
  }
  try {
    const pkcs8 = _decodeEd25519Pkcs8(env.PAYAI_API_KEY_SECRET);
    if (!pkcs8 || !globalThis.crypto || !globalThis.crypto.subtle) return null;
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      "pkcs8",
      pkcs8,
      { name: "Ed25519" },
      false,
      ["sign"]
    );
    const enc = new TextEncoder();
    const exp = now + 120;
    const jti = typeof globalThis.crypto.randomUUID === "function"
      ? globalThis.crypto.randomUUID()
      : `${now}-${Math.random().toString(16).slice(2)}`;
    const hB64 = _toBase64Url(enc.encode(JSON.stringify({ alg: "EdDSA", typ: "JWT", kid: keyId })));
    const pB64 = _toBase64Url(enc.encode(JSON.stringify({ sub: keyId, iss: "payai-merchant", iat: now, exp, jti })));
    const signingInput = `${hB64}.${pB64}`;
    const sigBuf = await globalThis.crypto.subtle.sign("Ed25519", cryptoKey, enc.encode(signingInput));
    const token = `${signingInput}.${_toBase64Url(new Uint8Array(sigBuf))}`;
    _payAiJwtCache = { keyId, token, exp };
    return `Bearer ${token}`;
  } catch {
    return null;
  }
}

async function settleWithSingleFacilitator(facUrl, body, fetchFn, env = null) {
  const headers = { "Content-Type": "application/json" };
  const authHeader = await buildPayAiAuthHeader(env, facUrl);
  if (authHeader) headers["Authorization"] = authHeader;
  let vResp;
  try {
    vResp = await fetchFn(`${facUrl}/verify`, { method: "POST", headers, body: JSON.stringify(body) });
  } catch (err) {
    return { ok: false, stage: "verify_network", retryable: true, detail: String(err) };
  }
  if (!vResp.ok) {
    const txt = await vResp.text();
    const retryable = vResp.status === 429 || vResp.status >= 500 || txt.includes("free_tier_exhausted");
    return { ok: false, stage: "verify", retryable, detail: txt };
  }
  const vJson = await vResp.json();
  if (!vJson.isValid && !vJson.valid) {
    return { ok: false, stage: "verify_rejected", retryable: JSON.stringify(vJson).includes("free_tier_exhausted"), detail: vJson };
  }

  let sResp;
  try {
    sResp = await fetchFn(`${facUrl}/settle`, { method: "POST", headers, body: JSON.stringify(body) });
  } catch (err) {
    return { ok: false, stage: "settle_network", retryable: true, detail: String(err) };
  }
  if (!sResp.ok) {
    const txt = await sResp.text();
    const retryable = sResp.status === 429 || sResp.status >= 500 || txt.includes("free_tier_exhausted");
    return { ok: false, stage: "settle", retryable, detail: txt };
  }
  const sJson = await sResp.json();
  if (sJson.success === false) {
    return { ok: false, stage: "settle_rejected", retryable: JSON.stringify(sJson).includes("free_tier_exhausted"), detail: sJson };
  }
  return { ok: true, facilitator: facUrl, detail: sJson };
}

export async function verifyAndSettle(paymentInput, resourceUrl, meta, facilitatorUrl, fetchFn, fallbackUrl = FALLBACK_FACILITATOR, env = null) {
  let paymentPayload;
  if (typeof paymentInput === "object" && paymentInput !== null && !Array.isArray(paymentInput)) {
    paymentPayload = paymentInput;
  } else if (typeof paymentInput === "string") {
    try {
      paymentPayload = decodeBase64Json(paymentInput);
    } catch {
      try {
        paymentPayload = JSON.parse(paymentInput);
      } catch {
        return { ok: false, stage: "decode", detail: "Malformed base64 PAYMENT-SIGNATURE header" };
      }
    }
  } else {
    return { ok: false, stage: "decode", detail: "Unsupported x402 payment payload" };
  }

  const paymentRequirements = buildPaymentRequiredPayload(resourceUrl, meta).accepts[0];
  const serverExtensions = buildBazaarExtension(meta);
  const body = { x402Version: 2, paymentPayload, paymentRequirements, serverExtensions };

  const primary = await settleWithSingleFacilitator(facilitatorUrl, body, fetchFn, env);
  if (primary.ok || !primary.retryable || !fallbackUrl || fallbackUrl === facilitatorUrl) {
    return primary;
  }
  return settleWithSingleFacilitator(fallbackUrl, body, fetchFn, env);
}

function buildOpenApiSpec(origin) {
  const makePaidGetOp = (operationId, meta) => ({
    get: {
      operationId,
      summary: meta.title,
      description: meta.description,
      "x-payment-info": {
        protocols: ["x402"],
        price: { mode: "fixed", currency: "USD", amount: meta.priceUsd },
      },
      parameters: Object.entries(meta.paramDocs || {}).map(([name, doc]) => ({
        name,
        in: "query",
        required: (meta.requiredParams || []).includes(name),
        description: doc.description || name,
        schema: { type: doc.type || "string" },
        ...(meta.input && meta.input.queryParams && meta.input.queryParams[name] !== undefined
          ? { example: String(meta.input.queryParams[name]) }
          : {}),
      })),
      responses: {
        "200": {
          description: "Paid domain intelligence audit result (includes PAYMENT-RESPONSE header)",
          headers: {
            "PAYMENT-RESPONSE": { description: "Base64-encoded x402 v2 settlement receipt", schema: { type: "string" } },
          },
          content: { "application/json": { schema: { type: "object" }, example: meta.outputExample } },
        },
        "402": {
          description: "Payment Required (x402 v2 Base Mainnet USDC; includes PAYMENT-REQUIRED header)",
          headers: {
            "PAYMENT-REQUIRED": { description: "Base64-encoded x402 v2 payment requirements", schema: { type: "string" } },
          },
          content: { "application/json": { schema: { type: "object" } } },
        },
      },
    },
  });

  return {
    openapi: "3.1.0",
    info: { title: "x402 Domain Intel", version: VERSION, description: SERVER_DESCRIPTION },
    servers: [{ url: origin }],
    paths: {
      "/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and x402 payment configuration",
          responses: { "200": { description: "Service health status", content: { "application/json": { schema: { type: "object" } } } } },
        },
      },
      "/v1/domain/dns-check": {
        get: {
          operationId: "checkDomainDns",
          summary: "Free live DNS, MX, NS & DNSSEC lookup",
          parameters: [
            { name: "domain", in: "query", required: true, description: "Public domain name or URL (e.g. base.org)", schema: { type: "string" } },
          ],
          responses: { "200": { description: "DNS record summary", content: { "application/json": { schema: { type: "object" } } } } },
        },
      },
      "/v1/domain/trust-audit": makePaidGetOp("auditDomainTrust", BAZAAR_META.trustAudit),
      "/v1/domain/email-security": makePaidGetOp("auditEmailSecurity", BAZAAR_META.emailSecurity),
      "/v1/domain/ssl-footprint": makePaidGetOp("auditSslFootprint", BAZAAR_META.sslFootprint),
    },
  };
}

function buildServerCard(origin) {
  return {
    $schema: "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json",
    name: "io.github.importecuadorsa-maker/x402-domain-intel",
    title: "x402 Domain Intel",
    version: VERSION,
    description: SERVER_DESCRIPTION,
    websiteUrl: origin,
    remotes: [{ type: "streamable-http", url: `${origin}/mcp` }],
  };
}

function buildAgentCard(origin) {
  return {
    name: "x402 Domain Intel",
    description: SERVER_DESCRIPTION,
    url: origin,
    version: VERSION,
    capabilities: { streaming: false, pushNotifications: false },
    defaultInputModes: ["application/json"],
    defaultOutputModes: ["application/json"],
    skills: [
      { id: "trust-audit", name: "Domain Trust & RDAP Registration Age Auditor", description: BAZAAR_META.trustAudit.description, tags: ["dns", "rdap", "domain-trust", "anti-phishing", "x402"] },
      { id: "email-security", name: "Email SPF/DMARC/MTA-STS Security Auditor", description: BAZAAR_META.emailSecurity.description, tags: ["spf", "dmarc", "mx", "email-security", "x402"] },
      { id: "ssl-footprint", name: "TLS Certificate Transparency & CAA Auditor", description: BAZAAR_META.sslFootprint.description, tags: ["tls", "ct-logs", "crtsh", "caa", "x402"] },
    ],
  };
}

async function handleMcpPost(request, facilitatorUrl, fetchFn, fallbackUrl = FALLBACK_FACILITATOR, env = null) {
  let msg;
  try {
    msg = await request.json();
  } catch {
    return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }
  const id = msg?.id ?? null;
  const method = msg?.method;

  if (method === "initialize") {
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2025-11-25",
        capabilities: { tools: {} },
        serverInfo: { name: "x402-domain-intel", version: VERSION },
      },
    });
  }
  if (method === "notifications/initialized") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  if (method === "tools/list") {
    return jsonResponse({ jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } });
  }
  if (method === "tools/call") {
    const params = msg.params || {};
    const toolName = params.name;
    const args = params.arguments || {};

    if (toolName === "check_domain_dns") {
      try {
        const data = await runFreeDnsCheck(args.domain, fetchFn);
        return jsonResponse({
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(data, null, 2) }], structuredContent: data },
        });
      } catch (err) {
        return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32602, message: String(err) } }, 400);
      }
    }

    const toolCfg = {
      audit_domain_trust: { meta: BAZAAR_META.trustAudit, run: () => runTrustAudit(args.domain, fetchFn) },
      audit_email_security: { meta: BAZAAR_META.emailSecurity, run: () => runEmailSecurity(args.domain, fetchFn) },
      audit_ssl_footprint: { meta: BAZAAR_META.sslFootprint, run: () => runSslFootprint(args.domain, fetchFn) },
    }[toolName];

    if (!toolCfg) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } }, 404);
    }

    const domCheck = normalizeDomain(args.domain);
    if (!domCheck.ok) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32602, message: domCheck.reason } }, 400);
    }

    const paymentInput =
      (params._meta && params._meta["x402/payment"]) ||
      request.headers.get("PAYMENT-SIGNATURE") ||
      request.headers.get("X-PAYMENT") ||
      (params._meta && params._meta.x402Payment) ||
      args._x402_payment;

    const resourceUrl = `${new URL(request.url).origin}/mcp#${toolName}`;
    if (!paymentInput) {
      return mcpPaymentRequiredResponse(id, resourceUrl, toolCfg.meta, params);
    }

    const settlement = await verifyAndSettle(paymentInput, resourceUrl, toolCfg.meta, facilitatorUrl, fetchFn, fallbackUrl, env);
    if (!settlement.ok) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: 402, message: "Invalid or unsettled x402 payment", data: settlement.detail } }, 402);
    }

    try {
      const out = await toolCfg.run();
      const paymentResponseMeta = { success: true, network: BASE_NETWORK, settlement: settlement.detail };
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(out, null, 2) }],
            structuredContent: out,
            _meta: { "x402/payment-response": paymentResponseMeta },
          },
        },
        200,
        { "PAYMENT-RESPONSE": encodeBase64Json(paymentResponseMeta) }
      );
    } catch (err) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32000, message: String(err) } }, 502);
    }
  }
  return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } }, 404);
}

export async function handleRequest(request, env = {}, fetchFn = fetch) {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const url = new URL(request.url);
  const facilitatorUrl = (env && env.X402_FACILITATOR_URL) || DEFAULT_FACILITATOR;
  const fallbackUrl = (env && env.X402_FALLBACK_FACILITATOR) || FALLBACK_FACILITATOR;

  if (url.pathname === "/health") {
    return jsonResponse({
      status: "ok",
      service: "x402-domain-intel",
      version: VERSION,
      x402Version: 2,
      mcpEndpoint: `${url.origin}/mcp`,
      network: BASE_NETWORK,
      payTo: PAY_TO,
    });
  }

  if (url.pathname === "/llms.txt") {
    const llms = [
      "# x402 Domain Intel",
      "",
      "> Paid Remote MCP Server & Deterministic DNS/RDAP/Email/CT-Log Domain Trust Auditor (`eip155:8453`, Base Mainnet USDC).",
      "",
      `- Remote MCP (Streamable HTTP): ${url.origin}/mcp`,
      `- Free DNS Check: ${url.origin}/v1/domain/dns-check?domain=base.org`,
      `- Paid Domain Trust & RDAP Age Audit ($0.008 USDC): ${url.origin}/v1/domain/trust-audit?domain=base.org`,
      `- Paid Email Anti-Spoofing Security Audit ($0.008 USDC): ${url.origin}/v1/domain/email-security?domain=base.org`,
      `- Paid TLS CT-Log & CAA Footprint Audit ($0.012 USDC): ${url.origin}/v1/domain/ssl-footprint?domain=x402.org`,
      `- Discovery Manifest: ${url.origin}/.well-known/x402.json`,
      `- x402 Resource Index: ${url.origin}/.well-known/x402`,
      `- OpenAPI 3.1 Spec: ${url.origin}/openapi.json`,
      `- MCP Server Card: ${url.origin}/.well-known/mcp/server-card.json`,
      `- A2A Agent Card: ${url.origin}/.well-known/agent-card.json`,
    ].join("\n");
    return new Response(llms, { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8", ...CORS_HEADERS } });
  }

  if (url.pathname === "/.well-known/x402" && request.method === "GET") {
    return jsonResponse({
      version: 1,
      resources: [
        `${url.origin}/v1/domain/trust-audit`,
        `${url.origin}/v1/domain/email-security`,
        `${url.origin}/v1/domain/ssl-footprint`,
      ],
      instructions: `x402 v2 Base Mainnet (${BASE_NETWORK}) USDC DNS/RDAP/Email/TLS domain trust auditor. Send GET requests to any resource above to receive HTTP 402 with PAYMENT-REQUIRED, inspect ${url.origin}/openapi.json, or connect via Streamable HTTP MCP at ${url.origin}/mcp.`,
    });
  }

  if (url.pathname === "/openapi.json" && request.method === "GET") {
    return jsonResponse(buildOpenApiSpec(url.origin));
  }

  if ((url.pathname === "/.well-known/mcp/server-card.json" || url.pathname === "/mcp/server-card") && request.method === "GET") {
    return jsonResponse(buildServerCard(url.origin));
  }

  if (url.pathname === "/.well-known/agent-card.json" && request.method === "GET") {
    return jsonResponse(buildAgentCard(url.origin));
  }

  if (url.pathname === "/.well-known/mcp.json") {
    return jsonResponse({
      name: "x402-domain-intel",
      version: VERSION,
      transport: "streamable-http",
      url: `${url.origin}/mcp`,
      payment: { protocol: "x402", version: 2, network: BASE_NETWORK, asset: BASE_USDC, payTo: PAY_TO },
      tools: MCP_TOOLS,
    });
  }

  if (url.pathname === "/" || url.pathname === "/.well-known/x402.json" || url.pathname === "/.well-known/agent.json") {
    return jsonResponse({
      name: "x402-domain-intel",
      version: VERSION,
      x402Version: 2,
      description: SERVER_DESCRIPTION,
      network: BASE_NETWORK,
      asset: BASE_USDC,
      payTo: PAY_TO,
      mcp_url: `${url.origin}/mcp`,
      bazaarDiscoverable: true,
      endpoints: [
        { method: "GET", path: "/v1/domain/dns-check", query: { domain: "base.org" }, price_usdc: "0", description: "Free live DNS, MX, NS & DNSSEC lookup." },
        { method: "GET", path: "/v1/domain/trust-audit", query: { domain: "base.org" }, price_usdc: BAZAAR_META.trustAudit.priceUsd, description: BAZAAR_META.trustAudit.description },
        { method: "GET", path: "/v1/domain/email-security", query: { domain: "base.org" }, price_usdc: BAZAAR_META.emailSecurity.priceUsd, description: BAZAAR_META.emailSecurity.description },
        { method: "GET", path: "/v1/domain/ssl-footprint", query: { domain: "x402.org" }, price_usdc: BAZAAR_META.sslFootprint.priceUsd, description: BAZAAR_META.sslFootprint.description },
        { method: "POST", path: "/mcp", description: "Streamable HTTP MCP server (free tools/list + x402-gated paid tools/call)." },
      ],
    });
  }

  if (url.pathname === "/mcp") {
    if (request.method === "POST") {
      return handleMcpPost(request, facilitatorUrl, fetchFn, fallbackUrl, env);
    }
    return jsonResponse({ error: "Method Not Allowed", allowed: ["POST", "OPTIONS"] }, 405, { Allow: "POST, OPTIONS" });
  }

  if (url.pathname === "/v1/domain/dns-check" && request.method === "GET") {
    try {
      const out = await runFreeDnsCheck(url.searchParams.get("domain"), fetchFn);
      return jsonResponse(out);
    } catch (err) {
      const msgText = String(err);
      const status = msgText.includes("INVALID_ARG") ? 400 : 502;
      return jsonResponse({ error: msgText }, status);
    }
  }

  const paidRoutes = {
    "/v1/domain/trust-audit": {
      meta: BAZAAR_META.trustAudit,
      execute: (d) => runTrustAudit(d, fetchFn),
    },
    "/v1/domain/email-security": {
      meta: BAZAAR_META.emailSecurity,
      execute: (d) => runEmailSecurity(d, fetchFn),
    },
    "/v1/domain/ssl-footprint": {
      meta: BAZAAR_META.sslFootprint,
      execute: (d) => runSslFootprint(d, fetchFn),
    },
  };

  const route = paidRoutes[url.pathname];
  if (route && request.method === "GET") {
    const rawDomain = url.searchParams.get("domain");
    const canonicalResourceUrl = `${url.origin}${url.pathname}`;
    const paymentHeader = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");

    if (!paymentHeader) {
      if (rawDomain !== null && rawDomain !== "") {
        const domCheck = normalizeDomain(rawDomain);
        if (!domCheck.ok) return jsonResponse({ error: domCheck.reason }, 400);
      }
      return paymentRequiredResponse(canonicalResourceUrl, route.meta);
    }

    const domCheck = normalizeDomain(rawDomain);
    if (!domCheck.ok) return jsonResponse({ error: domCheck.reason }, 400);

    const settlement = await verifyAndSettle(paymentHeader, canonicalResourceUrl, route.meta, facilitatorUrl, fetchFn, fallbackUrl, env);
    if (!settlement.ok) {
      return jsonResponse({ error: "Invalid or unsettled x402 payment", detail: settlement.detail }, 402);
    }

    try {
      const result = await route.execute(rawDomain);
      return jsonResponse({ paid: true, result }, 200, {
        "PAYMENT-RESPONSE": encodeBase64Json({ success: true, network: BASE_NETWORK, settlement: settlement.detail }),
      });
    } catch (err) {
      return jsonResponse({ error: `Upstream domain intel fetch failed: ${String(err)}` }, 502);
    }
  }

  return jsonResponse({ error: "Not Found" }, 404);
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },
};
