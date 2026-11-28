import net from "node:net";

export const CHECK_RULES = {
  "SURF-001": {
    id: "SURF-001",
    title: "DMARC enforcement policy",
    severity: "high",
    remediation: "Publish _dmarc TXT record with v=DMARC1; p=reject (or p=quarantine while staging).",
  },
  "SURF-002": {
    id: "SURF-002",
    title: "SPF record strictness",
    severity: "high",
    remediation: "Publish a single v=spf1 record ending with -all (or ~all) and avoid +all.",
  },
  "SURF-003": {
    id: "SURF-003",
    title: "CAA certificate authority restriction",
    severity: "medium",
    remediation: "Publish DNS CAA records restricting which CAs may issue certificates for your domain.",
  },
  "SURF-004": {
    id: "SURF-004",
    title: "MTA-STS & BIMI email transport posture",
    severity: "low",
    remediation: "Publish _mta-sts TXT record for enforced TLS mail delivery and optionally default._bimi.",
  },
  "SURF-005": {
    id: "SURF-005",
    title: "TLS certificate validity & protocol hygiene",
    severity: "critical",
    remediation: "Ensure valid TLS 1.2/1.3 certificate with >= 14 days remaining before expiry.",
  },
  "SURF-006": {
    id: "SURF-006",
    title: "HTTP security headers (HSTS, CSP, framing, MIME)",
    severity: "medium",
    remediation: "Serve Strict-Transport-Security, Content-Security-Policy, X-Content-Type-Options: nosniff, and Referrer-Policy.",
  },
  "SURF-007": {
    id: "SURF-007",
    title: "RFC 9116 security.txt disclosure endpoint",
    severity: "low",
    remediation: "Publish /.well-known/security.txt with Contact and Expires fields.",
  },
  "SURF-008": {
    id: "SURF-008",
    title: "InternetDB passive exposed ports & known CVEs",
    severity: "high",
    remediation: "Restrict sensitive services (RDP 3389, SMB 445, SSH 22, databases, OT ports) behind VPN/ZTNA and patch CVEs.",
  },
};

const RISKY_PORTS = new Set([21, 22, 23, 25, 102, 445, 502, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 9200, 27017, 47808]);

export function normalizeDomain(input) {
  let clean = String(input || "").trim().toLowerCase();
  clean = clean.replace(/^https?:\/\//, "");
  clean = clean.split("/")[0].split(":")[0];
  clean = clean.replace(/\.$/, "");
  if (!clean || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(clean)) {
    throw new Error(`Invalid domain name: '${input}'`);
  }
  return clean;
}

export function isPrivateOrReservedIp(ip) {
  if (!ip) return true;
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const low = ip.toLowerCase();
    return (
      low === "::1" ||
      low === "::" ||
      low.startsWith("fe80:") ||
      low.startsWith("fc") ||
      low.startsWith("fd") ||
      low.startsWith("::ffff:127.") ||
      low.startsWith("::ffff:10.") ||
      low.startsWith("::ffff:192.168.")
    );
  }
  return true;
}

export function evaluateSpf(txtRecords) {
  const spfRecords = (txtRecords || []).filter((t) => t.toLowerCase().startsWith("v=spf1"));
  if (spfRecords.length === 0) {
    return { status: "fail", score: 0, detail: "No v=spf1 TXT record found.", record: null };
  }
  if (spfRecords.length > 1) {
    return { status: "warn", score: 4, detail: `Multiple SPF records (${spfRecords.length}); RFC 7208 permits only one.`, record: spfRecords[0] };
  }
  const rec = spfRecords[0];
  if (/\+all\b/i.test(rec)) {
    return { status: "fail", score: 0, detail: "SPF uses '+all' permitting any server worldwide to spoof mail.", record: rec };
  }
  if (/-all\b/i.test(rec)) {
    return { status: "pass", score: 15, detail: "Hard-fail SPF (-all) enforced.", record: rec };
  }
  if (/~all\b/i.test(rec)) {
    return { status: "pass", score: 12, detail: "Soft-fail SPF (~all) present; consider -all once sources are verified.", record: rec };
  }
  return { status: "warn", score: 6, detail: "SPF present without strict ~all or -all qualifier.", record: rec };
}

export function evaluateDmarc(txtRecords) {
  const dmarcRecords = (txtRecords || []).filter((t) => t.toLowerCase().startsWith("v=dmarc1"));
  if (dmarcRecords.length === 0) {
    return { status: "fail", score: 0, policy: "none", detail: "No _dmarc TXT record published.", record: null };
  }
  const rec = dmarcRecords[0];
  const match = rec.match(/\bp\s*=\s*(none|quarantine|reject)\b/i);
  const policy = match ? match[1].toLowerCase() : "unknown";
  if (policy === "reject") {
    return { status: "pass", score: 20, policy, detail: "DMARC p=reject actively blocks domain spoofing.", record: rec };
  }
  if (policy === "quarantine") {
    return { status: "pass", score: 15, policy, detail: "DMARC p=quarantine active; move to p=reject for full enforcement.", record: rec };
  }
  return { status: "warn", score: 5, policy, detail: `DMARC policy is p=${policy}, which only monitors without blocking spoofing.`, record: rec };
}

export function evaluateCaa(caaRecords) {
  if (Array.isArray(caaRecords) && caaRecords.length > 0) {
    return { status: "pass", score: 10, detail: `${caaRecords.length} CAA record(s) restrict certificate issuance.` };
  }
  return { status: "warn", score: 3, detail: "No DNS CAA records published." };
}

export function evaluateSecurityHeaders(headersMap) {
  const getH = (k) => {
    for (const [hk, hv] of Object.entries(headersMap || {})) {
      if (hk.toLowerCase() === k.toLowerCase()) return String(hv);
    }
    return "";
  };
  const checks = {
    "strict-transport-security": Boolean(getH("strict-transport-security")),
    "content-security-policy": Boolean(getH("content-security-policy")),
    "x-content-type-options": getH("x-content-type-options").toLowerCase().includes("nosniff"),
    "x-frame-options": Boolean(getH("x-frame-options")) || /frame-ancestors/i.test(getH("content-security-policy")),
    "referrer-policy": Boolean(getH("referrer-policy")),
    "permissions-policy": Boolean(getH("permissions-policy")),
  };
  const presentCount = Object.values(checks).filter(Boolean).length;
  const score = Math.round((presentCount / 6) * 20);
  const missing = Object.entries(checks).filter(([, ok]) => !ok).map(([k]) => k);
  return {
    status: presentCount >= 4 ? "pass" : presentCount >= 2 ? "warn" : "fail",
    score,
    presentCount,
    checks,
    missing,
    detail: missing.length === 0 ? "All 6 key security headers active." : `Missing headers: ${missing.join(", ")}`,
  };
}

export function evaluateInternetDb(entries) {
  const clean = (entries || []).filter(Boolean);
  const allPorts = new Set();
  const allVulns = new Set();
  const riskyPortsFound = new Set();
  for (const e of clean) {
    for (const p of e.ports || []) {
      allPorts.add(p);
      if (RISKY_PORTS.has(p)) riskyPortsFound.add(p);
    }
    for (const v of e.vulns || []) allVulns.add(v);
  }
  if (allVulns.size > 0 || riskyPortsFound.size > 0) {
    return {
      status: "fail",
      score: 0,
      ports: [...allPorts].sort((a, b) => a - b),
      riskyPorts: [...riskyPortsFound].sort((a, b) => a - b),
      vulns: [...allVulns].sort(),
      detail: `Exposed risky ports: [${[...riskyPortsFound].join(", ") || "none"}], indexed CVEs: ${allVulns.size}.`,
    };
  }
  return {
    status: "pass",
    score: 15,
    ports: [...allPorts].sort((a, b) => a - b),
    riskyPorts: [],
    vulns: [],
    detail: allPorts.size > 0 ? `Only standard ports observed (${[...allPorts].join(", ")}); zero indexed CVEs.` : "No risky open ports or CVEs reported in InternetDB.",
  };
}

export function scoreToGrade(score) {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 65) return "C";
  if (score >= 50) return "D";
  return "F";
}

export function gradeMeetsFailure(grade, failGrade) {
  if (!failGrade || failGrade === "none") return false;
  const order = ["A", "B", "C", "D", "F"];
  const gIdx = order.indexOf(String(grade).toUpperCase());
  const fIdx = order.indexOf(String(failGrade).toUpperCase());
  if (gIdx === -1 || fIdx === -1) return false;
  return gIdx >= fIdx;
}

export function toSarif(scanResult, version = "1.0.0") {
  const rules = Object.values(CHECK_RULES).map((r) => ({
    id: r.id,
    name: r.title,
    shortDescription: { text: r.title },
    help: { text: r.remediation },
    defaultConfiguration: { level: r.severity === "critical" || r.severity === "high" ? "error" : "warning" },
  }));

  const results = (scanResult.findings || [])
    .filter((f) => f.status !== "pass")
    .map((f) => ({
      ruleId: f.ruleId,
      level: f.severity === "critical" || f.severity === "high" ? "error" : "warning",
      message: { text: `${scanResult.domain} (${f.ruleId}): ${f.detail} Fix: ${CHECK_RULES[f.ruleId]?.remediation || ""}` },
      locations: [{ physicalLocation: { artifactLocation: { uri: `https://${scanResult.domain}` }, region: { startLine: 1 } } }],
    }));

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "cybrxprt-surface",
            version,
            informationUri: "https://www.cybrxprt.com/tools/exposure-check",
            rules,
          },
        },
        results,
      },
    ],
  };
}
