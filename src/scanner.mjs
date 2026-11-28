import dns from "node:dns/promises";
import tls from "node:tls";
import {
  CHECK_RULES,
  evaluateCaa,
  evaluateDmarc,
  evaluateInternetDb,
  evaluateSecurityHeaders,
  evaluateSpf,
  isPrivateOrReservedIp,
  normalizeDomain,
  scoreToGrade,
} from "./validators.mjs";

async function safeTxt(name) {
  try {
    const rows = await dns.resolveTxt(name);
    return rows.map((parts) => parts.join(""));
  } catch {
    return [];
  }
}

async function safeCaa(domain) {
  try {
    return await dns.resolveCaa(domain);
  } catch {
    return [];
  }
}

async function safeAddresses(domain) {
  const ips = [];
  try {
    ips.push(...(await dns.resolve4(domain)));
  } catch {}
  try {
    ips.push(...(await dns.resolve6(domain)));
  } catch {}
  return [...new Set(ips)].filter((ip) => !isPrivateOrReservedIp(ip));
}

function inspectTls(domain, timeoutMs = 4500) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host: domain, port: 443, servername: domain, rejectUnauthorized: true },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const proto = socket.getProtocol() || "unknown";
          const validTo = cert?.valid_to ? new Date(cert.valid_to) : null;
          const daysRemaining = validTo ? Math.floor((validTo.getTime() - Date.now()) / 86400000) : null;
          socket.end();
          resolve({
            status: daysRemaining !== null && daysRemaining >= 14 ? "pass" : "warn",
            score: daysRemaining !== null && daysRemaining >= 14 ? 15 : 8,
            protocol: proto,
            daysRemaining,
            issuer: cert?.issuer?.O || cert?.issuer?.CN || "unknown",
            detail: `TLS ${proto}, valid for ${daysRemaining ?? "?"} day(s) (${cert?.issuer?.O || "verified CA"}).`,
          });
        } catch (err) {
          socket.destroy();
          resolve({ status: "warn", score: 5, detail: `TLS inspection incomplete: ${err.message}` });
        }
      }
    );
    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      resolve({ status: "fail", score: 0, detail: "TLS handshake timed out on port 443." });
    });
    socket.on("error", (err) => {
      resolve({ status: "fail", score: 0, detail: `TLS error: ${err.message}` });
    });
  });
}

async function inspectHttpAndSecurityTxt(domain) {
  const out = { headers: {}, httpStatus: null, securityTxtFound: false };
  try {
    const res = await fetch(`https://${domain}/`, {
      method: "HEAD",
      redirect: "follow",
      signal: AbortSignal.timeout(5000),
    });
    out.httpStatus = res.status;
    res.headers.forEach((v, k) => {
      out.headers[k] = v;
    });
  } catch {}

  try {
    const txtRes = await fetch(`https://${domain}/.well-known/security.txt`, {
      signal: AbortSignal.timeout(4000),
    });
    if (txtRes.ok) {
      const body = await txtRes.text();
      out.securityTxtFound = /contact:/i.test(body);
    }
  } catch {}
  return out;
}

async function queryInternetDb(ips) {
  const results = [];
  for (const ip of ips.slice(0, 3)) {
    try {
      const res = await fetch(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, {
        signal: AbortSignal.timeout(4500),
      });
      if (res.ok) {
        results.push(await res.json());
      }
    } catch {}
  }
  return results;
}

export async function scanDomain(inputDomain, opts = {}) {
  const domain = normalizeDomain(inputDomain);

  const [rootTxt, dmarcTxt, mtaStsTxt, bimiTxt, caaRecords, publicIps, tlsInfo, httpInfo] =
    await Promise.all([
      safeTxt(domain),
      safeTxt(`_dmarc.${domain}`),
      safeTxt(`_mta-sts.${domain}`),
      safeTxt(`default._bimi.${domain}`),
      safeCaa(domain),
      safeAddresses(domain),
      inspectTls(domain),
      inspectHttpAndSecurityTxt(domain),
    ]);

  const spf = evaluateSpf(rootTxt);
  const dmarc = evaluateDmarc(dmarcTxt);
  const caa = evaluateCaa(caaRecords);
  const headersEval = evaluateSecurityHeaders(httpInfo.headers);
  const securityTxt = {
    status: httpInfo.securityTxtFound ? "pass" : "warn",
    score: httpInfo.securityTxtFound ? 5 : 0,
    detail: httpInfo.securityTxtFound
      ? "/.well-known/security.txt present."
      : "No /.well-known/security.txt disclosure policy detected.",
  };

  const hasMtaSts = mtaStsTxt.some((r) => r.toLowerCase().startsWith("v=stsv1"));
  const hasBimi = bimiTxt.some((r) => r.toLowerCase().startsWith("v=bimi1"));
  const emailExtras = {
    status: hasMtaSts ? "pass" : "warn",
    score: (hasMtaSts ? 3 : 0) + (hasBimi ? 2 : 0),
    hasMtaSts,
    hasBimi,
    detail: `MTA-STS=${hasMtaSts ? "yes" : "no"}, BIMI=${hasBimi ? "yes" : "no"}.`,
  };

  let internetDbEntries = [];
  let internetDbSkipped = Boolean(opts.noInternetDb);
  if (!internetDbSkipped && publicIps.length > 0) {
    internetDbEntries = await queryInternetDb(publicIps);
  }
  const exposure = internetDbSkipped
    ? { status: "pass", score: 15, ports: [], riskyPorts: [], vulns: [], detail: "InternetDB lookup skipped (--no-internetdb)." }
    : evaluateInternetDb(internetDbEntries);

  const rawScore =
    spf.score + dmarc.score + caa.score + emailExtras.score + tlsInfo.score + headersEval.score + securityTxt.score + exposure.score;
  const totalScore = Math.max(0, Math.min(100, rawScore));
  const grade = scoreToGrade(totalScore);

  const findings = [
    { ruleId: "SURF-001", severity: CHECK_RULES["SURF-001"].severity, ...dmarc },
    { ruleId: "SURF-002", severity: CHECK_RULES["SURF-002"].severity, ...spf },
    { ruleId: "SURF-003", severity: CHECK_RULES["SURF-003"].severity, ...caa },
    { ruleId: "SURF-004", severity: CHECK_RULES["SURF-004"].severity, ...emailExtras },
    { ruleId: "SURF-005", severity: CHECK_RULES["SURF-005"].severity, ...tlsInfo },
    { ruleId: "SURF-006", severity: CHECK_RULES["SURF-006"].severity, ...headersEval },
    { ruleId: "SURF-007", severity: CHECK_RULES["SURF-007"].severity, ...securityTxt },
    { ruleId: "SURF-008", severity: CHECK_RULES["SURF-008"].severity, ...exposure },
  ];

  return {
    domain,
    scannedAt: new Date().toISOString(),
    publicIps,
    score: totalScore,
    grade,
    findings,
  };
}
