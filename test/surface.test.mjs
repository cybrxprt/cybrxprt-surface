import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  evaluateCaa,
  evaluateDmarc,
  evaluateInternetDb,
  evaluateSecurityHeaders,
  evaluateSpf,
  gradeMeetsFailure,
  isPrivateOrReservedIp,
  normalizeDomain,
  scoreToGrade,
  toSarif,
} from "../src/validators.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");

test("normalizes URLs and domains while rejecting invalid hosts", () => {
  assert.equal(normalizeDomain("https://WWW.CYBRXPRT.COM/audit"), "www.cybrxprt.com");
  assert.throws(() => normalizeDomain("localhost"));
});

test("blocks private and loopback IPv4/IPv6 SSRF ranges", () => {
  assert.equal(isPrivateOrReservedIp("127.0.0.1"), true);
  assert.equal(isPrivateOrReservedIp("10.0.0.1"), true);
  assert.equal(isPrivateOrReservedIp("192.168.1.5"), true);
  assert.equal(isPrivateOrReservedIp("169.254.169.254"), true);
  assert.equal(isPrivateOrReservedIp("1.1.1.1"), false);
});

test("evaluates SPF, DMARC, CAA, headers, and InternetDB accurately", () => {
  assert.equal(evaluateSpf(["v=spf1 include:_spf.google.com -all"]).status, "pass");
  assert.equal(evaluateSpf(["v=spf1 +all"]).status, "fail");
  assert.equal(evaluateDmarc(["v=DMARC1; p=reject; rua=mailto:d@e.com"]).status, "pass");
  assert.equal(evaluateDmarc([]).status, "fail");
  assert.equal(evaluateCaa([{ issue: "letsencrypt.org" }]).status, "pass");

  const hdr = evaluateSecurityHeaders({
    "Strict-Transport-Security": "max-age=63072000",
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=()",
  });
  assert.equal(hdr.status, "pass");
  assert.equal(hdr.score, 20);

  const idbBad = evaluateInternetDb([{ ports: [22, 3389, 443], vulns: ["CVE-2024-0001"] }]);
  assert.equal(idbBad.status, "fail");
  assert.deepEqual(idbBad.riskyPorts, [22, 3389]);
});

test("grading thresholds and SARIF builder behave as expected", () => {
  assert.equal(scoreToGrade(92), "A");
  assert.equal(scoreToGrade(70), "C");
  assert.equal(gradeMeetsFailure("D", "D"), true);
  assert.equal(gradeMeetsFailure("B", "D"), false);

  const sarif = toSarif(
    {
      domain: "example.com",
      findings: [{ ruleId: "SURF-001", status: "fail", severity: "high", detail: "Missing DMARC" }],
    },
    "1.0.0"
  );
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results.length, 1);
});

test("Chrome MV3 extension manifest and icon files are valid", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "extension/manifest.json"), "utf8"));
  assert.equal(manifest.manifest_version, 3);
  for (const relIcon of Object.values(manifest.icons)) {
    assert.ok(fs.existsSync(path.join(ROOT, "extension", relIcon)), `Missing icon: ${relIcon}`);
  }
  assert.ok(fs.existsSync(path.join(ROOT, "extension/popup.html")));
  assert.ok(fs.existsSync(path.join(ROOT, "extension/popup.js")));
});
