#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanDomain } from "../src/scanner.mjs";
import { gradeMeetsFailure, toSarif } from "../src/validators.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "../package.json"), "utf8"));

function printHelp() {
  console.log(`cybrxprt-surface v${pkg.version}
Zero-dependency passive attack surface & DNS/TLS/header/InternetDB auditor.

Usage:
  cybrxprt-surface <domain> [options]

Options:
  --format <table|json|sarif>   Output format (default: table)
  --fail-grade <A|B|C|D|F|none> Exit 1 if grade is at or worse than threshold (default: F)
  --no-internetdb               Skip Shodan InternetDB passive IP query
  --out <file>                  Write report to file
  -h, --help                    Show help
  -v, --version                 Show version
`);
}

const args = process.argv.slice(2);
if (args.length === 0 || args.includes("-h") || args.includes("--help")) {
  printHelp();
  process.exit(0);
}
if (args.includes("-v") || args.includes("--version")) {
  console.log(pkg.version);
  process.exit(0);
}

let domain = "";
let format = "table";
let failGrade = "F";
let noInternetDb = false;
let outFile = null;

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === "--format" && args[i + 1]) format = args[++i];
  else if (a === "--fail-grade" && args[i + 1]) failGrade = args[++i];
  else if (a === "--no-internetdb") noInternetDb = true;
  else if (a === "--out" && args[i + 1]) outFile = args[++i];
  else if (!a.startsWith("-") && !domain) domain = a;
}

if (!domain) {
  console.error("Error: target domain is required.");
  process.exit(2);
}

let result;
try {
  result = await scanDomain(domain, { noInternetDb });
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(2);
}

let output;
if (format === "json") output = JSON.stringify(result, null, 2);
else if (format === "sarif") output = JSON.stringify(toSarif(result, pkg.version), null, 2);
else {
  const lines = [
    `cybrxprt-surface v${pkg.version}`,
    `Domain: ${result.domain} | Grade: ${result.grade} (${result.score}/100) | Public IPs: ${result.publicIps.join(", ") || "none resolved"}`,
    ``,
  ];
  for (const f of result.findings) {
    lines.push(`[${f.status.toUpperCase()}] ${f.ruleId}: ${f.detail}`);
  }
  output = lines.join("\n");
}

if (outFile) fs.writeFileSync(outFile, output + "\n", "utf8");
else console.log(output);

process.exit(gradeMeetsFailure(result.grade, failGrade) ? 1 : 0);
