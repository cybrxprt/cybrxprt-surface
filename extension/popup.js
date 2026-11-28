async function dohTxt(name) {
  const url = `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=TXT`;
  const res = await fetch(url);
  if (!res.ok) return [];
  const data = await res.json();
  return (data.Answer || []).map((a) => String(a.data || "").replace(/^"|"$/g, ""));
}

async function dohType(name, type) {
  const url = `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`;
  const res = await fetch(url);
  if (!res.ok) return [];
  const data = await res.json();
  return (data.Answer || []).map((a) => String(a.data || ""));
}

function renderCheck(listEl, name, status, detail) {
  const li = document.createElement("li");
  li.className = "check-item";
  const head = document.createElement("div");
  head.className = "check-head";
  const title = document.createElement("span");
  title.textContent = name;
  const pill = document.createElement("span");
  pill.className = `pill ${status}`;
  pill.textContent = status.toUpperCase();
  head.append(title, pill);

  const desc = document.createElement("p");
  desc.className = "check-detail";
  desc.textContent = detail;
  li.append(head, desc);
  listEl.appendChild(li);
}

async function inspectActiveTab() {
  const domainEl = document.getElementById("domain-label");
  const scoreEl = document.getElementById("score-label");
  const badgeEl = document.getElementById("grade-badge");
  const listEl = document.getElementById("checks-list");
  const linkEl = document.getElementById("deep-link");

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.url || (!tab.url.startsWith("https://") && !tab.url.startsWith("http://"))) {
    domainEl.textContent = "Unsupported page";
    scoreEl.textContent = "Open an https:// site to run a passive security grade.";
    badgeEl.textContent = "-";
    return;
  }

  const parsed = new URL(tab.url);
  const host = parsed.hostname.toLowerCase();
  const rootDomain = host.replace(/^www\./, "");
  domainEl.textContent = rootDomain;
  linkEl.href = `https://www.cybrxprt.com/tools/exposure-check?domain=${encodeURIComponent(rootDomain)}`;

  let score = 0;

  try {
    const [rootTxt, dmarcTxt, caaAns, aAns] = await Promise.all([
      dohTxt(rootDomain),
      dohTxt(`_dmarc.${rootDomain}`),
      dohType(rootDomain, "CAA"),
      dohType(host, "A"),
    ]);

    const dmarcRec = dmarcTxt.find((t) => t.toLowerCase().startsWith("v=dmarc1"));
    if (dmarcRec && /\bp=reject\b/i.test(dmarcRec)) {
      score += 25;
      renderCheck(listEl, "DMARC Policy", "pass", "p=reject enforced against domain spoofing.");
    } else if (dmarcRec) {
      score += 12;
      renderCheck(listEl, "DMARC Policy", "warn", `Published without reject enforcement (${dmarcRec.slice(0, 48)}).`);
    } else {
      renderCheck(listEl, "DMARC Policy", "fail", "No _dmarc TXT record published.");
    }

    const spfRec = rootTxt.find((t) => t.toLowerCase().startsWith("v=spf1"));
    if (spfRec && /-all\b/i.test(spfRec)) {
      score += 20;
      renderCheck(listEl, "SPF Record", "pass", "Hard-fail (-all) SPF record configured.");
    } else if (spfRec) {
      score += 12;
      renderCheck(listEl, "SPF Record", "warn", "SPF present without -all strict enforcement.");
    } else {
      renderCheck(listEl, "SPF Record", "fail", "No v=spf1 record found.");
    }

    if (caaAns.length > 0) {
      score += 15;
      renderCheck(listEl, "DNS CAA", "pass", `${caaAns.length} CAA policy record(s) found.`);
    } else {
      score += 5;
      renderCheck(listEl, "DNS CAA", "warn", "No CAA restriction record set.");
    }

    if (parsed.protocol === "https:") {
      try {
        const res = await fetch(`https://${host}/`, { method: "HEAD" });
        const hasHsts = res.headers.has("strict-transport-security");
        const hasCsp = res.headers.has("content-security-policy");
        const hasXcto = res.headers.has("x-content-type-options");
        const count = [hasHsts, hasCsp, hasXcto].filter(Boolean).length;
        score += Math.round((count / 3) * 20);
        renderCheck(
          listEl,
          "HTTP Headers",
          count === 3 ? "pass" : count >= 1 ? "warn" : "fail",
          `${count}/3 core headers active (HSTS: ${hasHsts ? "yes" : "no"}, CSP: ${hasCsp ? "yes" : "no"}, nosniff: ${hasXcto ? "yes" : "no"}).`
        );
      } catch {
        renderCheck(listEl, "HTTP Headers", "warn", "Header check blocked by site CORS/TLS policy.");
      }
    } else {
      renderCheck(listEl, "HTTPS Transport", "fail", "Site loaded over plaintext http://.");
    }

    const ip = aAns.find((v) => /^\d+\.\d+\.\d+\.\d+$/.test(v));
    if (ip) {
      try {
        const idb = await fetch(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`);
        if (idb.ok) {
          const info = await idb.json();
          const vulns = info.vulns || [];
          const ports = info.ports || [];
          if (vulns.length === 0) {
            score += 20;
            renderCheck(listEl, "Shodan InternetDB", "pass", `${ip}: ports [${ports.join(", ") || "none"}], 0 indexed CVEs.`);
          } else {
            renderCheck(listEl, "Shodan InternetDB", "fail", `${ip}: ${vulns.length} CVE(s) and ports [${ports.join(", ")}] indexed.`);
          }
        } else {
          score += 15;
          renderCheck(listEl, "Shodan InternetDB", "pass", `${ip}: no exposed services indexed.`);
        }
      } catch {
        renderCheck(listEl, "Shodan InternetDB", "warn", "Unable to reach InternetDB right now.");
      }
    }
  } catch (err) {
    renderCheck(listEl, "Scanner", "fail", err.message);
  }

  const grade = score >= 90 ? "A" : score >= 80 ? "B" : score >= 65 ? "C" : score >= 50 ? "D" : "F";
  badgeEl.textContent = grade;
  scoreEl.textContent = `Passive grade ${grade} (${score}/100) for ${rootDomain}`;
}

document.addEventListener("DOMContentLoaded", () => {
  inspectActiveTab();
});
