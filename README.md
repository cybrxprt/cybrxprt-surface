# cybrxprt-surface by cybrxprt

**Passive attack-surface CLI, GitHub Action, and Chrome MV3 Extension** for inspecting DMARC, SPF, CAA, MTA-STS, BIMI, TLS hygiene, HTTP security headers, `security.txt`, and Shodan InternetDB exposure without intrusive scanning.

Web version: [External Exposure & Port Checker](https://www.cybrxprt.com/tools/exposure-check) · [Email & Domain Security Checker](https://www.cybrxprt.com/tools/email-security-check) · [Open Source Hub](https://www.cybrxprt.com/open-source).

---

## CLI Quickstart

```bash
npx -y github:cybrxprt/cybrxprt-surface example.com
npx -y github:cybrxprt/cybrxprt-surface example.com --format sarif --out surface.sarif --fail-grade D
```

Or run locally:

```bash
git clone https://github.com/cybrxprt/cybrxprt-surface.git
cd cybrxprt-surface
node bin/cybrxprt-surface.mjs cybrxprt.com
```

---

## Chrome MV3 Browser Extension (`extension/`)

Load unpacked in Chrome, Brave, or Edge:

1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select the `extension/` folder from this repository.
3. Click the `cybrxprt Surface Check` icon on any website to see a live passive A-F security grade covering DMARC, SPF, CAA, HSTS/CSP headers, and Shodan InternetDB ports/CVEs.

---

## GitHub Action (Weekly Exposure Drift Monitor)

```yaml
name: Passive Attack Surface Check
on:
  schedule:
    - cron: "0 8 * * 1"
  workflow_dispatch:

jobs:
  surface-check:
    runs-on: ubuntu-latest
    steps:
      - uses: cybrxprt/cybrxprt-surface@v1.0.0
        with:
          domain: "example.com"
          fail-grade: "D"
```

---

## License

MIT License. See [LICENSE](./LICENSE).
