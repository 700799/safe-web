# safe-web

Website security inspector. Type in a URL, send one from another site, or let it spider — it
reports how safe the site is in nine plain-language categories with a barometer score,
recommendations, a speed test and a public JSON API.

It is built to live entirely on GitHub:

- **GitHub Pages** hosts the web app (`site/`) and the JSON API (`api/…`).
- **GitHub Actions** is the worker: a runner performs each scan with a headless browser and publishes the result.
- **GitHub Models** (optional) supplies a small model that triages findings.

## What it checks

| Tile | What is inspected |
|---|---|
| Transport & TLS | HTTPS redirect, certificate validity/expiry/key, TLS versions (incl. legacy 1.0/1.1), HSTS |
| DNS & Domain | A/AAAA/NS/MX/CAA, SPF, DMARC, DNSSEC, domain age and expiry (RDAP), dangling CNAMEs, punycode |
| Headers & Cookies | CSP, clickjacking, nosniff, referrer/permissions policy, CORS reflection, version leaks, cookie flags |
| Software Inventory | SBOM from headers, markup, script URLs/banners and runtime globals; outdated and end-of-life software |
| Known CVEs | Built-in landmark rules (PHP-CGI, Apache 2.4.49, Heartbleed, Drupalgeddon, React2Shell, jQuery…), OSV.dev, NVD, known-exploited flag |
| Call-outs | Every host the page contacts, classified; compromised CDNs, URLhaus malware hosts, data sent to unknown parties, missing SRI |
| Ads & Trackers | Ad networks, high-risk (pop-under/push) networks, pop-unders, forced redirects, permission bait, session replay, fingerprinting |
| Runtime & Processes | Activity timeline over the watch window, late call-outs, **browser process tree spawned by the site**, downloads, miners, obfuscated code, hidden iframes, drift since the previous scan |
| Exposure & Exploits | Debug/error pages, secrets in page source, insecure login forms, mixed content; **application & API harvesting** (JS bundles, source maps, `/env.js` runtime config, OpenAPI/Swagger specs → internal routes); **identity config** (unsigned `alg:none` JWTs, tokens in JS-readable storage, OAuth implicit flow / missing PKCE, which IdP — Okta/Entra/Cognito — and open self-registration); optional active probes for `/.git`, `/.env`, backups, phpinfo, actuator, admin panels… |

Every check contributes to a shared **blackboard**: an **asset graph** (discovered hosts, components, endpoints, identity providers) and an **exploration graph** (every path tested and its outcome). Both are published as `graph.json` and shown in the app under *Asset & exploration map*.

The **speed test** (TTFB, FCP, LCP, TBT, CLS, weight, requests, with fixes) is shown beside the barometer and does not affect the safety score.

Before active fuzzing, agents send a couple of deliberately non-existent requests (e.g.
`/zzz-nonexistent-xyz123`) to **calibrate the target's 404 behaviour**, so a server that answers
`200` for everything (a soft 404) doesn't turn every probe into a false positive.

### Reduce noise & false positives

The toggle hides informational items, low-confidence matches (for example CVEs matched only on a
version banner, which distributions often back-port fixes for) and anything the triage model
dismissed — then recalculates the barometer from what is left.

### Scope of the identity checks

These are **passive and report-only**. The scanner inspects tokens the site already issued, the
OAuth parameters in links and redirects, which IdP is in use, and whether a public sign-up page
exists. It never forges tokens, submits credentials, sprays passwords, attempts sign-up, or probes
an auth endpoint — it flags misconfigurations for you to fix, it does not attack them.

### Debugging a scan with mitmproxy

`node bin/debug-proxy.js` starts mitmproxy (install it separately) and records every flow. Point a
scan at it to intercept and inspect the raw HTTP the headless browser sends and receives:

```
node bin/debug-proxy.js                                   # one shell
SAFEWEB_BROWSER_PROXY=http://127.0.0.1:8080 \
  node bin/scan.js example.com --active                   # another
```

### Triage model ("distilled model")

After the rule-based checks, a small language model reviews the findings, marks likely false
positives and writes a two-sentence verdict. It uses any OpenAI-compatible endpoint:

| Setting | Default | Notes |
|---|---|---|
| `SAFEWEB_AI_URL` | GitHub Models when `GITHUB_TOKEN` is present | e.g. `http://localhost:11434/v1/chat/completions` for a local distilled model in Ollama |
| `SAFEWEB_AI_MODEL` | `openai/gpt-4o-mini` | set as a repository **variable** to pick another small model |
| `SAFEWEB_AI_KEY` | `GITHUB_TOKEN` | repository **secret** for other providers |
| `SAFEWEB_AI` | on | set to `off` to disable |

Guardrails: scanned content is untrusted, so the model can only annotate. It cannot delete
findings, cannot dismiss critical/high findings that have direct evidence, and the un-reduced
score never depends on it. If the model is unreachable the scan completes without it.

## Set up on GitHub

1. Merge this branch into `main` (issue, schedule and manual triggers only run from the default branch).
2. **Settings → Pages → Source: GitHub Actions.**
3. **Actions → Scan and publish → Run workflow**, enter a URL. The app appears at `https://<owner>.github.io/<repo>/`.

Optional: add sites to `targets.txt` for a weekly rescan (this builds the history used for drift
detection); add an `NVD_API_KEY` secret for faster CVE lookups; set the variable
`SAFEWEB_PUBLIC_SUBMIT=true` to let anyone request scans by issue (collaborators only by default).

## Requesting scans

- **Web app** – enter a URL. If a report exists it is shown; otherwise *Request a scan* opens a prefilled issue titled `scan: <url>`, and the page loads the report when the worker publishes it.
- **From another site** – link to `https://<owner>.github.io/<repo>/?url=example.com`, or use the bookmarklet in the app's *API* panel.
- **API** – `POST /repos/<owner>/<repo>/dispatches` with `{"event_type":"scan","client_payload":{"url":"example.com","spider":5,"observe":30}}`.
- **Active probes** only run from *Run workflow* or `repository_dispatch` (both need write access) — use them only on sites you are authorised to test. They are read-only GET requests validated by content signature; no exploit payloads are ever sent.

## Query API (static JSON, CORS-enabled)

```
api/index.json                     every scanned site: score, counts, verdict
api/sites/<host>/summary.json      score, barometer band, severity counts, speed
api/sites/<host>/latest.json       full report (findings, call-outs, process trace, CVEs, speed)
api/sites/<host>/sbom.json         CycloneDX 1.5 SBOM + vulnerabilities
api/sites/<host>/graph.json        asset graph (infrastructure) + exploration graph (tested paths)
api/sites/<host>/history.json      score and third-party hosts across scans
api/sites/<host>/badge.svg         embeddable badge
```

## Run locally

```
npm install && npx playwright install chromium
node bin/scan.js example.com --spider 5 --observe 30 --out site/api
node bin/serve.js            # http://127.0.0.1:4173/?url=example.com
npm test                     # scans the deliberately insecure site in test/fixture.js
```

## Limits worth knowing

- **Process tracing** covers the browser process tree the page spawns in the scanner's sandbox. Processes on the *server* cannot be observed remotely by any tool.
- Log4Shell/Spring4Shell-style flaws, SQL injection and access-control bugs need authorised exploit testing; the scanner flags the relevant stack and says what to verify instead of guessing.
- Version-based CVE matches are leads, not proof. They are labelled low confidence unless the flaw is known-exploited or the version was read from the running page.
- Private, loopback and link-local addresses are refused, and pages are blocked from reaching them during a scan.
- Results are public on Pages. Do not scan sites whose findings should stay private.
