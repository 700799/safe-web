# safe-web

Website security inspector. Sign in, enter an approved URL (or let it spider) — it reports how
safe the site is in nine plain-language categories with a barometer score, recommendations, a
speed test and a JSON API.

**Deployment (private, login-gated):**

- **Cloudflare Worker** (`worker/`) is the gate: it requires **Clerk** sign-in, enforces an
  **allowlist** of scannable domains, rate-limits per user, triggers the scan, and serves
  **private** results. It also serves the web app (`site/`) from the same origin. See
  [`worker/README.md`](worker/README.md) to set it up.
- **GitHub Actions** (`.github/workflows/private-scan.yml`) is the scan worker: triggered only by
  the Worker, it runs the headless-browser scan and uploads results to a private **R2** bucket —
  never to a public page.
- **GitHub Models** (optional) supplies a small model that triages findings.

> Results are private by design. The earlier public GitHub Pages publisher has been removed; if
> Pages was ever enabled for this repo, disable it in **Settings → Pages**.

The scanner core (`lib/`, `bin/`) is unchanged and still runs locally (`node bin/scan.js …`) and in
CI — only the hosting, auth and trigger layer is new.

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

## Set up (private, login-gated)

Full steps are in **[`worker/README.md`](worker/README.md)**. In short:

1. Create a **Clerk** app; note its publishable key and issuer.
2. Create a Cloudflare **KV** namespace and **R2** bucket; fill `worker/wrangler.toml` (`CLERK_ISSUER`, `CLERK_PUBLISHABLE_KEY`, `GITHUB_REPO`, `ALLOWLIST`).
3. `wrangler secret put GITHUB_TOKEN` (fine-grained PAT, Contents: read & write).
4. Add R2 credentials as GitHub repo secrets/vars (for `private-scan.yml` to upload results).
5. `wrangler deploy`. Sign in and scan an allowlisted domain.

**Authorization model:** sign-in (Clerk) proves *who*; the allowlist proves *which domains* may be
scanned. Both must pass, and there is no allow-all. Each user is rate-limited (KV).

## Requesting scans

- **Web app** – sign in, enter an approved URL. The gate verifies you, checks the allowlist and
  rate limit, triggers the scan, and shows the private result when it is ready.
- **API** – `POST /api/scan` `{ "url": "example.com" }` with a valid Clerk session. See the table in
  [`worker/README.md`](worker/README.md).
- **Active probes** are always sent as off from the gate; only a maintainer running the scanner
  directly can enable them, for sites they are authorised to test. They are read-only GETs validated
  by content signature; no exploit payloads are ever sent.

## Private results (served by the Worker, signed-in only)

```
GET /api/result/{host}                 full report (findings, call-outs, process trace, CVEs, speed, graph)
GET /api/result/{host}/screenshot.jpg  page screenshot
GET /api/scan/{scanId}                 scan status (queued / done / error)
GET /api/list                          your recent scans
```

Results are stored in your private R2 bucket under `results/sites/<host>/…` and `results/scans/<id>.json`.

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
