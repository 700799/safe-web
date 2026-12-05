# safe-web web — Next.js on Cloudflare Workers

The gate and viewer, as a **plain-JavaScript Next.js app** deployed to **Cloudflare Workers** (via
the OpenNext adapter). It requires **Clerk** sign-in and a **Cloudflare Turnstile** CAPTCHA on
every scan, enforces a domain **allowlist**, rate-limits per user, triggers the scan on **GitHub
Actions**, and serves **private** results from **R2**.

```
Browser ─Clerk login + Turnstile─▶ Next.js Worker ─repository_dispatch─▶ GitHub Actions ─▶ R2 (private)
   signs in, solves CAPTCHA         /api/scan verifies both,               runs the scan        ▲
                                    checks allowlist + rate limit                               │ /api/result/*
                                    triggers scan ◀──────────── serves private results ─────────┘ (signed-in only)
```

The headless-browser **scanner stays in GitHub Actions** (`.github/workflows/private-scan.yml`) —
a Worker can't run Chromium. This app never scans; it only authorises, hands off, and shows results.

## Why each gate

- **Clerk login** — identity, per-user rate limiting, ban switch; kills anonymous abuse.
- **Turnstile CAPTCHA** — a fresh, single-use token is verified server-side (`siteverify`) on
  **every** `/api/scan` call, so automation can't drive the scanner even with a session. Also enable
  Clerk's **Bot protection** (Turnstile) in the Clerk Dashboard to CAPTCHA sign-in/sign-up.
- **Allowlist** — login says *who*; the allowlist says *which domains*. No allow-all.
- **Private R2** — results are served only to the signed-in requester; nothing is public.

## Routes

| Route | Does |
|---|---|
| `POST /api/scan` `{ url, turnstileToken }` | login → CAPTCHA → URL valid → allowlist → rate limit → dispatch. `{ scanId }`. |
| `GET /api/scan/{scanId}` | status: queued / done / error. |
| `GET /api/result/{host}` | full private report. |
| `GET /api/result/{host}/screenshot` | page screenshot. |
| `GET /api/list` | your recent scans. |

## Setup

**1. Clerk** — create an app at <https://clerk.com>; note the publishable key (`pk_…`) and secret
key (`sk_…`). Turn on **Bot protection** for CAPTCHA at sign-in.

**2. Turnstile** — create a widget at Cloudflare → Turnstile; note the site key and secret.

**3. Cloudflare resources**
```bash
cd web
npm install
npx wrangler kv namespace create RL        # paste id into wrangler.jsonc
npx wrangler r2 bucket create safe-web-results
```
Fill `wrangler.jsonc` `vars`: `GITHUB_REPO`, `ALLOWLIST` (comma/space-separated domains),
`RATE_LIMIT`, `RATE_WINDOW`.

**4. Secrets**
```bash
npx wrangler secret put CLERK_SECRET_KEY
npx wrangler secret put TURNSTILE_SECRET_KEY
npx wrangler secret put GITHUB_TOKEN        # fine-grained PAT for GITHUB_REPO, Contents: read & write
```
Build-time public vars go in `web/.env` (see `.env.example`):
`NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY`, `NEXT_PUBLIC_TURNSTILE_SITE_KEY`.

**5. R2 credentials for GitHub Actions** — add to the `GITHUB_REPO` repo so `private-scan.yml`
can upload results: secrets `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`; vars `R2_ACCOUNT_ID`,
`R2_BUCKET`.

**6. Deploy**
```bash
npm run deploy      # opennextjs-cloudflare build && deploy
```

## Local development

```bash
cp .dev.vars.example .dev.vars   # fill secrets
cp .env.example .env             # fill NEXT_PUBLIC_* keys
npm run dev                      # next dev (bindings via getCloudflareContext)
npm test                         # unit tests: allowlist, Turnstile verify, the gate order
```

`npm test` injects fakes for Turnstile and the rate limiter, so the authorisation order
(login → CAPTCHA → URL → allowlist → rate limit) is verified without live services.

## Notes

- Rate limiting uses KV (best-effort; eventually consistent). Move to a Durable Object for a hard cap.
- Private/loopback/internal targets are refused before the allowlist is consulted.
- `active` probing is always sent as off; only a maintainer running the scanner directly enables it.
