# safe-web Worker — login-gated, private scans

A Cloudflare Worker that puts the scanner behind **Clerk sign-in** and an **allowlist**, so only
signed-in users can scan, only approved domains can be targeted, and results stay **private**.

```
Browser ──Clerk JWT──▶ Worker ──repository_dispatch──▶ GitHub Actions ──▶ R2 (private)
   signs in            verify login                      runs the scan        ▲
   via Clerk           check allowlist                                        │ Worker reads
                       rate-limit per user ◀─────────────── serves results ───┘ & serves to the
                       trigger scan                                             signed-in user
```

The Worker serves the web app **and** the API from one origin, so the Clerk token never leaves
the origin and no GitHub/R2 secret reaches the browser.

## Why each gate

- **Clerk login** — identity, per-user rate limiting, and a ban switch; kills anonymous abuse.
- **Allowlist** — login says *who*; the allowlist says *which domains they may scan*. Without it, a
  signed-in stranger could still point your scanner at third parties. There is no allow-all.
- **Private R2** — results are served only to the signed-in requester; nothing is published publicly.

## One-time setup

**1. Clerk** — create an application at <https://clerk.com>. Note the **Publishable key** (`pk_…`)
and the **Issuer** URL (Clerk Dashboard → *API keys*, e.g. `https://your-app.clerk.accounts.dev`).

**2. Cloudflare resources**
```bash
cd worker
npm install
npx wrangler kv namespace create RL        # copy the id into wrangler.toml
npx wrangler r2 bucket create safe-web-results
```
Put the KV id into `wrangler.toml` and set the `[vars]`:
`CLERK_ISSUER`, `CLERK_PUBLISHABLE_KEY`, `GITHUB_REPO` (e.g. `700799/safe-web`), and
`ALLOWLIST` (comma/space separated registrable domains, e.g. `deluxedriving.com example.com`).

**3. Worker secret** — a GitHub fine-grained PAT for `GITHUB_REPO` with **Contents: read & write**
(enough to raise a `repository_dispatch`); nothing else:
```bash
npx wrangler secret put GITHUB_TOKEN
```

**4. R2 credentials for GitHub Actions** — create an R2 API token (Cloudflare → R2 → *Manage API
tokens*) and add these as **repository secrets/vars** on `GITHUB_REPO`:
- secrets: `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`
- variables: `R2_ACCOUNT_ID`, `R2_BUCKET` (`safe-web-results`)

The `.github/workflows/private-scan.yml` workflow uses these to upload results to R2. (The old
public Pages workflow has been removed, so nothing is published publicly any more. If GitHub Pages
was ever enabled for this repo, disable it in **Settings → Pages**.)

**5. Deploy**
```bash
npx wrangler deploy
```
Open the Worker URL, sign in, and scan an allowlisted domain.

## API (all require a valid Clerk session)

| Method & path | Does |
|---|---|
| `POST /api/scan` `{ "url": "example.com" }` | Verify login → allowlist → rate-limit → trigger scan. Returns `{ scanId }`. |
| `GET /api/scan/{scanId}` | Scan status: `queued` / `done` / `error`. |
| `GET /api/result/{host}` | The full private report. |
| `GET /api/result/{host}/screenshot.jpg` | The page screenshot. |
| `GET /api/list` | Your recent scans. |
| `GET /config.json` | Public front-end config (publishable key, allowlist). No secrets. |

## Local development

```bash
npm test                 # unit tests: allowlist, Clerk verification, the gate end-to-end
npx wrangler dev         # run the Worker locally (set vars/secrets via .dev.vars)
```

`npm test` stands up a local JWKS and signs tokens with it, so the Clerk verification path is
exercised without a real Clerk account.

## Notes & hardening

- Rate limiting uses KV (eventually consistent — best-effort). For a hard guarantee, move the
  counter to a Durable Object.
- `active` probing is always sent as `false` from the Worker; only a repo maintainer running the
  scanner directly can enable active file probes.
- Private/loopback/internal targets are rejected before the allowlist is even consulted.
