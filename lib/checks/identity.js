'use strict';
// Identity & authentication configuration — PASSIVE and report-only.
// It reads only what the site reveals to an ordinary visitor: tokens the site itself issued,
// the OAuth/OIDC parameters in links and redirects, which identity provider is in use, and
// whether a public sign-up page exists. It never forges tokens, never submits credentials,
// never attempts sign-up, and never probes an authentication endpoint.
const { finding, clip } = require('../util');

const JWT_RE = /\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{0,}/g;

function b64urlJson(seg) {
  try {
    const s = seg.replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(Buffer.from(s + '==='.slice((s.length + 3) % 4), 'base64').toString('utf8'));
  } catch { return null; }
}

function decodeJwt(tok) {
  const [h, p] = tok.split('.');
  const header = b64urlJson(h);
  if (!header || typeof header.alg === 'undefined') return null;
  return { header, payload: b64urlJson(p) || {} };
}

const IDP = [
  { re: /(^|\.)okta(preview)?\.com$|\.oktacdn\.com$/i, name: 'Okta' },
  { re: /login\.microsoftonline\.com$|sts\.windows\.net$|\.b2clogin\.com$/i, name: 'Microsoft Entra ID' },
  { re: /accounts\.google\.com$|oauth2\.googleapis\.com$/i, name: 'Google' },
  { re: /\.auth0\.com$/i, name: 'Auth0' },
  { re: /cognito-idp\.[a-z0-9-]+\.amazonaws\.com$|cognito-identity\.[a-z0-9-]+\.amazonaws\.com$|\.auth\.[a-z0-9-]+\.amazoncognito\.com$/i, name: 'Amazon Cognito' },
  { re: /\.onelogin\.com$/i, name: 'OneLogin' },
  { re: /\.pingidentity\.com$|\.pingone\.com$/i, name: 'Ping Identity' },
];
const REGISTER_PATH = /\/(register|signup|sign-up|sign_up|create-account|createaccount|join|users\/new|account\/create)(\/|$|\?)/i;

function checkIdentity(ctx) {
  const findings = [];
  const data = { tokens: [], idps: [], oauth: [], registration: [], cognito: null };
  const b = ctx.browser;
  const pages = (b && b.pages) || [];
  const scripts = (b && b.scripts) || [];

  // --- tokens the site issued (cookies, inline bootstrap data, delivered scripts)
  const seen = new Set();
  const addToken = (raw, where, httpOnly) => {
    const d = decodeJwt(raw);
    if (!d) return;
    const key = raw.slice(0, 32);
    if (seen.has(key)) return;
    seen.add(key);
    const masked = raw.slice(0, 12) + '…' + raw.slice(-6);
    const rec = { alg: d.header.alg, where, httpOnly: httpOnly === true, iss: d.payload.iss || null, exp: d.payload.exp || null, masked };
    data.tokens.push(rec);
    if (String(d.header.alg).toLowerCase() === 'none') {
      findings.push(finding('exposure', 'high', 'A JSON Web Token uses "alg": "none" (unsigned)', {
        detail: 'A token the site issued carries no signature algorithm. If the application accepts such tokens, anyone can mint one and impersonate any user. Confirm the verifier rejects alg:none and unsigned tokens.',
        evidence: `${masked} in ${where}`, confidence: 'medium',
        fix: 'Reject tokens whose alg is "none" or missing; pin the expected signing algorithm server-side.', refs: ['CWE-347'],
      }));
    }
    if (where.startsWith('cookie') && !rec.httpOnly) {
      findings.push(finding('headers', 'medium', 'Session token stored in a JavaScript-readable cookie', {
        detail: 'A JWT sits in a cookie without HttpOnly, so any cross-site-scripting flaw can read and exfiltrate the session.',
        evidence: `${masked} in ${where}`, fix: 'Set HttpOnly on cookies that carry tokens, or keep tokens out of cookies entirely.',
      }));
    } else if (where === 'page/script') {
      findings.push(finding('headers', 'low', 'Authentication token embedded in delivered code', {
        detail: 'A JWT appears in the HTML or JavaScript sent to the browser (typically web storage). Tokens in web storage are reachable by any script, so XSS can steal them.',
        evidence: `${masked} in ${where}`, confidence: 'medium', noisy: true,
        fix: 'Prefer short-lived tokens in HttpOnly cookies over tokens in localStorage/sessionStorage.',
      }));
    }
    if (rec.exp) {
      const days = (rec.exp * 1000 - Date.now()) / 864e5;
      if (days > 180) findings.push(finding('exposure', 'low', 'Issued token is very long-lived', { evidence: `expires in ${Math.round(days)} days · ${masked}`, confidence: 'medium', noisy: true, fix: 'Shorten access-token lifetimes and use refresh tokens.' }));
    }
  };
  for (const c of (ctx.main.setCookie || [])) { const [nv] = c.split(';'); const v = nv.slice(nv.indexOf('=') + 1); (v.match(JWT_RE) || []).forEach((t) => addToken(t, `cookie "${clip(nv.split('=')[0], 40)}"`, /httponly/i.test(c))); }
  for (const c of (b && b.cookies) || []) { if (ctx.isFirstParty(c.domain.replace(/^\./, ''))) (String(c.value).match(JWT_RE) || []).forEach((t) => addToken(t, `cookie "${clip(c.name, 40)}"`, c.httpOnly)); }
  for (const p of pages) (String(p.html || '').match(JWT_RE) || []).slice(0, 10).forEach((t) => addToken(t, 'page/script'));
  for (const s of scripts) { let h; try { h = new URL(s.url).hostname; } catch { continue; } if (ctx.isFirstParty(h)) (s.text.match(JWT_RE) || []).slice(0, 10).forEach((t) => addToken(t, 'page/script')); }

  // --- OAuth / OIDC flows observed in links, redirects and requests
  const authUrls = new Map();
  const consider = (u) => {
    let url; try { url = new URL(u, ctx.target.href); } catch { return; }
    if (!/authorize|\/oauth2?\/|\/connect\/|\/login\/oauth|\/saml|\/oauth\b|signin-oidc|\/as\/authorization/i.test(url.pathname + url.search)) return;
    if (!authUrls.has(url.host + url.pathname)) authUrls.set(url.host + url.pathname, url);
  };
  for (const r of (b && b.requests) || []) consider(r.url);
  for (const r of ctx.main.redirects || []) { consider(r.url); consider(r.location); }
  for (const p of pages) { (p.redirectChain || []).forEach(consider); for (const l of (p.dom && p.dom.links) || []) consider(l); }
  for (const u of authUrls.values()) {
    const rt = (u.searchParams.get('response_type') || '').toLowerCase();
    const rec = { host: u.host, responseType: rt || null, pkce: u.searchParams.has('code_challenge'), clientId: u.searchParams.get('client_id') };
    data.oauth.push(rec);
    if (/\btoken\b/.test(rt)) {
      findings.push(finding('exposure', 'medium', 'OAuth implicit flow in use (response_type=token)', {
        detail: 'The access token is returned in the URL fragment. The implicit flow is deprecated because tokens leak through history, logs and referrers.',
        evidence: clip(u.host + u.pathname + '?response_type=' + rt, 120), confidence: 'medium',
        fix: 'Use the authorization-code flow with PKCE instead of the implicit flow.',
      }));
    } else if (rt === 'code' && !rec.pkce) {
      findings.push(finding('exposure', 'low', 'Authorization-code flow without PKCE observed', {
        detail: 'No code_challenge was seen on the authorize request. Public clients (SPAs, mobile) should use PKCE so an intercepted code cannot be exchanged.',
        evidence: clip(u.host + u.pathname, 120), confidence: 'low', noisy: true,
        fix: 'Enable PKCE (code_challenge/code_verifier) for public OAuth clients.',
      }));
    }
  }

  // --- which identity provider, and Cognito specifics
  const idpHosts = new Set();
  for (const r of (b && b.requests) || []) { try { idpHosts.add(new URL(r.url).hostname); } catch { /* skip */ } }
  for (const u of authUrls.values()) idpHosts.add(u.host);
  const found = new Set();
  for (const host of idpHosts) for (const d of IDP) if (d.re.test(host) && !found.has(d.name)) { found.add(d.name); data.idps.push(d.name); }
  if (data.idps.length) findings.push(finding('exposure', 'info', `Identity provider: ${data.idps.join(', ')}`, { detail: 'Single sign-on is handled by the provider(s) above.' }));

  const cognitoHost = [...idpHosts].find((h) => /cognito-idp|amazoncognito\.com/i.test(h));
  if (cognitoHost) {
    let pool = null, client = null;
    const blob = pages.map((p) => p.html || '').join(' ') + scripts.map((s) => s.text.slice(0, 20000)).join(' ');
    const pm = blob.match(/\b([a-z]{2}-[a-z]+-\d_[A-Za-z0-9]{6,})\b/);
    if (pm) pool = pm[1];
    const cm = blob.match(/\b(?:clientId|client_id|aws_user_pools_web_client_id|ClientId)["'\s:=]+([a-z0-9]{20,30})\b/i);
    if (cm) client = cm[1];
    data.cognito = { host: cognitoHost, userPool: pool, clientId: client };
    findings.push(finding('exposure', 'info', 'Amazon Cognito user pool in use', {
      detail: 'Confirm server-side that self sign-up is disabled or gated if registration should not be open, that app clients do not permit unauthenticated admin flows, and — for multi-tenant apps — that a new account in one pool cannot reach another tenant’s data. These cannot be verified safely from outside without attempting sign-up, which this scanner does not do.',
      evidence: clip(cognitoHost + (pool ? ' · pool ' + pool : ''), 120),
      fix: 'Review Cognito self-registration, app-client auth flows and per-tenant isolation in the AWS console.',
    }));
  }

  // --- open self-registration (observed only; never exercised)
  const reg = new Set();
  for (const p of pages) {
    for (const l of (p.dom && p.dom.links) || []) { try { if (ctx.isFirstParty(new URL(l).hostname) && REGISTER_PATH.test(new URL(l).pathname)) reg.add(new URL(l).pathname); } catch { /* skip */ } }
    if (REGISTER_PATH.test(new URL(p.finalUrl || p.url, ctx.target.href).pathname)) {
      for (const f of (p.dom && p.dom.forms) || []) if (f.password) { try { reg.add(new URL(p.finalUrl || p.url).pathname); } catch { /* skip */ } }
    }
  }
  data.registration = [...reg].slice(0, 8);
  if (reg.size) {
    findings.push(finding('exposure', 'info', 'Public self-registration page found', {
      detail: 'Anyone can create an account here. Make sure registration requires email verification, is rate-limited and bot-protected, and that a self-registered account cannot reach data belonging to other users or tenants.',
      evidence: [...reg].slice(0, 5).join(', '),
      fix: 'Gate or monitor open registration; verify new accounts cannot escalate or cross tenant boundaries.',
    }));
  }

  if (!data.tokens.length && !data.idps.length && !data.oauth.length && !reg.size) {
    findings.push(finding('exposure', 'info', 'No authentication surface observed', { detail: 'No tokens, SSO flows or sign-up pages were seen during this scan. A login reached through further navigation would not be captured.' }));
  }
  return { findings, data };
}

module.exports = { checkIdentity, decodeJwt };
