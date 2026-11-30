'use strict';
const { request, finding, clip } = require('../util');

const C = 'headers';
const SESSION_COOKIE = /sess|sid|auth|token|login|jwt|csrf|xsrf|remember|identity|phpsessid|jsessionid|asp\.net/i;

function parseSetCookie(line) {
  const parts = line.split(';').map((s) => s.trim());
  const [name] = parts[0].split('=');
  const flags = parts.slice(1).map((p) => p.toLowerCase());
  return {
    name, secure: flags.includes('secure'), httpOnly: flags.includes('httponly'),
    sameSite: (flags.find((f) => f.startsWith('samesite=')) || '').split('=')[1] || null,
  };
}

async function checkHeaders(ctx) {
  const { main, target } = ctx;
  const h = main.headers;
  const findings = [];
  const isHttps = target.protocol === 'https:';
  const browserPage = ctx.browser && ctx.browser.pages && ctx.browser.pages[0];
  const data = { headers: {} };
  for (const k of ['content-security-policy', 'content-security-policy-report-only', 'x-frame-options', 'x-content-type-options', 'referrer-policy', 'permissions-policy', 'cross-origin-opener-policy', 'cross-origin-resource-policy', 'access-control-allow-origin', 'server', 'x-powered-by', 'strict-transport-security']) {
    if (h[k]) data.headers[k] = clip(h[k], 400);
  }

  // --- Content-Security-Policy
  const csp = h['content-security-policy'] || (browserPage && browserPage.dom && browserPage.dom.cspMeta) || '';
  const cspFix = "Deploy a Content-Security-Policy that restricts script sources (nonces or hashes, no 'unsafe-inline'), and sets object-src 'none' and base-uri 'self'.";
  if (!csp) {
    findings.push(finding(C, 'medium', 'No Content-Security-Policy', {
      detail: 'Nothing limits which scripts can run, so any injected script (XSS, compromised third party) gets full access to the page.',
      fix: cspFix,
    }));
  } else {
    const dir = (n) => (csp.split(';').map((d) => d.trim()).find((d) => d.toLowerCase().startsWith(n + ' ')) || '');
    const scriptSrc = dir('script-src') || dir('default-src');
    const weak = [];
    if (/'unsafe-inline'/.test(scriptSrc) && !/'nonce-|'sha(256|384|512)-|'strict-dynamic'/.test(scriptSrc)) weak.push("'unsafe-inline' scripts");
    if (/'unsafe-eval'/.test(scriptSrc)) weak.push("'unsafe-eval'");
    if (/(^|\s)(\*|https?:|data:)(\s|$)/.test(scriptSrc.replace(/^\S+/, ''))) weak.push('wildcard script sources');
    if (!scriptSrc) weak.push('no script-src or default-src');
    if (weak.length) {
      findings.push(finding(C, 'low', `Content-Security-Policy is permissive (${weak.join(', ')})`, { evidence: clip(csp, 300), fix: cspFix }));
    } else findings.push(finding(C, 'pass', 'Content-Security-Policy restricts scripts'));
  }

  // --- Clickjacking
  if (!h['x-frame-options'] && !/frame-ancestors/i.test(csp)) {
    findings.push(finding(C, 'medium', 'Page can be framed by other sites (clickjacking)', {
      detail: 'An attacker can overlay this page invisibly and trick users into clicking on it.',
      fix: "Send Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options: SAMEORIGIN).",
    }));
  } else findings.push(finding(C, 'pass', 'Framing is restricted'));

  if (!/nosniff/i.test(h['x-content-type-options'] || '')) {
    findings.push(finding(C, 'low', 'Missing X-Content-Type-Options: nosniff', { fix: 'Send X-Content-Type-Options: nosniff on all responses.' }));
  } else findings.push(finding(C, 'pass', 'MIME sniffing disabled'));

  const rp = h['referrer-policy'];
  if (!rp) {
    findings.push(finding(C, 'low', 'No Referrer-Policy', { noisy: true, fix: 'Send Referrer-Policy: strict-origin-when-cross-origin (or stricter).' }));
  } else if (/unsafe-url|no-referrer-when-downgrade/i.test(rp)) {
    findings.push(finding(C, 'low', `Referrer-Policy leaks full URLs (${rp})`, { fix: 'Send Referrer-Policy: strict-origin-when-cross-origin (or stricter).' }));
  }
  if (!h['permissions-policy']) {
    findings.push(finding(C, 'info', 'No Permissions-Policy', { fix: 'Send a Permissions-Policy that disables features the site does not use (camera, microphone, geolocation…).' }));
  }

  // --- CORS
  const acao = h['access-control-allow-origin'];
  const acac = /true/i.test(h['access-control-allow-credentials'] || '');
  try {
    const probe = await request(target.href, { headers: { origin: 'https://safeweb-origin-check.example' }, maxRedirects: 0, timeout: 8000, maxBytes: 1000 });
    const ro = probe.headers['access-control-allow-origin'];
    const rc = /true/i.test(probe.headers['access-control-allow-credentials'] || '');
    if (ro === 'https://safeweb-origin-check.example' && rc) {
      findings.push(finding(C, 'high', 'CORS reflects any origin with credentials', {
        detail: 'Any website a logged-in user visits can read authenticated responses from this site.',
        evidence: `Access-Control-Allow-Origin: ${ro}; Access-Control-Allow-Credentials: true`,
        fix: 'Only return Access-Control-Allow-Origin for an explicit allowlist of trusted origins; never reflect the request origin with credentials.',
      }));
    } else if (ro === 'https://safeweb-origin-check.example') {
      findings.push(finding(C, 'low', 'CORS reflects arbitrary origins', { confidence: 'medium', fix: 'Only return Access-Control-Allow-Origin for an explicit allowlist of trusted origins; never reflect the request origin with credentials.' }));
    }
  } catch { /* ignore */ }
  if (acao === '*' && acac) {
    findings.push(finding(C, 'medium', 'CORS wildcard combined with credentials', { fix: 'Only return Access-Control-Allow-Origin for an explicit allowlist of trusted origins; never reflect the request origin with credentials.' }));
  }

  // --- Information disclosure
  const leak = [];
  if (/\d/.test(h.server || '')) leak.push(`Server: ${h.server}`);
  if (h['x-powered-by']) leak.push(`X-Powered-By: ${h['x-powered-by']}`);
  if (h['x-aspnet-version']) leak.push(`X-AspNet-Version: ${h['x-aspnet-version']}`);
  if (h['x-generator']) leak.push(`X-Generator: ${h['x-generator']}`);
  if (leak.length) {
    findings.push(finding(C, 'low', 'Response headers reveal software versions', {
      detail: 'Version banners tell attackers exactly which exploits to try.', evidence: leak.join(' | '),
      fix: 'Remove or genericise the Server, X-Powered-By and similar version headers.',
    }));
  }

  // --- Cookies
  const cookies = (main.setCookie || []).map(parseSetCookie);
  const seen = new Set(cookies.map((c) => c.name));
  for (const c of (ctx.browser && ctx.browser.cookies) || []) {
    if (seen.has(c.name) || !ctx.isFirstParty(c.domain.replace(/^\./, ''))) continue;
    seen.add(c.name);
    cookies.push({ name: c.name, secure: c.secure, httpOnly: c.httpOnly, sameSite: c.sameSite === 'None' && !c.secure ? null : c.sameSite });
  }
  data.cookies = cookies.slice(0, 60);
  const cookieFix = 'Set Secure, HttpOnly and SameSite=Lax (or Strict) on every session and authentication cookie.';
  for (const c of cookies.slice(0, 40)) {
    const sens = SESSION_COOKIE.test(c.name);
    const missing = [];
    if (isHttps && !c.secure) missing.push('Secure');
    if (sens && !c.httpOnly && !/csrf|xsrf/i.test(c.name)) missing.push('HttpOnly');
    if (!c.sameSite) missing.push('SameSite');
    if (!missing.length) continue;
    const onlySameSite = missing.length === 1 && missing[0] === 'SameSite';
    findings.push(finding(C, sens && !onlySameSite ? 'medium' : 'low', `Cookie "${clip(c.name, 40)}" is missing ${missing.join(', ')}`, {
      detail: sens ? 'This looks like a session or authentication cookie.' : '',
      fix: cookieFix, noisy: !sens,
    }));
  }
  if (cookies.length && !findings.some((f) => f.title.startsWith('Cookie "'))) findings.push(finding(C, 'pass', 'Cookies carry the recommended flags'));

  return { findings, data };
}

module.exports = { checkHeaders };
