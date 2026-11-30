'use strict';
const tls = require('node:tls');
const net = require('node:net');
const { request, guardedLookup, finding } = require('../util');

const C = 'transport';

function tlsProbe(host, port, extra = {}) {
  return new Promise((resolve) => {
    let done = false;
    const fin = (v) => { if (!done) { done = true; resolve(v); } };
    let s;
    try {
      s = tls.connect({
        host, port, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false,
        lookup: guardedLookup, ALPNProtocols: ['h2', 'http/1.1'], ...extra,
      }, () => {
        const cert = s.getPeerCertificate(true) || {};
        fin({
          ok: true, protocol: s.getProtocol(), cipher: s.getCipher(), cert, authorized: s.authorized,
          authError: s.authorizationError ? String(s.authorizationError.code || s.authorizationError) : null, alpn: s.alpnProtocol || null,
        });
        s.end();
      });
    } catch (e) { return fin({ ok: false, error: e.message }); }
    s.setTimeout(8000, () => { s.destroy(); fin({ ok: false, error: 'timeout' }); });
    s.on('error', (e) => fin({ ok: false, error: e.message }));
  });
}

const CERT_ERRORS = {
  CERT_HAS_EXPIRED: 'The certificate has expired',
  DEPTH_ZERO_SELF_SIGNED_CERT: 'The certificate is self-signed',
  SELF_SIGNED_CERT_IN_CHAIN: 'The chain contains a self-signed certificate',
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'The certificate chain is incomplete',
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: 'The issuing authority is not trusted',
  ERR_TLS_CERT_ALTNAME_INVALID: 'The certificate does not match this hostname',
  CERT_NOT_YET_VALID: 'The certificate is not valid yet',
  CERT_REVOKED: 'The certificate has been revoked',
};

async function checkTransport(ctx) {
  const { target, main } = ctx;
  const findings = [];
  const data = {};
  const host = target.hostname.replace(/^\[|\]$/g, '');
  const isHttps = target.protocol === 'https:';
  const defaultPort = !target.port;

  if (!isHttps) {
    findings.push(finding(C, 'high', 'Site is served over unencrypted HTTP', {
      detail: 'Everything sent to and from this page, including passwords and cookies, can be read or modified in transit.',
      fix: 'Serve the site over HTTPS only and redirect all HTTP requests to HTTPS.',
    }));
  } else if (defaultPort) {
    try {
      const r = await request(`http://${target.hostname}/`, { maxRedirects: 0, timeout: 8000, maxBytes: 2000 });
      const loc = r.headers.location || '';
      if (r.status >= 300 && r.status < 400 && /^https:/i.test(loc)) {
        findings.push(finding(C, 'pass', 'HTTP redirects to HTTPS'));
      } else if (r.status < 400) {
        findings.push(finding(C, 'medium', 'HTTP version of the site does not redirect to HTTPS', {
          evidence: `http://${target.hostname}/ → ${r.status}${loc ? ' ' + loc : ''}`,
          fix: 'Serve the site over HTTPS only and redirect all HTTP requests to HTTPS.',
        }));
      }
    } catch { /* port 80 closed: fine */ }
  }

  if (isHttps) {
    const port = +target.port || 443;
    const p = await tlsProbe(host, port);
    if (!p.ok) {
      findings.push(finding(C, 'info', 'TLS handshake could not be inspected', { evidence: p.error }));
    } else {
      const c = p.cert;
      const validTo = c.valid_to ? new Date(c.valid_to) : null;
      const daysLeft = validTo ? Math.floor((validTo - Date.now()) / 864e5) : null;
      Object.assign(data, {
        protocol: p.protocol, cipher: p.cipher && p.cipher.name, alpn: p.alpn,
        subject: c.subject && c.subject.CN, issuer: c.issuer && (c.issuer.O || c.issuer.CN),
        validFrom: c.valid_from, validTo: c.valid_to, daysLeft, keyBits: c.bits,
        san: (c.subjectaltname || '').split(',').map((s) => s.trim().replace(/^DNS:/, '')).filter(Boolean).slice(0, 30),
      });
      if (p.authError) {
        findings.push(finding(C, 'high', CERT_ERRORS[p.authError] || 'The TLS certificate is not trusted', {
          detail: 'Browsers will show a full-page warning, and visitors cannot tell this site from an impostor.',
          evidence: p.authError,
          fix: 'Install a valid certificate from a trusted authority that covers this hostname, including the full chain.',
        }));
      } else {
        findings.push(finding(C, 'pass', `Valid certificate from ${data.issuer || 'a trusted authority'}`));
        if (daysLeft != null && daysLeft < 14) {
          findings.push(finding(C, 'medium', `Certificate expires in ${daysLeft} day${daysLeft === 1 ? '' : 's'}`, {
            evidence: `Valid to ${c.valid_to}`, fix: 'Renew the TLS certificate and automate renewal (e.g. ACME).',
          }));
        } else if (daysLeft != null && daysLeft < 30) {
          findings.push(finding(C, 'low', `Certificate expires in ${daysLeft} days`, { fix: 'Renew the TLS certificate and automate renewal (e.g. ACME).' }));
        }
      }
      if (c.bits && c.bits < 2048 && !/EC|ecdsa/i.test(c.asn1Curve || c.nistCurve || '')) {
        findings.push(finding(C, 'medium', `Weak certificate key (${c.bits}-bit)`, { fix: 'Reissue the certificate with a 2048-bit RSA or P-256 ECDSA key.' }));
      }
      if (/TLSv1(\.1)?$/.test(p.protocol)) {
        findings.push(finding(C, 'high', `Server negotiates obsolete ${p.protocol}`, { fix: 'Disable TLS 1.0 and 1.1; allow only TLS 1.2 and 1.3.' }));
      } else {
        findings.push(finding(C, 'pass', `Negotiates ${p.protocol}`));
        if (p.protocol === 'TLSv1.2') {
          const p13 = await tlsProbe(host, port, { minVersion: 'TLSv1.3' });
          if (!p13.ok) findings.push(finding(C, 'low', 'TLS 1.3 is not supported', { noisy: true, fix: 'Enable TLS 1.3 on the web server or load balancer.' }));
        }
        const legacy = await tlsProbe(host, port, { minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT@SECLEVEL=0' });
        data.legacyTls = !!legacy.ok;
        if (legacy.ok) {
          findings.push(finding(C, 'medium', `Server still accepts ${legacy.protocol}`, {
            detail: 'Old protocol versions have known weaknesses and allow downgrade attacks.',
            fix: 'Disable TLS 1.0 and 1.1; allow only TLS 1.2 and 1.3.',
          }));
        }
      }
    }

    const hsts = main.headers['strict-transport-security'];
    data.hsts = hsts || null;
    if (!hsts) {
      findings.push(finding(C, 'medium', 'No HSTS header', {
        detail: 'Without Strict-Transport-Security a network attacker can downgrade first visits to HTTP.',
        fix: 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response.',
      }));
    } else {
      const age = +(hsts.match(/max-age=(\d+)/i) || [])[1] || 0;
      if (age < 15552000) {
        findings.push(finding(C, 'low', `HSTS max-age is short (${Math.round(age / 86400)} days)`, {
          fix: 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response.',
        }));
      } else findings.push(finding(C, 'pass', 'HSTS enabled'));
    }
  }

  return { findings, data };
}

module.exports = { checkTransport, tlsProbe };
