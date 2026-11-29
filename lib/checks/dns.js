'use strict';
const dns = require('node:dns');
const net = require('node:net');
const { fetchJson, finding, registrableDomain, isPrivateIp, offline } = require('../util');

const C = 'dns';
const TAKEOVER = /\.(github\.io|herokuapp\.com|herokudns\.com|s3\.amazonaws\.com|s3-website[.-][\w-]+\.amazonaws\.com|azurewebsites\.net|cloudapp\.net|trafficmanager\.net|netlify\.app|surge\.sh|bitbucket\.io|ghost\.io|myshopify\.com|zendesk\.com|readme\.io|fastly\.net|pantheonsite\.io|unbouncepages\.com)$/i;

async function checkDns(ctx) {
  const host = ctx.target.hostname.replace(/^\[|\]$/g, '');
  const findings = [];
  const data = { host };
  if (net.isIP(host)) {
    findings.push(finding(C, 'info', 'Target is a raw IP address — DNS checks skipped'));
    return { findings, data };
  }
  const apex = registrableDomain(host);
  data.apex = apex;
  const r = new dns.promises.Resolver({ timeout: 4000, tries: 2 });
  const q = (fn, ...a) => r[fn](...a).catch((e) => ({ err: e.code || 'ERR' }));
  const [a, aaaa, cname, ns, mx, txt, dmarc, caa] = await Promise.all([
    q('resolve4', host), q('resolve6', host), q('resolveCname', host), q('resolveNs', apex), q('resolveMx', apex),
    q('resolveTxt', apex), q('resolveTxt', `_dmarc.${apex}`), q('resolveCaa', apex),
  ]);
  const ok = (x) => Array.isArray(x);
  if (!ok(a) && !ok(aaaa) && !ok(ns)) {
    findings.push(finding(C, 'info', 'DNS could not be queried from the scanner', { evidence: a.err }));
    return { findings, data };
  }
  Object.assign(data, {
    a: ok(a) ? a : [], aaaa: ok(aaaa) ? aaaa : [], cname: ok(cname) ? cname : [], ns: ok(ns) ? ns : [],
    mx: ok(mx) ? mx.sort((x, y) => x.priority - y.priority).map((m) => m.exchange) : [],
  });
  const hasMail = data.mx.filter(Boolean).length > 0;

  if (data.a.some(isPrivateIp)) {
    findings.push(finding(C, 'medium', 'Public hostname resolves to a private address', { evidence: data.a.join(', '), fix: 'Remove internal IP addresses from public DNS records.' }));
  }
  if (/(^|\.)xn--/.test(host)) {
    findings.push(finding(C, 'low', 'Hostname uses punycode (internationalised) characters', {
      detail: 'Look-alike characters are a common phishing technique. Confirm this is the domain you expect.', evidence: host, confidence: 'medium',
    }));
  }
  if (data.cname.length && TAKEOVER.test(data.cname[0]) && !data.a.length && !data.aaaa.length) {
    findings.push(finding(C, 'high', 'Dangling CNAME — possible subdomain takeover', {
      evidence: `${host} → ${data.cname[0]} (does not resolve)`, confidence: 'medium',
      fix: 'Remove DNS records that point at deprovisioned third-party services.',
    }));
  }

  // SPF
  const txts = ok(txt) ? txt.map((t) => t.join('')) : [];
  const spf = txts.find((t) => /^v=spf1/i.test(t));
  data.spf = spf || null;
  const spfFix = 'Publish an SPF record ending in -all (or ~all) that lists only your real mail senders.';
  if (!spf) {
    findings.push(finding(C, hasMail ? 'medium' : 'low', 'No SPF record', {
      detail: 'Anyone can send email that claims to come from this domain.', fix: spfFix, noisy: !hasMail,
    }));
  } else if (/\+all/i.test(spf)) {
    findings.push(finding(C, 'high', 'SPF record allows every sender (+all)', { evidence: spf, fix: spfFix }));
  } else if (/\?all/i.test(spf) || !/[-~]all/i.test(spf) && !/redirect=/i.test(spf)) {
    findings.push(finding(C, 'low', 'SPF record does not reject unauthorised senders', { evidence: spf, fix: spfFix }));
  } else findings.push(finding(C, 'pass', 'SPF record published'));

  // DMARC
  const dm = ok(dmarc) ? dmarc.map((t) => t.join('')).find((t) => /^v=DMARC1/i.test(t)) : null;
  data.dmarc = dm || null;
  const dmFix = 'Publish a DMARC record with p=quarantine or p=reject and a reporting address.';
  if (!dm) {
    findings.push(finding(C, hasMail ? 'medium' : 'low', 'No DMARC policy', {
      detail: 'Receivers have no instruction to reject spoofed email from this domain.', fix: dmFix, noisy: !hasMail,
    }));
  } else if (/p=none/i.test(dm)) {
    findings.push(finding(C, 'low', 'DMARC policy is monitor-only (p=none)', { evidence: dm, fix: dmFix }));
  } else findings.push(finding(C, 'pass', 'DMARC policy enforced'));

  data.caa = ok(caa) ? caa.map((c) => c.issue || c.issuewild || c.iodef).filter(Boolean) : [];
  if (!data.caa.length) {
    findings.push(finding(C, 'info', 'No CAA record', {
      detail: 'Any certificate authority may issue certificates for this domain.', fix: 'Add CAA records naming the certificate authorities you use.',
    }));
  } else findings.push(finding(C, 'pass', 'CAA restricts certificate issuance'));

  if (data.ns.length === 1) {
    findings.push(finding(C, 'low', 'Only one nameserver', { evidence: data.ns[0], fix: 'Use at least two nameservers on separate networks.' }));
  }

  if (!offline()) {
    const base = process.env.SAFEWEB_DOH_URL || 'https://dns.google/resolve';
    const doh = await fetchJson(`${base}?name=${encodeURIComponent(apex)}&type=A&do=1`, { timeout: 6000 });
    if (doh) {
      data.dnssec = !!doh.AD;
      if (doh.AD) findings.push(finding(C, 'pass', 'DNSSEC validated'));
      else findings.push(finding(C, 'info', 'DNSSEC is not enabled', { fix: 'Enable DNSSEC signing at your DNS provider and publish the DS record at the registrar.' }));
    }
    const rdapBase = process.env.SAFEWEB_RDAP_URL || 'https://rdap.org/domain/';
    const rdap = await fetchJson(rdapBase + encodeURIComponent(apex), { timeout: 8000, headers: { accept: 'application/rdap+json' } });
    if (rdap && Array.isArray(rdap.events)) {
      const ev = (n) => (rdap.events.find((e) => e.eventAction === n) || {}).eventDate;
      const reg = ev('registration');
      const exp = ev('expiration');
      data.registered = reg || null;
      data.expires = exp || null;
      data.registrar = ((rdap.entities || []).find((e) => (e.roles || []).includes('registrar')) || {}).handle || null;
      if (reg) {
        const ageDays = Math.floor((Date.now() - new Date(reg)) / 864e5);
        data.ageDays = ageDays;
        if (ageDays < 30) {
          findings.push(finding(C, 'high', `Domain was registered only ${ageDays} day${ageDays === 1 ? '' : 's'} ago`, {
            detail: 'Very new domains are disproportionately used for phishing and malware. Treat with caution unless you know the owner.',
            evidence: `Registered ${reg.slice(0, 10)}`, confidence: 'medium',
          }));
        } else if (ageDays < 180) {
          findings.push(finding(C, 'low', `Domain is young (${ageDays} days old)`, { evidence: `Registered ${reg.slice(0, 10)}`, confidence: 'medium' }));
        }
      }
      if (exp) {
        const left = Math.floor((new Date(exp) - Date.now()) / 864e5);
        if (left < 30) {
          findings.push(finding(C, 'medium', `Domain registration expires in ${left} days`, {
            evidence: `Expires ${exp.slice(0, 10)}`, fix: 'Renew the domain and enable auto-renew and registrar lock.',
          }));
        }
      }
    }
  }
  return { findings, data };
}

module.exports = { checkDns };
