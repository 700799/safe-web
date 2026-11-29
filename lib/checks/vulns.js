'use strict';
// Maps the software inventory to known vulnerabilities:
//   1. built-in landmark rules (offline, high signal)
//   2. OSV.dev for exact npm / Packagist versions
//   3. NVD (by CPE) for server software – version-only matches, so low confidence
const { fetchJson, finding, inRange, pool, sleep, clip } = require('../util');
const { CVE_RULES } = require('../data/rules');

const C = 'cves';
const RANK = { critical: 4, high: 3, medium: 2, low: 1 };
const sevOf = (s) => ({ CRITICAL: 'critical', HIGH: 'high', MODERATE: 'medium', MEDIUM: 'medium', LOW: 'low' }[String(s || '').toUpperCase()] || 'medium');

// OpenSSL letter releases: 1.0.1f -> 1.0.1.6 so ranges compare numerically.
function normVersion(c) {
  if (c.key === 'openssl') {
    const m = String(c.version).match(/^(\d+\.\d+\.\d+)([a-z])$/);
    if (m) return `${m[1]}.${m[2].charCodeAt(0) - 96}`;
  }
  return c.version;
}

function builtin(c, ctx) {
  const v = normVersion(c);
  const out = [];
  for (const r of CVE_RULES) {
    if (r.key !== c.key || !r.ranges.some((x) => inRange(v, x))) continue;
    let confidence = c.type === 'library' ? (c.confidence === 'high' ? 'high' : 'medium') : 'medium';
    if (r.condition) confidence = 'medium';
    if (r.windowsOnly) {
      const banner = `${ctx.main.headers.server || ''} ${ctx.main.headers['x-powered-by'] || ''}`;
      confidence = /win32|win64|windows|iis|xampp/i.test(banner) ? 'medium' : 'low';
    }
    out.push({
      id: r.id, name: r.name, severity: r.severity, summary: r.summary, fixed: r.fixed, kev: !!r.kev, condition: r.condition || null,
      source: 'built-in rules', confidence,
    });
  }
  return out;
}

const osvCache = new Map();
async function osv(c) {
  const key = `${c.ecosystem}:${c.pkg}@${c.version}`;
  if (!osvCache.has(key)) {
    const base = process.env.SAFEWEB_OSV_URL || 'https://api.osv.dev';
    osvCache.set(key, fetchJson(`${base}/v1/query`, { method: 'POST', body: { package: { name: c.pkg, ecosystem: c.ecosystem }, version: c.version }, timeout: 12000 }));
  }
  const j = await osvCache.get(key);
  if (!j) return null;
  return (j.vulns || []).map((v) => {
    const cve = (v.aliases || []).find((a) => /^CVE-/.test(a)) || v.id;
    let fixed = null;
    for (const a of v.affected || []) for (const r of a.ranges || []) for (const e of r.events || []) if (e.fixed) fixed = fixed || e.fixed;
    return {
      id: cve, name: clip(v.summary || cve, 90), severity: sevOf(v.database_specific && v.database_specific.severity),
      summary: clip(v.summary || v.details || '', 260), fixed, kev: false, source: 'OSV.dev',
      confidence: c.confidence === 'high' ? 'high' : 'medium',
    };
  });
}

let lastNvd = 0;
async function nvd(c) {
  const base = process.env.SAFEWEB_NVD_URL || 'https://services.nvd.nist.gov/rest/json/cves/2.0';
  const key = process.env.NVD_API_KEY;
  const gap = key ? 700 : 6500; // NVD public rate limit: 5 requests / 30 s without a key
  const wait = lastNvd + gap - Date.now();
  if (wait > 0 && !process.env.SAFEWEB_NVD_URL) await sleep(wait);
  lastNvd = Date.now();
  const cpe = `cpe:2.3:a:${c.cpe}:${c.version}:*:*:*:*:*:*:*`;
  const j = await fetchJson(`${base}?cpeName=${encodeURIComponent(cpe)}&isVulnerable&resultsPerPage=500`, { timeout: 25000, headers: key ? { apiKey: key } : {} });
  if (!j) return null;
  return (j.vulnerabilities || []).map(({ cve }) => {
    const m = cve.metrics || {};
    const metric = (m.cvssMetricV40 || m.cvssMetricV31 || m.cvssMetricV30 || m.cvssMetricV2 || [])[0] || {};
    const d = metric.cvssData || {};
    const desc = ((cve.descriptions || []).find((x) => x.lang === 'en') || {}).value || '';
    const kev = !!cve.cisaExploitAdd;
    return {
      id: cve.id, name: clip(desc, 90), severity: sevOf(d.baseSeverity || metric.baseSeverity), score: d.baseScore || null,
      summary: clip(desc, 260), fixed: null, kev, published: (cve.published || '').slice(0, 10), source: 'NVD',
      // A version banner alone does not prove exposure (distributions back-port fixes),
      // unless the flaw is on the known-exploited list.
      confidence: kev ? 'medium' : 'low',
    };
  });
}

async function checkVulns(ctx) {
  const comps = (ctx.components || []).filter((c) => c.version);
  const findings = [];
  const all = [];
  const sources = { builtin: true, osv: null, nvd: null };

  const perComp = await pool(comps, 5, async (c) => {
    const found = new Map();
    const merge = (list) => {
      for (const v of list || []) {
        const prev = found.get(v.id);
        if (!prev) found.set(v.id, v);
        else {
          prev.kev = prev.kev || v.kev;
          prev.score = prev.score || v.score;
          if (prev.source !== v.source) prev.source += ' + ' + v.source;
          if (RANK[v.severity] > RANK[prev.severity] && prev.source.startsWith('OSV')) prev.severity = v.severity;
        }
      }
    };
    merge(builtin(c, ctx));
    if (c.ecosystem && c.pkg) {
      const r = await osv(c);
      if (r) { sources.osv = true; merge(r); } else if (sources.osv == null) sources.osv = false;
    }
    return found;
  });
  // NVD is rate-limited: query serially, most important server software first.
  const nvdTargets = comps.filter((c) => c.cpe).slice(0, 5);
  for (const c of nvdTargets) {
    const r = await nvd(c);
    if (r) { sources.nvd = true; const found = perComp[comps.indexOf(c)]; for (const v of r) if (!found.has(v.id)) found.set(v.id, v); else found.get(v.id).kev = found.get(v.id).kev || v.kev; }
    else if (sources.nvd == null) { sources.nvd = false; break; }
  }

  comps.forEach((c, i) => {
    const vulns = [...perComp[i].values()].sort((a, b) => (b.kev - a.kev) || RANK[b.severity] - RANK[a.severity] || (b.score || 0) - (a.score || 0));
    if (!vulns.length) return;
    for (const v of vulns) all.push({ ...v, component: c.name, version: c.version, purl: c.purl, url: /^CVE-/.test(v.id) ? `https://nvd.nist.gov/vuln/detail/${v.id}` : `https://osv.dev/vulnerability/${v.id}` });
    const upgrade = `Upgrade ${c.name} beyond ${c.version}${c.latest ? ` (current: ${c.latest})` : ''} to clear its known CVEs.`;

    const strong = vulns.filter((v) => v.confidence !== 'low');
    for (const v of strong.slice(0, 6)) {
      findings.push(finding(C, v.severity, `${v.id} · ${c.name} ${c.version} — ${v.name}`, {
        detail: v.summary + (v.condition ? ` Applies ${v.condition}.` : '') + (v.kev ? ' This vulnerability is known to be exploited in the wild.' : ''),
        evidence: `${c.name} ${c.version} detected via ${c.sources.join(', ')}${v.fixed ? ` · fixed in ${v.fixed}` : ''} · source: ${v.source}`,
        confidence: v.confidence, fix: upgrade, refs: [v.id],
      }));
    }
    const rest = vulns.length - Math.min(6, strong.length);
    if (rest > 0) {
      const weak = vulns.filter((v) => !strong.slice(0, 6).includes(v));
      const worst = weak.reduce((m, v) => (RANK[v.severity] > RANK[m] ? v.severity : m), 'low');
      const n = (s) => weak.filter((v) => v.severity === s).length;
      findings.push(finding(C, worst === 'critical' ? 'high' : worst, `${c.name} ${c.version}: ${rest} more CVE${rest === 1 ? '' : 's'} matched by version number`, {
        detail: `${n('critical')} critical, ${n('high')} high, ${n('medium')} medium. Matched on version number only — the host may carry back-ported patches, so treat these as leads to verify, not confirmed holes.`,
        evidence: weak.slice(0, 12).map((v) => v.id).join(', ') + (weak.length > 12 ? '…' : ''),
        confidence: 'low', fix: upgrade,
      }));
    }
  });

  if (!comps.length) {
    findings.push(finding(C, 'info', 'No versioned components to match against CVE databases', { detail: 'CVE matching needs a product and version. None were disclosed by this site.' }));
  } else if (!all.length) {
    findings.push(finding(C, 'pass', `No known CVEs for the ${comps.length} versioned component${comps.length === 1 ? '' : 's'} detected`));
  }
  if (sources.osv === false || sources.nvd === false) {
    findings.push(finding(C, 'info', 'Live vulnerability databases were not fully reachable', {
      detail: `OSV.dev: ${sources.osv === false ? 'unreachable' : sources.osv ? 'ok' : 'not needed'}; NVD: ${sources.nvd === false ? 'unreachable or rate-limited' : sources.nvd ? 'ok' : 'not needed'}. Results fall back to the built-in rule set.`,
    }));
  }

  return { findings, data: { cves: all, sources, checked: comps.length } };
}

module.exports = { checkVulns, normVersion };
