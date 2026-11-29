'use strict';
// Builds the software inventory (SBOM) from headers, markup, script URLs, script banners
// and runtime globals, then flags outdated and end-of-life components.
const { fetchJson, finding, cmpVer, parseVer, pool } = require('../util');
const { LIBS, LIB_ALIASES, SERVER_PRODUCTS, EOL } = require('../data/rules');

const C = 'sbom';
const CONF_RANK = { high: 3, medium: 2, low: 1 };
const VER = '(\\d+\\.\\d+(?:\\.\\d+)?(?:[-.][0-9A-Za-z.]+)?)';

function libKey(raw) {
  const n = String(raw || '').toLowerCase().replace(/\.min$/, '').replace(/\.js$/, '');
  if (LIBS[n]) return n;
  return LIB_ALIASES[n] || LIB_ALIASES[n + '.js'] || null;
}

function fromScriptUrl(url) {
  const hits = [];
  let m;
  if ((m = url.match(new RegExp(`/ajax/libs/([^/]+)/${VER}/`)))) hits.push([m[1], m[2]]);
  if ((m = url.match(new RegExp(`(?:/npm/|unpkg\\.com/)((?:@[^/@]+/)?[^/@]+)@${VER}`)))) hits.push([m[1], m[2]]);
  if ((m = url.match(new RegExp(`code\\.jquery\\.com/ui/${VER}/`)))) hits.push(['jquery-ui', m[1]]);
  if ((m = url.match(new RegExp(`/bootstrap/${VER}/`)))) hits.push(['bootstrap', m[1]]);
  if ((m = url.match(new RegExp(`/([A-Za-z][\\w.]*?)[-.@]v?${VER}(?:[.-](?:min|slim|bundle|prod|production))*\\.js`)))) hits.push([m[1], m[2]]);
  if ((m = url.match(/\/([\w.-]+?)(?:\.min)?\.js\?(?:.*&)?v(?:er)?=(\d+\.\d+(?:\.\d+)?)/)) && !/wp-(content|includes)/.test(url)) hits.push([m[1], m[2]]);
  return hits.map(([n, v]) => [libKey(n), v]).filter(([k]) => k);
}

const BANNER = /\/\*!?[\s*]*([A-Za-z][\w. -]{1,24}?)(?:\.js)?\s+(?:JavaScript Library\s+)?v?(\d+\.\d+\.\d+)/g;

function purl(c) {
  if (c.ecosystem === 'npm') return `pkg:npm/${c.pkg.replace('@', '%40')}@${c.version}`;
  if (c.ecosystem === 'Packagist') return `pkg:composer/${c.pkg}@${c.version}`;
  if (c.type === 'plugin') return `pkg:generic/wordpress-plugin-${c.key.split(':')[1]}@${c.version}`;
  return `pkg:generic/${c.key}${c.version ? '@' + c.version : ''}`;
}

function builtinEol(slug, version) {
  const table = EOL[slug];
  if (!table || !parseVer(version)) return null;
  let best = null;
  for (const cycle of Object.keys(table)) {
    if ((version === cycle || version.startsWith(cycle + '.')) && (!best || cycle.length > best.length)) best = cycle;
  }
  return best ? { cycle: best, eol: table[best] } : null;
}

const eolCache = new Map();
async function liveEol(slug) {
  if (!eolCache.has(slug)) {
    const base = process.env.SAFEWEB_EOL_URL || 'https://endoflife.date/api';
    eolCache.set(slug, fetchJson(`${base}/${slug}.json`, { timeout: 8000 }));
  }
  return eolCache.get(slug);
}

const npmCache = new Map();
async function npmLatest(pkg) {
  if (!npmCache.has(pkg)) {
    const base = process.env.SAFEWEB_NPM_URL || 'https://registry.npmjs.org';
    npmCache.set(pkg, fetchJson(`${base}/${pkg.replace('/', '%2F')}/latest`, { timeout: 8000 }).then((j) => (j && j.version) || null));
  }
  return npmCache.get(pkg);
}

async function checkFingerprint(ctx) {
  const comps = new Map();
  const add = (c) => {
    if (!c.key) return;
    if (c.version) c.version = String(c.version).replace(/^v/, '');
    const prev = comps.get(c.key);
    if (prev) {
      const better = (c.version && !prev.version) || (c.version && CONF_RANK[c.confidence] > CONF_RANK[prev.confidence]);
      if (!prev.sources.includes(c.source)) prev.sources.push(c.source);
      if (better) Object.assign(prev, { version: c.version, confidence: c.confidence });
      return;
    }
    comps.set(c.key, { type: 'library', confidence: 'medium', ...c, sources: [c.source] });
  };
  const addLib = (key, version, source, confidence) => {
    const meta = LIBS[key];
    if (!meta) return;
    add({ key, name: meta.name, version, type: 'library', ecosystem: meta.npm ? 'npm' : null, pkg: meta.npm, eolSlug: meta.eol, source, confidence });
  };
  const addServer = (rawName, version, source, confidence = 'high') => {
    const p = SERVER_PRODUCTS.find((s) => s.re.test(rawName.trim()));
    if (!p) return false;
    add({ key: p.key, name: p.name, version, type: p.type, cpe: p.cpe, eolSlug: p.eol, source, confidence });
    return true;
  };

  // --- response headers
  const h = ctx.main.headers;
  for (const hn of ['server', 'x-powered-by', 'via']) {
    const val = h[hn];
    if (!val) continue;
    let any = false;
    for (const m of String(val).matchAll(/([A-Za-z][A-Za-z0-9_.!-]*(?: [A-Za-z]+)?)\/(\d+(?:\.\d+)+[a-z]?)/g)) {
      any = addServer(m[1], m[2], `${hn} header`) || any;
    }
    if (!any) for (const tok of String(val).split(/[\s,/()]+/)) if (tok) addServer(tok, null, `${hn} header`, 'medium');
  }
  if (h['x-aspnet-version']) add({ key: 'aspnet', name: 'ASP.NET', version: h['x-aspnet-version'], type: 'framework', source: 'x-aspnet-version header', confidence: 'high' });
  if (h['x-drupal-cache'] || h['x-drupal-dynamic-cache']) addServer('drupal', null, 'x-drupal header', 'high');
  const gens = [h['x-generator']];

  // --- per-page evidence from the browser
  const pages = (ctx.browser && ctx.browser.pages) || [];
  const scriptUrls = new Set();
  for (const p of pages) {
    const d = p.dom;
    if (!d) continue;
    gens.push(d.generator);
    for (const [k, v] of Object.entries(d.libs || {})) addLib(k, v, 'runtime global', 'high');
    for (const s of d.scripts) if (s.src) scriptUrls.add(s.src);
    if (d.hints.wordpress) addServer('wordpress', null, 'wp-content paths', 'high');
    if (d.hints.drupal) addServer('drupal', null, 'Drupal global', 'high');
    if (d.hints.next) addLib('next', null, '/_next/ assets', 'high');
    if (d.hints.nuxt) addLib('nuxt', null, '__NUXT__ global', 'high');
    if (d.hints.shopify) add({ key: 'shopify', name: 'Shopify', type: 'platform', source: 'Shopify global', confidence: 'high' });
    const html = p.html || '';
    for (const m of html.matchAll(/wp-content\/(plugins|themes)\/([a-z0-9_-]+)\/[^"'\s>]*?[?&]ver=(\d+(?:\.\d+)+)/gi)) {
      add({ key: `wp-${m[1].slice(0, -1)}:${m[2]}`, name: `${m[2]} (WordPress ${m[1].slice(0, -1)})`, version: m[3], type: 'plugin', source: 'asset ?ver=', confidence: 'medium' });
    }
    const wpCore = html.match(/wp-includes\/(?:js\/wp-emoji-release\.min\.js|css\/dist\/block-library\/style(?:\.min)?\.css)\?ver=(\d+\.\d+(?:\.\d+)?)/);
    if (wpCore) addServer('wordpress', wpCore[1], 'core asset ?ver=', 'medium');
  }
  if (!pages.length && ctx.main.body) {
    const g = ctx.main.body.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)/i);
    if (g) gens.push(g[1]);
    for (const m of ctx.main.body.matchAll(/<script[^>]+src=["']([^"']+)/gi)) {
      try { scriptUrls.add(new URL(m[1], ctx.target.href).href); } catch { /* bad url */ }
    }
  }
  for (const g of gens.filter(Boolean)) {
    const m = g.match(/^([A-Za-z!. ]+?)\s*v?(\d+(?:\.\d+)*)?(\s|$|\()/);
    if (m && !addServer(m[1], m[2] || null, 'generator tag')) {
      add({ key: 'gen:' + m[1].trim().toLowerCase(), name: m[1].trim(), version: m[2] || null, type: 'cms', source: 'generator tag', confidence: 'high' });
    }
  }
  for (const u of scriptUrls) for (const [k, v] of fromScriptUrl(u)) addLib(k, v, 'script URL', 'medium');
  for (const s of (ctx.browser && ctx.browser.scripts) || []) {
    for (const m of s.text.slice(0, 2500).matchAll(BANNER)) {
      const k = libKey(m[1].trim().replace(/\s+/g, '-')) || libKey(m[1].trim().split(' ')[0]);
      if (k) addLib(k, m[2], 'script banner', 'medium');
    }
  }
  // --- anything the active probes learned (phpinfo, exposed lock files)
  for (const c of ctx.extraComponents || []) {
    if (c.server) addServer(c.server, c.version, c.source, 'high');
    else add(c);
  }

  // --- enrich: latest version + end-of-life status
  const list = [...comps.values()];
  await pool(list, 6, async (c) => {
    c.purl = purl(c);
    if (!c.version) return;
    if (c.ecosystem === 'npm' && c.pkg) c.latest = await npmLatest(c.pkg);
    let eol = null;
    if (c.eolSlug) {
      const cycles = await liveEol(c.eolSlug);
      if (Array.isArray(cycles)) {
        const cyc = cycles.filter((x) => c.version === String(x.cycle) || c.version.startsWith(x.cycle + '.')).sort((a, b) => String(b.cycle).length - String(a.cycle).length)[0];
        if (cyc) {
          eol = { cycle: String(cyc.cycle), eol: cyc.eol };
          c.latestInLine = cyc.latest || null;
        }
        if (!c.latest && cycles[0] && cycles[0].latest) c.latest = cycles[0].latest;
      }
      if (!eol) eol = builtinEol(c.eolSlug, c.version);
    }
    if (eol && eol.eol) {
      const ended = eol.eol === true || new Date(eol.eol) < new Date();
      c.eol = ended;
      c.eolDate = eol.eol === true ? null : eol.eol;
      c.line = eol.cycle;
    }
    if (c.latest) c.outdated = cmpVer(c.version, c.latest) < 0;
  });

  // --- findings
  const findings = [];
  const serverSide = (c) => ['server', 'language', 'cms', 'framework'].includes(c.type);
  for (const c of list) {
    if (!c.version) continue;
    const label = `${c.name} ${c.version}`;
    if (c.eol) {
      findings.push(finding(C, serverSide(c) ? 'high' : 'medium', `${label} is end-of-life`, {
        detail: `The ${c.line}.x line stopped receiving security fixes${c.eolDate ? ' on ' + c.eolDate : ''}. New vulnerabilities will never be patched.`,
        evidence: `Detected via ${c.sources.join(', ')}`,
        confidence: c.confidence === 'high' ? 'high' : 'medium',
        fix: `Upgrade ${c.name} to a supported release${c.latest ? ` (current: ${c.latest})` : ''}.`,
      }));
    } else if (c.outdated) {
      const a = parseVer(c.version), b = parseVer(c.latest);
      const majorBehind = b[0] - a[0];
      const minorBehind = majorBehind === 0 && (b[1] || 0) > (a[1] || 0);
      findings.push(finding(C, majorBehind >= 2 ? 'medium' : majorBehind === 1 || (minorBehind && serverSide(c)) ? 'low' : 'info', `${label} is behind the latest release (${c.latest})`, {
        evidence: `Detected via ${c.sources.join(', ')}`,
        confidence: c.confidence === 'high' ? 'high' : 'medium',
        noisy: majorBehind === 0,
        fix: `Upgrade ${c.name} to a supported release (current: ${c.latest}).`,
      }));
    }
  }
  const versioned = list.filter((c) => c.version);
  if (versioned.length && !findings.length) findings.push(finding(C, 'pass', `${versioned.length} component${versioned.length === 1 ? '' : 's'} identified, none outdated or end-of-life`));
  if (!list.length) findings.push(finding(C, 'info', 'No software components could be identified', { detail: 'The site hides its stack well, or uses bundled code without version markers.' }));
  const unversioned = list.filter((c) => !c.version);
  if (unversioned.length) {
    findings.push(finding(C, 'info', `${unversioned.length} technolog${unversioned.length === 1 ? 'y' : 'ies'} detected without a version`, { evidence: unversioned.map((c) => c.name).join(', ') }));
  }

  list.sort((a, b) => (b.eol ? 2 : b.outdated ? 1 : 0) - (a.eol ? 2 : a.outdated ? 1 : 0) || a.name.localeCompare(b.name));
  return { findings, data: { components: list } };
}

// CycloneDX 1.5 document for download / API consumers.
function toCycloneDx(scan) {
  const comps = (scan.categories.sbom.data.components || []);
  const cves = (scan.categories.cves.data.cves || []);
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: {
      timestamp: scan.finishedAt,
      tools: [{ vendor: 'safe-web', name: 'safe-web inspector', version: scan.scannerVersion }],
      component: { type: 'application', name: scan.host, 'bom-ref': scan.host },
    },
    components: comps.map((c) => ({
      type: c.type === 'library' || c.type === 'plugin' ? 'library' : c.type === 'framework' ? 'framework' : 'application',
      name: c.pkg || c.name, version: c.version || undefined, purl: c.purl, 'bom-ref': c.purl,
      properties: [
        { name: 'safe-web:detected-via', value: c.sources.join(', ') },
        { name: 'safe-web:confidence', value: c.confidence },
        ...(c.eol ? [{ name: 'safe-web:end-of-life', value: String(c.eolDate || true) }] : []),
        ...(c.latest ? [{ name: 'safe-web:latest', value: c.latest }] : []),
      ],
    })),
    vulnerabilities: cves.map((v) => ({
      id: v.id, source: { name: v.source }, description: v.summary,
      ratings: [{ severity: v.severity, ...(v.score ? { score: v.score, method: 'CVSSv3' } : {}) }],
      affects: [{ ref: v.purl }],
    })),
  };
}

module.exports = { checkFingerprint, toCycloneDx, fromScriptUrl, builtinEol };
