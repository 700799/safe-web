'use strict';
// Exposure & exploit-class indicators.
// Passive part: error-page disclosure, leaked secrets, insecure forms, mixed content.
// Active part (opt-in, for sites you are authorised to test): read-only GET requests for
// well-known sensitive paths, validated by content signature. No payloads are ever sent.
const { request, finding, pool, clip } = require('../util');

const C = 'exposure';

const SECRET_PATTERNS = [
  { name: 'AWS access key', re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/, sev: 'critical' },
  { name: 'Stripe live secret key', re: /\b[sr]k_live_[0-9a-zA-Z]{20,}\b/, sev: 'critical' },
  { name: 'GitHub token', re: /\b(ghp|gho|ghs|ghu|github_pat)_[0-9A-Za-z_]{30,}\b/, sev: 'critical' },
  { name: 'Slack token', re: /\bxox[baprs]-[0-9A-Za-z-]{20,}\b/, sev: 'high' },
  { name: 'Private key', re: /-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/, sev: 'critical' },
  { name: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/, sev: 'low', noisy: true, note: 'Often public by design; confirm it is restricted by referrer and API.' },
  { name: 'SendGrid API key', re: /\bSG\.[\w-]{20,}\.[\w-]{20,}\b/, sev: 'high' },
  { name: 'Database connection string', re: /\b(mongodb(\+srv)?|postgres(ql)?|mysql|redis):\/\/[^\s:"'@/]+:[^\s"'@/]+@[^\s"'<]+/, sev: 'critical' },
];

const DEBUG_PAGES = [
  { name: 'Django debug page', re: /You're seeing this error because you have <code>DEBUG = True<\/code>/ },
  { name: 'Laravel debug page (Ignition / Whoops)', re: /Whoops\\Run|ignition-|laravel\/framework\/src|facade\/ignition/i },
  { name: 'Werkzeug interactive debugger', re: /Werkzeug Debugger|__debugger__/ },
  { name: 'Rails development error page', re: /Rails\.root:|ActionController::RoutingError/ },
  { name: 'ASP.NET detailed error page', re: /Server Error in '\/' Application|<b>Stack Trace:<\/b>/ },
  { name: 'PHP error output', re: /<b>(Fatal error|Warning|Notice|Parse error)<\/b>:.+ on line <b>\d+<\/b>/ },
  { name: 'Symfony debug page', re: /Symfony\\Component\\HttpKernel|sf-toolbar/ },
  { name: 'Java stack trace', re: /\bat (org|com|java|javax)\.[\w.$]+\([\w.]+:\d+\)/ },
  { name: 'Node.js stack trace', re: /\bat [\w.<>]+ \(\/[\w/.-]+\.js:\d+:\d+\)/ },
];

const J = (s) => { try { return JSON.parse(s); } catch { return null; } };
const notHtml = (r) => !/<html|<!doctype/i.test(r.body.slice(0, 600));
const fixBlock = 'Block public access to this path at the web server and remove the file from the web root.';

// Normalised fingerprint of a response body, used by the 404-baseline calibration so a
// "soft 404" page (a server that answers 200 with the same page for everything) does not
// turn every probe into a false positive.
const normBody = (s) => String(s == null ? '' : s).toLowerCase().replace(/[0-9a-f]{8,}/g, '').replace(/\d+/g, '#').replace(/\s+/g, ' ').trim().slice(0, 500);

// Before probing, learn how the target answers paths that certainly do not exist.
async function calibrate(origin) {
  const paths = ['/zzz-nonexistent-xyz123-' + Math.random().toString(36).slice(2, 8), '/Notexist-' + Math.random().toString(36).slice(2, 8) + '.js'];
  const base = { soft404: false, statuses: [], norms: [] };
  await pool(paths, 2, async (p) => {
    try {
      const r = await request(origin + p, { timeout: 8000, maxBytes: 40000, maxRedirects: 1 });
      base.statuses.push(r.status);
      base.norms.push(normBody(r.body));
      if (r.status === 200) base.soft404 = true;
    } catch { /* unreachable */ }
  });
  // A probe response that looks just like the not-found page is not a real hit.
  base.looksMissing = (r) => base.norms.some((n) => n && Math.abs(n.length - normBody(r.body).length) < 24 && normBody(r.body) === n);
  return base;
}

// Client-side code that was already downloaded for the page often names internal routes and
// API paths. Reading those strings is passive (the browser fetched the script); the scanner
// never calls the routes it finds.
const ROUTE_RE = /["'`](\/(?:api|rest|graphql|internal|admin|service|services|gateway|oauth2?|openid|auth|sso|token|users?|accounts?|tenants?|orgs?|webhooks?|v\d+)(?:\/[A-Za-z0-9_\-./:{}$]*)?)["'`]/g;
function extractRoutes(text) {
  const out = new Set();
  let m;
  ROUTE_RE.lastIndex = 0;
  while ((m = ROUTE_RE.exec(text)) && out.size < 400) {
    const p = m[1];
    if (p.length > 2 && p.length < 120 && !/\.(js|css|png|jpg|svg|woff2?|map|ico|gif|json)$/i.test(p)) out.add(p);
  }
  return out;
}

// Extra probes (active only): runtime config files and public API specifications. These often
// expose internal routes and client identifiers, so they are reported, not used.
const CONFIG_PATHS = ['/env.js', '/assets/env.js', '/config.js', '/__env.js', '/runtime-config.json', '/config.json'];
const SPEC_PATHS = ['/swagger.json', '/openapi.json', '/v3/api-docs', '/v2/api-docs', '/api-docs', '/swagger/v1/swagger.json', '/api/swagger.json'];
const CONFIG_KEYS = /\b(api[_-]?url|api[_-]?base|base[_-]?url|client[_-]?id|user[_-]?pool|cognito|tenant[_-]?id|issuer|authority|graphql|endpoint|aws[_-]?region|firebase|auth[_-]?domain)\b/i;

const PROBES = [
  { path: '/.git/HEAD', sev: 'critical', title: 'Git repository is downloadable', test: (r) => /^(ref: refs\/|[0-9a-f]{40}\s*$)/.test(r.body), detail: 'The full source code and history, often including credentials, can be reconstructed from /.git.', fix: 'Block access to /.git, remove it from the web root, and rotate any secrets that were ever committed.' },
  { path: '/.env', sev: 'critical', title: 'Environment file (.env) is public', test: (r) => notHtml(r) && (r.body.match(/^[A-Z][A-Z0-9_]{2,}\s*=/gm) || []).length >= 2, detail: 'Environment files usually hold database passwords and API keys.', fix: 'Remove .env from the web root, block dotfiles at the web server, and rotate every secret in the file.' },
  { path: '/.aws/credentials', sev: 'critical', title: 'AWS credentials file is public', test: (r) => /aws_access_key_id/i.test(r.body), fix: 'Remove the file, block dotfiles at the web server, and rotate the AWS keys immediately.' },
  { path: '/.svn/entries', sev: 'high', title: 'Subversion metadata is public', test: (r) => notHtml(r) && /^\d+\s|svn:/.test(r.body), fix: fixBlock },
  { path: '/.DS_Store', sev: 'low', title: '.DS_Store file reveals directory contents', test: (r) => r.buf.subarray(0, 8).includes('Bud1'), fix: fixBlock },
  { path: '/.htpasswd', sev: 'high', title: 'Password file (.htpasswd) is public', test: (r) => notHtml(r) && /^[^:\s<]+:(\$|\{SHA\})[\w$./+=]+/m.test(r.body), fix: fixBlock },
  { path: '/id_rsa', sev: 'critical', title: 'SSH private key is public', test: (r) => /BEGIN (RSA|OPENSSH|EC) PRIVATE KEY/.test(r.body), fix: 'Remove the key, block the path, and replace the key pair everywhere it is trusted.' },
  { path: '/.vscode/sftp.json', sev: 'critical', title: 'Editor deployment config with credentials is public', test: (r) => { const j = J(r.body); return !!(j && (j.host || j.password)); }, fix: fixBlock },
  { path: '/phpinfo.php', sev: 'high', title: 'phpinfo() page is public', phpinfo: true, test: (r) => /<title>phpinfo\(\)|PHP Version\s*<\/?[a-z]/i.test(r.body), detail: 'Reveals exact versions, paths, loaded modules and environment variables.', fix: 'Delete phpinfo/test scripts from production.' },
  { path: '/info.php', sev: 'high', title: 'phpinfo() page is public', phpinfo: true, test: (r) => /<title>phpinfo\(\)|PHP Version\s*<\/?[a-z]/i.test(r.body), fix: 'Delete phpinfo/test scripts from production.' },
  { path: '/server-status', sev: 'medium', title: 'Apache server-status is public', test: (r) => /Apache Server Status/i.test(r.body), detail: 'Shows live requests, client IPs and internal URLs.', fix: 'Restrict mod_status to localhost or disable it.' },
  { path: '/server-info', sev: 'medium', title: 'Apache server-info is public', test: (r) => /Apache Server Information/i.test(r.body), fix: 'Restrict mod_info to localhost or disable it.' },
  { path: '/wp-config.php.bak', sev: 'critical', title: 'WordPress config backup is public', test: (r) => /DB_PASSWORD/.test(r.body), fix: 'Delete backup copies of configuration files from the web root and rotate the database password.' },
  { path: '/wp-config.php~', sev: 'critical', title: 'WordPress config backup is public', test: (r) => /DB_PASSWORD/.test(r.body), fix: 'Delete backup copies of configuration files from the web root and rotate the database password.' },
  { path: '/config.php.bak', sev: 'high', title: 'Config backup file is public', test: (r) => /<\?php/.test(r.body), fix: 'Delete backup copies of configuration files from the web root and rotate the database password.' },
  { path: '/web.config', sev: 'high', title: 'web.config is downloadable', test: (r) => /<configuration[\s>]/i.test(r.body), fix: fixBlock },
  { path: '/backup.sql', sev: 'critical', title: 'Database dump is public', test: (r) => /(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)/.test(r.body), fix: 'Remove database dumps and archives from the web root; treat the data as breached.' },
  { path: '/dump.sql', sev: 'critical', title: 'Database dump is public', test: (r) => /(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)/.test(r.body), fix: 'Remove database dumps and archives from the web root; treat the data as breached.' },
  { path: '/backup.zip', sev: 'critical', title: 'Site backup archive is public', test: (r) => r.buf.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 3, 4])), fix: 'Remove database dumps and archives from the web root; treat the data as breached.' },
  { path: '/backup.tar.gz', sev: 'critical', title: 'Site backup archive is public', test: (r) => r.buf[0] === 0x1f && r.buf[1] === 0x8b, fix: 'Remove database dumps and archives from the web root; treat the data as breached.' },
  { path: '/composer.lock', sev: 'low', title: 'composer.lock is public', lock: 'composer', test: (r) => { const j = J(r.body); return !!(j && Array.isArray(j.packages)); }, detail: 'Lists every PHP dependency and exact version.', fix: 'Do not deploy dependency manifests into the public web root.', maxBytes: 3000000 },
  { path: '/package.json', sev: 'low', title: 'package.json is public', lock: 'npm', test: (r) => { const j = J(r.body); return !!(j && (j.dependencies || j.devDependencies || j.name)); }, fix: 'Do not deploy dependency manifests into the public web root.', maxBytes: 300000 },
  { path: '/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php', sev: 'high', title: 'PHPUnit eval-stdin.php is reachable (CVE-2017-9841)', confidence: 'medium', test: (r) => r.status === 200 && r.body.length < 200 && notHtml(r), detail: 'This development file executes arbitrary PHP sent to it and is mass-exploited.', fix: 'Remove development dependencies (vendor/phpunit) from production and block /vendor.' },
  { path: '/actuator/env', sev: 'critical', title: 'Spring Boot actuator /env is public', test: (r) => { const j = J(r.body); return !!(j && j.propertySources); }, detail: 'Exposes configuration and often credentials; frequently chained to remote code execution.', fix: 'Expose only /actuator/health publicly; put all other actuator endpoints behind authentication.' },
  { path: '/actuator', sev: 'medium', title: 'Spring Boot actuator index is public', test: (r) => { const j = J(r.body); return !!(j && j._links); }, fix: 'Expose only /actuator/health publicly; put all other actuator endpoints behind authentication.' },
  { path: '/phpmyadmin/', sev: 'medium', title: 'phpMyAdmin is reachable from the internet', test: (r) => /<title>[^<]*phpMyAdmin/i.test(r.body), fix: 'Restrict database admin tools to a VPN or IP allowlist.' },
  { path: '/adminer.php', sev: 'medium', title: 'Adminer is reachable from the internet', test: (r) => /<title>[^<]*Adminer/i.test(r.body), fix: 'Restrict database admin tools to a VPN or IP allowlist.' },
  { path: '/wp-json/wp/v2/users', sev: 'medium', title: 'WordPress usernames can be enumerated', test: (r) => { const j = J(r.body); return Array.isArray(j) && j.length > 0 && !!j[0].slug; }, evidence: (r) => (J(r.body) || []).slice(0, 5).map((u) => u.slug).join(', '), fix: 'Restrict the WordPress users REST endpoint to authenticated requests.' },
  { path: '/xmlrpc.php', sev: 'low', title: 'WordPress XML-RPC is enabled', test: (r) => /XML-RPC server accepts POST requests only/i.test(r.body), detail: 'Enables password brute-force amplification and pingback abuse.', fix: 'Disable xmlrpc.php unless a client requires it.' },
  { path: '/elmah.axd', sev: 'high', title: 'ELMAH error log is public', test: (r) => /Error Log for/i.test(r.body), fix: 'Require authentication for diagnostic handlers.' },
  { path: '/trace.axd', sev: 'high', title: 'ASP.NET trace viewer is public', test: (r) => /Application Trace/i.test(r.body), fix: 'Require authentication for diagnostic handlers.' },
  { path: '/storage/logs/laravel.log', sev: 'high', title: 'Laravel application log is public', test: (r) => /\[\d{4}-\d\d-\d\d[^\]]*\] \w+\.(ERROR|INFO|WARNING|DEBUG)/.test(r.body), fix: 'Point the web root at /public only; never serve the framework directory.' },
  { path: '/_profiler/', sev: 'high', title: 'Symfony profiler is public', test: (r) => /Symfony Profiler/i.test(r.body), fix: 'Disable debug mode and development tooling in production.' },
  { path: '/telescope', sev: 'high', title: 'Laravel Telescope is public', test: (r) => /<title>[^<]*Telescope/i.test(r.body), fix: 'Disable debug mode and development tooling in production.' },
  { path: '/debug/pprof/', sev: 'medium', title: 'Go pprof debug endpoint is public', test: (r) => /Types of profiles available/i.test(r.body), fix: 'Disable debug mode and development tooling in production.' },
  { path: '/crossdomain.xml', sev: 'low', title: 'crossdomain.xml allows every origin', test: (r) => /allow-access-from\s+domain=["']\*["']/i.test(r.body), fix: 'Remove crossdomain.xml or restrict it to trusted domains.' },
];

function scanSecrets(text, where, findings, seen) {
  for (const p of SECRET_PATTERNS) {
    const m = text.match(p.re);
    if (!m || seen.has(p.name + m[0])) continue;
    seen.add(p.name + m[0]);
    const masked = m[0].slice(0, 8) + '…' + m[0].slice(-3);
    findings.push(finding(C, p.sev, `${p.name} found in ${where.kind}`, {
      detail: p.note || 'Secrets in client-delivered code are readable by every visitor.',
      evidence: `${masked} in ${clip(where.url, 120)}`, confidence: p.sev === 'low' ? 'medium' : 'high', noisy: p.noisy,
      fix: 'Remove secrets from client-side code, rotate them, and keep them server-side only.',
    }));
  }
}

async function checkExposure(ctx) {
  const { target, main, opts } = ctx;
  const findings = [];
  const data = { probes: [], active: !!opts.active, notAssessed: [] };
  const origin = target.origin;
  const isHttps = target.protocol === 'https:';
  const pages = (ctx.browser && ctx.browser.pages) || [];
  const extra = (ctx.extraComponents = ctx.extraComponents || []);

  // --- error page disclosure (one harmless 404)
  try {
    const r = await request(`${origin}/safeweb-${Math.random().toString(36).slice(2, 10)}`, { timeout: 8000, maxBytes: 200000 });
    for (const d of DEBUG_PAGES) {
      if (d.re.test(r.body)) {
        findings.push(finding(C, 'high', `${d.name} exposed on errors`, {
          detail: 'Verbose error pages leak source paths, configuration and sometimes secrets, and some debuggers allow code execution.',
          evidence: clip((r.body.match(d.re) || [''])[0], 160), fix: 'Disable debug mode in production and serve a generic error page.',
        }));
        break;
      }
    }
    const banner = r.body.match(/(Apache\/[\d.]+[^<]{0,40}|nginx\/[\d.]+|Microsoft-IIS\/[\d.]+|Apache Tomcat\/[\d.]+)/);
    if (banner) {
      const m = banner[1].match(/^(.+?)\/([\d.]+)/);
      extra.push({ server: m[1].replace('Apache Tomcat', 'tomcat'), version: m[2], source: 'error page' });
      if (!/\d/.test(main.headers.server || '')) {
        findings.push(finding(C, 'low', 'Error page reveals server version', { evidence: clip(banner[1], 80), fix: 'Remove or genericise the Server, X-Powered-By and similar version headers.' }));
      }
    }
    if (/Whitelabel Error Page/.test(r.body)) data.springBoot = true;
  } catch { /* unreachable */ }

  // --- secrets in delivered code
  const seen = new Set();
  for (const p of pages) if (p.html) scanSecrets(p.html, { kind: 'page source', url: p.url }, findings, seen);
  if (!pages.length && main.body) scanSecrets(main.body, { kind: 'page source', url: target.href }, findings, seen);
  for (const s of (ctx.browser && ctx.browser.scripts) || []) {
    let h;
    try { h = new URL(s.url).hostname; } catch { continue; }
    if (ctx.isFirstParty(h)) scanSecrets(s.text, { kind: 'JavaScript file', url: s.url }, findings, seen);
  }

  // --- application & API harvesting (passive: read only what the page already shipped)
  const firstScripts = ((ctx.browser && ctx.browser.scripts) || []).filter((s) => { try { return ctx.isFirstParty(new URL(s.url).hostname); } catch { return false; } });
  const routes = new Set();
  const mapRefs = new Set();
  for (const p of pages) for (const s of (p.dom && p.dom.inline) || []) for (const r of extractRoutes(s)) routes.add(r);
  for (const s of firstScripts) {
    for (const r of extractRoutes(s.text)) routes.add(r);
    const mm = s.text.match(/\/\/[#@]\s*sourceMappingURL=([^\s'"]+)/);
    if (mm && !/^data:/.test(mm[1])) { try { mapRefs.add(new URL(mm[1], s.url).href); } catch { /* relative-only edge */ } }
  }
  const harvest = { routes: [], sourceMaps: [], apiSpecs: [], runtimeConfig: [], sourceMapRefs: mapRefs.size };
  if (routes.size) {
    findings.push(finding(C, 'info', `${routes.size} internal route${routes.size === 1 ? '' : 's'} named in client-side code`, {
      detail: 'JavaScript delivered to the browser references these paths. They are listed for your inventory and attack-surface map; the scanner does not call them.',
      evidence: [...routes].slice(0, 8).join(', '),
    }));
  }
  if (mapRefs.size && !opts.active) {
    findings.push(finding(C, 'info', `${mapRefs.size} source map${mapRefs.size === 1 ? '' : 's'} referenced by scripts`, {
      detail: 'Scripts point at .map files. Enable active probing to confirm whether they are downloadable — a public .map with sourcesContent exposes your original source.',
      evidence: [...mapRefs].slice(0, 4).map((u) => clip(u, 90)).join(', '),
    }));
  }

  // --- forms and mixed content
  for (const p of pages) {
    for (const f of (p.dom && p.dom.forms) || []) {
      if (!f.password && !f.card) continue;
      const what = f.password ? 'Password' : 'Payment-card';
      let a;
      try { a = new URL(f.action); } catch { continue; }
      if (a.protocol === 'http:') {
        findings.push(finding(C, 'high', `${what} form submits over unencrypted HTTP`, { evidence: `${clip(p.url, 100)} → ${clip(f.action, 100)}`, fix: 'Serve and submit all login and payment forms over HTTPS only.' }));
      } else if (!ctx.isFirstParty(a.hostname)) {
        findings.push(finding(C, 'medium', `${what} form posts to a different site`, { evidence: `${clip(p.url, 100)} → ${a.hostname}`, confidence: 'medium', detail: 'Legitimate for hosted login/payment providers; a red flag for phishing or skimmers otherwise.', fix: 'Confirm the form target is an intended identity or payment provider.' }));
      }
      if (f.password && f.method === 'get') {
        findings.push(finding(C, 'medium', 'Password form uses GET', { evidence: clip(p.url, 120), detail: 'Passwords end up in URLs, logs and browser history.', fix: 'Submit credentials with POST over HTTPS.' }));
      }
    }
  }
  if (isHttps && ctx.browser && ctx.browser.requests) {
    const mixed = ctx.browser.requests.filter((r) => r.url.startsWith('http://') && !r.nav && /^https:/.test(r.frame || ''));
    const active = mixed.filter((r) => ['script', 'stylesheet', 'xhr', 'fetch', 'document'].includes(r.type));
    if (active.length) {
      findings.push(finding(C, 'medium', `Mixed content: ${active.length} script/style/data request${active.length === 1 ? '' : 's'} over HTTP`, { evidence: active.slice(0, 3).map((r) => clip(r.url, 90)).join(' | '), fix: 'Load every sub-resource over HTTPS and add upgrade-insecure-requests to the CSP.' }));
    } else if (mixed.length) {
      findings.push(finding(C, 'low', `Mixed content: ${mixed.length} image/media request${mixed.length === 1 ? '' : 's'} over HTTP`, { evidence: mixed.slice(0, 3).map((r) => clip(r.url, 90)).join(' | '), fix: 'Load every sub-resource over HTTPS and add upgrade-insecure-requests to the CSP.' }));
    }
  }

  // --- well-known files (benign)
  const wk = await pool(['/robots.txt', '/.well-known/security.txt', '/security.txt'], 3, (p) => request(origin + p, { timeout: 7000, maxBytes: 60000, maxRedirects: 2 }));
  const robots = wk[0] && wk[0].status === 200 && notHtml(wk[0]) ? wk[0].body : '';
  if (robots) {
    const juicy = [...robots.matchAll(/^\s*Disallow:\s*(\S+)/gim)].map((m) => m[1]).filter((p) => /admin|backup|private|secret|config|\.git|\.env|internal|staging|dump|\.sql|wp-admin|cgi-bin/i.test(p));
    data.robotsInteresting = juicy.slice(0, 12);
    if (juicy.length) findings.push(finding(C, 'info', `robots.txt points at ${juicy.length} sensitive-looking path${juicy.length === 1 ? '' : 's'}`, { evidence: juicy.slice(0, 6).join(', '), detail: 'robots.txt is public; it should not be used to hide things.' }));
  }
  const sec = [wk[1], wk[2]].find((r) => r && r.status === 200 && /^contact:/im.test(r.body));
  data.securityTxt = !!sec;
  if (sec) findings.push(finding(C, 'pass', 'security.txt published'));
  else findings.push(finding(C, 'info', 'No security.txt', { fix: 'Publish /.well-known/security.txt so researchers know how to report issues.' }));

  // --- stack hints for exploit classes that cannot be confirmed from outside
  const hdr = `${main.headers.server || ''} ${main.headers['x-powered-by'] || ''}`;
  const cookies = (main.setCookie || []).join(';');
  if (/jsessionid/i.test(cookies) || /tomcat|jetty|servlet|jboss|wildfly|weblogic|websphere|coyote/i.test(hdr) || data.springBoot) {
    findings.push(finding(C, 'info', 'Java stack detected — verify Log4Shell and Spring4Shell patch level', {
      detail: 'Log4Shell (CVE-2021-44228) and Spring4Shell (CVE-2022-22965) cannot be confirmed without sending exploit payloads. Check server-side that log4j-core ≥ 2.17.1 and Spring Framework ≥ 5.3.18 / 5.2.20.',
      fix: 'Audit server-side Java dependencies (log4j-core, spring-beans) with a dependency scanner.', refs: ['CVE-2021-44228', 'CVE-2022-22965'],
    }));
  }
  data.notAssessed = [
    'Injection flaws (SQLi, command injection, SSTI), authentication and access-control bugs — these need authorised, interactive testing.',
    'Log4Shell / Spring4Shell / deserialisation — need out-of-band exploit payloads, which this scanner never sends.',
    'Server-side processes — only the hosting provider can trace them; this tool traces the browser processes a page spawns.',
  ];

  // --- active probes
  if (opts.active) {
    // Baseline "404" calibration before any fuzzing: learn the target's not-found behaviour.
    const base = await calibrate(origin);
    data.calibration = { soft404: base.soft404, statuses: base.statuses };
    if (base.soft404) {
      findings.push(finding(C, 'info', 'Server answers 200 for non-existent paths (soft 404)', {
        detail: 'The target returns a page instead of 404 for unknown paths. Probe hits are confirmed by content signature and compared against this baseline to suppress false positives.',
      }));
    }
    const configProbes = CONFIG_PATHS.map((path) => ({
      path, sev: 'medium', runtimeconfig: true, confidence: 'medium', title: 'Runtime configuration file is public',
      test: (r) => notHtml(r) && r.body.length < 40000 && CONFIG_KEYS.test(r.body),
      evidence: (r) => { const f = []; const re = new RegExp(CONFIG_KEYS.source, 'gi'); let m; while ((m = re.exec(r.body)) && f.length < 20) f.push(m[0].toLowerCase()); return [...new Set(f)].slice(0, 10).join(', '); },
      detail: 'Front-end runtime config often exposes API endpoints, client IDs, cloud regions and user-pool identifiers.',
      fix: 'Serve runtime config only to authenticated users, or keep only non-sensitive values in it.',
    }));
    const specProbes = SPEC_PATHS.map((path) => ({
      path, sev: 'low', apispec: true, confidence: 'medium', title: 'Public API specification (OpenAPI/Swagger)',
      test: (r) => { const j = J(r.body); return !!(j && (j.swagger || j.openapi) && j.paths); },
      evidence: (r) => { const j = J(r.body) || {}; return `${Object.keys(j.paths || {}).length} endpoints documented` + (j.info && j.info.title ? ` · ${clip(j.info.title, 40)}` : ''); },
      detail: 'A machine-readable map of every API endpoint, parameter and schema is downloadable without authentication.',
      fix: 'If this API is internal, require authentication to read its specification.',
    }));
    const ALL_PROBES = PROBES.concat(configProbes, specProbes);
    const res = await pool(ALL_PROBES, 5, async (p) => {
      const r = await request(origin + p.path, { timeout: 8000, maxBytes: p.maxBytes || 30000, maxRedirects: 1 });
      return { p, r };
    });
    for (const x of res) {
      if (!x || !x.r) continue;
      const { p, r } = x;
      let hit = false;
      try { hit = r.status === 200 && !!p.test(r) && !base.looksMissing(r); } catch { hit = false; }
      data.probes.push({ path: p.path, status: r.status, exposed: hit });
      if (!hit) continue;
      findings.push(finding(C, p.sev, p.title, {
        detail: p.detail || '', evidence: `GET ${p.path} → 200` + (p.evidence ? ` · ${clip(p.evidence(r), 120)}` : ''),
        confidence: p.confidence || 'high', fix: p.fix,
      }));
      if (p.phpinfo) {
        const v = r.body.match(/PHP Version\s*(?:<[^>]+>\s*)*(\d+\.\d+\.\d+)/i);
        if (v) extra.push({ server: 'php', version: v[1], source: 'phpinfo page' });
      }
      if (p.lock === 'composer') {
        for (const pk of (J(r.body).packages || []).slice(0, 60)) {
          if (pk.name && pk.version) extra.push({ key: 'composer:' + pk.name, name: pk.name, version: String(pk.version).replace(/^v/, ''), type: 'library', ecosystem: 'Packagist', pkg: pk.name, source: 'exposed composer.lock', confidence: 'high' });
        }
      }
      if (p.lock === 'npm') {
        const deps = (J(r.body) || {}).dependencies || {};
        for (const [name, range] of Object.entries(deps).slice(0, 60)) {
          const v = String(range).match(/^\d+\.\d+\.\d+$/);
          if (v) extra.push({ key: 'npmdep:' + name, name, version: v[0], type: 'library', ecosystem: 'npm', pkg: name, source: 'exposed package.json', confidence: 'medium' });
        }
      }
      if (p.runtimeconfig) {
        harvest.runtimeConfig.push({ path: p.path });
        for (const rt of extractRoutes(r.body)) routes.add(rt);
      }
      if (p.apispec) {
        const j = J(r.body) || {};
        const specPaths = Object.keys(j.paths || {});
        harvest.apiSpecs.push({ path: p.path, endpoints: specPaths.length, title: (j.info && j.info.title) || null });
        for (const sp of specPaths.slice(0, 200)) routes.add(sp);
      }
    }

    // Source maps: fetch the referenced .map files (read-only) to confirm they are downloadable.
    if (mapRefs.size) {
      const maps = await pool([...mapRefs].slice(0, 8), 4, (u) => request(u, { timeout: 8000, maxBytes: 4000000, maxRedirects: 1 }).catch(() => null));
      for (const r of maps) {
        if (!r || r.status !== 200) continue;
        const j = J(r.body);
        if (!j) continue;
        const hasSrc = Array.isArray(j.sourcesContent) && j.sourcesContent.some(Boolean);
        const sources = (j.sources || []).map((s) => String(s).replace(/^webpack:\/\/\/?/, '').replace(/^\.\//, ''));
        harvest.sourceMaps.push({ url: r.url, sources: sources.length, sourcesContent: hasSrc });
        data.probes.push({ path: '(source map) ' + clip(r.url.replace(origin, ''), 80), status: 200, exposed: true });
        for (const s of sources) { const mm = s.match(/\/((?:api|src|app|internal|server|routes?)\/[^?'"]+)/i); if (mm) routes.add('/' + mm[1]); }
      }
      const leaky = harvest.sourceMaps.filter((m) => m.sourcesContent);
      if (leaky.length) {
        findings.push(finding(C, 'medium', `Source maps expose application source code (${leaky.length})`, {
          detail: 'The .map files embed your original, unminified source (sourcesContent) — revealing logic, comments, internal paths and sometimes secrets.',
          evidence: leaky.slice(0, 3).map((m) => clip(m.url, 90)).join(', '),
          fix: 'Do not deploy .map files with sourcesContent to production, or restrict them to authenticated users.',
        }));
      } else if (harvest.sourceMaps.length) {
        findings.push(finding(C, 'low', `Source maps are downloadable (${harvest.sourceMaps.length})`, {
          detail: 'They reveal the source file layout even though the code itself is not embedded.',
          evidence: harvest.sourceMaps.slice(0, 3).map((m) => clip(m.url, 90)).join(', '),
          fix: 'Restrict .map files to authenticated users if the file layout is sensitive.',
        }));
      }
    }
    // dangerous HTTP methods
    try {
      const o = await request(origin + '/', { method: 'OPTIONS', timeout: 7000, maxBytes: 2000, maxRedirects: 0 });
      const allow = (o.headers.allow || '').toUpperCase();
      const bad = ['PUT', 'DELETE', 'TRACE', 'CONNECT', 'PROPFIND'].filter((m) => allow.split(/[,\s]+/).includes(m));
      data.methods = allow;
      if (bad.length) findings.push(finding(C, 'low', `Server advertises risky HTTP methods (${bad.join(', ')})`, { evidence: `Allow: ${allow}`, confidence: 'medium', fix: 'Disable HTTP methods the application does not need (TRACE, PUT, DELETE, WebDAV).' }));
    } catch { /* ignore */ }
    // directory listings on folders the site itself references
    const dirs = new Set();
    for (const r of (ctx.browser && ctx.browser.requests) || []) {
      try {
        const u = new URL(r.url);
        if (u.origin !== origin) continue;
        const d = u.pathname.replace(/[^/]*$/, '');
        if (d !== '/' && dirs.size < 6) dirs.add(d);
      } catch { /* bad url */ }
    }
    const listed = [];
    await pool([...dirs], 3, async (d) => {
      const r = await request(origin + d, { timeout: 7000, maxBytes: 20000, maxRedirects: 1 });
      const hit = r.status === 200 && !base.looksMissing(r) && /<title>Index of \/|Directory listing for \/|\[To Parent Directory\]/i.test(r.body);
      data.probes.push({ path: d, status: r.status, exposed: hit });
      if (hit) listed.push(d);
    });
    if (listed.length) findings.push(finding(C, 'medium', `Directory listing enabled (${listed.length} folder${listed.length === 1 ? '' : 's'})`, { evidence: listed.join(', '), fix: 'Disable automatic directory indexes (Options -Indexes / autoindex off).' }));
    if (!data.probes.some((p) => p.exposed)) findings.push(finding(C, 'pass', `${data.probes.length} sensitive paths probed — none exposed`));
  } else {
    findings.push(finding(C, 'info', 'Active probes were not run', {
      detail: 'Checks for exposed files (/.git, /.env, backups, phpinfo, admin panels, runtime config, API specs…) only run when active probing is enabled for a site you are authorised to test.',
    }));
  }

  harvest.routes = [...routes].slice(0, 300);
  data.harvest = harvest;
  ctx.discoveredEndpoints = harvest.routes;
  if (harvest.apiSpecs.length) {
    const total = harvest.apiSpecs.reduce((n, s) => n + s.endpoints, 0);
    ctx.notes = (ctx.notes || []).concat(`${harvest.apiSpecs.length} API spec(s), ${total} documented endpoints`);
  }

  return { findings, data };
}

module.exports = { checkExposure, PROBES };
