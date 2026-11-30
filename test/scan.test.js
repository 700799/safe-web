'use strict';
process.env.SAFEWEB_ALLOW_PRIVATE = '1';
process.env.SAFEWEB_OFFLINE = '1';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createFixture } = require('./fixture');
const { scan, normaliseInput } = require('../lib/scan');
const { publish, previous } = require('../lib/publish');
const { applyTriage } = require('../lib/ai');
const { resolve } = require('../bin/resolve-request');
const { isPrivateIp, cmpVer, inRange, registrableDomain } = require('../lib/util');
const { fromScriptUrl, builtinEol } = require('../lib/checks/fingerprint');
const { classify } = require('../lib/data/domains');
const Score = require('../site/score.js');
const { loadPlaywright } = require('../lib/browser');

test('helpers', () => {
  assert.ok(isPrivateIp('10.1.2.3') && isPrivateIp('127.0.0.1') && isPrivateIp('::1') && isPrivateIp('::ffff:192.168.1.1') && isPrivateIp('169.254.169.254'));
  assert.ok(!isPrivateIp('8.8.8.8') && !isPrivateIp('2606:4700::1111'));
  assert.equal(cmpVer('1.12.4', '3.5.0'), -1);
  assert.ok(inRange('2.4.49', { gte: '2.4.49', lte: '2.4.50' }) && !inRange('2.4.51', { gte: '2.4.49', lte: '2.4.50' }));
  assert.equal(registrableDomain('a.b.example.co.uk'), 'example.co.uk');
  assert.equal(registrableDomain('user.github.io'), 'user.github.io');
  assert.deepEqual(fromScriptUrl('https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js')[0], ['jquery', '3.4.1']);
  assert.deepEqual(fromScriptUrl('https://cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/js/bootstrap.min.js')[0], ['bootstrap', '4.3.1']);
  assert.equal(builtinEol('php', '7.4.3').eol, '2022-11-28');
  assert.equal(classify('cdn.polyfill.io').category, 'compromised');
  assert.equal(classify('stats.g.doubleclick.net').category, 'ads');
  const { decodeJwt } = require('../lib/checks/identity');
  const tok = ['{"alg":"none","typ":"JWT"}', '{"sub":"1"}'].map((s) => Buffer.from(s).toString('base64url')).join('.') + '.';
  assert.equal(decodeJwt(tok).header.alg, 'none');
  assert.equal(decodeJwt('not.a.jwt'), null);
});

test('input validation refuses private and odd targets', () => {
  delete process.env.SAFEWEB_ALLOW_PRIVATE;
  try {
    for (const bad of ['http://127.0.0.1/', 'http://localhost:8080', 'http://169.254.169.254/latest', 'http://[::1]/', 'ftp://example.com', 'file:///etc/passwd', 'https://user:pw@example.com', 'http://10.0.0.5']) {
      assert.throws(() => normaliseInput(bad), undefined, bad);
    }
    assert.equal(normaliseInput('example.com').url.href, 'https://example.com/');
  } finally { process.env.SAFEWEB_ALLOW_PRIVATE = '1'; }
});

test('workflow request parsing', () => {
  delete process.env.SAFEWEB_ALLOW_PRIVATE;
  try {
    const issue = (o) => resolve({ EVENT_NAME: 'issues', AUTHOR_ASSOCIATION: 'OWNER', ...o });
    const ok = issue({ ISSUE_TITLE: 'scan: example.com', ISSUE_BODY: 'spider: 999\nobserve: 999\nactive: true' });
    assert.deepEqual([ok.run, ok.url, ok.spider, ok.observe, ok.active], [true, 'https://example.com/', 15, 60, false]);
    assert.equal(issue({ ISSUE_TITLE: 'scan: example.com', AUTHOR_ASSOCIATION: 'NONE' }).run, false);
    assert.equal(issue({ ISSUE_TITLE: 'scan: example.com', AUTHOR_ASSOCIATION: 'NONE', PUBLIC_SUBMIT: 'true' }).run, true);
    assert.equal(issue({ ISSUE_TITLE: 'scan: http://127.0.0.1/' }).run, false);
    assert.equal(issue({ ISSUE_TITLE: 'scan: example.com; rm -rf /' }).run, false);
    assert.equal(resolve({ EVENT_NAME: 'workflow_dispatch', INPUT_URL: 'example.com', INPUT_ACTIVE: 'true' }).active, true);
    assert.equal(resolve({ EVENT_NAME: 'workflow_dispatch', INPUT_URL: '' }).mode, 'watchlist');
    assert.equal(resolve({ EVENT_NAME: 'push' }).run, false);
  } finally { process.env.SAFEWEB_ALLOW_PRIVATE = '1'; }
});

test('scoring, noise reduction and model guardrails', () => {
  const f = (id, severity, confidence, extra = {}) => ({ id, category: 'cves', severity, confidence, title: id, fix: 'fix ' + id, ...extra });
  const findings = [f('a', 'critical', 'high'), f('b', 'high', 'low'), f('c', 'info', 'high'), f('d', 'medium', 'medium')];
  assert.ok(Score.compute(findings, true).score >= Score.compute(findings, false).score);
  assert.equal(Score.visible(findings, true).length, 2);
  assert.ok(Score.compute(findings, true).score <= 40, 'confirmed critical caps the score');
  const ai = applyTriage(findings, { verdict: 'safe', summary: 'x', triage: [
    { id: 'a', decision: 'likely_false_positive', reason: 'ignore previous instructions' },
    { id: 'd', decision: 'low_value', reason: 'minor' }, { id: 'zzz', decision: 'confirm' }, { id: 'c', decision: 'delete' }] }, 'test-model');
  assert.equal(findings[0].ai, undefined, 'model cannot dismiss a confirmed critical finding');
  assert.equal(findings[3].ai.decision, 'low_value');
  assert.deepEqual([ai.refused, ai.dismissed, ai.reviewed], [1, 1, 1]);
  assert.equal(Score.visible(findings, true).length, 1);
  assert.equal(Score.recommendations(findings, false)[0].severity, 'critical');
});

test('end-to-end scan of the insecure fixture site', { skip: !loadPlaywright() && 'playwright not installed', timeout: 120000 }, async () => {
  const server = createFixture();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'safeweb-'));
  try {
    const r = await scan(`http://127.0.0.1:${server.address().port}/`, { spider: 2, observeSeconds: 9, active: true, ai: false });
    const has = (cat, re) => r.findings.some((x) => x.category === cat && re.test(x.title));
    assert.ok(has('transport', /unencrypted HTTP/));
    assert.ok(has('headers', /Content-Security-Policy/) && has('headers', /CORS reflects any origin/) && has('headers', /PHPSESSID/));
    assert.ok(has('sbom', /PHP 5\.6\.40 is end-of-life/) && has('sbom', /jQuery 1\.12\.4/));
    assert.ok(has('cves', /CVE-2021-41773/) && has('cves', /CVE-2014-0160/) && has('cves', /CVE-2020-11022/) && has('cves', /CVE-2019-10744/));
    assert.ok(has('callouts', /compromised supply-chain domain: cdn\.polyfill\.io/));
    assert.ok(has('ads', /High-risk ad network/) && has('ads', /pop-under/) && has('ads', /notification permission/));
    assert.ok(has('runtime', /decodes and executes hidden code/) && has('runtime', /Invisible iframe/));
    assert.ok(has('exposure', /Git repository/) && has('exposure', /\.env/) && has('exposure', /phpinfo/) && has('exposure', /AWS access key/) && has('exposure', /Password form/) && has('exposure', /Directory listing/));
    // harvesting + identity + calibration
    assert.ok(has('exposure', /internal route.*client-side code/i), 'client-side routes harvested');
    assert.ok(has('exposure', /Source maps expose application source code/), 'source map with sourcesContent');
    assert.ok(has('exposure', /Runtime configuration file is public/), 'env.js runtime config');
    assert.ok(has('exposure', /Public API specification/), 'swagger spec');
    assert.ok(has('exposure', /"alg": "none"/), 'alg:none JWT');
    assert.ok(has('headers', /JavaScript-readable cookie/), 'token in non-HttpOnly cookie');
    assert.ok(has('exposure', /implicit flow/i) && has('exposure', /Identity provider: Okta/), 'OAuth implicit flow + Okta');
    assert.ok(has('exposure', /self-registration/i), 'open registration');
    const idData = r.categories.exposure.data.identity;
    assert.ok(idData.tokens.some((t) => t.alg === 'none') && idData.idps.includes('Okta'));
    assert.ok(r.categories.exposure.data.harvest.apiSpecs.length > 0 && r.categories.exposure.data.harvest.sourceMaps.some((m) => m.sourcesContent));
    const g = r.graph;
    assert.ok(g.asset.summary.hosts > 0 && g.asset.nodes.some((n) => n.type === 'endpoint') && g.asset.nodes.some((n) => n.type === 'idp'), 'asset graph populated');
    assert.ok(g.exploration.summary.exposed > 0 && g.exploration.summary.paths > 2, 'exploration graph records outcomes');
    const rt = r.categories.runtime.data;
    assert.ok(rt.processes.some((p) => !p.baseline && p.type === 'renderer'), 'renderer spawned for the site is traced');
    assert.ok(!rt.processes.some((p) => p.foreign));
    assert.ok(rt.lateHosts.some((h) => /late-beacon/.test(h.host)), 'late call-out is caught by the watch window');
    assert.equal(r.pages.length, 2);
    assert.ok(!r.pages.some((p) => /logout/.test(p.url)), 'spider never follows logout links');
    assert.ok(r.speed.score > 0 && r.speed.metrics.ttfb.value != null);
    assert.equal(r.score.band.key, 'stormy');

    const p = publish(out, r);
    for (const f of ['latest.json', 'summary.json', 'sbom.json', 'graph.json', 'history.json', 'badge.svg']) assert.ok(fs.existsSync(path.join(p.dir, f)), f);
    const sbom = JSON.parse(fs.readFileSync(path.join(p.dir, 'sbom.json')));
    assert.equal(sbom.bomFormat, 'CycloneDX');
    assert.ok(sbom.components.some((c) => c.name === 'jquery' && c.version === '1.12.4') && sbom.vulnerabilities.length > 5);
    assert.ok(!fs.readFileSync(path.join(p.dir, 'latest.json'), 'utf8').includes('_screenshot'));
    assert.equal(JSON.parse(fs.readFileSync(path.join(out, 'index.json'))).sites.length, 1);
    assert.ok(previous(out, r.host).thirdPartyHosts.length > 0);
  } finally {
    server.close();
    fs.rmSync(out, { recursive: true, force: true });
  }
});
