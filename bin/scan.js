#!/usr/bin/env node
'use strict';
// safe-web scanner CLI.
//   node bin/scan.js <url> [more urls…] [--file targets.txt] [--spider 10] [--observe 20]
//                    [--active] [--no-ai] [--out site/api] [--json] [--fail-under 60]
const fs = require('node:fs');
const path = require('node:path');
const { scan } = require('../lib/scan');
const { publish, previous } = require('../lib/publish');
const Score = require('../site/score.js');

function parseArgs(argv) {
  const a = { urls: [], spider: 1, observe: 15, active: false, ai: true, out: null, json: false, failUnder: null };
  for (let i = 0; i < argv.length; i++) {
    const x = argv[i];
    const next = () => argv[++i];
    if (x === '--spider') a.spider = +next();
    else if (x === '--observe') a.observe = +next();
    else if (x === '--active') a.active = true;
    else if (x === '--no-ai') a.ai = false;
    else if (x === '--out') a.out = next();
    else if (x === '--json') a.json = true;
    else if (x === '--fail-under') a.failUnder = +next();
    else if (x === '--file') {
      const f = next();
      if (fs.existsSync(f)) for (const l of fs.readFileSync(f, 'utf8').split('\n')) { const s = l.replace(/#.*/, '').trim(); if (s) a.urls.push(s); }
    } else if (x === '--help' || x === '-h') a.help = true;
    else if (x.startsWith('--')) throw new Error(`Unknown option ${x}`);
    else a.urls.push(x);
  }
  return a;
}

const SEV = { critical: 'CRIT', high: 'HIGH', medium: 'MED ', low: 'LOW ', info: 'INFO', pass: ' OK ' };

function printReport(r) {
  const w = (s = '') => process.stdout.write(s + '\n');
  w();
  w(`${r.host} — barometer ${r.score.all}/100 (${r.score.band.label}), noise-reduced ${r.score.reduced}/100 (${r.score.bandReduced.label})`);
  if (r.speed && r.speed.score != null) w(`Speed ${r.speed.score}/100 (${r.speed.grade})`);
  if (r.ai && r.ai.status === 'ok') w(`Model verdict (${r.ai.model}): ${r.ai.verdict || 'n/a'} — ${r.ai.summary}`);
  for (const c of Score.CATEGORIES) {
    const fs_ = r.findings.filter((f) => f.category === c.id);
    w();
    w(`── ${c.name} ${'─'.repeat(Math.max(2, 58 - c.name.length))}`);
    for (const f of fs_) {
      const tag = Score.isNoise(f) ? ' (noise)' : '';
      w(`  [${SEV[f.severity]}] ${f.title}${tag}`);
    }
    if (!fs_.length) w('  (nothing reported)');
  }
  const recs = Score.recommendations(r.findings, true).slice(0, 10);
  if (recs.length) {
    w();
    w('── Recommendations ' + '─'.repeat(42));
    recs.forEach((x, i) => w(`  ${i + 1}. [${SEV[x.severity].trim()}] ${x.fix}`));
  }
  w();
}

async function main() {
  const a = parseArgs(process.argv.slice(2));
  if (a.help || !a.urls.length) {
    process.stdout.write(fs.readFileSync(__filename, 'utf8').split('\n').slice(2, 6).map((l) => l.replace(/^\/\/ ?/, '')).join('\n') + '\n');
    process.exit(a.help ? 0 : 1);
  }
  const out = a.out ? path.resolve(a.out) : null;
  let worst = 100;
  let failed = 0;
  for (const u of a.urls) {
    try {
      const r = await scan(u, {
        spider: a.spider, observeSeconds: a.observe, active: a.active, ai: a.ai,
        previous: out ? (host) => previous(out, host) : null,
        onProgress: (m) => process.stderr.write(`[${new Date().toISOString().slice(11, 19)}] ${m}\n`),
      });
      worst = Math.min(worst, r.score.reduced);
      if (out) {
        const p = publish(out, r);
        process.stderr.write(`Published ${path.relative(process.cwd(), p.dir)}\n`);
      }
      if (a.json) { const c = { ...r }; delete c._screenshot; process.stdout.write(JSON.stringify(c, null, 2) + '\n'); } else printReport(r);
    } catch (e) {
      failed++;
      process.stderr.write(`Scan of ${u} failed: ${e.message}\n`);
    }
  }
  if (failed === a.urls.length) process.exit(2);
  if (a.failUnder != null && worst < a.failUnder) process.exit(3);
}

main().catch((e) => { process.stderr.write(e.stack + '\n'); process.exit(2); });
