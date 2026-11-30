'use strict';
// Writes scan results as the static JSON API served by GitHub Pages:
//   api/index.json                      list of every scanned site (summaries)
//   api/sites/<host>/latest.json        full report
//   api/sites/<host>/summary.json       score, counts, verdict
//   api/sites/<host>/sbom.json          CycloneDX 1.5
//   api/sites/<host>/history.json       score + call-out history across scans
//   api/sites/<host>/badge.svg          embeddable barometer badge
//   api/sites/<host>/screenshot.jpg
const fs = require('node:fs');
const path = require('node:path');
const { toCycloneDx } = require('./checks/fingerprint');

const slug = (host) => String(host).toLowerCase().replace(/:/g, '_').replace(/[^a-z0-9._-]/g, '-').replace(/^\.+/, '').slice(0, 120) || 'unknown';
const readJson = (file, fallback) => { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; } };
const writeJson = (file, obj, pretty) => fs.writeFileSync(file, JSON.stringify(obj, null, pretty ? 2 : 0) + '\n');

const BAND_COLOR = { clear: '#1a7f4b', fair: '#4d8b2f', change: '#a87a00', rain: '#c2570c', stormy: '#b42318' };

function badge(score, band) {
  const right = `${score} · ${band.label}`;
  const lw = 62, rw = 22 + right.length * 6.4;
  const esc = (s) => s.replace(/[<&>]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;' }[c]));
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${lw + rw}" height="20" role="img" aria-label="safe-web: ${esc(right)}">
<rect width="${lw + rw}" height="20" rx="3" fill="#30363d"/><rect x="${lw}" width="${rw}" height="20" rx="3" fill="${BAND_COLOR[band.key]}"/><rect x="${lw}" width="4" height="20" fill="${BAND_COLOR[band.key]}"/>
<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11"><text x="8" y="14">safe-web</text><text x="${lw + 8}" y="14">${esc(right)}</text></g></svg>\n`;
}

function summarise(r) {
  return {
    host: r.host, url: r.url, finishedAt: r.finishedAt, score: r.score.all, scoreReduced: r.score.reduced,
    band: r.score.band.label, bandReduced: r.score.bandReduced.label, counts: r.score.counts,
    speed: r.speed && r.speed.score != null ? r.speed.score : null,
    components: (r.categories.sbom.data.components || []).length,
    cves: (r.categories.cves.data.cves || []).length,
    thirdPartyHosts: (r.thirdPartyHosts || []).length,
    verdict: (r.ai && r.ai.verdict) || null, pagesScanned: (r.pages || []).length || 1, activeProbes: !!r.options.active,
  };
}

function previous(outDir, host) {
  const hist = readJson(path.join(outDir, 'sites', slug(host), 'history.json'), null);
  return hist && hist.scans && hist.scans.length ? hist.scans[hist.scans.length - 1] : null;
}

function publish(outDir, result) {
  const dir = path.join(outDir, 'sites', slug(result.host));
  fs.mkdirSync(dir, { recursive: true });
  const shot = result._screenshot;
  const report = { ...result };
  delete report._screenshot;
  report.screenshot = shot ? 'screenshot.jpg' : null;
  if (shot) fs.writeFileSync(path.join(dir, 'screenshot.jpg'), Buffer.from(shot, 'base64'));
  writeJson(path.join(dir, 'latest.json'), report);
  const summary = summarise(result);
  writeJson(path.join(dir, 'summary.json'), summary, true);
  writeJson(path.join(dir, 'sbom.json'), toCycloneDx(result), true);
  if (result.graph) writeJson(path.join(dir, 'graph.json'), result.graph, true);
  fs.writeFileSync(path.join(dir, 'badge.svg'), badge(result.score.reduced, result.score.bandReduced));

  const histFile = path.join(dir, 'history.json');
  const hist = readJson(histFile, { host: result.host, scans: [] });
  hist.scans.push({
    finishedAt: result.finishedAt, score: result.score.all, scoreReduced: result.score.reduced, speed: summary.speed, counts: result.score.counts,
    thirdPartyHosts: result.thirdPartyHosts || [],
    components: (result.categories.sbom.data.components || []).filter((c) => c.version).map((c) => `${c.name}@${c.version}`),
  });
  hist.scans = hist.scans.slice(-90);
  writeJson(histFile, hist);

  const indexFile = path.join(outDir, 'index.json');
  const index = readJson(indexFile, { sites: [] });
  index.sites = [summary, ...index.sites.filter((s) => s.host !== result.host)].slice(0, 2000);
  index.updated = result.finishedAt;
  index.schema = 1;
  writeJson(indexFile, index, true);
  return { dir, summary };
}

module.exports = { publish, previous, slug, summarise, badge };
