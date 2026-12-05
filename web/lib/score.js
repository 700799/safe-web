// Scoring + noise reduction, shared by the UI. Mirrors the scanner's site/score.js (ESM here).
'use strict';

export const CATEGORIES = [
  { id: 'transport', name: 'Transport & TLS', blurb: 'HTTPS, certificate, protocol versions, HSTS' },
  { id: 'dns', name: 'DNS & Domain', blurb: 'Records, email spoofing protection, domain age' },
  { id: 'headers', name: 'Headers & Cookies', blurb: 'Browser security policy and cookie flags' },
  { id: 'sbom', name: 'Software Inventory', blurb: 'Detected components, outdated and end-of-life software' },
  { id: 'cves', name: 'Known CVEs', blurb: 'Vulnerabilities the detected versions are susceptible to' },
  { id: 'callouts', name: 'Call-outs', blurb: 'Every third-party host the page talks to' },
  { id: 'ads', name: 'Ads & Trackers', blurb: 'Ad networks, malvertising signals, tracking' },
  { id: 'runtime', name: 'Runtime & Processes', blurb: 'Activity over time, spawned processes, risky behaviour' },
  { id: 'exposure', name: 'Exposure & Exploits', blurb: 'Leaked files, debug pages, exploit-class indicators' },
];

const WEIGHT = { critical: 30, high: 14, medium: 6, low: 2, info: 0, pass: 0 };
const CONF = { high: 1, medium: 0.7, low: 0.3 };
export const RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1, pass: 0 };
const CATEGORY_CAP = 45;

export function isNoise(f) {
  if (f.severity === 'pass') return false;
  if (f.ai && (f.ai.decision === 'likely_false_positive' || f.ai.decision === 'low_value')) return true;
  if (typeof f.noisy === 'boolean') return f.noisy;
  return f.severity === 'info' || f.confidence === 'low';
}

export function visible(findings, reduceNoise) {
  return reduceNoise ? (findings || []).filter((f) => !isNoise(f)) : (findings || []);
}

export function band(score) {
  if (score >= 90) return { key: 'clear', label: 'Clear' };
  if (score >= 75) return { key: 'fair', label: 'Fair' };
  if (score >= 55) return { key: 'change', label: 'Change' };
  if (score >= 35) return { key: 'rain', label: 'Rain' };
  return { key: 'stormy', label: 'Stormy' };
}

export function compute(findings, reduceNoise) {
  const list = visible(findings || [], !!reduceNoise);
  const cats = {};
  CATEGORIES.forEach((c) => { cats[c.id] = { id: c.id, penalty: 0, worst: 'pass', counts: {}, total: 0 }; });
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, pass: 0 };
  list.forEach((f) => {
    const c = cats[f.category];
    if (!c) return;
    counts[f.severity] = (counts[f.severity] || 0) + 1;
    c.counts[f.severity] = (c.counts[f.severity] || 0) + 1;
    if (f.severity !== 'pass') c.total++;
    if (RANK[f.severity] > RANK[c.worst]) c.worst = f.severity;
    c.penalty += (WEIGHT[f.severity] || 0) * (CONF[f.confidence] || 1);
  });
  let total = 0;
  Object.keys(cats).forEach((k) => {
    cats[k].penalty = Math.min(CATEGORY_CAP, cats[k].penalty);
    cats[k].score = Math.max(0, Math.round(100 - (cats[k].penalty / CATEGORY_CAP) * 100));
    total += cats[k].penalty;
  });
  let score = Math.max(0, Math.round(100 - total));
  const hardCritical = list.some((f) => f.severity === 'critical' && f.confidence !== 'low');
  if (hardCritical) score = Math.min(score, 40);
  return { score, band: band(score), counts, categories: cats };
}

export function recommendations(findings, reduceNoise) {
  const groups = {};
  visible(findings || [], !!reduceNoise).forEach((f) => {
    if (!f.fix || f.severity === 'pass') return;
    const g = groups[f.fix] || (groups[f.fix] = { fix: f.fix, severity: f.severity, categories: [], findings: [], weight: 0 });
    if (RANK[f.severity] > RANK[g.severity]) g.severity = f.severity;
    if (g.categories.indexOf(f.category) < 0) g.categories.push(f.category);
    g.findings.push(f.title);
    g.weight += (WEIGHT[f.severity] || 0.5) * (CONF[f.confidence] || 1);
  });
  return Object.keys(groups).map((k) => groups[k]).sort((a, b) => RANK[b.severity] - RANK[a.severity] || b.weight - a.weight);
}
