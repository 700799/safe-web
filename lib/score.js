// Scoring shared by the scanner (Node) and the web app (browser).
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SafeWebScore = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var CATEGORIES = [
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

  var WEIGHT = { critical: 30, high: 14, medium: 6, low: 2, info: 0, pass: 0 };
  var CONF = { high: 1, medium: 0.7, low: 0.3 };
  var RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1, pass: 0 };
  var CATEGORY_CAP = 45;

  // A finding is "noise" when it is informational, low-confidence, explicitly marked noisy
  // by the scanner, or dismissed by the triage model.
  function isNoise(f) {
    if (f.severity === 'pass') return false;
    if (f.ai && (f.ai.decision === 'likely_false_positive' || f.ai.decision === 'low_value')) return true;
    if (typeof f.noisy === 'boolean') return f.noisy;
    return f.severity === 'info' || f.confidence === 'low';
  }

  function visible(findings, reduceNoise) {
    return reduceNoise ? findings.filter(function (f) { return !isNoise(f); }) : findings;
  }

  function band(score) {
    if (score >= 90) return { key: 'clear', label: 'Clear' };
    if (score >= 75) return { key: 'fair', label: 'Fair' };
    if (score >= 55) return { key: 'change', label: 'Change' };
    if (score >= 35) return { key: 'rain', label: 'Rain' };
    return { key: 'stormy', label: 'Stormy' };
  }

  function compute(findings, reduceNoise) {
    var list = visible(findings || [], !!reduceNoise);
    var cats = {};
    CATEGORIES.forEach(function (c) { cats[c.id] = { id: c.id, penalty: 0, worst: 'pass', counts: {}, total: 0 }; });
    var counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, pass: 0 };
    list.forEach(function (f) {
      var c = cats[f.category];
      if (!c) return;
      counts[f.severity] = (counts[f.severity] || 0) + 1;
      c.counts[f.severity] = (c.counts[f.severity] || 0) + 1;
      if (f.severity !== 'pass') c.total++;
      if (RANK[f.severity] > RANK[c.worst]) c.worst = f.severity;
      c.penalty += (WEIGHT[f.severity] || 0) * (CONF[f.confidence] || 1);
    });
    var total = 0;
    Object.keys(cats).forEach(function (k) {
      cats[k].penalty = Math.min(CATEGORY_CAP, cats[k].penalty);
      cats[k].score = Math.max(0, Math.round(100 - (cats[k].penalty / CATEGORY_CAP) * 100));
      total += cats[k].penalty;
    });
    var score = Math.max(0, Math.round(100 - total));
    // Any confirmed critical issue keeps the needle out of "Fair" regardless of everything else.
    var hardCritical = list.some(function (f) { return f.severity === 'critical' && f.confidence !== 'low'; });
    if (hardCritical) score = Math.min(score, 40);
    return { score: score, band: band(score), counts: counts, categories: cats };
  }

  // Group findings by their fix text into a prioritised to-do list.
  function recommendations(findings, reduceNoise) {
    var groups = {};
    visible(findings || [], !!reduceNoise).forEach(function (f) {
      if (!f.fix || f.severity === 'pass') return;
      var g = groups[f.fix] || (groups[f.fix] = { fix: f.fix, severity: f.severity, categories: [], findings: [], weight: 0 });
      if (RANK[f.severity] > RANK[g.severity]) g.severity = f.severity;
      if (g.categories.indexOf(f.category) < 0) g.categories.push(f.category);
      g.findings.push(f.title);
      g.weight += (WEIGHT[f.severity] || 0.5) * (CONF[f.confidence] || 1);
    });
    return Object.keys(groups).map(function (k) { return groups[k]; }).sort(function (a, b) {
      return RANK[b.severity] - RANK[a.severity] || b.weight - a.weight;
    });
  }

  return { CATEGORIES: CATEGORIES, RANK: RANK, isNoise: isNoise, visible: visible, band: band, compute: compute, recommendations: recommendations };
});
