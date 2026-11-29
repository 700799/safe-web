'use strict';
// Ads & trackers: ad networks, malvertising behaviour (pop-unders, forced redirects,
// push-notification bait), session replay and fingerprinting.
const { finding, clip } = require('../util');
const { summariseHosts } = require('./callouts');

const C = 'ads';

async function checkAds(ctx) {
  const findings = [];
  if (!ctx.browser || !ctx.browser.available) {
    findings.push(finding(C, 'info', 'Ad behaviour was not observed (headless browser unavailable)'));
    return { findings, data: {} };
  }
  const hosts = summariseHosts(ctx).filter((h) => !h.firstParty);
  const by = (cat) => hosts.filter((h) => h.category === cat);
  const ev = ctx.browser.events;
  const names = (l) => [...new Set(l.map((h) => h.site))];
  const data = {
    adNetworks: names(by('ads')), riskyAdNetworks: names(by('riskyAds')), trackers: names(by('tracking')),
    sessionReplay: names(by('replay')), fingerprinting: names(by('fingerprint')),
  };

  if (data.riskyAdNetworks.length) {
    findings.push(finding(C, 'high', `High-risk ad network${data.riskyAdNetworks.length === 1 ? '' : 's'} in use: ${data.riskyAdNetworks.slice(0, 4).join(', ')}`, {
      detail: 'These networks are repeatedly associated with pop-unders, forced redirects, fake-update scams and malware delivery.',
      evidence: by('riskyAds').slice(0, 3).map((h) => h.sample).join(' | '), confidence: 'medium',
      fix: 'Replace pop-under / push ad networks with a reputable, vetted ad provider.',
    }));
  }

  // popups
  const popups = ev.filter((e) => e.kind === 'popup' || (e.kind === 'window-open' && e.top));
  const auto = ev.filter((e) => e.kind === 'popup' && !e.gesture);
  const under = ev.filter((e) => e.kind === 'popup' && e.gesture);
  data.popups = popups.length;
  if (auto.length) {
    findings.push(finding(C, 'high', `Page opens ${auto.length} pop-up window${auto.length === 1 ? '' : 's'} with no user action`, {
      evidence: auto.slice(0, 3).map((e) => clip(e.detail || '(blank)', 100)).join(' | '),
      fix: 'Remove scripts that open windows automatically; audit ad tags for pop-up behaviour.',
    }));
  }
  if (under.length) {
    findings.push(finding(C, 'high', 'Clicking empty space opens a new window (pop-under pattern)', {
      detail: 'A click on a blank part of the page was hijacked to open another site — the signature of pop-under advertising.',
      evidence: under.slice(0, 3).map((e) => clip(e.detail || '(blank)', 100)).join(' | '),
      fix: 'Remove scripts that open windows automatically; audit ad tags for pop-up behaviour.',
    }));
  }

  // forced top-level redirects to another site
  for (const p of ctx.browser.pages) {
    if (!p.finalUrl) continue;
    let fh;
    try { fh = new URL(p.finalUrl).hostname; } catch { continue; }
    if (/^https?:/.test(p.finalUrl) && !ctx.isFirstParty(fh)) {
      const afterClick = p.clickAt != null && ev.some((e) => e.kind === 'main-nav' && e.page === ctx.browser.pages.indexOf(p) && e.gesture);
      findings.push(finding(C, 'high', `Page redirected the visitor to another site: ${fh}`, {
        detail: afterClick ? 'The redirect fired after a click on empty space.' : 'The redirect happened without any interaction.',
        evidence: `${clip(p.url, 90)} → ${clip(p.finalUrl, 110)}`, confidence: 'medium',
        fix: 'Find and remove the script or ad tag performing off-site redirects.',
      }));
      break;
    }
  }

  // permission bait
  const perm = (k) => ev.filter((e) => e.kind === k && !e.gesture);
  if (perm('perm-notification').length) {
    findings.push(finding(C, 'medium', 'Asks for notification permission on load', {
      detail: 'Unprompted push-notification requests are the main delivery channel for scam ads.',
      evidence: clip(perm('perm-notification')[0].frame || '', 120), fix: 'Only request notification permission after a clear user action.',
    }));
  }
  for (const [k, label] of [['perm-geolocation', 'location'], ['perm-media', 'camera/microphone'], ['perm-clipboard', 'clipboard']]) {
    if (perm(k).length) findings.push(finding(C, 'medium', `Requests ${label} access on load`, { evidence: clip(perm(k)[0].frame || '', 120), confidence: 'medium', fix: 'Only request sensitive permissions after a clear user action.' }));
  }

  if (data.fingerprinting.length) {
    findings.push(finding(C, 'low', `Device fingerprinting service: ${data.fingerprinting.join(', ')}`, { detail: 'Often used for fraud prevention; also enables tracking without cookies.', confidence: 'medium' }));
  }
  const canvas3p = ev.filter((e) => e.kind === 'canvas-read' && !e.top).length;
  if (canvas3p >= 2 && !data.fingerprinting.length) {
    findings.push(finding(C, 'low', 'Embedded frames read canvas pixels (possible fingerprinting)', { confidence: 'low' }));
  }
  if (data.sessionReplay.length) {
    findings.push(finding(C, 'low', `Session-replay recording: ${data.sessionReplay.join(', ')}`, {
      detail: 'Mouse movements and keystrokes may be recorded and sent to a third party.', fix: 'Mask sensitive fields in session-replay tools and disclose the recording.',
    }));
  }
  if (data.adNetworks.length) {
    findings.push(finding(C, 'info', `${data.adNetworks.length} mainstream ad network${data.adNetworks.length === 1 ? '' : 's'}`, { evidence: data.adNetworks.slice(0, 10).join(', ') }));
  }
  if (data.trackers.length > 10) {
    findings.push(finding(C, 'low', `${data.trackers.length} tracking services`, { evidence: data.trackers.slice(0, 12).join(', '), noisy: true, fix: 'Reduce the number of third-party trackers; each one widens the attack surface.' }));
  } else if (data.trackers.length) {
    findings.push(finding(C, 'info', `${data.trackers.length} analytics / tracking service${data.trackers.length === 1 ? '' : 's'}`, { evidence: data.trackers.join(', ') }));
  }
  const thirdCookies = (ctx.browser.cookies || []).filter((c) => !ctx.isFirstParty(c.domain.replace(/^\./, '')));
  data.thirdPartyCookies = thirdCookies.length;
  if (thirdCookies.length) {
    findings.push(finding(C, 'info', `${thirdCookies.length} third-party cookie${thirdCookies.length === 1 ? '' : 's'} set`, { evidence: [...new Set(thirdCookies.map((c) => c.domain.replace(/^\./, '')))].slice(0, 8).join(', ') }));
  }
  if (!findings.some((f) => ['high', 'medium', 'critical'].includes(f.severity))) {
    findings.push(finding(C, 'pass', data.adNetworks.length ? 'No malvertising behaviour observed' : 'No ads and no malvertising behaviour observed'));
  }
  return { findings, data };
}

module.exports = { checkAds };
