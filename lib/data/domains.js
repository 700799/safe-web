'use strict';
// Compact, curated classification of well-known third-party hosts.
// Matching is by domain suffix. This list is deliberately small and high-precision;
// URLhaus (live feed) supplements it for known-malicious hosts when the network allows.

const LISTS = {
  ads: [
    'doubleclick.net', 'googlesyndication.com', 'googleadservices.com', 'adservice.google.com', 'googletagservices.com',
    'amazon-adsystem.com', 'adnxs.com', 'criteo.com', 'criteo.net', 'taboola.com', 'outbrain.com', 'pubmatic.com',
    'rubiconproject.com', 'openx.net', 'adsrvr.org', 'casalemedia.com', 'media.net', 'smartadserver.com',
    'moatads.com', 'adform.net', 'yieldmo.com', 'sharethrough.com', 'teads.tv', 'bidswitch.net', '33across.com',
    'indexww.com', 'lijit.com', 'sovrn.com', 'triplelift.com', 'advertising.com', 'adroll.com', 'mgid.com',
    'revcontent.com', 'zedo.com', 'buysellads.com', 'carbonads.com', 'ads-twitter.com', 'adsafeprotected.com',
    'doubleverify.com', 'gumgum.com', 'onetag-sys.com', 'smaato.net', 'inmobi.com', 'yandexadexchange.net',
  ],
  // Networks repeatedly associated with pop-unders, forced redirects and malvertising campaigns.
  riskyAds: [
    'popads.net', 'popcash.net', 'propellerads.com', 'propeller-tracking.com', 'adsterra.com', 'adsterratools.com',
    'exoclick.com', 'exosrv.com', 'hilltopads.net', 'hilltopads.com', 'clickadu.com', 'monetag.com', 'juicyads.com',
    'trafficjunky.net', 'trafficstars.com', 'adcash.com', 'ad-maven.com', 'admaven.com', 'popmyads.com',
    'onclickads.net', 'onclasrv.com', 'richpush.co', 'pushwoosh.com', 'push.house', 'evadav.com', 'a-ads.com',
    'coinzilla.com', 'adspyglass.com', 'galaksion.com', 'clickaine.com', 'zeropark.com', 'rollerads.com',
    'profitablecpmrate.com', 'highperformanceformat.com', 'effectivegatecpm.com', 'alwingulla.com',
  ],
  miners: [
    'coinhive.com', 'coin-hive.com', 'authedmine.com', 'crypto-loot.com', 'cryptoloot.pro', 'coinimp.com',
    'webminepool.com', 'minero.cc', 'jsecoin.com', 'ppoi.org', 'monerominer.rocks', 'webmine.cz', 'coinerra.com',
    'minr.pw', 'cryptonight.wasm', 'mineralt.io', 'nimiq.com',
  ],
  // Domains with a documented supply-chain compromise or takeover.
  compromised: [
    'polyfill.io', 'bootcss.com', 'bootcdn.net', 'staticfile.org', 'staticfile.net', 'unionadjs.com',
    'cdn.polyfill.io', 'polyfill.com', 'polyfillcache.com',
  ],
  tracking: [
    'google-analytics.com', 'googletagmanager.com', 'analytics.google.com', 'facebook.net', 'connect.facebook.net',
    'facebook.com', 'scorecardresearch.com', 'quantserve.com', 'chartbeat.com', 'chartbeat.net', 'newrelic.com',
    'nr-data.net', 'segment.com', 'segment.io', 'mixpanel.com', 'amplitude.com', 'heap.io', 'heapanalytics.com',
    'matomo.cloud', 'plausible.io', 'clarity.ms', 'bing.com', 'bat.bing.com', 'linkedin.com', 'licdn.com',
    'snap.licdn.com', 'tiktok.com', 'analytics.tiktok.com', 'pinterest.com', 'pinimg.com', 'twitter.com', 't.co',
    'yandex.ru', 'mc.yandex.ru', 'hubspot.com', 'hs-analytics.net', 'hs-scripts.com', 'hsforms.net', 'optimizely.com',
    'crazyegg.com', 'omtrdc.net', 'demdex.net', 'adobedtm.com', 'everesttech.net', 'branch.io', 'appsflyer.com',
    'sentry.io', 'bugsnag.com', 'datadoghq.com', 'cloudflareinsights.com', 'statcounter.com', 'krxd.net',
    'bluekai.com', 'exelator.com', 'rlcdn.com', 'tapad.com', 'agkn.com', 'id5-sync.com', 'liveramp.com',
  ],
  replay: [
    'hotjar.com', 'hotjar.io', 'fullstory.com', 'mouseflow.com', 'smartlook.com', 'logrocket.com', 'logrocket.io',
    'inspectlet.com', 'luckyorange.com', 'sessioncam.com', 'contentsquare.net', 'glassbox.com', 'yandex.ru/metrika',
  ],
  fingerprint: ['fpjs.io', 'fingerprintjs.com', 'fingerprint.com', 'iovation.com', 'threatmetrix.com', 'online-metrix.net', 'iesnare.com'],
  cdn: [
    'cloudflare.com', 'cdnjs.cloudflare.com', 'jsdelivr.net', 'unpkg.com', 'googleapis.com', 'gstatic.com',
    'bootstrapcdn.com', 'jquery.com', 'fontawesome.com', 'akamaihd.net', 'akamaized.net', 'fastly.net',
    'cloudfront.net', 'azureedge.net', 'msecnd.net', 'aspnetcdn.com', 'typekit.net', 'fonts.net', 'wp.com',
    'gravatar.com', 'githubusercontent.com', 'githubassets.com', 'shopifycdn.com', 'shopify.com', 'squarespace-cdn.com',
    'wixstatic.com', 'parastorage.com', 'twimg.com', 'ytimg.com', 'vimeocdn.com', 'cdn77.org', 'b-cdn.net',
    'stackpathcdn.com', 'kxcdn.com', 'imgix.net', 'cloudinary.com', 'amazonaws.com', 'windows.net',
  ],
  services: [
    'google.com', 'youtube.com', 'youtube-nocookie.com', 'vimeo.com', 'stripe.com', 'stripe.network', 'paypal.com',
    'paypalobjects.com', 'recaptcha.net', 'hcaptcha.com', 'intercom.io', 'intercomcdn.com', 'zendesk.com',
    'zdassets.com', 'drift.com', 'tawk.to', 'crisp.chat', 'mailchimp.com', 'list-manage.com', 'disqus.com',
    'disquscdn.com', 'addthis.com', 'sharethis.com', 'instagram.com', 'cdninstagram.com', 'spotify.com',
    'soundcloud.com', 'typeform.com', 'calendly.com', 'onetrust.com', 'cookielaw.org', 'cookiebot.com',
    'trustpilot.com', 'klarna.com', 'braintreegateway.com', 'adyen.com', 'apple.com', 'mapbox.com', 'openstreetmap.org',
  ],
};

const LABELS = {
  ads: 'Advertising', riskyAds: 'High-risk ad network', miners: 'Cryptominer', compromised: 'Compromised supply chain',
  tracking: 'Analytics / tracking', replay: 'Session replay', fingerprint: 'Device fingerprinting', cdn: 'CDN / static hosting',
  services: 'Embedded service',
};

// Order matters: most dangerous first.
const ORDER = ['miners', 'compromised', 'riskyAds', 'fingerprint', 'replay', 'ads', 'tracking', 'services', 'cdn'];
const RISKY_TLDS = new Set(['tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'click', 'zip', 'mov', 'icu', 'cam', 'rest', 'cfd', 'sbs', 'quest', 'monster', 'buzz', 'cyou', 'pw', 'su']);

function matches(host, domain) {
  return host === domain || host.endsWith('.' + domain);
}

function classify(host) {
  host = String(host || '').toLowerCase();
  for (const cat of ORDER) {
    for (const d of LISTS[cat]) if (matches(host, d)) return { category: cat, label: LABELS[cat], match: d };
  }
  return { category: 'unknown', label: 'Unclassified', match: null };
}

function shannon(s) {
  const f = {};
  for (const c of s) f[c] = (f[c] || 0) + 1;
  return Object.values(f).reduce((h, n) => h - (n / s.length) * Math.log2(n / s.length), 0);
}

// Structural red flags on an otherwise unknown hostname.
function hostHeuristics(host) {
  const flags = [];
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':')) flags.push('raw IP address');
  const labels = host.split('.');
  const tld = labels[labels.length - 1];
  if (RISKY_TLDS.has(tld)) flags.push(`.${tld} TLD (frequently abused)`);
  if (labels.some((l) => l.startsWith('xn--'))) flags.push('punycode (possible look-alike)');
  const main = labels.length >= 2 ? labels[labels.length - 2] : labels[0];
  if (main.length >= 14 && shannon(main) > 3.6 && /\d/.test(main) && !/-/.test(main)) flags.push('random-looking name');
  return flags;
}

module.exports = { LISTS, LABELS, classify, hostHeuristics, RISKY_TLDS };
