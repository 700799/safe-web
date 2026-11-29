#!/usr/bin/env node
'use strict';
// Turns a GitHub Actions trigger into scanner arguments. All input arrives through
// environment variables (never interpolated into shell) and is validated here.
const fs = require('node:fs');
const { normaliseInput } = require('../lib/scan');

function resolve(env) {
  const event = env.EVENT_NAME;
  const int = (v, d, max) => Math.max(1, Math.min(max, parseInt(v, 10) || d));
  const out = { run: false, mode: 'none', url: '', spider: 1, observe: 15, active: false, reason: '' };

  if (event === 'schedule') return { ...out, run: true, mode: 'watchlist' };
  if (event === 'push') return { ...out, mode: 'deploy' };

  let raw = '';
  if (event === 'workflow_dispatch') {
    raw = env.INPUT_URL || '';
    if (!raw.trim()) return { ...out, run: true, mode: 'watchlist' };
    out.spider = int(env.INPUT_SPIDER, 1, 50);
    out.observe = int(env.INPUT_OBSERVE, 15, 180);
    out.active = env.INPUT_ACTIVE === 'true'; // only people with write access can start this trigger
  } else if (event === 'repository_dispatch') {
    let p = {};
    try { p = JSON.parse(env.CLIENT_PAYLOAD || '{}') || {}; } catch { /* ignore */ }
    raw = String(p.url || '');
    out.spider = int(p.spider, 1, 50);
    out.observe = int(p.observe, 15, 180);
    out.active = p.active === true;
  } else if (event === 'issues') {
    const m = String(env.ISSUE_TITLE || '').match(/^\s*scan:\s*(\S+)\s*$/i);
    if (!m) return { ...out, reason: 'Issue title is not a scan request.' };
    const trusted = ['OWNER', 'MEMBER', 'COLLABORATOR'].includes(env.AUTHOR_ASSOCIATION);
    if (!trusted && env.PUBLIC_SUBMIT !== 'true') {
      return { ...out, mode: 'rejected', reason: 'Scan requests are limited to repository collaborators. A maintainer can enable public requests by setting the repository variable SAFEWEB_PUBLIC_SUBMIT to true.' };
    }
    raw = m[1];
    const body = String(env.ISSUE_BODY || '');
    out.spider = int((body.match(/^\s*spider:\s*(\d+)/im) || [])[1], 1, 15);
    out.observe = int((body.match(/^\s*observe:\s*(\d+)/im) || [])[1], 15, 60);
    out.active = false; // never from an issue: active probing needs an authorised maintainer
  } else return { ...out, reason: `Unsupported event ${event}` };

  try {
    const { url } = normaliseInput(raw);
    return { ...out, run: true, mode: 'single', url: url.href };
  } catch (e) {
    return { ...out, mode: 'rejected', reason: e.message };
  }
}

module.exports = { resolve };

if (require.main === module) {
  const r = resolve(process.env);
  const lines = Object.entries(r).map(([k, v]) => `${k}=${String(v).replace(/[\r\n]+/g, ' ')}`).join('\n') + '\n';
  if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, lines);
  process.stdout.write(lines);
}
