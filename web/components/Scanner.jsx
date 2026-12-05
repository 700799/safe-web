'use client';
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { UserButton } from '@clerk/nextjs';
import { compute, visible, recommendations, band, RANK } from '@/lib/score';
import { SevChip, Table, ago, parseTarget, SEV_LABEL } from './ui';
import Barometer from './Barometer';
import Speed from './Speed';
import Grid from './Grid';
import DetailModal from './DetailModal';
import GraphModal from './GraphModal';
import Turnstile from './Turnstile';
import Modal from './Modal';

const SITE_KEY = process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY || '';
const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info', 'pass'];
const slug = (h) => String(h).toLowerCase().replace(/:/g, '_').replace(/[^a-z0-9._-]/g, '-').replace(/^\.+/, '').slice(0, 120);

export default function Scanner() {
  const [report, setReport] = useState(null);
  const [reduceNoise, setReduceNoise] = useState(true);
  const [status, setStatus] = useState(null);
  const [url, setUrl] = useState('');
  const [token, setToken] = useState('');
  const [resetSignal, setResetSignal] = useState(0);
  const [openCat, setOpenCat] = useState(null);
  const [modal, setModal] = useState(null); // 'graph' | 'api' | 'about'
  const [recent, setRecent] = useState([]);
  const poll = useRef(null);

  useEffect(() => {
    try { const v = localStorage.getItem('safeweb-noise'); if (v != null) setReduceNoise(v === '1'); } catch { /* noop */ }
    refreshRecent();
    const q = new URLSearchParams(window.location.search).get('url');
    const u = q && parseTarget(q);
    if (u) { setUrl(u.host); loadResult(u.host); }
    return () => clearInterval(poll.current);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const toggleNoise = (v) => { setReduceNoise(v); try { localStorage.setItem('safeweb-noise', v ? '1' : '0'); } catch { /* noop */ } };

  async function refreshRecent() {
    try { const r = await fetch('/api/list', { cache: 'no-store' }); if (r.ok) setRecent((await r.json()).scans || []); } catch { /* noop */ }
  }

  const loadResult = useCallback(async (host, quiet) => {
    if (!quiet) setStatus({ msg: `Looking up ${host}…` });
    try {
      const r = await fetch('/api/result/' + encodeURIComponent(host), { cache: 'no-store' });
      if (!r.ok) { setReport(null); setStatus({ msg: `No report for ${host} yet.`, scanHost: host }); return; }
      const rep = await r.json();
      setReport(rep);
      setStatus({ msg: `Report for ${rep.host}, scanned ${ago(rep.finishedAt)}.` });
      try { window.history.replaceState(null, '', '?url=' + encodeURIComponent(host)); } catch { /* noop */ }
    } catch { setStatus({ msg: 'Could not load the report.' }); }
  }, []);

  function submit(e) {
    e.preventDefault();
    const u = parseTarget(url);
    if (!u) return setStatus({ msg: 'Enter a website address such as example.com.' });
    if (!token) return setStatus({ msg: 'Please complete the CAPTCHA first.' });
    startScan(u.href, u.host);
  }

  async function startScan(href, host) {
    setStatus({ msg: `Requesting scan of ${host}…`, busy: true });
    clearInterval(poll.current);
    let res, body;
    try {
      res = await fetch('/api/scan', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ url: href, turnstileToken: token }) });
      body = await res.json();
    } catch { return setStatus({ msg: 'Could not reach the scan service.' }); }
    setToken(''); setResetSignal((n) => n + 1); // single-use CAPTCHA → force a new solve
    if (!res.ok) return setStatus({ msg: body && body.error ? body.error : 'Scan was not accepted.' });
    const id = body.scanId;
    setStatus({ msg: `Scan of ${host} queued — this takes a few minutes…`, busy: true });
    let tries = 0;
    poll.current = setInterval(async () => {
      if (++tries > 80) { clearInterval(poll.current); return setStatus({ msg: `Still running. Search ${host} again in a moment.` }); }
      try {
        const r = await fetch('/api/scan/' + id, { cache: 'no-store' });
        if (!r.ok) return;
        const m = await r.json();
        if (m.status === 'done') { clearInterval(poll.current); refreshRecent(); loadResult(host, true); }
        else if (m.status === 'error') { clearInterval(poll.current); setStatus({ msg: `The scan of ${host} failed. Check the workflow run.` }); }
      } catch { /* keep polling */ }
    }, 15000);
  }

  const sc = report ? compute(report.findings, reduceNoise) : null;
  const shown = report ? visible(report.findings, reduceNoise) : [];
  const hidden = report ? report.findings.length - shown.length : 0;
  const recs = report ? recommendations(report.findings, reduceNoise).slice(0, 14) : [];
  const cat = openCat;

  let verdict = null;
  if (report) {
    if (report.ai && report.ai.status === 'ok') {
      verdict = (
        <div className="verdict">
          <div className="v-label">Model triage · {report.ai.model} · generated, verify before relying on it</div>
          {report.ai.verdict ? <SevChip sev={{ safe: 'pass', caution: 'medium', risky: 'high', dangerous: 'critical' }[report.ai.verdict]}>{'Verdict: ' + report.ai.verdict}</SevChip> : null}
          <p className="v-text">{report.ai.summary}</p>
          {report.ai.topActions && report.ai.topActions.length ? <ul>{report.ai.topActions.map((a, i) => <li key={i}>{a}</li>)}</ul> : null}
        </div>
      );
    } else {
      const worst = shown.filter((f) => f.severity !== 'pass').sort((a, b) => RANK[b.severity] - RANK[a.severity])[0];
      verdict = (
        <div className="verdict">
          <div className="v-label">Summary (rule-based)</div>
          <p className="v-text">{worst ? 'Most serious finding: ' + worst.title : 'No issues found by the automated checks.'}</p>
        </div>
      );
    }
  }

  return (
    <>
      <header className="top">
        <div className="wrap top-row">
          <a className="brand" href="./"><span className="brand-mark" aria-hidden="true" />safe-web</a>
          <nav className="top-nav">
            <button type="button" className="link" onClick={() => setModal('api')}>API</button>
            <button type="button" className="link" onClick={() => setModal('about')}>How it works</button>
            <span className="clerk-user"><UserButton afterSignOutUrl="/sign-in" /></span>
          </nav>
        </div>
      </header>

      <main className="wrap">
        <section className="hero">
          <h1>How safe is this website?</h1>
          <form className="scan-form" onSubmit={submit} autoComplete="off">
            <input value={url} onChange={(e) => setUrl(e.target.value)} type="text" inputMode="url" placeholder="example.com" spellCheck="false" autoCapitalize="off" required aria-label="Website address" />
            <button type="submit" className="primary">Inspect</button>
          </form>
          <div className="options">
            <label className="switch">
              <input type="checkbox" checked={reduceNoise} onChange={(e) => toggleNoise(e.target.checked)} />
              <span className="track" aria-hidden="true" />Reduce noise &amp; false positives
            </label>
          </div>
          <Turnstile siteKey={SITE_KEY} onToken={setToken} resetSignal={resetSignal} />
          <p className="status" role="status" aria-live="polite">
            {status ? <>{status.busy ? <span className="spin" /> : null}{status.msg}{status.scanHost && token ? <button type="button" className="primary" style={{ marginLeft: 10 }} onClick={() => startScan('https://' + status.scanHost + '/', status.scanHost)}>Scan it</button> : null}</> : null}
          </p>
        </section>

        {report && sc ? (
          <section id="report">
            <div className="summary">
              <div className="card baro-card">
                <div className="card-head"><h2>Safety barometer</h2><span className="muted">scanned {ago(report.finishedAt)}</span></div>
                <Barometer score={sc.score} band={sc.band} />
                <div className="counts">
                  {SEV_ORDER.map((s) => sc.counts[s] ? <SevChip key={s} sev={s}>{sc.counts[s] + ' ' + SEV_LABEL[s].toLowerCase()}</SevChip> : null)}
                </div>
              </div>
              <div className="card side-card">
                <div className="card-head"><h2>{report.host}</h2><span className="muted">{(report.pages || []).length || 1} pages · {report.options.observeSeconds}s watch · {report.options.active ? 'active probes' : 'passive'}</span></div>
                <div className="site-row">
                  {report.screenshot ? <img className="shot" alt="Screenshot of the scanned page" src={'/api/result/' + encodeURIComponent(report.host) + '/screenshot'} /> : null}
                  {verdict}
                </div>
                <div className="card-head speed-head"><h2>Speed test</h2><span className="muted">{report.speed && report.speed.protocol ? 'lab run · ' + report.speed.protocol : 'lab run'}</span></div>
                <Speed speed={report.speed} />
                <div className="actions">
                  {token ? <button type="button" className="link" onClick={() => startScan(report.url, report.host)}>Rescan</button> : <span className="muted">Solve the CAPTCHA to rescan</span>}
                  <a className="link" href={'/api/result/' + encodeURIComponent(report.host)} target="_blank" rel="noopener noreferrer">Full report (JSON)</a>
                  {report.graph ? <button type="button" className="link" onClick={() => setModal('graph')}>Asset &amp; exploration map</button> : null}
                </div>
              </div>
            </div>

            <h2 className="section-title">Findings by category <span className="muted">{reduceNoise ? (hidden ? hidden + ' low-signal findings hidden' : 'noise reduction on') : 'showing everything'}</span></h2>
            <Grid findings={report.findings} reduceNoise={reduceNoise} onOpen={setOpenCat} />

            <h2 className="section-title">Recommendations</h2>
            <ol className="recs">
              {recs.length ? recs.map((x, i) => (
                <li key={i}>
                  <div className="fix"><SevChip sev={x.severity} />{x.fix}</div>
                  <div className="why">Because: {x.findings.slice(0, 3).join(' · ')}{x.findings.length > 3 ? ' · +' + (x.findings.length - 3) + ' more' : ''}</div>
                </li>
              )) : <p className="empty">Nothing to fix from this scan.</p>}
            </ol>
          </section>
        ) : null}

        {recent.length ? (
          <section id="recent-wrap">
            <h2 className="section-title">Recently inspected</h2>
            <div className="recent">
              {recent.slice(0, 24).map((s, i) => (
                <button type="button" key={i} onClick={() => { setUrl(s.host); loadResult(s.host); window.scrollTo({ top: 0, behavior: 'smooth' }); }}>
                  <span className="h">{s.host}</span>
                  <span className="s">{s.status === 'done' && s.score != null ? s.score + ' · ' + (s.band || band(s.score).label) : (s.status || 'queued')}</span>
                </button>
              ))}
            </div>
          </section>
        ) : null}
      </main>

      <footer className="wrap foot">
        <p>Scans run on GitHub Actions and are private to your account. Only approved (allowlisted) domains can be scanned. Only request scans of sites you own or are allowed to assess.</p>
      </footer>

      {cat ? <DetailModal category={cat} report={report} reduceNoise={reduceNoise} onClose={() => setOpenCat(null)} /> : null}
      {modal === 'graph' && report && report.graph ? <GraphModal graph={report.graph} onClose={() => setModal(null)} /> : null}
      {modal === 'api' ? <InfoApi onClose={() => setModal(null)} /> : null}
      {modal === 'about' ? <InfoAbout onClose={() => setModal(null)} /> : null}
    </>
  );
}

function InfoApi({ onClose }) {
  const rows = [
    ['POST /api/scan', 'Queue a scan: { url, turnstileToken } → { scanId }. Login + CAPTCHA + allowlist + rate limit enforced.'],
    ['GET /api/scan/{scanId}', 'Scan status (queued / done / error).'],
    ['GET /api/result/{host}', 'Full private report for a scanned host.'],
    ['GET /api/result/{host}/screenshot', 'Page screenshot.'],
    ['GET /api/list', 'Your recent scans.'],
  ];
  return (
    <Modal title="API" onClose={onClose}>
      <p>Results are private. Every endpoint requires your signed-in session (same-origin), and a fresh Turnstile CAPTCHA is required for each scan.</p>
      <Table cols={[{ label: 'Endpoint', get: (x) => <code>{x[0]}</code> }, { label: 'Returns', get: (x) => x[1] }]} rows={rows} />
      <p className="muted">Only domains on the allowlist can be scanned, and each account is rate-limited.</p>
    </Modal>
  );
}

function InfoAbout({ onClose }) {
  return (
    <Modal title="How it works" onClose={onClose}>
      <p>You sign in (Clerk) and solve a CAPTCHA (Cloudflare Turnstile). The Worker verifies both, checks the domain against the allowlist and your rate limit, then triggers a scan on GitHub Actions. A runner loads the site in a sandboxed headless browser and watches it, then uploads the report to a private R2 bucket that only you can read here.</p>
      <h3>The barometer</h3>
      <p>Starts at 100; each finding subtracts points by severity × confidence, capped per category. A confirmed critical caps the score at 40. Bands: Stormy 0–34, Rain 35–54, Change 55–74, Fair 75–89, Clear 90–100.</p>
      <h3>Reduce noise &amp; false positives</h3>
      <p>Hides informational items, low-confidence matches and anything the triage model dismissed, and recalculates the score from what remains.</p>
      <h3>Limits</h3>
      <p>A remote scan can’t see server-side processes or prove injection flaws. The scanner never sends exploit payloads; active file probes only run when a maintainer enables them.</p>
    </Modal>
  );
}
