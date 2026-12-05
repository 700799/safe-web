'use client';
import React from 'react';
import { Table, Kv, SevChip, SEV_LABEL } from './ui';

export function Timeline({ tl }) {
  const W = 860, H = 130, pl = 28, pb = 18, n = tl.length;
  const max = Math.max(4, ...tl.map((b) => b.first + b.third));
  const bw = Math.max(2, Math.min(24, (W - pl) / n - 2));
  const y = (v) => (H - pb) - (v / max) * (H - pb - 6);
  return (
    <div className="timeline">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Requests per second during the watch window">
        {[0, max].map((g) => (
          <React.Fragment key={g}>
            <line x1={pl} x2={W} y1={y(g)} y2={y(g)} stroke={g ? 'var(--grid)' : 'var(--axis)'} strokeWidth="1" />
            <text x={pl - 6} y={y(g) + 4} textAnchor="end" fontSize="11" fill="var(--ink-3)">{g}</text>
          </React.Fragment>
        ))}
        {tl.map((b, i) => {
          const x = pl + i * ((W - pl) / n) + 1;
          return (
            <g key={i}>
              {b.first ? <rect x={x} width={bw} y={y(b.first)} height={(H - pb) - y(b.first)} fill="var(--series-2)" /> : null}
              {b.third ? <rect x={x} width={bw} y={y(b.first + b.third)} height={Math.max(0, y(b.first) - y(b.first + b.third) - (b.first ? 2 : 0))} fill="var(--series-1)" rx="2" /> : null}
              {i % Math.ceil(n / 10) === 0 ? <text x={x + bw / 2} y={H - 4} textAnchor="middle" fontSize="11" fill="var(--ink-3)">{i}s</text> : null}
            </g>
          );
        })}
      </svg>
      <div className="legend"><span><i className="lg1" />Third-party</span><span><i className="lg2" />First-party</span></div>
    </div>
  );
}

const yn = (b) => (b ? 'yes' : 'no');

export function dataView(catId, data, noise) {
  const d = data || {};
  switch (catId) {
    case 'transport':
      return [<h3 key="h">Connection</h3>, <Kv key="kv" data={{ Protocol: d.protocol, Cipher: d.cipher, ALPN: d.alpn, 'Certificate subject': d.subject, Issuer: d.issuer, 'Valid from': d.validFrom, 'Valid to': d.validTo, 'Days left': d.daysLeft, 'Key size': d.keyBits, 'Accepts TLS 1.0/1.1': d.legacyTls == null ? null : yn(d.legacyTls), HSTS: d.hsts, 'Alt names': d.san }} />];
    case 'dns':
      return [<h3 key="h">Records</h3>, <Kv key="kv" data={{ Host: d.host, 'Registrable domain': d.apex, A: d.a, AAAA: d.aaaa, CNAME: d.cname, NS: d.ns, MX: d.mx, SPF: d.spf, DMARC: d.dmarc, CAA: d.caa, DNSSEC: d.dnssec == null ? null : (d.dnssec ? 'validated' : 'not enabled'), Registered: d.registered, Expires: d.expires, 'Domain age (days)': d.ageDays }} />];
    case 'headers': {
      const out = [<h3 key="h">Security-relevant response headers</h3>, <Kv key="kv" data={d.headers || {}} />];
      if (d.cookies && d.cookies.length) {
        out.push(<h3 key="ch">Cookies</h3>);
        out.push(<Table key="ct" cols={[{ label: 'Name', get: (c) => c.name }, { label: 'Secure', get: (c) => yn(c.secure) }, { label: 'HttpOnly', get: (c) => yn(c.httpOnly) }, { label: 'SameSite', get: (c) => c.sameSite || 'not set' }]} rows={d.cookies} />);
      }
      return out;
    }
    case 'sbom':
      if (!d.components || !d.components.length) return [];
      return [<h3 key="h">Software bill of materials ({d.components.length})</h3>,
        <Table key="t" cols={[
          { label: 'Component', get: (c) => c.name }, { label: 'Version', get: (c) => c.version || 'unknown' }, { label: 'Latest', get: (c) => c.latest },
          { label: 'Status', get: (c) => c.eol ? <SevChip sev="high">{'End-of-life' + (c.eolDate ? ' ' + c.eolDate : '')}</SevChip> : c.outdated ? <SevChip sev="low">Outdated</SevChip> : c.version ? <SevChip sev="pass">{c.latest ? 'Current' : 'No issue known'}</SevChip> : null },
          { label: 'Type', get: (c) => c.type }, { label: 'Detected via', get: (c) => (c.sources || []).join(', ') },
        ]} rows={d.components} />];
    case 'cves': {
      const all = d.cves || [];
      const list = all.filter((v) => !noise || v.confidence !== 'low');
      if (!all.length) return [];
      return [<h3 key="h">CVEs the detected versions are susceptible to ({list.length}{noise && list.length !== all.length ? ` shown, ${all.length - list.length} version-only matches hidden` : ''})</h3>,
        <Table key="t" cols={[
          { label: 'ID', get: (v) => /^https:\/\/(nvd\.nist\.gov|osv\.dev)\//.test(v.url) ? <a href={v.url} target="_blank" rel="noopener noreferrer">{v.id}</a> : v.id },
          { label: 'Component', get: (v) => v.component + ' ' + v.version },
          { label: 'Severity', get: (v) => <SevChip sev={v.severity}>{SEV_LABEL[v.severity] + (v.score ? ' ' + v.score : '')}</SevChip> },
          { label: 'Exploited', get: (v) => v.kev ? <SevChip sev="critical">In the wild</SevChip> : null },
          { label: 'What', get: (v) => v.name }, { label: 'Fixed in', get: (v) => v.fixed },
          { label: 'Confidence', get: (v) => v.confidence }, { label: 'Source', get: (v) => v.source },
        ]} rows={list.slice(0, 300)} />];
    }
    case 'callouts':
      if (!d.hosts || !d.hosts.length) return [];
      return [<h3 key="h">Hosts contacted ({d.hosts.length})</h3>,
        <Table key="t" cols={[
          { label: 'Host', get: (x) => x.host }, { label: 'Party', get: (x) => x.firstParty ? 'first' : 'third' },
          { label: 'Kind', get: (x) => x.firstParty ? '—' : x.label }, { label: 'Requests', num: true, get: (x) => x.requests },
          { label: 'Types', get: (x) => Object.keys(x.types || {}).join(', ') }, { label: 'First seen', num: true, get: (x) => '+' + (x.firstSeen / 1000).toFixed(1) + 's' },
          { label: 'Sent', num: true, get: (x) => x.postBytes ? x.postBytes + ' B' : null },
          { label: 'Flags', get: (x) => [].concat(x.malicious ? ['known malware host'] : [], x.insecure ? ['unencrypted'] : [], x.flags || []).join('; ') },
        ]} rows={d.hosts.slice(0, 250)} />];
    case 'ads':
      return [<h3 key="h">Advertising &amp; tracking</h3>, <Kv key="kv" data={{ 'Ad networks': d.adNetworks, 'High-risk ad networks': d.riskyAdNetworks, Trackers: d.trackers, 'Session replay': d.sessionReplay, Fingerprinting: d.fingerprinting, 'Pop-ups opened': d.popups, 'Third-party cookies': d.thirdPartyCookies }} />];
    case 'runtime': {
      const out = [];
      if (d.timeline) { out.push(<h3 key="th">Network activity during the {d.windowSeconds}s watch window</h3>); out.push(<Timeline key="tl" tl={d.timeline} />); }
      if (d.lateHosts && d.lateHosts.length) { out.push(<h3 key="lh">Hosts first contacted after the page settled</h3>); out.push(<Table key="lt" cols={[{ label: 'Host', get: (x) => x.host }, { label: 'At', num: true, get: (x) => '+' + x.at + 's' }, { label: 'Kind', get: (x) => x.label }]} rows={d.lateHosts} />); }
      if (d.processes && d.processes.length) {
        out.push(<h3 key="ph">Process trace (browser process tree while the site was open)</h3>);
        out.push(<Table key="pt" cols={[
          { label: 'PID', num: true, get: (p) => p.pid }, { label: 'Process', get: (p) => p.type + (p.sub ? ' · ' + p.sub : '') },
          { label: 'Binary', get: (p) => p.exe }, { label: 'Spawned', get: (p) => p.baseline ? 'before the site loaded' : '+' + p.firstSeen + 's, by the site' },
          { label: 'CPU', num: true, get: (p) => p.cpu ? p.cpu.toFixed(2) + ' s' : null },
          { label: 'Flag', get: (p) => p.foreign ? <SevChip sev="critical">Not a browser process</SevChip> : null },
        ]} rows={d.processes} />);
      }
      if (d.events && Object.keys(d.events).length) { out.push(<h3 key="eh">Sensitive browser APIs used (call counts)</h3>); out.push(<Kv key="ek" data={d.events} />); }
      if (d.drift) { out.push(<h3 key="dh">Changes since the scan of {String(d.drift.since).slice(0, 10)}</h3>); out.push(<Kv key="dk" data={{ 'New third-party hosts': d.drift.newHosts.length ? d.drift.newHosts : 'none', 'No longer contacted': d.drift.removedHosts.length ? d.drift.removedHosts : 'none' }} />); }
      return out;
    }
    case 'exposure': {
      const out = [];
      const hv = d.harvest || {};
      if (hv.routes && hv.routes.length) {
        out.push(<h3 key="rh">Internal routes named in client-side code ({hv.routes.length})</h3>);
        out.push(<p key="rp" className="muted">Harvested from delivered JavaScript, API specs and runtime config for your attack-surface map. The scanner lists them; it does not call them.</p>);
        out.push(<div key="rd" className="ev">{hv.routes.slice(0, 80).join('   ')}</div>);
      }
      if (hv.apiSpecs && hv.apiSpecs.length) { out.push(<h3 key="ah">Public API specifications</h3>); out.push(<Table key="at" cols={[{ label: 'Path', get: (x) => x.path }, { label: 'Endpoints', num: true, get: (x) => x.endpoints }, { label: 'Title', get: (x) => x.title }]} rows={hv.apiSpecs} />); }
      if (hv.sourceMaps && hv.sourceMaps.length) { out.push(<h3 key="sh">Source maps</h3>); out.push(<Table key="st" cols={[{ label: 'URL', get: (x) => x.url }, { label: 'Source files', num: true, get: (x) => x.sources }, { label: 'Embeds source', get: (x) => x.sourcesContent ? <SevChip sev="medium">yes</SevChip> : 'no' }]} rows={hv.sourceMaps} />); }
      if (hv.runtimeConfig && hv.runtimeConfig.length) out.push(<p key="rc"><strong>Runtime config exposed at: </strong>{hv.runtimeConfig.map((c) => c.path).join(', ')}</p>);
      if (d.calibration) out.push(<p key="cal" className="muted">404 baseline: {d.calibration.soft404 ? 'server returns 200 for unknown paths (soft 404) — probe hits confirmed by content signature.' : 'normal not-found behaviour; statuses ' + (d.calibration.statuses || []).join('/') + '.'}</p>);
      const id = d.identity;
      if (id) {
        out.push(<h3 key="ih">Identity &amp; authentication (observed, not tested)</h3>);
        if (id.idps && id.idps.length) out.push(<p key="ip"><strong>Identity provider(s): </strong>{id.idps.join(', ')}</p>);
        if (id.tokens && id.tokens.length) out.push(<Table key="it" cols={[{ label: 'alg', get: (t) => t.alg === 'none' ? <SevChip sev="high">none</SevChip> : t.alg }, { label: 'Where', get: (t) => t.where }, { label: 'HttpOnly', get: (t) => yn(t.httpOnly) }, { label: 'Expires', get: (t) => t.exp ? new Date(t.exp * 1000).toLocaleDateString() : '—' }, { label: 'Token', get: (t) => t.masked }]} rows={id.tokens} />);
        if (id.oauth && id.oauth.length) out.push(<Table key="ot" cols={[{ label: 'Authorize host', get: (x) => x.host }, { label: 'response_type', get: (x) => x.responseType || '—' }, { label: 'PKCE', get: (x) => x.pkce ? 'yes' : (x.responseType === 'code' ? <SevChip sev="low">no</SevChip> : '—') }]} rows={id.oauth} />);
        if (id.cognito) out.push(<Kv key="ck" data={{ 'Amazon Cognito host': id.cognito.host, 'User pool': id.cognito.userPool, 'Client ID': id.cognito.clientId }} />);
        if (id.registration && id.registration.length) out.push(<p key="rg"><strong>Self-registration pages: </strong>{id.registration.join(', ')}</p>);
      }
      if (d.probes && d.probes.length) {
        out.push(<h3 key="pbh">Active probes (read-only GET requests)</h3>);
        out.push(<Table key="pbt" cols={[{ label: 'Path', get: (p) => p.path }, { label: 'HTTP status', num: true, get: (p) => p.status }, { label: 'Result', get: (p) => p.exposed ? <SevChip sev="critical">Exposed</SevChip> : 'not exposed' }]} rows={d.probes} />);
      }
      if (d.notAssessed && d.notAssessed.length) { out.push(<h3 key="nah">What a remote scan cannot tell you</h3>); out.push(<ul key="nal">{d.notAssessed.map((t, i) => <li key={i}>{t}</li>)}</ul>); }
      return out;
    }
    default:
      return [];
  }
}
