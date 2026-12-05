'use client';
import React from 'react';
import { Dot } from './ui';

const RATE = { good: ['pass', 'Good'], ok: ['medium', 'Needs work'], poor: ['critical', 'Poor'] };
const ORDER = ['ttfb', 'fcp', 'lcp', 'tbt', 'cls', 'load', 'weight', 'requests'];

function fmt(m) {
  if (m.value == null) return '—';
  if (m.unit === 'ms') return m.value >= 1000 ? (m.value / 1000).toFixed(2) + ' s' : Math.round(m.value) + ' ms';
  if (m.unit === 'bytes') return m.value >= 1048576 ? (m.value / 1048576).toFixed(1) + ' MB' : Math.round(m.value / 1024) + ' kB';
  return String(Math.round(m.value * 100) / 100);
}

export default function Speed({ speed }) {
  if (!speed || !speed.metrics) return <p className="empty">No speed data in this report.</p>;
  const metrics = (
    <div className="metrics">
      {ORDER.map((k) => {
        const m = speed.metrics[k];
        if (!m) return null;
        const r = m.rating && RATE[m.rating];
        return (
          <div className="metric" key={k}>
            <div className="k" title={m.label}>{m.label}</div>
            <div className="v">{fmt(m)}</div>
            <div className="r">{r ? <><Dot sev={r[0]} />{r[1]}</> : ' '}</div>
          </div>
        );
      })}
    </div>
  );
  return (
    <>
      {speed.score != null ? (
        <div className="speed-row">
          <div className="speed-score">
            <div className="n">{speed.score}</div>
            <div className="muted">{speed.grade} · of 100</div>
            <div className="meter"><i style={{ width: speed.score + '%' }} /></div>
          </div>
          {metrics}
        </div>
      ) : metrics}
      {speed.opportunities && speed.opportunities.length ? (
        <ul className="opps">{speed.opportunities.slice(0, 5).map((o, i) => <li key={i}><strong>{o.title}</strong> — {o.detail}</li>)}</ul>
      ) : null}
      {speed.note ? <p className="muted">{speed.note}</p> : null}
    </>
  );
}
