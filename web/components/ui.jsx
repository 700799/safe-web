'use client';
import React from 'react';

export const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info', pass: 'Passed' };
export const SEV_ICON = { critical: '✕', high: '!', medium: '!', low: '', info: '', pass: '✓' };
export const TILE_STATUS = { critical: 'Critical', high: 'High risk', medium: 'Needs attention', low: 'Minor issues', info: 'Nothing notable', pass: 'Good' };

export function Dot({ sev }) {
  return <span className={'dot sev-' + sev} aria-hidden="true">{SEV_ICON[sev]}</span>;
}

export function SevChip({ sev, children }) {
  return (
    <span className={'chip sev-' + sev}>
      <span className="dot" aria-hidden="true">{SEV_ICON[sev]}</span>
      {children != null ? children : SEV_LABEL[sev]}
    </span>
  );
}

export function Table({ cols, rows }) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>{cols.map((c, i) => <th key={i} className={c.num ? 'num' : undefined}>{c.label}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((row, ri) => (
            <tr key={ri}>
              {cols.map((c, ci) => {
                const v = c.get(row);
                return <td key={ci} className={c.num ? 'num' : undefined}>{v == null || v === '' ? '—' : v}</td>;
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Kv({ data }) {
  const keys = Object.keys(data || {}).filter((k) => {
    const v = data[k];
    return !(v == null || v === '' || (Array.isArray(v) && !v.length));
  });
  if (!keys.length) return null;
  return (
    <dl className="kv">
      {keys.map((k) => <React.Fragment key={k}><dt>{k}</dt><dd>{Array.isArray(data[k]) ? data[k].join(', ') : String(data[k])}</dd></React.Fragment>)}
    </dl>
  );
}

export function ago(iso) {
  const s = (Date.now() - new Date(iso)) / 1000;
  if (s < 90) return 'just now';
  if (s < 5400) return Math.round(s / 60) + ' min ago';
  if (s < 129600) return Math.round(s / 3600) + ' h ago';
  return Math.round(s / 86400) + ' days ago';
}

export function parseTarget(input) {
  let s = String(input || '').trim();
  if (!s) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'https://' + s;
  try {
    const u = new URL(s);
    if (!/^https?:$/.test(u.protocol) || !u.hostname.includes('.')) return null;
    return u;
  } catch { return null; }
}
