'use client';
import React from 'react';

const ZONES = [
  { from: 0, to: 35, key: 'stormy', label: 'Stormy', color: 'var(--critical)' },
  { from: 35, to: 55, key: 'rain', label: 'Rain', color: 'var(--serious)' },
  { from: 55, to: 75, key: 'change', label: 'Change', color: 'var(--warning)' },
  { from: 75, to: 90, key: 'fair', label: 'Fair', color: 'var(--good-soft)' },
  { from: 90, to: 100, key: 'clear', label: 'Clear', color: 'var(--good)' },
];
const cx = 190, cy = 178, r = 122;
function polar(score, rad) { const a = Math.PI * (1 - score / 100); return [cx + rad * Math.cos(a), cy - rad * Math.sin(a)]; }
function arc(a, b) {
  const p = polar(a, r), q = polar(b, r);
  return `M${p[0].toFixed(1)} ${p[1].toFixed(1)} A${r} ${r} 0 0 1 ${q[0].toFixed(1)} ${q[1].toFixed(1)}`;
}

export default function Barometer({ score, band }) {
  const ticks = [];
  for (let t = 0; t <= 100; t += 10) {
    const a = polar(t, r - 13), b = polar(t, r - (t % 50 === 0 ? 22 : 18));
    ticks.push(<line key={t} x1={a[0]} y1={a[1]} x2={b[0]} y2={b[1]} stroke="var(--axis)" strokeWidth="1.5" />);
  }
  const needle = polar(score, r - 30);
  return (
    <svg viewBox="0 0 380 232" role="img" aria-label={`Safety barometer: ${score} out of 100, ${band.label}`}>
      {ZONES.map((z) => {
        const gap = 0.7;
        const mid = (z.from + z.to) / 2, lp = polar(mid, r + 24);
        return (
          <React.Fragment key={z.key}>
            <path d={arc(z.from + (z.from ? gap : 0), z.to - (z.to < 100 ? gap : 0))} fill="none" stroke={z.color} strokeWidth="16" opacity={z.key === band.key ? 1 : 0.38} />
            <text x={lp[0].toFixed(1)} y={(lp[1] + 4).toFixed(1)} textAnchor={mid < 40 ? 'end' : mid > 60 ? 'start' : 'middle'} className={'baro-zone-label' + (z.key === band.key ? ' on' : '')}>{z.label}</text>
          </React.Fragment>
        );
      })}
      {ticks}
      <line x1={cx} y1={cy} x2={needle[0].toFixed(1)} y2={needle[1].toFixed(1)} stroke="var(--ink)" strokeWidth="3" strokeLinecap="round" />
      <circle cx={cx} cy={cy} r="7" fill="var(--ink)" />
      <circle cx={cx} cy={cy} r="2.5" fill="var(--surface)" />
      <text x={cx} y={cy - 34} textAnchor="middle" className="baro-score">{score}</text>
      <text x={cx} y={cy + 34} textAnchor="middle" className="baro-band">{band.label} · out of 100</text>
    </svg>
  );
}
