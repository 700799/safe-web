'use client';
import React from 'react';
import { CATEGORIES, RANK, compute, visible } from '@/lib/score';
import { SevChip, Dot, TILE_STATUS } from './ui';

export default function Grid({ findings, reduceNoise, onOpen }) {
  const sc = compute(findings, reduceNoise);
  const shown = visible(findings, reduceNoise);
  return (
    <div className="grid">
      {CATEGORIES.map((c) => {
        const fs = shown.filter((f) => f.category === c.id).sort((a, b) => RANK[b.severity] - RANK[a.severity]);
        const cs = sc.categories[c.id];
        const issues = fs.filter((f) => f.severity !== 'pass');
        const top = (issues.length ? issues : fs).slice(0, 3);
        const rest = fs.length - top.length;
        return (
          <button type="button" className={'tile sev-' + cs.worst} key={c.id} onClick={() => onOpen(c)}>
            <div className="tile-head">
              <h3>{c.name}</h3>
              <SevChip sev={cs.worst}>{TILE_STATUS[cs.worst]}</SevChip>
            </div>
            <div className="blurb">{c.blurb}</div>
            <ul>
              {top.length ? top.map((f) => (
                <li key={f.id}><Dot sev={f.severity} /><span>{f.title}</span></li>
              )) : <li><span className="muted">Nothing to report.</span></li>}
            </ul>
            <div className="more">{rest > 0 ? `+${rest} more · open details` : 'Open details'}</div>
          </button>
        );
      })}
    </div>
  );
}
