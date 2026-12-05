'use client';
import React from 'react';
import Modal from './Modal';
import { SevChip } from './ui';
import { RANK, visible, isNoise } from '@/lib/score';
import { dataView } from './dataviews';

export default function DetailModal({ category, report, reduceNoise, onClose }) {
  const all = report.findings.filter((f) => f.category === category.id).sort((a, b) => RANK[b.severity] - RANK[a.severity]);
  const fs = visible(all, reduceNoise);
  const data = (report.categories[category.id] || {}).data || {};
  return (
    <Modal title={category.name} onClose={onClose}>
      {reduceNoise && fs.length !== all.length ? (
        <p className="muted">{all.length - fs.length} low-signal findings hidden by noise reduction. Turn the toggle off to see them.</p>
      ) : null}
      {fs.length ? fs.map((f) => {
        const noise = isNoise(f);
        return (
          <div className={'finding' + (noise ? ' noise' : '')} key={f.id}>
            <div className="f-head">
              <SevChip sev={f.severity} />
              <span className="f-title">{f.title}</span>
              {f.severity !== 'pass' ? <span className="tag">{f.confidence} confidence</span> : null}
              {noise ? <span className="tag">noise</span> : null}
            </div>
            {f.detail ? <p>{f.detail}</p> : null}
            {f.evidence ? <div className="ev">{f.evidence}</div> : null}
            {f.fix ? <p className="fixline"><strong>Fix: </strong>{f.fix}</p> : null}
            {f.ai ? <p className="muted">Model triage: {f.ai.decision.replace(/_/g, ' ')}{f.ai.reason ? ' — ' + f.ai.reason : ''}</p> : null}
          </div>
        );
      }) : <p className="empty">Nothing to report in this category.</p>}
      {dataView(category.id, data, reduceNoise)}
    </Modal>
  );
}
