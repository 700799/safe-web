'use client';
import React from 'react';
import Modal from './Modal';
import { Table, SevChip } from './ui';

const OUTCOME = { exposed: ['critical', 'Exposed'], blocked: ['pass', 'Blocked'], reachable: ['low', 'Reachable'], visited: ['info', 'Visited'], absent: ['pass', 'Not present'], error: ['medium', 'Error'] };
const metaStr = (m) => Object.keys(m || {}).filter((k) => m[k] !== false && m[k] != null && m[k] !== '').map((k) => k + ': ' + m[k]).join(', ');

export default function GraphModal({ graph, onClose }) {
  const s = graph.asset.summary, es = graph.exploration.summary;
  return (
    <Modal title="Asset & exploration map" onClose={onClose}>
      <p>{graph.note}</p>
      <div className="counts">
        <SevChip sev="info">{s.hosts} hosts</SevChip>
        <SevChip sev="info">{s.components} components</SevChip>
        <SevChip sev="info">{s.endpoints} endpoints</SevChip>
        <SevChip sev="info">{s.idps} identity providers</SevChip>
        <SevChip sev={es.exposed ? 'high' : 'pass'}>{es.exposed} exposed</SevChip>
        <SevChip sev="info">{es.paths} paths tested</SevChip>
      </div>
      <h3>Asset graph — discovered infrastructure</h3>
      <Table cols={[{ label: 'Type', get: (n) => n.type }, { label: 'Asset', get: (n) => n.label }, { label: 'Notes', get: (n) => metaStr(n.meta) }]} rows={graph.asset.nodes.slice(0, 250)} />
      <h3>Exploration graph — paths tested</h3>
      <Table cols={[
        { label: 'Path', get: (t) => t.path }, { label: 'Method', get: (t) => t.method }, { label: 'Status', num: true, get: (t) => t.status },
        { label: 'Outcome', get: (t) => { const o = OUTCOME[t.outcome] || ['info', t.outcome]; return <SevChip sev={o[0]}>{o[1]}</SevChip>; } },
      ]} rows={graph.exploration.tested.slice(0, 250)} />
    </Modal>
  );
}
