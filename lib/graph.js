'use strict';
// The "blackboard": two graphs the checks contribute to and share.
//   Asset Graph       — the infrastructure discovered (site, hosts, components, endpoints, IdPs)
//   Exploration Graph — the paths that were tested and how they came out
// Both are read-only summaries assembled from what the checks already found; nothing new is
// requested here. Published as graph.json for API consumers and sub-agents.

function buildGraph(ctx, categories, pages) {
  const site = ctx.target.host;
  const nodes = new Map();
  const edges = [];
  const node = (id, type, label, meta) => { if (!nodes.has(id)) nodes.set(id, { id, type, label: label || id, meta: meta || {} }); return id; };
  const edge = (from, to, rel) => { if (from && to) edges.push({ from, to, rel }); };

  node('site:' + site, 'site', site, { url: ctx.target.href });

  // hosts contacted (from the call-out summary)
  for (const h of (categories.callouts.data.hosts || [])) {
    if (h.firstParty) continue;
    const id = node('host:' + h.host, 'host', h.host, { kind: h.label, category: h.category, requests: h.requests, malicious: !!h.malicious, insecure: !!h.insecure });
    edge('site:' + site, id, 'contacts');
  }

  // components (the SBOM)
  for (const c of (categories.sbom.data.components || [])) {
    const id = node('component:' + (c.purl || c.key), 'component', c.version ? `${c.name} ${c.version}` : c.name, { type: c.type, eol: !!c.eol, outdated: !!c.outdated });
    edge('site:' + site, id, 'runs');
  }

  // endpoints (routes harvested from client code + API specs + probed paths)
  const endpoints = new Set((ctx.discoveredEndpoints || []));
  for (const p of (categories.exposure.data.probes || [])) if (p.exposed) endpoints.add(p.path);
  let shown = 0;
  for (const e of endpoints) {
    if (shown++ >= 150) break;
    const id = node('endpoint:' + e, 'endpoint', e, {});
    edge('site:' + site, id, 'exposes');
  }

  // identity providers
  for (const name of ((categories.exposure.data.identity && categories.exposure.data.identity.idps) || [])) {
    const id = node('idp:' + name, 'idp', name, {});
    edge('site:' + site, id, 'authenticates-via');
  }

  // --- exploration graph: every path we actually touched, and the outcome
  const tested = [];
  for (const p of pages || []) tested.push({ path: new URL(p.finalUrl || p.url, ctx.target.href).pathname, method: 'GET', status: p.status, outcome: p.error ? 'error' : 'visited' });
  for (const p of (categories.exposure.data.probes || [])) tested.push({ path: p.path, method: 'GET', status: p.status, outcome: p.exposed ? 'exposed' : (p.status === 200 ? 'reachable' : 'absent') });
  for (const e of (ctx.browser && ctx.browser.events) || []) if (e.kind === 'private-network') tested.push({ path: e.detail, method: 'GET', status: null, outcome: 'blocked' });

  const assetNodes = [...nodes.values()];
  const byType = (t) => assetNodes.filter((n) => n.type === t).length;
  return {
    note: 'Discovered infrastructure (asset graph) and tested paths (exploration graph). Built only from observations already made during this scan.',
    asset: {
      nodes: assetNodes,
      edges,
      summary: { hosts: byType('host'), components: byType('component'), endpoints: byType('endpoint'), idps: byType('idp') },
    },
    exploration: {
      tested: tested.slice(0, 400),
      summary: {
        paths: tested.length,
        exposed: tested.filter((t) => t.outcome === 'exposed').length,
        blocked: tested.filter((t) => t.outcome === 'blocked').length,
        reachable: tested.filter((t) => t.outcome === 'reachable').length,
      },
    },
  };
}

module.exports = { buildGraph };
