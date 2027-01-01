import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  computeDegreeCentrality,
  computeDeterministicGraphLayout,
  computeNeighborhood,
  computeShortestAuthorizedPath,
  filterAuthorizedGraph,
} from '../src/services/graphExplorer';
import type {
  DossierArtifactItem,
  DossierGraphEdgeItem,
  DossierGraphNodeItem,
} from '../src/types/sinse';

const ROOT = path.resolve(process.cwd());

function buildFixture() {
  const artifacts: DossierArtifactItem[] = [
    {
      artifact_id: 'art-pub',
      source: 'fonte-pub',
      type: 'documento',
      bucket: 'METADATA',
      classification_level: 'PUBLICO',
      provenance_date: '2026-12-20T09:00:00Z',
      validation_state: 'UNVERIFIED',
      correlation_id: 'corr-1',
      is_synthetic: true,
      summary: 'Evidência pública.',
    },
    {
      artifact_id: 'art-sec',
      source: 'fonte-sec',
      type: 'relatorio',
      bucket: 'METADATA',
      classification_level: 'SECRETO',
      provenance_date: '2026-12-21T09:00:00Z',
      validation_state: 'VERIFIED',
      correlation_id: 'corr-1',
      is_synthetic: true,
      summary: 'Evidência secreta.',
    },
  ];
  const nodes: DossierGraphNodeItem[] = [
    {
      node_id: 'n-a',
      label: 'Entidade Alfa',
      node_type: 'entidade',
      source: 'fonte-pub',
      classification_level: 'PUBLICO',
      provenance_date: '2026-12-20T09:00:00Z',
      validation_state: 'UNVERIFIED',
      correlation_id: 'corr-1',
      is_synthetic: true,
      artifact_ids: ['art-pub'],
    },
    {
      node_id: 'n-b',
      label: 'Entidade Beta',
      node_type: 'entidade',
      source: 'fonte-pub',
      classification_level: 'PUBLICO',
      provenance_date: null,
      validation_state: 'UNVERIFIED',
      correlation_id: 'corr-1',
      is_synthetic: true,
      artifact_ids: ['art-pub'],
    },
    {
      node_id: 'n-c',
      label: 'Ofício Gama',
      node_type: 'documento',
      source: 'fonte-pub',
      classification_level: 'PUBLICO',
      provenance_date: null,
      validation_state: 'VERIFIED',
      correlation_id: 'corr-1',
      is_synthetic: true,
      artifact_ids: ['art-pub'],
    },
    {
      node_id: 'n-s',
      label: 'Alvo Secreto',
      node_type: 'entidade',
      source: 'fonte-sec',
      classification_level: 'SECRETO',
      provenance_date: null,
      validation_state: 'VERIFIED',
      correlation_id: 'corr-1',
      is_synthetic: true,
      artifact_ids: ['art-sec'],
    },
    {
      node_id: 'n-real',
      label: 'Mistura Real',
      node_type: 'entidade',
      source: 'fonte-ext',
      classification_level: 'PUBLICO',
      provenance_date: null,
      validation_state: 'VERIFIED',
      correlation_id: 'corr-1',
      is_synthetic: false,
      artifact_ids: ['art-pub'],
    },
  ];
  const edges: DossierGraphEdgeItem[] = [
    {
      edge_id: 'e-a-s',
      source_node_id: 'n-a',
      target_node_id: 'n-s',
      relation_type: 'vinculo_societario',
      explicit_basis: 'Registo comercial',
      evidence_artifact_id: 'art-pub',
      source: 'fonte-pub',
      classification_level: 'PUBLICO',
      validation_state: 'UNVERIFIED',
      is_synthetic: true,
    },
    {
      edge_id: 'e-s-b',
      source_node_id: 'n-s',
      target_node_id: 'n-b',
      relation_type: 'vinculo_societario',
      explicit_basis: 'Registo comercial',
      evidence_artifact_id: 'art-pub',
      source: 'fonte-pub',
      classification_level: 'PUBLICO',
      validation_state: 'UNVERIFIED',
      is_synthetic: true,
    },
    {
      edge_id: 'e-a-b-sec-ev',
      source_node_id: 'n-a',
      target_node_id: 'n-b',
      relation_type: 'referenciado_em',
      explicit_basis: 'Relatório secreto',
      evidence_artifact_id: 'art-sec',
      source: 'fonte-sec',
      classification_level: 'PUBLICO',
      validation_state: 'VERIFIED',
      is_synthetic: true,
    },
    {
      edge_id: 'e-a-c',
      source_node_id: 'n-a',
      target_node_id: 'n-c',
      relation_type: 'referenciado_em',
      explicit_basis: 'Ofício público',
      evidence_artifact_id: 'art-pub',
      source: 'fonte-pub',
      classification_level: 'PUBLICO',
      validation_state: 'VERIFIED',
      is_synthetic: true,
    },
    {
      edge_id: 'e-inferred',
      source_node_id: 'n-a',
      target_node_id: 'n-b',
      relation_type: 'coincidencia',
      explicit_basis: 'Palpite',
      evidence_artifact_id: 'art-pub',
      source: 'fonte-pub',
      classification_level: 'PUBLICO',
      validation_state: 'UNVERIFIED',
      is_synthetic: true,
    },
  ];
  return { artifacts, nodes, edges };
}

test('filterAuthorizedGraph clamps clearance ceiling, isolates synthetic records, and blocks inferred/secret-evidence edges', () => {
  const { artifacts, nodes, edges } = buildFixture();
  // Even if UI requests rank 4 (ULTRASSECRETO), ceiling PUBLICO clamps to 1.
  const filtered = filterAuthorizedGraph(nodes, edges, artifacts, {
    clearanceCeiling: 'PUBLICO',
    requestedMaxRank: 4,
    dossierIsSynthetic: true,
  });

  assert.equal(filtered.effectiveMaxRank, 1);
  assert.deepEqual(
    filtered.nodes.map((n) => n.node_id),
    ['n-a', 'n-b', 'n-c'],
  );
  assert.deepEqual(
    filtered.edges.map((e) => e.edge_id),
    ['e-a-c'],
  );
  assert.equal(filtered.locallyWithheldCount, 3); // art-sec, n-s, n-real
});

test('shortest authorized path, neighborhood, and centrality never leak hidden topology', () => {
  const { artifacts, nodes, edges } = buildFixture();
  const pub = filterAuthorizedGraph(nodes, edges, artifacts, {
    clearanceCeiling: 'PUBLICO',
    dossierIsSynthetic: true,
  });

  const pubPath = computeShortestAuthorizedPath(pub.nodes, pub.edges, 'n-a', 'n-b', 6);
  assert.equal(pubPath.found, false);
  assert.equal(pubPath.hops, null);

  const hoods = computeNeighborhood(pub.nodes, pub.edges, 'n-a', 2);
  assert.deepEqual(Array.from(hoods.keys()).sort(), ['n-a', 'n-c']);

  const metrics = computeDegreeCentrality(pub.nodes, pub.edges);
  const alpha = metrics.find((m) => m.nodeId === 'n-a');
  assert.ok(alpha);
  assert.equal(alpha.totalDegree, 1);

  const layout = computeDeterministicGraphLayout(pub.nodes, pub.edges, 580, 280);
  assert.equal(layout.size, 3);
  for (const pt of layout.values()) {
    assert.ok(Number.isFinite(pt.x) && Number.isFinite(pt.y));
  }
});

test('SECRETO ceiling unlocks authorized shortest path while keeping synthetic isolation and inferred-edge ban', () => {
  const { artifacts, nodes, edges } = buildFixture();
  const sec = filterAuthorizedGraph(nodes, edges, artifacts, {
    clearanceCeiling: 'SECRETO',
    dossierIsSynthetic: true,
  });
  assert.equal(sec.nodes.some((n) => n.node_id === 'n-s'), true);
  assert.equal(sec.nodes.some((n) => n.node_id === 'n-real'), false);
  assert.equal(sec.edges.some((e) => e.edge_id === 'e-inferred'), false);

  const pathRes = computeShortestAuthorizedPath(sec.nodes, sec.edges, 'n-a', 'n-b', 4);
  assert.equal(pathRes.found, true);
  assert.deepEqual(pathRes.edgeIds, ['e-a-b-sec-ev']);
  assert.equal(pathRes.hops, 1);
});

test('DossiersWorkspacePanel integrates GraphExplorerPanel cleanly with clearance and provenance controls', () => {
  const panelSrc = fs.readFileSync(
    path.join(ROOT, 'src', 'components', 'DossiersWorkspacePanel.tsx'),
    'utf8',
  );
  const explorerSrc = fs.readFileSync(
    path.join(ROOT, 'src', 'components', 'GraphExplorerPanel.tsx'),
    'utf8',
  );

  assert.match(panelSrc, /import \{ GraphExplorerPanel \} from '\.\/GraphExplorerPanel'/);
  assert.match(panelSrc, /toggle-graph-explorer-btn/);
  assert.match(explorerSrc, /filterAuthorizedGraph/);
  assert.match(explorerSrc, /computeShortestAuthorizedPath/);
  assert.match(explorerSrc, /computeDegreeCentrality/);
  assert.match(explorerSrc, /graph-side-inspector/);
  assert.match(explorerSrc, /graph-withheld-count/);
});
