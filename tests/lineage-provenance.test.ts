import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  LineageDomainError,
  buildLineageFromDossier,
  computeUpstreamLayers,
  findImpactedConclusions,
  redactLineageReportForClearance,
  traceLineageChain,
  validateLineageGraph,
  type LineageEdge,
  type LineageNode,
} from '../src/services/lineageProvenance.ts';
import type { DossierWorkspaceRecord } from '../src/types/sinse.ts';

const ROOT = process.cwd();

test('TD-14.L2: clean lineage chain is CURRENT, applies high-water-mark, and is order-deterministic', () => {
  const nodes: LineageNode[] = [
    {
      nodeId: 'src-1',
      nodeType: 'SOURCE_RECORD',
      version: 2,
      origin: 'OFFICIAL',
      sourceRef: 'diario-rep-2026-01',
      classificationRank: 2,
      sha256Checksum: 'a'.repeat(64),
    },
    {
      nodeId: 'assert-1',
      nodeType: 'ASSERTION',
      version: 1,
      origin: 'OFFICIAL',
      classificationRank: 1,
    },
    {
      nodeId: 'concl-1',
      nodeType: 'CONCLUSION',
      version: 1,
      origin: 'OFFICIAL',
      classificationRank: 1,
    },
  ];
  const edges: LineageEdge[] = [
    { parentId: 'src-1', childId: 'assert-1', relation: 'DERIVED_FROM', recordedVersion: 2 },
    { parentId: 'assert-1', childId: 'concl-1', relation: 'CITED_BY', recordedVersion: 1 },
  ];

  const report = traceLineageChain('concl-1', nodes, edges);
  assert.equal(report.integrityStatus, 'CURRENT');
  assert.equal(report.isStale, false);
  assert.equal(report.effectiveClassificationRank, 2);
  assert.deepEqual(report.upstreamIds, ['assert-1', 'src-1']);
  assert.equal(report.maxDepth, 2);
  assert.deepEqual(report.sourceRefs, ['diario-rep-2026-01']);
  assert.deepEqual(report.findings, []);
  assert.equal(
    report.digestSha256,
    '7a077290617a6d8c4e5d042a86c86bddd48f338d4f49ffae270fff2f190b9354',
  );

  const reversed = traceLineageChain('concl-1', [...nodes].reverse(), [...edges].reverse());
  assert.equal(report.digestSha256, reversed.digestSha256);

  const layers = computeUpstreamLayers('concl-1', nodes, edges);
  assert.deepEqual(layers, [
    { depth: 0, nodeIds: ['concl-1'] },
    { depth: 1, nodeIds: ['assert-1'] },
    { depth: 2, nodeIds: ['src-1'] },
  ]);
});

test('TD-14.L2: revoked, superseded, and version drift propagate staleness and impacted conclusions', () => {
  const nodes: LineageNode[] = [
    {
      nodeId: 'src-rev',
      nodeType: 'SOURCE_RECORD',
      version: 1,
      status: 'REVOKED',
      sourceRef: 'ref-rev',
    },
    {
      nodeId: 'src-old',
      nodeType: 'DOCUMENT',
      version: 3,
      status: 'SUPERSEDED',
      sourceRef: 'ref-old',
      supersededBy: 'src-new',
    },
    { nodeId: 'tx-1', nodeType: 'TRANSFORM', version: 1 },
    { nodeId: 'assert-1', nodeType: 'ASSERTION', version: 1 },
    { nodeId: 'concl-1', nodeType: 'CONCLUSION', version: 1 },
  ];
  const edges: LineageEdge[] = [
    { parentId: 'src-rev', childId: 'tx-1', relation: 'DERIVED_FROM', recordedVersion: 1 },
    { parentId: 'src-old', childId: 'assert-1', relation: 'CITED_BY', recordedVersion: 2 },
    { parentId: 'tx-1', childId: 'assert-1', relation: 'DERIVED_FROM' },
    { parentId: 'assert-1', childId: 'concl-1', relation: 'DERIVED_FROM' },
  ];

  const report = traceLineageChain('concl-1', nodes, edges);
  assert.equal(report.integrityStatus, 'COMPROMISED');
  assert.equal(report.isStale, true);
  assert.deepEqual(
    new Set(report.findings.map((f) => f.code)),
    new Set(['STALE_REVOKED_SOURCE', 'STALE_SUPERSEDED_SOURCE', 'STALE_VERSION_DRIFT']),
  );
  assert.deepEqual(findImpactedConclusions('src-rev', nodes, edges), ['assert-1', 'concl-1']);
});

test('TD-14.L2: missing provenance, synthetic contamination, and invalid graphs fail closed', () => {
  const nodes: LineageNode[] = [
    { nodeId: 'doc-demo', nodeType: 'DOCUMENT', origin: 'DEMO', sourceRef: '' },
    { nodeId: 'concl-op', nodeType: 'CONCLUSION', origin: 'OFFICIAL' },
  ];
  const report = traceLineageChain('concl-op', nodes, [{ parentId: 'doc-demo', childId: 'concl-op' }]);
  assert.equal(report.integrityStatus, 'COMPROMISED');
  assert.deepEqual(
    new Set(report.findings.map((f) => f.code)),
    new Set(['MISSING_PROVENANCE', 'SYNTHETIC_CONTAMINATION']),
  );

  assert.throws(
    () =>
      validateLineageGraph(
        [
          { nodeId: 'a', nodeType: 'ASSERTION' },
          { nodeId: 'b', nodeType: 'CONCLUSION' },
        ],
        [
          { parentId: 'a', childId: 'b' },
          { parentId: 'b', childId: 'a' },
        ],
      ),
    LineageDomainError,
  );
  assert.throws(
    () => validateLineageGraph([{ nodeId: 'a', nodeType: 'ASSERTION' }], [{ parentId: 'missing', childId: 'a' }]),
    LineageDomainError,
  );
  assert.throws(
    () => validateLineageGraph([{ nodeId: 'a', nodeType: 'ASSERTION' }], [{ parentId: 'a', childId: 'a' }]),
    LineageDomainError,
  );
  assert.throws(
    () => validateLineageGraph([{ nodeId: 'bad', nodeType: 'DOCUMENT', sha256Checksum: 'xyz' }], []),
    LineageDomainError,
  );
});

test('TD-14.L2: dossier lineage adapter stays acyclic on bidirectional edges and redacts above clearance', () => {
  const dossier: DossierWorkspaceRecord = {
    dossier_id: 'dos-001',
    title: 'Dossiê Teste Linhagem',
    classification_level: 'RESERVADO',
    validation_state: 'VERIFIED',
    correlation_id: 'corr-dos-001',
    is_synthetic: false,
    clearance_ceiling: 'RESERVADO',
    clearance_locked_reason: null,
    withheld_classified_items: 0,
    buckets: {
      FACT_CONFIRMED: [],
      METADATA: [],
      UNVERIFIED_CONTENT: [],
      SOURCE_UNAVAILABLE: [],
    },
    artifacts: [
      {
        artifact_id: 'art-pub',
        source: 'diario-oficial',
        type: 'document',
        bucket: 'FACT_CONFIRMED',
        classification_level: 'PUBLICO',
        provenance_date: '2026-12-28',
        validation_state: 'VERIFIED',
        correlation_id: 'corr-1',
        is_synthetic: false,
        summary: 'Registo público',
      },
      {
        artifact_id: 'art-sec',
        source: 'fonte-ultra-sigilosa',
        type: 'report',
        bucket: 'METADATA',
        classification_level: 'SECRETO',
        provenance_date: '2026-12-29',
        validation_state: 'DISPUTED',
        correlation_id: 'corr-2',
        is_synthetic: false,
        summary: 'Relatório confidencial',
      },
    ],
    graph: {
      nodes: [
        {
          node_id: 'n1',
          label: 'Entidade A',
          node_type: 'Entity',
          source: 'diario-oficial',
          classification_level: 'PUBLICO',
          provenance_date: '2026-12-28',
          validation_state: 'VERIFIED',
          correlation_id: 'corr-1',
          is_synthetic: false,
          artifact_ids: ['art-pub'],
        },
        {
          node_id: 'n2',
          label: 'Entidade B',
          node_type: 'Entity',
          source: 'fonte-ultra-sigilosa',
          classification_level: 'SECRETO',
          provenance_date: '2026-12-29',
          validation_state: 'UNAVAILABLE',
          correlation_id: 'corr-2',
          is_synthetic: false,
          artifact_ids: ['art-sec'],
        },
      ],
      edges: [
        {
          edge_id: 'e1',
          source_node_id: 'n1',
          target_node_id: 'n2',
          relation_type: 'LINKED_TO',
          explicit_basis: 'art-pub',
          evidence_artifact_id: 'art-pub',
          source: 'diario-oficial',
          classification_level: 'PUBLICO',
          validation_state: 'VERIFIED',
          is_synthetic: false,
        },
        {
          edge_id: 'e2',
          source_node_id: 'n2',
          target_node_id: 'n1',
          relation_type: 'LINKED_TO',
          explicit_basis: 'art-sec',
          evidence_artifact_id: 'art-sec',
          source: 'fonte-ultra-sigilosa',
          classification_level: 'SECRETO',
          validation_state: 'VERIFIED',
          is_synthetic: false,
        },
      ],
    },
    timeline: [],
  };

  const graph = buildLineageFromDossier(dossier);
  const full = traceLineageChain(graph.targetId, graph.nodes, graph.edges);
  assert.equal(full.integrityStatus, 'COMPROMISED');
  assert.equal(full.effectiveClassificationRank, 4);

  const redacted = redactLineageReportForClearance(full, graph.nodes, 2);
  assert.equal(redacted.redactedNodeCount, 2);
  assert.equal(redacted.sourceRefs.includes('fonte-ultra-sigilosa'), false);
  assert.equal(redacted.upstreamIds.includes('art:art-sec'), false);
  assert.equal(redacted.upstreamIds.includes('node:n2'), false);
  assert.equal(JSON.stringify(redacted).includes('fonte-ultra-sigilosa'), false);
  assert.equal(redacted.effectiveClassificationRank, 4);
});

test('TD-14.L2: DossiersWorkspacePanel mounts LineageProvenancePanel behind explicit toggle', () => {
  const panelSrc = fs.readFileSync(path.join(ROOT, 'src/components/DossiersWorkspacePanel.tsx'), 'utf8');
  assert.match(panelSrc, /import \{ LineageProvenancePanel \} from '\.\/LineageProvenancePanel';/);
  assert.match(panelSrc, /data-testid="toggle-lineage-panel-btn"/);
  assert.match(panelSrc, /<LineageProvenancePanel/);
});
