import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { createApp } from '../server.ts';
import { SecurityStore } from '../server/core.ts';
import { MemoryCoreRepository, type MetadataRecord } from '../server/repositories.ts';
import {
  AUDIT_LOG_FAILED,
  CLEARANCE_PROVIDER_UNCONFIGURED,
  DOSSIER_STORAGE_NOT_CONFIGURED,
  buildDossierFromMetadataRecords,
  sortTimelineEvents,
  validateGraphEdgeIntegrity,
  type DossierArtifactDto,
  type DossierGraphEdgeDto,
  type DossierGraphNodeDto,
  type DossierTimelineEventDto,
} from '../server/dossiersPreview.ts';
import { ApiError, validateDossierPreviewListResponse } from '../src/api/client.ts';

async function startTestServer(store: SecurityStore, repo: MemoryCoreRepository | null) {
  const app = createApp(store, repo);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;
  return {
    baseUrl,
    close: () =>
      new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve())),
      ),
  };
}

function createAuthCookie(
  store: SecurityStore,
  identifier: string,
  role: 'administrator' | 'analyst' | 'auditor',
): string {
  store.seedUser(identifier, 'Credencial-Forte-2026', role);
  const auth = store.authenticate(identifier, 'Credencial-Forte-2026', '127.0.0.1');
  assert.equal(auth.ok, true);
  assert.ok(auth.user);
  const { rawToken } = store.createSession(auth.user, '127.0.0.1');
  return `sinse_session=${encodeURIComponent(rawToken)}`;
}

test('validateGraphEdgeIntegrity blocks inferred relations, self-edges, dangling nodes, missing evidence, and synthetic mismatch', () => {
  const nodes: DossierGraphNodeDto[] = [
    {
      node_id: 'n1',
      label: 'A',
      node_type: 'entidade',
      source: 's1',
      classification_level: 'PUBLICO',
      provenance_date: null,
      validation_state: 'UNVERIFIED',
      correlation_id: 'c1',
      is_synthetic: true,
      artifact_ids: ['a1'],
    },
    {
      node_id: 'n2',
      label: 'B',
      node_type: 'documento',
      source: 's1',
      classification_level: 'PUBLICO',
      provenance_date: null,
      validation_state: 'UNVERIFIED',
      correlation_id: 'c1',
      is_synthetic: true,
      artifact_ids: ['a1'],
    },
  ];
  const artifacts: DossierArtifactDto[] = [
    {
      artifact_id: 'a1',
      source: 's1',
      type: 'documento',
      bucket: 'METADATA',
      classification_level: 'PUBLICO',
      provenance_date: null,
      validation_state: 'UNVERIFIED',
      correlation_id: 'c1',
      is_synthetic: true,
      summary: 'Artefacto preview',
    },
  ];
  const validEdge: DossierGraphEdgeDto = {
    edge_id: 'e1',
    source_node_id: 'n1',
    target_node_id: 'n2',
    relation_type: 'referenciado_em',
    explicit_basis: 'Consta do artefacto a1.',
    evidence_artifact_id: 'a1',
    source: 's1',
    classification_level: 'PUBLICO',
    validation_state: 'UNVERIFIED',
    is_synthetic: true,
  };

  assert.equal(validateGraphEdgeIntegrity(nodes, [validEdge], artifacts, true).valid, true);
  assert.equal(
    validateGraphEdgeIntegrity(nodes, [{ ...validEdge, relation_type: 'coincidencia' }], artifacts, true)
      .valid,
    false,
  );
  assert.equal(
    validateGraphEdgeIntegrity(nodes, [{ ...validEdge, target_node_id: 'n1' }], artifacts, true).valid,
    false,
  );
  assert.equal(
    validateGraphEdgeIntegrity(nodes, [{ ...validEdge, target_node_id: 'missing' }], artifacts, true)
      .valid,
    false,
  );
  assert.equal(
    validateGraphEdgeIntegrity(
      nodes,
      [{ ...validEdge, evidence_artifact_id: 'missing-art' }],
      artifacts,
      true,
    ).valid,
    false,
  );
  assert.equal(
    validateGraphEdgeIntegrity(nodes, [{ ...validEdge, is_synthetic: false }], artifacts, true).valid,
    false,
  );
  assert.equal(
    validateGraphEdgeIntegrity(nodes, [validEdge, validEdge], artifacts, true).valid,
    false,
  );
});

test('sortTimelineEvents sorts deterministically and places undated events strictly last', () => {
  const base = {
    node_id: null,
    artifact_id: 'a1',
    label: 'ev',
    source: 's1',
    bucket: 'METADATA' as const,
    classification_level: 'PUBLICO' as const,
    validation_state: 'UNVERIFIED' as const,
    correlation_id: 'c1',
    is_synthetic: true,
  };
  const events: DossierTimelineEventDto[] = [
    { ...base, event_id: 'ev-undated-b', occurred_at_utc: null },
    { ...base, event_id: 'ev-2', occurred_at_utc: '2026-12-22T09:00:00Z' },
    { ...base, event_id: 'ev-undated-a', occurred_at_utc: null },
    { ...base, event_id: 'ev-1', occurred_at_utc: '2026-12-20T10:00:00Z' },
  ];
  assert.deepEqual(
    sortTimelineEvents(events).map((e) => e.event_id),
    ['ev-1', 'ev-2', 'ev-undated-a', 'ev-undated-b'],
  );
});

test('buildDossierFromMetadataRecords keeps zero inferred edges and strictly marks METADATA/UNVERIFIED/PUBLICO/synthetic', () => {
  assert.deepEqual(buildDossierFromMetadataRecords([]), []);
  const records: MetadataRecord[] = [
    {
      id: 'meta-1',
      recordKey: 'REC-001',
      version: 1,
      entityType: 'entidade',
      entityRef: 'ORG-ALFA',
      provenance: 'preview-seed',
      sourceRef: 'SRC-1',
      windowStart: '2026-12-19T12:00:00Z',
      windowEnd: null,
      tags: [],
      attributes: {},
      archived: false,
      createdBy: 'analista',
      createdAt: '2026-12-20T00:00:00Z',
      updatedBy: 'analista',
      updatedAt: '2026-12-20T00:00:00Z',
    },
    {
      id: 'meta-2',
      recordKey: 'REC-002',
      version: 1,
      entityType: 'documento',
      entityRef: 'DOC-BETA',
      provenance: 'preview-seed',
      sourceRef: 'SRC-2',
      windowStart: null,
      windowEnd: null,
      tags: [],
      attributes: {},
      archived: false,
      createdBy: 'analista',
      createdAt: '2026-12-21T00:00:00Z',
      updatedBy: 'analista',
      updatedAt: '2026-12-21T00:00:00Z',
    },
  ];
  const [dossier] = buildDossierFromMetadataRecords(records);
  assert.equal(dossier.is_synthetic, true);
  assert.equal(dossier.classification_level, 'PUBLICO');
  assert.equal(dossier.clearance_ceiling, 'PUBLICO');
  assert.equal(dossier.clearance_locked_reason, CLEARANCE_PROVIDER_UNCONFIGURED);
  assert.equal(dossier.buckets.FACT_CONFIRMED.length, 0);
  assert.equal(dossier.buckets.METADATA.length, 2);
  assert.equal(dossier.graph.nodes.length, 2);
  assert.equal(dossier.graph.edges.length, 0);
  assert.equal(dossier.timeline.length, 2);
});

test('preview dossier routes enforce auth, RBAC, 503 storage fail-closed, audit fail-closed, and client validator invariants', async () => {
  const store = new SecurityStore({ enableBootstrap: false });
  const analystCookie = createAuthCookie(store, 'analista.dos', 'analyst');
  const auditorCookie = createAuthCookie(store, 'auditor.dos', 'auditor');
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const { baseUrl, close } = await startTestServer(store, repo);

  try {
    // 1. Unauthenticated -> 401
    const unauth = await fetch(`${baseUrl}/api/preview/dossiers`);
    assert.equal(unauth.status, 401);

    // 2. Auditor lacks search:execute -> 403
    const audGet = await fetch(`${baseUrl}/api/preview/dossiers`, {
      headers: { Cookie: auditorCookie },
    });
    assert.equal(audGet.status, 403);

    // 3. Empty in-memory preview returns 200 with PUBLICO ceiling + actionsEnabled=false
    const emptyRes = await fetch(`${baseUrl}/api/preview/dossiers`, {
      headers: { Cookie: analystCookie },
    });
    assert.equal(emptyRes.status, 200);
    const emptyJson = validateDossierPreviewListResponse(await emptyRes.json());
    assert.equal(emptyJson.storageMode, 'in-memory-preview');
    assert.equal(emptyJson.is_synthetic, true);
    assert.equal(emptyJson.clearanceCeiling, 'PUBLICO');
    assert.equal(emptyJson.clearanceLockedReason, CLEARANCE_PROVIDER_UNCONFIGURED);
    assert.equal(emptyJson.actionsEnabled, false);
    assert.equal(emptyJson.total, 0);

    // 4. Write strictly fails closed with 503 DOSSIER_STORAGE_NOT_CONFIGURED
    const postRes = await fetch(`${baseUrl}/api/preview/dossiers`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: baseUrl,
        Cookie: analystCookie,
      },
      body: JSON.stringify({ title: 'Tentativa' }),
    });
    assert.equal(postRes.status, 503);
    assert.equal(((await postRes.json()) as { code: string }).code, DOSSIER_STORAGE_NOT_CONFIGURED);

    // 5. Client validator rejects in-memory-preview without is_synthetic=true
    assert.throws(
      () =>
        validateDossierPreviewListResponse({
          contractVersion: '1.0.0',
          requestId: 'r-1',
          storageMode: 'in-memory-preview',
          repositoryAvailable: true,
          is_synthetic: false,
          error_code: null,
          clearanceCeiling: 'PUBLICO',
          clearanceLockedReason: CLEARANCE_PROVIDER_UNCONFIGURED,
          actionsEnabled: false,
          actionsDisabledReason: 'blocked',
          items: [],
          total: 0,
          checkedAt: '2026-12-25T17:00:00Z',
        }),
      (err: unknown) => err instanceof ApiError && err.code === 'INVALID_ENVELOPE',
    );
  } finally {
    await close();
  }

  // 6. Without repo, GET returns 503 DOSSIER_STORAGE_NOT_CONFIGURED
  const noRepoSrv = await startTestServer(store, null);
  try {
    const noRepoRes = await fetch(`${noRepoSrv.baseUrl}/api/preview/dossiers`, {
      headers: { Cookie: analystCookie },
    });
    assert.equal(noRepoRes.status, 503);
    assert.equal(
      ((await noRepoRes.json()) as { code: string }).code,
      DOSSIER_STORAGE_NOT_CONFIGURED,
    );
  } finally {
    await noRepoSrv.close();
  }

  // 7. Audit failure fails closed with 503 AUDIT_LOG_FAILED
  const failingStore = new SecurityStore({ enableBootstrap: false });
  const failCookie = createAuthCookie(failingStore, 'analista.fail', 'analyst');
  failingStore.recordAudit = () => {
    throw new Error('AUDIT_DOWN');
  };
  const failSrv = await startTestServer(failingStore, repo);
  try {
    const failRes = await fetch(`${failSrv.baseUrl}/api/preview/dossiers`, {
      headers: { Cookie: failCookie },
    });
    assert.equal(failRes.status, 503);
    assert.equal(((await failRes.json()) as { code: string }).code, AUDIT_LOG_FAILED);
  } finally {
    await failSrv.close();
  }
});
