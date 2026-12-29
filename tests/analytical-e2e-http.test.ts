import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { createApp } from '../server.ts';
import { SecurityStore } from '../server/core.ts';
import { MemoryCoreRepository, type MetadataRecord } from '../server/repositories.ts';

async function withHttpApp(
  store: SecurityStore,
  repo: MemoryCoreRepository | null,
  fn: (baseUrl: string) => Promise<void>,
) {
  const app = createApp(store, repo);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    await fn(baseUrl);
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
  }
}

async function loginCookie(baseUrl: string, identifier: string, password: string): Promise<string> {
  const res = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'SINSE-Client' },
    body: JSON.stringify({ identifier, password }),
  });
  assert.equal(res.status, 200);
  const setCookie = res.headers.get('set-cookie');
  assert(setCookie, 'Missing session cookie');
  return setCookie.split(';')[0];
}

test('HTTP E2E: auth/RBAC, fail-closed 503, ingestion, correlate.v1, crosslink.v1 -> graphProjection, and audit', async () => {
  const store = new SecurityStore({
    adminIdentifier: 'admin.e2e',
    adminPassword: 'Admin-Strong-Password-2026!',
    enableBootstrap: false,
    bootstrapToken: '',
  });
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });

  await withHttpApp(store, repo, async (baseUrl) => {
    // 1. Unauthenticated request blocked (401)
    const unauthRes = await fetch(`${baseUrl}/api/cross-link/query`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'SINSE-Client' },
      body: JSON.stringify({ keys: ['META-E2E-1'] }),
    });
    assert.equal(unauthRes.status, 401);

    const adminCookie = await loginCookie(baseUrl, 'admin.e2e', 'Admin-Strong-Password-2026!');

    // Seed an auditor user without crosslink:execute / metadata:write permissions
    store.seedUser('auditor.e2e', 'Auditor-Strong-Password-2026!', 'auditor');
    const auditorCookie = await loginCookie(baseUrl, 'auditor.e2e', 'Auditor-Strong-Password-2026!');

    // 2. RBAC denies auditor on crosslink endpoint (403)
    const deniedRes = await fetch(`${baseUrl}/api/cross-link/query`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: auditorCookie,
      },
      body: JSON.stringify({ keys: ['META-E2E-1'] }),
    });
    assert.equal(deniedRes.status, 403);

    // 3. Preview dossier/triage stays strictly read-only / fail-closed (503) when storage unconfigured
    const previewWriteRes = await fetch(`${baseUrl}/api/preview/dossiers`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: adminCookie,
      },
      body: JSON.stringify({ title: 'Não deve gravar' }),
    });
    assert.equal(previewWriteRes.status, 503);

    // 4. PII ingestion rejected (400)
    const piiRes = await fetch(`${baseUrl}/api/metadata`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: adminCookie,
      },
      body: JSON.stringify({
        recordKey: 'META-PII-01',
        entityType: 'processo',
        entityRef: 'PROC-PII',
        provenance: 'EXT',
        sourceRef: 'EXT-PII',
        attributes: { bi: '000000000LA000' },
      }),
    });
    assert.equal(piiRes.status, 400);

    // 5. Ingest contradicting pair + corroborated pair via HTTP
    const ingest = async (body: Record<string, unknown>) => {
      const r = await fetch(`${baseUrl}/api/metadata`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'SINSE-Client',
          Cookie: adminCookie,
        },
        body: JSON.stringify(body),
      });
      assert.equal(r.status, 201);
      return ((await r.json()) as { data: MetadataRecord }).data;
    };

    const recA = await ingest({
      recordKey: 'META-E2E-CONF',
      entityType: 'infraestrutura',
      entityRef: 'SUB-LUANDA-E2E',
      provenance: 'RT',
      sourceRef: 'RT-E2E-1',
      windowStart: '2026-12-28T08:00:00Z',
      windowEnd: '2026-12-28T12:00:00Z',
      tags: ['energia'],
      attributes: { setor: 'energia', estado: 'ativo' },
    });
    const recB = await ingest({
      recordKey: 'META-E2E-CONF',
      entityType: 'infraestrutura',
      entityRef: 'SUB-LUANDA-E2E',
      provenance: 'OSINT',
      sourceRef: 'OSINT-E2E-2',
      windowStart: '2026-12-28T09:00:00Z',
      windowEnd: '2026-12-28T11:00:00Z',
      tags: ['energia'],
      attributes: { setor: 'telecom', estado: 'inativo' },
    });
    // Mark a synthetic mirror record directly on the in-memory repo to verify cross-boundary isolation
    const synMirror = repo.createMetadata(
      {
        recordKey: 'META-E2E-CONF',
        entityType: 'infraestrutura',
        entityRef: 'SUB-LUANDA-E2E',
        provenance: 'DEMO',
        sourceRef: 'DEMO-E2E-3',
        windowStart: '2026-12-28T09:00:00Z',
        windowEnd: '2026-12-28T11:00:00Z',
        tags: ['energia'],
        attributes: { setor: 'energia' },
      },
      'admin.e2e',
    );
    const origList = repo.listMetadata.bind(repo);
    repo.listMetadata = (entityType?: string | null, includeArchived?: boolean) =>
      origList(entityType, includeArchived).map((r) =>
        r.id === synMirror.id ? ({ ...r, is_synthetic: true } as MetadataRecord) : r,
      );

    // 6. correlate.v1 over HTTP preserves isolation & flags contradiction
    const corrRes = await fetch(`${baseUrl}/api/metadata/correlate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: adminCookie,
      },
      body: JSON.stringify({ keys: ['META-E2E-CONF'], ruleVersion: 'correlate.v1', maxResults: 50 }),
    });
    assert.equal(corrRes.status, 200);
    const corrJson = (await corrRes.json()) as {
      data: {
        total_matches: number;
        matches: Array<{ source_ids: string[]; reason: string; rule_id: string }>;
      };
    };
    assert(corrJson.data.matches.some((m) => m.reason.includes('CONTRADIÇÃO: estado,setor')));
    assert(
      !corrJson.data.matches.some(
        (m) => m.source_ids.includes(synMirror.id) && (m.source_ids.includes(recA.id) || m.source_ids.includes(recB.id)),
      ),
    );

    // 7. crosslink.v1 over HTTP returns enriched matches + non-persisted DISPUTED graphProjection
    const xlRes = await fetch(`${baseUrl}/api/cross-link/query`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: adminCookie,
      },
      body: JSON.stringify({ keys: ['META-E2E-CONF'], ruleVersion: 'crosslink.v1', minScore: 0.35 }),
    });
    assert.equal(xlRes.status, 202);
    const xlJson = (await xlRes.json()) as {
      data: {
        status: string;
        result: {
          matchCount: number;
          matches: Array<{
            sourceId: string;
            targetId: string;
            resolutionState: string;
            contradictions: string[];
            provenance: string[];
            sourceRefs: string[];
          }>;
          graphProjection: {
            persisted: boolean;
            autoPromotedConfirmedCount: number;
            contestedCount: number;
            validationState: string;
            partitions: Array<{ is_synthetic: boolean; validationState: string; edges: Array<{ relationType: string; validationState: string }> }>;
          };
        };
      };
    };
    assert.equal(xlJson.data.status, 'completed');
    assert.equal(xlJson.data.result.matchCount, 1);
    const match = xlJson.data.result.matches[0];
    assert.equal(match.resolutionState, 'CONTESTED');
    assert.deepEqual(match.contradictions, ['estado', 'setor']);
    assert.deepEqual(match.provenance, ['OSINT', 'RT']);
    assert.deepEqual(match.sourceRefs, ['OSINT-E2E-2', 'RT-E2E-1']);

    const gp = xlJson.data.result.graphProjection;
    assert.equal(gp.persisted, false);
    assert.equal(gp.autoPromotedConfirmedCount, 0);
    assert.equal(gp.contestedCount, 1);
    assert.equal(gp.validationState, 'DISPUTED');
    assert.equal(gp.partitions.length, 1);
    assert.equal(gp.partitions[0].is_synthetic, false);
    assert.equal(gp.partitions[0].edges[0].relationType, 'conflicting_attribute_signal');
    assert.equal(gp.partitions[0].edges[0].validationState, 'DISPUTED');

    // 8. Audit trail (scope=admin) contains DENIED (auditor RBAC) + METADATA_CORRELATED + CROSSLINK_EXECUTED with persisted=false
    const auditRes = await fetch(`${baseUrl}/api/audit?scope=admin&limit=100`, {
      headers: { Cookie: adminCookie },
    });
    assert.equal(auditRes.status, 200);
    const auditJson = (await auditRes.json()) as {
      events: Array<{ event: string; actor: string; outcome: string; detail: string }>;
    };
    assert(auditJson.events.some((a) => a.outcome === 'DENIED' && a.actor === 'auditor.e2e'));
    assert(auditJson.events.some((a) => a.event === 'METADATA_CORRELATED' && a.outcome === 'ALLOWED'));
    assert(
      auditJson.events.some(
        (a) =>
          a.event === 'CROSSLINK_EXECUTED' &&
          a.outcome === 'ALLOWED' &&
          a.detail.includes('1 contestadas') &&
          a.detail.includes('persisted=false'),
      ),
    );
  });

  // 9. Fail-closed 503 when repository is null
  await withHttpApp(store, null, async (baseUrl) => {
    const adminCookie = await loginCookie(baseUrl, 'admin.e2e', 'Admin-Strong-Password-2026!');
    const noRepoRes = await fetch(`${baseUrl}/api/cross-link/query`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: adminCookie,
      },
      body: JSON.stringify({ keys: ['META-E2E-CONF'] }),
    });
    assert.equal(noRepoRes.status, 503);
  });
});
