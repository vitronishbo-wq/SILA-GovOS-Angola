import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  OBJECT_STORAGE_STATUS,
  classifyDocumentOrigin,
  describeDocumentOrigin,
  partitionDocumentsByOrigin,
} from '../src/components/SearchWindowBody.tsx';

const ROOT = process.cwd();

function read(rel: string): string {
  return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

const EXPECTED_DEMO_IDS = [
  'DEMO-RT-2026-001',
  'DEMO-RO-2026-002',
  'DEMO-INF-2026-001',
  'DEMO-INF-2026-002',
  'DEMO-DOC-2026-001',
  'DEMO-DOC-2026-002',
  'DEMO-EVT-2026-001',
  'DEMO-EVT-2026-002',
] as const;

test('classifyDocumentOrigin enforces the 3 explicit states and fails closed to demo', () => {
  assert.equal(classifyDocumentOrigin({ isLocalFile: true }), 'local-temp');
  assert.equal(
    classifyDocumentOrigin({ isLocalFile: true, sourceConnected: true, isSynthetic: false }),
    'local-temp',
  );
  assert.equal(
    classifyDocumentOrigin({ isLocalFile: false, sourceConnected: true, isSynthetic: false }),
    'persisted',
  );

  // Fail-closed: any missing, disconnected, or synthetic indicator must never claim persisted
  assert.equal(
    classifyDocumentOrigin({ isLocalFile: false, sourceConnected: false, isSynthetic: false }),
    'demo',
  );
  assert.equal(
    classifyDocumentOrigin({ isLocalFile: false, sourceConnected: true, isSynthetic: true }),
    'demo',
  );
  assert.equal(
    classifyDocumentOrigin({ isLocalFile: false, sourceConnected: false, isSynthetic: true }),
    'demo',
  );
  assert.equal(classifyDocumentOrigin({}), 'demo');
  assert.equal(classifyDocumentOrigin({ isSynthetic: false }), 'demo');
  assert.equal(classifyDocumentOrigin({ sourceConnected: true }), 'demo');
});

test('describeDocumentOrigin and OBJECT_STORAGE_STATUS avoid fake persistence or S3 claims', () => {
  const persisted = describeDocumentOrigin('persisted');
  const localTemp = describeDocumentOrigin('local-temp');
  const demo = describeDocumentOrigin('demo');

  assert.equal(persisted.tone, 'persisted');
  assert.match(persisted.label, /Persistido/);
  assert.match(persisted.persistenceNote, /binário externo não ligado/);

  assert.equal(localTemp.tone, 'local-temp');
  assert.match(localTemp.label, /Local temporário/);
  assert.match(localTemp.persistenceNote, /Sem upload automático nem persistência/);

  assert.equal(demo.tone, 'demo');
  assert.match(demo.label, /DADOS FICTÍCIOS/);
  assert.match(demo.label, /não persistido/i);

  assert.match(OBJECT_STORAGE_STATUS, /S3\/MinIO/);
  assert.match(OBJECT_STORAGE_STATUS, /pendente \/ indisponível/i);
});

test('partitionDocumentsByOrigin strictly separates operational persisted records from demo records', () => {
  const mixed = [
    { id: 'REAL-01', isSynthetic: false },
    { id: 'DEMO-RT-2026-001', isSynthetic: true },
    { id: 'UNKNOWN-01' },
  ];

  const connected = partitionDocumentsByOrigin(mixed, true);
  assert.deepEqual(
    connected.operational.map((item) => item.id),
    ['REAL-01'],
  );
  assert.deepEqual(
    connected.demo.map((item) => item.id),
    ['DEMO-RT-2026-001', 'UNKNOWN-01'],
  );

  // Even items with isSynthetic: false must stay isolated in demo when sourceConnected is false
  const disconnected = partitionDocumentsByOrigin(mixed, false);
  assert.equal(disconnected.operational.length, 0);
  assert.deepEqual(
    disconnected.demo.map((item) => item.id),
    ['REAL-01', 'DEMO-RT-2026-001', 'UNKNOWN-01'],
  );
});

test('All 8 synthetic DEMO-*-2026-* IDs trace canonically to fixtures/seed_angola_demo.json', () => {
  const raw = read('fixtures/seed_angola_demo.json');
  const parsed = JSON.parse(raw) as {
    meta?: { synthetic?: boolean };
    records?: Array<{ sourceRef: string }>;
  };
  assert.equal(parsed.meta?.synthetic, true);
  const refs = new Set((parsed.records ?? []).map((record) => record.sourceRef));
  for (const id of EXPECTED_DEMO_IDS) {
    assert.equal(refs.has(id), true, `Missing synthetic sourceRef ${id} in fixtures/seed_angola_demo.json`);
  }
});

test('DocumentWindowBody enforces 3-axis Propriedades, permission/stale guards, demo isolation, and explicit errors', () => {
  const wmSrc = read('src/components/WindowManager.tsx');
  assert.match(wmSrc, /useAccessControl/);
  assert.match(wmSrc, /hasPermission\('documents:read'\)/);
  assert.match(wmSrc, /listSeqRef/);
  assert.match(wmSrc, /docOriginRef/);
  assert.match(wmSrc, /disabled=\{docsLoading \|\| mediaLoading \|\| !canReadRemote\}/);
  assert.match(wmSrc, /partitionDocumentsByOrigin<DocumentRecord>\(\s*availableDocs,\s*docsSourceConnected,\s*\)/);

  // 3 explicit axes in Propriedades
  assert.match(wmSrc, /Associação/);
  assert.match(wmSrc, /Sem documento associado/);
  assert.match(wmSrc, /Origem \/ Leitura/);
  assert.match(wmSrc, /OBJECT_STORAGE_STATUS/);

  // Explicit empty vs error handling and retry
  assert.match(wmSrc, /Sem documentos registados na fonte documental activa\./);
  assert.match(wmSrc, /Erro ao consultar índice documental:/);
  assert.match(wmSrc, /Tentar novamente/);
  assert.match(wmSrc, /Modo Demonstração — DADOS FICTÍCIOS/);

  // Always allow returning to list even when list is empty or local file is open
  assert.doesNotMatch(wmSrc, /availableDocs\.length > 0 && \(\s*<button[^>]*onClick=/);
  assert.match(wmSrc, /Voltar à lista/);

  // Avoid nested setState inside updater callback
  assert.doesNotMatch(wmSrc, /setDocOrigin\(\(currentOrigin\) =>/);
});

test('SearchWindowBody isolates demo results, labels selectedDoc provenance, and keeps zero circular imports', () => {
  const searchSrc = read('src/components/SearchWindowBody.tsx');
  assert.doesNotMatch(searchSrc, /from '\.\/WindowManager'/);
  assert.match(searchSrc, /partitionDocumentsByOrigin<SearchResultItem>\(result\.items, result\.sourceConnected === true\)/);
  assert.match(searchSrc, /Resultados operacionais persistidos/);
  assert.match(searchSrc, /Modo Demonstração — DADOS FICTÍCIOS/);
  assert.match(searchSrc, /selectedDocOrigin/);
  assert.match(searchSrc, /OBJECT_STORAGE_STATUS/);
  assert.match(searchSrc, /Origem \/ Leitura:/);
  assert.match(searchSrc, /NÃO PERSISTIDO/);
});
