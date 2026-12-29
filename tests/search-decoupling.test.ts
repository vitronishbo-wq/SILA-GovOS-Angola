import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  describeMetadataPersistence,
  parseOptionalIsoDate,
  resolveMetadataMode,
} from '../src/components/MetadataRegistryPanel.tsx';
import { resolveSearchWindowTab } from '../src/components/SearchWindowBody.tsx';

const ROOT = process.cwd();

function read(rel: string): string {
  return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

test('SearchWindowBody decouples Connectors/Dossiers, keeps 3 cohesive tabs, and re-exports cleanly via WindowManager', () => {
  const searchSrc = read('src/components/SearchWindowBody.tsx');
  assert.match(searchSrc, /export type SearchWindowTab = 'search' \| 'metadata' \| 'crosslink';/);
  assert.doesNotMatch(searchSrc, /ConnectorsPanel|DossiersWorkspacePanel|tab === 'connectors'/);
  assert.match(searchSrc, /Conectores &amp; Triagem/);
  assert.match(searchSrc, /Dossiers &amp; Grafo/);

  const wmSrc = read('src/components/WindowManager.tsx');
  assert.match(wmSrc, /export \{ SearchWindowBody \};/);
  assert.doesNotMatch(wmSrc, /function MetadataRegistryPanel/);
  assert.doesNotMatch(wmSrc, /function CorrelationPanel/);
  assert.doesNotMatch(wmSrc, /export function SearchWindowBody/);
  assert.match(wmSrc, /<ConnectorsPanel[\s\S]*?onOpenWindow=\{onOpenWindow\}[\s\S]*?\/>/);
  assert.match(
    wmSrc,
    /<DossiersWorkspacePanel[\s\S]*?defaultExpanded[\s\S]*?initialDossierId=\{win\.payload\?\.initialDossierId\}[\s\S]*?initialCorrelationContext=\{win\.payload\?\.correlationContext\}[\s\S]*?onOpenWindow=\{onOpenWindow\}[\s\S]*?\/>/,
  );
});

test('ConnectorsPanel removes duplicate embedded DossiersWorkspacePanel while preserving runtime route gates', () => {
  const connectorsSrc = read('src/components/ConnectorsPanel.tsx');
  assert.doesNotMatch(connectorsSrc, /DossiersWorkspacePanel/);
  assert.match(connectorsSrc, /resolveRouteSupport\(activeRuntime\)\.fastapiConnectors/);
  assert.match(connectorsSrc, /resolveRouteSupport\(activeRuntime\)\.expressPreviewOsint/);
  assert.match(connectorsSrc, /RUNTIME_ROUTE_UNAVAILABLE/);
  assert.match(connectorsSrc, /RUNTIME_UNKNOWN/);
  assert.match(connectorsSrc, /DEMO_FALLBACK_TRIAGE/);
});

test('MetadataRegistryPanel enforces read/write separation, safe date parsing, runtime persistence labeling, and fail-closed clearing', () => {
  // Pure helpers
  assert.equal(resolveMetadataMode(false, 'write'), 'read');
  assert.equal(resolveMetadataMode(false, 'read'), 'read');
  assert.equal(resolveMetadataMode(true, 'write'), 'write');
  assert.equal(resolveMetadataMode(true, 'read'), 'read');

  assert.deepEqual(parseOptionalIsoDate(''), { ok: true, value: null });
  assert.deepEqual(parseOptionalIsoDate('   '), { ok: true, value: null });
  assert.deepEqual(parseOptionalIsoDate('not-a-date'), { ok: false });
  const validDate = parseOptionalIsoDate('2026-12-26T12:00:00Z');
  assert.equal(validDate.ok, true);
  if (validDate.ok) {
    assert.equal(validDate.value, '2026-12-26T12:00:00.000Z');
  }

  assert.equal(describeMetadataPersistence('fastapi-postgresql').tone, 'durable');
  assert.equal(describeMetadataPersistence('node-preview').tone, 'preview');
  assert.equal(describeMetadataPersistence('unknown').tone, 'unknown');
  assert.equal(describeMetadataPersistence(null).tone, 'unknown');

  // Source guards
  const src = read('src/components/MetadataRegistryPanel.tsx');
  assert.match(src, /Consulta &amp; Histórico/);
  assert.match(src, /Registo \/ Edição/);
  assert.match(src, /fetchBackendRuntime/);
  assert.match(src, /listSeqRef/);
  assert.match(src, /historySeqRef/);
  assert.match(src, /runtimeSeqRef/);
  assert.match(src, /disabled=\{loading\}/);
  assert.match(src, /disabled=\{saving\}/);
  assert.match(src, /clearReadState\(\);/);
  assert.match(src, /resetForm\(\);/);
  assert.match(src, /data-metadata-mode=\{effectiveMode\}/);
});

test('CorrelationPanel is explicitly read-only with stale-request guard and revocation clearing', () => {
  const src = read('src/components/CorrelationPanel.tsx');
  assert.match(src, /Somente leitura \(sem persistência\)/);
  assert.match(src, /requestSeqRef/);
  assert.match(src, /if \(!canExecute\)/);
  assert.match(src, /setResult\(null\);/);
  assert.match(src, /disabled=\{loading\}/);
});

test('SearchWindowBody resets revoked tab, guards stale requests, and surfaces document load errors explicitly', () => {
  assert.equal(resolveSearchWindowTab('metadata', false, true), 'search');
  assert.equal(resolveSearchWindowTab('crosslink', true, false), 'search');
  assert.equal(resolveSearchWindowTab('metadata', true, false), 'metadata');
  assert.equal(resolveSearchWindowTab('crosslink', false, true), 'crosslink');
  assert.equal(resolveSearchWindowTab('search', false, false), 'search');

  const src = read('src/components/SearchWindowBody.tsx');
  assert.match(src, /searchSeqRef/);
  assert.match(src, /docSeqRef/);
  assert.match(src, /setDocError\(err instanceof ApiError \? err\.message : 'Falha ao carregar documento\.'\)/);
  assert.match(src, /if \(!canSearch\)/);
  assert.match(src, /disabled=\{loading \|\| !canSearch\}/);
});

test('MobileShell aligns operational scope props with desktop WindowManager', () => {
  const mobile = read('src/components/MobileShell.tsx');
  assert.match(mobile, /<AuditServiceView scope="operational" \/>/);
  assert.match(mobile, /<AccessControlView scope="operational" initialTab="session" \/>/);
  assert.match(mobile, /<SystemStatusView scope="operational" \/>/);
});
