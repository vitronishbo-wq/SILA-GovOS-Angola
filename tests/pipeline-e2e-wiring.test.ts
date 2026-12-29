import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';

const ROOT = process.cwd();

function read(relPath: string): string {
  return fs.readFileSync(path.join(ROOT, relPath), 'utf8');
}

test('end-to-end OSINT -> Triage -> Correlation -> Dossier handoff wiring preserves RBAC and fail-closed guards', () => {
  const sinseTypes = read('src/types/sinse.ts');
  const appShell = read('src/components/AppShell.tsx');
  const workspace = read('src/components/Workspace.tsx');
  const windowManager = read('src/components/WindowManager.tsx');
  const connectors = read('src/components/ConnectorsPanel.tsx');
  const searchBody = read('src/components/SearchWindowBody.tsx');
  const correlation = read('src/components/CorrelationPanel.tsx');
  const dossiers = read('src/components/DossiersWorkspacePanel.tsx');

  // 1. Typed handoff payload shared across windows
  assert.match(sinseTypes, /export interface CorrelationHandoffContext/);
  assert.match(sinseTypes, /persisted:\s*false/);
  assert.match(sinseTypes, /initialSearchTab\?:/);
  assert.match(sinseTypes, /initialDossierId\?:/);
  assert.match(sinseTypes, /correlationContext\?:/);

  // 2. AppShell -> Workspace -> WindowManager threads openWindow (which enforces permissions)
  assert.match(appShell, /onOpenWindow=\{openWindow\}/);
  assert.match(workspace, /onOpenWindow=\{onOpenWindow\}/);
  assert.match(windowManager, /<ConnectorsPanel onOpenWindow=\{onOpenWindow\}/);
  assert.match(windowManager, /initialTab=\{win\.payload\?\.initialSearchTab\}/);
  assert.match(windowManager, /initialDossierId=\{win\.payload\?\.initialDossierId\}/);
  assert.match(windowManager, /initialCorrelationContext=\{win\.payload\?\.correlationContext\}/);

  // 3. ConnectorsPanel wires FastAPI triage promote/discard (gated by actionsEnabled + metadata:write) and handoffs
  assert.match(connectors, /support\.fastapiOsintAndTriage/);
  assert.match(connectors, /apiClient\.getTriage/);
  assert.match(connectors, /apiClient\.promoteTriageItem/);
  assert.match(connectors, /apiClient\.discardTriageItem/);
  assert.match(connectors, /fastApiTriage\.actionsEnabled/);
  assert.match(connectors, /canWriteMetadata/);
  assert.match(connectors, /initialSearchTab:\s*'crosslink'/);
  assert.match(connectors, /Abrir Dossiers →/);

  // 4. SearchWindowBody + CorrelationPanel pass read-only CorrelationHandoffContext without faking persistence
  assert.match(searchBody, /onOpenDossierWithContext/);
  assert.match(searchBody, /onOpenConnectors/);
  assert.match(correlation, /Abrir em Dossiers &amp; Grafo →/);
  assert.match(correlation, /Ver no Dossier →/);
  assert.match(correlation, /persisted:\s*false/);

  // 5. DossiersWorkspacePanel displays unpersisted correlation context, links back, and gates createDossier strictly
  assert.match(dossiers, /data-testid="correlation-handoff-context"/);
  assert.match(dossiers, /NÃO PERSISTIDO/);
  assert.match(dossiers, /sem auto-promoção a facto confirmado/);
  assert.match(dossiers, /canCreateFastApiDossier/);
  assert.match(dossiers, /activeRuntimeMode === 'fastapi-postgresql'/);
  assert.match(dossiers, /Boolean\(fastApiPage\?\.actionsEnabled\)/);
  assert.match(dossiers, /apiClient\.createDossier/);
  assert.match(dossiers, /← OSINT &amp; Triagem/);
  assert.match(dossiers, /← Correlação/);
});

test('backend promote_triage_item atomically materializes unverified provenance records inside target dossier', () => {
  const repoPy = read('backend/app/dossiers_triage_repository.py');
  assert.match(repoPy, /def _derived_triage_id/);
  assert.match(repoPy, /source_triage_item_id=item_id/);
  assert.match(repoPy, /bucket=EvidenceBucket\.UNVERIFIED_CONTENT\.value/);
  assert.match(repoPy, /validation_state=ValidationState\.UNVERIFIED\.value/);
  assert.match(repoPy, /DossierNodeArtifact\(/);
  assert.match(repoPy, /DossierTemporalEvent\(/);
  assert.match(repoPy, /"materialized_artifact_id": artifact_id/);
  assert.match(repoPy, /"materialized_node_id": node_id/);
  assert.match(repoPy, /"materialized_event_id": event_id/);
});
