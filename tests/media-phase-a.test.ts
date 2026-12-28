import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createApp } from '../server.ts';
import { SESSION_COOKIE_NAME, SecurityStore } from '../server/core.ts';
import {
  MediaPreviewService,
  evaluatePromotionReadiness,
  type PromotionGateResult,
} from '../server/mediaPreview.ts';
import { MemoryCoreRepository } from '../server/repositories.ts';
import { ApiError } from '../src/api/client.ts';
import { formatMediaLoadError } from '../src/components/WindowManager.tsx';

const VALID_SHA256 = 'a'.repeat(64);

function makeTextPdf(text: string): Buffer {
  const escaped = text.replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
  const stream = Buffer.from(`BT /F1 12 Tf 72 720 Td (${escaped}) Tj ET`, 'latin1');
  const objs = [
    Buffer.from('1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n', 'ascii'),
    Buffer.from('2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n', 'ascii'),
    Buffer.from(
      '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n',
      'ascii',
    ),
    Buffer.from('4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n', 'ascii'),
    Buffer.concat([
      Buffer.from(`5 0 obj\n<< /Length ${stream.length} >>\nstream\n`, 'ascii'),
      stream,
      Buffer.from('\nendstream\nendobj\n', 'ascii'),
    ]),
  ];
  const chunks: Buffer[] = [Buffer.from('%PDF-1.4\n', 'ascii')];
  const offsets: number[] = [0];
  let cursor = chunks[0].length;
  for (const obj of objs) {
    offsets.push(cursor);
    chunks.push(obj);
    cursor += obj.length;
  }
  const xrefPos = cursor;
  chunks.push(Buffer.from(`xref\n0 ${offsets.length}\n`, 'ascii'));
  chunks.push(Buffer.from('0000000000 65535 f \n', 'ascii'));
  for (const off of offsets.slice(1)) {
    chunks.push(Buffer.from(`${String(off).padStart(10, '0')} 00000 n \n`, 'ascii'));
  }
  chunks.push(
    Buffer.from(
      `trailer\n<< /Size ${offsets.length} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`,
      'ascii',
    ),
  );
  return Buffer.concat(chunks);
}

function cookieHeaderFor(store: SecurityStore, identifier: string, password: string): string {
  const check = store.authenticate(identifier, password, '127.0.0.1');
  assert.equal(check.ok, true);
  if (!check.ok || !check.user) throw new Error('login failed');
  const { rawToken } = store.createSession(check.user, '127.0.0.1');
  return `${SESSION_COOKIE_NAME}=${rawToken}`;
}

function findGate(gates: PromotionGateResult[], id: PromotionGateResult['id']): PromotionGateResult {
  const gate = gates.find((g) => g.id === id);
  assert.ok(gate, `Missing gate: ${id}`);
  return gate;
}

test('evaluatePromotionReadiness enforces deterministic gate precedence and anti-self-approval', () => {
  const baseAsset = {
    storageStatus: 'PERSISTED' as const,
    sha256: VALID_SHA256,
    byteSize: 2048,
    classificationRank: 1,
    createdBy: 'owner.one',
  };
  const baseActor = {
    actorId: 'operator.two',
    authorized: true,
    maxRank: 1,
  };

  // EPHEMERAL + no attestation -> storage_persisted is primaryBlocker, four_eyes_attestation reports missing validation
  const ephemeralNoAtt = evaluatePromotionReadiness(
    { ...baseAsset, storageStatus: 'EPHEMERAL' },
    baseActor,
    [],
  );
  assert.equal(ephemeralNoAtt.promotionAllowed, false);
  assert.equal(ephemeralNoAtt.httpStatus, 409);
  assert.equal(ephemeralNoAtt.primaryBlocker, 'PROMOTION_REQUIRES_PERSISTED_STORAGE');
  assert.equal(findGate(ephemeralNoAtt.gates, 'storage_persisted').ok, false);
  assert.equal(
    findGate(ephemeralNoAtt.gates, 'four_eyes_attestation').code,
    'PROMOTION_REQUIRES_HUMAN_VALIDATION',
  );

  // PERSISTED + no attestation -> PROMOTION_REQUIRES_HUMAN_VALIDATION
  const persistedNoAtt = evaluatePromotionReadiness(baseAsset, baseActor, []);
  assert.equal(persistedNoAtt.promotionAllowed, false);
  assert.equal(persistedNoAtt.httpStatus, 409);
  assert.equal(persistedNoAtt.primaryBlocker, 'PROMOTION_REQUIRES_HUMAN_VALIDATION');
  assert.equal(findGate(persistedNoAtt.gates, 'storage_persisted').ok, true);
  assert.equal(
    findGate(persistedNoAtt.gates, 'four_eyes_attestation').code,
    'PROMOTION_REQUIRES_HUMAN_VALIDATION',
  );

  // PERSISTED + owner self-approval (case-insensitive) -> PROMOTION_SELF_APPROVAL_FORBIDDEN
  const ownerSelfAtt = evaluatePromotionReadiness(baseAsset, baseActor, [
    { attestorId: 'OWNER.ONE', note: 'auto' },
  ]);
  assert.equal(ownerSelfAtt.promotionAllowed, false);
  assert.equal(ownerSelfAtt.httpStatus, 409);
  assert.equal(ownerSelfAtt.primaryBlocker, 'PROMOTION_SELF_APPROVAL_FORBIDDEN');
  assert.equal(
    findGate(ownerSelfAtt.gates, 'four_eyes_attestation').code,
    'PROMOTION_SELF_APPROVAL_FORBIDDEN',
  );

  // PERSISTED + actor self-approval -> PROMOTION_SELF_APPROVAL_FORBIDDEN
  const actorSelfAtt = evaluatePromotionReadiness(baseAsset, baseActor, [
    { attestorId: 'operator.two', note: 'auto' },
  ]);
  assert.equal(actorSelfAtt.promotionAllowed, false);
  assert.equal(actorSelfAtt.httpStatus, 409);
  assert.equal(actorSelfAtt.primaryBlocker, 'PROMOTION_SELF_APPROVAL_FORBIDDEN');

  // PERSISTED + independent four-eyes attestation -> gate ok, still fail-closed in Stage 1
  const independentAtt = evaluatePromotionReadiness(baseAsset, baseActor, [
    { attestorId: 'reviewer.three', note: 'independente' },
  ]);
  assert.equal(independentAtt.promotionAllowed, false);
  assert.equal(independentAtt.httpStatus, 409);
  assert.equal(findGate(independentAtt.gates, 'four_eyes_attestation').ok, true);
  assert.equal(independentAtt.primaryBlocker, 'PROMOTION_NOT_ENABLED_IN_STAGE_1');

  // Invalid SHA-256 or byteSize <= 0 -> PROMOTION_INTEGRITY_FAILED
  const badSha = evaluatePromotionReadiness(
    { ...baseAsset, sha256: 'not-a-sha' },
    baseActor,
    [{ attestorId: 'reviewer.three' }],
  );
  assert.equal(badSha.httpStatus, 409);
  assert.equal(badSha.primaryBlocker, 'PROMOTION_INTEGRITY_FAILED');
  assert.equal(findGate(badSha.gates, 'integrity_verified').ok, false);

  const zeroBytes = evaluatePromotionReadiness(
    { ...baseAsset, byteSize: 0 },
    baseActor,
    [{ attestorId: 'reviewer.three' }],
  );
  assert.equal(zeroBytes.httpStatus, 409);
  assert.equal(zeroBytes.primaryBlocker, 'PROMOTION_INTEGRITY_FAILED');

  // Unauthorized -> 403 PROMOTION_UNAUTHORIZED
  const unauth = evaluatePromotionReadiness(
    baseAsset,
    { ...baseActor, authorized: false },
    [{ attestorId: 'reviewer.three' }],
  );
  assert.equal(unauth.httpStatus, 403);
  assert.equal(unauth.primaryBlocker, 'PROMOTION_UNAUTHORIZED');
  assert.equal(findGate(unauth.gates, 'clearance_match').code, 'PROMOTION_UNAUTHORIZED');

  // Clearance insufficient -> 403 PROMOTION_CLEARANCE_INSUFFICIENT
  const lowRank = evaluatePromotionReadiness(
    { ...baseAsset, classificationRank: 2 },
    { ...baseActor, maxRank: 1 },
    [{ attestorId: 'reviewer.three' }],
  );
  assert.equal(lowRank.httpStatus, 403);
  assert.equal(lowRank.primaryBlocker, 'PROMOTION_CLEARANCE_INSUFFICIENT');
  assert.equal(findGate(lowRank.gates, 'clearance_match').code, 'PROMOTION_CLEARANCE_INSUFFICIENT');

  // Downgrade forbidden inside clearance_match even when actor has high clearance
  const downgrade = evaluatePromotionReadiness(
    { ...baseAsset, classificationRank: 2 },
    { ...baseActor, maxRank: 4 },
    [{ attestorId: 'reviewer.three' }],
    1,
  );
  assert.equal(downgrade.httpStatus, 403);
  assert.equal(downgrade.primaryBlocker, 'PROMOTION_CLASSIFICATION_DOWNGRADE_FORBIDDEN');
  assert.equal(
    findGate(downgrade.gates, 'clearance_match').code,
    'PROMOTION_CLASSIFICATION_DOWNGRADE_FORBIDDEN',
  );

  // Requested upgrade above actor clearance is still rejected
  const upgradeDenied = evaluatePromotionReadiness(
    { ...baseAsset, classificationRank: 1 },
    { ...baseActor, maxRank: 1 },
    [{ attestorId: 'reviewer.three' }],
    2,
  );
  assert.equal(upgradeDenied.httpStatus, 403);
  assert.equal(upgradeDenied.primaryBlocker, 'PROMOTION_CLEARANCE_INSUFFICIENT');

  // Invalid requestedClassificationRank values fail closed with 400 INVALID_PROMOTION_PAYLOAD
  for (const invalid of [true, false, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 0, 5, null, '2']) {
    const res = evaluatePromotionReadiness(
      baseAsset,
      { ...baseActor, maxRank: 4 },
      [{ attestorId: 'reviewer.three' }],
      invalid as unknown as number,
    );
    assert.equal(res.httpStatus, 400, `Expected 400 for ${String(invalid)}`);
    assert.equal(res.primaryBlocker, 'INVALID_PROMOTION_PAYLOAD');
    assert.equal(findGate(res.gates, 'clearance_match').code, 'INVALID_PROMOTION_PAYLOAD');
  }
});

test('HTTP parity of primaryBlocker & gates across ingest, dedup, GET list, GET detail, and promote + RBAC preserved', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-media-phase-a-'));
  const store = new SecurityStore();
  store.seedUser('analyst.one', 'StrongPass#1234', 'analyst');
  store.seedUser('auditor.one', 'StrongPass#5678', 'auditor');
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const mediaService = new MediaPreviewService({ blobDir: tmpDir });
  const app = createApp(store, repo, mediaService);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

  try {
    const analystCookie = cookieHeaderFor(store, 'analyst.one', 'StrongPass#1234');
    const auditorCookie = cookieHeaderFor(store, 'auditor.one', 'StrongPass#5678');
    const headers = {
      'Content-Type': 'application/json',
      Origin: baseUrl,
      Cookie: analystCookie,
    };

    // Unauthenticated listing -> 401
    const rListUnauth = await fetch(`${baseUrl}/api/media`);
    assert.equal(rListUnauth.status, 401);

    // Auditor cannot ingest or promote -> 403
    const rAudIngest = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: auditorCookie },
      body: JSON.stringify({
        filename: 'blocked.pdf',
        contentBase64: makeTextPdf('RBAC').toString('base64'),
      }),
    });
    assert.equal(rAudIngest.status, 403);

    // Ingest rank-1 PDF
    const pdfPayload = JSON.stringify({
      filename: 'paridade-rank1.pdf',
      contentBase64: makeTextPdf('PARIDADE RANK 1').toString('base64'),
      assetOrigin: 'ORIGINAL',
      classificationRank: 1,
    });
    const rIngest = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: pdfPayload,
    });
    assert.equal(rIngest.status, 201);
    const ingestData = ((await rIngest.json()) as {
      data: { assetId: string; promotionReadiness: { primaryBlocker: string; gates: PromotionGateResult[] } };
    }).data;

    // Duplicate ingest returns identical readiness
    const rDedup = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: pdfPayload,
    });
    assert.equal(rDedup.status, 200);
    const dedupData = ((await rDedup.json()) as {
      data: { assetId: string; deduplicated: boolean; promotionReadiness: { primaryBlocker: string; gates: PromotionGateResult[] } };
    }).data;
    assert.equal(dedupData.deduplicated, true);
    assert.equal(dedupData.assetId, ingestData.assetId);
    assert.equal(dedupData.promotionReadiness.primaryBlocker, ingestData.promotionReadiness.primaryBlocker);
    assert.deepEqual(dedupData.promotionReadiness.gates, ingestData.promotionReadiness.gates);

    // GET list & GET detail match ingest
    const rList = await fetch(`${baseUrl}/api/media`, { headers: { Cookie: analystCookie } });
    assert.equal(rList.status, 200);
    const listItem = ((await rList.json()) as {
      data: Array<{ assetId: string; promotionReadiness: { primaryBlocker: string; gates: PromotionGateResult[] } }>;
    }).data.find((x) => x.assetId === ingestData.assetId);
    assert.ok(listItem);
    assert.equal(listItem.promotionReadiness.primaryBlocker, ingestData.promotionReadiness.primaryBlocker);
    assert.deepEqual(listItem.promotionReadiness.gates, ingestData.promotionReadiness.gates);

    const rDetail = await fetch(`${baseUrl}/api/media/${ingestData.assetId}`, {
      headers: { Cookie: analystCookie },
    });
    assert.equal(rDetail.status, 200);
    const detailData = ((await rDetail.json()) as {
      data: { promotionReadiness: { primaryBlocker: string; gates: PromotionGateResult[] } };
    }).data;
    assert.equal(detailData.promotionReadiness.primaryBlocker, ingestData.promotionReadiness.primaryBlocker);
    assert.deepEqual(detailData.promotionReadiness.gates, ingestData.promotionReadiness.gates);

    // POST /promote ignores client humanValidated: true and matches primaryBlocker + gates
    const rPromote = await fetch(`${baseUrl}/api/media/${ingestData.assetId}/promote`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ humanValidated: true, validationNote: 'tentativa cliente' }),
    });
    assert.equal(rPromote.status, 409);
    const promoteBody = (await rPromote.json()) as {
      promotionAllowed: boolean;
      primaryBlocker: string;
      code: string;
      gates: PromotionGateResult[];
    };
    assert.equal(promoteBody.promotionAllowed, false);
    assert.equal(promoteBody.code, promoteBody.primaryBlocker);
    assert.equal(promoteBody.primaryBlocker, ingestData.promotionReadiness.primaryBlocker);
    assert.deepEqual(promoteBody.gates, ingestData.promotionReadiness.gates);
    assert.equal(
      findGate(promoteBody.gates, 'four_eyes_attestation').code,
      'PROMOTION_REQUIRES_HUMAN_VALIDATION',
    );

    // Auditor cannot call /promote -> 403
    const rAudPromote = await fetch(`${baseUrl}/api/media/${ingestData.assetId}/promote`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: auditorCookie },
      body: JSON.stringify({ humanValidated: true }),
    });
    assert.equal(rAudPromote.status, 403);

    // Self-approval recorded server-side by owner is flagged as PROMOTION_SELF_APPROVAL_FORBIDDEN
    mediaService.recordHumanValidation(ingestData.assetId, 'analyst.one', 'auto-aprovacao');
    const rSelfPromote = await fetch(`${baseUrl}/api/media/${ingestData.assetId}/promote`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ humanValidated: true }),
    });
    assert.equal(rSelfPromote.status, 409);
    const selfBody = (await rSelfPromote.json()) as {
      primaryBlocker: string;
      gates: PromotionGateResult[];
    };
    assert.equal(selfBody.primaryBlocker, 'PROMOTION_REQUIRES_PERSISTED_STORAGE');
    assert.equal(
      findGate(selfBody.gates, 'four_eyes_attestation').code,
      'PROMOTION_SELF_APPROVAL_FORBIDDEN',
    );

    // Rank-2 asset: ingest, GET detail, and promote all report 403/PROMOTION_CLEARANCE_INSUFFICIENT identically
    const rRank2Ingest = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        filename: 'paridade-rank2.pdf',
        contentBase64: makeTextPdf('PARIDADE RANK 2').toString('base64'),
        assetOrigin: 'ORIGINAL',
        classificationRank: 2,
      }),
    });
    assert.equal(rRank2Ingest.status, 201);
    const rank2Ingest = ((await rRank2Ingest.json()) as {
      data: { assetId: string; promotionReadiness: { primaryBlocker: string; gates: PromotionGateResult[] } };
    }).data;
    assert.equal(rank2Ingest.promotionReadiness.primaryBlocker, 'PROMOTION_CLEARANCE_INSUFFICIENT');

    const rRank2Promote = await fetch(`${baseUrl}/api/media/${rank2Ingest.assetId}/promote`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ humanValidated: true }),
    });
    assert.equal(rRank2Promote.status, 403);
    const rank2Promote = (await rRank2Promote.json()) as {
      primaryBlocker: string;
      gates: PromotionGateResult[];
    };
    assert.equal(rank2Promote.primaryBlocker, 'PROMOTION_CLEARANCE_INSUFFICIENT');
    assert.deepEqual(rank2Promote.gates, rank2Ingest.promotionReadiness.gates);

    // Rank-2 asset with requestedClassificationRank=1 -> 403 PROMOTION_CLASSIFICATION_DOWNGRADE_FORBIDDEN
    const rDowngrade = await fetch(`${baseUrl}/api/media/${rank2Ingest.assetId}/promote`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ requestedClassificationRank: 1 }),
    });
    assert.equal(rDowngrade.status, 403);
    const downgradeBody = (await rDowngrade.json()) as {
      code: string;
      primaryBlocker: string;
      promotionAllowed: boolean;
      gates: PromotionGateResult[];
    };
    assert.equal(downgradeBody.promotionAllowed, false);
    assert.equal(downgradeBody.code, 'PROMOTION_CLASSIFICATION_DOWNGRADE_FORBIDDEN');
    assert.equal(downgradeBody.primaryBlocker, 'PROMOTION_CLASSIFICATION_DOWNGRADE_FORBIDDEN');
    assert.equal(
      findGate(downgradeBody.gates, 'clearance_match').code,
      'PROMOTION_CLASSIFICATION_DOWNGRADE_FORBIDDEN',
    );

    // Rank-1 asset with requestedClassificationRank=2 (actor maxRank=1) -> 403 PROMOTION_CLEARANCE_INSUFFICIENT
    const rUpgrade = await fetch(`${baseUrl}/api/media/${ingestData.assetId}/promote`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ requestedClassificationRank: 2 }),
    });
    assert.equal(rUpgrade.status, 403);
    assert.equal(
      ((await rUpgrade.json()) as { code: string }).code,
      'PROMOTION_CLEARANCE_INSUFFICIENT',
    );

    // Rank-1 asset with explicit requestedClassificationRank=1 matches omitted behavior
    const rSameRank = await fetch(`${baseUrl}/api/media/${ingestData.assetId}/promote`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ requestedClassificationRank: 1 }),
    });
    assert.equal(rSameRank.status, 409);
    assert.equal(
      ((await rSameRank.json()) as { code: string }).code,
      'PROMOTION_REQUIRES_PERSISTED_STORAGE',
    );

    // Invalid requestedClassificationRank payloads are rejected with 400 INVALID_PROMOTION_PAYLOAD
    for (const badRank of [true, false, 1.5, 0, 5, null, '2']) {
      const rBad = await fetch(`${baseUrl}/api/media/${ingestData.assetId}/promote`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ requestedClassificationRank: badRank }),
      });
      assert.equal(rBad.status, 400, `Expected 400 for ${JSON.stringify(badRank)}`);
      assert.equal(
        ((await rBad.json()) as { code: string }).code,
        'INVALID_PROMOTION_PAYLOAD',
      );
    }
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('formatMediaLoadError handles 401, 403, 503 and unexpected/network errors explicitly', () => {
  const e401 = formatMediaLoadError(new ApiError('Token expirado.', 401, { code: 'UNAUTHORIZED' }));
  assert.equal(e401.status, 401);
  assert.equal(e401.code, 'UNAUTHORIZED');
  assert.match(e401.message, /401/);

  const e403 = formatMediaLoadError(new ApiError('Permissão recusada.', 403, { code: 'FORBIDDEN' }));
  assert.equal(e403.status, 403);
  assert.equal(e403.code, 'FORBIDDEN');
  assert.match(e403.message, /403/);

  const e503 = formatMediaLoadError(
    new ApiError('Storage offline.', 503, { code: 'STORAGE_UNAVAILABLE' }),
  );
  assert.equal(e503.status, 503);
  assert.equal(e503.code, 'STORAGE_UNAVAILABLE');
  assert.match(e503.message, /503/);
  assert.match(e503.message, /STORAGE_UNAVAILABLE/);

  const eNet = formatMediaLoadError(new TypeError('Failed to fetch'));
  assert.equal(eNet.status, null);
  assert.equal(eNet.code, 'NETWORK_OR_UNEXPECTED_ERROR');
  assert.match(eNet.message, /rede/i);
});

test('WindowManager multimedia UI separates loading/empty/error, preserves last valid state, uses truthful multimedia labels, and avoids fake approval', () => {
  const wm = fs.readFileSync(path.join(process.cwd(), 'src/components/WindowManager.tsx'), 'utf8');

  // Silent fallback removed
  assert.doesNotMatch(wm, /listMediaAssets\(\)\.catch\(\(\) => null\)/);

  // Explicit state separation and preservation of last valid state inside loadMediaAssets catch
  assert.match(wm, /data-testid="media-loading-state"/);
  assert.match(wm, /data-testid="media-empty-state"/);
  assert.match(wm, /data-testid="media-error-state"/);
  assert.match(wm, /Último estado válido preservado/);
  const loadMediaBlockMatch = wm.match(/const loadMediaAssets = useCallback[\s\S]*?\}, \[canReadRemote\]\);/);
  assert.ok(loadMediaBlockMatch, 'loadMediaAssets callback missing');
  assert.doesNotMatch(loadMediaBlockMatch[0], /setMediaAssets\(\[\]\)/);

  // Explicit 401, 403, 503 handling
  assert.match(wm, /status === 401/);
  assert.match(wm, /status === 403/);
  assert.match(wm, /status === 503/);

  // Truthful multimedia labels without claiming active OCR/STT
  assert.doesNotMatch(wm, /A processar PDF…/);
  assert.doesNotMatch(wm, />Receber PDF</);
  assert.doesNotMatch(wm, /PDFs em recepção controlada/);
  assert.match(wm, /PDF/);
  assert.match(wm, /Imagem/);
  assert.match(wm, /Áudio/);
  assert.match(wm, /Vídeo/);
  assert.match(wm, /NOT_CONFIGURED/);
  assert.match(wm, /não configurados/i);

  // No simulated humanValidated: false promotion trigger; read-only server gates rendered directly
  assert.doesNotMatch(wm, /humanValidated:\s*false/);
  assert.doesNotMatch(wm, /Verificar promoção/);
  assert.doesNotMatch(wm, /apiClient\.promoteMediaAsset/);
  assert.match(wm, /data-testid="media-promotion-gates"/);
  assert.match(wm, /activeMedia\.promotionReadiness\?\.gates/);
});
