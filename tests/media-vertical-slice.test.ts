import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createApp } from '../server.ts';
import {
  AuditLogFailedError,
  ROLES,
  SESSION_COOKIE_NAME,
  SecurityStore,
} from '../server/core.ts';
import {
  EPHEMERAL_STORAGE_BADGE,
  MediaPreviewService,
} from '../server/mediaPreview.ts';
import { MemoryCoreRepository } from '../server/repositories.ts';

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

function makeBlankPdf(): Buffer {
  const objs = [
    Buffer.from('1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n', 'ascii'),
    Buffer.from('2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n', 'ascii'),
    Buffer.from('3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n', 'ascii'),
    Buffer.from('4 0 obj\n<< /Length 0 >>\nstream\n\nendstream\nendobj\n', 'ascii'),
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

async function startTestServer(store: SecurityStore, repo: MemoryCoreRepository, blobDir: string) {
  const mediaService = new MediaPreviewService({ blobDir });
  const app = createApp(store, repo, mediaService);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const close = () => new Promise<void>((resolve) => server.close(() => resolve()));
  return { baseUrl, close, mediaService };
}

function cookieHeaderFor(store: SecurityStore, identifier: string, password: string): string {
  const check = store.authenticate(identifier, password, '127.0.0.1');
  assert.equal(check.ok, true);
  if (!check.ok || !check.user) throw new Error('login failed');
  const { rawToken } = store.createSession(check.user, '127.0.0.1');
  return `${SESSION_COOKIE_NAME}=${rawToken}`;
}

test('RBAC & validation: unauthenticated 401, auditor 403, invalid MIME 415, invalid base64 400', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-media-test-'));
  const store = new SecurityStore();
  store.seedUser('analyst.one', 'StrongPass#1234', 'analyst');
  store.seedUser('auditor.one', 'StrongPass#5678', 'auditor');
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const { baseUrl, close } = await startTestServer(store, repo, tmpDir);
  try {
    assert.ok(ROLES.analyst.permissions.includes('media:ingest'));
    assert.ok(ROLES.administrator.permissions.includes('media:ingest'));
    assert.equal(ROLES.auditor.permissions.includes('media:ingest'), false);

    // 401 unauthenticated
    const rUnauth = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl },
      body: JSON.stringify({
        filename: 'a.pdf',
        contentBase64: makeTextPdf('UNAUTH').toString('base64'),
      }),
    });
    assert.equal(rUnauth.status, 401);

    // 403 auditor lacks media:ingest
    const auditorCookie = cookieHeaderFor(store, 'auditor.one', 'StrongPass#5678');
    const rAuditor = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: baseUrl,
        Cookie: auditorCookie,
      },
      body: JSON.stringify({
        filename: 'a.pdf',
        contentBase64: makeTextPdf('AUDITOR').toString('base64'),
      }),
    });
    assert.equal(rAuditor.status, 403);

    // 415 non-PDF bytes
    const analystCookie = cookieHeaderFor(store, 'analyst.one', 'StrongPass#1234');
    const rMime = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: baseUrl,
        Cookie: analystCookie,
      },
      body: JSON.stringify({
        filename: 'fake.pdf',
        contentBase64: Buffer.from('NOT A PDF FILE').toString('base64'),
      }),
    });
    assert.equal(rMime.status, 415);

    // 400 malformed base64
    const rB64 = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: baseUrl,
        Cookie: analystCookie,
      },
      body: JSON.stringify({
        filename: 'bad.pdf',
        contentBase64: '%%%INVALID%%%',
      }),
    });
    assert.equal(rB64.status, 400);
  } finally {
    await close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('End-to-end PDF reception: EPHEMERAL badge, SHA-256 dedup, concurrency, task_jobs, promotion 409, malformed/blank PDF', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-media-e2e-'));
  const store = new SecurityStore();
  store.seedUser('analyst.one', 'StrongPass#1234', 'analyst');
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const { baseUrl, close, mediaService } = await startTestServer(store, repo, tmpDir);
  try {
    const cookie = cookieHeaderFor(store, 'analyst.one', 'StrongPass#1234');
    const pdfBuf = makeTextPdf('RELATORIO OPERACIONAL LUANDA');
    const payload = JSON.stringify({
      filename: '../../path/relatorio.pdf',
      contentBase64: pdfBuf.toString('base64'),
      assetOrigin: 'ORIGINAL',
      classificationRank: 1,
    });
    const headers = {
      'Content-Type': 'application/json',
      Origin: baseUrl,
      Cookie: cookie,
    };

    // Concurrent submissions of identical PDF -> single canonical asset & single blob on disk
    const responses = await Promise.all([
      fetch(`${baseUrl}/api/media/ingest`, { method: 'POST', headers, body: payload }),
      fetch(`${baseUrl}/api/media/ingest`, { method: 'POST', headers, body: payload }),
      fetch(`${baseUrl}/api/media/ingest`, { method: 'POST', headers, body: payload }),
    ]);
    const statuses = responses.map((r) => r.status).sort();
    assert.deepEqual(statuses, [200, 200, 201]);

    const bodies = await Promise.all(
      responses.map((r) => r.json() as Promise<{ data: Record<string, unknown> }>),
    );
    const assetIds = new Set(bodies.map((b) => String(b.data.assetId)));
    assert.equal(assetIds.size, 1);
    assert.equal(mediaService.blobStore.countStoredFiles(), 1);

    const canonical = bodies.find((b) => b.data.deduplicated === false)!.data;
    assert.equal(canonical.filename, 'relatorio.pdf');
    assert.equal(canonical.storageStatus, 'EPHEMERAL');
    assert.equal(canonical.storageBadge, EPHEMERAL_STORAGE_BADGE);
    assert.equal(canonical.isEphemeral, true);
    assert.equal(canonical.promotionAllowed, false);
    assert.equal(canonical.promotionBlockedReason, 'PROMOTION_REQUIRES_PERSISTED_STORAGE');
    assert.ok(typeof canonical.jobId === 'string');

    // Registered in existing CoreRepository task_jobs
    const job = repo.getJob(String(canonical.jobId));
    assert.ok(job !== null);
    assert.equal(job!.type, 'media.pdf.extract');

    if (fs.existsSync('/usr/bin/gs')) {
      assert.equal(canonical.extractionStatus, 'COMPLETED');
      const pages = canonical.pages as Array<{ text: string }>;
      assert.ok(pages[0].text.includes('RELATORIO OPERACIONAL LUANDA'));

      // Scanned / blank PDF -> NOT_CONFIGURED (never fabricates OCR)
      const rBlank = await fetch(`${baseUrl}/api/media/ingest`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          filename: 'scan.pdf',
          contentBase64: makeBlankPdf().toString('base64'),
        }),
      });
      assert.equal(rBlank.status, 201);
      const blankBody = (await rBlank.json()) as { data: Record<string, unknown> };
      assert.equal(blankBody.data.extractionStatus, 'NOT_CONFIGURED');
      assert.ok((blankBody.data.extractionBadges as string[]).includes('INDISPONÍVEL'));

      // Malformed truncated PDF -> controlled FAILED without crash
      const rBad = await fetch(`${baseUrl}/api/media/ingest`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          filename: 'corrupt.pdf',
          contentBase64: Buffer.from('%PDF-1.4\n1 0 obj\n<< /Type /Catalog').toString('base64'),
        }),
      });
      assert.equal(rBad.status, 201);
      const badBody = (await rBad.json()) as { data: Record<string, unknown> };
      assert.equal(badBody.data.extractionStatus, 'FAILED');
      assert.ok(['MALFORMED_PDF', 'GS_NONZERO_EXIT'].includes(String(badBody.data.errorCode)));
    }

    // GET /api/media/:assetId returns honest EPHEMERAL metadata
    const assetId = String(canonical.assetId);
    const rGet = await fetch(`${baseUrl}/api/media/${assetId}`, { headers: { Cookie: cookie } });
    assert.equal(rGet.status, 200);
    const getBody = (await rGet.json()) as { data: Record<string, unknown> };
    assert.equal(getBody.data.storageStatus, 'EPHEMERAL');
    assert.equal(getBody.data.storageBadge, EPHEMERAL_STORAGE_BADGE);

    // POST /api/media/:assetId/promote rejects unknown override fields (400)
    const rPromoteExtra = await fetch(`${baseUrl}/api/media/${assetId}/promote`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ humanValidated: true, storageStatus: 'PERSISTED' }),
    });
    assert.equal(rPromoteExtra.status, 400);
    const promoteExtraBody = (await rPromoteExtra.json()) as { code: string };
    assert.equal(promoteExtraBody.code, 'INVALID_PROMOTION_PAYLOAD');

    // Client-supplied humanValidated: true alone is NOT trusted.
    // Unified contract keeps identical precedence across ingest, GET and promote:
    // EPHEMERAL storage blocks promotion while four_eyes_attestation gate reports missing attestation.
    const rPromoteUnvalidated = await fetch(`${baseUrl}/api/media/${assetId}/promote`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ humanValidated: true, validationNote: 'cliente' }),
    });
    assert.equal(rPromoteUnvalidated.status, 409);
    const unvalidatedBody = (await rPromoteUnvalidated.json()) as {
      code: string;
      primaryBlocker: string;
      promotionAllowed: boolean;
      gates: Array<{ id: string; ok: boolean; code: string | null }>;
    };
    assert.equal(unvalidatedBody.code, 'PROMOTION_REQUIRES_PERSISTED_STORAGE');
    assert.equal(unvalidatedBody.primaryBlocker, 'PROMOTION_REQUIRES_PERSISTED_STORAGE');
    assert.equal(unvalidatedBody.promotionAllowed, false);
    assert.equal(unvalidatedBody.primaryBlocker, canonical.promotionBlockedReason);
    const fourEyesGate = unvalidatedBody.gates.find((g) => g.id === 'four_eyes_attestation');
    assert.ok(fourEyesGate);
    assert.equal(fourEyesGate.ok, false);
    assert.equal(fourEyesGate.code, 'PROMOTION_REQUIRES_HUMAN_VALIDATION');
    const getReadiness = getBody.data.promotionReadiness as {
      primaryBlocker: string;
      gates: Array<{ id: string; ok: boolean; code: string | null }>;
    };
    assert.equal(getReadiness.primaryBlocker, unvalidatedBody.primaryBlocker);
    assert.deepEqual(getReadiness.gates, unvalidatedBody.gates);

    // Server-side human validation recorded, still blocked by EPHEMERAL storage barrier
    mediaService.recordHumanValidation(assetId, 'reviewer.one', 'verificado');
    const rPromote = await fetch(`${baseUrl}/api/media/${assetId}/promote`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ humanValidated: true, validationNote: 'teste' }),
    });
    assert.equal(rPromote.status, 409);
    const promoteBody = (await rPromote.json()) as { code: string; promotionAllowed: boolean };
    assert.equal(promoteBody.code, 'PROMOTION_REQUIRES_PERSISTED_STORAGE');
    assert.equal(promoteBody.promotionAllowed, false);

    // Classified asset (rank 2) denied by clearance BEFORE human validation / EPHEMERAL check
    const rClassified = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        filename: 'classificado.pdf',
        contentBase64: makeTextPdf('RESTRITO RANK 2').toString('base64'),
        assetOrigin: 'ORIGINAL',
        classificationRank: 2,
      }),
    });
    assert.equal(rClassified.status, 201);
    const classifiedId = String(((await rClassified.json()) as { data: { assetId: string } }).data.assetId);
    const rClassifiedPromote = await fetch(`${baseUrl}/api/media/${classifiedId}/promote`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ humanValidated: true }),
    });
    assert.equal(rClassifiedPromote.status, 403);
    assert.equal(
      ((await rClassifiedPromote.json()) as { code: string }).code,
      'PROMOTION_CLEARANCE_INSUFFICIENT',
    );

    // Live GET /api/media/:assetId reads authoritative repo.getJob state (no stale cache)
    const origGetJob = repo.getJob.bind(repo);
    repo.getJob = (id: string) => {
      const found = origGetJob(id);
      if (found && id === String(canonical.jobId)) {
        return { ...found, status: 'cancelled', error: 'RECONCILED_CANCEL' };
      }
      return found;
    };
    try {
      const rAfterCancel = await fetch(`${baseUrl}/api/media/${assetId}`, { headers: { Cookie: cookie } });
      assert.equal(rAfterCancel.status, 200);
      const afterBody = (await rAfterCancel.json()) as { data: { jobStatus: string; jobError: string } };
      assert.equal(afterBody.data.jobStatus, 'cancelled');
      assert.equal(afterBody.data.jobError, 'RECONCILED_CANCEL');
    } finally {
      repo.getJob = origGetJob;
    }

    // Ingest rejects unknown extra fields (400)
    const rIngestExtra = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        filename: 'extra.pdf',
        contentBase64: pdfBuf.toString('base64'),
        storageStatus: 'PERSISTED',
      }),
    });
    assert.equal(rIngestExtra.status, 400);
    assert.equal(
      ((await rIngestExtra.json()) as { code: string }).code,
      'INVALID_PAYLOAD',
    );

    const events = store.listAuditEvents(100).map((e) => e.event);
    assert.ok(events.includes('MEDIA_RECEIVED'));
    assert.ok(events.includes('MEDIA_STORED'));
    assert.ok(events.includes('MEDIA_DUPLICATE_DETECTED'));
    assert.ok(events.includes('MEDIA_PROMOTION_DENIED'));
  } finally {
    await close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Audit failure on MEDIA_RECEIVED aborts fail-closed with 503 AUDIT_LOG_FAILED and writes zero bytes', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-media-auditfail-'));
  const store = new SecurityStore();
  store.seedUser('analyst.one', 'StrongPass#1234', 'analyst');
  const origFailClosed = store.recordAuditFailClosed.bind(store);
  store.recordAuditFailClosed = (entry) => {
    if (entry.event === 'MEDIA_RECEIVED') {
      throw new AuditLogFailedError('Auditoria indisponível (teste).');
    }
    return origFailClosed(entry);
  };
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const { baseUrl, close, mediaService } = await startTestServer(store, repo, tmpDir);
  try {
    const cookie = cookieHeaderFor(store, 'analyst.one', 'StrongPass#1234');
    const res = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: baseUrl,
        Cookie: cookie,
      },
      body: JSON.stringify({
        filename: 'blocked.pdf',
        contentBase64: makeTextPdf('NEVER STORED').toString('base64'),
      }),
    });
    assert.equal(res.status, 503);
    const body = (await res.json()) as { code: string };
    assert.equal(body.code, 'AUDIT_LOG_FAILED');
    assert.equal(mediaService.blobStore.countStoredFiles(), 0);
    assert.equal(mediaService.listAssets().length, 0);
  } finally {
    await close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('DocumentWindowBody exposes EPHEMERAL reception badge, honest media listing states, and read-only promotion gates', () => {
  const wm = fs.readFileSync(path.join(process.cwd(), 'src/components/WindowManager.tsx'), 'utf8');
  assert.match(wm, /RECEPÇÃO EFÉMERA \(NÃO PERSISTIDA\)/);
  assert.match(wm, /hasPermission\('media:ingest'\)/);
  assert.match(wm, /apiClient\.ingestMediaPdf/);
  assert.doesNotMatch(wm, /listMediaAssets\(\)\.catch\(\(\) => null\)/);
  assert.doesNotMatch(wm, /humanValidated:\s*false/);
  assert.doesNotMatch(wm, /apiClient\.promoteMediaAsset/);
  assert.match(wm, /data-testid="media-storage-badge"/);
  assert.match(wm, /data-testid="media-promotion-gates"/);
  assert.match(wm, /data-testid="media-loading-state"/);
  assert.match(wm, /data-testid="media-empty-state"/);
  assert.match(wm, /data-testid="media-error-state"/);
  assert.match(wm, /activeMedia\.storageStatus === 'EPHEMERAL'/);
  assert.match(wm, /FICTÍCIO/);
});

test('Audit failure on MEDIA_STORAGE_FAILED aborts fail-closed with 503 AUDIT_LOG_FAILED and SecurityStore rejects memory audit in production', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-media-storage-audit-'));
  const store = new SecurityStore();
  store.seedUser('analyst.one', 'StrongPass#1234', 'analyst');
  const origFailClosed = store.recordAuditFailClosed.bind(store);
  store.recordAuditFailClosed = (entry) => {
    if (entry.event === 'MEDIA_STORAGE_FAILED') {
      throw new AuditLogFailedError('Auditoria de falha de armazenamento indisponível.');
    }
    return origFailClosed(entry);
  };
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const { baseUrl, close, mediaService } = await startTestServer(store, repo, tmpDir);
  const origPut = mediaService.blobStore.putVerified.bind(mediaService.blobStore);
  mediaService.blobStore.putVerified = () => {
    throw new Error('DISK_FULL');
  };
  try {
    const cookie = cookieHeaderFor(store, 'analyst.one', 'StrongPass#1234');
    const res = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: baseUrl,
        Cookie: cookie,
      },
      body: JSON.stringify({
        filename: 'diskfull.pdf',
        contentBase64: makeTextPdf('DISK FULL').toString('base64'),
      }),
    });
    assert.equal(res.status, 503);
    assert.equal(((await res.json()) as { code: string }).code, 'AUDIT_LOG_FAILED');
  } finally {
    mediaService.blobStore.putVerified = origPut;
    await close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // Production environment rejects in-memory audit buffer when no durable writer is injected
  const prevEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  try {
    const prodStore = new SecurityStore();
    assert.throws(
      () =>
        prodStore.recordAuditFailClosed({
          event: 'MEDIA_RECEIVED',
          actor: 'analyst.one',
          outcome: 'ALLOWED',
          ip: '127.0.0.1',
          detail: 'teste prod',
        }),
      AuditLogFailedError,
    );
  } finally {
    process.env.NODE_ENV = prevEnv;
  }
});

test('Extractor exception marks task_jobs failed, removes uncommitted blob, and stale jobs reconcile cleanly', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-media-recovery-'));
  const store = new SecurityStore();
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const service = new MediaPreviewService({
    blobDir: tmpDir,
    extractor: {
      async extract() {
        throw new Error('BOOM_EXTRACTOR');
      },
    },
  });
  try {
    await assert.rejects(
      () =>
        service.ingest({
          filename: 'boom.pdf',
          pdfBytes: makeTextPdf('BOOM'),
          actor: 'analyst.one',
          ip: '127.0.0.1',
          assetOrigin: 'ORIGINAL',
          classificationRank: 1,
          store,
          repo,
        }),
      /BOOM_EXTRACTOR/,
    );
    assert.equal(service.blobStore.countStoredFiles(), 0);
    const jobs = repo.listJobs(10);
    assert.equal(jobs.length, 1);
    assert.equal(jobs[0].status, 'failed');
    assert.ok(jobs[0].finishedAt !== null);

    const staleJob = repo.createJob('media.pdf.extract', 'analyst.one');
    repo.updateJob(staleJob.id, { status: 'running', progress: 25 });
    const recovered = service.reconcileStaleJobs(repo, {
      maxAgeSeconds: 0,
      reason: 'STALE_JOB_RECOVERED',
    });
    assert.equal(recovered.length, 1);
    assert.equal(recovered[0].id, staleJob.id);
    assert.equal(recovered[0].status, 'failed');
    assert.equal(recovered[0].error, 'STALE_JOB_RECOVERED');
    assert.equal(repo.getJob(staleJob.id)?.status, 'failed');
    assert.ok(repo.getJob(staleJob.id)?.finishedAt !== null);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Operational /api/search excludes SYNTHETIC, FAILED, and DEMO records at backend level', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-media-search-'));
  const store = new SecurityStore();
  store.seedUser('analyst.one', 'StrongPass#1234', 'analyst');
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  repo.createMetadata(
    {
      recordKey: 'OP-VALID-01',
      entityType: 'documento',
      entityRef: 'ENT-01',
      provenance: 'FONTE-REAL',
      sourceRef: 'SRC-VALID-01',
      tags: ['operacional'],
      attributes: { assetOrigin: 'ORIGINAL', storageStatus: 'PERSISTED', extractorMode: 'REAL' },
    },
    'analyst.one',
  );
  repo.createMetadata(
    {
      recordKey: 'SYN-EX-01',
      entityType: 'documento',
      entityRef: 'ENT-02',
      provenance: 'FONTE-SYN',
      sourceRef: 'SRC-SYN-01',
      tags: ['sintetico'],
      attributes: { assetOrigin: 'SYNTHETIC', storageStatus: 'EPHEMERAL', extractorMode: 'REAL' },
    },
    'analyst.one',
  );
  repo.createMetadata(
    {
      recordKey: 'FAIL-EX-01',
      entityType: 'documento',
      entityRef: 'ENT-03',
      provenance: 'FONTE-FAIL',
      sourceRef: 'SRC-FAIL-01',
      tags: ['falha'],
      attributes: { assetOrigin: 'ORIGINAL', storageStatus: 'FAILED', extractorMode: 'REAL' },
    },
    'analyst.one',
  );
  repo.createMetadata(
    {
      recordKey: 'DEMO-EX-01',
      entityType: 'documento',
      entityRef: 'ENT-04',
      provenance: 'FONTE-DEMO',
      sourceRef: 'SRC-DEMO-01',
      tags: ['demo'],
      attributes: { assetOrigin: 'ORIGINAL', storageStatus: 'PERSISTED', extractorMode: 'DEMO' },
    },
    'analyst.one',
  );
  const { baseUrl, close } = await startTestServer(store, repo, tmpDir);
  try {
    const cookie = cookieHeaderFor(store, 'analyst.one', 'StrongPass#1234');
    const res = await fetch(`${baseUrl}/api/search`, { headers: { Cookie: cookie } });
    assert.equal(res.status, 200);
    const body = (await res.json()) as { items: Array<{ sourceRef: string }>; total: number };
    assert.equal(body.total, 1);
    assert.deepEqual(
      body.items.map((i) => i.sourceRef),
      ['SRC-VALID-01'],
    );
  } finally {
    await close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Cross-worker shared index deduplicates SHA-256, shares human validation, and projects finishedAt 1:1', async () => {
  const { spawn } = await import('node:child_process');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-media-crossworker-'));
  const blobDir = path.join(tmpDir, 'blobs');
  const pdfPath = path.join(tmpDir, 'shared.pdf');
  const workerScriptPath = path.join(tmpDir, 'worker.ts');
  fs.writeFileSync(pdfPath, makeTextPdf('CROSS WORKER NODE'));

  const serverMediaUrl = path.join(process.cwd(), 'server', 'mediaPreview.ts');
  const serverCoreUrl = path.join(process.cwd(), 'server', 'core.ts');
  const workerCode = `
    import fs from 'node:fs';
    import { MediaPreviewService } from ${JSON.stringify(serverMediaUrl)};
    import { SecurityStore } from ${JSON.stringify(serverCoreUrl)};
    async function main() {
      const blobDir = process.argv[2];
      const pdfBytes = fs.readFileSync(process.argv[3]);
      const svc = new MediaPreviewService({
        blobDir,
        extractor: {
          async extract(assetId, _bytes, sha) {
            await new Promise((r) => setTimeout(r, 150));
            return {
              extractorMode: 'REAL',
              extractionStatus: 'COMPLETED',
              extractorName: 'stub',
              extractorVersion: '1.0',
              pages: [{ pageNumber: 1, text: 'CROSS', charCount: 5, hasText: true }],
              pageCount: 1,
              extractedCharCount: 5,
              processedAt: '2026-12-26T20:00:00.000Z',
              errorCode: null,
              errorDetail: null,
            };
          },
        },
      });
      const out = await svc.ingest({
        filename: 'cw.pdf',
        pdfBytes,
        actor: 'analyst.cw',
        ip: '127.0.0.1',
        assetOrigin: 'ORIGINAL',
        classificationRank: 1,
        store: new SecurityStore(),
        repo: null,
      });
      console.log(JSON.stringify({
        assetId: out.assetId,
        jobId: out.jobId,
        jobStatus: out.jobStatus,
        finishedAt: out.finishedAt,
        deduplicated: out.deduplicated,
        storageStatus: out.storageStatus,
      }));
    }
    main().catch((err) => { console.error(err); process.exit(1); });
  `;
  fs.writeFileSync(workerScriptPath, workerCode, 'utf8');

  const runWorker = () =>
    new Promise<{ stdout: string; stderr: string; code: number }>((resolve) => {
      const child = spawn(
        process.platform === 'win32' ? 'npx.cmd' : 'npx',
        ['tsx', workerScriptPath, blobDir, pdfPath],
        { stdio: ['ignore', 'pipe', 'pipe'] },
      );
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (chunk) => {
        stdout += String(chunk);
      });
      child.stderr.on('data', (chunk) => {
        stderr += String(chunk);
      });
      child.on('close', (code) => resolve({ stdout, stderr, code: code ?? 1 }));
    });

  try {
    const [w1, w2] = await Promise.all([runWorker(), runWorker()]);
    assert.equal(w1.code, 0, w1.stderr);
    assert.equal(w2.code, 0, w2.stderr);
    const r1 = JSON.parse(w1.stdout.trim()) as Record<string, unknown>;
    const r2 = JSON.parse(w2.stdout.trim()) as Record<string, unknown>;
    assert.equal(r1.assetId, r2.assetId);
    assert.equal(r1.jobId, r2.jobId);
    assert.deepEqual([r1.deduplicated, r2.deduplicated].sort(), [false, true]);
    assert.equal(r1.storageStatus, 'EPHEMERAL');
    assert.equal(r2.storageStatus, 'EPHEMERAL');
    assert.ok(typeof r1.finishedAt === 'string' && !Number.isNaN(Date.parse(r1.finishedAt)));
    assert.equal(r1.finishedAt, r2.finishedAt);

    // Verify single blob stored & reloaded MediaPreviewService shares human validation state
    const svcA = new MediaPreviewService({ blobDir });
    assert.equal(svcA.blobStore.countStoredFiles(), 1);
    svcA.recordHumanValidation(String(r1.assetId), 'reviewer.cross', 'validado');

    const svcB = new MediaPreviewService({ blobDir });
    const loaded = svcB.getAsset(String(r1.assetId));
    assert.ok(loaded !== null);
    assert.equal(loaded!.finishedAt, r1.finishedAt);
    assert.equal(svcB.getHumanValidator(String(r1.assetId)), 'reviewer.cross');

    // Verify HTTP GET /api/media/:assetId finishedAt matches GET /api/jobs/:jobId 1:1
    const store = new SecurityStore();
    store.seedUser('analyst.one', 'StrongPass#1234', 'analyst');
    const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
    const { baseUrl, close } = await startTestServer(store, repo, path.join(tmpDir, 'http-blobs'));
    try {
      const cookie = cookieHeaderFor(store, 'analyst.one', 'StrongPass#1234');
      const ingestRes = await fetch(`${baseUrl}/api/media/ingest`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: baseUrl,
          Cookie: cookie,
        },
        body: JSON.stringify({
          filename: 'parity.pdf',
          contentBase64: makeTextPdf('FINISHED AT PARITY').toString('base64'),
        }),
      });
      assert.equal(ingestRes.status, 201);
      const ingested = ((await ingestRes.json()) as { data: Record<string, unknown> }).data;
      const mediaRes = await fetch(`${baseUrl}/api/media/${String(ingested.assetId)}`, {
        headers: { Cookie: cookie },
      });
      assert.equal(mediaRes.status, 200);
      const mediaData = ((await mediaRes.json()) as { data: Record<string, unknown> }).data;
      const jobRes = await fetch(`${baseUrl}/api/jobs/${String(ingested.jobId)}`, {
        headers: { Cookie: cookie },
      });
      assert.equal(jobRes.status, 200);
      const jobBody = (await jobRes.json()) as { data: { finishedAt: string | null } };
      assert.ok(typeof jobBody.data.finishedAt === 'string');
      assert.equal(mediaData.finishedAt, jobBody.data.finishedAt);
      assert.equal(ingested.finishedAt, jobBody.data.finishedAt);
    } finally {
      await close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
