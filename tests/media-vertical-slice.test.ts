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

    // POST /api/media/:assetId/promote strictly fails closed with 409
    const rPromote = await fetch(`${baseUrl}/api/media/${assetId}/promote`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ humanValidated: true, validationNote: 'teste' }),
    });
    assert.equal(rPromote.status, 409);
    const promoteBody = (await rPromote.json()) as { code: string; promotionAllowed: boolean };
    assert.equal(promoteBody.code, 'PROMOTION_REQUIRES_PERSISTED_STORAGE');
    assert.equal(promoteBody.promotionAllowed, false);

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

test('DocumentWindowBody exposes EPHEMERAL reception badge and fail-closed promotion guard', () => {
  const wm = fs.readFileSync(path.join(process.cwd(), 'src/components/WindowManager.tsx'), 'utf8');
  assert.match(wm, /RECEPÇÃO EFÉMERA \(NÃO PERSISTIDA\)/);
  assert.match(wm, /hasPermission\('media:ingest'\)/);
  assert.match(wm, /apiClient\.ingestMediaPdf/);
  assert.match(wm, /apiClient\.promoteMediaAsset/);
  assert.match(wm, /data-testid="media-storage-badge"/);
  assert.match(wm, /activeMedia\.storageStatus === 'EPHEMERAL'/);
  assert.match(wm, /FICTÍCIO/);
});
