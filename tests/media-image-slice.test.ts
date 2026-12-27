import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { createApp } from '../server.ts';
import {
  AuditLogFailedError,
  SESSION_COOKIE_NAME,
  SecurityStore,
} from '../server/core.ts';
import {
  EPHEMERAL_STORAGE_BADGE,
  MediaPreviewService,
} from '../server/mediaPreview.ts';
import { MemoryCoreRepository } from '../server/repositories.ts';

function makeTiffBytes(
  pages: Array<[number, number]>,
  opts?: { exifTags?: Array<[number, string]>; bigEndian?: boolean },
): Buffer {
  const be = Boolean(opts?.bigEndian);
  const writeU16 = (buf: Buffer, off: number, val: number) =>
    be ? buf.writeUInt16BE(val, off) : buf.writeUInt16LE(val, off);
  const writeU32 = (buf: Buffer, off: number, val: number) =>
    be ? buf.writeUInt32BE(val, off) : buf.writeUInt32LE(val, off);

  const header = Buffer.alloc(8);
  if (be) {
    header.write('MM', 0, 'ascii');
    header.writeUInt16BE(0x2a, 2);
    header.writeUInt32BE(8, 4);
  } else {
    header.write('II', 0, 'ascii');
    header.writeUInt16LE(0x2a, 2);
    header.writeUInt32LE(8, 4);
  }

  const chunks: Buffer[] = [header];
  let cursor = header.length;
  let prevNextIfdRef: { buf: Buffer; off: number } | null = null;

  pages.forEach(([w, h], idx) => {
    const entries: Array<{ tag: number; type: number; count: number; valBytes: Buffer; extra?: Buffer }> = [];
    const u32 = (v: number) => {
      const b = Buffer.alloc(4);
      writeU32(b, 0, v);
      return b;
    };
    const u16 = (v: number) => {
      const b = Buffer.alloc(4);
      writeU16(b, 0, v);
      return b;
    };

    entries.push({ tag: 256, type: 4, count: 1, valBytes: u32(w) });
    entries.push({ tag: 257, type: 4, count: 1, valBytes: u32(h) });
    entries.push({ tag: 262, type: 3, count: 1, valBytes: u16(2) });
    entries.push({ tag: 277, type: 3, count: 1, valBytes: u16(3) });

    if (idx === 0 && opts?.exifTags) {
      for (const [tag, text] of opts.exifTags) {
        const raw = Buffer.concat([Buffer.from(text, 'utf8'), Buffer.from([0])]);
        if (raw.length <= 4) {
          const padded = Buffer.alloc(4);
          raw.copy(padded);
          entries.push({ tag, type: 2, count: raw.length, valBytes: padded });
        } else {
          entries.push({ tag, type: 2, count: raw.length, valBytes: Buffer.alloc(4), extra: raw });
        }
      }
    }
    entries.sort((a, b) => a.tag - b.tag);

    if (prevNextIfdRef) {
      writeU32(prevNextIfdRef.buf, prevNextIfdRef.off, cursor);
    }

    const ifdBuf = Buffer.alloc(2 + entries.length * 12 + 4);
    writeU16(ifdBuf, 0, entries.length);
    let dataCursor = cursor + ifdBuf.length;
    const extras: Buffer[] = [];

    entries.forEach((e, eIdx) => {
      const base = 2 + eIdx * 12;
      writeU16(ifdBuf, base, e.tag);
      writeU16(ifdBuf, base + 2, e.type);
      writeU32(ifdBuf, base + 4, e.count);
      if (e.extra) {
        writeU32(ifdBuf, base + 8, dataCursor);
        extras.push(e.extra);
        dataCursor += e.extra.length;
      } else {
        e.valBytes.copy(ifdBuf, base + 8);
      }
    });

    prevNextIfdRef = { buf: ifdBuf, off: 2 + entries.length * 12 };
    chunks.push(ifdBuf);
    cursor += ifdBuf.length;
    for (const ex of extras) {
      chunks.push(ex);
      cursor += ex.length;
    }
  });

  return Buffer.concat(chunks);
}

function makeJpegBytes(width = 320, height = 240, exifMake?: string): Buffer {
  const parts: Buffer[] = [Buffer.from([0xff, 0xd8])];
  if (exifMake !== undefined) {
    const tiff = makeTiffBytes([[width, height]], { exifTags: [[271, exifMake]] });
    const payload = Buffer.concat([Buffer.from('Exif\0\0', 'ascii'), tiff]);
    const lenBuf = Buffer.alloc(2);
    lenBuf.writeUInt16BE(payload.length + 2, 0);
    parts.push(Buffer.from([0xff, 0xe1]), lenBuf, payload);
  }
  const sof = Buffer.from([
    0xff, 0xc0, 0x00, 0x11, 0x08,
    (height >> 8) & 0xff, height & 0xff,
    (width >> 8) & 0xff, width & 0xff,
    0x03,
    0x01, 0x11, 0x00,
    0x02, 0x11, 0x01,
    0x03, 0x11, 0x01,
  ]);
  parts.push(sof, Buffer.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0xff, 0xd9]));
  return Buffer.concat(parts);
}

const TEST_CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c = TEST_CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makePngBytes(width = 64, height = 48, colorType = 2, exifModel?: string): Buffer {
  const chunk = (type: string, data: Buffer) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const typeBuf = Buffer.from(type, 'ascii');
    const crcBuf = Buffer.alloc(4);
    crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
    return Buffer.concat([len, typeBuf, data, crcBuf]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = colorType;
  const parts: Buffer[] = [Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ihdr)];
  if (exifModel !== undefined) {
    const tiff = makeTiffBytes([[width, height]], { exifTags: [[272, exifModel]] });
    parts.push(chunk('eXIf', tiff));
  }
  parts.push(chunk('IEND', Buffer.alloc(0)));
  return Buffer.concat(parts);
}

function makeWebpVp8xBytes(width = 120, height = 90, exifArtist?: string): Buffer {
  const flags = 0x10 | (exifArtist !== undefined ? 0x08 : 0x00);
  const vp8x = Buffer.alloc(10);
  vp8x.writeUInt32LE(flags, 0);
  const wm1 = width - 1;
  const hm1 = height - 1;
  vp8x[4] = wm1 & 0xff;
  vp8x[5] = (wm1 >> 8) & 0xff;
  vp8x[6] = (wm1 >> 16) & 0xff;
  vp8x[7] = hm1 & 0xff;
  vp8x[8] = (hm1 >> 8) & 0xff;
  vp8x[9] = (hm1 >> 16) & 0xff;

  const vp8xLen = Buffer.alloc(4);
  vp8xLen.writeUInt32LE(vp8x.length, 0);
  const bodyParts: Buffer[] = [Buffer.from('WEBP', 'ascii'), Buffer.from('VP8X', 'ascii'), vp8xLen, vp8x];
  if (exifArtist !== undefined) {
    const tiff = makeTiffBytes([[width, height]], { exifTags: [[315, exifArtist]] });
    const exLen = Buffer.alloc(4);
    exLen.writeUInt32LE(tiff.length, 0);
    bodyParts.push(Buffer.from('EXIF', 'ascii'), exLen, tiff);
    if (tiff.length % 2 === 1) bodyParts.push(Buffer.from([0]));
  }
  const body = Buffer.concat(bodyParts);
  const riffLen = Buffer.alloc(4);
  riffLen.writeUInt32LE(body.length, 0);
  return Buffer.concat([Buffer.from('RIFF', 'ascii'), riffLen, body]);
}

async function startTestServer(
  store: SecurityStore,
  repo: MemoryCoreRepository,
  blobDir: string,
  imageLimits?: { maxPages?: number },
) {
  const mediaService = new MediaPreviewService({ blobDir, imageLimits });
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

test('Express image slice: JPEG/PNG/WEBP/multi-page TIFF metadata, sanitized EXIF, OCR NOT_CONFIGURED, finishedAt parity', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-img-test-'));
  const store = new SecurityStore();
  store.seedUser('analyst.img', 'StrongPass#1234', 'analyst');
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const { baseUrl, close } = await startTestServer(store, repo, tmpDir);
  try {
    const cookie = cookieHeaderFor(store, 'analyst.img', 'StrongPass#1234');
    const samples = [
      {
        filename: 'foto.jpg',
        data: makeJpegBytes(320, 240, '<script>alert(1)</script>Canon\x07'),
        format: 'JPEG',
        mimeType: 'image/jpeg',
        width: 320,
        height: 240,
        colorMode: 'RGB',
        pageCount: 1,
        exifKey: 'Make',
      },
      {
        filename: 'captura.png',
        data: makePngBytes(64, 48, 6, 'Scanner-X\r\n'),
        format: 'PNG',
        mimeType: 'image/png',
        width: 64,
        height: 48,
        colorMode: 'RGBA',
        pageCount: 1,
        exifKey: 'Model',
      },
      {
        filename: 'web.webp',
        data: makeWebpVp8xBytes(120, 90, 'Operador SINSE'),
        format: 'WEBP',
        mimeType: 'image/webp',
        width: 120,
        height: 90,
        colorMode: 'RGBA',
        pageCount: 1,
        exifKey: 'Artist',
      },
      {
        filename: 'processo.tif',
        data: makeTiffBytes([[200, 150], [200, 150], [180, 120]], { bigEndian: true }),
        format: 'TIFF',
        mimeType: 'image/tiff',
        width: 200,
        height: 150,
        colorMode: 'RGB',
        pageCount: 3,
        exifKey: null as string | null,
      },
    ];

    for (const sample of samples) {
      const res = await fetch(`${baseUrl}/api/media/ingest`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: cookie },
        body: JSON.stringify({
          filename: sample.filename,
          contentBase64: sample.data.toString('base64'),
          assetOrigin: 'ORIGINAL',
          classificationRank: 1,
        }),
      });
      assert.equal(res.status, 201, `${sample.filename} status`);
      const body = ((await res.json()) as { data: Record<string, any> }).data;
      assert.equal(body.mediaKind, 'IMAGE');
      assert.equal(body.storageStatus, 'EPHEMERAL');
      assert.equal(body.storageBadge, EPHEMERAL_STORAGE_BADGE);
      assert.equal(body.extractorMode, 'NONE');
      assert.equal(body.extractionStatus, 'NOT_CONFIGURED');
      assert.equal(body.ocrStatus, 'NOT_CONFIGURED');
      assert.equal(body.errorCode, 'OCR_ENGINE_NOT_CONFIGURED');
      assert.equal(body.jobStatus, 'unavailable');
      assert.ok(typeof body.finishedAt === 'string' && body.finishedAt.length > 0);
      assert.equal(body.imageMetadata.format, sample.format);
      assert.equal(body.imageMetadata.mimeType, sample.mimeType);
      assert.equal(body.imageMetadata.width, sample.width);
      assert.equal(body.imageMetadata.height, sample.height);
      assert.equal(body.imageMetadata.colorMode, sample.colorMode);
      assert.equal(body.imageMetadata.pageCount, sample.pageCount);

      if (sample.exifKey === null) {
        assert.deepEqual(body.imageMetadata.exif, {});
      } else {
        const val = body.imageMetadata.exif[sample.exifKey];
        assert.equal(typeof val, 'string');
        assert.equal(val.includes('\x07'), false);
        assert.equal(val.includes('\r'), false);
        assert.equal(val.toLowerCase().includes('<script'), false);
      }

      const [assetRes, jobRes] = await Promise.all([
        fetch(`${baseUrl}/api/media/${body.assetId}`, { headers: { Cookie: cookie } }),
        fetch(`${baseUrl}/api/jobs/${body.jobId}`, { headers: { Cookie: cookie } }),
      ]);
      assert.equal(assetRes.status, 200);
      assert.equal(jobRes.status, 200);
      const assetJson = ((await assetRes.json()) as { data: { finishedAt: string | null } }).data;
      const jobJson = ((await jobRes.json()) as { data: { finishedAt: string | null } }).data;
      assert.equal(assetJson.finishedAt, jobJson.finishedAt);
    }
  } finally {
    await close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Express image slice: rejects spoofed MIME (415), decompression bomb (422), multi-page TIFF ceiling (422) before writing bytes', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-img-rej-'));
  const store = new SecurityStore();
  store.seedUser('analyst.rej', 'StrongPass#1234', 'analyst');
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const { baseUrl, close, mediaService } = await startTestServer(store, repo, tmpDir, { maxPages: 4 });
  try {
    const cookie = cookieHeaderFor(store, 'analyst.rej', 'StrongPass#1234');
    const headers = { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: cookie };

    // Spoofed HTML renamed .jpg -> 415
    const rSpoof = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        filename: 'fake.jpg',
        contentBase64: Buffer.from('<html>not-jpeg</html>').toString('base64'),
      }),
    });
    assert.equal(rSpoof.status, 415);

    // Decompression bomb PNG header (20000x20000) -> 422 IMAGE_BOMB_DETECTED
    const rBomb = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        filename: 'bomb.png',
        contentBase64: makePngBytes(20_000, 20_000, 2).toString('base64'),
      }),
    });
    assert.equal(rBomb.status, 422);
    const bombBody = await rBomb.json();
    assert.equal(bombBody.code, 'IMAGE_BOMB_DETECTED');

    // Multi-page TIFF exceeding maxPages=4 -> 422 IMAGE_TOO_MANY_PAGES
    const tooMany = makeTiffBytes([[32, 32], [32, 32], [32, 32], [32, 32], [32, 32]]);
    const rPages = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        filename: 'five-pages.tif',
        contentBase64: tooMany.toString('base64'),
      }),
    });
    assert.equal(rPages.status, 422);
    const pagesBody = await rPages.json();
    assert.equal(pagesBody.code, 'IMAGE_TOO_MANY_PAGES');

    // Confirm zero blobs written
    assert.equal(mediaService.blobStore.countStoredFiles(), 0);
  } finally {
    await close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Express image slice: 503 AUDIT_LOG_FAILED aborts before storing, SYNTHETIC excluded, promotion blocked 409', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-img-sec-'));
  const store = new SecurityStore();
  store.seedUser('analyst.sec', 'StrongPass#1234', 'analyst');
  store.seedUser('admin.sec', 'StrongPass#5678', 'administrator');
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const { baseUrl, close, mediaService } = await startTestServer(store, repo, tmpDir);
  const origFailClosed = store.recordAuditFailClosed.bind(store);
  try {
    const analystCookie = cookieHeaderFor(store, 'analyst.sec', 'StrongPass#1234');
    const adminCookie = cookieHeaderFor(store, 'admin.sec', 'StrongPass#5678');
    const pngB64 = makePngBytes(40, 30, 2).toString('base64');

    // Fail-closed audit on MEDIA_RECEIVED
    store.recordAuditFailClosed = ((entry: Parameters<typeof store.recordAuditFailClosed>[0]) => {
      if (entry.event === 'MEDIA_RECEIVED') {
        throw new AuditLogFailedError('Simulated audit failure');
      }
      return origFailClosed(entry);
    }) as typeof store.recordAuditFailClosed;

    const rFail = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: analystCookie },
      body: JSON.stringify({ filename: 'audit-fail.png', contentBase64: pngB64 }),
    });
    assert.equal(rFail.status, 503);
    const failBody = await rFail.json();
    assert.equal(failBody.code, 'AUDIT_LOG_FAILED');
    assert.equal(mediaService.blobStore.countStoredFiles(), 0);

    // Restore audit, ingest SYNTHETIC, validate server-side, verify 409 promotion block
    store.recordAuditFailClosed = origFailClosed;
    const rOk = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: analystCookie },
      body: JSON.stringify({
        filename: 'simulado.png',
        contentBase64: pngB64,
        assetOrigin: 'SYNTHETIC',
        classificationRank: 1,
      }),
    });
    assert.equal(rOk.status, 201);
    const okBody = ((await rOk.json()) as { data: Record<string, any> }).data;
    assert.equal(okBody.isSynthetic, true);
    assert.equal(okBody.eligibleForOperationalSearch, false);
    assert.ok(okBody.badges.includes('FICTÍCIO'));

    mediaService.recordHumanValidation(okBody.assetId, 'admin.sec', 'Validado para teste.');
    const rPromo = await fetch(`${baseUrl}/api/media/${okBody.assetId}/promote`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: adminCookie },
      body: JSON.stringify({ humanValidated: true }),
    });
    assert.equal(rPromo.status, 409);
    const promoBody = await rPromo.json();
    assert.equal(promoBody.code, 'PROMOTION_REQUIRES_PERSISTED_STORAGE');
  } finally {
    store.recordAuditFailClosed = origFailClosed;
    await close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Express image slice: multi-process SHA-256 dedup and corrupted state.json recovery via .bak', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-img-mp-'));
  const blobDir = path.join(tmpDir, 'blobs');
  const imgPath = path.join(tmpDir, 'mp.png');
  const workerPath = path.join(tmpDir, 'worker.mjs');
  const pngBuf = makePngBytes(72, 54, 2, 'Cam-MP');
  fs.writeFileSync(imgPath, pngBuf);

  const serverMediaUrl = pathToFileURL(path.resolve(process.cwd(), 'server/mediaPreview.ts')).href;
  const serverCoreUrl = pathToFileURL(path.resolve(process.cwd(), 'server/core.ts')).href;
  fs.writeFileSync(
    workerPath,
    `
      import fs from 'node:fs';
      import { MediaPreviewService } from ${JSON.stringify(serverMediaUrl)};
      import { SecurityStore } from ${JSON.stringify(serverCoreUrl)};
      async function main() {
        const svc = new MediaPreviewService({ blobDir: process.argv[2] });
        const pdfBytes = fs.readFileSync(process.argv[3]);
        const out = await svc.ingest({
          filename: 'mp.png',
          pdfBytes,
          actor: 'worker.img',
          ip: '127.0.0.1',
          assetOrigin: 'ORIGINAL',
          classificationRank: 1,
          store: new SecurityStore(),
          repo: null,
        });
        console.log(JSON.stringify({ assetId: out.assetId, jobId: out.jobId, deduplicated: out.deduplicated }));
      }
      main().catch((err) => { console.error(err); process.exit(1); });
    `,
    'utf8',
  );

  const runWorker = () =>
    new Promise<{ stdout: string; stderr: string; code: number }>((resolve) => {
      const child = spawn(
        process.platform === 'win32' ? 'npx.cmd' : 'npx',
        ['tsx', workerPath, blobDir, imgPath],
        { stdio: ['ignore', 'pipe', 'pipe'] },
      );
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (chunk) => { stdout += String(chunk); });
      child.stderr.on('data', (chunk) => { stderr += String(chunk); });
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

    // Record human validation, then corrupt state.json and verify recovery from state.json.bak
    const svc = new MediaPreviewService({ blobDir });
    svc.recordHumanValidation(String(r1.assetId), 'reviewer.img', 'OK');
    const statePath = path.join(blobDir, '.locks', 'state.json');
    const bakPath = path.join(blobDir, '.locks', 'state.json.bak');
    assert.equal(fs.existsSync(statePath), true);
    assert.equal(fs.existsSync(bakPath), true);
    fs.writeFileSync(statePath, '{truncated-corrupt', 'utf8');

    const reloaded = new MediaPreviewService({ blobDir });
    const recovered = reloaded.getAsset(String(r1.assetId));
    assert.ok(recovered);
    assert.equal(recovered.mediaKind, 'IMAGE');
    assert.equal(reloaded.getHumanValidator(String(r1.assetId)), 'reviewer.img');

    const store = new SecurityStore();
    store.seedUser('worker.two', 'StrongPass#1234', 'analyst');
    const reingested = await reloaded.ingest({
      filename: 'mp-again.png',
      pdfBytes: pngBuf,
      actor: 'worker.two',
      ip: '127.0.0.1',
      assetOrigin: 'ORIGINAL',
      classificationRank: 1,
      store,
      repo: null,
    });
    assert.equal(reingested.deduplicated, true);
    assert.equal(reingested.assetId, r1.assetId);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Express image slice: rejects WebP RIFF trailing overflow, corrupted PNG CRC-32, and missing PNG IEND (422)', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-img-crc-'));
  const store = new SecurityStore();
  store.seedUser('analyst.crc', 'StrongPass#1234', 'analyst');
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const { baseUrl, close, mediaService } = await startTestServer(store, repo, tmpDir);
  try {
    const cookie = cookieHeaderFor(store, 'analyst.crc', 'StrongPass#1234');
    const headers = { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: cookie };

    // 1) WebP RIFF size trailing overflow: riffSize = data.length - 7
    const overflowWebp = Buffer.from(makeWebpVp8xBytes(64, 48));
    overflowWebp.writeUInt32LE(overflowWebp.length - 7, 4);
    const rWebp = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        filename: 'overflow.webp',
        contentBase64: overflowWebp.toString('base64'),
      }),
    });
    assert.equal(rWebp.status, 422);
    assert.equal((await rWebp.json()).code, 'MALFORMED_IMAGE');

    // 2) Corrupted PNG chunk CRC-32
    const badCrcPng = Buffer.from(makePngBytes(32, 24, 2));
    badCrcPng[29] ^= 0xff;
    const rCrc = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        filename: 'bad-crc.png',
        contentBase64: badCrcPng.toString('base64'),
      }),
    });
    assert.equal(rCrc.status, 422);
    assert.equal((await rCrc.json()).code, 'MALFORMED_IMAGE');

    // 3) Valid PNG header + CRC-32 but missing IEND terminator chunk
    const noIendPng = makePngBytes(32, 24, 2).subarray(0, -12);
    const rIend = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        filename: 'no-iend.png',
        contentBase64: noIendPng.toString('base64'),
      }),
    });
    assert.equal(rIend.status, 422);
    assert.equal((await rIend.json()).code, 'MALFORMED_IMAGE');

    assert.equal(mediaService.blobStore.countStoredFiles(), 0);
  } finally {
    await close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('UI contract: WindowManager surfaces honest OCR NOT_CONFIGURED badge and image accept filter', () => {
  const wm = fs.readFileSync(path.join(process.cwd(), 'src/components/WindowManager.tsx'), 'utf8');
  assert.match(wm, /apiClient\.ingestMediaPdf/);
  assert.match(wm, /data-testid="media-ocr-badge"/);
  assert.match(wm, /OCR: NOT_CONFIGURED/);
  assert.match(wm, /RECEPÇÃO EFÉMERA \(NÃO PERSISTIDA\)/);
  assert.match(wm, /image\/jpeg/);
  assert.match(wm, /image\/png/);
  assert.match(wm, /image\/webp/);
  assert.match(wm, /image\/tiff/);
});
