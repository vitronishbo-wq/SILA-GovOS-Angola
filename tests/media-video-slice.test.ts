import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { createApp } from '../server.ts';
import { ALLOWED_FFPROBE_PATHS, resolveFfprobeBinary } from '../server/audioInspector.ts';
import {
  AuditLogFailedError,
  SESSION_COOKIE_NAME,
  SecurityStore,
} from '../server/core.ts';
import { detectMediaKindByMagic } from '../server/imageInspector.ts';
import {
  EPHEMERAL_STORAGE_BADGE,
  MediaPreviewService,
} from '../server/mediaPreview.ts';
import { MemoryCoreRepository } from '../server/repositories.ts';
import { inspectVideoBytes, VideoValidationError } from '../server/videoInspector.ts';

function box(type: string, payload: Buffer): Buffer {
  const hdr = Buffer.alloc(8);
  hdr.writeUInt32BE(payload.length + 8, 0);
  hdr.write(type, 4, 'ascii');
  return Buffer.concat([hdr, payload]);
}

function makeIsobmffVideo(opts?: {
  brand?: string;
  width?: number;
  height?: number;
  durationSeconds?: number;
  videoCodec?: string;
  audioCodec?: string | null;
  fps?: number;
  extraTracks?: number;
}): Buffer {
  const brand = opts?.brand ?? 'isom';
  const width = opts?.width ?? 1280;
  const height = opts?.height ?? 720;
  const durationSeconds = opts?.durationSeconds ?? 4.0;
  const videoCodec = opts?.videoCodec ?? 'avc1';
  const audioCodec = opts?.audioCodec === undefined ? 'mp4a' : opts.audioCodec;
  const fps = opts?.fps ?? 30;
  const extraTracks = opts?.extraTracks ?? 0;

  const ftyp = box('ftyp', Buffer.concat([Buffer.from(brand, 'ascii'), Buffer.alloc(4), Buffer.from(brand, 'ascii')]));
  const mvhdPayload = Buffer.alloc(100);
  mvhdPayload.writeUInt32BE(1000, 12);
  mvhdPayload.writeUInt32BE(Math.round(durationSeconds * 1000), 16);
  const mvhd = box('mvhd', mvhdPayload);

  const makeVideoTrak = () => {
    const tkhdPayload = Buffer.alloc(84);
    tkhdPayload.writeUInt32BE((width << 16) >>> 0, 76);
    tkhdPayload.writeUInt32BE((height << 16) >>> 0, 80);
    const tkhd = box('tkhd', tkhdPayload);

    const hdlrPayload = Buffer.alloc(24);
    hdlrPayload.write('vide', 8, 'ascii');
    const hdlr = box('hdlr', hdlrPayload);

    const mdhdTs = 90000;
    const mdhdPayload = Buffer.alloc(24);
    mdhdPayload.writeUInt32BE(mdhdTs, 12);
    mdhdPayload.writeUInt32BE(Math.round(durationSeconds * mdhdTs), 16);
    const mdhd = box('mdhd', mdhdPayload);

    const sampleDelta = Math.max(1, Math.round(mdhdTs / fps));
    const sttsPayload = Buffer.alloc(16);
    sttsPayload.writeUInt32BE(1, 4);
    sttsPayload.writeUInt32BE(Math.round(durationSeconds * fps), 8);
    sttsPayload.writeUInt32BE(sampleDelta, 12);
    const stts = box('stts', sttsPayload);

    const stsdPayload = Buffer.alloc(44);
    stsdPayload.writeUInt32BE(1, 4);
    stsdPayload.writeUInt32BE(36, 8);
    stsdPayload.write(videoCodec, 12, 'ascii');
    stsdPayload.writeUInt16BE(width, 40);
    stsdPayload.writeUInt16BE(height, 42);
    const stsd = box('stsd', stsdPayload);

    return box('trak', Buffer.concat([tkhd, box('mdia', Buffer.concat([mdhd, hdlr, box('minf', box('stbl', Buffer.concat([stsd, stts])))]))]));
  };

  const makeAudioTrak = (codec: string) => {
    const hdlrPayload = Buffer.alloc(24);
    hdlrPayload.write('soun', 8, 'ascii');
    const hdlr = box('hdlr', hdlrPayload);
    const stsdPayload = Buffer.alloc(24);
    stsdPayload.writeUInt32BE(1, 4);
    stsdPayload.writeUInt32BE(16, 8);
    stsdPayload.write(codec, 12, 'ascii');
    const stsd = box('stsd', stsdPayload);
    return box('trak', box('mdia', Buffer.concat([hdlr, box('minf', box('stbl', stsd))])));
  };

  const traks: Buffer[] = [makeVideoTrak()];
  if (audioCodec !== null) traks.push(makeAudioTrak(audioCodec));
  for (let i = 0; i < extraTracks; i += 1) traks.push(makeAudioTrak('mp4a'));
  return Buffer.concat([ftyp, box('moov', Buffer.concat([mvhd, ...traks]))]);
}

function ebmlVintSize(val: number): Buffer {
  if (val < 0x7f) return Buffer.from([0x80 | val]);
  if (val < 0x3fff) {
    const b = Buffer.alloc(2);
    b.writeUInt16BE(0x4000 | val, 0);
    return b;
  }
  const b = Buffer.alloc(4);
  b.writeUInt32BE((0x10000000 | val) >>> 0, 0);
  return b;
}

function ebmlElem(idHex: string, payload: Buffer): Buffer {
  return Buffer.concat([Buffer.from(idHex, 'hex'), ebmlVintSize(payload.length), payload]);
}

function makeEbmlVideo(opts?: {
  docType?: string;
  width?: number;
  height?: number;
  durationMs?: number;
  videoCodecId?: string;
  audioCodecId?: string | null;
  fps?: number;
  extraTracks?: number;
}): Buffer {
  const docType = opts?.docType ?? 'webm';
  const width = opts?.width ?? 640;
  const height = opts?.height ?? 360;
  const durationMs = opts?.durationMs ?? 3000;
  const videoCodecId = opts?.videoCodecId ?? 'V_VP9';
  const audioCodecId = opts?.audioCodecId === undefined ? 'A_OPUS' : opts.audioCodecId;
  const fps = opts?.fps ?? 30;
  const extraTracks = opts?.extraTracks ?? 0;

  const hdr = ebmlElem('1a45dfa3', ebmlElem('4282', Buffer.from(docType, 'ascii')));
  const scale = Buffer.alloc(4);
  scale.writeUInt32BE(1_000_000, 0);
  const durBuf = Buffer.alloc(8);
  durBuf.writeDoubleBE(durationMs, 0);
  const info = ebmlElem('1549a966', Buffer.concat([ebmlElem('2ad7b1', scale), ebmlElem('4489', durBuf)]));

  const defDur = Buffer.alloc(4);
  defDur.writeUInt32BE(Math.round(1_000_000_000 / fps), 0);
  const wBuf = Buffer.alloc(2);
  wBuf.writeUInt16BE(width, 0);
  const hBuf = Buffer.alloc(2);
  hBuf.writeUInt16BE(height, 0);
  const videoEntry = ebmlElem(
    'ae',
    Buffer.concat([
      ebmlElem('83', Buffer.from([1])),
      ebmlElem('86', Buffer.from(videoCodecId, 'ascii')),
      ebmlElem('23e383', defDur),
      ebmlElem('e0', Buffer.concat([ebmlElem('b0', wBuf), ebmlElem('ba', hBuf)])),
    ]),
  );
  const tracksList: Buffer[] = [videoEntry];
  if (audioCodecId !== null) {
    tracksList.push(ebmlElem('ae', Buffer.concat([ebmlElem('83', Buffer.from([2])), ebmlElem('86', Buffer.from(audioCodecId, 'ascii'))])));
  }
  for (let i = 0; i < extraTracks; i += 1) {
    tracksList.push(ebmlElem('ae', Buffer.concat([ebmlElem('83', Buffer.from([2])), ebmlElem('86', Buffer.from('A_OPUS', 'ascii'))])));
  }
  return Buffer.concat([hdr, ebmlElem('18538067', Buffer.concat([info, ebmlElem('1654ae6b', Buffer.concat(tracksList))]))]);
}

async function startTestServer(
  store: SecurityStore,
  repo: MemoryCoreRepository,
  blobDir: string,
  videoLimits?: {
    maxInputBytes?: number;
    maxWidth?: number;
    maxHeight?: number;
    maxTotalPixels?: number;
    maxDurationSeconds?: number;
    maxStreams?: number;
    enableFfprobe?: boolean;
  },
) {
  const mediaService = new MediaPreviewService({
    blobDir,
    videoLimits: { enableFfprobe: false, ...videoLimits },
  });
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

test('Part A: Express ffprobe binary resolver uses strict absolute allowlist', () => {
  const origPath = process.env.PATH;
  process.env.PATH = '/tmp/malicious-bin';
  try {
    const bin = resolveFfprobeBinary();
    if (bin !== null) {
      assert.equal(ALLOWED_FFPROBE_PATHS.includes(bin), true);
    }
  } finally {
    process.env.PATH = origPath;
  }
});

test('Express video slice: MP4/MOV/WEBM/MKV real metadata, transcription & OCR NOT_CONFIGURED, finishedAt parity', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-vid-test-'));
  const store = new SecurityStore();
  store.seedUser('analyst.vid', 'StrongPass#1234', 'analyst');
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const { baseUrl, close } = await startTestServer(store, repo, tmpDir);
  try {
    const cookie = cookieHeaderFor(store, 'analyst.vid', 'StrongPass#1234');
    const samples = [
      { filename: 'clip.mp4', data: makeIsobmffVideo({ brand: 'isom', width: 1280, height: 720, durationSeconds: 4.0, videoCodec: 'avc1', audioCodec: 'mp4a', fps: 30 }), format: 'MP4', mimeType: 'video/mp4', dur: 4.0, w: 1280, h: 720, fps: 30, vc: 'avc1', ac: 'mp4a', streams: 2 },
      { filename: 'captura.mov', data: makeIsobmffVideo({ brand: 'qt  ', width: 1920, height: 1080, durationSeconds: 2.0, videoCodec: 'hvc1', audioCodec: null, fps: 25 }), format: 'MOV', mimeType: 'video/quicktime', dur: 2.0, w: 1920, h: 1080, fps: 25, vc: 'hvc1', ac: null, streams: 1 },
      { filename: 'stream.webm', data: makeEbmlVideo({ docType: 'webm', width: 640, height: 360, durationMs: 3000, videoCodecId: 'V_VP9', audioCodecId: 'A_OPUS', fps: 30 }), format: 'WEBM', mimeType: 'video/webm', dur: 3.0, w: 640, h: 360, fps: 30, vc: 'vp9', ac: 'opus', streams: 2 },
      { filename: 'arquivo.mkv', data: makeEbmlVideo({ docType: 'matroska', width: 854, height: 480, durationMs: 5000, videoCodecId: 'V_MPEG4/ISO/AVC', audioCodecId: 'A_AAC', fps: 24 }), format: 'MKV', mimeType: 'video/x-matroska', dur: 5.0, w: 854, h: 480, fps: 24, vc: 'h264', ac: 'aac', streams: 2 },
    ];

    for (const s of samples) {
      const res = await fetch(`${baseUrl}/api/media/ingest`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: cookie },
        body: JSON.stringify({
          filename: s.filename,
          contentBase64: s.data.toString('base64'),
          assetOrigin: 'ORIGINAL',
          classificationRank: 1,
        }),
      });
      assert.equal(res.status, 201, `${s.filename} status`);
      const body = ((await res.json()) as { data: Record<string, any> }).data;
      assert.equal(body.mediaKind, 'VIDEO');
      assert.equal(body.storageStatus, 'EPHEMERAL');
      assert.equal(body.storageBadge, EPHEMERAL_STORAGE_BADGE);
      assert.equal(body.extractorMode, 'NONE');
      assert.equal(body.extractionStatus, 'NOT_CONFIGURED');
      assert.equal(body.transcriptionStatus, 'NOT_CONFIGURED');
      assert.equal(body.ocrStatus, 'NOT_CONFIGURED');
      assert.equal(body.errorCode, 'TRANSCRIPTION_ENGINE_NOT_CONFIGURED');
      assert.deepEqual(body.segments, []);
      assert.equal(body.jobStatus, 'unavailable');
      assert.ok(typeof body.finishedAt === 'string' && body.finishedAt.length > 0);
      assert.equal(body.videoMetadata.format, s.format);
      assert.equal(body.videoMetadata.mimeType, s.mimeType);
      assert.ok(Math.abs(body.videoMetadata.durationSeconds - s.dur) < 0.05);
      assert.equal(body.videoMetadata.width, s.w);
      assert.equal(body.videoMetadata.height, s.h);
      assert.ok(Math.abs(body.videoMetadata.frameRate - s.fps) < 0.05);
      assert.equal(body.videoMetadata.videoCodec, s.vc);
      assert.equal(body.videoMetadata.audioCodec, s.ac);
      assert.equal(body.videoMetadata.streamCount, s.streams);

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

    // M4A audio-only brand continues routing to 'audio'
    assert.equal(detectMediaKindByMagic(box('ftyp', Buffer.concat([Buffer.from('M4A ', 'ascii'), Buffer.alloc(4), Buffer.from('M4A ', 'ascii')]))), 'audio');
  } finally {
    await close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Express video slice: rejects spoofed MIME (415), oversized (413), bomb (422), duration (422), streams (422), malformed (422)', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-vid-rej-'));
  const store = new SecurityStore();
  store.seedUser('analyst.vidrej', 'StrongPass#1234', 'analyst');
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const { baseUrl, close, mediaService } = await startTestServer(store, repo, tmpDir, {
    maxInputBytes: 4096,
    maxWidth: 1920,
    maxHeight: 1080,
    maxTotalPixels: 1920 * 1080,
    maxDurationSeconds: 60,
    maxStreams: 4,
    enableFfprobe: false,
  });
  try {
    const cookie = cookieHeaderFor(store, 'analyst.vidrej', 'StrongPass#1234');
    const headers = { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: cookie };

    const rSpoof = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ filename: 'fake.mp4', contentBase64: Buffer.from('<html>not-video</html>').toString('base64') }),
    });
    assert.equal(rSpoof.status, 415);

    const rBig = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ filename: 'big.mp4', contentBase64: Buffer.concat([makeIsobmffVideo(), Buffer.alloc(4200)]).toString('base64') }),
    });
    assert.equal(rBig.status, 413);
    assert.equal((await rBig.json()).code, 'VIDEO_TOO_LARGE');

    const rBomb = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ filename: 'bomb.mp4', contentBase64: makeIsobmffVideo({ width: 8192, height: 4320 }).toString('base64') }),
    });
    assert.equal(rBomb.status, 422);
    assert.equal((await rBomb.json()).code, 'VIDEO_BOMB_DETECTED');

    const rLong = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ filename: 'long.webm', contentBase64: makeEbmlVideo({ durationMs: 120_000 }).toString('base64') }),
    });
    assert.equal(rLong.status, 422);
    assert.equal((await rLong.json()).code, 'VIDEO_TOO_LONG');

    const rStreams = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ filename: 'many.mp4', contentBase64: makeIsobmffVideo({ extraTracks: 4 }).toString('base64') }),
    });
    assert.equal(rStreams.status, 422);
    assert.equal((await rStreams.json()).code, 'VIDEO_TOO_MANY_STREAMS');

    const badMp4 = Buffer.concat([box('ftyp', Buffer.from('isom\0\0\0\0isom', 'latin1')), Buffer.from([0, 0, 0, 200]), Buffer.from('moov\0\0', 'latin1')]);
    const rBad = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ filename: 'trunc.mp4', contentBase64: badMp4.toString('base64') }),
    });
    assert.equal(rBad.status, 422);
    assert.equal((await rBad.json()).code, 'MALFORMED_VIDEO');

    assert.equal(mediaService.blobStore.countStoredFiles(), 0);
  } finally {
    await close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Express video slice: 503 AUDIT_LOG_FAILED aborts before storing, SYNTHETIC excluded, promotion blocked 409', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-vid-sec-'));
  const store = new SecurityStore();
  store.seedUser('analyst.vidsec', 'StrongPass#1234', 'analyst');
  store.seedUser('admin.vidsec', 'StrongPass#5678', 'administrator');
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const { baseUrl, close, mediaService } = await startTestServer(store, repo, tmpDir);
  const origFailClosed = store.recordAuditFailClosed.bind(store);
  try {
    const analystCookie = cookieHeaderFor(store, 'analyst.vidsec', 'StrongPass#1234');
    const adminCookie = cookieHeaderFor(store, 'admin.vidsec', 'StrongPass#5678');
    const mp4B64 = makeIsobmffVideo({ width: 640, height: 360, durationSeconds: 1.5 }).toString('base64');

    store.recordAuditFailClosed = ((entry: Parameters<typeof store.recordAuditFailClosed>[0]) => {
      if (entry.event === 'MEDIA_RECEIVED') {
        throw new AuditLogFailedError('Simulated audit failure');
      }
      return origFailClosed(entry);
    }) as typeof store.recordAuditFailClosed;

    const rFail = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: analystCookie },
      body: JSON.stringify({ filename: 'audit-fail.mp4', contentBase64: mp4B64 }),
    });
    assert.equal(rFail.status, 503);
    assert.equal((await rFail.json()).code, 'AUDIT_LOG_FAILED');
    assert.equal(mediaService.blobStore.countStoredFiles(), 0);

    store.recordAuditFailClosed = origFailClosed;
    const rOk = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: analystCookie },
      body: JSON.stringify({
        filename: 'simulado.mp4',
        contentBase64: mp4B64,
        assetOrigin: 'SYNTHETIC',
        classificationRank: 1,
      }),
    });
    assert.equal(rOk.status, 201);
    const okBody = ((await rOk.json()) as { data: Record<string, any> }).data;
    assert.equal(okBody.isSynthetic, true);
    assert.equal(okBody.eligibleForOperationalSearch, false);
    assert.ok(okBody.badges.includes('FICTÍCIO'));

    mediaService.recordHumanValidation(okBody.assetId, 'admin.vidsec', 'Validado.');
    const rPromo = await fetch(`${baseUrl}/api/media/${okBody.assetId}/promote`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: adminCookie },
      body: JSON.stringify({ humanValidated: true }),
    });
    assert.equal(rPromo.status, 409);
    assert.equal((await rPromo.json()).code, 'PROMOTION_REQUIRES_PERSISTED_STORAGE');
  } finally {
    store.recordAuditFailClosed = origFailClosed;
    await close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Express video slice: multi-process SHA-256 dedup and corrupted state.json recovery via .bak', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-vid-mp-'));
  const blobDir = path.join(tmpDir, 'blobs');
  const videoPath = path.join(tmpDir, 'mp.mp4');
  const workerPath = path.join(tmpDir, 'worker.mjs');
  const mp4Buf = makeIsobmffVideo({ width: 640, height: 360, durationSeconds: 2.0 });
  fs.writeFileSync(videoPath, mp4Buf);

  const serverMediaUrl = pathToFileURL(path.resolve(process.cwd(), 'server/mediaPreview.ts')).href;
  const serverCoreUrl = pathToFileURL(path.resolve(process.cwd(), 'server/core.ts')).href;
  fs.writeFileSync(
    workerPath,
    `
      import fs from 'node:fs';
      import { MediaPreviewService } from ${JSON.stringify(serverMediaUrl)};
      import { SecurityStore } from ${JSON.stringify(serverCoreUrl)};
      async function main() {
        const svc = new MediaPreviewService({ blobDir: process.argv[2], videoLimits: { enableFfprobe: false } });
        const pdfBytes = fs.readFileSync(process.argv[3]);
        const out = await svc.ingest({
          filename: 'mp.mp4',
          pdfBytes,
          actor: 'worker.vid',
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
        ['tsx', workerPath, blobDir, videoPath],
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

    const svc = new MediaPreviewService({ blobDir, videoLimits: { enableFfprobe: false } });
    svc.recordHumanValidation(String(r1.assetId), 'reviewer.vid', 'OK');
    const statePath = path.join(blobDir, '.locks', 'state.json');
    const bakPath = path.join(blobDir, '.locks', 'state.json.bak');
    assert.equal(fs.existsSync(statePath), true);
    assert.equal(fs.existsSync(bakPath), true);
    fs.writeFileSync(statePath, '{corrupted-video-json', 'utf8');

    const reloaded = new MediaPreviewService({ blobDir, videoLimits: { enableFfprobe: false } });
    const recovered = reloaded.getAsset(String(r1.assetId));
    assert.ok(recovered);
    assert.equal(recovered.mediaKind, 'VIDEO');
    assert.equal(reloaded.getHumanValidator(String(r1.assetId)), 'reviewer.vid');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('UI contract: WindowManager exposes video accept types and honest OCR + transcription badges', () => {
  const wm = fs.readFileSync(path.join(process.cwd(), 'src/components/WindowManager.tsx'), 'utf8');
  assert.match(wm, /apiClient\.ingestMediaPdf/);
  assert.match(wm, /data-testid="media-ocr-badge"/);
  assert.match(wm, /data-testid="media-transcription-badge"/);
  assert.match(wm, /OCR: NOT_CONFIGURED/);
  assert.match(wm, /TRANSCRIÇÃO: NOT_CONFIGURED/);
  assert.match(wm, /RECEPÇÃO EFÉMERA \(NÃO PERSISTIDA\)/);
  assert.match(wm, /video\/mp4/);
  assert.match(wm, /video\/webm/);
  assert.match(wm, /video\/x-matroska/);
  assert.match(wm, /video\/quicktime/);
});

test('Hardening video: native bomb/duration headers abort before ffprobe is invoked', async (t) => {
  const statCalls: string[] = [];
  const origStat = fs.statSync;
  t.mock.method(fs, 'statSync', ((target: fs.PathLike, opts?: fs.StatSyncOptions) => {
    statCalls.push(String(target));
    return origStat(target, opts as fs.StatSyncOptions);
  }) as typeof fs.statSync);
  const origWrite = fs.writeFileSync;
  let probeTmpWrites = 0;
  t.mock.method(fs, 'writeFileSync', ((target: fs.PathOrFileDescriptor, data: unknown, opts?: unknown) => {
    if (String(target).includes('sinse-video-probe-')) probeTmpWrites += 1;
    return origWrite(target, data as Parameters<typeof fs.writeFileSync>[1], opts as Parameters<typeof fs.writeFileSync>[2]);
  }) as typeof fs.writeFileSync);

  // Strip stts / DefaultDuration so frameRate is null (ffprobe WOULD run without the pre-gate).
  const bombMp4 = makeIsobmffVideo({ width: 4096, height: 2160, durationSeconds: 2.0, audioCodec: null });
  const sttsIdx = bombMp4.indexOf(Buffer.from('stts', 'ascii'));
  assert.ok(sttsIdx >= 0);
  bombMp4.write('free', sttsIdx, 'ascii');
  await assert.rejects(
    () =>
      inspectVideoBytes(bombMp4, {
        maxWidth: 1920,
        maxHeight: 1080,
        maxTotalPixels: 1920 * 1080,
        maxDurationSeconds: 60,
        enableFfprobe: true,
      }),
    (err: unknown) => err instanceof VideoValidationError && err.code === 'VIDEO_BOMB_DETECTED' && err.status === 422,
  );

  const longWebm = makeEbmlVideo({ width: 640, height: 360, durationMs: 120_000, audioCodecId: null });
  const defDurIdx = longWebm.indexOf(Buffer.from('23e383', 'hex'));
  assert.ok(defDurIdx >= 0);
  Buffer.from('204040', 'hex').copy(longWebm, defDurIdx);
  await assert.rejects(
    () =>
      inspectVideoBytes(longWebm, {
        maxWidth: 1920,
        maxHeight: 1080,
        maxTotalPixels: 1920 * 1080,
        maxDurationSeconds: 60,
        enableFfprobe: true,
      }),
    (err: unknown) => err instanceof VideoValidationError && err.code === 'VIDEO_TOO_LONG' && err.status === 422,
  );

  assert.equal(statCalls.filter((p) => p.includes('ffprobe')).length, 0);
  assert.equal(probeTmpWrites, 0);
});

test('Hardening video: 64-bit ISO BMFF & EBML sizes above MAX_SAFE_INTEGER rejected via BigInt', async () => {
  const ftyp = box('ftyp', Buffer.concat([Buffer.from('isom', 'ascii'), Buffer.alloc(4), Buffer.from('isom', 'ascii')]));
  const extHdr = Buffer.alloc(16);
  extHdr.writeUInt32BE(1, 0); // size == 1 -> 64-bit extended size
  extHdr.write('moov', 4, 'ascii');
  // Value > Number.MAX_SAFE_INTEGER (2^53 - 1)
  extHdr.writeBigUInt64BE((1n << 60n) + 12345n, 8);
  const mp4Overflow = Buffer.concat([ftyp, extHdr]);

  await assert.rejects(
    () => inspectVideoBytes(mp4Overflow, { enableFfprobe: false }),
    (err: unknown) => err instanceof VideoValidationError && err.code === 'MALFORMED_VIDEO' && err.status === 422,
  );

  // 8-byte EBML VINT size > MAX_SAFE_INTEGER (0x01 followed by 7 bytes representing 2^55 + 9)
  const ebmlHdr = ebmlElem('1a45dfa3', ebmlElem('4282', Buffer.from('webm', 'ascii')));
  const hugeEbmlSize = Buffer.from([0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09]);
  const ebmlOverflow = Buffer.concat([ebmlHdr, Buffer.from('18538067', 'hex'), hugeEbmlSize, Buffer.alloc(4)]);

  await assert.rejects(
    () => inspectVideoBytes(ebmlOverflow, { enableFfprobe: false }),
    (err: unknown) => err instanceof VideoValidationError && err.code === 'MALFORMED_VIDEO' && err.status === 422,
  );
});

test('Hardening video: mediaPreview timeout and 503 messages use generic multimedia terminology', () => {
  const src = fs.readFileSync(path.join(process.cwd(), 'server/mediaPreview.ts'), 'utf8');
  assert.match(src, /Tempo limite excedido a aguardar processamento multimédia concorrente\./);
  assert.match(src, /Falha ao armazenar ou processar o ficheiro multimédia de forma efémera\./);
  assert.doesNotMatch(src, /aguardar processamento concorrente do mesmo PDF/);
  assert.doesNotMatch(src, /Falha ao armazenar ou processar o PDF de forma efémera/);
});
