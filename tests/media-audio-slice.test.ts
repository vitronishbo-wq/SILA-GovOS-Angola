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

function makeWavBytes(opts?: {
  sampleRate?: number;
  channels?: number;
  bitsPerSample?: number;
  durationSeconds?: number;
}): Buffer {
  const sampleRate = opts?.sampleRate ?? 44100;
  const channels = opts?.channels ?? 2;
  const bitsPerSample = opts?.bitsPerSample ?? 16;
  const durationSeconds = opts?.durationSeconds ?? 0.5;
  const blockAlign = channels * (bitsPerSample / 8);
  const byteRate = sampleRate * blockAlign;
  const numSamples = Math.round(sampleRate * durationSeconds);
  const pcmSize = numSamples * blockAlign;

  const fmt = Buffer.alloc(24);
  fmt.write('fmt ', 0, 'ascii');
  fmt.writeUInt32LE(16, 4);
  fmt.writeUInt16LE(1, 8);
  fmt.writeUInt16LE(channels, 10);
  fmt.writeUInt32LE(sampleRate, 12);
  fmt.writeUInt32LE(byteRate, 16);
  fmt.writeUInt16LE(blockAlign, 20);
  fmt.writeUInt16LE(bitsPerSample, 22);

  const dataHdr = Buffer.alloc(8);
  dataHdr.write('data', 0, 'ascii');
  dataHdr.writeUInt32LE(pcmSize, 4);

  const body = Buffer.concat([Buffer.from('WAVE', 'ascii'), fmt, dataHdr, Buffer.alloc(pcmSize)]);
  const riff = Buffer.alloc(8);
  riff.write('RIFF', 0, 'ascii');
  riff.writeUInt32LE(body.length, 4);
  return Buffer.concat([riff, body]);
}

function makeMp3Bytes(frames = 8): Buffer {
  const frameSize = 417; // MPEG1 Layer III, 128 kbps, 44100 Hz, padding=0
  const frame = Buffer.alloc(frameSize);
  frame[0] = 0xff;
  frame[1] = 0xfb;
  frame[2] = 0x90;
  frame[3] = 0x00;
  return Buffer.concat(Array.from({ length: frames }, () => frame));
}

function makeFlacBytes(opts?: {
  sampleRate?: number;
  channels?: number;
  bitsPerSample?: number;
  totalSamples?: number;
}): Buffer {
  const sampleRate = opts?.sampleRate ?? 44100;
  const channels = opts?.channels ?? 2;
  const bitsPerSample = opts?.bitsPerSample ?? 16;
  const totalSamples = opts?.totalSamples ?? 88200;

  const hdr = Buffer.from([0x80, 0x00, 0x00, 0x22]);
  const packed =
    (BigInt(sampleRate & 0xfffff) << 44n) |
    (BigInt((channels - 1) & 0x07) << 41n) |
    (BigInt((bitsPerSample - 1) & 0x1f) << 36n) |
    BigInt(totalSamples & 0xfffffffff);
  const streamInfo = Buffer.alloc(34);
  streamInfo.writeUInt16BE(4096, 0);
  streamInfo.writeUInt16BE(4096, 2);
  streamInfo.writeBigUInt64BE(packed, 10);
  return Buffer.concat([Buffer.from('fLaC', 'ascii'), hdr, streamInfo]);
}

function makeOggVorbisBytes(opts?: {
  sampleRate?: number;
  channels?: number;
  nominalBitrate?: number;
  granulePos?: number;
}): Buffer {
  const sampleRate = opts?.sampleRate ?? 48000;
  const channels = opts?.channels ?? 2;
  const nominalBitrate = opts?.nominalBitrate ?? 128000;
  const granulePos = opts?.granulePos ?? 96000;

  const vorbisId = Buffer.alloc(30);
  vorbisId[0] = 0x01;
  vorbisId.write('vorbis', 1, 'ascii');
  vorbisId.writeUInt32LE(0, 7);
  vorbisId[11] = channels;
  vorbisId.writeUInt32LE(sampleRate, 12);
  vorbisId.writeInt32LE(0, 16);
  vorbisId.writeInt32LE(nominalBitrate, 20);
  vorbisId.writeInt32LE(0, 24);
  vorbisId[28] = 0xb8;
  vorbisId[29] = 0x01;

  const p1Hdr = Buffer.alloc(28);
  p1Hdr.write('OggS', 0, 'ascii');
  p1Hdr[4] = 0;
  p1Hdr[5] = 0x02;
  p1Hdr.writeBigInt64LE(0n, 6);
  p1Hdr.writeUInt32LE(1, 14);
  p1Hdr.writeUInt32LE(0, 18);
  p1Hdr.writeUInt32LE(0, 22);
  p1Hdr[26] = 1;
  p1Hdr[27] = vorbisId.length;

  const dummy = Buffer.alloc(4);
  const p2Hdr = Buffer.alloc(28);
  p2Hdr.write('OggS', 0, 'ascii');
  p2Hdr[4] = 0;
  p2Hdr[5] = 0x04;
  p2Hdr.writeBigInt64LE(BigInt(granulePos), 6);
  p2Hdr.writeUInt32LE(1, 14);
  p2Hdr.writeUInt32LE(1, 18);
  p2Hdr.writeUInt32LE(0, 22);
  p2Hdr[26] = 1;
  p2Hdr[27] = dummy.length;

  return Buffer.concat([p1Hdr, vorbisId, p2Hdr, dummy]);
}

function makeM4aBytes(opts?: {
  timescale?: number;
  durationUnits?: number;
  channels?: number;
}): Buffer {
  const timescale = opts?.timescale ?? 44100;
  const durationUnits = opts?.durationUnits ?? 110250;
  const channels = opts?.channels ?? 2;

  const box = (type: string, payload: Buffer) => {
    const hdr = Buffer.alloc(8);
    hdr.writeUInt32BE(payload.length + 8, 0);
    hdr.write(type, 4, 'ascii');
    return Buffer.concat([hdr, payload]);
  };

  const ftyp = box('ftyp', Buffer.concat([Buffer.from('M4A ', 'ascii'), Buffer.alloc(4), Buffer.from('M4A ', 'ascii')]));
  const mvhdPayload = Buffer.alloc(100);
  mvhdPayload.writeUInt32BE(timescale, 12);
  mvhdPayload.writeUInt32BE(durationUnits, 16);
  const mvhd = box('mvhd', mvhdPayload);

  const mdhdPayload = Buffer.alloc(24);
  mdhdPayload.writeUInt32BE(timescale, 12);
  mdhdPayload.writeUInt32BE(durationUnits, 16);
  const mdhd = box('mdhd', mdhdPayload);

  const stsdPayload = Buffer.alloc(44);
  stsdPayload.writeUInt32BE(1, 4);
  stsdPayload.writeUInt32BE(36, 8);
  stsdPayload.write('mp4a', 12, 'ascii');
  stsdPayload.writeUInt16BE(channels, 32);
  stsdPayload.writeUInt32BE((timescale << 16) >>> 0, 40);
  const stsd = box('stsd', stsdPayload);

  return Buffer.concat([
    ftyp,
    box('moov', Buffer.concat([mvhd, box('trak', box('mdia', Buffer.concat([mdhd, box('minf', box('stbl', stsd))])))])),
  ]);
}

async function startTestServer(
  store: SecurityStore,
  repo: MemoryCoreRepository,
  blobDir: string,
  audioLimits?: { maxInputBytes?: number; maxDurationSeconds?: number; enableFfprobe?: boolean },
) {
  const mediaService = new MediaPreviewService({
    blobDir,
    audioLimits: { enableFfprobe: false, ...audioLimits },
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

test('Express audio slice: WAV/MP3/FLAC/OGG/M4A real metadata, transcription NOT_CONFIGURED, finishedAt parity', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-aud-test-'));
  const store = new SecurityStore();
  store.seedUser('analyst.aud', 'StrongPass#1234', 'analyst');
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const { baseUrl, close } = await startTestServer(store, repo, tmpDir);
  try {
    const cookie = cookieHeaderFor(store, 'analyst.aud', 'StrongPass#1234');
    const samples = [
      { filename: 'gravacao.wav', data: makeWavBytes({ sampleRate: 44100, channels: 2, durationSeconds: 0.5 }), format: 'WAV', mimeType: 'audio/wav', durationSeconds: 0.5, sampleRateHz: 44100, channels: 2, codec: 'pcm_s16le' },
      { filename: 'chamada.mp3', data: makeMp3Bytes(8), format: 'MP3', mimeType: 'audio/mpeg', durationSeconds: 0.208, sampleRateHz: 44100, channels: 2, codec: 'mp3' },
      { filename: 'registo.flac', data: makeFlacBytes({ sampleRate: 44100, channels: 2, totalSamples: 88200 }), format: 'FLAC', mimeType: 'audio/flac', durationSeconds: 2.0, sampleRateHz: 44100, channels: 2, codec: 'flac' },
      { filename: 'nota.ogg', data: makeOggVorbisBytes({ sampleRate: 48000, channels: 2, nominalBitrate: 128000, granulePos: 96000 }), format: 'OGG', mimeType: 'audio/ogg', durationSeconds: 2.0, sampleRateHz: 48000, channels: 2, codec: 'vorbis' },
      { filename: 'audio.m4a', data: makeM4aBytes({ timescale: 44100, durationUnits: 110250, channels: 2 }), format: 'M4A', mimeType: 'audio/mp4', durationSeconds: 2.5, sampleRateHz: 44100, channels: 2, codec: 'mp4a' },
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
      assert.equal(body.mediaKind, 'audio');
      assert.equal(body.storageStatus, 'EPHEMERAL');
      assert.equal(body.storageBadge, EPHEMERAL_STORAGE_BADGE);
      assert.equal(body.extractorMode, 'NONE');
      assert.equal(body.extractionStatus, 'NOT_CONFIGURED');
      assert.equal(body.transcriptionStatus, 'NOT_CONFIGURED');
      assert.equal(body.errorCode, 'TRANSCRIPTION_ENGINE_NOT_CONFIGURED');
      assert.deepEqual(body.segments, []);
      assert.equal(body.jobStatus, 'unavailable');
      assert.ok(typeof body.finishedAt === 'string' && body.finishedAt.length > 0);
      assert.equal(body.audioMetadata.format, s.format);
      assert.equal(body.audioMetadata.mimeType, s.mimeType);
      assert.ok(Math.abs(body.audioMetadata.durationSeconds - s.durationSeconds) < 0.05);
      assert.equal(body.audioMetadata.sampleRateHz, s.sampleRateHz);
      assert.equal(body.audioMetadata.channels, s.channels);
      assert.equal(body.audioMetadata.codec, s.codec);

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

test('Express audio slice: rejects spoofed MIME (415), oversized (413), duration ceiling (422), malformed header (422) before storing bytes', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-aud-rej-'));
  const store = new SecurityStore();
  store.seedUser('analyst.audrej', 'StrongPass#1234', 'analyst');
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const { baseUrl, close, mediaService } = await startTestServer(store, repo, tmpDir, {
    maxInputBytes: 4096,
    maxDurationSeconds: 1.0,
    enableFfprobe: false,
  });
  try {
    const cookie = cookieHeaderFor(store, 'analyst.audrej', 'StrongPass#1234');
    const headers = { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: cookie };

    const rSpoof = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        filename: 'fake.wav',
        contentBase64: Buffer.from('<html>not-audio</html>').toString('base64'),
      }),
    });
    assert.equal(rSpoof.status, 415);

    const bigWav = makeWavBytes({ sampleRate: 8000, channels: 1, bitsPerSample: 8, durationSeconds: 0.6 });
    assert.ok(bigWav.length > 4096);
    const rBig = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ filename: 'big.wav', contentBase64: bigWav.toString('base64') }),
    });
    assert.equal(rBig.status, 413);
    assert.equal((await rBig.json()).code, 'AUDIO_TOO_LARGE');

    const longFlac = makeFlacBytes({ sampleRate: 44100, channels: 2, totalSamples: 88200 });
    const rLong = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ filename: 'long.flac', contentBase64: longFlac.toString('base64') }),
    });
    assert.equal(rLong.status, 422);
    assert.equal((await rLong.json()).code, 'AUDIO_TOO_LONG');

    const badWav = Buffer.from('RIFF\x24\x00\x00\x00WAVEfmt ', 'latin1');
    const rBad = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ filename: 'bad.wav', contentBase64: badWav.toString('base64') }),
    });
    assert.equal(rBad.status, 422);
    assert.equal((await rBad.json()).code, 'MALFORMED_AUDIO');

    assert.equal(mediaService.blobStore.countStoredFiles(), 0);
  } finally {
    await close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Express audio slice: 503 AUDIT_LOG_FAILED aborts before storing, SYNTHETIC excluded, promotion blocked 409', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-aud-sec-'));
  const store = new SecurityStore();
  store.seedUser('analyst.audsec', 'StrongPass#1234', 'analyst');
  store.seedUser('admin.audsec', 'StrongPass#5678', 'administrator');
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const { baseUrl, close, mediaService } = await startTestServer(store, repo, tmpDir);
  const origFailClosed = store.recordAuditFailClosed.bind(store);
  try {
    const analystCookie = cookieHeaderFor(store, 'analyst.audsec', 'StrongPass#1234');
    const adminCookie = cookieHeaderFor(store, 'admin.audsec', 'StrongPass#5678');
    const wavB64 = makeWavBytes({ sampleRate: 8000, channels: 1, durationSeconds: 0.1 }).toString('base64');

    store.recordAuditFailClosed = ((entry: Parameters<typeof store.recordAuditFailClosed>[0]) => {
      if (entry.event === 'MEDIA_RECEIVED') {
        throw new AuditLogFailedError('Simulated audit failure');
      }
      return origFailClosed(entry);
    }) as typeof store.recordAuditFailClosed;

    const rFail = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: analystCookie },
      body: JSON.stringify({ filename: 'audit-fail.wav', contentBase64: wavB64 }),
    });
    assert.equal(rFail.status, 503);
    assert.equal((await rFail.json()).code, 'AUDIT_LOG_FAILED');
    assert.equal(mediaService.blobStore.countStoredFiles(), 0);

    store.recordAuditFailClosed = origFailClosed;
    const rOk = await fetch(`${baseUrl}/api/media/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: analystCookie },
      body: JSON.stringify({
        filename: 'simulado.wav',
        contentBase64: wavB64,
        assetOrigin: 'SYNTHETIC',
        classificationRank: 1,
      }),
    });
    assert.equal(rOk.status, 201);
    const okBody = ((await rOk.json()) as { data: Record<string, any> }).data;
    assert.equal(okBody.isSynthetic, true);
    assert.equal(okBody.eligibleForOperationalSearch, false);
    assert.ok(okBody.badges.includes('FICTÍCIO'));

    mediaService.recordHumanValidation(okBody.assetId, 'admin.audsec', 'Validado.');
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

test('Express audio slice: multi-process SHA-256 dedup and corrupted state.json recovery via .bak', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-aud-mp-'));
  const blobDir = path.join(tmpDir, 'blobs');
  const audioPath = path.join(tmpDir, 'mp.wav');
  const workerPath = path.join(tmpDir, 'worker.mjs');
  const wavBuf = makeWavBytes({ sampleRate: 16000, channels: 1, durationSeconds: 0.2 });
  fs.writeFileSync(audioPath, wavBuf);

  const serverMediaUrl = pathToFileURL(path.resolve(process.cwd(), 'server/mediaPreview.ts')).href;
  const serverCoreUrl = pathToFileURL(path.resolve(process.cwd(), 'server/core.ts')).href;
  fs.writeFileSync(
    workerPath,
    `
      import fs from 'node:fs';
      import { MediaPreviewService } from ${JSON.stringify(serverMediaUrl)};
      import { SecurityStore } from ${JSON.stringify(serverCoreUrl)};
      async function main() {
        const svc = new MediaPreviewService({ blobDir: process.argv[2], audioLimits: { enableFfprobe: false } });
        const pdfBytes = fs.readFileSync(process.argv[3]);
        const out = await svc.ingest({
          filename: 'mp.wav',
          pdfBytes,
          actor: 'worker.aud',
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
        ['tsx', workerPath, blobDir, audioPath],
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

    const svc = new MediaPreviewService({ blobDir, audioLimits: { enableFfprobe: false } });
    svc.recordHumanValidation(String(r1.assetId), 'reviewer.aud', 'OK');
    const statePath = path.join(blobDir, '.locks', 'state.json');
    const bakPath = path.join(blobDir, '.locks', 'state.json.bak');
    assert.equal(fs.existsSync(statePath), true);
    assert.equal(fs.existsSync(bakPath), true);
    fs.writeFileSync(statePath, '{corrupted-audio-json', 'utf8');

    const reloaded = new MediaPreviewService({ blobDir, audioLimits: { enableFfprobe: false } });
    const recovered = reloaded.getAsset(String(r1.assetId));
    assert.ok(recovered);
    assert.equal(recovered.mediaKind, 'audio');
    assert.equal(reloaded.getHumanValidator(String(r1.assetId)), 'reviewer.aud');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('UI contract: WindowManager exposes audio accept types, honest transcription badge, and generic multimedia copy', () => {
  const wm = fs.readFileSync(path.join(process.cwd(), 'src/components/WindowManager.tsx'), 'utf8');
  assert.match(wm, /apiClient\.ingestMediaPdf/);
  assert.match(wm, /data-testid="media-transcription-badge"/);
  assert.match(wm, /TRANSCRIÇÃO: NOT_CONFIGURED/);
  assert.match(wm, /RECEPÇÃO EFÉMERA \(NÃO PERSISTIDA\)/);
  assert.match(wm, /ficheiro multimédia \/ documento/);
  assert.match(wm, /audio\/wav/);
  assert.match(wm, /audio\/mpeg/);
  assert.match(wm, /audio\/ogg/);
  assert.match(wm, /audio\/flac/);
  assert.match(wm, /audio\/mp4/);
});
