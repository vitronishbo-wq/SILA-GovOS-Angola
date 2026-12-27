/**
 * Zero-dependency bounded forensic audio metadata inspector (WAV, MP3, OGG, FLAC, M4A/MP4 audio).
 *
 * Parity mirror of `backend/app/media/infrastructure/adapters/audio_metadata_extractor.py`.
 * Native header parsing first, optional `ffprobe` enrichment (`shell: false`, clean env,
 * explicit timeout). Missing metadata fields strictly remain `null` (never invented).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export type MediaAudioFormat = 'WAV' | 'MP3' | 'OGG' | 'FLAC' | 'M4A';

export interface MediaAudioMetadata {
  format: MediaAudioFormat;
  mimeType: string;
  durationSeconds: number | null;
  sampleRateHz: number | null;
  channels: number | null;
  codec: string | null;
  bitrateKbps: number | null;
}

export interface AudioLimits {
  maxInputBytes: number;
  maxDurationSeconds: number;
  timeoutMs: number;
  enableFfprobe: boolean;
}

export const DEFAULT_AUDIO_LIMITS: AudioLimits = {
  maxInputBytes: 10 * 1024 * 1024, // 10 MiB
  maxDurationSeconds: 3600,
  timeoutMs: 5000,
  enableFfprobe: true,
};

export const AUDIO_MIME_TYPES: Record<MediaAudioFormat, string> = {
  WAV: 'audio/wav',
  MP3: 'audio/mpeg',
  OGG: 'audio/ogg',
  FLAC: 'audio/flac',
  M4A: 'audio/mp4',
};

const MAX_CHUNKS = 2048;
const OGG_MAGIC = Buffer.from('OggS', 'ascii');
const FLAC_MAGIC = Buffer.from('fLaC', 'ascii');
const MP4_AUDIO_ONLY_BRANDS = new Set(['M4A ', 'M4B ', 'M4P ']);
const MP4_GENERIC_BRANDS = new Set(['mp41', 'mp42', 'isom', 'iso2', 'dash']);
export const ALLOWED_FFPROBE_PATHS: ReadonlyArray<string> = [
  '/usr/bin/ffprobe',
  '/usr/local/bin/ffprobe',
  '/opt/homebrew/bin/ffprobe',
];

export function resolveFfprobeBinary(): string | null {
  for (const candidate of ALLOWED_FFPROBE_PATHS) {
    try {
      if (fs.statSync(candidate).isFile()) {
        fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      }
    } catch {
      // candidate unavailable
    }
  }
  return null;
}

const MPEG_BITRATES: Record<string, ReadonlyArray<number | null>> = {
  '1:1': [null, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448, null],
  '1:2': [null, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, null],
  '1:3': [null, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, null],
  '2:1': [null, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256, null],
  '2:2': [null, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, null],
  '2:3': [null, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, null],
};

const MPEG_SAMPLE_RATES: Record<number, ReadonlyArray<number | null>> = {
  3: [44100, 48000, 32000, null],
  2: [22050, 24000, 16000, null],
  0: [11025, 12000, 8000, null],
};

const WAV_FORMAT_CODECS: Record<number, string> = {
  0x0001: 'pcm',
  0x0003: 'pcm_float',
  0x0006: 'alaw',
  0x0007: 'mulaw',
  0x0055: 'mp3',
  0xfffe: 'pcm_extensible',
};

export class AudioValidationError extends Error {
  public readonly code: string;
  public readonly status: number;

  constructor(code: string, message: string, status: number) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

function roundOpt(value: number | null, digits = 3): number | null {
  if (value === null || !Number.isFinite(value) || value < 0) return null;
  const scale = 10 ** digits;
  return Math.round(value * scale) / scale;
}

function checkDeadline(deadlineMs: number): void {
  if (Date.now() > deadlineMs) {
    throw new AudioValidationError(
      'AUDIO_INSPECTION_TIMEOUT',
      'Tempo limite excedido durante a inspecção do cabeçalho de áudio.',
      422,
    );
  }
}

function isMp3Magic(data: Buffer): boolean {
  if (data.length >= 10 && data.subarray(0, 3).toString('ascii') === 'ID3') {
    if (data[6] < 0x80 && data[7] < 0x80 && data[8] < 0x80 && data[9] < 0x80) {
      return true;
    }
  }
  if (data.length >= 4 && data[0] === 0xff && (data[1] & 0xe0) === 0xe0) {
    const versionBits = (data[1] >> 3) & 0x03;
    const layerBits = (data[1] >> 1) & 0x03;
    const bitrateIdx = (data[2] >> 4) & 0x0f;
    const sampleIdx = (data[2] >> 2) & 0x03;
    if (versionBits !== 1 && layerBits !== 0 && bitrateIdx !== 0 && bitrateIdx !== 15 && sampleIdx !== 3) {
      return true;
    }
  }
  return false;
}

function hasMp4Handler(data: Buffer, target: 'vide' | 'soun'): boolean {
  const needle = Buffer.concat([Buffer.from('hdlr', 'ascii'), Buffer.from([0, 0, 0, 0])]);
  const limit = Math.min(data.length, 512 * 1024);
  let idx = data.indexOf(needle);
  let checks = 0;
  while (idx >= 0 && idx < limit && checks < 32) {
    checks += 1;
    if (idx + 16 <= data.length && data.subarray(idx + 12, idx + 16).toString('ascii') === target) {
      return true;
    }
    idx = data.indexOf(needle, idx + 4);
  }
  return false;
}

function isM4aMagic(data: Buffer): boolean {
  if (data.length < 12 || data.subarray(4, 8).toString('ascii') !== 'ftyp') return false;
  const major = data.subarray(8, 12).toString('ascii');
  if (MP4_AUDIO_ONLY_BRANDS.has(major)) return true;
  const boxSize = data.readUInt32BE(0);
  const limit = Math.min(data.length, 128);
  if (boxSize >= 16 && boxSize <= limit) {
    for (let off = 16; off + 4 <= boxSize; off += 4) {
      if (MP4_AUDIO_ONLY_BRANDS.has(data.subarray(off, off + 4).toString('ascii'))) return true;
    }
  }
  if (MP4_GENERIC_BRANDS.has(major)) {
    return hasMp4Handler(data, 'soun') && !hasMp4Handler(data, 'vide');
  }
  return false;
}

export function detectAudioFormatByMagic(data: Buffer): MediaAudioFormat | null {
  if (
    data.length >= 12 &&
    data.subarray(0, 4).toString('ascii') === 'RIFF' &&
    data.subarray(8, 12).toString('ascii') === 'WAVE'
  ) {
    return 'WAV';
  }
  if (data.length >= 4 && data.subarray(0, 4).equals(FLAC_MAGIC)) return 'FLAC';
  if (data.length >= 4 && data.subarray(0, 4).equals(OGG_MAGIC)) return 'OGG';
  if (isM4aMagic(data)) return 'M4A';
  if (isMp3Magic(data)) return 'MP3';
  return null;
}

function parseWav(data: Buffer, deadlineMs: number): MediaAudioMetadata {
  if (data.length < 20) {
    throw new AudioValidationError('MALFORMED_AUDIO', 'Cabeçalho WAV truncado.', 422);
  }
  const riffSize = data.readUInt32LE(4);
  if (riffSize < 12 || riffSize > data.length - 8) {
    throw new AudioValidationError('MALFORMED_AUDIO', 'Cabeçalho RIFF/WAVE inválido.', 422);
  }

  let pos = 12;
  let chunks = 0;
  let seenFmt = false;
  let sampleRate: number | null = null;
  let channels: number | null = null;
  let byteRate: number | null = null;
  let bitsPerSample: number | null = null;
  let codec: string | null = null;
  let dataSize: number | null = null;

  while (pos + 8 <= data.length && chunks < MAX_CHUNKS) {
    checkDeadline(deadlineMs);
    chunks += 1;
    const chunkId = data.subarray(pos, pos + 4).toString('ascii');
    const chunkSize = data.readUInt32LE(pos + 4);
    const start = pos + 8;
    const end = start + chunkSize;
    if (end > data.length) {
      throw new AudioValidationError('MALFORMED_AUDIO', 'Chunk WAV truncado.', 422);
    }
    if (chunkId === 'fmt ') {
      if (chunkSize < 16) {
        throw new AudioValidationError('MALFORMED_AUDIO', 'Chunk fmt WAV truncado.', 422);
      }
      const audioFmt = data.readUInt16LE(start);
      const numCh = data.readUInt16LE(start + 2);
      const sr = data.readUInt32LE(start + 4);
      const br = data.readUInt32LE(start + 8);
      const bps = data.readUInt16LE(start + 14);
      if (numCh <= 0 || sr <= 0) {
        throw new AudioValidationError('MALFORMED_AUDIO', 'Parâmetros PCM WAV inválidos.', 422);
      }
      seenFmt = true;
      channels = numCh;
      sampleRate = sr;
      byteRate = br > 0 ? br : null;
      bitsPerSample = bps > 0 ? bps : null;
      const baseCodec = WAV_FORMAT_CODECS[audioFmt] ?? null;
      if (baseCodec === 'pcm' && bitsPerSample) codec = `pcm_s${bitsPerSample}le`;
      else if (baseCodec === 'pcm_float' && bitsPerSample) codec = `pcm_f${bitsPerSample}le`;
      else codec = baseCodec;
    } else if (chunkId === 'data') {
      dataSize = chunkSize;
    }
    pos = end + (chunkSize & 1);
  }

  if (!seenFmt) {
    throw new AudioValidationError('MALFORMED_AUDIO', 'Chunk fmt obrigatório ausente no WAV.', 422);
  }

  let durationSeconds: number | null = null;
  if (dataSize !== null && byteRate && byteRate > 0) {
    durationSeconds = roundOpt(dataSize / byteRate, 3);
  } else if (dataSize !== null && sampleRate && channels && bitsPerSample) {
    const denom = sampleRate * channels * (bitsPerSample / 8);
    if (denom > 0) durationSeconds = roundOpt(dataSize / denom, 3);
  }
  const bitrateKbps = byteRate ? roundOpt((byteRate * 8) / 1000, 1) : null;

  return {
    format: 'WAV',
    mimeType: AUDIO_MIME_TYPES.WAV,
    durationSeconds,
    sampleRateHz: sampleRate,
    channels,
    codec,
    bitrateKbps,
  };
}

function parseFlac(data: Buffer, deadlineMs: number): MediaAudioMetadata {
  checkDeadline(deadlineMs);
  if (data.length < 42) {
    throw new AudioValidationError('MALFORMED_AUDIO', 'Cabeçalho FLAC truncado.', 422);
  }
  const blockType = data[4] & 0x7f;
  const blockLen = (data[5] << 16) | (data[6] << 8) | data[7];
  if (blockType !== 0 || blockLen !== 34 || 8 + blockLen > data.length) {
    throw new AudioValidationError('MALFORMED_AUDIO', 'Bloco STREAMINFO FLAC ausente ou inválido.', 422);
  }

  // BigInt avoids 32-bit bitwise truncation on the 64-bit packed STREAMINFO field.
  const packed = data.readBigUInt64BE(18);
  const sampleRate = Number((packed >> 44n) & 0xfffffn);
  const channels = Number((packed >> 41n) & 0x07n) + 1;
  const totalSamples = Number(packed & 0xfffffffffn);
  if (sampleRate <= 0 || channels <= 0) {
    throw new AudioValidationError('MALFORMED_AUDIO', 'Parâmetros STREAMINFO FLAC inválidos.', 422);
  }
  const durationSeconds = totalSamples > 0 ? roundOpt(totalSamples / sampleRate, 3) : null;
  const bitrateKbps =
    durationSeconds !== null && durationSeconds > 0
      ? roundOpt((data.length * 8) / (durationSeconds * 1000), 1)
      : null;

  return {
    format: 'FLAC',
    mimeType: AUDIO_MIME_TYPES.FLAC,
    durationSeconds,
    sampleRateHz: sampleRate,
    channels,
    codec: 'flac',
    bitrateKbps,
  };
}

function parseOgg(data: Buffer, deadlineMs: number): MediaAudioMetadata {
  if (data.length < 28) {
    throw new AudioValidationError('MALFORMED_AUDIO', 'Cabeçalho OGG truncado.', 422);
  }
  const pageSegs = data[26];
  const headerEnd = 27 + pageSegs;
  if (headerEnd > data.length) {
    throw new AudioValidationError('MALFORMED_AUDIO', 'Tabela de segmentos OGG truncada.', 422);
  }
  let bodySize = 0;
  for (let i = 27; i < headerEnd; i += 1) bodySize += data[i];
  const bodyEnd = headerEnd + bodySize;
  if (bodyEnd > data.length) {
    throw new AudioValidationError('MALFORMED_AUDIO', 'Corpo da página inicial OGG truncado.', 422);
  }
  const body = data.subarray(headerEnd, bodyEnd);

  let sampleRate: number | null = null;
  let channels: number | null = null;
  let codec: string | null = null;
  let bitrateKbps: number | null = null;
  let preskip = 0;

  if (body.length >= 28 && body.subarray(0, 7).toString('latin1') === '\x01vorbis') {
    codec = 'vorbis';
    channels = body[11] > 0 ? body[11] : null;
    const sr = body.readUInt32LE(12);
    sampleRate = sr > 0 ? sr : null;
    const brNom = body.readInt32LE(20);
    bitrateKbps = brNom > 0 ? roundOpt(brNom / 1000, 1) : null;
  } else if (body.length >= 19 && body.subarray(0, 8).toString('ascii') === 'OpusHead') {
    codec = 'opus';
    channels = body[9] > 0 ? body[9] : null;
    preskip = body.readUInt16LE(10);
    sampleRate = 48000;
  } else if (body.length >= 51 && body.subarray(0, 5).toString('latin1') === '\x7fFLAC') {
    codec = 'flac';
    const packed = body.readBigUInt64BE(27);
    const sr = Number((packed >> 44n) & 0xfffffn);
    const ch = Number((packed >> 41n) & 0x07n) + 1;
    sampleRate = sr > 0 ? sr : null;
    channels = ch > 0 ? ch : null;
  }

  let durationSeconds: number | null = null;
  const scanStart = Math.max(0, data.length - 65536);
  let lastIdx = data.lastIndexOf(OGG_MAGIC);
  let checks = 0;
  while (lastIdx >= scanStart && checks < 64) {
    checkDeadline(deadlineMs);
    checks += 1;
    if (lastIdx + 27 <= data.length && data[lastIdx + 4] === 0) {
      const granule = data.readBigInt64LE(lastIdx + 6);
      if (granule > 0n && sampleRate && sampleRate > 0) {
        const gNum = Number(granule);
        const eff = codec === 'opus' ? Math.max(0, gNum - preskip) : gNum;
        durationSeconds = roundOpt(eff / sampleRate, 3);
        break;
      }
    }
    if (lastIdx === 0) break;
    lastIdx = data.lastIndexOf(OGG_MAGIC, lastIdx - 1);
  }

  if (bitrateKbps === null && durationSeconds !== null && durationSeconds > 0) {
    bitrateKbps = roundOpt((data.length * 8) / (durationSeconds * 1000), 1);
  }

  return {
    format: 'OGG',
    mimeType: AUDIO_MIME_TYPES.OGG,
    durationSeconds,
    sampleRateHz: sampleRate,
    channels,
    codec,
    bitrateKbps,
  };
}

function skipId3v2(data: Buffer): number {
  if (data.length < 10 || data.subarray(0, 3).toString('ascii') !== 'ID3') return 0;
  if (data[6] >= 0x80 || data[7] >= 0x80 || data[8] >= 0x80 || data[9] >= 0x80) {
    throw new AudioValidationError('MALFORMED_AUDIO', 'Cabeçalho ID3v2 malformado.', 422);
  }
  const tagSize =
    ((data[6] & 0x7f) << 21) |
    ((data[7] & 0x7f) << 14) |
    ((data[8] & 0x7f) << 7) |
    (data[9] & 0x7f);
  const hasFooter = (data[5] & 0x10) !== 0;
  const total = 10 + tagSize + (hasFooter ? 10 : 0);
  if (total > data.length) {
    throw new AudioValidationError('MALFORMED_AUDIO', 'Tag ID3v2 truncada.', 422);
  }
  return total;
}

function parseMp3(data: Buffer, deadlineMs: number): MediaAudioMetadata {
  const offset = skipId3v2(data);
  const audioBytesLen = Math.max(0, data.length - offset);
  const searchEnd = Math.min(data.length - 4, offset + 65536);

  let foundPos = -1;
  let versionBits = 0;
  let bitrateKbps = 0;
  let sampleRate = 0;
  let channels = 0;
  let layer = 0;

  for (let pos = offset; pos <= searchEnd; pos += 1) {
    if ((pos & 1023) === 0) checkDeadline(deadlineMs);
    if (data[pos] === 0xff && (data[pos + 1] & 0xe0) === 0xe0) {
      const vb = (data[pos + 1] >> 3) & 0x03;
      const lb = (data[pos + 1] >> 1) & 0x03;
      const bi = (data[pos + 2] >> 4) & 0x0f;
      const si = (data[pos + 2] >> 2) & 0x03;
      if (vb !== 1 && lb !== 0 && bi !== 0 && bi !== 15 && si !== 3) {
        const vf = vb === 3 ? 1 : 2;
        const ly = 4 - lb;
        const br = MPEG_BITRATES[`${vf}:${ly}`][bi];
        const sr = MPEG_SAMPLE_RATES[vb][si];
        if (br && sr) {
          foundPos = pos;
          versionBits = vb;
          bitrateKbps = br;
          sampleRate = sr;
          channels = ((data[pos + 3] >> 6) & 0x03) === 3 ? 1 : 2;
          layer = ly;
          break;
        }
      }
    }
  }

  if (foundPos < 0) {
    throw new AudioValidationError('MALFORMED_AUDIO', 'Frame de áudio MPEG/MP3 válido não encontrado.', 422);
  }

  const codec = layer === 1 ? 'mp1' : layer === 2 ? 'mp2' : 'mp3';
  let durationSeconds: number | null = null;

  if (layer === 3) {
    const sideInfo = versionBits === 3 ? (channels === 1 ? 17 : 32) : (channels === 1 ? 9 : 17);
    const samplesPerFrame = versionBits === 3 ? 1152 : 576;
    const xingOff = foundPos + 4 + sideInfo;
    if (xingOff + 12 <= data.length) {
      const tag = data.subarray(xingOff, xingOff + 4).toString('ascii');
      if (tag === 'Xing' || tag === 'Info') {
        const flags = data.readUInt32BE(xingOff + 4);
        if ((flags & 0x01) !== 0) {
          const totalFrames = data.readUInt32BE(xingOff + 8);
          if (totalFrames > 0) {
            durationSeconds = roundOpt((totalFrames * samplesPerFrame) / sampleRate, 3);
          }
        }
      }
    }
  }

  if (durationSeconds === null && bitrateKbps > 0 && audioBytesLen > 0) {
    durationSeconds = roundOpt((audioBytesLen * 8) / (bitrateKbps * 1000), 3);
  }

  return {
    format: 'MP3',
    mimeType: AUDIO_MIME_TYPES.MP3,
    durationSeconds,
    sampleRateHz: sampleRate,
    channels,
    codec,
    bitrateKbps,
  };
}

function scanMp4Boxes(
  data: Buffer,
  start: number,
  end: number,
  deadlineMs: number,
  depth = 0,
): Partial<MediaAudioMetadata> {
  const out: Partial<MediaAudioMetadata> = {};
  if (depth > 6) return out;
  let pos = start;
  let boxes = 0;
  while (pos + 8 <= end && boxes < MAX_CHUNKS) {
    checkDeadline(deadlineMs);
    boxes += 1;
    let boxSize = data.readUInt32BE(pos);
    const boxType = data.subarray(pos + 4, pos + 8).toString('ascii');
    let headerSize = 8;
    if (boxSize === 1) {
      if (pos + 16 > end) {
        throw new AudioValidationError('MALFORMED_AUDIO', 'Box MP4/M4A 64-bit truncado.', 422);
      }
      boxSize = Number(data.readBigUInt64BE(pos + 8));
      headerSize = 16;
    } else if (boxSize === 0) {
      boxSize = end - pos;
    }
    if (boxSize < headerSize || pos + boxSize > end) {
      throw new AudioValidationError('MALFORMED_AUDIO', 'Box MP4/M4A com tamanho inválido.', 422);
    }
    const payloadStart = pos + headerSize;
    const payloadEnd = pos + boxSize;
    const payloadLen = payloadEnd - payloadStart;

    if (['moov', 'trak', 'mdia', 'minf', 'stbl'].includes(boxType)) {
      const nested = scanMp4Boxes(data, payloadStart, payloadEnd, deadlineMs, depth + 1);
      if (out.durationSeconds === undefined && nested.durationSeconds !== undefined) out.durationSeconds = nested.durationSeconds;
      if (out.sampleRateHz === undefined && nested.sampleRateHz !== undefined) out.sampleRateHz = nested.sampleRateHz;
      if (out.channels === undefined && nested.channels !== undefined) out.channels = nested.channels;
      if (out.codec === undefined && nested.codec !== undefined) out.codec = nested.codec;
    } else if (boxType === 'mvhd' && payloadLen >= 20) {
      const version = data[payloadStart];
      if (version === 0) {
        const timescale = data.readUInt32BE(payloadStart + 12);
        const dur = data.readUInt32BE(payloadStart + 16);
        if (timescale > 0) out.durationSeconds = roundOpt(dur / timescale, 3);
      } else if (version === 1 && payloadLen >= 32) {
        const timescale = data.readUInt32BE(payloadStart + 20);
        const dur = Number(data.readBigUInt64BE(payloadStart + 24));
        if (timescale > 0) out.durationSeconds = roundOpt(dur / timescale, 3);
      }
    } else if (boxType === 'mdhd' && payloadLen >= 20) {
      const version = data[payloadStart];
      if (version === 0) {
        const timescale = data.readUInt32BE(payloadStart + 12);
        const dur = data.readUInt32BE(payloadStart + 16);
        if (timescale > 0) {
          if (out.sampleRateHz === undefined) out.sampleRateHz = timescale;
          if (out.durationSeconds === undefined) out.durationSeconds = roundOpt(dur / timescale, 3);
        }
      }
    } else if (boxType === 'stsd' && payloadLen >= 16) {
      const entryType = data.subarray(payloadStart + 12, payloadStart + 16).toString('ascii');
      if (['mp4a', 'alac', 'Opus', 'fLaC'].includes(entryType)) {
        out.codec = entryType.toLowerCase();
        if (payloadLen >= 44) {
          const ch = data.readUInt16BE(payloadStart + 32);
          const srFixed = data.readUInt32BE(payloadStart + 40) >>> 16;
          if (ch > 0) out.channels = ch;
          if (srFixed > 0) out.sampleRateHz = srFixed;
        }
      }
    }
    pos = payloadEnd;
  }
  return out;
}

function parseM4a(data: Buffer, deadlineMs: number): MediaAudioMetadata {
  if (data.length < 12) {
    throw new AudioValidationError('MALFORMED_AUDIO', 'Cabeçalho M4A/MP4 truncado.', 422);
  }
  const parsed = scanMp4Boxes(data, 0, data.length, deadlineMs);
  const durationSeconds = parsed.durationSeconds ?? null;
  const bitrateKbps =
    durationSeconds !== null && durationSeconds > 0
      ? roundOpt((data.length * 8) / (durationSeconds * 1000), 1)
      : null;
  return {
    format: 'M4A',
    mimeType: AUDIO_MIME_TYPES.M4A,
    durationSeconds,
    sampleRateHz: parsed.sampleRateHz ?? null,
    channels: parsed.channels ?? null,
    codec: parsed.codec ?? null,
    bitrateKbps,
  };
}

function validateAudioDuration(durationSeconds: number | null, maxDurationSeconds: number): void {
  if (durationSeconds === null) return;
  if (!Number.isFinite(durationSeconds) || durationSeconds < 0) {
    throw new AudioValidationError('MALFORMED_AUDIO', 'Duração de áudio inválida.', 422);
  }
  if (durationSeconds > maxDurationSeconds) {
    throw new AudioValidationError(
      'AUDIO_TOO_LONG',
      `Duração do áudio (${durationSeconds.toFixed(2)}s) excede o limite máximo de ${Math.round(maxDurationSeconds)}s.`,
      422,
    );
  }
}

async function probeWithFfprobe(
  data: Buffer,
  timeoutMs: number,
): Promise<Partial<MediaAudioMetadata> | null> {
  const ffprobeBin = resolveFfprobeBinary();
  if (!ffprobeBin) return null;
  const tmpFile = path.join(os.tmpdir(), `sinse-audio-probe-${process.pid}-${crypto.randomUUID()}`);
  try {
    fs.writeFileSync(tmpFile, data, { mode: 0o600 });
    // Direct execFile without shell: runtime caps enforced via timeout + maxBuffer (no POSIX RLIMIT_* in Node execFile).
    const { stdout } = await execFileAsync(
      ffprobeBin,
      [
        '-v', 'error',
        '-select_streams', 'a:0',
        '-show_entries', 'stream=codec_name,sample_rate,channels,bit_rate,duration:format=duration,bit_rate',
        '-of', 'json',
        tmpFile,
      ],
      {
        timeout: timeoutMs,
        maxBuffer: 256 * 1024,
        windowsHide: true,
        env: {},
      },
    );
    if (!stdout.trim()) return null;
    const parsed = JSON.parse(stdout) as {
      streams?: Array<Record<string, unknown>>;
      format?: Record<string, unknown>;
    };
    const stream = parsed.streams?.[0];
    if (!stream) return null;
    const fmt = parsed.format ?? {};
    const durRaw = stream.duration ?? fmt.duration;
    const brRaw = stream.bit_rate ?? fmt.bit_rate;
    const srRaw = stream.sample_rate;
    const chRaw = stream.channels;
    const codecRaw = stream.codec_name;
    return {
      durationSeconds: durRaw !== undefined && durRaw !== null ? roundOpt(Number(durRaw), 3) : null,
      sampleRateHz: srRaw !== undefined && srRaw !== null && Number(srRaw) > 0 ? Number(srRaw) : null,
      channels: chRaw !== undefined && chRaw !== null && Number(chRaw) > 0 ? Number(chRaw) : null,
      codec: typeof codecRaw === 'string' && codecRaw.trim() ? codecRaw.trim().slice(0, 64) : null,
      bitrateKbps: brRaw !== undefined && brRaw !== null && Number(brRaw) > 0 ? roundOpt(Number(brRaw) / 1000, 1) : null,
    };
  } catch {
    return null;
  } finally {
    try {
      if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    } catch {
      // ignore temp cleanup error
    }
  }
}

export async function inspectAudioBytes(
  data: Buffer,
  options?: Partial<AudioLimits>,
): Promise<MediaAudioMetadata> {
  const limits: AudioLimits = { ...DEFAULT_AUDIO_LIMITS, ...options };
  if (data.length === 0) {
    throw new AudioValidationError('EMPTY_AUDIO', 'Ficheiro de áudio vazio.', 400);
  }
  if (data.length > limits.maxInputBytes) {
    throw new AudioValidationError(
      'AUDIO_TOO_LARGE',
      `Ficheiro de áudio excede o limite máximo permitido (${limits.maxInputBytes} bytes).`,
      413,
    );
  }
  const fmt = detectAudioFormatByMagic(data);
  if (!fmt) {
    throw new AudioValidationError(
      'INVALID_AUDIO_MAGIC',
      'Assinatura binária inválida: esperado WAV, MP3, OGG, FLAC ou M4A/MP4 áudio.',
      415,
    );
  }
  const deadlineMs = Date.now() + Math.max(50, limits.timeoutMs);
  let meta: MediaAudioMetadata;
  if (fmt === 'WAV') meta = parseWav(data, deadlineMs);
  else if (fmt === 'FLAC') meta = parseFlac(data, deadlineMs);
  else if (fmt === 'OGG') meta = parseOgg(data, deadlineMs);
  else if (fmt === 'MP3') meta = parseMp3(data, deadlineMs);
  else meta = parseM4a(data, deadlineMs);

  if (
    limits.enableFfprobe &&
    (meta.durationSeconds === null ||
      meta.sampleRateHz === null ||
      meta.channels === null ||
      meta.codec === null ||
      meta.bitrateKbps === null)
  ) {
    const probed = await probeWithFfprobe(data, limits.timeoutMs);
    if (probed) {
      meta = {
        ...meta,
        durationSeconds: meta.durationSeconds ?? probed.durationSeconds ?? null,
        sampleRateHz: meta.sampleRateHz ?? probed.sampleRateHz ?? null,
        channels: meta.channels ?? probed.channels ?? null,
        codec: meta.codec ?? probed.codec ?? null,
        bitrateKbps: meta.bitrateKbps ?? probed.bitrateKbps ?? null,
      };
    }
  }

  validateAudioDuration(meta.durationSeconds, limits.maxDurationSeconds);
  return meta;
}
