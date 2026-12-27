/**
 * Zero-dependency bounded forensic video metadata inspector (MP4, WEBM, MKV, MOV).
 *
 * Parity mirror of `backend/app/media/infrastructure/adapters/video_metadata_extractor.py`.
 * Native ISO BMFF / EBML parsing first, optional allowlisted `ffprobe` enrichment
 * (direct `execFile` without shell, empty env, `windowsHide: true`, explicit timeout &
 * `maxBuffer` runtime caps — no POSIX `RLIMIT_*` in Node `execFile`).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { resolveFfprobeBinary } from './audioInspector.js';

const execFileAsync = promisify(execFile);

export type MediaVideoFormat = 'MP4' | 'WEBM' | 'MKV' | 'MOV';

export interface MediaVideoMetadata {
  format: MediaVideoFormat;
  mimeType: string;
  durationSeconds: number | null;
  width: number | null;
  height: number | null;
  frameRate: number | null;
  videoCodec: string | null;
  audioCodec: string | null;
  streamCount: number | null;
}

export interface VideoLimits {
  maxInputBytes: number;
  maxWidth: number;
  maxHeight: number;
  maxTotalPixels: number;
  maxDurationSeconds: number;
  maxStreams: number;
  timeoutMs: number;
  enableFfprobe: boolean;
}

export const DEFAULT_VIDEO_LIMITS: VideoLimits = {
  maxInputBytes: 10 * 1024 * 1024, // 10 MiB
  maxWidth: 7680,
  maxHeight: 4320,
  maxTotalPixels: 33_177_600,
  maxDurationSeconds: 3600,
  maxStreams: 16,
  timeoutMs: 5000,
  enableFfprobe: true,
};

export const VIDEO_MIME_TYPES: Record<MediaVideoFormat, string> = {
  MP4: 'video/mp4',
  WEBM: 'video/webm',
  MKV: 'video/x-matroska',
  MOV: 'video/quicktime',
};

const MAX_BOXES = 2048;
const MAX_EBML_ELEMENTS = 4096;
const EBML_MAGIC = Buffer.from([0x1a, 0x45, 0xdf, 0xa3]);
const MP4_AUDIO_ONLY_BRANDS = new Set(['M4A ', 'M4B ', 'M4P ']);
const MP4_GENERIC_BRANDS = new Set(['mp41', 'mp42', 'isom', 'iso2', 'dash']);
const MP4_VIDEO_ONLY_BRANDS = new Set(['avc1', 'M4V ', 'iso4', 'iso5', 'iso6', 'MSNV']);
const MOV_BRANDS = new Set(['qt  ']);
const MP4_VIDEO_CODECS = new Set(['avc1', 'avc3', 'hvc1', 'hev1', 'vp09', 'vp08', 'av01', 'mp4v']);
const MP4_AUDIO_CODECS = new Set(['mp4a', 'alac', 'Opus', 'ac-3', 'ec-3', 'fLaC']);

const MATROSKA_CODEC_MAP: Record<string, string> = {
  V_VP8: 'vp8',
  V_VP9: 'vp9',
  V_AV1: 'av1',
  'V_MPEG4/ISO/AVC': 'h264',
  'V_MPEGH/ISO/HEVC': 'hevc',
  'V_MPEG4/ISO/ASP': 'mpeg4',
  A_OPUS: 'opus',
  A_VORBIS: 'vorbis',
  A_AAC: 'aac',
  A_FLAC: 'flac',
  'A_MPEG/L3': 'mp3',
  A_AC3: 'ac3',
  A_EAC3: 'eac3',
};

export class VideoValidationError extends Error {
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
    throw new VideoValidationError(
      'VIDEO_INSPECTION_TIMEOUT',
      'Tempo limite excedido durante a inspecção do contentor de vídeo.',
      422,
    );
  }
}

function parseFpsRatio(raw: unknown): number | null {
  if (typeof raw !== 'string' || !raw.includes('/')) return null;
  const [nStr, dStr] = raw.split('/', 2);
  const num = Number(nStr);
  const den = Number(dStr);
  if (!Number.isFinite(num) || !Number.isFinite(den) || den <= 0 || num <= 0) return null;
  const fps = num / den;
  if (!Number.isFinite(fps) || fps > 1000) return null;
  return Math.round(fps * 1000) / 1000;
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

function readFtypBrands(data: Buffer): { major: string; compat: Set<string> } | null {
  if (data.length < 12 || data.subarray(4, 8).toString('ascii') !== 'ftyp') return null;
  const major = data.subarray(8, 12).toString('ascii');
  const compat = new Set<string>();
  const boxSize = data.readUInt32BE(0);
  const limit = Math.min(data.length, 128);
  if (boxSize >= 16 && boxSize <= limit) {
    for (let off = 16; off + 4 <= boxSize; off += 4) {
      compat.add(data.subarray(off, off + 4).toString('ascii'));
    }
  }
  return { major, compat };
}

function hasAnyBrand(set: Set<string>, brands: Set<string>): boolean {
  for (const b of brands) {
    if (set.has(b)) return true;
  }
  return false;
}

export function detectVideoFormatByMagic(data: Buffer): MediaVideoFormat | null {
  if (data.length >= 12 && data.subarray(0, 4).equals(EBML_MAGIC)) {
    const header = data.subarray(0, Math.min(data.length, 128)).toString('latin1').toLowerCase();
    if (header.includes('webm')) return 'WEBM';
    if (header.includes('matroska')) return 'MKV';
    return null;
  }
  const ftyp = readFtypBrands(data);
  if (!ftyp) return null;
  if (MP4_AUDIO_ONLY_BRANDS.has(ftyp.major) || hasAnyBrand(ftyp.compat, MP4_AUDIO_ONLY_BRANDS)) {
    return null;
  }
  if (MOV_BRANDS.has(ftyp.major) || hasAnyBrand(ftyp.compat, MOV_BRANDS)) return 'MOV';
  if (MP4_VIDEO_ONLY_BRANDS.has(ftyp.major) || hasAnyBrand(ftyp.compat, MP4_VIDEO_ONLY_BRANDS)) return 'MP4';
  if (MP4_GENERIC_BRANDS.has(ftyp.major) || hasAnyBrand(ftyp.compat, MP4_GENERIC_BRANDS)) {
    if (hasMp4Handler(data, 'vide') || !hasMp4Handler(data, 'soun')) return 'MP4';
  }
  return null;
}

interface MutableVideoState {
  durationSeconds: number | null;
  width: number | null;
  height: number | null;
  frameRate: number | null;
  videoCodec: string | null;
  audioCodec: string | null;
  streamCount: number;
  elements: number;
  timecodeScale: number;
  rawDuration: number | null;
}

interface MutableTrack {
  handler?: string;
  trackType?: number | null;
  timescale?: number;
  width?: number;
  height?: number;
  frameRate?: number | null;
  codec?: string | null;
  videoCodec?: string;
  audioCodec?: string;
}

function parseMp4Boxes(
  data: Buffer,
  start: number,
  end: number,
  deadlineMs: number,
  maxStreams: number,
  state: MutableVideoState,
  depth = 0,
  track?: MutableTrack,
): void {
  if (depth > 6) return;
  let pos = start;
  let boxes = 0;
  while (pos + 8 <= end && boxes < MAX_BOXES) {
    checkDeadline(deadlineMs);
    boxes += 1;
    const maxSafeBig = BigInt(Number.MAX_SAFE_INTEGER);
    let boxSizeBig = BigInt(data.readUInt32BE(pos));
    const boxType = data.subarray(pos + 4, pos + 8).toString('ascii');
    let headerSize = 8;
    if (boxSizeBig === 1n) {
      if (pos + 16 > end) {
        throw new VideoValidationError('MALFORMED_VIDEO', 'Box MP4/MOV 64-bit truncado.', 422);
      }
      boxSizeBig = data.readBigUInt64BE(pos + 8);
      headerSize = 16;
    } else if (boxSizeBig === 0n) {
      boxSizeBig = BigInt(end - pos);
    }
    if (
      boxSizeBig > maxSafeBig ||
      boxSizeBig < BigInt(headerSize) ||
      BigInt(pos) + boxSizeBig > BigInt(end)
    ) {
      throw new VideoValidationError('MALFORMED_VIDEO', 'Box MP4/MOV com tamanho inválido.', 422);
    }
    const boxSize = Number(boxSizeBig);
    const payloadStart = pos + headerSize;
    const payloadEnd = pos + boxSize;
    const payloadLen = payloadEnd - payloadStart;

    if (boxType === 'trak') {
      state.streamCount += 1;
      if (state.streamCount > maxStreams) {
        throw new VideoValidationError(
          'VIDEO_TOO_MANY_STREAMS',
          `Contagem de streams excede o limite máximo de ${maxStreams}.`,
          422,
        );
      }
      const newTrack: MutableTrack = {};
      parseMp4Boxes(data, payloadStart, payloadEnd, deadlineMs, maxStreams, state, depth + 1, newTrack);
      if (newTrack.handler === 'vide') {
        if (state.width === null && newTrack.width) state.width = newTrack.width;
        if (state.height === null && newTrack.height) state.height = newTrack.height;
        if (state.videoCodec === null && newTrack.codec) state.videoCodec = newTrack.codec;
        if (state.frameRate === null && newTrack.frameRate) state.frameRate = newTrack.frameRate;
      } else if (newTrack.handler === 'soun') {
        if (state.audioCodec === null && newTrack.codec) state.audioCodec = newTrack.codec;
      } else {
        if (state.width === null && newTrack.width) state.width = newTrack.width;
        if (state.height === null && newTrack.height) state.height = newTrack.height;
        if (state.videoCodec === null && newTrack.videoCodec) state.videoCodec = newTrack.videoCodec;
        if (state.audioCodec === null && newTrack.audioCodec) state.audioCodec = newTrack.audioCodec;
      }
    } else if (boxType === 'moov' || boxType === 'mdia' || boxType === 'minf' || boxType === 'stbl') {
      parseMp4Boxes(data, payloadStart, payloadEnd, deadlineMs, maxStreams, state, depth + 1, track);
    } else if (boxType === 'mvhd' && payloadLen >= 20) {
      const version = data[payloadStart];
      if (version === 0) {
        const timescale = data.readUInt32BE(payloadStart + 12);
        const dur = data.readUInt32BE(payloadStart + 16);
        if (timescale > 0 && dur > 0) state.durationSeconds = roundOpt(dur / timescale, 3);
      } else if (version === 1 && payloadLen >= 32) {
        const timescale = data.readUInt32BE(payloadStart + 20);
        const dur = Number(data.readBigUInt64BE(payloadStart + 24));
        if (timescale > 0 && dur > 0) state.durationSeconds = roundOpt(dur / timescale, 3);
      }
    } else if (boxType === 'tkhd' && track && payloadLen >= 84) {
      const version = data[payloadStart];
      if (version === 0) {
        const w = data.readUInt32BE(payloadStart + 76) >>> 16;
        const h = data.readUInt32BE(payloadStart + 80) >>> 16;
        if (w > 0 && h > 0) {
          track.width = w;
          track.height = h;
        }
      } else if (version === 1 && payloadLen >= 96) {
        const w = data.readUInt32BE(payloadStart + 88) >>> 16;
        const h = data.readUInt32BE(payloadStart + 92) >>> 16;
        if (w > 0 && h > 0) {
          track.width = w;
          track.height = h;
        }
      }
    } else if (boxType === 'hdlr' && track && payloadLen >= 12) {
      const hType = data.subarray(payloadStart + 8, payloadStart + 12).toString('ascii');
      if (hType === 'vide' || hType === 'soun' || hType === 'subt' || hType === 'text') {
        track.handler = hType;
      }
    } else if (boxType === 'mdhd' && track && payloadLen >= 20) {
      const version = data[payloadStart];
      if (version === 0) {
        const timescale = data.readUInt32BE(payloadStart + 12);
        const dur = data.readUInt32BE(payloadStart + 16);
        if (timescale > 0) {
          track.timescale = timescale;
          if (dur > 0 && state.durationSeconds === null) state.durationSeconds = roundOpt(dur / timescale, 3);
        }
      } else if (version === 1 && payloadLen >= 32) {
        const timescale = data.readUInt32BE(payloadStart + 20);
        const dur = Number(data.readBigUInt64BE(payloadStart + 24));
        if (timescale > 0) {
          track.timescale = timescale;
          if (dur > 0 && state.durationSeconds === null) state.durationSeconds = roundOpt(dur / timescale, 3);
        }
      }
    } else if (boxType === 'stts' && track && payloadLen >= 16) {
      const entryCount = data.readUInt32BE(payloadStart + 4);
      if (entryCount >= 1 && track.timescale && track.timescale > 0) {
        const sampleCount = data.readUInt32BE(payloadStart + 8);
        const sampleDelta = data.readUInt32BE(payloadStart + 12);
        if (sampleCount > 0 && sampleDelta > 0) {
          const fps = roundOpt(track.timescale / sampleDelta, 3);
          if (fps !== null && fps >= 0.1 && fps <= 1000) track.frameRate = fps;
        }
      }
    } else if (boxType === 'stsd' && track && payloadLen >= 16) {
      const entryType = data.subarray(payloadStart + 12, payloadStart + 16).toString('ascii');
      if (MP4_VIDEO_CODECS.has(entryType)) {
        const codecName = entryType.toLowerCase();
        track.codec = codecName;
        track.videoCodec = codecName;
        if (payloadLen >= 44) {
          const w = data.readUInt16BE(payloadStart + 40);
          const h = data.readUInt16BE(payloadStart + 42);
          if (w > 0 && h > 0 && !track.width) {
            track.width = w;
            track.height = h;
          }
        }
      } else if (MP4_AUDIO_CODECS.has(entryType)) {
        const codecName = entryType.toLowerCase();
        track.codec = codecName;
        track.audioCodec = codecName;
      }
    }
    pos = payloadEnd;
  }
}

function readEbmlId(data: Buffer, pos: number, end: number): { id: number; nextPos: number } {
  if (pos >= end) throw new VideoValidationError('MALFORMED_VIDEO', 'Elemento EBML truncado.', 422);
  const first = data[pos];
  if (first === 0) throw new VideoValidationError('MALFORMED_VIDEO', 'ID EBML inválido.', 422);
  let mask = 0x80;
  let length = 1;
  while (length <= 4 && (first & mask) === 0) {
    mask >>= 1;
    length += 1;
  }
  if (length > 4 || pos + length > end) {
    throw new VideoValidationError('MALFORMED_VIDEO', 'ID EBML truncado ou fora dos limites.', 422);
  }
  let id = 0;
  for (let i = 0; i < length; i += 1) id = id * 256 + data[pos + i];
  return { id, nextPos: pos + length };
}

function readEbmlSize(data: Buffer, pos: number, end: number): { size: number | null; dataStart: number } {
  if (pos >= end) throw new VideoValidationError('MALFORMED_VIDEO', 'Tamanho EBML truncado.', 422);
  const first = data[pos];
  if (first === 0) throw new VideoValidationError('MALFORMED_VIDEO', 'Tamanho EBML inválido.', 422);
  let mask = 0x80;
  let length = 1;
  while (length <= 8 && (first & mask) === 0) {
    mask >>= 1;
    length += 1;
  }
  if (length > 8 || pos + length > end) {
    throw new VideoValidationError('MALFORMED_VIDEO', 'Tamanho EBML truncado ou fora dos limites.', 422);
  }
  let val = BigInt(first & (mask - 1));
  for (let i = 1; i < length; i += 1) val = (val << 8n) | BigInt(data[pos + i]);
  const sentinel = (1n << BigInt(7 * length)) - 1n;
  if (val === sentinel) return { size: null, dataStart: pos + length };
  const dataStart = pos + length;
  if (val > BigInt(Number.MAX_SAFE_INTEGER) || BigInt(dataStart) + val > BigInt(end)) {
    throw new VideoValidationError('MALFORMED_VIDEO', 'Tamanho EBML inválido ou fora dos limites.', 422);
  }
  return { size: Number(val), dataStart };
}

function readEbmlUint(payload: Buffer): number | null {
  if (payload.length === 0 || payload.length > 8) return null;
  let val = 0n;
  for (let i = 0; i < payload.length; i += 1) val = (val << 8n) | BigInt(payload[i]);
  return Number(val);
}

function readEbmlFloat(payload: Buffer): number | null {
  if (payload.length === 4) return payload.readFloatBE(0);
  if (payload.length === 8) return payload.readDoubleBE(0);
  return null;
}

function normalizeEbmlCodec(payload: Buffer): string | null {
  const zeroIdx = payload.indexOf(0);
  const raw = (zeroIdx >= 0 ? payload.subarray(0, zeroIdx) : payload).toString('ascii').trim();
  if (!raw) return null;
  return MATROSKA_CODEC_MAP[raw] ?? raw.slice(0, 64).toLowerCase();
}

function scanEbml(
  data: Buffer,
  start: number,
  end: number,
  deadlineMs: number,
  maxStreams: number,
  state: MutableVideoState,
  depth = 0,
  track?: MutableTrack,
): void {
  if (depth > 6) return;
  let pos = start;
  while (pos < end && state.elements < MAX_EBML_ELEMENTS) {
    checkDeadline(deadlineMs);
    state.elements += 1;
    const { id, nextPos } = readEbmlId(data, pos, end);
    const { size, dataStart } = readEbmlSize(data, nextPos, end);
    const dataEnd = size === null ? end : dataStart + size;
    if (dataEnd > end) {
      throw new VideoValidationError('MALFORMED_VIDEO', 'Corpo de elemento EBML truncado.', 422);
    }

    if (id === 0x1a45dfa3) {
      pos = dataEnd;
      continue;
    }
    if (id === 0x18538067 || id === 0x1549a966 || id === 0x1654ae6b || id === 0xe0) {
      scanEbml(data, dataStart, dataEnd, deadlineMs, maxStreams, state, depth + 1, track);
    } else if (id === 0xae) {
      state.streamCount += 1;
      if (state.streamCount > maxStreams) {
        throw new VideoValidationError(
          'VIDEO_TOO_MANY_STREAMS',
          `Contagem de streams excede o limite máximo de ${maxStreams}.`,
          422,
        );
      }
      const newTrack: MutableTrack = {};
      scanEbml(data, dataStart, dataEnd, deadlineMs, maxStreams, state, depth + 1, newTrack);
      if (newTrack.trackType === 1) {
        if (state.width === null && newTrack.width) state.width = newTrack.width;
        if (state.height === null && newTrack.height) state.height = newTrack.height;
        if (state.videoCodec === null && newTrack.codec) state.videoCodec = newTrack.codec;
        if (state.frameRate === null && newTrack.frameRate) state.frameRate = newTrack.frameRate;
      } else if (newTrack.trackType === 2) {
        if (state.audioCodec === null && newTrack.codec) state.audioCodec = newTrack.codec;
      }
    } else if (id === 0x2ad7b1) {
      const scale = readEbmlUint(data.subarray(dataStart, dataEnd));
      if (scale && scale > 0) state.timecodeScale = scale;
    } else if (id === 0x4489) {
      const rawDur = readEbmlFloat(data.subarray(dataStart, dataEnd));
      if (rawDur !== null && Number.isFinite(rawDur) && rawDur > 0) state.rawDuration = rawDur;
    } else if (id === 0x83 && track) {
      track.trackType = readEbmlUint(data.subarray(dataStart, dataEnd));
    } else if (id === 0x86 && track) {
      track.codec = normalizeEbmlCodec(data.subarray(dataStart, dataEnd));
    } else if (id === 0x23e383 && track) {
      const defDur = readEbmlUint(data.subarray(dataStart, dataEnd));
      if (defDur && defDur > 0) {
        const fps = roundOpt(1_000_000_000 / defDur, 3);
        if (fps !== null && fps >= 0.1 && fps <= 1000) track.frameRate = fps;
      }
    } else if (id === 0xb0 && track) {
      const w = readEbmlUint(data.subarray(dataStart, dataEnd));
      if (w && w > 0) track.width = w;
    } else if (id === 0xba && track) {
      const h = readEbmlUint(data.subarray(dataStart, dataEnd));
      if (h && h > 0) track.height = h;
    }
    pos = dataEnd;
  }
}

function validateVideoLimits(meta: MediaVideoMetadata, limits: VideoLimits): void {
  if (meta.width !== null || meta.height !== null) {
    if ((meta.width !== null && meta.width <= 0) || (meta.height !== null && meta.height <= 0)) {
      throw new VideoValidationError('MALFORMED_VIDEO', 'Dimensões de vídeo inválidas.', 422);
    }
    if (meta.width !== null && meta.width > limits.maxWidth) {
      throw new VideoValidationError(
        'VIDEO_BOMB_DETECTED',
        `Largura do vídeo (${meta.width}px) excede o limite máximo de ${limits.maxWidth}px.`,
        422,
      );
    }
    if (meta.height !== null && meta.height > limits.maxHeight) {
      throw new VideoValidationError(
        'VIDEO_BOMB_DETECTED',
        `Altura do vídeo (${meta.height}px) excede o limite máximo de ${limits.maxHeight}px.`,
        422,
      );
    }
    if (meta.width !== null && meta.height !== null && meta.width * meta.height > limits.maxTotalPixels) {
      throw new VideoValidationError(
        'VIDEO_BOMB_DETECTED',
        `Resolução do vídeo (${meta.width}x${meta.height}) excede o limite máximo de ${limits.maxTotalPixels} px.`,
        422,
      );
    }
  }
  if (meta.streamCount !== null) {
    if (meta.streamCount < 0) {
      throw new VideoValidationError('MALFORMED_VIDEO', 'Contagem de streams inválida.', 422);
    }
    if (meta.streamCount > limits.maxStreams) {
      throw new VideoValidationError(
        'VIDEO_TOO_MANY_STREAMS',
        `Contagem de streams (${meta.streamCount}) excede o limite máximo de ${limits.maxStreams}.`,
        422,
      );
    }
  }
  if (meta.durationSeconds !== null) {
    if (!Number.isFinite(meta.durationSeconds) || meta.durationSeconds < 0) {
      throw new VideoValidationError('MALFORMED_VIDEO', 'Duração de vídeo inválida.', 422);
    }
    if (meta.durationSeconds > limits.maxDurationSeconds) {
      throw new VideoValidationError(
        'VIDEO_TOO_LONG',
        `Duração do vídeo (${meta.durationSeconds.toFixed(2)}s) excede o limite máximo de ${Math.round(limits.maxDurationSeconds)}s.`,
        422,
      );
    }
  }
}

async function probeVideoWithFfprobe(
  data: Buffer,
  timeoutMs: number,
): Promise<Partial<MediaVideoMetadata> | null> {
  const ffprobeBin = resolveFfprobeBinary();
  if (!ffprobeBin) return null;
  const tmpFile = path.join(os.tmpdir(), `sinse-video-probe-${process.pid}-${crypto.randomUUID()}`);
  try {
    fs.writeFileSync(tmpFile, data, { mode: 0o600 });
    // Direct execFile without shell: runtime caps enforced via timeout + maxBuffer (no POSIX RLIMIT_* in Node execFile).
    const { stdout } = await execFileAsync(
      ffprobeBin,
      [
        '-v', 'error',
        '-show_entries', 'stream=codec_type,codec_name,width,height,r_frame_rate,avg_frame_rate,duration:format=duration,nb_streams',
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
    const streams = Array.isArray(parsed.streams) ? parsed.streams : [];
    const fmt = parsed.format ?? {};

    let width: number | null = null;
    let height: number | null = null;
    let frameRate: number | null = null;
    let videoCodec: string | null = null;
    let audioCodec: string | null = null;
    let durationSeconds: number | null = null;

    for (const s of streams) {
      if (s.codec_type === 'video') {
        if (videoCodec === null && typeof s.codec_name === 'string' && s.codec_name.trim()) {
          videoCodec = s.codec_name.trim().slice(0, 64);
        }
        if (width === null && s.width !== undefined && Number(s.width) > 0) width = Number(s.width);
        if (height === null && s.height !== undefined && Number(s.height) > 0) height = Number(s.height);
        if (frameRate === null) {
          frameRate = parseFpsRatio(s.avg_frame_rate) ?? parseFpsRatio(s.r_frame_rate);
        }
        if (durationSeconds === null && s.duration !== undefined && s.duration !== null) {
          durationSeconds = roundOpt(Number(s.duration), 3);
        }
      } else if (s.codec_type === 'audio') {
        if (audioCodec === null && typeof s.codec_name === 'string' && s.codec_name.trim()) {
          audioCodec = s.codec_name.trim().slice(0, 64);
        }
      }
    }
    if (durationSeconds === null && fmt.duration !== undefined && fmt.duration !== null) {
      durationSeconds = roundOpt(Number(fmt.duration), 3);
    }
    const nbStreams = fmt.nb_streams !== undefined ? Number(fmt.nb_streams) : NaN;
    const streamCount = Number.isFinite(nbStreams) && nbStreams > 0 ? nbStreams : (streams.length || null);

    return { durationSeconds, width, height, frameRate, videoCodec, audioCodec, streamCount };
  } catch {
    return null;
  } finally {
    try {
      if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    } catch {
      // ignore cleanup error
    }
  }
}

export async function inspectVideoBytes(
  data: Buffer,
  options?: Partial<VideoLimits>,
): Promise<MediaVideoMetadata> {
  const limits: VideoLimits = { ...DEFAULT_VIDEO_LIMITS, ...options };
  if (data.length === 0) {
    throw new VideoValidationError('EMPTY_VIDEO', 'Ficheiro de vídeo vazio.', 400);
  }
  if (data.length > limits.maxInputBytes) {
    throw new VideoValidationError(
      'VIDEO_TOO_LARGE',
      `Ficheiro de vídeo excede o limite máximo permitido (${limits.maxInputBytes} bytes).`,
      413,
    );
  }
  const fmt = detectVideoFormatByMagic(data);
  if (!fmt) {
    throw new VideoValidationError(
      'INVALID_VIDEO_MAGIC',
      'Assinatura binária inválida: esperado MP4, WEBM, MKV ou MOV.',
      415,
    );
  }
  const deadlineMs = Date.now() + Math.max(50, limits.timeoutMs);
  const state: MutableVideoState = {
    durationSeconds: null,
    width: null,
    height: null,
    frameRate: null,
    videoCodec: null,
    audioCodec: null,
    streamCount: 0,
    elements: 0,
    timecodeScale: 1_000_000,
    rawDuration: null,
  };

  if (fmt === 'MP4' || fmt === 'MOV') {
    if (data.length < 12) {
      throw new VideoValidationError('MALFORMED_VIDEO', 'Cabeçalho MP4/MOV truncado.', 422);
    }
    parseMp4Boxes(data, 0, data.length, deadlineMs, limits.maxStreams, state);
  } else {
    if (data.length < 12) {
      throw new VideoValidationError('MALFORMED_VIDEO', 'Cabeçalho EBML/WEBM/MKV truncado.', 422);
    }
    scanEbml(data, 0, data.length, deadlineMs, limits.maxStreams, state);
    if (state.rawDuration !== null) {
      state.durationSeconds = roundOpt((state.rawDuration * state.timecodeScale) / 1_000_000_000, 3);
    }
  }

  let meta: MediaVideoMetadata = {
    format: fmt,
    mimeType: VIDEO_MIME_TYPES[fmt],
    durationSeconds: state.durationSeconds,
    width: state.width,
    height: state.height,
    frameRate: state.frameRate,
    videoCodec: state.videoCodec,
    audioCodec: state.audioCodec,
    streamCount: state.streamCount > 0 ? state.streamCount : null,
  };

  // Pre-gate: reject excessive native headers immediately BEFORE spawning ffprobe.
  validateVideoLimits(meta, limits);

  if (
    limits.enableFfprobe &&
    (meta.durationSeconds === null ||
      meta.width === null ||
      meta.height === null ||
      meta.frameRate === null ||
      meta.videoCodec === null ||
      meta.streamCount === null)
  ) {
    const probed = await probeVideoWithFfprobe(data, limits.timeoutMs);
    if (probed) {
      meta = {
        ...meta,
        durationSeconds: meta.durationSeconds ?? probed.durationSeconds ?? null,
        width: meta.width ?? probed.width ?? null,
        height: meta.height ?? probed.height ?? null,
        frameRate: meta.frameRate ?? probed.frameRate ?? null,
        videoCodec: meta.videoCodec ?? probed.videoCodec ?? null,
        audioCodec: meta.audioCodec ?? probed.audioCodec ?? null,
        streamCount: meta.streamCount ?? probed.streamCount ?? null,
      };
    }
  }

  // Post-validation: re-verify bounds after optional ffprobe enrichment.
  validateVideoLimits(meta, limits);
  return meta;
}
