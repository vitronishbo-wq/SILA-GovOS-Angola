/**
 * Zero-dependency bounded forensic image metadata inspector (JPEG, PNG, WEBP, multi-page TIFF).
 *
 * Parity mirror of `backend/app/media/infrastructure/adapters/image_metadata_extractor.py`.
 * Zero shell execution, zero full-pixel decompression, strict dimension/pixel/page/timeout bounds,
 * and allowlisted primitive-only EXIF sanitization.
 */

import { detectAudioFormatByMagic } from './audioInspector.js';
import { detectVideoFormatByMagic } from './videoInspector.js';

export type MediaKind = 'PDF' | 'IMAGE' | 'VIDEO' | 'audio';
export type MediaImageFormat = 'JPEG' | 'PNG' | 'WEBP' | 'TIFF';

export interface MediaImageMetadata {
  format: MediaImageFormat;
  mimeType: string;
  width: number;
  height: number;
  colorMode: string | null;
  pageCount: number;
  exif: Record<string, string | number | boolean | null>;
}

export interface ImageLimits {
  maxInputBytes: number;
  maxWidth: number;
  maxHeight: number;
  maxTotalPixels: number;
  maxPages: number;
  timeoutMs: number;
}

export const DEFAULT_IMAGE_LIMITS: ImageLimits = {
  maxInputBytes: 10 * 1024 * 1024, // 10 MiB
  maxWidth: 16384,
  maxHeight: 16384,
  maxTotalPixels: 64_000_000,
  maxPages: 16,
  timeoutMs: 5000,
};

export const IMAGE_MIME_TYPES: Record<MediaImageFormat, string> = {
  JPEG: 'image/jpeg',
  PNG: 'image/png',
  WEBP: 'image/webp',
  TIFF: 'image/tiff',
};

const PDF_MAGIC = Buffer.from('%PDF-', 'ascii');
const JPEG_MAGIC = Buffer.from([0xff, 0xd8, 0xff]);
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const TIFF_LE_MAGIC = Buffer.from([0x49, 0x49, 0x2a, 0x00]);
const TIFF_BE_MAGIC = Buffer.from([0x4d, 0x4d, 0x00, 0x2a]);

const SAFE_IFD_TAGS: Record<number, string> = {
  270: 'ImageDescription',
  271: 'Make',
  272: 'Model',
  274: 'Orientation',
  282: 'XResolution',
  283: 'YResolution',
  296: 'ResolutionUnit',
  305: 'Software',
  306: 'DateTime',
  315: 'Artist',
  33432: 'Copyright',
  33434: 'ExposureTime',
  33437: 'FNumber',
  34855: 'ISOSpeedRatings',
  36867: 'DateTimeOriginal',
  36868: 'DateTimeDigitized',
  37386: 'FocalLength',
  40961: 'ColorSpace',
};

const TIFF_TYPE_SIZES: Record<number, number> = {
  1: 1, // BYTE
  2: 1, // ASCII
  3: 2, // SHORT
  4: 4, // LONG
  5: 8, // RATIONAL
  7: 1, // UNDEFINED (ignored for safety)
  9: 4, // SLONG
  10: 8, // SRATIONAL
};

const JPEG_SOF_MARKERS = new Set([
  0xc0, 0xc1, 0xc2, 0xc3,
  0xc5, 0xc6, 0xc7,
  0xc9, 0xca, 0xcb,
  0xcd, 0xce, 0xcf,
]);

const MAX_SCAN_SEGMENTS = 2048;
const MAX_IFD_ENTRIES = 256;
const MAX_EXIF_ENTRIES = 32;
const MAX_EXIF_STRING_LENGTH = 256;

export class ImageValidationError extends Error {
  public readonly code: string;
  public readonly status: number;

  constructor(code: string, message: string, status: number) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

export function detectImageFormatByMagic(data: Buffer): MediaImageFormat | null {
  if (data.length >= 3 && data.subarray(0, 3).equals(JPEG_MAGIC)) return 'JPEG';
  if (data.length >= 8 && data.subarray(0, 8).equals(PNG_MAGIC)) return 'PNG';
  if (
    data.length >= 12 &&
    data.subarray(0, 4).toString('ascii') === 'RIFF' &&
    data.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'WEBP';
  }
  if (
    data.length >= 4 &&
    (data.subarray(0, 4).equals(TIFF_LE_MAGIC) || data.subarray(0, 4).equals(TIFF_BE_MAGIC))
  ) {
    return 'TIFF';
  }
  return null;
}

export function detectMediaKindByMagic(data: Buffer): MediaKind | null {
  if (data.length >= PDF_MAGIC.length && data.subarray(0, PDF_MAGIC.length).equals(PDF_MAGIC)) {
    return 'PDF';
  }
  if (detectImageFormatByMagic(data) !== null) {
    return 'IMAGE';
  }
  if (detectVideoFormatByMagic(data) !== null) {
    return 'VIDEO';
  }
  if (detectAudioFormatByMagic(data) !== null) {
    return 'audio';
  }
  return null;
}

export function sanitizeExifValue(value: unknown): string | number | boolean | null {
  if (value === null) return null;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return null;
    if (Number.isInteger(value)) {
      return Math.abs(value) <= 1e18 ? value : null;
    }
    return Math.round(value * 1_000_000) / 1_000_000;
  }
  if (typeof value === 'string') {
    let cleaned = '';
    for (let i = 0; i < value.length; i += 1) {
      const ch = value[i];
      const code = value.charCodeAt(i);
      if (code >= 0x20 && code !== 0x7f) cleaned += ch;
    }
    cleaned = cleaned.trim();
    if (!cleaned) return null;
    const lowered = cleaned.toLowerCase();
    if (
      lowered.includes('<script') ||
      lowered.includes('javascript:') ||
      lowered.includes('onerror=') ||
      lowered.includes('onload=')
    ) {
      cleaned = cleaned.replace(/[<>]/g, '');
    }
    return cleaned.slice(0, MAX_EXIF_STRING_LENGTH);
  }
  return null;
}

function checkDeadline(deadlineMs: number): void {
  if (Date.now() > deadlineMs) {
    throw new ImageValidationError(
      'IMAGE_INSPECTION_TIMEOUT',
      'Tempo limite excedido durante a inspecção do cabeçalho da imagem.',
      422,
    );
  }
}

function validateDimensions(width: number, height: number, pageCount: number, limits: ImageLimits): void {
  if (width <= 0 || height <= 0 || pageCount <= 0) {
    throw new ImageValidationError('MALFORMED_IMAGE', 'Dimensões de imagem inválidas.', 422);
  }
  if (pageCount > limits.maxPages) {
    throw new ImageValidationError(
      'IMAGE_TOO_MANY_PAGES',
      `Imagem multipágina excede o limite máximo de ${limits.maxPages} páginas.`,
      422,
    );
  }
  if (
    width > limits.maxWidth ||
    height > limits.maxHeight ||
    width * height > limits.maxTotalPixels
  ) {
    throw new ImageValidationError(
      'IMAGE_BOMB_DETECTED',
      `Dimensões da imagem (${width}x${height}) excedem os limites de segurança (${limits.maxWidth}x${limits.maxHeight}, max ${limits.maxTotalPixels} px).`,
      422,
    );
  }
}

function readU16(buf: Buffer, off: number, le: boolean): number {
  return le ? buf.readUInt16LE(off) : buf.readUInt16BE(off);
}

function readU32(buf: Buffer, off: number, le: boolean): number {
  return le ? buf.readUInt32LE(off) : buf.readUInt32BE(off);
}

function readI32(buf: Buffer, off: number, le: boolean): number {
  return le ? buf.readInt32LE(off) : buf.readInt32BE(off);
}

type IfdEntry = { fieldType: number; count: number; rawVal: Buffer };

function readTiffValues(
  tiff: Buffer,
  le: boolean,
  entry: IfdEntry,
): Array<string | number> | null {
  const elemSize = TIFF_TYPE_SIZES[entry.fieldType];
  if (!elemSize || entry.count <= 0 || entry.count > 1024) return null;
  const totalSize = elemSize * entry.count;
  let data: Buffer;
  if (totalSize <= 4) {
    data = entry.rawVal.subarray(0, totalSize);
  } else {
    const offset = readU32(entry.rawVal, 0, le);
    if (offset < 8 || offset + totalSize > tiff.length) return null;
    data = tiff.subarray(offset, offset + totalSize);
  }

  if (entry.fieldType === 2) {
    const zeroIdx = data.indexOf(0);
    const slice = zeroIdx >= 0 ? data.subarray(0, zeroIdx) : data;
    return [slice.toString('latin1')];
  }
  if (entry.fieldType === 1) {
    const out: number[] = [];
    for (let i = 0; i < entry.count; i += 1) out.push(data[i]);
    return out;
  }
  if (entry.fieldType === 3) {
    const out: number[] = [];
    for (let i = 0; i < entry.count; i += 1) out.push(readU16(data, i * 2, le));
    return out;
  }
  if (entry.fieldType === 4) {
    const out: number[] = [];
    for (let i = 0; i < entry.count; i += 1) out.push(readU32(data, i * 4, le));
    return out;
  }
  if (entry.fieldType === 9) {
    const out: number[] = [];
    for (let i = 0; i < entry.count; i += 1) out.push(readI32(data, i * 4, le));
    return out;
  }
  if (entry.fieldType === 5) {
    const out: number[] = [];
    for (let i = 0; i < entry.count; i += 1) {
      const num = readU32(data, i * 8, le);
      const den = readU32(data, i * 8 + 4, le);
      if (den !== 0) out.push(num / den);
    }
    return out.length > 0 ? out : null;
  }
  if (entry.fieldType === 10) {
    const out: number[] = [];
    for (let i = 0; i < entry.count; i += 1) {
      const num = readI32(data, i * 8, le);
      const den = readI32(data, i * 8 + 4, le);
      if (den !== 0) out.push(num / den);
    }
    return out.length > 0 ? out : null;
  }
  return null;
}

function parseIfdEntries(
  tiff: Buffer,
  le: boolean,
  offset: number,
): { entries: Map<number, IfdEntry>; nextIfd: number } {
  if (offset < 8 || offset + 2 > tiff.length) {
    throw new ImageValidationError('MALFORMED_IMAGE', 'Offset IFD inválido ou truncado.', 422);
  }
  const count = readU16(tiff, offset, le);
  if (count > MAX_IFD_ENTRIES) {
    throw new ImageValidationError('MALFORMED_IMAGE', 'Tabela IFD excede o limite de entradas.', 422);
  }
  const entriesEnd = offset + 2 + count * 12;
  if (entriesEnd + 4 > tiff.length) {
    throw new ImageValidationError('MALFORMED_IMAGE', 'Entradas IFD truncadas.', 422);
  }
  const entries = new Map<number, IfdEntry>();
  let pos = offset + 2;
  for (let i = 0; i < count; i += 1) {
    const tag = readU16(tiff, pos, le);
    const fieldType = readU16(tiff, pos + 2, le);
    const fieldCount = readU32(tiff, pos + 4, le);
    const rawVal = tiff.subarray(pos + 8, pos + 12);
    entries.set(tag, { fieldType, count: fieldCount, rawVal });
    pos += 12;
  }
  const nextIfd = readU32(tiff, pos, le);
  return { entries, nextIfd };
}

function extractSafeExifFromTiff(
  tiff: Buffer,
  deadlineMs: number,
  strictHeader: boolean,
): {
  exif: Record<string, string | number | boolean | null>;
  ifd0: Map<number, IfdEntry>;
  le: boolean;
  nextIfd: number;
  firstIfd: number;
} {
  if (tiff.length < 8) {
    if (strictHeader) {
      throw new ImageValidationError('MALFORMED_IMAGE', 'Cabeçalho TIFF truncado.', 422);
    }
    return { exif: {}, ifd0: new Map(), le: true, nextIfd: 0, firstIfd: 0 };
  }
  const order = tiff.subarray(0, 2).toString('ascii');
  let le = true;
  if (order === 'II') le = true;
  else if (order === 'MM') le = false;
  else {
    if (strictHeader) {
      throw new ImageValidationError('MALFORMED_IMAGE', 'Ordem de bytes TIFF inválida.', 422);
    }
    return { exif: {}, ifd0: new Map(), le: true, nextIfd: 0, firstIfd: 0 };
  }
  if (readU16(tiff, 2, le) !== 42) {
    if (strictHeader) {
      throw new ImageValidationError('MALFORMED_IMAGE', 'Assinatura TIFF inválida.', 422);
    }
    return { exif: {}, ifd0: new Map(), le, nextIfd: 0, firstIfd: 0 };
  }
  const firstIfd = readU32(tiff, 4, le);
  if (firstIfd === 0 || firstIfd >= tiff.length) {
    if (strictHeader) {
      throw new ImageValidationError('MALFORMED_IMAGE', 'IFD principal TIFF ausente.', 422);
    }
    return { exif: {}, ifd0: new Map(), le, nextIfd: 0, firstIfd: 0 };
  }

  let parsed: { entries: Map<number, IfdEntry>; nextIfd: number };
  try {
    parsed = parseIfdEntries(tiff, le, firstIfd);
  } catch (err) {
    if (strictHeader) throw err;
    return { exif: {}, ifd0: new Map(), le, nextIfd: 0, firstIfd };
  }

  const exif: Record<string, string | number | boolean | null> = {};
  const collectFrom = (entries: Map<number, IfdEntry>) => {
    for (const [rawTag, name] of Object.entries(SAFE_IFD_TAGS)) {
      if (Object.keys(exif).length >= MAX_EXIF_ENTRIES) return;
      const spec = entries.get(Number(rawTag));
      if (!spec) continue;
      const vals = readTiffValues(tiff, le, spec);
      if (!vals || vals.length === 0) continue;
      const sanitized = sanitizeExifValue(vals[0]);
      if (sanitized !== null) exif[name] = sanitized;
    }
  };

  checkDeadline(deadlineMs);
  collectFrom(parsed.entries);

  const exifPtr = parsed.entries.get(34665);
  if (exifPtr && Object.keys(exif).length < MAX_EXIF_ENTRIES) {
    const vals = readTiffValues(tiff, le, exifPtr);
    if (vals && typeof vals[0] === 'number' && vals[0] >= 8 && vals[0] < tiff.length) {
      try {
        const subIfd = parseIfdEntries(tiff, le, vals[0]);
        collectFrom(subIfd.entries);
      } catch {
        // Ignore malformed optional ExifIFD sub-table safely.
      }
    }
  }

  return { exif, ifd0: parsed.entries, le, nextIfd: parsed.nextIfd, firstIfd };
}

function readIfdDim(tiff: Buffer, le: boolean, entries: Map<number, IfdEntry>, tag: number): number {
  const spec = entries.get(tag);
  if (!spec) {
    throw new ImageValidationError('MALFORMED_IMAGE', 'Dimensões obrigatórias ausentes no TIFF.', 422);
  }
  const vals = readTiffValues(tiff, le, spec);
  if (!vals || typeof vals[0] !== 'number' || !Number.isInteger(vals[0]) || vals[0] <= 0) {
    throw new ImageValidationError('MALFORMED_IMAGE', 'Dimensão TIFF inválida.', 422);
  }
  return vals[0];
}

function colorModeFromTiff(tiff: Buffer, le: boolean, entries: Map<number, IfdEntry>): string | null {
  const firstInt = (tag: number): number | null => {
    const spec = entries.get(tag);
    if (!spec) return null;
    const vals = readTiffValues(tiff, le, spec);
    return vals && typeof vals[0] === 'number' && Number.isInteger(vals[0]) ? vals[0] : null;
  };
  const photometric = firstInt(262);
  const samples = firstInt(277) ?? 1;
  if (photometric === 0 || photometric === 1) return samples === 2 ? 'LA' : 'L';
  if (photometric === 2) return samples >= 4 ? 'RGBA' : 'RGB';
  if (photometric === 3) return 'P';
  if (photometric === 5) return 'CMYK';
  if (photometric === 6) return 'YCbCr';
  return null;
}

function inspectJpeg(data: Buffer, limits: ImageLimits, deadlineMs: number): MediaImageMetadata {
  let pos = 2;
  let width = 0;
  let height = 0;
  let colorMode: string | null = null;
  let exif: Record<string, string | number | boolean | null> = {};
  let segments = 0;

  while (pos < data.length && segments < MAX_SCAN_SEGMENTS) {
    checkDeadline(deadlineMs);
    segments += 1;
    if (data[pos] !== 0xff) {
      throw new ImageValidationError('MALFORMED_IMAGE', 'Estrutura de segmentos JPEG inválida.', 422);
    }
    while (pos < data.length && data[pos] === 0xff) pos += 1;
    if (pos >= data.length) break;
    const marker = data[pos];
    pos += 1;
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
    if (marker === 0xd9 || marker === 0xda) break;
    if (pos + 2 > data.length) {
      throw new ImageValidationError('MALFORMED_IMAGE', 'Segmento JPEG truncado.', 422);
    }
    const segLen = data.readUInt16BE(pos);
    if (segLen < 2 || pos + segLen > data.length) {
      throw new ImageValidationError('MALFORMED_IMAGE', 'Comprimento de segmento JPEG inválido.', 422);
    }
    const segData = data.subarray(pos + 2, pos + segLen);
    if (JPEG_SOF_MARKERS.has(marker)) {
      if (segData.length < 6) {
        throw new ImageValidationError('MALFORMED_IMAGE', 'Cabeçalho SOF JPEG truncado.', 422);
      }
      height = segData.readUInt16BE(1);
      width = segData.readUInt16BE(3);
      const comps = segData[5];
      colorMode = comps === 1 ? 'L' : comps === 3 ? 'RGB' : comps === 4 ? 'CMYK' : `CH-${comps}`;
    } else if (
      marker === 0xe1 &&
      segData.length >= 6 &&
      segData.subarray(0, 6).toString('latin1') === 'Exif\x00\x00' &&
      Object.keys(exif).length === 0
    ) {
      exif = extractSafeExifFromTiff(segData.subarray(6), deadlineMs, false).exif;
    }
    pos += segLen;
  }

  if (width <= 0 || height <= 0) {
    throw new ImageValidationError('MALFORMED_IMAGE', 'Cabeçalho de dimensões JPEG ausente.', 422);
  }
  validateDimensions(width, height, 1, limits);
  return {
    format: 'JPEG',
    mimeType: IMAGE_MIME_TYPES.JPEG,
    width,
    height,
    colorMode,
    pageCount: 1,
    exif,
  };
}

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let j = 0; j < 8; j += 1) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(typeAndData: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < typeAndData.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ typeAndData[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function inspectPng(data: Buffer, limits: ImageLimits, deadlineMs: number): MediaImageMetadata {
  if (data.length < 33) {
    throw new ImageValidationError('MALFORMED_IMAGE', 'Cabeçalho PNG truncado.', 422);
  }
  const ihdrLen = data.readUInt32BE(8);
  const ihdrType = data.subarray(12, 16).toString('ascii');
  if (ihdrType !== 'IHDR' || ihdrLen !== 13) {
    throw new ImageValidationError('MALFORMED_IMAGE', 'Chunk IHDR PNG ausente ou inválido.', 422);
  }
  const width = data.readUInt32BE(16);
  const height = data.readUInt32BE(20);
  const colorType = data[25];
  const colorModeMap: Record<number, string> = { 0: 'L', 2: 'RGB', 3: 'P', 4: 'LA', 6: 'RGBA' };
  const colorMode = colorModeMap[colorType] ?? null;
  let exif: Record<string, string | number | boolean | null> = {};

  let pos = 8;
  let chunks = 0;
  let seenIend = false;
  while (pos + 8 <= data.length && chunks < MAX_SCAN_SEGMENTS) {
    checkDeadline(deadlineMs);
    chunks += 1;
    const chunkLen = data.readUInt32BE(pos);
    const chunkType = data.subarray(pos + 4, pos + 8).toString('ascii');
    const chunkEnd = pos + 12 + chunkLen;
    if (chunkEnd > data.length) {
      throw new ImageValidationError('MALFORMED_IMAGE', 'Chunk PNG truncado.', 422);
    }
    const storedCrc = data.readUInt32BE(pos + 8 + chunkLen);
    const actualCrc = crc32(data.subarray(pos + 4, pos + 8 + chunkLen));
    if (actualCrc !== storedCrc) {
      throw new ImageValidationError('MALFORMED_IMAGE', 'Checksum CRC-32 de chunk PNG inválido.', 422);
    }
    if (chunkType === 'eXIf' && Object.keys(exif).length === 0) {
      exif = extractSafeExifFromTiff(data.subarray(pos + 8, pos + 8 + chunkLen), deadlineMs, false).exif;
    }
    if (chunkType === 'IEND') {
      if (chunkLen !== 0) {
        throw new ImageValidationError('MALFORMED_IMAGE', 'Chunk IEND PNG inválido.', 422);
      }
      seenIend = true;
      break;
    }
    pos = chunkEnd;
  }

  if (!seenIend) {
    throw new ImageValidationError('MALFORMED_IMAGE', 'Terminador IEND PNG ausente ou truncado.', 422);
  }

  validateDimensions(width, height, 1, limits);
  return {
    format: 'PNG',
    mimeType: IMAGE_MIME_TYPES.PNG,
    width,
    height,
    colorMode,
    pageCount: 1,
    exif,
  };
}

function inspectWebp(data: Buffer, limits: ImageLimits, deadlineMs: number): MediaImageMetadata {
  if (data.length < 20) {
    throw new ImageValidationError('MALFORMED_IMAGE', 'Cabeçalho WEBP truncado.', 422);
  }
  const riffSize = data.readUInt32LE(4);
  if (riffSize < 12 || riffSize > data.length - 8) {
    throw new ImageValidationError('MALFORMED_IMAGE', 'Cabeçalho RIFF/WEBP inválido.', 422);
  }
  let pos = 12;
  let width = 0;
  let height = 0;
  let colorMode: string | null = null;
  let exif: Record<string, string | number | boolean | null> = {};
  let chunks = 0;

  while (pos + 8 <= data.length && chunks < MAX_SCAN_SEGMENTS) {
    checkDeadline(deadlineMs);
    chunks += 1;
    const fourcc = data.subarray(pos, pos + 4).toString('ascii');
    const chunkSize = data.readUInt32LE(pos + 4);
    const start = pos + 8;
    const end = start + chunkSize;
    if (end > data.length) {
      throw new ImageValidationError('MALFORMED_IMAGE', 'Chunk WEBP truncado.', 422);
    }
    const payload = data.subarray(start, end);
    if (fourcc === 'VP8X' && payload.length >= 10) {
      const flags = payload[0];
      width = (payload[4] | (payload[5] << 8) | (payload[6] << 16)) + 1;
      height = (payload[7] | (payload[8] << 8) | (payload[9] << 16)) + 1;
      colorMode = flags & 0x10 ? 'RGBA' : 'RGB';
    } else if (fourcc === 'VP8L' && payload.length >= 5 && width === 0) {
      if (payload[0] !== 0x2f) {
        throw new ImageValidationError('MALFORMED_IMAGE', 'Assinatura VP8L inválida.', 422);
      }
      const bits = payload.readUInt32LE(1);
      width = (bits & 0x3fff) + 1;
      height = ((bits >> 14) & 0x3fff) + 1;
      colorMode = (bits >> 28) & 0x1 ? 'RGBA' : 'RGB';
    } else if (fourcc === 'VP8 ' && payload.length >= 10 && width === 0) {
      if (payload[3] !== 0x9d || payload[4] !== 0x01 || payload[5] !== 0x2a) {
        throw new ImageValidationError('MALFORMED_IMAGE', 'Start code VP8 inválido.', 422);
      }
      width = payload.readUInt16LE(6) & 0x3fff;
      height = payload.readUInt16LE(8) & 0x3fff;
      colorMode = 'RGB';
    } else if (fourcc === 'EXIF' && Object.keys(exif).length === 0) {
      const rawExif =
        payload.length >= 6 && payload.subarray(0, 6).toString('latin1') === 'Exif\x00\x00'
          ? payload.subarray(6)
          : payload;
      exif = extractSafeExifFromTiff(rawExif, deadlineMs, false).exif;
    }
    pos = end + (chunkSize & 1);
  }

  if (width <= 0 || height <= 0) {
    throw new ImageValidationError('MALFORMED_IMAGE', 'Dimensões WEBP ausentes ou inválidas.', 422);
  }
  validateDimensions(width, height, 1, limits);
  return {
    format: 'WEBP',
    mimeType: IMAGE_MIME_TYPES.WEBP,
    width,
    height,
    colorMode,
    pageCount: 1,
    exif,
  };
}

function inspectTiff(data: Buffer, limits: ImageLimits, deadlineMs: number): MediaImageMetadata {
  const { exif, ifd0, le, nextIfd, firstIfd } = extractSafeExifFromTiff(data, deadlineMs, true);
  const width = readIfdDim(data, le, ifd0, 256);
  const height = readIfdDim(data, le, ifd0, 257);
  const colorMode = colorModeFromTiff(data, le, ifd0);
  validateDimensions(width, height, 1, limits);

  const visited = new Set<number>([firstIfd]);
  let pageCount = 1;
  let cursor = nextIfd;
  while (cursor !== 0) {
    checkDeadline(deadlineMs);
    if (visited.has(cursor)) {
      throw new ImageValidationError('MALFORMED_IMAGE', 'Ciclo detectado na cadeia IFD TIFF.', 422);
    }
    visited.add(cursor);
    pageCount += 1;
    if (pageCount > limits.maxPages) {
      throw new ImageValidationError(
        'IMAGE_TOO_MANY_PAGES',
        `Imagem TIFF multipágina excede o limite máximo de ${limits.maxPages} páginas.`,
        422,
      );
    }
    const page = parseIfdEntries(data, le, cursor);
    const pw = readIfdDim(data, le, page.entries, 256);
    const ph = readIfdDim(data, le, page.entries, 257);
    validateDimensions(pw, ph, pageCount, limits);
    cursor = page.nextIfd;
  }

  return {
    format: 'TIFF',
    mimeType: IMAGE_MIME_TYPES.TIFF,
    width,
    height,
    colorMode,
    pageCount,
    exif,
  };
}

export function inspectImageBytes(
  data: Buffer,
  options?: Partial<ImageLimits>,
): MediaImageMetadata {
  const limits: ImageLimits = { ...DEFAULT_IMAGE_LIMITS, ...options };
  if (data.length === 0) {
    throw new ImageValidationError('EMPTY_IMAGE', 'Ficheiro de imagem vazio.', 400);
  }
  if (data.length > limits.maxInputBytes) {
    throw new ImageValidationError(
      'IMAGE_TOO_LARGE',
      `Ficheiro de imagem excede o limite máximo permitido (${limits.maxInputBytes} bytes).`,
      413,
    );
  }
  const fmt = detectImageFormatByMagic(data);
  if (!fmt) {
    throw new ImageValidationError(
      'INVALID_IMAGE_MAGIC',
      'Assinatura binária inválida: esperado JPEG, PNG, WEBP ou TIFF.',
      415,
    );
  }
  const deadlineMs = Date.now() + Math.max(50, limits.timeoutMs);
  if (fmt === 'JPEG') return inspectJpeg(data, limits, deadlineMs);
  if (fmt === 'PNG') return inspectPng(data, limits, deadlineMs);
  if (fmt === 'WEBP') return inspectWebp(data, limits, deadlineMs);
  return inspectTiff(data, limits, deadlineMs);
}
