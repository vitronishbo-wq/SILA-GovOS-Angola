import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import express from 'express';
import {
  AUDIT_LOG_FAILED_CODE,
  AuditLogFailedError,
  getClientIp,
  requirePermission,
  type AuthedRequest,
  type SecurityStore,
} from './core.js';
import { CORE_CONTRACT, type CoreRepository } from './repositories.js';
import {
  DEFAULT_IMAGE_LIMITS,
  ImageValidationError,
  detectMediaKindByMagic,
  inspectImageBytes,
  type ImageLimits,
  type MediaImageMetadata,
  type MediaKind,
} from './imageInspector.js';
import {
  AudioValidationError,
  DEFAULT_AUDIO_LIMITS,
  inspectAudioBytes,
  type AudioLimits,
  type MediaAudioMetadata,
} from './audioInspector.js';
import {
  DEFAULT_VIDEO_LIMITS,
  VideoValidationError,
  inspectVideoBytes,
  type MediaVideoMetadata,
  type VideoLimits,
} from './videoInspector.js';

const execFileAsync = promisify(execFile);

export const EPHEMERAL_STORAGE_BADGE = 'RECEPÇÃO EFÉMERA (NÃO PERSISTIDA)';
export const MEDIA_MAX_PDF_BYTES = 10 * 1024 * 1024; // 10 MiB
export const MEDIA_MAX_PAGES = 200;
export const MEDIA_MAX_OUTPUT_BYTES = 4 * 1024 * 1024; // 4 MiB
const PDF_MAGIC = Buffer.from('%PDF-', 'ascii');
const ASSET_ID_RE = /^asset-[a-f0-9]{16,64}$/;
const SHA256_RE = /^[a-f0-9]{64}$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/g;

const BASE14_FALLBACK_FONTS: ReadonlyArray< readonly [string, string] > = [
  ['/Helvetica', '/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf'],
  ['/Helvetica-Bold', '/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf'],
  ['/Helvetica-Oblique', '/usr/share/fonts/truetype/liberation/LiberationSans-Italic.ttf'],
  ['/Helvetica-BoldOblique', '/usr/share/fonts/truetype/liberation/LiberationSans-BoldItalic.ttf'],
  ['/LiberationSans-Regular', '/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf'],
  ['/Courier', '/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf'],
  ['/Courier-Bold', '/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf'],
  ['/LiberationMono-Regular', '/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf'],
  ['/Times-Roman', '/usr/share/fonts/truetype/liberation/LiberationSerif-Regular.ttf'],
  ['/Times-Bold', '/usr/share/fonts/truetype/liberation/LiberationSerif-Bold.ttf'],
];

export type MediaAssetOrigin = 'ORIGINAL' | 'SYNTHETIC';
export type MediaStorageStatus = 'PERSISTED' | 'EPHEMERAL' | 'FAILED';
export type MediaExtractorMode = 'REAL' | 'DEMO' | 'NONE';
export type MediaExtractionStatus =
  | 'COMPLETED'
  | 'PARTIAL'
  | 'UNAVAILABLE'
  | 'NOT_CONFIGURED'
  | 'FAILED';

export interface MediaExtractedPage {
  pageNumber: number;
  text: string;
  charCount: number;
  hasText: boolean;
}

export type PromotionGateId =
  | 'clearance_match'
  | 'integrity_verified'
  | 'storage_persisted'
  | 'four_eyes_attestation';

export interface PromotionGateResult {
  id: PromotionGateId;
  label: string;
  ok: boolean;
  code: string | null;
  detail: string;
}

export interface PromotionActorContext {
  actorId: string;
  authorized: boolean;
  maxRank: number;
}

export interface PromotionAttestation {
  attestorId: string;
  note?: string | null;
  recordedAt?: string | null;
}

export interface PromotionReadiness {
  promotionAllowed: false;
  primaryBlocker: string;
  httpStatus: 400 | 403 | 409;
  gates: PromotionGateResult[];
}

export interface MediaAssetRecord {
  assetId: string;
  filename: string;
  mediaKind: MediaKind;
  assetOrigin: MediaAssetOrigin;
  storageStatus: MediaStorageStatus;
  storageBackend: string;
  storageBadge: string;
  isEphemeral: boolean;
  isSynthetic: boolean;
  objectKey: string | null;
  sha256: string;
  byteSize: number;
  mimeVerified: string | null;
  classificationRank: number;
  receivedAt: string;
  createdBy: string;
  extractorMode: MediaExtractorMode;
  extractionStatus: MediaExtractionStatus;
  ocrStatus: MediaExtractionStatus | null;
  transcriptionStatus: MediaExtractionStatus | null;
  extractorName: string;
  extractorVersion: string;
  pageCount: number;
  extractedCharCount: number;
  errorCode: string | null;
  errorDetail: string | null;
  imageMetadata: MediaImageMetadata | null;
  audioMetadata: MediaAudioMetadata | null;
  videoMetadata: MediaVideoMetadata | null;
  segments: Array<{
    startSeconds: number | null;
    endSeconds: number | null;
    speakerLabel: string | null;
    text: string;
    confidence: number | null;
  }>;
  pages: MediaExtractedPage[];
  assetBadges: string[];
  extractionBadges: string[];
  badges: string[];
  eligibleForOperationalSearch: boolean;
  promotionAllowed: boolean;
  promotionBlockedReason: string;
  promotionReadiness: PromotionReadiness;
  jobId: string | null;
  jobStatus: string | null;
  jobError: string | null;
  finishedAt: string | null;
  deduplicated: boolean;
  provenance: {
    sourceAssetId: string;
    sha256: string;
    extractorName: string;
    extractorVersion: string;
    processedAt: string | null;
    byteSize: number;
    mimeVerified: string | null;
    notes: string;
  };
}

interface PreviewJobRecord {
  id: string;
  type: string;
  status: string;
  progress: number;
  createdBy: string;
  error: string | null;
  resultSummary: string | null;
  updatedAtMs: number;
  finishedAt: string | null;
}

interface MediaExtractionOutcome {
  extractorMode: MediaExtractorMode;
  extractionStatus: MediaExtractionStatus;
  extractorName: string;
  extractorVersion: string;
  pages: MediaExtractedPage[];
  pageCount: number;
  extractedCharCount: number;
  processedAt: string;
  errorCode: string | null;
  errorDetail: string | null;
}

export interface PdfExtractorPort {
  extract(assetId: string, pdfBytes: Buffer, expectedSha256: string): Promise<MediaExtractionOutcome>;
}

function sha256Hex(data: Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function sanitizeFilename(raw: unknown): string {
  const input = typeof raw === 'string' ? raw.trim() : 'documento.pdf';
  const base = input.replace(/\\/g, '/').split('/').pop() ?? '';
  const cleaned = base.replace(CONTROL_CHAR_RE, '').trim();
  if (!cleaned || cleaned === '.' || cleaned === '..') return 'documento.pdf';
  return cleaned.length > 180 ? `${cleaned.slice(0, 176)}.pdf` : cleaned;
}

function decodeBase64Media(raw: unknown): {
  ok: boolean;
  data?: Buffer;
  mediaKind?: MediaKind;
  status?: number;
  code?: string;
  message?: string;
} {
  if (typeof raw !== 'string' || !raw.trim()) {
    return { ok: false, status: 400, code: 'EMPTY_MEDIA', message: 'Conteúdo de mídia em base64 ausente.' };
  }
  let cleaned = raw.trim().replace(/\s+/g, '');
  if (cleaned.startsWith('data:')) {
    const commaIdx = cleaned.indexOf(',');
    if (commaIdx < 0) {
      return { ok: false, status: 400, code: 'INVALID_BASE64', message: 'Data URI base64 inválida.' };
    }
    const header = cleaned.slice(0, commaIdx).toLowerCase();
    if (!header.includes(';base64')) {
      return { ok: false, status: 400, code: 'INVALID_BASE64', message: 'Codificação base64 obrigatória.' };
    }
    cleaned = cleaned.slice(commaIdx + 1);
  }
  if (!cleaned) {
    return { ok: false, status: 400, code: 'EMPTY_MEDIA', message: 'Conteúdo de mídia vazio.' };
  }
  const maxB64Len = Math.ceil(MEDIA_MAX_PDF_BYTES / 3) * 4;
  if (cleaned.length > maxB64Len) {
    return {
      ok: false,
      status: 413,
      code: 'MEDIA_TOO_LARGE',
      message: `Ficheiro excede o limite máximo permitido (${MEDIA_MAX_PDF_BYTES} bytes).`,
    };
  }
  if (cleaned.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(cleaned)) {
    return { ok: false, status: 400, code: 'INVALID_BASE64', message: 'Conteúdo base64 malformado.' };
  }
  const data = Buffer.from(cleaned, 'base64');
  if (data.length === 0) {
    return { ok: false, status: 400, code: 'EMPTY_MEDIA', message: 'Ficheiro de mídia vazio.' };
  }
  if (data.length > MEDIA_MAX_PDF_BYTES) {
    return {
      ok: false,
      status: 413,
      code: 'MEDIA_TOO_LARGE',
      message: `Ficheiro excede o limite máximo permitido (${MEDIA_MAX_PDF_BYTES} bytes).`,
    };
  }
  const mediaKind = detectMediaKindByMagic(data);
  if (!mediaKind) {
    const looksLikeFakePdf = data.length > 0 && !data.subarray(0, PDF_MAGIC.length).equals(PDF_MAGIC);
    return {
      ok: false,
      status: 415,
      code: looksLikeFakePdf ? 'UNSUPPORTED_MEDIA_FORMAT' : 'INVALID_PDF_MAGIC',
      message: 'Assinatura binária não suportada: esperado PDF, JPEG, PNG, WEBP, TIFF, WAV, MP3, OGG, FLAC, M4A, MP4, WEBM, MKV ou MOV.',
    };
  }
  return { ok: true, data, mediaKind };
}

class EphemeralLocalBlobStore {
  private readonly baseDir: string;

  constructor(baseDir?: string) {
    const root = baseDir ?? path.join(os.tmpdir(), 'sinse-media-ephemeral-preview');
    fs.mkdirSync(root, { recursive: true });
    this.baseDir = fs.realpathSync(root);
  }

  public get rootDir(): string {
    return this.baseDir;
  }

  private resolveConfined(objectKey: string): string {
    const parts = objectKey.split('/');
    if (parts.length !== 2 || !SHA256_RE.test(parts[1]) || parts[0] !== parts[1].slice(0, 2)) {
      throw new Error('INVALID_OBJECT_KEY');
    }
    const parentDir = path.resolve(this.baseDir, parts[0]);
    if (!parentDir.startsWith(this.baseDir + path.sep)) {
      throw new Error('PATH_TRAVERSAL_BLOCKED');
    }
    const resolved = path.resolve(parentDir, parts[1]);
    if (!resolved.startsWith(this.baseDir + path.sep)) {
      throw new Error('PATH_TRAVERSAL_BLOCKED');
    }
    return resolved;
  }

  public exists(sha256: string): boolean {
    if (!SHA256_RE.test(sha256)) return false;
    const objectKey = `${sha256.slice(0, 2)}/${sha256}`;
    try {
      const target = this.resolveConfined(objectKey);
      return fs.existsSync(target);
    } catch {
      return false;
    }
  }

  public delete(objectKey: string): boolean {
    try {
      const target = this.resolveConfined(objectKey);
      if (!fs.existsSync(target)) return false;
      fs.unlinkSync(target);
      return true;
    } catch {
      return false;
    }
  }

  public async withSha256Lock<T>(
    sha256: string,
    fn: () => Promise<T>,
    options?: { timeoutMs?: number },
  ): Promise<T> {
    if (!SHA256_RE.test(sha256)) {
      throw new Error('INVALID_SHA256');
    }
    const timeoutMs = Math.max(50, options?.timeoutMs ?? 30_000);
    const lockDir = path.join(this.baseDir, '.locks');
    fs.mkdirSync(lockDir, { recursive: true });
    const lockPath = path.join(lockDir, `${sha256}.lock`);
    const deadline = Date.now() + timeoutMs;
    let fd: number | null = null;

    while (fd === null) {
      try {
        fd = fs.openSync(lockPath, 'wx', 0o600);
        fs.writeSync(fd, `${process.pid}:${Date.now()}\n`);
      } catch (err) {
        const code = (err as { code?: string }).code;
        if (code !== 'EEXIST') throw err;
        try {
          const stat = fs.statSync(lockPath);
          const staleAgeMs = Math.max(timeoutMs, 60_000);
          if (Date.now() - stat.mtimeMs > staleAgeMs) {
            fs.unlinkSync(lockPath);
            continue;
          }
        } catch {
          continue;
        }
        if (Date.now() >= deadline) {
          throw new Error('MEDIA_INGEST_TIMEOUT');
        }
        await new Promise((resolve) => setTimeout(resolve, 15));
      }
    }

    try {
      return await fn();
    } finally {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close error
      }
      try {
        if (fs.existsSync(lockPath)) fs.unlinkSync(lockPath);
      } catch {
        // ignore unlink error
      }
    }
  }

  public putVerified(data: Buffer, expectedSha256: string): { objectKey: string; sha256: string; byteSize: number } {
    const actualSha = sha256Hex(data);
    if (actualSha !== expectedSha256) {
      throw new Error('SHA256_MISMATCH');
    }
    const objectKey = `${actualSha.slice(0, 2)}/${actualSha}`;
    const target = this.resolveConfined(objectKey);
    const parent = path.dirname(target);
    fs.mkdirSync(parent, { recursive: true });
    const tmpName = `.sinse-tmp-${process.pid}-${crypto.randomUUID()}`;
    const tmpPath = path.join(parent, tmpName);
    try {
      const fd = fs.openSync(tmpPath, 'w', 0o600);
      try {
        fs.writeSync(fd, data);
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      fs.renameSync(tmpPath, target);
    } catch (err) {
      try {
        if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
      } catch {
        // ignore cleanup error
      }
      throw err;
    }

    // Mandatory read-back verification before reporting even EPHEMERAL storage success.
    const readBack = fs.readFileSync(target);
    const readBackSha = sha256Hex(readBack);
    if (readBack.length !== data.length || readBackSha !== expectedSha256) {
      throw new Error('READ_BACK_SHA256_MISMATCH');
    }
    return { objectKey, sha256: readBackSha, byteSize: readBack.length };
  }

  public countStoredFiles(): number {
    let count = 0;
    if (!fs.existsSync(this.baseDir)) return 0;
    for (const entry of fs.readdirSync(this.baseDir, { withFileTypes: true })) {
      if (!entry.isDirectory() || entry.name === '.locks') continue;
      const sub = path.join(this.baseDir, entry.name);
      for (const file of fs.readdirSync(sub, { withFileTypes: true })) {
        if (file.isFile() && !file.name.startsWith('.sinse-tmp-')) {
          count += 1;
        }
      }
    }
    return count;
  }
}

class GhostscriptPreviewExtractor implements PdfExtractorPort {
  private readonly gsBin: string;
  private readonly timeoutMs: number;

  constructor(gsBin = '/usr/bin/gs', timeoutMs = 15000) {
    this.gsBin = gsBin;
    this.timeoutMs = timeoutMs;
  }

  private minimalEnv(workDir: string): NodeJS.ProcessEnv {
    return {
      PATH: '/usr/bin:/bin',
      HOME: workDir,
      TMPDIR: workDir,
      XDG_CACHE_HOME: workDir,
      LC_ALL: 'C.UTF-8',
    };
  }

  private async detectVersion(workDir: string): Promise<string | null> {
    if (!fs.existsSync(this.gsBin)) return null;
    try {
      const { stdout } = await execFileAsync(this.gsBin, ['--version'], {
        timeout: 5000,
        env: this.minimalEnv(workDir),
        maxBuffer: 64 * 1024,
      });
      const version = String(stdout ?? '').trim();
      return version ? version.slice(0, 64) : null;
    } catch {
      return null;
    }
  }

  private writeFallbackFontmap(workDir: string): string[] {
    const lines: string[] = [];
    const fontDirs = new Set<string>();
    for (const [alias, ttfPath] of BASE14_FALLBACK_FONTS) {
      if (fs.existsSync(ttfPath)) {
        lines.push(`${alias} (${ttfPath}) ;`);
        fontDirs.add(path.dirname(ttfPath));
      }
    }
    if (lines.length === 0) return [];
    fs.writeFileSync(path.join(workDir, 'Fontmap.GS'), `${lines.join('\n')}\n`, 'utf8');
    const args = [`-I${workDir}`];
    if (fontDirs.size > 0) {
      args.push(`-sFONTPATH=${Array.from(fontDirs).join(':')}`);
    }
    return args;
  }

  public async extract(
    _assetId: string,
    pdfBytes: Buffer,
    expectedSha256: string,
  ): Promise<MediaExtractionOutcome> {
    const processedAt = new Date().toISOString();
    const preSha = sha256Hex(pdfBytes);
    if (preSha !== expectedSha256) {
      throw new Error('READ_BACK_SHA256_MISMATCH');
    }

    const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinse-node-gs-'));
    try {
      const version = await this.detectVersion(workDir);
      if (!version) {
        return {
          extractorMode: 'NONE',
          extractionStatus: 'NOT_CONFIGURED',
          extractorName: 'ghostscript-txtwrite',
          extractorVersion: 'unavailable',
          pages: [],
          pageCount: 0,
          extractedCharCount: 0,
          processedAt,
          errorCode: 'GS_NOT_INSTALLED',
          errorDetail: 'Ghostscript não está disponível neste ambiente.',
        };
      }

      const inputPath = path.join(workDir, 'input.pdf');
      fs.writeFileSync(inputPath, pdfBytes, { mode: 0o600 });
      const fontArgs = this.writeFallbackFontmap(workDir);
      const outPattern = path.join(workDir, 'page-%06d.txt');
      const args = [
        '-dSAFER',
        '-dBATCH',
        '-dNOPAUSE',
        '-dQUIET',
        `-dLastPage=${MEDIA_MAX_PAGES + 1}`,
        ...fontArgs,
        '-sDEVICE=txtwrite',
        `-sOutputFile=${outPattern}`,
        inputPath,
      ];

      try {
        await execFileAsync(this.gsBin, args, {
          cwd: workDir,
          env: this.minimalEnv(workDir),
          timeout: this.timeoutMs,
          maxBuffer: 1024 * 1024,
        });
      } catch (err) {
        const execErr = err as { killed?: boolean; code?: number | string };
        const postErrSha = sha256Hex(fs.readFileSync(inputPath));
        if (postErrSha !== expectedSha256) {
          throw new Error('READ_BACK_SHA256_MISMATCH');
        }
        if (execErr.killed) {
          return {
            extractorMode: 'REAL',
            extractionStatus: 'FAILED',
            extractorName: 'ghostscript-txtwrite',
            extractorVersion: version,
            pages: [],
            pageCount: 0,
            extractedCharCount: 0,
            processedAt,
            errorCode: 'GS_TIMEOUT',
            errorDetail: `Extracção excedeu o timeout de ${this.timeoutMs / 1000}s.`,
          };
        }
        return {
          extractorMode: 'REAL',
          extractionStatus: 'FAILED',
          extractorName: 'ghostscript-txtwrite',
          extractorVersion: version,
          pages: [],
          pageCount: 0,
          extractedCharCount: 0,
          processedAt,
          errorCode: 'GS_NONZERO_EXIT',
          errorDetail: 'Ghostscript terminou com erro ao processar o PDF.',
        };
      }

      // Post-extraction read-back integrity guard
      const postSha = sha256Hex(fs.readFileSync(inputPath));
      if (postSha !== expectedSha256) {
        throw new Error('READ_BACK_SHA256_MISMATCH');
      }

      const pageFiles = fs
        .readdirSync(workDir)
        .filter((name) => /^page-\d{6}\.txt$/.test(name))
        .sort();

      if (pageFiles.length > MEDIA_MAX_PAGES) {
        return {
          extractorMode: 'REAL',
          extractionStatus: 'FAILED',
          extractorName: 'ghostscript-txtwrite',
          extractorVersion: version,
          pages: [],
          pageCount: pageFiles.length,
          extractedCharCount: 0,
          processedAt,
          errorCode: 'PDF_TOO_MANY_PAGES',
          errorDetail: `PDF excede o limite máximo de ${MEDIA_MAX_PAGES} páginas.`,
        };
      }

      if (pageFiles.length === 0) {
        return {
          extractorMode: 'REAL',
          extractionStatus: 'FAILED',
          extractorName: 'ghostscript-txtwrite',
          extractorVersion: version,
          pages: [],
          pageCount: 0,
          extractedCharCount: 0,
          processedAt,
          errorCode: 'MALFORMED_PDF',
          errorDetail: 'PDF inválido, corrompido ou truncado (nenhuma página processada).',
        };
      }

      const pages: MediaExtractedPage[] = [];
      let totalOutputBytes = 0;
      let totalChars = 0;
      let pagesWithText = 0;

      for (let i = 0; i < pageFiles.length; i += 1) {
        const raw = fs.readFileSync(path.join(workDir, pageFiles[i]));
        totalOutputBytes += raw.length;
        if (totalOutputBytes > MEDIA_MAX_OUTPUT_BYTES) {
          return {
            extractorMode: 'REAL',
            extractionStatus: 'FAILED',
            extractorName: 'ghostscript-txtwrite',
            extractorVersion: version,
            pages: [],
            pageCount: pageFiles.length,
            extractedCharCount: totalChars,
            processedAt,
            errorCode: 'EXTRACTION_OUTPUT_TOO_LARGE',
            errorDetail: `Saída extraída excede o limite de ${MEDIA_MAX_OUTPUT_BYTES} bytes.`,
          };
        }
        const text = raw.toString('utf8').replace(/\u00a0/g, ' ');
        const hasText = text.trim().length > 0;
        if (hasText) pagesWithText += 1;
        totalChars += text.length;
        pages.push({
          pageNumber: i + 1,
          text,
          charCount: text.length,
          hasText,
        });
      }

      if (pagesWithText === 0) {
        return {
          extractorMode: 'NONE',
          extractionStatus: 'NOT_CONFIGURED',
          extractorName: 'ocr-unconfigured',
          extractorVersion: 'not-configured',
          pages,
          pageCount: pages.length,
          extractedCharCount: 0,
          processedAt,
          errorCode: 'OCR_NOT_CONFIGURED',
          errorDetail: 'Nenhuma camada de texto nativo encontrada e motor de OCR não está configurado.',
        };
      }

      return {
        extractorMode: 'REAL',
        extractionStatus: pagesWithText === pages.length ? 'COMPLETED' : 'PARTIAL',
        extractorName: 'ghostscript-txtwrite',
        extractorVersion: version,
        pages,
        pageCount: pages.length,
        extractedCharCount: totalChars,
        processedAt,
        errorCode: null,
        errorDetail: null,
      };
    } finally {
      try {
        fs.rmSync(workDir, { recursive: true, force: true });
      } catch {
        // ignore temp dir cleanup failure
      }
    }
  }
}

export function isEligibleForOperationalSearch(
  assetOrigin: MediaAssetOrigin,
  storageStatus: MediaStorageStatus,
  extractorMode: MediaExtractorMode,
): boolean {
  if (assetOrigin === 'SYNTHETIC') return false;
  if (storageStatus === 'FAILED') return false;
  if (extractorMode === 'DEMO') return false;
  return true;
}

const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;

function normalizeActorId(value: string | null | undefined): string {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

/**
 * Pure single-source-of-truth promotion readiness contract.
 * Deterministic gate precedence shared by ingest, GET /api/media*, and POST /api/media/:assetId/promote:
 *   1. clearance_match (403)
 *   2. integrity_verified (409)
 *   3. storage_persisted (409)
 *   4. four_eyes_attestation (409)
 * Client-supplied `humanValidated` flags are never accepted here; only verifiable server attestations count,
 * and self-approval (`attestorId === actorId` or `attestorId === ownerId`) is strictly rejected.
 */
function isValidClassificationRank(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 4;
}

export function evaluatePromotionReadiness(
  asset: Pick<MediaAssetRecord, 'storageStatus' | 'sha256' | 'byteSize' | 'classificationRank' | 'createdBy'>,
  actor: PromotionActorContext,
  attestations: ReadonlyArray<PromotionAttestation> = [],
  requestedClassificationRank?: number,
): PromotionReadiness {
  const actorNorm = normalizeActorId(actor.actorId);
  const ownerNorm = normalizeActorId(asset.createdBy);
  const targetRank =
    requestedClassificationRank === undefined
      ? asset.classificationRank
      : requestedClassificationRank;
  const targetRankValid = isValidClassificationRank(targetRank);

  const clearanceGate: PromotionGateResult = !actor.authorized
    ? {
        id: 'clearance_match',
        label: 'Autorização & credenciação',
        ok: false,
        code: 'PROMOTION_UNAUTHORIZED',
        detail: 'Actor não autorizado para promover activos de mídia.',
      }
    : !targetRankValid
      ? {
          id: 'clearance_match',
          label: 'Autorização & credenciação',
          ok: false,
          code: 'INVALID_PROMOTION_PAYLOAD',
          detail: 'requestedClassificationRank deve ser um inteiro entre 1 e 4.',
        }
      : targetRank < asset.classificationRank
        ? {
            id: 'clearance_match',
            label: 'Autorização & credenciação',
            ok: false,
            code: 'PROMOTION_CLASSIFICATION_DOWNGRADE_FORBIDDEN',
            detail: 'Promoção bloqueada: rebaixamento de classificação não permitido.',
          }
        : actor.maxRank < targetRank
          ? {
              id: 'clearance_match',
              label: 'Autorização & credenciação',
              ok: false,
              code: 'PROMOTION_CLEARANCE_INSUFFICIENT',
              detail: 'Credenciação insuficiente para promover este activo classificado.',
            }
          : {
              id: 'clearance_match',
              label: 'Autorização & credenciação',
              ok: true,
              code: null,
              detail: 'Credenciação compatível com a classificação do activo.',
            };

  const integrityOk =
    typeof asset.sha256 === 'string' &&
    SHA256_HEX_RE.test(asset.sha256) &&
    Number.isFinite(asset.byteSize) &&
    asset.byteSize > 0;
  const integrityGate: PromotionGateResult = integrityOk
    ? {
        id: 'integrity_verified',
        label: 'Integridade SHA-256',
        ok: true,
        code: null,
        detail: 'Resumo SHA-256 e dimensão do activo válidos.',
      }
    : {
        id: 'integrity_verified',
        label: 'Integridade SHA-256',
        ok: false,
        code: 'PROMOTION_INTEGRITY_FAILED',
        detail: 'Integridade SHA-256 ou tamanho do activo não verificado.',
      };

  const storageGate: PromotionGateResult =
    asset.storageStatus === 'PERSISTED'
      ? {
          id: 'storage_persisted',
          label: 'Armazenamento persistente',
          ok: true,
          code: null,
          detail: 'Armazenamento persistente confirmado.',
        }
      : {
          id: 'storage_persisted',
          label: 'Armazenamento persistente',
          ok: false,
          code: 'PROMOTION_REQUIRES_PERSISTED_STORAGE',
          detail: 'Promoção bloqueada: requer armazenamento persistente confirmado (read-back).',
        };

  const nonEmptyAttestations = attestations.filter(
    (att) => normalizeActorId(att.attestorId).length > 0,
  );
  const hasIndependentAttestation = nonEmptyAttestations.some((att) => {
    const attestorNorm = normalizeActorId(att.attestorId);
    return attestorNorm !== actorNorm && attestorNorm !== ownerNorm;
  });

  const fourEyesGate: PromotionGateResult =
    nonEmptyAttestations.length === 0
      ? {
          id: 'four_eyes_attestation',
          label: 'Atestação humana independente (4 olhos)',
          ok: false,
          code: 'PROMOTION_REQUIRES_HUMAN_VALIDATION',
          detail: 'Promoção requer atestação humana registada no servidor.',
        }
      : !hasIndependentAttestation
        ? {
            id: 'four_eyes_attestation',
            label: 'Atestação humana independente (4 olhos)',
            ok: false,
            code: 'PROMOTION_SELF_APPROVAL_FORBIDDEN',
            detail:
              'Auto-aprovação bloqueada: o atestador deve ser distinto do remetente e do requerente.',
          }
        : {
            id: 'four_eyes_attestation',
            label: 'Atestação humana independente (4 olhos)',
            ok: true,
            code: null,
            detail: 'Atestação humana independente verificada no servidor.',
          };

  const gates: PromotionGateResult[] = [
    clearanceGate,
    integrityGate,
    storageGate,
    fourEyesGate,
  ];
  const firstFailed = gates.find((g) => !g.ok);

  return {
    promotionAllowed: false,
    primaryBlocker: firstFailed?.code ?? 'PROMOTION_NOT_ENABLED_IN_STAGE_1',
    httpStatus:
      firstFailed?.code === 'INVALID_PROMOTION_PAYLOAD'
        ? 400
        : firstFailed?.id === 'clearance_match'
          ? 403
          : 409,
    gates,
  };
}

function storageBadgeForStatus(storageStatus: MediaStorageStatus): string {
  if (storageStatus === 'EPHEMERAL') return EPHEMERAL_STORAGE_BADGE;
  if (storageStatus === 'PERSISTED') return 'PERSISTIDO (VERIFICADO)';
  return 'ARMAZENAMENTO INDISPONÍVEL';
}

function mapExtractionToJobStatus(
  status: MediaExtractionStatus,
): 'completed' | 'partial' | 'unavailable' | 'failed' {
  if (status === 'COMPLETED') return 'completed';
  if (status === 'PARTIAL') return 'partial';
  if (status === 'NOT_CONFIGURED' || status === 'UNAVAILABLE') return 'unavailable';
  return 'failed';
}

function deriveBadges(
  assetOrigin: MediaAssetOrigin,
  storageStatus: MediaStorageStatus,
  extractionStatus: MediaExtractionStatus,
): { assetBadges: string[]; extractionBadges: string[]; badges: string[] } {
  const assetBadges: string[] = [];
  if (assetOrigin === 'SYNTHETIC') {
    assetBadges.push('FICTÍCIO');
  }
  if (storageStatus === 'EPHEMERAL') {
    assetBadges.push('TEMPORÁRIO');
  } else if (storageStatus === 'FAILED') {
    assetBadges.push('INDISPONÍVEL');
  }
  const extractionBadges: string[] = [];
  if (
    extractionStatus === 'NOT_CONFIGURED' ||
    extractionStatus === 'UNAVAILABLE' ||
    extractionStatus === 'FAILED'
  ) {
    extractionBadges.push('INDISPONÍVEL');
  }
  const storageBadge = storageBadgeForStatus(storageStatus);
  const badges = Array.from(new Set([storageBadge, ...assetBadges, ...extractionBadges]));
  return { assetBadges, extractionBadges, badges };
}

const ALLOWED_INGEST_KEYS = new Set([
  'filename',
  'contentBase64',
  'assetOrigin',
  'classificationRank',
]);
const ALLOWED_PROMOTE_KEYS = new Set([
  'humanValidated',
  'validationNote',
  'requestedClassificationRank',
]);
const TERMINAL_JOB_STATUSES = new Set([
  'completed',
  'partial',
  'unavailable',
  'failed',
  'cancelled',
]);

interface SharedMediaState {
  version: 1;
  bySha256: Record<string, string>;
  byAssetId: Record<string, MediaAssetRecord>;
  humanValidations: Record<string, string>;
}

const STATE_SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));

function emptySharedState(): SharedMediaState {
  return {
    version: 1,
    bySha256: {},
    byAssetId: {},
    humanValidations: {},
  };
}

function validateSharedState(parsed: unknown): SharedMediaState | null {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  const obj = parsed as Record<string, unknown>;
  if (obj.version !== 1) return null;
  if (
    !obj.bySha256 || typeof obj.bySha256 !== 'object' || Array.isArray(obj.bySha256) ||
    !obj.byAssetId || typeof obj.byAssetId !== 'object' || Array.isArray(obj.byAssetId) ||
    !obj.humanValidations || typeof obj.humanValidations !== 'object' || Array.isArray(obj.humanValidations)
  ) {
    return null;
  }
  const rawAssets = obj.byAssetId as Record<string, unknown>;
  const cleanAssets: Record<string, MediaAssetRecord> = {};
  for (const [k, v] of Object.entries(rawAssets)) {
    if (v && typeof v === 'object' && !Array.isArray(v) && typeof (v as { assetId?: unknown }).assetId === 'string') {
      cleanAssets[k] = v as MediaAssetRecord;
    }
  }
  const cleanSha: Record<string, string> = {};
  for (const [k, v] of Object.entries(obj.bySha256 as Record<string, unknown>)) {
    if (typeof v === 'string' && Object.prototype.hasOwnProperty.call(cleanAssets, v)) {
      cleanSha[k] = v;
    }
  }
  const cleanVals: Record<string, string> = {};
  for (const [k, v] of Object.entries(obj.humanValidations as Record<string, unknown>)) {
    if (typeof v === 'string' && v.trim()) {
      cleanVals[k] = v.trim();
    }
  }
  return {
    version: 1,
    bySha256: cleanSha,
    byAssetId: cleanAssets,
    humanValidations: cleanVals,
  };
}

export class MediaPreviewService {
  public readonly blobStore: EphemeralLocalBlobStore;
  private readonly extractor: PdfExtractorPort;
  private readonly imageLimits: ImageLimits;
  private readonly audioLimits: AudioLimits;
  private readonly videoLimits: VideoLimits;
  private readonly maxWaitMs: number;
  private readonly stateDir: string;
  private readonly statePath: string;
  private readonly stateBackupPath: string;
  private readonly stateLockPath: string;
  private readonly inFlight = new Map<string, Promise<MediaAssetRecord>>();
  private readonly fallbackJobs = new Map<string, PreviewJobRecord>();

  constructor(options?: {
    blobDir?: string;
    extractor?: PdfExtractorPort;
    imageLimits?: Partial<ImageLimits>;
    audioLimits?: Partial<AudioLimits>;
    videoLimits?: Partial<VideoLimits>;
    maxWaitMs?: number;
  }) {
    this.blobStore = new EphemeralLocalBlobStore(options?.blobDir);
    this.extractor = options?.extractor ?? new GhostscriptPreviewExtractor();
    this.imageLimits = { ...DEFAULT_IMAGE_LIMITS, ...options?.imageLimits };
    this.audioLimits = { ...DEFAULT_AUDIO_LIMITS, ...options?.audioLimits };
    this.videoLimits = { ...DEFAULT_VIDEO_LIMITS, ...options?.videoLimits };
    this.maxWaitMs = Math.max(50, options?.maxWaitMs ?? 30_000);
    this.stateDir = path.join(this.blobStore.rootDir, '.locks');
    this.statePath = path.join(this.stateDir, 'state.json');
    this.stateBackupPath = path.join(this.stateDir, 'state.json.bak');
    this.stateLockPath = path.join(this.stateDir, 'state.lock');
  }

  private withStateLockSync<T>(createDir: boolean, fn: () => T): T {
    if (!createDir && !fs.existsSync(this.stateDir)) {
      return fn();
    }
    fs.mkdirSync(this.stateDir, { recursive: true });
    const deadline = Date.now() + this.maxWaitMs;
    let fd: number | null = null;
    while (fd === null) {
      try {
        fd = fs.openSync(this.stateLockPath, 'wx', 0o600);
        fs.writeSync(fd, `${process.pid}:${Date.now()}\n`);
      } catch (err) {
        const code = (err as { code?: string }).code;
        if (code !== 'EEXIST') throw err;
        try {
          const stat = fs.statSync(this.stateLockPath);
          const staleAgeMs = Math.max(this.maxWaitMs, 60_000);
          if (Date.now() - stat.mtimeMs > staleAgeMs) {
            fs.unlinkSync(this.stateLockPath);
            continue;
          }
        } catch {
          continue;
        }
        if (Date.now() >= deadline) {
          throw new Error('MEDIA_INGEST_TIMEOUT');
        }
        Atomics.wait(STATE_SLEEP_BUF, 0, 0, 10);
      }
    }
    try {
      return fn();
    } finally {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close error
      }
      try {
        if (fs.existsSync(this.stateLockPath)) fs.unlinkSync(this.stateLockPath);
      } catch {
        // ignore unlink error
      }
    }
  }

  private tryLoadStateFile(filePath: string): SharedMediaState | null {
    if (!fs.existsSync(filePath)) return null;
    try {
      const raw = fs.readFileSync(filePath, 'utf8');
      if (!raw.trim()) return null;
      return validateSharedState(JSON.parse(raw));
    } catch {
      return null;
    }
  }

  private readStateUnlocked(): SharedMediaState {
    const primary = this.tryLoadStateFile(this.statePath);
    if (primary) return primary;
    const backup = this.tryLoadStateFile(this.stateBackupPath);
    if (backup) {
      try {
        this.writeStateAtomicUnlocked(backup, false);
      } catch {
        // keep serving recovered backup state even if repair write fails
      }
      return backup;
    }
    return emptySharedState();
  }

  private writeStateAtomicUnlocked(state: SharedMediaState, updateBackup = true): void {
    fs.mkdirSync(this.stateDir, { recursive: true });
    const payload = Buffer.from(JSON.stringify(state), 'utf8');
    const tmpPath = path.join(this.stateDir, `.sinse-idx-${process.pid}-${crypto.randomUUID()}`);
    try {
      const fd = fs.openSync(tmpPath, 'w', 0o600);
      try {
        fs.writeSync(fd, payload);
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      fs.renameSync(tmpPath, this.statePath);
    } catch (err) {
      try {
        if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
      } catch {
        // ignore cleanup error
      }
      throw err;
    }
    if (updateBackup) {
      const bakTmp = path.join(this.stateDir, `.sinse-bak-${process.pid}-${crypto.randomUUID()}`);
      try {
        const bakFd = fs.openSync(bakTmp, 'w', 0o600);
        try {
          fs.writeSync(bakFd, payload);
          fs.fsyncSync(bakFd);
        } finally {
          fs.closeSync(bakFd);
        }
        fs.renameSync(bakTmp, this.stateBackupPath);
      } catch {
        try {
          if (fs.existsSync(bakTmp)) fs.unlinkSync(bakTmp);
        } catch {
          // ignore backup cleanup error
        }
      }
    }
  }

  private lookupBySha256(sha256: string): MediaAssetRecord | null {
    return this.withStateLockSync(false, () => {
      const state = this.readStateUnlocked();
      const existingId = state.bySha256[sha256];
      if (!existingId) return null;
      const found = state.byAssetId[existingId];
      return found ? { ...found } : null;
    });
  }

  private lookupByAssetId(assetId: string): MediaAssetRecord | null {
    return this.withStateLockSync(false, () => {
      const state = this.readStateUnlocked();
      const found = state.byAssetId[assetId];
      return found ? { ...found } : null;
    });
  }

  private resolveLiveJobState(
    record: MediaAssetRecord,
    repo?: CoreRepository | null,
  ): { jobStatus: string | null; jobError: string | null; finishedAt: string | null } {
    if (record.jobId) {
      if (repo) {
        const live = repo.getJob(record.jobId);
        if (live) {
          return {
            jobStatus: live.status,
            jobError: live.error ?? null,
            finishedAt: live.finishedAt ?? null,
          };
        }
      } else {
        const liveFallback = this.fallbackJobs.get(record.jobId);
        if (liveFallback) {
          return {
            jobStatus: liveFallback.status,
            jobError: liveFallback.error,
            finishedAt: liveFallback.finishedAt ?? null,
          };
        }
      }
    }
    return {
      jobStatus: record.jobStatus,
      jobError: record.jobError,
      finishedAt: record.finishedAt ?? null,
    };
  }

  public recordHumanValidation(
    assetId: string,
    validatorActor: string,
    _note?: string,
  ): void {
    if (!ASSET_ID_RE.test(assetId)) {
      throw new Error('MEDIA_NOT_FOUND');
    }
    const cleanActor = validatorActor.trim();
    if (!cleanActor) {
      throw new Error('INVALID_VALIDATOR');
    }
    this.withStateLockSync(true, () => {
      const state = this.readStateUnlocked();
      if (!Object.prototype.hasOwnProperty.call(state.byAssetId, assetId)) {
        throw new Error('MEDIA_NOT_FOUND');
      }
      state.humanValidations[assetId] = cleanActor;
      this.writeStateAtomicUnlocked(state);
    });
  }

  public getHumanValidator(assetId: string): string | null {
    if (!ASSET_ID_RE.test(assetId)) return null;
    return this.withStateLockSync(false, () => {
      const state = this.readStateUnlocked();
      return state.humanValidations[assetId] ?? null;
    });
  }

  public getHumanAttestations(assetId: string): PromotionAttestation[] {
    const validator = this.getHumanValidator(assetId);
    return validator ? [{ attestorId: validator }] : [];
  }

  private resolveActorContext(
    assetOwnerId: string,
    actor?: PromotionActorContext,
  ): PromotionActorContext {
    if (actor) return actor;
    return {
      actorId: assetOwnerId,
      authorized: true,
      maxRank: 1,
    };
  }

  private attachPromotionReadiness(
    record: MediaAssetRecord,
    actor?: PromotionActorContext,
  ): MediaAssetRecord {
    const readiness = evaluatePromotionReadiness(
      record,
      this.resolveActorContext(record.createdBy, actor),
      this.getHumanAttestations(record.assetId),
    );
    return {
      ...record,
      promotionAllowed: readiness.promotionAllowed,
      promotionBlockedReason: readiness.primaryBlocker,
      promotionReadiness: readiness,
    };
  }

  public getFallbackJob(jobId: string): PreviewJobRecord | null {
    const found = this.fallbackJobs.get(jobId);
    return found ? { ...found } : null;
  }

  public reconcileStaleJobs(
    repo: CoreRepository | null,
    options?: { maxAgeSeconds?: number; reason?: string },
  ): Array<{ id: string; status: string; error: string | null; finishedAt: string | null }> {
    const maxAgeSeconds = Math.max(0, options?.maxAgeSeconds ?? 300);
    const reason = options?.reason ?? 'STALE_JOB_RECOVERED';
    if (repo && typeof repo.reconcileStaleJobs === 'function') {
      return repo
        .reconcileStaleJobs({ maxAgeMs: maxAgeSeconds * 1000, error: reason })
        .map((job) => ({
          id: job.id,
          status: job.status,
          error: job.error ?? null,
          finishedAt: job.finishedAt ?? null,
        }));
    }
    const cutoff = Date.now() - maxAgeSeconds * 1000;
    const recovered: Array<{ id: string; status: string; error: string | null; finishedAt: string | null }> = [];
    for (const job of this.fallbackJobs.values()) {
      if ((job.status === 'queued' || job.status === 'running') && job.updatedAtMs <= cutoff) {
        const finishedAt = new Date().toISOString();
        job.status = 'failed';
        job.progress = 100;
        job.error = reason;
        job.updatedAtMs = Date.now();
        job.finishedAt = finishedAt;
        recovered.push({ id: job.id, status: job.status, error: job.error, finishedAt });
      }
    }
    return recovered;
  }

  public getAsset(
    assetId: string,
    repo?: CoreRepository | null,
    actor?: PromotionActorContext,
  ): MediaAssetRecord | null {
    if (!ASSET_ID_RE.test(assetId)) return null;
    const found = this.lookupByAssetId(assetId);
    if (!found) return null;
    const live = this.resolveLiveJobState(found, repo);
    return this.attachPromotionReadiness({ ...found, ...live, deduplicated: false }, actor);
  }

  public listAssets(
    repo?: CoreRepository | null,
    actor?: PromotionActorContext,
  ): MediaAssetRecord[] {
    const entries = this.withStateLockSync(false, () => {
      const state = this.readStateUnlocked();
      return Object.values(state.byAssetId).map((rec) => ({ ...rec }));
    });
    return entries
      .sort((a, b) => b.receivedAt.localeCompare(a.receivedAt))
      .map((entry) => {
        const live = this.resolveLiveJobState(entry, repo);
        return this.attachPromotionReadiness({ ...entry, ...live, deduplicated: false }, actor);
      });
  }

  private async awaitWithTimeout<T>(promise: Promise<T>): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([
        promise,
        new Promise<T>((_resolve, reject) => {
          timer = setTimeout(() => reject(new Error('MEDIA_INGEST_TIMEOUT')), this.maxWaitMs);
        }),
      ]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  public async ingest(params: {
    filename: string;
    pdfBytes: Buffer;
    actor: string;
    ip: string;
    assetOrigin: MediaAssetOrigin;
    classificationRank: number;
    store: SecurityStore;
    repo: CoreRepository | null;
    actorAuthorized?: boolean;
    actorMaxRank?: number;
  }): Promise<MediaAssetRecord> {
    const actorContext: PromotionActorContext = {
      actorId: params.actor,
      authorized: params.actorAuthorized ?? true,
      maxRank: params.actorMaxRank ?? 1,
    };
    const sha256 = sha256Hex(params.pdfBytes);
    const existing = this.lookupBySha256(sha256);
    if (existing) {
      params.store.recordAuditFailClosed({
        event: 'MEDIA_DUPLICATE_DETECTED',
        actor: params.actor,
        outcome: 'ALLOWED',
        ip: params.ip,
        detail: `[asset=${existing.assetId}] Submissão duplicada deduplicada (sha256=${sha256}, filename=${params.filename}).`,
      });
      const live = this.resolveLiveJobState(existing, params.repo);
      return this.attachPromotionReadiness({ ...existing, ...live, deduplicated: true }, actorContext);
    }

    const active = this.inFlight.get(sha256);
    if (active) {
      const canonical = await this.awaitWithTimeout(active);
      params.store.recordAuditFailClosed({
        event: 'MEDIA_DUPLICATE_DETECTED',
        actor: params.actor,
        outcome: 'ALLOWED',
        ip: params.ip,
        detail: `[asset=${canonical.assetId}] Submissão concorrente deduplicada (sha256=${sha256}, filename=${params.filename}).`,
      });
      const live = this.resolveLiveJobState(canonical, params.repo);
      return this.attachPromotionReadiness({ ...canonical, ...live, deduplicated: true }, actorContext);
    }

    const runPromise = this.blobStore.withSha256Lock(
      sha256,
      async () => {
        const recheckExisting = this.lookupBySha256(sha256);
        if (recheckExisting) {
          params.store.recordAuditFailClosed({
            event: 'MEDIA_DUPLICATE_DETECTED',
            actor: params.actor,
            outcome: 'ALLOWED',
            ip: params.ip,
            detail: `[asset=${recheckExisting.assetId}] Submissão duplicada deduplicada (sha256=${sha256}, filename=${params.filename}).`,
          });
          const live = this.resolveLiveJobState(recheckExisting, params.repo);
          return this.attachPromotionReadiness(
            { ...recheckExisting, ...live, deduplicated: true },
            actorContext,
          );
        }
        return this.performIngest(params, sha256, actorContext);
      },
      { timeoutMs: this.maxWaitMs },
    );

    this.inFlight.set(sha256, runPromise);
    try {
      return await runPromise;
    } finally {
      this.inFlight.delete(sha256);
    }
  }

  private async performIngest(
    params: {
      filename: string;
      pdfBytes: Buffer;
      actor: string;
      ip: string;
      assetOrigin: MediaAssetOrigin;
      classificationRank: number;
      store: SecurityStore;
      repo: CoreRepository | null;
      actorAuthorized?: boolean;
      actorMaxRank?: number;
    },
    sha256: string,
    actorContext: PromotionActorContext,
  ): Promise<MediaAssetRecord> {
    const assetId = `asset-${crypto.randomBytes(16).toString('hex')}`;
    const receivedAt = new Date().toISOString();
    const detectedKind = detectMediaKindByMagic(params.pdfBytes);
    if (!detectedKind) {
      throw new ImageValidationError(
        'UNSUPPORTED_MEDIA_FORMAT',
        'Assinatura binária não suportada: esperado PDF, JPEG, PNG, WEBP, TIFF, WAV, MP3, OGG, FLAC, M4A, MP4, WEBM, MKV ou MOV.',
        415,
      );
    }
    const isImage = detectedKind === 'IMAGE';
    const isAudio = detectedKind === 'audio';
    const isVideo = detectedKind === 'VIDEO';
    // Bounded header/dimension/page/stream/duration validation strictly BEFORE audit/storage.
    const imageMetadata: MediaImageMetadata | null = isImage
      ? inspectImageBytes(params.pdfBytes, this.imageLimits)
      : null;
    const audioMetadata: MediaAudioMetadata | null = isAudio
      ? await inspectAudioBytes(params.pdfBytes, this.audioLimits)
      : null;
    const videoMetadata: MediaVideoMetadata | null = isVideo
      ? await inspectVideoBytes(params.pdfBytes, this.videoLimits)
      : null;

    // 1. Mandatory fail-closed MEDIA_RECEIVED audit BEFORE writing any bytes.
    params.store.recordAuditFailClosed({
      event: 'MEDIA_RECEIVED',
      actor: params.actor,
      outcome: 'ALLOWED',
      ip: params.ip,
      detail: isImage && imageMetadata
        ? `[asset=${assetId}] Imagem recebida (origin=${params.assetOrigin}, format=${imageMetadata.format}, size=${imageMetadata.width}x${imageMetadata.height}, pages=${imageMetadata.pageCount}, bytes=${params.pdfBytes.length}, sha256=${sha256}).`
        : isVideo && videoMetadata
          ? `[asset=${assetId}] Vídeo recebido (origin=${params.assetOrigin}, format=${videoMetadata.format}, duration=${videoMetadata.durationSeconds}, size=${videoMetadata.width}x${videoMetadata.height}, fps=${videoMetadata.frameRate}, vcodec=${videoMetadata.videoCodec}, acodec=${videoMetadata.audioCodec}, streams=${videoMetadata.streamCount}, bytes=${params.pdfBytes.length}, sha256=${sha256}).`
          : isAudio && audioMetadata
            ? `[asset=${assetId}] Áudio recebido (origin=${params.assetOrigin}, format=${audioMetadata.format}, duration=${audioMetadata.durationSeconds}, sampleRate=${audioMetadata.sampleRateHz}, channels=${audioMetadata.channels}, codec=${audioMetadata.codec}, bytes=${params.pdfBytes.length}, sha256=${sha256}).`
            : `[asset=${assetId}] PDF recebido (origin=${params.assetOrigin}, bytes=${params.pdfBytes.length}, sha256=${sha256}).`,
    });

    // 2. Store bytes ephemerally with atomic write + read-back SHA-256 verification.
    const preExisting = this.blobStore.exists(sha256);
    let stored: { objectKey: string; sha256: string; byteSize: number };
    try {
      stored = this.blobStore.putVerified(params.pdfBytes, sha256);
    } catch (err) {
      // Fail-closed audit on storage failure (do NOT swallow AuditLogFailedError).
      params.store.recordAuditFailClosed({
        event: 'MEDIA_STORAGE_FAILED',
        actor: params.actor,
        outcome: 'DENIED',
        ip: params.ip,
        detail: `[asset=${assetId}] Falha de armazenamento efémero: ${err instanceof Error ? err.message : 'erro desconhecido'}.`,
      });
      throw err;
    }
    const blobWrittenByThisRequest = !preExisting;
    const verifiedMime = isImage && imageMetadata
      ? imageMetadata.mimeType
      : isVideo && videoMetadata
        ? videoMetadata.mimeType
        : isAudio && audioMetadata
          ? audioMetadata.mimeType
          : 'application/pdf';
    const jobType = isImage
      ? 'media.image.inspect'
      : isVideo
        ? 'media.video.inspect'
        : isAudio
          ? 'media.audio.inspect'
          : 'media.pdf.extract';

    let jobId: string | null = null;
    let jobFinalized = false;
    try {
      params.store.recordAuditFailClosed({
        event: 'MEDIA_STORED',
        actor: params.actor,
        outcome: 'ALLOWED',
        ip: params.ip,
        detail: `[asset=${assetId}] Armazenamento confirmado (status=EPHEMERAL, backend=local-ephemeral-fs, mime=${verifiedMime}, sha256=${stored.sha256}).`,
      });

      // 3. Reuse existing CoreRepository task_jobs (queued -> running).
      if (params.repo) {
        const job = params.repo.createJob(jobType, params.actor);
        jobId = job.id;
        params.repo.updateJob(jobId, { status: 'running', progress: 25 });
      } else {
        jobId = `job-${crypto.randomBytes(16).toString('hex')}`;
        this.fallbackJobs.set(jobId, {
          id: jobId,
          type: jobType,
          status: 'queued',
          progress: 0,
          createdBy: params.actor,
          error: null,
          resultSummary: null,
          updatedAtMs: Date.now(),
          finishedAt: null,
        });
        const created = this.fallbackJobs.get(jobId)!;
        created.status = 'running';
        created.progress = 25;
        created.updatedAtMs = Date.now();
      }

      // 4. PDF: real Ghostscript. IMAGE: unconfigured OCR. audio/VIDEO: unconfigured transcriber (+ OCR on VIDEO).
      const extraction: MediaExtractionOutcome = isImage && imageMetadata
        ? {
            extractorMode: 'NONE',
            extractionStatus: 'NOT_CONFIGURED',
            extractorName: 'unconfigured-ocr',
            extractorVersion: '0',
            pages: [],
            pageCount: imageMetadata.pageCount,
            extractedCharCount: 0,
            processedAt: new Date().toISOString(),
            errorCode: 'OCR_ENGINE_NOT_CONFIGURED',
            errorDetail: 'Motor de OCR não configurado neste ambiente.',
          }
        : (isAudio && audioMetadata) || (isVideo && videoMetadata)
          ? {
              extractorMode: 'NONE',
              extractionStatus: 'NOT_CONFIGURED',
              extractorName: 'unconfigured-transcriber',
              extractorVersion: '0',
              pages: [],
              pageCount: 0,
              extractedCharCount: 0,
              processedAt: new Date().toISOString(),
              errorCode: 'TRANSCRIPTION_ENGINE_NOT_CONFIGURED',
              errorDetail: 'Motor de transcrição não configurado neste ambiente.',
            }
          : await this.extractor.extract(assetId, params.pdfBytes, stored.sha256);

      const honestJobStatus = mapExtractionToJobStatus(extraction.extractionStatus);
      const summary = isImage && imageMetadata
        ? `kind=IMAGE format=${imageMetadata.format} size=${imageMetadata.width}x${imageMetadata.height} pages=${imageMetadata.pageCount} ocr=${extraction.extractionStatus}`
        : isVideo && videoMetadata
          ? `kind=VIDEO format=${videoMetadata.format} duration=${videoMetadata.durationSeconds} size=${videoMetadata.width}x${videoMetadata.height} streams=${videoMetadata.streamCount} transcription=${extraction.extractionStatus} ocr=NOT_CONFIGURED`
          : isAudio && audioMetadata
            ? `kind=audio format=${audioMetadata.format} duration=${audioMetadata.durationSeconds} sampleRate=${audioMetadata.sampleRateHz} channels=${audioMetadata.channels} codec=${audioMetadata.codec} transcription=${extraction.extractionStatus}`
            : `mode=${extraction.extractorMode} status=${extraction.extractionStatus} pages=${extraction.pageCount} chars=${extraction.extractedCharCount}`;

      // 5. Emit fail-closed extraction audit BEFORE finalizing task_jobs (parity with Python).
      params.store.recordAuditFailClosed({
        event:
          extraction.extractionStatus === 'COMPLETED' || extraction.extractionStatus === 'PARTIAL'
            ? 'MEDIA_EXTRACTED'
            : 'MEDIA_EXTRACTION_UNAVAILABLE',
        actor: params.actor,
        outcome:
          extraction.extractionStatus === 'COMPLETED' || extraction.extractionStatus === 'PARTIAL'
            ? 'ALLOWED'
            : 'INFO',
        ip: params.ip,
        detail: isImage && imageMetadata
          ? `[asset=${assetId}] mediaKind=IMAGE format=${imageMetadata.format} size=${imageMetadata.width}x${imageMetadata.height} pages=${imageMetadata.pageCount} ocrMode=${extraction.extractorMode} ocrStatus=${extraction.extractionStatus}.`
          : isVideo && videoMetadata
            ? `[asset=${assetId}] mediaKind=VIDEO format=${videoMetadata.format} duration=${videoMetadata.durationSeconds} size=${videoMetadata.width}x${videoMetadata.height} fps=${videoMetadata.frameRate} vcodec=${videoMetadata.videoCodec} acodec=${videoMetadata.audioCodec} streams=${videoMetadata.streamCount} txStatus=${extraction.extractionStatus} ocrStatus=NOT_CONFIGURED.`
            : isAudio && audioMetadata
              ? `[asset=${assetId}] mediaKind=audio format=${audioMetadata.format} duration=${audioMetadata.durationSeconds} sampleRate=${audioMetadata.sampleRateHz} channels=${audioMetadata.channels} codec=${audioMetadata.codec} txMode=${extraction.extractorMode} txStatus=${extraction.extractionStatus}.`
              : `[asset=${assetId}] mode=${extraction.extractorMode} status=${extraction.extractionStatus} extractor=${extraction.extractorName}@${extraction.extractorVersion} pages=${extraction.pageCount}.`,
      });

      let finishedAt: string | null = null;
      if (params.repo) {
        const updated = params.repo.updateJob(jobId, {
          status: honestJobStatus,
          progress: 100,
          error: extraction.errorCode,
          result: { summary },
        });
        finishedAt = updated?.finishedAt ?? params.repo.getJob(jobId)?.finishedAt ?? null;
      } else {
        const current = this.fallbackJobs.get(jobId);
        if (current) {
          current.status = honestJobStatus;
          current.progress = 100;
          current.error = extraction.errorCode;
          current.resultSummary = summary;
          current.updatedAtMs = Date.now();
          current.finishedAt = TERMINAL_JOB_STATUSES.has(honestJobStatus)
            ? current.finishedAt ?? new Date().toISOString()
            : null;
          finishedAt = current.finishedAt;
        }
      }
      jobFinalized = TERMINAL_JOB_STATUSES.has(honestJobStatus);
      if (jobFinalized && finishedAt === null) {
        finishedAt = new Date().toISOString();
      }

      const storageStatus: MediaStorageStatus = 'EPHEMERAL';
      const { assetBadges, extractionBadges, badges } = deriveBadges(
        params.assetOrigin,
        storageStatus,
        extraction.extractionStatus,
      );
      const ocrStatus: MediaExtractionStatus | null = isImage
        ? extraction.extractionStatus
        : isVideo
          ? 'NOT_CONFIGURED'
          : !isAudio &&
              (extraction.errorCode === 'OCR_ENGINE_NOT_CONFIGURED' ||
                extraction.errorCode === 'OCR_NOT_CONFIGURED' ||
                extraction.errorCode === 'OCR_UNAVAILABLE')
            ? extraction.extractionStatus
            : null;
      const transcriptionStatus: MediaExtractionStatus | null = isAudio || isVideo
        ? extraction.extractionStatus
        : null;

      const promotionReadiness = evaluatePromotionReadiness(
        {
          storageStatus,
          sha256: stored.sha256,
          byteSize: stored.byteSize,
          classificationRank: params.classificationRank,
          createdBy: params.actor,
        },
        actorContext,
        [],
      );

      const record: MediaAssetRecord = {
        assetId,
        filename: params.filename,
        mediaKind: detectedKind,
        assetOrigin: params.assetOrigin,
        storageStatus,
        storageBackend: 'local-ephemeral-fs',
        storageBadge: storageBadgeForStatus(storageStatus),
        isEphemeral: true,
        isSynthetic: params.assetOrigin === 'SYNTHETIC',
        objectKey: stored.objectKey,
        sha256: stored.sha256,
        byteSize: stored.byteSize,
        mimeVerified: verifiedMime,
        classificationRank: params.classificationRank,
        receivedAt,
        createdBy: params.actor,
        extractorMode: extraction.extractorMode,
        extractionStatus: extraction.extractionStatus,
        ocrStatus,
        transcriptionStatus,
        extractorName: extraction.extractorName,
        extractorVersion: extraction.extractorVersion,
        pageCount: extraction.pageCount,
        extractedCharCount: extraction.extractedCharCount,
        errorCode: extraction.errorCode,
        errorDetail: extraction.errorDetail,
        imageMetadata,
        audioMetadata,
        videoMetadata,
        segments: [],
        pages: extraction.pages,
        assetBadges,
        extractionBadges,
        badges,
        eligibleForOperationalSearch: isEligibleForOperationalSearch(
          params.assetOrigin,
          storageStatus,
          extraction.extractorMode,
        ),
        promotionAllowed: promotionReadiness.promotionAllowed,
        promotionBlockedReason: promotionReadiness.primaryBlocker,
        promotionReadiness,
        jobId,
        jobStatus: honestJobStatus,
        jobError: extraction.errorCode,
        finishedAt,
        deduplicated: false,
        provenance: {
          sourceAssetId: assetId,
          sha256: stored.sha256,
          extractorName: extraction.extractorName,
          extractorVersion: extraction.extractorVersion,
          processedAt: extraction.processedAt,
          byteSize: stored.byteSize,
          mimeVerified: verifiedMime,
          notes: isImage
            ? 'SHA-256 identifica os bytes; metadados EXIF sanitizados; OCR não configurado.'
            : isVideo
              ? 'SHA-256 identifica os bytes; metadados de vídeo reais; transcrição e OCR não configurados.'
              : isAudio
                ? 'SHA-256 identifica os bytes; metadados de áudio reais; transcrição não configurada.'
                : 'SHA-256 identifica os bytes; não prova autenticidade documental.',
        },
      };

      this.withStateLockSync(true, () => {
        const state = this.readStateUnlocked();
        state.bySha256[sha256] = assetId;
        state.byAssetId[assetId] = record;
        this.writeStateAtomicUnlocked(state);
      });
      return record;
    } catch (err) {
      if (jobId && !jobFinalized) {
        const failReason = err instanceof AuditLogFailedError ? AUDIT_LOG_FAILED_CODE : 'EXTRACTION_EXCEPTION';
        try {
          if (params.repo) {
            params.repo.updateJob(jobId, { status: 'failed', progress: 100, error: failReason });
          } else {
            const current = this.fallbackJobs.get(jobId);
            if (current && !TERMINAL_JOB_STATUSES.has(current.status)) {
              current.status = 'failed';
              current.progress = 100;
              current.error = failReason;
              current.updatedAtMs = Date.now();
              current.finishedAt = current.finishedAt ?? new Date().toISOString();
            }
          }
        } catch {
          // Do not mask primary failure when compensating job transition fails.
        }
      }
      if (blobWrittenByThisRequest) {
        this.blobStore.delete(stored.objectKey);
      }
      throw err;
    }
  }
}

export function registerMediaPreviewRoutes(
  app: express.Express,
  deps: {
    store: SecurityStore;
    repo: CoreRepository | null;
    mediaService?: MediaPreviewService;
  },
): MediaPreviewService {
  const { store, repo } = deps;
  const mediaService = deps.mediaService ?? new MediaPreviewService();

  const envelope = <T>(data: T, meta?: Record<string, unknown>) => ({
    contractVersion: CORE_CONTRACT.meta.contractVersion,
    requestId: crypto.randomUUID(),
    data,
    ...(meta ? { meta } : {}),
  });

  app.post(
    '/api/media/ingest',
    requirePermission(store, 'media:ingest'),
    async (req: AuthedRequest, res) => {
      const body = req.body;
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        res.status(400).json({ error: 'Payload de recepção inválido.', code: 'INVALID_PAYLOAD' });
        return;
      }
      const obj = body as Record<string, unknown>;
      const extraKeys = Object.keys(obj).filter((k) => !ALLOWED_INGEST_KEYS.has(k));
      if (extraKeys.length > 0) {
        res.status(400).json({
          error: `Campos não permitidos no payload: ${extraKeys.join(', ')}.`,
          code: 'INVALID_PAYLOAD',
        });
        return;
      }
      const filename = sanitizeFilename(obj.filename);
      const rawOrigin = typeof obj.assetOrigin === 'string' ? obj.assetOrigin.trim().toUpperCase() : 'ORIGINAL';
      if (rawOrigin !== 'ORIGINAL' && rawOrigin !== 'SYNTHETIC') {
        res.status(400).json({
          error: 'assetOrigin inválido (esperado ORIGINAL ou SYNTHETIC).',
          code: 'INVALID_ORIGIN',
        });
        return;
      }
      const rawRank = obj.classificationRank === undefined ? 1 : Number(obj.classificationRank);
      if (!Number.isInteger(rawRank) || rawRank < 1 || rawRank > 4) {
        res.status(400).json({
          error: 'classificationRank deve ser um inteiro entre 1 e 4.',
          code: 'INVALID_CLASSIFICATION',
        });
        return;
      }

      const decoded = decodeBase64Media(obj.contentBase64);
      if (!decoded.ok || !decoded.data) {
        res.status(decoded.status ?? 400).json({
          error: decoded.message ?? 'Conteúdo de mídia inválido.',
          code: decoded.code ?? 'INVALID_MEDIA',
        });
        return;
      }

      const promotionActor: PromotionActorContext = {
        actorId: req.sinseSession!.identifier,
        authorized: Boolean(req.effectivePermissions?.includes('metadata:write')),
        maxRank: 1, // Fail-closed baseline public ceiling when no clearance provider is active.
      };

      try {
        const record = await mediaService.ingest({
          filename,
          pdfBytes: decoded.data,
          actor: promotionActor.actorId,
          ip: getClientIp(req),
          assetOrigin: rawOrigin,
          classificationRank: rawRank,
          store,
          repo,
          actorAuthorized: promotionActor.authorized,
          actorMaxRank: promotionActor.maxRank,
        });
        res.status(record.deduplicated ? 200 : 201).json(envelope(record));
      } catch (err) {
        if (err instanceof AuditLogFailedError) {
          res.status(503).json({
            error: err.message,
            code: AUDIT_LOG_FAILED_CODE,
          });
          return;
        }
        if (
          err instanceof ImageValidationError ||
          err instanceof AudioValidationError ||
          err instanceof VideoValidationError
        ) {
          res.status(err.status).json({
            error: err.message,
            code: err.code,
          });
          return;
        }
        if (err instanceof Error && err.message === 'MEDIA_INGEST_TIMEOUT') {
          res.status(503).json({
            error: 'Tempo limite excedido a aguardar processamento multimédia concorrente.',
            code: 'MEDIA_INGEST_TIMEOUT',
          });
          return;
        }
        res.status(503).json({
          error: 'Falha ao armazenar ou processar o ficheiro multimédia de forma efémera.',
          code: 'MEDIA_INGEST_FAILED',
        });
      }
    },
  );

  app.get('/api/media', requirePermission(store, 'documents:read'), (req: AuthedRequest, res) => {
    const actorContext: PromotionActorContext = {
      actorId: req.sinseSession!.identifier,
      authorized: Boolean(req.effectivePermissions?.includes('metadata:write')),
      maxRank: 1,
    };
    const items = mediaService.listAssets(repo, actorContext);
    try {
      store.recordAuditFailClosed({
        event: 'MEDIA_LIST_VIEWED',
        actor: actorContext.actorId,
        outcome: 'ALLOWED',
        ip: getClientIp(req),
        detail: `Lista de activos de mídia consultada (${items.length} itens).`,
      });
    } catch (err) {
      if (err instanceof AuditLogFailedError) {
        res.status(503).json({ error: err.message, code: AUDIT_LOG_FAILED_CODE });
        return;
      }
      throw err;
    }
    res.json(
      envelope(items, {
        total: items.length,
        storageStatus: 'EPHEMERAL',
        storageBadge: EPHEMERAL_STORAGE_BADGE,
      }),
    );
  });

  app.get(
    '/api/media/:assetId',
    requirePermission(store, 'documents:read'),
    (req: AuthedRequest, res) => {
      const assetId = String(req.params.assetId ?? '').trim();
      if (!ASSET_ID_RE.test(assetId)) {
        res.status(404).json({ error: 'Activo de mídia não encontrado.', code: 'MEDIA_NOT_FOUND' });
        return;
      }
      const actorContext: PromotionActorContext = {
        actorId: req.sinseSession!.identifier,
        authorized: Boolean(req.effectivePermissions?.includes('metadata:write')),
        maxRank: 1,
      };
      const found = mediaService.getAsset(assetId, repo, actorContext);
      if (!found) {
        res.status(404).json({ error: 'Activo de mídia não encontrado.', code: 'MEDIA_NOT_FOUND' });
        return;
      }
      try {
        store.recordAuditFailClosed({
          event: 'MEDIA_VIEWED',
          actor: actorContext.actorId,
          outcome: 'ALLOWED',
          ip: getClientIp(req),
          detail: `[asset=${found.assetId}] Activo de mídia consultado (storageStatus=${found.storageStatus}).`,
        });
      } catch (err) {
        if (err instanceof AuditLogFailedError) {
          res.status(503).json({ error: err.message, code: AUDIT_LOG_FAILED_CODE });
          return;
        }
        throw err;
      }
      res.json(envelope(found));
    },
  );

  app.post(
    '/api/media/:assetId/promote',
    requirePermission(store, 'metadata:write'),
    (req: AuthedRequest, res) => {
      const body = req.body;
      let requestedClassificationRank: number | undefined;
      if (body !== undefined && body !== null) {
        if (typeof body !== 'object' || Array.isArray(body)) {
          res.status(400).json({
            error: 'Payload de promoção inválido.',
            code: 'INVALID_PROMOTION_PAYLOAD',
            promotionAllowed: false,
          });
          return;
        }
        const obj = body as Record<string, unknown>;
        const extraKeys = Object.keys(obj).filter((k) => !ALLOWED_PROMOTE_KEYS.has(k));
        if (extraKeys.length > 0) {
          res.status(400).json({
            error: `Campos não permitidos no payload de promoção: ${extraKeys.join(', ')}.`,
            code: 'INVALID_PROMOTION_PAYLOAD',
            promotionAllowed: false,
          });
          return;
        }
        if (obj.humanValidated !== undefined && typeof obj.humanValidated !== 'boolean') {
          res.status(400).json({
            error: 'humanValidated deve ser booleano.',
            code: 'INVALID_PROMOTION_PAYLOAD',
            promotionAllowed: false,
          });
          return;
        }
        if (
          obj.validationNote !== undefined &&
          obj.validationNote !== null &&
          (typeof obj.validationNote !== 'string' || obj.validationNote.length > 500)
        ) {
          res.status(400).json({
            error: 'validationNote deve ser texto até 500 caracteres.',
            code: 'INVALID_PROMOTION_PAYLOAD',
            promotionAllowed: false,
          });
          return;
        }
        if (obj.requestedClassificationRank !== undefined) {
          if (!isValidClassificationRank(obj.requestedClassificationRank)) {
            res.status(400).json({
              error: 'requestedClassificationRank deve ser um inteiro entre 1 e 4.',
              code: 'INVALID_PROMOTION_PAYLOAD',
              promotionAllowed: false,
            });
            return;
          }
          requestedClassificationRank = obj.requestedClassificationRank;
        }
      }

      const assetId = String(req.params.assetId ?? '').trim();
      if (!ASSET_ID_RE.test(assetId)) {
        res.status(404).json({
          error: 'Activo de mídia não encontrado.',
          code: 'MEDIA_NOT_FOUND',
          promotionAllowed: false,
        });
        return;
      }
      const actorContext: PromotionActorContext = {
        actorId: req.sinseSession!.identifier,
        authorized: Boolean(req.effectivePermissions?.includes('metadata:write')),
        maxRank: 1, // Fail-closed baseline public ceiling when no clearance provider is active.
      };
      const found = mediaService.getAsset(assetId, repo, actorContext);
      if (!found) {
        res.status(404).json({
          error: 'Activo de mídia não encontrado.',
          code: 'MEDIA_NOT_FOUND',
          promotionAllowed: false,
        });
        return;
      }

      // Single pure contract (client-supplied humanValidated is explicitly ignored).
      const readiness = evaluatePromotionReadiness(
        found,
        actorContext,
        mediaService.getHumanAttestations(found.assetId),
        requestedClassificationRank,
      );
      const blockerGate = readiness.gates.find((g) => g.code === readiness.primaryBlocker);
      const message =
        blockerGate?.detail ?? 'Promoção operacional não está habilitada nesta etapa.';

      try {
        store.recordAuditFailClosed({
          event: 'MEDIA_PROMOTION_DENIED',
          actor: actorContext.actorId,
          outcome: 'DENIED',
          ip: getClientIp(req),
          detail: `[asset=${found.assetId}] code=${readiness.primaryBlocker}: ${message}`,
        });
      } catch (err) {
        if (err instanceof AuditLogFailedError) {
          res.status(503).json({
            error: err.message,
            code: AUDIT_LOG_FAILED_CODE,
            promotionAllowed: false,
          });
          return;
        }
        throw err;
      }
      res.status(readiness.httpStatus).json({
        error: message,
        code: readiness.primaryBlocker,
        storageStatus: found.storageStatus,
        promotionAllowed: readiness.promotionAllowed,
        primaryBlocker: readiness.primaryBlocker,
        gates: readiness.gates,
      });
    },
  );

  return mediaService;
}
