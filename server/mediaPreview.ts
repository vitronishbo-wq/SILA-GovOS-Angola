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
export type MediaStorageStatus = 'EPHEMERAL' | 'FAILED';
export type MediaExtractorMode = 'REAL' | 'NONE';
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

export interface MediaAssetRecord {
  assetId: string;
  filename: string;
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
  extractorName: string;
  extractorVersion: string;
  pageCount: number;
  extractedCharCount: number;
  errorCode: string | null;
  errorDetail: string | null;
  pages: MediaExtractedPage[];
  assetBadges: string[];
  extractionBadges: string[];
  badges: string[];
  eligibleForOperationalSearch: boolean;
  promotionAllowed: boolean;
  promotionBlockedReason: string;
  jobId: string | null;
  jobStatus: string | null;
  jobError: string | null;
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

function decodeBase64Pdf(raw: unknown): {
  ok: boolean;
  data?: Buffer;
  status?: number;
  code?: string;
  message?: string;
} {
  if (typeof raw !== 'string' || !raw.trim()) {
    return { ok: false, status: 400, code: 'EMPTY_PDF', message: 'Conteúdo PDF em base64 ausente.' };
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
    return { ok: false, status: 400, code: 'EMPTY_PDF', message: 'Conteúdo PDF vazio.' };
  }
  const maxB64Len = Math.ceil(MEDIA_MAX_PDF_BYTES / 3) * 4;
  if (cleaned.length > maxB64Len) {
    return {
      ok: false,
      status: 413,
      code: 'PDF_TOO_LARGE',
      message: `Ficheiro PDF excede o limite máximo permitido (${MEDIA_MAX_PDF_BYTES} bytes).`,
    };
  }
  if (cleaned.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(cleaned)) {
    return { ok: false, status: 400, code: 'INVALID_BASE64', message: 'Conteúdo base64 malformado.' };
  }
  const data = Buffer.from(cleaned, 'base64');
  if (data.length === 0) {
    return { ok: false, status: 400, code: 'EMPTY_PDF', message: 'Ficheiro PDF vazio.' };
  }
  if (data.length > MEDIA_MAX_PDF_BYTES) {
    return {
      ok: false,
      status: 413,
      code: 'PDF_TOO_LARGE',
      message: `Ficheiro PDF excede o limite máximo permitido (${MEDIA_MAX_PDF_BYTES} bytes).`,
    };
  }
  if (!data.subarray(0, PDF_MAGIC.length).equals(PDF_MAGIC)) {
    return {
      ok: false,
      status: 415,
      code: 'INVALID_PDF_MAGIC',
      message: 'Assinatura binária inválida: esperado cabeçalho %PDF-.',
    };
  }
  return { ok: true, data };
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
      if (!entry.isDirectory()) continue;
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

function mapExtractionToJobStatus(status: MediaExtractionStatus): 'completed' | 'failed' {
  // Reuse CoreRepository task_jobs terminal statuses cleanly without changing its schema
  return status === 'COMPLETED' || status === 'PARTIAL' ? 'completed' : 'failed';
}

function deriveBadges(
  assetOrigin: MediaAssetOrigin,
  extractionStatus: MediaExtractionStatus,
): { assetBadges: string[]; extractionBadges: string[]; badges: string[] } {
  const assetBadges: string[] = ['TEMPORÁRIO'];
  if (assetOrigin === 'SYNTHETIC') {
    assetBadges.unshift('FICTÍCIO');
  }
  const extractionBadges: string[] = [];
  if (
    extractionStatus === 'NOT_CONFIGURED' ||
    extractionStatus === 'UNAVAILABLE' ||
    extractionStatus === 'FAILED'
  ) {
    extractionBadges.push('INDISPONÍVEL');
  }
  const badges = Array.from(
    new Set([EPHEMERAL_STORAGE_BADGE, ...assetBadges, ...extractionBadges]),
  );
  return { assetBadges, extractionBadges, badges };
}

export class MediaPreviewService {
  public readonly blobStore: EphemeralLocalBlobStore;
  private readonly extractor: PdfExtractorPort;
  private readonly bySha256 = new Map<string, string>();
  private readonly byAssetId = new Map<string, MediaAssetRecord>();
  private readonly inFlight = new Map<string, Promise<MediaAssetRecord>>();
  private readonly fallbackJobs = new Map<string, PreviewJobRecord>();

  constructor(options?: {
    blobDir?: string;
    extractor?: PdfExtractorPort;
  }) {
    this.blobStore = new EphemeralLocalBlobStore(options?.blobDir);
    this.extractor = options?.extractor ?? new GhostscriptPreviewExtractor();
  }

  public getAsset(assetId: string): MediaAssetRecord | null {
    if (!ASSET_ID_RE.test(assetId)) return null;
    const found = this.byAssetId.get(assetId);
    return found ? { ...found, deduplicated: false } : null;
  }

  public listAssets(): MediaAssetRecord[] {
    return Array.from(this.byAssetId.values())
      .sort((a, b) => b.receivedAt.localeCompare(a.receivedAt))
      .map((entry) => ({ ...entry, deduplicated: false }));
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
  }): Promise<MediaAssetRecord> {
    const sha256 = sha256Hex(params.pdfBytes);
    const existingId = this.bySha256.get(sha256);
    if (existingId) {
      const existing = this.byAssetId.get(existingId);
      if (existing) {
        params.store.recordAuditFailClosed({
          event: 'MEDIA_DUPLICATE_DETECTED',
          actor: params.actor,
          outcome: 'ALLOWED',
          ip: params.ip,
          detail: `[asset=${existing.assetId}] Submissão duplicada deduplicada (sha256=${sha256}, filename=${params.filename}).`,
        });
        return { ...existing, deduplicated: true };
      }
    }

    const active = this.inFlight.get(sha256);
    if (active) {
      const canonical = await active;
      params.store.recordAuditFailClosed({
        event: 'MEDIA_DUPLICATE_DETECTED',
        actor: params.actor,
        outcome: 'ALLOWED',
        ip: params.ip,
        detail: `[asset=${canonical.assetId}] Submissão concorrente deduplicada (sha256=${sha256}, filename=${params.filename}).`,
      });
      return { ...canonical, deduplicated: true };
    }

    const runPromise = this.performIngest(params, sha256);
    this.inFlight.set(sha256, runPromise);
    try {
      const created = await runPromise;
      return created;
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
    },
    sha256: string,
  ): Promise<MediaAssetRecord> {
    const assetId = `asset-${crypto.randomBytes(16).toString('hex')}`;
    const receivedAt = new Date().toISOString();

    // 1. Mandatory fail-closed MEDIA_RECEIVED audit BEFORE writing any bytes.
    params.store.recordAuditFailClosed({
      event: 'MEDIA_RECEIVED',
      actor: params.actor,
      outcome: 'ALLOWED',
      ip: params.ip,
      detail: `[asset=${assetId}] PDF recebido (origin=${params.assetOrigin}, bytes=${params.pdfBytes.length}, sha256=${sha256}).`,
    });

    // 2. Store bytes ephemerally with atomic write + read-back SHA-256 verification.
    let stored: { objectKey: string; sha256: string; byteSize: number };
    try {
      stored = this.blobStore.putVerified(params.pdfBytes, sha256);
    } catch (err) {
      try {
        params.store.recordAudit({
          event: 'MEDIA_STORAGE_FAILED',
          actor: params.actor,
          outcome: 'DENIED',
          ip: params.ip,
          detail: `[asset=${assetId}] Falha de armazenamento efémero: ${err instanceof Error ? err.message : 'erro desconhecido'}.`,
        });
      } catch {
        // preserve primary storage error
      }
      throw err;
    }

    params.store.recordAuditFailClosed({
      event: 'MEDIA_STORED',
      actor: params.actor,
      outcome: 'ALLOWED',
      ip: params.ip,
      detail: `[asset=${assetId}] Armazenamento confirmado (status=EPHEMERAL, backend=local-ephemeral-fs, sha256=${stored.sha256}).`,
    });

    // 3. Reuse existing CoreRepository task_jobs when available (no second DB queue).
    let jobId: string;
    if (params.repo) {
      const job = params.repo.createJob('media.pdf.extract', params.actor);
      jobId = job.id;
      params.repo.updateJob(jobId, { status: 'running', progress: 25 });
    } else {
      jobId = `job-${crypto.randomBytes(16).toString('hex')}`;
      this.fallbackJobs.set(jobId, {
        id: jobId,
        type: 'media.pdf.extract',
        status: 'running',
        progress: 25,
        createdBy: params.actor,
        error: null,
      });
    }

    // 4. Run real Ghostscript native text extraction (read-only over verified bytes).
    const extraction = await this.extractor.extract(assetId, params.pdfBytes, stored.sha256);

    const mappedJobStatus = mapExtractionToJobStatus(extraction.extractionStatus);
    const honestJobStatus =
      extraction.extractionStatus === 'PARTIAL'
        ? 'partial'
        : extraction.extractionStatus === 'NOT_CONFIGURED' || extraction.extractionStatus === 'UNAVAILABLE'
          ? 'unavailable'
          : mappedJobStatus;

    if (params.repo) {
      params.repo.updateJob(jobId, {
        status: mappedJobStatus,
        progress: 100,
        error: extraction.errorCode,
      });
    } else {
      const current = this.fallbackJobs.get(jobId);
      if (current) {
        current.status = honestJobStatus;
        current.progress = 100;
        current.error = extraction.errorCode;
      }
    }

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
      detail: `[asset=${assetId}] mode=${extraction.extractorMode} status=${extraction.extractionStatus} extractor=${extraction.extractorName}@${extraction.extractorVersion} pages=${extraction.pageCount}.`,
    });

    const { assetBadges, extractionBadges, badges } = deriveBadges(
      params.assetOrigin,
      extraction.extractionStatus,
    );

    const record: MediaAssetRecord = {
      assetId,
      filename: params.filename,
      assetOrigin: params.assetOrigin,
      storageStatus: 'EPHEMERAL',
      storageBackend: 'local-ephemeral-fs',
      storageBadge: EPHEMERAL_STORAGE_BADGE,
      isEphemeral: true,
      isSynthetic: params.assetOrigin === 'SYNTHETIC',
      objectKey: stored.objectKey,
      sha256: stored.sha256,
      byteSize: stored.byteSize,
      mimeVerified: 'application/pdf',
      classificationRank: params.classificationRank,
      receivedAt,
      createdBy: params.actor,
      extractorMode: extraction.extractorMode,
      extractionStatus: extraction.extractionStatus,
      extractorName: extraction.extractorName,
      extractorVersion: extraction.extractorVersion,
      pageCount: extraction.pageCount,
      extractedCharCount: extraction.extractedCharCount,
      errorCode: extraction.errorCode,
      errorDetail: extraction.errorDetail,
      pages: extraction.pages,
      assetBadges,
      extractionBadges,
      badges,
      eligibleForOperationalSearch: params.assetOrigin === 'ORIGINAL',
      promotionAllowed: false,
      promotionBlockedReason: 'PROMOTION_REQUIRES_PERSISTED_STORAGE',
      jobId,
      jobStatus: honestJobStatus,
      jobError: extraction.errorCode,
      deduplicated: false,
      provenance: {
        sourceAssetId: assetId,
        sha256: stored.sha256,
        extractorName: extraction.extractorName,
        extractorVersion: extraction.extractorVersion,
        processedAt: extraction.processedAt,
        byteSize: stored.byteSize,
        mimeVerified: 'application/pdf',
        notes: 'SHA-256 identifica os bytes; não prova autenticidade documental.',
      },
    };

    this.bySha256.set(sha256, assetId);
    this.byAssetId.set(assetId, record);
    return record;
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

      const decoded = decodeBase64Pdf(obj.contentBase64);
      if (!decoded.ok || !decoded.data) {
        res.status(decoded.status ?? 400).json({
          error: decoded.message ?? 'Conteúdo PDF inválido.',
          code: decoded.code ?? 'INVALID_PDF',
        });
        return;
      }

      try {
        const record = await mediaService.ingest({
          filename,
          pdfBytes: decoded.data,
          actor: req.sinseSession!.identifier,
          ip: getClientIp(req),
          assetOrigin: rawOrigin,
          classificationRank: rawRank,
          store,
          repo,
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
        res.status(503).json({
          error: 'Falha ao armazenar ou processar o PDF de forma efémera.',
          code: 'MEDIA_INGEST_FAILED',
        });
      }
    },
  );

  app.get('/api/media', requirePermission(store, 'documents:read'), (req: AuthedRequest, res) => {
    const items = mediaService.listAssets();
    try {
      store.recordAuditFailClosed({
        event: 'MEDIA_LIST_VIEWED',
        actor: req.sinseSession!.identifier,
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
      const found = mediaService.getAsset(assetId);
      if (!found) {
        res.status(404).json({ error: 'Activo de mídia não encontrado.', code: 'MEDIA_NOT_FOUND' });
        return;
      }
      try {
        store.recordAuditFailClosed({
          event: 'MEDIA_VIEWED',
          actor: req.sinseSession!.identifier,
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
      const assetId = String(req.params.assetId ?? '').trim();
      if (!ASSET_ID_RE.test(assetId)) {
        res.status(404).json({
          error: 'Activo de mídia não encontrado.',
          code: 'MEDIA_NOT_FOUND',
          promotionAllowed: false,
        });
        return;
      }
      const found = mediaService.getAsset(assetId);
      if (!found) {
        res.status(404).json({
          error: 'Activo de mídia não encontrado.',
          code: 'MEDIA_NOT_FOUND',
          promotionAllowed: false,
        });
        return;
      }
      try {
        store.recordAuditFailClosed({
          event: 'MEDIA_PROMOTION_DENIED',
          actor: req.sinseSession!.identifier,
          outcome: 'DENIED',
          ip: getClientIp(req),
          detail: `[asset=${found.assetId}] code=PROMOTION_REQUIRES_PERSISTED_STORAGE: Promoção bloqueada para armazenamento efémero.`,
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
      res.status(409).json({
        error: 'Promoção bloqueada: requer armazenamento persistente confirmado (read-back).',
        code: 'PROMOTION_REQUIRES_PERSISTED_STORAGE',
        storageStatus: found.storageStatus,
        promotionAllowed: false,
      });
    },
  );

  return mediaService;
}
