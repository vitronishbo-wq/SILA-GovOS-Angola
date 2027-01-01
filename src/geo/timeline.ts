/**
 * SINSE 2.0 — Pure client-side temporal projection & filtering helpers for GeoSituationalPanel.
 *
 * CRITICAL BOUNDARY:
 * - Strictly pure, deterministic, zero DOM/network/external dependencies.
 * - NEVER fabricates timestamps for records lacking valid ISO/date values.
 * - Preserves PROVISIONAL_DERIVED provenance and synthetic labels across every bucket.
 */

import type { OfficialProvinceId } from './domain/geography.ts';
import type { SituationalRecord } from './situational.ts';

export interface TimelineBucket {
  index: number;
  startMs: number;
  endMs: number;
  label: string;
  totalCount: number;
  triageCount: number;
  dossierCount: number;
  metadataCount: number;
  syntheticCount: number;
  provinceIds: OfficialProvinceId[];
}

export interface TimelineHistogram {
  minMs: number | null;
  maxMs: number | null;
  bucketSpanMs: number;
  datedCount: number;
  undatedCount: number;
  maxBucketCount: number;
  buckets: TimelineBucket[];
}

export interface TimelineWindowState {
  startIndex: number;
  endIndex: number;
  includeUndated: boolean;
}

const DAY_MS = 24 * 60 * 60 * 1000;
const ISO_DATE_ONLY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

/**
 * Strictly parses a timestamp string into finite UTC epoch milliseconds.
 * Returns null for missing, empty, or invalid dates (never invents a fallback date).
 */
export function parseSituationalTimestampMs(raw: string | null | undefined): number | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  const dateOnlyMatch = ISO_DATE_ONLY_RE.exec(trimmed);
  if (dateOnlyMatch) {
    const year = Number(dateOnlyMatch[1]);
    const month = Number(dateOnlyMatch[2]);
    const day = Number(dateOnlyMatch[3]);
    const ms = Date.UTC(year, month - 1, day);
    const check = new Date(ms);
    if (
      check.getUTCFullYear() !== year ||
      check.getUTCMonth() !== month - 1 ||
      check.getUTCDate() !== day
    ) {
      return null;
    }
    return ms;
  }

  const parsed = Date.parse(trimmed);
  return Number.isFinite(parsed) ? parsed : null;
}

/**
 * Formats epoch ms deterministically as UTC YYYY-MM-DD (locale-independent).
 */
export function formatTimelineDateUtc(ms: number): string {
  if (!Number.isFinite(ms)) return '—';
  return new Date(ms).toISOString().slice(0, 10);
}

/**
 * Builds deterministic time buckets across valid dated records.
 * Records without valid timestamps are counted separately in `undatedCount`.
 */
export function buildTimelineHistogram(
  records: readonly SituationalRecord[],
  maxBuckets = 24,
): TimelineHistogram {
  const safeMaxBuckets = Math.max(1, Math.min(60, Math.floor(maxBuckets)));
  const dated: Array<{ rec: SituationalRecord; ms: number }> = [];
  let undatedCount = 0;

  for (const rec of records) {
    const ms = parseSituationalTimestampMs(rec.timestamp);
    if (ms === null) {
      undatedCount += 1;
    } else {
      dated.push({ rec, ms });
    }
  }

  if (dated.length === 0) {
    return {
      minMs: null,
      maxMs: null,
      bucketSpanMs: 0,
      datedCount: 0,
      undatedCount,
      maxBucketCount: 0,
      buckets: [],
    };
  }

  let minMs = dated[0].ms;
  let maxMs = dated[0].ms;
  for (const item of dated) {
    if (item.ms < minMs) minMs = item.ms;
    if (item.ms > maxMs) maxMs = item.ms;
  }

  const rawSpan = maxMs - minMs;
  const distinctDays = Math.max(1, Math.floor(rawSpan / DAY_MS) + 1);
  const bucketCount = rawSpan === 0 ? 1 : Math.min(safeMaxBuckets, distinctDays);
  const bucketSpanMs =
    bucketCount === 1
      ? Math.max(DAY_MS, rawSpan + 1)
      : Math.max(1, Math.ceil((rawSpan + 1) / bucketCount));

  const provSets: Array<Set<OfficialProvinceId>> = Array.from(
    { length: bucketCount },
    () => new Set<OfficialProvinceId>(),
  );
  const buckets: TimelineBucket[] = Array.from({ length: bucketCount }, (_, index) => {
    const startMs = minMs + index * bucketSpanMs;
    const endMs =
      index === bucketCount - 1
        ? Math.max(maxMs, startMs + bucketSpanMs - 1)
        : startMs + bucketSpanMs - 1;
    return {
      index,
      startMs,
      endMs,
      label: formatTimelineDateUtc(startMs),
      totalCount: 0,
      triageCount: 0,
      dossierCount: 0,
      metadataCount: 0,
      syntheticCount: 0,
      provinceIds: [],
    };
  });

  for (const { rec, ms } of dated) {
    const rawIdx = bucketCount === 1 ? 0 : Math.floor((ms - minMs) / bucketSpanMs);
    const idx = Math.max(0, Math.min(bucketCount - 1, rawIdx));
    const bucket = buckets[idx];
    bucket.totalCount += 1;
    if (rec.kind === 'triage') bucket.triageCount += 1;
    if (rec.kind === 'dossier') bucket.dossierCount += 1;
    if (rec.kind === 'metadata') bucket.metadataCount += 1;
    if (rec.isSynthetic || rec.originClass === 'SYNTHETIC') bucket.syntheticCount += 1;
    for (const pid of rec.matchedProvinceIds) {
      provSets[idx].add(pid);
    }
  }

  let maxBucketCount = 0;
  for (let i = 0; i < buckets.length; i += 1) {
    buckets[i].provinceIds = Array.from(provSets[i]).sort();
    if (buckets[i].totalCount > maxBucketCount) {
      maxBucketCount = buckets[i].totalCount;
    }
  }

  return {
    minMs,
    maxMs,
    bucketSpanMs,
    datedCount: dated.length,
    undatedCount,
    maxBucketCount,
    buckets,
  };
}

/**
 * Normalizes a timeline window against the current histogram size (safe clamping).
 */
export function normalizeTimelineWindow(
  windowState: TimelineWindowState,
  bucketCount: number,
): TimelineWindowState {
  if (bucketCount <= 0) {
    return {
      startIndex: 0,
      endIndex: 0,
      includeUndated: windowState.includeUndated,
    };
  }
  const maxIdx = bucketCount - 1;
  const clampedStart = Math.max(0, Math.min(maxIdx, Math.floor(windowState.startIndex)));
  const clampedEnd = Math.max(0, Math.min(maxIdx, Math.floor(windowState.endIndex)));
  return {
    startIndex: Math.min(clampedStart, clampedEnd),
    endIndex: Math.max(clampedStart, clampedEnd),
    includeUndated: windowState.includeUndated,
  };
}

export function isTimelineWindowFiltered(
  windowState: TimelineWindowState,
  histogram: TimelineHistogram,
): boolean {
  if (histogram.buckets.length === 0) {
    return histogram.undatedCount > 0 && !windowState.includeUndated;
  }
  const norm = normalizeTimelineWindow(windowState, histogram.buckets.length);
  const rangeNarrowed = norm.startIndex > 0 || norm.endIndex < histogram.buckets.length - 1;
  const undatedHidden = histogram.undatedCount > 0 && !norm.includeUndated;
  return rangeNarrowed || undatedHidden;
}

/**
 * Filters records deterministically to those inside the selected bucket index range.
 * Undated records are retained only when `includeUndated` is explicitly true.
 */
export function filterRecordsByTimelineWindow(
  records: readonly SituationalRecord[],
  histogram: TimelineHistogram,
  windowState: TimelineWindowState,
): SituationalRecord[] {
  if (histogram.buckets.length === 0) {
    return windowState.includeUndated ? [...records] : [];
  }

  const norm = normalizeTimelineWindow(windowState, histogram.buckets.length);
  const isFullRange = norm.startIndex === 0 && norm.endIndex === histogram.buckets.length - 1;
  if (isFullRange && norm.includeUndated) {
    return [...records];
  }

  const rangeStartMs = histogram.buckets[norm.startIndex].startMs;
  const rangeEndMs = histogram.buckets[norm.endIndex].endMs;

  return records.filter((rec) => {
    const ms = parseSituationalTimestampMs(rec.timestamp);
    if (ms === null) {
      return norm.includeUndated;
    }
    return ms >= rangeStartMs && ms <= rangeEndMs;
  });
}

/**
 * Computes the next playback window step (one bucket forward), returning null when playback finishes.
 */
export function stepPlaybackBucketIndex(
  currentIndex: number,
  bucketCount: number,
): number | null {
  if (bucketCount <= 1) return null;
  const next = currentIndex + 1;
  return next < bucketCount ? next : null;
}
