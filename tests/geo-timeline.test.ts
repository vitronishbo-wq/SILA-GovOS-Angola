import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  buildTimelineHistogram,
  filterRecordsByTimelineWindow,
  formatTimelineDateUtc,
  isTimelineWindowFiltered,
  normalizeTimelineWindow,
  parseSituationalTimestampMs,
  stepPlaybackBucketIndex,
} from '../src/geo/timeline.ts';
import { groupRecordsByProvince, type SituationalRecord } from '../src/geo/situational.ts';
import { TERRITORIAL_GEOMETRY_STATUS } from '../src/geo/domain/angolaGeography.ts';

const ROOT = process.cwd();
const read = (rel: string) => fs.readFileSync(path.join(ROOT, rel), 'utf8');

function makeRecord(overrides: Partial<SituationalRecord> & { id: string }): SituationalRecord {
  return {
    kind: 'triage',
    originClass: 'DERIVED_PROVISIONAL',
    title: overrides.id,
    summary: 'Teste temporal',
    sourceLabel: 'TEST',
    timestamp: null,
    isSynthetic: false,
    validationState: null,
    classificationLevel: 'RESERVADO',
    searchText: overrides.id,
    matchedProvinceIds: ['luanda'],
    coordinateSample: null,
    anchorKind: 'INFERRED_TERRITORIAL_TEXT',
    targetWindow: 'connectors',
    ...overrides,
  };
}

test('strict timestamp parsing never invents dates for invalid or missing inputs', () => {
  assert.equal(parseSituationalTimestampMs(null), null);
  assert.equal(parseSituationalTimestampMs(''), null);
  assert.equal(parseSituationalTimestampMs('data-invalida'), null);
  assert.equal(parseSituationalTimestampMs('2026-02-31'), null);

  const isoDate = parseSituationalTimestampMs('2026-12-31');
  assert.ok(isoDate !== null);
  assert.equal(formatTimelineDateUtc(isoDate), '2026-12-31');

  const fullIso = parseSituationalTimestampMs('2026-11-05T14:30:00Z');
  assert.ok(fullIso !== null);
  assert.equal(formatTimelineDateUtc(fullIso), '2026-11-05');
});

test('histogram buckets and timeline window synchronize cleanly with province grouping', () => {
  const records: SituationalRecord[] = [
    makeRecord({
      id: 'rec-d1',
      kind: 'triage',
      timestamp: '2026-12-01T08:00:00Z',
      matchedProvinceIds: ['luanda'],
    }),
    makeRecord({
      id: 'rec-d2',
      kind: 'dossier',
      originClass: 'SYNTHETIC',
      isSynthetic: true,
      timestamp: '2026-12-05T12:00:00Z',
      matchedProvinceIds: ['benguela'],
    }),
    makeRecord({
      id: 'rec-d3',
      kind: 'metadata',
      timestamp: '2026-12-10T18:00:00Z',
      matchedProvinceIds: ['cabinda'],
    }),
    makeRecord({
      id: 'rec-nodate',
      kind: 'triage',
      timestamp: null,
      matchedProvinceIds: ['huila'],
    }),
  ];

  const hist = buildTimelineHistogram(records);
  assert.equal(hist.datedCount, 3);
  assert.equal(hist.undatedCount, 1);
  assert.equal(hist.buckets.length, 10);
  assert.equal(hist.buckets[0].totalCount, 1);
  assert.equal(hist.buckets[4].syntheticCount, 1);
  assert.equal(hist.buckets[9].totalCount, 1);

  // Full range with undated included preserves all 4 records.
  const fullState = { startIndex: 0, endIndex: hist.buckets.length - 1, includeUndated: true };
  assert.equal(isTimelineWindowFiltered(fullState, hist), false);
  assert.equal(filterRecordsByTimelineWindow(records, hist, fullState).length, 4);

  // Narrowing to middle bucket (Dec 5) with undated excluded isolates Benguela only.
  const narrow = { startIndex: 4, endIndex: 4, includeUndated: false };
  assert.equal(isTimelineWindowFiltered(narrow, hist), true);
  const sliced = filterRecordsByTimelineWindow(records, hist, narrow);
  assert.deepEqual(
    sliced.map((r) => r.id),
    ['rec-d2'],
  );

  const grouped = groupRecordsByProvince(sliced);
  assert.equal(grouped.byProvince.get('benguela')?.records.length, 1);
  assert.equal(grouped.byProvince.get('luanda')?.records.length, 0);
  assert.equal(grouped.byProvince.get('huila')?.records.length, 0);
  assert.equal(grouped.observations[0].provenance.isSynthetic, true);

  // Including undated adds Huíla back explicitly.
  const withUndated = filterRecordsByTimelineWindow(records, hist, {
    startIndex: 4,
    endIndex: 4,
    includeUndated: true,
  });
  assert.deepEqual(
    withUndated.map((r) => r.id),
    ['rec-d2', 'rec-nodate'],
  );
});

test('window clamping and playback stepping stop honestly at boundaries', () => {
  const clamped = normalizeTimelineWindow({ startIndex: 9, endIndex: 2, includeUndated: true }, 5);
  assert.deepEqual(clamped, { startIndex: 2, endIndex: 4, includeUndated: true });

  assert.equal(stepPlaybackBucketIndex(0, 1), null);
  assert.equal(stepPlaybackBucketIndex(0, 3), 1);
  assert.equal(stepPlaybackBucketIndex(1, 3), 2);
  assert.equal(stepPlaybackBucketIndex(2, 3), null);
});

test('handles records with zero valid timestamps honestly without inventing dates', () => {
  const undatedOnly = [makeRecord({ id: 'u1', timestamp: null }), makeRecord({ id: 'u2', timestamp: 'bad' })];
  const hist = buildTimelineHistogram(undatedOnly);
  assert.equal(hist.datedCount, 0);
  assert.equal(hist.undatedCount, 2);
  assert.equal(hist.buckets.length, 0);
  assert.equal(hist.minMs, null);
  assert.equal(hist.maxMs, null);

  assert.equal(
    filterRecordsByTimelineWindow(undatedOnly, hist, {
      startIndex: 0,
      endIndex: 0,
      includeUndated: true,
    }).length,
    2,
  );
  assert.equal(
    filterRecordsByTimelineWindow(undatedOnly, hist, {
      startIndex: 0,
      endIndex: 0,
      includeUndated: false,
    }).length,
    0,
  );
});

test('GeoSituationalPanel mounts GeoTimelineBar without changing PROVISIONAL_DERIVED or enabling external sources', () => {
  const panel = read('src/components/GeoSituationalPanel.tsx');
  assert.match(panel, /<GeoTimelineBar/);
  assert.match(panel, /buildTimelineHistogram\(filteredByKind\)/);
  assert.match(panel, /filterRecordsByTimelineWindow\(filteredByKind, timelineHistogram, timelineWindow\)/);
  assert.match(panel, /groupRecordsByProvince\(filteredRecords\)/);
  assert.match(panel, /data-geo-status=\{ANGOLA_MAP_GEOMETRY_STATUS\}/);
  assert.equal(TERRITORIAL_GEOMETRY_STATUS, 'PROVISIONAL_DERIVED');

  const bar = read('src/components/GeoTimelineBar.tsx');
  assert.match(bar, /data-testid="timemap-bar"/);
  assert.match(bar, /data-testid="timemap-histogram"/);
  assert.match(bar, /data-testid="timemap-play-btn"/);
  assert.match(bar, /data-testid="timemap-reset-btn"/);
  assert.match(bar, /data-testid="timemap-include-undated-toggle"/);
  assert.match(bar, /data-testid="timemap-no-timestamps"/);
  assert.doesNotMatch(bar, /fetch\(/);
  assert.doesNotMatch(bar, /http:\/\//);
  assert.doesNotMatch(bar, /https:\/\//);
});
