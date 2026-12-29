import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import test from 'node:test';
import {
  buildCrossLinkGraphProjection,
  computeCrossLinks,
  correlateMetadata,
  type MetadataRecord,
} from '../server/repositories.ts';

interface ParityFixture {
  fixtureVersion: string;
  is_synthetic: boolean;
  limitationNote: string;
  records: Array<MetadataRecord & { is_synthetic?: boolean }>;
  crosslinkQuery: { ruleVersion: string; minScore: number };
  correlateCriteria: { keys: string[]; ruleVersion: string; maxResults: number };
  groundTruth: {
    crosslinkExpectedPairs: Array<{ sourceId: string; targetId: string; resolutionState: string }>;
    crosslinkForbiddenPairs: Array<[string, string]>;
    correlateExpectedPairs: Array<[string, string]>;
    correlateForbiddenPairs: Array<[string, string]>;
  };
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(value as Record<string, unknown>).sort()) {
      out[k] = canonicalize((value as Record<string, unknown>)[k]);
    }
    return out;
  }
  return value;
}

function pairKey(a: string, b: string): string {
  return a <= b ? `${a}|${b}` : `${b}|${a}`;
}

function computeMetrics(predicted: Set<string>, expected: Set<string>, forbidden: Set<string>) {
  let tp = 0;
  let fp = 0;
  let fn = 0;
  let tn = 0;
  let forbiddenHits = 0;
  for (const p of predicted) {
    if (expected.has(p)) tp += 1;
    else fp += 1;
    if (forbidden.has(p)) forbiddenHits += 1;
  }
  for (const e of expected) {
    if (!predicted.has(e)) fn += 1;
  }
  for (const f of forbidden) {
    if (!predicted.has(f)) tn += 1;
  }
  return {
    tp,
    fp,
    fn,
    tn,
    precision: tp + fp > 0 ? tp / (tp + fp) : 0,
    precision_denom: `${tp}/${tp + fp}`,
    recall: tp + fn > 0 ? tp / (tp + fn) : 0,
    recall_denom: `${tp}/${tp + fn}`,
    forbidden_hits: forbiddenHits,
    forbidden_denom: `${forbiddenHits}/${forbidden.size}`,
  };
}

function p95(samples: number[]): number {
  const ordered = [...samples].sort((a, b) => a - b);
  const idx = Math.min(ordered.length - 1, Math.max(0, Math.round(0.95 * (ordered.length - 1))));
  return ordered[idx] ?? 0;
}

test('live TS/Python semantic parity and explicit-denominator metrics on shared analytical-parity.v1.json', () => {
  const fixturePath = path.resolve(process.cwd(), 'tests', 'fixtures', 'analytical-parity.v1.json');
  const fx = JSON.parse(fs.readFileSync(fixturePath, 'utf8')) as ParityFixture;

  const tsCrosslink = computeCrossLinks(fx.records, fx.crosslinkQuery);
  const tsCorrelate = correlateMetadata(fx.records, fx.correlateCriteria);
  const tsProjection = buildCrossLinkGraphProjection(fx.records, tsCrosslink);

  // Execute Python engines LIVE on the exact same fixture file.
  const pyJson = execFileSync(
    'python3',
    [
      '-c',
      [
        'import json, sys',
        "sys.path.insert(0, 'backend')",
        'from app.domain import compute_cross_links, correlate_metadata',
        'from app.dossiers import build_crosslink_graph_projection',
        `fx = json.load(open(${JSON.stringify(fixturePath)}, encoding='utf-8'))`,
        "xl = compute_cross_links(fx['records'], fx['crosslinkQuery'])",
        "co = correlate_metadata(fx['records'], fx['correlateCriteria'])",
        "proj = build_crosslink_graph_projection(records=fx['records'], cross_link_result=xl, correlation_id='corr-parity-v1')",
        "print(json.dumps({'crosslink': xl, 'correlate': co, 'projection': proj}, sort_keys=True))",
      ].join('; '),
    ],
    { encoding: 'utf8' },
  );
  const py = JSON.parse(pyJson) as {
    crosslink: typeof tsCrosslink;
    correlate: typeof tsCorrelate;
    projection: {
      persisted: boolean;
      autoPromotedConfirmedCount: number;
      contestedCount: number;
      ambiguousCount: number;
      duplicateSourceCount: number;
      validationState: string;
    };
  };

  // Exact canonical parity on both engines (matches, states, contradictions, provenance, sourceRefs, scores, order)
  assert.deepEqual(canonicalize(tsCrosslink), canonicalize(py.crosslink));
  assert.deepEqual(canonicalize(tsCorrelate), canonicalize(py.correlate));

  // Projection summary parity & safety invariants
  assert.equal(tsProjection.persisted, false);
  assert.equal(py.projection.persisted, false);
  assert.equal(tsProjection.autoPromotedConfirmedCount, 0);
  assert.equal(py.projection.autoPromotedConfirmedCount, 0);
  assert.equal(tsProjection.contestedCount, py.projection.contestedCount);
  assert.equal(tsProjection.ambiguousCount, py.projection.ambiguousCount);
  assert.equal(tsProjection.duplicateSourceCount, py.projection.duplicateSourceCount);
  assert.equal(tsProjection.validationState, 'DISPUTED');
  assert.equal(py.projection.validationState, 'DISPUTED');

  // Determinism across permutations
  const perms = [
    fx.records,
    [...fx.records].reverse(),
    [...fx.records.slice(5), ...fx.records.slice(0, 5)],
    [...fx.records.filter((_, i) => i % 2 === 1), ...fx.records.filter((_, i) => i % 2 === 0)],
  ];
  let detXl = 0;
  let detCo = 0;
  for (const perm of perms) {
    if (JSON.stringify(canonicalize(computeCrossLinks(perm, fx.crosslinkQuery))) === JSON.stringify(canonicalize(tsCrosslink))) {
      detXl += 1;
    }
    if (JSON.stringify(canonicalize(correlateMetadata(perm, fx.correlateCriteria))) === JSON.stringify(canonicalize(tsCorrelate))) {
      detCo += 1;
    }
  }
  assert.equal(detXl, perms.length);
  assert.equal(detCo, perms.length);

  // Explicit-denominator metrics
  const xlExpected = new Set(fx.groundTruth.crosslinkExpectedPairs.map((p) => pairKey(p.sourceId, p.targetId)));
  const xlForbidden = new Set(fx.groundTruth.crosslinkForbiddenPairs.map(([a, b]) => pairKey(a, b)));
  const xlPredicted = new Set(tsCrosslink.matches.map((m) => pairKey(m.sourceId, m.targetId)));
  const xlMetrics = computeMetrics(xlPredicted, xlExpected, xlForbidden);

  const coExpected = new Set(fx.groundTruth.correlateExpectedPairs.map(([a, b]) => pairKey(a, b)));
  const coForbidden = new Set(fx.groundTruth.correlateForbiddenPairs.map(([a, b]) => pairKey(a, b)));
  const coPredicted = new Set(tsCorrelate.matches.map((m) => pairKey(m.source_ids[0], m.source_ids[1])));
  const coMetrics = computeMetrics(coPredicted, coExpected, coForbidden);

  const xlTimes: number[] = [];
  const coTimes: number[] = [];
  for (let i = 0; i < 20; i += 1) {
    const t0 = performance.now();
    computeCrossLinks(fx.records, fx.crosslinkQuery);
    xlTimes.push(performance.now() - t0);
    const t1 = performance.now();
    correlateMetadata(fx.records, fx.correlateCriteria);
    coTimes.push(performance.now() - t1);
  }

  console.log(
    JSON.stringify({
      suite: 'ts_vs_python_live_parity_metrics',
      fixtureVersion: fx.fixtureVersion,
      is_synthetic: true,
      exactCrosslinkParity: true,
      exactCorrelateParity: true,
      determinism: {
        crosslink_v1: `${detXl}/${perms.length}`,
        correlate_v1: `${detCo}/${perms.length}`,
      },
      crosslink_v1: xlMetrics,
      correlate_v1: coMetrics,
      latency_ms: {
        crosslink_avg: Number((xlTimes.reduce((a, b) => a + b, 0) / xlTimes.length).toFixed(4)),
        crosslink_p95: Number(p95(xlTimes).toFixed(4)),
        correlate_avg: Number((coTimes.reduce((a, b) => a + b, 0) / coTimes.length).toFixed(4)),
        correlate_p95: Number(p95(coTimes).toFixed(4)),
        runs: 20,
      },
    }),
  );

  assert.equal(xlMetrics.fp, 0);
  assert.equal(xlMetrics.fn, 0);
  assert.equal(xlMetrics.forbidden_hits, 0);
  assert.equal(coMetrics.fp, 0);
  assert.equal(coMetrics.fn, 0);
  assert.equal(coMetrics.forbidden_hits, 0);
});
