"""SINSE 2.0 — Python parity & explicit-denominator metrics suite on shared analytical-parity.v1.json."""

from __future__ import annotations

import json
import sys
import time
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.domain import compute_cross_links, correlate_metadata  # noqa: E402

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "analytical-parity.v1.json"


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _pair_key(a: str, b: str) -> tuple[str, str]:
    return (a, b) if a <= b else (b, a)


def _compute_binary_metrics(
    predicted_pairs: set[tuple[str, str]],
    expected_pairs: set[tuple[str, str]],
    forbidden_pairs: set[tuple[str, str]],
) -> dict[str, Any]:
    tp = len(predicted_pairs & expected_pairs)
    fp = len(predicted_pairs - expected_pairs)
    fn = len(expected_pairs - predicted_pairs)
    tn = len(forbidden_pairs - predicted_pairs)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "precision_denom": f"{tp}/{tp + fp}",
        "recall": recall,
        "recall_denom": f"{tp}/{tp + fn}",
        "forbidden_hits": len(predicted_pairs & forbidden_pairs),
        "forbidden_denom": f"{len(predicted_pairs & forbidden_pairs)}/{len(forbidden_pairs)}",
    }


def _percentile_95(samples: list[float]) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    idx = min(len(ordered) - 1, max(0, int(round(0.95 * (len(ordered) - 1)))))
    return ordered[idx]


class AnalyticalParityMetricsTests(unittest.TestCase):
    def test_shared_fixture_crosslink_and_correlate_metrics_and_determinism(self) -> None:
        fx = _load_fixture()
        records = fx["records"]
        xl_query = fx["crosslinkQuery"]
        co_criteria = fx["correlateCriteria"]
        gt = fx["groundTruth"]

        # Determinism across 6 deterministic permutations
        xl_baseline = compute_cross_links(records, xl_query)
        co_baseline = correlate_metadata(records, co_criteria)
        deterministic_xl = 0
        deterministic_co = 0
        perms = [
            records,
            list(reversed(records)),
            records[5:] + records[:5],
            records[1::2] + records[::2],
            list(reversed(records[3:])) + records[:3],
            records[-1:] + records[:-1],
        ]
        for perm in perms:
            if compute_cross_links(perm, xl_query) == xl_baseline:
                deterministic_xl += 1
            if correlate_metadata(perm, co_criteria) == co_baseline:
                deterministic_co += 1

        self.assertEqual(deterministic_xl, len(perms))
        self.assertEqual(deterministic_co, len(perms))

        # Crosslink metrics with explicit denominators
        xl_expected = {_pair_key(p["sourceId"], p["targetId"]) for p in gt["crosslinkExpectedPairs"]}
        xl_forbidden = {_pair_key(p[0], p[1]) for p in gt["crosslinkForbiddenPairs"]}
        xl_predicted = {_pair_key(m["sourceId"], m["targetId"]) for m in xl_baseline["matches"]}
        xl_metrics = _compute_binary_metrics(xl_predicted, xl_expected, xl_forbidden)

        # Resolution state exact match check
        expected_states = {
            _pair_key(p["sourceId"], p["targetId"]): p["resolutionState"]
            for p in gt["crosslinkExpectedPairs"]
        }
        for match in xl_baseline["matches"]:
            pk = _pair_key(match["sourceId"], match["targetId"])
            if pk in expected_states:
                self.assertEqual(match["resolutionState"], expected_states[pk])

        # Correlate metrics with explicit denominators
        co_expected = {_pair_key(p[0], p[1]) for p in gt["correlateExpectedPairs"]}
        co_forbidden = {_pair_key(p[0], p[1]) for p in gt["correlateForbiddenPairs"]}
        co_predicted = {_pair_key(m["source_ids"][0], m["source_ids"][1]) for m in co_baseline["matches"]}
        co_metrics = _compute_binary_metrics(co_predicted, co_expected, co_forbidden)

        # Latency benchmark (20 runs)
        xl_times_ms: list[float] = []
        co_times_ms: list[float] = []
        for _ in range(20):
            t0 = time.perf_counter()
            compute_cross_links(records, xl_query)
            xl_times_ms.append((time.perf_counter() - t0) * 1000.0)
            t1 = time.perf_counter()
            correlate_metadata(records, co_criteria)
            co_times_ms.append((time.perf_counter() - t1) * 1000.0)

        print(
            json.dumps(
                {
                    "suite": "python_analytical_parity_metrics",
                    "fixtureVersion": fx["fixtureVersion"],
                    "is_synthetic": True,
                    "sampleSizeRecords": len(records),
                    "evaluatedRecords": xl_baseline["evaluatedRecords"],
                    "limitationNote": fx["limitationNote"],
                    "determinism": {
                        "crosslink_v1": f"{deterministic_xl}/{len(perms)}",
                        "correlate_v1": f"{deterministic_co}/{len(perms)}",
                    },
                    "crosslink_v1": xl_metrics,
                    "correlate_v1": co_metrics,
                    "latency_ms": {
                        "crosslink_avg": round(sum(xl_times_ms) / len(xl_times_ms), 4),
                        "crosslink_p95": round(_percentile_95(xl_times_ms), 4),
                        "correlate_avg": round(sum(co_times_ms) / len(co_times_ms), 4),
                        "correlate_p95": round(_percentile_95(co_times_ms), 4),
                        "runs": 20,
                    },
                },
                sort_keys=True,
            )
        )

        self.assertEqual(xl_metrics["fp"], 0)
        self.assertEqual(xl_metrics["fn"], 0)
        self.assertEqual(xl_metrics["forbidden_hits"], 0)
        self.assertEqual(co_metrics["fp"], 0)
        self.assertEqual(co_metrics["fn"], 0)
        self.assertEqual(co_metrics["forbidden_hits"], 0)
        # Ensure explicit ASCII codepoint ordering p-A_sort before p-a-sort
        sort_match = next(m for m in xl_baseline["matches"] if m["sourceKey"] == "META-SORT-01")
        self.assertEqual(sort_match["sourceId"], "p-A_sort")
        self.assertEqual(sort_match["targetId"], "p-a-sort")


if __name__ == "__main__":
    unittest.main()
