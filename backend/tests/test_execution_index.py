"""Unit tests for deterministic execution index generation and DAG governance.

Covers:
- Consistency between docs/TECHNOLOGY_DEBT_REGISTER.md and docs/EXECUTION_INDEX.md
- Duplicate ID and alias rejection
- Invalid dependency reference rejection
- Circular dependency detection (self, 2-node, and 3-node cycles)
- Weighted percentage calculation separating implementation, validation, and operational readiness
- Anti-inflation blocking rules (blocked tasks cannot be CONCLUIDA or VALIDADA_REAL)
- Reopened regression propagation to transitive downstream dependents
- Candidate gap deduplication (explicit duplicate_of and lexical overlap)
- Deterministic regeneration and --check drift failure
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import build_execution_index as bei  # noqa: E402


def _make_task(
    tid: str,
    *,
    title: str | None = None,
    priority: str = "P1",
    owner: str = "agente",
    state: str = "PLANEADA",
    operational_required: bool = False,
    depends_on: list[str] | None = None,
    human_blockers: list[str] | None = None,
    impl_done: bool = False,
    val_done: bool = False,
    regression_note: str | None = None,
    alias: str | None = None,
) -> dict:
    task: dict = {
        "id": tid,
        "title": title or f"Tarefa {tid}",
        "priority": priority,
        "owner": owner,
        "state": state,
        "operational_required": operational_required,
        "depends_on": depends_on or [],
        "human_blockers": human_blockers or [],
        "implementation_criteria": [
            {"id": "I1", "description": "Implementação base", "weight": 3, "done": impl_done},
            {"id": "I2", "description": "Testes unitários", "weight": 1, "done": impl_done},
        ],
        "validation_criteria": [
            {"id": "V1", "description": "Validação local", "weight": 1, "done": val_done},
        ],
        "completion_criterion": "Critério mensurável",
        "next_step": "Executar próximo passo",
    }
    if alias is not None:
        task["alias"] = alias
    if regression_note is not None:
        task["regression_note"] = regression_note
    return task


def _wrap_manifest(manifest: dict) -> str:
    payload = json.dumps(manifest, indent=2, ensure_ascii=False)
    return (
        "# Registo de Teste\n\n"
        f"{bei.MANIFEST_START}\n"
        "```json\n"
        f"{payload}\n"
        "```\n"
        f"{bei.MANIFEST_END}\n"
    )


class ExecutionIndexGovernanceTests(unittest.TestCase):
    def test_repository_register_and_index_are_valid_and_synced(self) -> None:
        register_path = ROOT / "docs" / "TECHNOLOGY_DEBT_REGISTER.md"
        index_path = ROOT / "docs" / "EXECUTION_INDEX.md"
        self.assertTrue(register_path.exists())
        self.assertTrue(index_path.exists())
        self.assertTrue((ROOT / "docs" / "AGENT_EXECUTION_PROTOCOL.md").exists())

        manifest = bei.extract_manifest_from_markdown(register_path.read_text(encoding="utf-8"))
        plan = bei.validate_and_build_plan(manifest, "docs/TECHNOLOGY_DEBT_REGISTER.md")
        rendered = bei.render_execution_index(plan)
        self.assertEqual(index_path.read_text(encoding="utf-8"), rendered)
        self.assertEqual(bei.build_index(register_path, index_path, check_only=True), 0)

        # Ensure zero unverified claims of real-world validation in current offline checkout
        self.assertEqual(plan.state_counts["VALIDADA_REAL"], 0)
        # Ensure all TD-01..TD-20 are tracked
        task_ids = {t.id for t in plan.tasks}
        for num in range(1, 21):
            self.assertIn(f"TD-{num:02d}", task_ids)

    def test_duplicate_task_id_and_alias_rejected(self) -> None:
        manifest = {
            "schema_version": "1.0.0",
            "reference_date": "2026-12-29",
            "tasks": [_make_task("T-1"), _make_task("T-1")],
        }
        with self.assertRaisesRegex(bei.ManifestError, "duplicado"):
            bei.validate_and_build_plan(manifest, "test.md")

        alias_manifest = {
            "schema_version": "1.0.0",
            "reference_date": "2026-12-29",
            "tasks": [_make_task("T-1", alias="A-1"), _make_task("T-2", alias="A-1")],
        }
        with self.assertRaisesRegex(bei.ManifestError, "alias duplicado"):
            bei.validate_and_build_plan(alias_manifest, "test.md")

    def test_invalid_dependency_reference_rejected(self) -> None:
        manifest = {
            "schema_version": "1.0.0",
            "reference_date": "2026-12-29",
            "tasks": [_make_task("T-1", depends_on=["T-MISSING"])],
        }
        with self.assertRaisesRegex(bei.ManifestError, "inexistente"):
            bei.validate_and_build_plan(manifest, "test.md")

    def test_circular_dependencies_detected(self) -> None:
        # Self cycle
        self_cycle = {
            "schema_version": "1.0.0",
            "reference_date": "2026-12-29",
            "tasks": [_make_task("T-1", depends_on=["T-1"])],
        }
        with self.assertRaisesRegex(bei.ManifestError, "auto-dependência circular"):
            bei.validate_and_build_plan(self_cycle, "test.md")

        # 2-node cycle
        two_cycle = {
            "schema_version": "1.0.0",
            "reference_date": "2026-12-29",
            "tasks": [
                _make_task("A", depends_on=["B"]),
                _make_task("B", depends_on=["A"]),
            ],
        }
        with self.assertRaisesRegex(bei.ManifestError, "Dependência circular"):
            bei.validate_and_build_plan(two_cycle, "test.md")

        # 3-node cycle
        three_cycle = {
            "schema_version": "1.0.0",
            "reference_date": "2026-12-29",
            "tasks": [
                _make_task("A", depends_on=["C"]),
                _make_task("B", depends_on=["A"]),
                _make_task("C", depends_on=["B"]),
            ],
        }
        with self.assertRaisesRegex(bei.ManifestError, "Dependência circular"):
            bei.validate_and_build_plan(three_cycle, "test.md")

    def test_weighted_percentages_and_anti_inflation_rules(self) -> None:
        task = _make_task("W-1", state="IMPLEMENTADA", operational_required=True)
        task["implementation_criteria"] = [
            {"id": "I1", "description": "Core", "weight": 3, "done": True},
            {"id": "I2", "description": "Adapter", "weight": 1, "done": False},
        ]
        task["validation_criteria"] = [
            {"id": "V1", "description": "Offline", "weight": 2, "done": True},
            {"id": "V2", "description": "PG16 real", "weight": 3, "done": False},
        ]
        manifest = {
            "schema_version": "1.0.0",
            "reference_date": "2026-12-29",
            "tasks": [task],
        }
        plan = bei.validate_and_build_plan(manifest, "test.md")
        computed = plan.tasks[0]
        self.assertEqual(computed.implementation_pct, 75)
        self.assertEqual(computed.validation_pct, 40)
        self.assertEqual(computed.operational_readiness, "PARCIAL")

        # Blocked task with 100% code and 100% validation CANNOT be CONCLUIDA or VALIDADA_REAL
        blocked_concluida = _make_task(
            "B-1",
            state="CONCLUIDA",
            operational_required=True,
            human_blockers=["Falta aprovação humana"],
            impl_done=True,
            val_done=True,
        )
        with self.assertRaisesRegex(bei.ManifestError, "CONCLUIDA"):
            bei.validate_and_build_plan(
                {"schema_version": "1.0.0", "reference_date": "2026-12-29", "tasks": [blocked_concluida]},
                "test.md",
            )

        blocked_real = copy.deepcopy(blocked_concluida)
        blocked_real["state"] = "VALIDADA_REAL"
        with self.assertRaisesRegex(bei.ManifestError, "VALIDADA_REAL"):
            bei.validate_and_build_plan(
                {"schema_version": "1.0.0", "reference_date": "2026-12-29", "tasks": [blocked_real]},
                "test.md",
            )

        # Incomplete validation cannot be CONCLUIDA
        incomplete_val = _make_task("B-2", state="CONCLUIDA", impl_done=True, val_done=False)
        with self.assertRaisesRegex(bei.ManifestError, "validação=0%"):
            bei.validate_and_build_plan(
                {"schema_version": "1.0.0", "reference_date": "2026-12-29", "tasks": [incomplete_val]},
                "test.md",
            )

    def test_blocking_parallel_eligibility_and_reopened_propagation(self) -> None:
        manifest = {
            "schema_version": "1.0.0",
            "reference_date": "2026-12-29",
            "tasks": [
                _make_task("BASE-DONE", state="CONCLUIDA", impl_done=True, val_done=True),
                _make_task("FREE-A", priority="P0", state="PLANEADA", depends_on=["BASE-DONE"]),
                _make_task("FREE-B", priority="P1", state="IMPLEMENTADA", depends_on=[]),
                _make_task(
                    "REOPEN-1",
                    priority="P0",
                    state="REABERTA",
                    regression_note="Regressão de contrato em teste de integração.",
                ),
                _make_task("DOWN-1", state="VALIDADA_LOCALMENTE", depends_on=["REOPEN-1"]),
                _make_task("DOWN-2", state="IMPLEMENTADA", depends_on=["DOWN-1"]),
                _make_task(
                    "HUMAN-1",
                    state="BLOQUEADA_HUMANO",
                    owner="humano",
                    human_blockers=["Provisionar acesso"],
                ),
            ],
        }
        plan = bei.validate_and_build_plan(manifest, "test.md")
        by_id = {t.id: t for t in plan.tasks}

        self.assertEqual(plan.eligible_ids, ("FREE-A", "FREE-B"))
        self.assertEqual(plan.parallel_ids, ("FREE-A", "FREE-B"))
        self.assertEqual(plan.reopened_ids, ("REOPEN-1",))
        self.assertEqual(by_id["DOWN-1"].impacted_by_reopened, ("REOPEN-1",))
        self.assertEqual(by_id["DOWN-2"].impacted_by_reopened, ("REOPEN-1",))
        self.assertTrue(by_id["DOWN-1"].is_blocked)
        self.assertTrue(by_id["DOWN-2"].is_blocked)
        self.assertEqual(by_id["HUMAN-1"].operational_readiness, "BLOQUEADA")
        self.assertFalse(by_id["HUMAN-1"].is_eligible)

        # REABERTA without regression_note must fail
        missing_note = {
            "schema_version": "1.0.0",
            "reference_date": "2026-12-29",
            "tasks": [_make_task("R-1", state="REABERTA")],
        }
        with self.assertRaisesRegex(bei.ManifestError, "regression_note"):
            bei.validate_and_build_plan(missing_note, "test.md")

    def test_candidate_gap_deduplication(self) -> None:
        manifest = {
            "schema_version": "1.0.0",
            "reference_date": "2026-12-29",
            "tasks": [
                _make_task("TD-20", title="Escalabilidade, observabilidade e operação"),
            ],
            "candidate_gaps": [
                {
                    "id": "GAP-EXPLICIT",
                    "title": "Revisão de performance bundle",
                    "priority": "P2",
                    "source": "build",
                    "duplicate_of": "TD-20",
                },
                {
                    "id": "GAP-LEXICAL",
                    "title": "Escalabilidade observabilidade e operacao",
                    "priority": "P1",
                    "source": "audit",
                },
                {
                    "id": "GAP-UNIQUE",
                    "title": "Política de rotação automática de certificados TLS",
                    "priority": "P2",
                    "source": "review",
                },
            ],
        }
        plan = bei.validate_and_build_plan(manifest, "test.md")
        gaps_by_id = {g.id: g for g in plan.gaps}
        self.assertEqual(gaps_by_id["GAP-EXPLICIT"].status, "DUPLICATE")
        self.assertEqual(gaps_by_id["GAP-EXPLICIT"].matched_task_id, "TD-20")
        self.assertEqual(gaps_by_id["GAP-LEXICAL"].status, "DUPLICATE")
        self.assertEqual(gaps_by_id["GAP-LEXICAL"].matched_task_id, "TD-20")
        self.assertEqual(gaps_by_id["GAP-UNIQUE"].status, "UNIQUE")
        self.assertIsNone(gaps_by_id["GAP-UNIQUE"].matched_task_id)

    def test_deterministic_generation_and_check_detects_drift(self) -> None:
        manifest = {
            "schema_version": "1.0.0",
            "reference_date": "2026-12-29",
            "tasks": [
                _make_task("T-B", priority="P1"),
                _make_task("T-A", priority="P0"),
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            reg = Path(tmp) / "REGISTER.md"
            idx = Path(tmp) / "INDEX.md"
            reg.write_text(_wrap_manifest(manifest), encoding="utf-8")

            self.assertEqual(bei.build_index(reg, idx, check_only=False), 0)
            first = idx.read_text(encoding="utf-8")
            self.assertEqual(bei.build_index(reg, idx, check_only=True), 0)

            # Regenerate with reversed input order: output must be byte-identical
            manifest_rev = copy.deepcopy(manifest)
            manifest_rev["tasks"].reverse()
            reg.write_text(_wrap_manifest(manifest_rev), encoding="utf-8")
            self.assertEqual(bei.build_index(reg, idx, check_only=True), 0)
            self.assertEqual(bei.build_index(reg, idx, check_only=False), 0)
            self.assertEqual(idx.read_text(encoding="utf-8"), first)

            # Introduce drift in index: --check must fail (exit 1)
            idx.write_text(first + "\n<!-- drift -->\n", encoding="utf-8")
            self.assertEqual(bei.build_index(reg, idx, check_only=True), 1)

    def test_strategic_selection_separates_eligibility_from_priority(self) -> None:
        blocked_p0 = _make_task(
            "P0-BLOCKED",
            priority="P0",
            state="BLOQUEADA_HUMANO",
            human_blockers=["Requer aprovação externa"],
        )
        blocked_p0["strategic_profile"] = {"operational_impact": 5, "risk": 5, "effort": 1}

        high_leverage_p1 = _make_task(
            "P1-LEVERAGE",
            priority="P1",
            state="IMPLEMENTADA",
        )
        high_leverage_p1["execution_domain"] = "search"
        high_leverage_p1["strategic_profile"] = {"operational_impact": 5, "risk": 4, "effort": 2}

        low_leverage_p0 = _make_task(
            "P0-LOW-ROI",
            priority="P0",
            state="PLANEADA",
        )
        low_leverage_p0["execution_domain"] = "governance"
        low_leverage_p0["strategic_profile"] = {"operational_impact": 2, "risk": 2, "effort": 5}

        # Transitive dependents of P1-LEVERAGE
        child_a = _make_task("CHILD-A", depends_on=["P1-LEVERAGE"], state="PLANEADA")
        child_b = _make_task("CHILD-B", depends_on=["CHILD-A"], state="PLANEADA")
        # Child of P0-BLOCKED should raise hypothetical score of P0-BLOCKED, never eligibility
        child_blocked = _make_task("CHILD-BLK", depends_on=["P0-BLOCKED"], state="PLANEADA")

        manifest = {
            "schema_version": "1.1.0",
            "reference_date": "2026-12-29",
            "tasks": [
                blocked_p0,
                high_leverage_p1,
                low_leverage_p0,
                child_a,
                child_b,
                child_blocked,
            ],
        }
        plan = bei.validate_and_build_plan(manifest, "test.md")
        by_id = {t.id: t for t in plan.tasks}

        # Blocked P0 must never enter eligible or ranked_eligible
        self.assertNotIn("P0-BLOCKED", plan.eligible_ids)
        self.assertNotIn("P0-BLOCKED", plan.ranked_eligible_ids)
        self.assertEqual(by_id["P0-BLOCKED"].operational_readiness, "BLOQUEADA")

        # Strategic ranking puts high-leverage P1 ahead of low-ROI P0
        self.assertEqual(plan.ranked_eligible_ids, ("P1-LEVERAGE", "P0-LOW-ROI"))
        self.assertEqual(plan.selected_next_id, "P1-LEVERAGE")

        # Unlock counts reflect real direct and transitive dependents
        self.assertEqual(by_id["P1-LEVERAGE"].strategic.unlocked_direct, 1)
        self.assertEqual(by_id["P1-LEVERAGE"].strategic.unlocked_transitive, 2)

        # Direct check that _compute_unlock_counts excludes CONCLUIDA nodes
        counts = bei._compute_unlock_counts(
            ["ROOT", "OPEN-CHILD", "DONE-CHILD"],
            {"ROOT": (), "OPEN-CHILD": ("ROOT",), "DONE-CHILD": ("ROOT",)},
            {"ROOT": "CONCLUIDA", "OPEN-CHILD": "PLANEADA", "DONE-CHILD": "CONCLUIDA"},
        )
        self.assertEqual(counts["ROOT"], (1, 1))

        # Report explicitly records session-active-only execution boundary and rejection reason
        report = bei.build_selection_report(plan)
        self.assertEqual(report["execution_mode"], "SESSION_ACTIVE_ONLY_NO_DAEMON")
        self.assertEqual(report["selected"]["id"], "P1-LEVERAGE")
        self.assertEqual(len(report["rejected_eligible"]), 1)
        self.assertEqual(report["rejected_eligible"][0]["id"], "P0-LOW-ROI")
        self.assertIn("pontuação estratégica inferior", report["rejected_eligible"][0]["rejection_reason"])

    def test_parallelism_conflict_and_strategic_profile_validation(self) -> None:
        t1 = _make_task("A", priority="P1", state="PLANEADA")
        t1["execution_domain"] = "shared-backend"
        t2 = _make_task("B", priority="P1", state="PLANEADA")
        t2["execution_domain"] = "shared-backend"
        plan_conflict = bei.validate_and_build_plan(
            {"schema_version": "1.1.0", "reference_date": "2026-12-29", "tasks": [t1, t2]},
            "test.md",
        )
        self.assertEqual(plan_conflict.parallel_ids, ())
        for task in plan_conflict.tasks:
            self.assertFalse(task.strategic.parallel_safe)
            self.assertEqual(task.strategic.parallel_pts, 0.0)

        t2["execution_domain"] = "schemas"
        plan_parallel = bei.validate_and_build_plan(
            {"schema_version": "1.1.0", "reference_date": "2026-12-29", "tasks": [t1, t2]},
            "test.md",
        )
        self.assertEqual(set(plan_parallel.parallel_ids), {"A", "B"})

        bad_range = _make_task("BAD-1")
        bad_range["strategic_profile"] = {"operational_impact": 6, "risk": 3, "effort": 2}
        with self.assertRaisesRegex(bei.ManifestError, "entre 1 e 5"):
            bei.validate_and_build_plan(
                {"schema_version": "1.1.0", "reference_date": "2026-12-29", "tasks": [bad_range]},
                "test.md",
            )

        bad_bool = _make_task("BAD-2")
        bad_bool["strategic_profile"] = {"operational_impact": True, "risk": 3, "effort": 2}
        with self.assertRaisesRegex(bei.ManifestError, "entre 1 e 5"):
            bei.validate_and_build_plan(
                {"schema_version": "1.1.0", "reference_date": "2026-12-29", "tasks": [bad_bool]},
                "test.md",
            )

    def test_local_work_slices_prevent_premature_zero_eligibility(self) -> None:
        base_blk = _make_task(
            "PG16",
            priority="P0",
            state="BLOQUEADA_HUMANO",
            human_blockers=["Sem PG16 no sandbox"],
        )
        parent = _make_task(
            "TD-20",
            priority="P1",
            state="IMPLEMENTADA",
            depends_on=["PG16"],
            operational_required=True,
        )
        parent["local_work_slices"] = [
            {
                "id": "TD-20.L1",
                "title": "Code-splitting Vite (<500 kB)",
                "execution_domain": "frontend-build",
                "status": "OPEN",
                "operational_impact": 4,
                "risk": 3,
                "effort": 2,
                "acceptance_criterion": "Zero aviso Vite >500 kB",
                "next_step": "Configurar manualChunks em vite.config.ts",
            },
            {
                "id": "TD-20.L2",
                "title": "Auditoria pós-split",
                "execution_domain": "frontend-build",
                "status": "OPEN",
                "depends_on_local": ["TD-20.L1"],
                "operational_impact": 3,
                "risk": 2,
                "effort": 1,
                "acceptance_criterion": "npm test e build verdes",
                "next_step": "Executar build e testes",
            },
            {
                "id": "TD-20.E1",
                "title": "Carga p95 k6 em staging",
                "execution_domain": "staging-load",
                "status": "BLOCKED_EXTERNAL",
                "external_blocker": "Exige staging PG16 real",
                "acceptance_criterion": "p95 medido",
                "next_step": "Executar k6 em staging",
            },
        ]
        plan = bei.validate_and_build_plan(
            {"schema_version": "1.2.0", "reference_date": "2026-12-29", "tasks": [base_blk, parent]},
            "test.md",
        )
        by_id = {t.id: t for t in plan.tasks}
        # Whole parent remains operationally blocked (anti-inflation!)
        self.assertTrue(by_id["TD-20"].is_blocked)
        self.assertEqual(by_id["TD-20"].operational_readiness, "BLOQUEADA")
        self.assertEqual(plan.eligible_ids, ())
        # Selector still picks TD-20.L1 while TD-20.L2 waits on L1
        self.assertEqual(plan.selected_next_kind, "local_slice")
        self.assertEqual(plan.selected_next_id, "TD-20.L1")
        self.assertEqual([s.id for s in plan.actionable_slices], ["TD-20.L1"])

        report = bei.build_selection_report(plan)
        self.assertEqual(report["blocked_operational_count"], 2)
        self.assertEqual(report["actionable_local_slices_count"], 1)
        self.assertEqual(report["selected"]["id"], "TD-20.L1")

        # Duplicate / colliding slice ID and local cycle rejected
        dup_slice = copy.deepcopy(parent)
        dup_slice["local_work_slices"] = [
            {
                "id": "TD-20",
                "title": "Colisão",
                "status": "OPEN",
                "acceptance_criterion": "ok",
                "next_step": "ok",
            }
        ]
        with self.assertRaisesRegex(bei.ManifestError, "colide"):
            bei.validate_and_build_plan(
                {"schema_version": "1.2.0", "reference_date": "2026-12-29", "tasks": [base_blk, dup_slice]},
                "test.md",
            )

        cyc_slice = copy.deepcopy(parent)
        cyc_slice["local_work_slices"] = [
            {"id": "S1", "title": "A", "status": "OPEN", "depends_on_local": ["S2"], "acceptance_criterion": "ok", "next_step": "ok"},
            {"id": "S2", "title": "B", "status": "OPEN", "depends_on_local": ["S1"], "acceptance_criterion": "ok", "next_step": "ok"},
        ]
        with self.assertRaisesRegex(bei.ManifestError, "Dependência circular"):
            bei.validate_and_build_plan(
                {"schema_version": "1.2.0", "reference_date": "2026-12-29", "tasks": [base_blk, cyc_slice]},
                "test.md",
            )

    def test_approved_for_autopilot_validation_and_selection(self) -> None:
        unapproved = _make_task("A-1", priority="P0", state="PLANEADA")
        approved = _make_task("A-2", priority="P1", state="PLANEADA")
        approved["approved_for_autopilot"] = True
        parent = _make_task(
            "P-1",
            priority="P0",
            state="BLOQUEADA_HUMANO",
            human_blockers=["Aguarda PG16"],
            operational_required=True,
        )
        parent["local_work_slices"] = [
            {
                "id": "P-1.L1",
                "title": "Fatia aprovada",
                "status": "OPEN",
                "approved_for_autopilot": True,
                "operational_impact": 5,
                "risk": 5,
                "effort": 1,
                "acceptance_criterion": "OK offline",
                "next_step": "Implementar fatia",
            }
        ]
        plan = bei.validate_and_build_plan(
            {"schema_version": "1.2.0", "reference_date": "2026-12-31", "tasks": [unapproved, approved, parent]},
            "test.md",
        )
        by_id = {t.id: t for t in plan.tasks}
        self.assertFalse(by_id["A-1"].approved_for_autopilot)
        self.assertTrue(by_id["A-2"].approved_for_autopilot)
        self.assertTrue(by_id["P-1"].local_slices[0].approved_for_autopilot)

        report = bei.build_selection_report(plan)
        self.assertEqual(report["autopilot_approved_count"], 2)
        self.assertEqual(report["autopilot_next"]["id"], "P-1.L1")

        rendered = bei.render_execution_index(plan)
        self.assertIn("Fila Piloto Automático (`approved_for_autopilot: true`):", rendered)
        self.assertIn("`P-1.L1`", rendered)

        bad_task = _make_task("BAD-1", state="PLANEADA")
        bad_task["approved_for_autopilot"] = "yes"
        with self.assertRaisesRegex(bei.ManifestError, "approved_for_autopilot"):
            bei.validate_and_build_plan(
                {"schema_version": "1.2.0", "reference_date": "2026-12-31", "tasks": [bad_task]},
                "test.md",
            )


if __name__ == "__main__":
    unittest.main()
