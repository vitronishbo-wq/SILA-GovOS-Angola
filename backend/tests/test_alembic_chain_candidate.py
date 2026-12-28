from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VERSIONS_DIR = ROOT / "backend" / "alembic" / "versions"
ACTIVE_0004 = VERSIONS_DIR / "0004_abac_clearance.py"
CANDIDATE_0004 = ROOT / "backend" / "alembic" / "versions_candidate" / "0004_abac_clearance.py"
DRAFT_0004_SQL = ROOT / "schemas" / "migrations_draft" / "0004_abac_clearance.sql"
MAIN_PY = ROOT / "backend" / "app" / "main.py"


def _extract_revision_meta(py_file: Path) -> tuple[str | None, str | None]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    revision: str | None = None
    down_revision: str | None = None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in {"revision", "down_revision"}:
                    val = ast.literal_eval(node.value)
                    if target.id == "revision":
                        revision = val
                    else:
                        down_revision = val
    return revision, down_revision


class AlembicChainAndCandidateTest(unittest.TestCase):
    def test_active_alembic_head_is_strictly_0007(self) -> None:
        files = sorted(p for p in VERSIONS_DIR.glob("*.py") if not p.name.startswith("__"))
        self.assertEqual(len(files), 7, f"Unexpected active Alembic revisions: {[f.name for f in files]}")

        revisions: dict[str, str | None] = {}
        for py_file in files:
            rev, down = _extract_revision_meta(py_file)
            self.assertIsNotNone(rev, f"Missing revision in {py_file.name}")
            self.assertNotIn(rev, revisions, f"Duplicate Alembic revision ID: {rev}")
            revisions[rev] = down  # type: ignore[index]

        parents = {down for down in revisions.values() if down is not None}
        heads = sorted(set(revisions.keys()) - parents)
        self.assertEqual(heads, ["0007_media_assets_persistence"])
        self.assertEqual(revisions["0007_media_assets_persistence"], "0006_dossiers_triage")
        self.assertEqual(revisions["0006_dossiers_triage"], "0005_audit_events_append_only")
        self.assertEqual(revisions["0005_audit_events_append_only"], "0004_abac_clearance")
        self.assertEqual(revisions["0004_abac_clearance"], "0003_metadata_ver_append_only")
        self.assertEqual(revisions["0003_metadata_ver_append_only"], "0002_metadata_crosslink_jobs")
        self.assertEqual(revisions["0002_metadata_crosslink_jobs"], "0001_initial_foundation")
        self.assertIsNone(revisions["0001_initial_foundation"])

    def test_promoted_0005_audit_events_append_only_aligned(self) -> None:
        promoted_0005 = VERSIONS_DIR / "0005_audit_events_append_only.py"
        candidate_dir = ROOT / "backend" / "alembic" / "versions_candidate"
        self.assertTrue(promoted_0005.is_file())
        self.assertFalse((candidate_dir / "0005_audit_events_append_only.py").exists())

        rev, down = _extract_revision_meta(promoted_0005)
        self.assertEqual(rev, "0005_audit_events_append_only")
        self.assertEqual(down, "0004_abac_clearance")

        src_0005 = promoted_0005.read_text(encoding="utf-8")
        for token in (
            "def upgrade() -> None:",
            "def downgrade() -> None:",
            "chk_audit_events_outcome",
            "CHECK (outcome IN ('ALLOWED', 'DENIED', 'INFO'))",
            "prevent_audit_events_mutation",
            "trg_audit_events_append_only",
            "BEFORE UPDATE OR DELETE ON audit_events",
            "DROP TRIGGER IF EXISTS trg_audit_events_append_only ON audit_events;",
            "DROP FUNCTION IF EXISTS prevent_audit_events_mutation();",
            "DROP CONSTRAINT IF EXISTS chk_audit_events_outcome;",
        ):
            self.assertIn(token, src_0005)
        self.assertNotIn("CASCADE", src_0005.upper())

        models_src = (ROOT / "backend" / "app" / "models.py").read_text(encoding="utf-8")
        self.assertIn("chk_audit_events_outcome", models_src)
        self.assertIn("outcome IN ('ALLOWED', 'DENIED', 'INFO')", models_src)

    def test_promoted_linear_chain_0001_to_0007_single_head(self) -> None:
        candidate_dir = ROOT / "backend" / "alembic" / "versions_candidate"
        promoted_audit = VERSIONS_DIR / "0005_audit_events_append_only.py"
        promoted_dossiers = VERSIONS_DIR / "0006_dossiers_triage.py"
        promoted_media = VERSIONS_DIR / "0007_media_assets_persistence.py"
        self.assertTrue(promoted_audit.is_file())
        self.assertTrue(promoted_dossiers.is_file())
        self.assertTrue(promoted_media.is_file())
        self.assertFalse((candidate_dir / "0005_audit_events_append_only.py").exists())
        self.assertFalse((candidate_dir / "0005_dossiers_triage.py").exists())
        self.assertFalse((candidate_dir / "0006_dossiers_triage.py").exists())
        self.assertFalse((candidate_dir / "0007_media_assets_persistence.py").exists())
        self.assertEqual(
            [p for p in candidate_dir.glob("*.py") if not p.name.startswith("__")],
            [],
            "versions_candidate/ must have zero leftover migration files after promotion",
        )

        dossiers_src = promoted_dossiers.read_text(encoding="utf-8")
        self.assertIn("Revises: 0005_audit_events_append_only", dossiers_src)
        media_src = promoted_media.read_text(encoding="utf-8")
        self.assertIn("Revises: 0006_dossiers_triage", media_src)

        all_files = sorted(p for p in VERSIONS_DIR.glob("*.py") if not p.name.startswith("__"))
        self.assertEqual(len(all_files), 7, f"Unexpected active Alembic files: {[f.name for f in all_files]}")

        revisions: dict[str, str | None] = {}
        for py_file in all_files:
            rev, down = _extract_revision_meta(py_file)
            self.assertIsInstance(rev, str, f"Invalid revision ID in {py_file.name}")
            self.assertNotIn(rev, revisions, f"Duplicate Alembic revision ID: {rev}")
            self.assertTrue(
                down is None or isinstance(down, str),
                f"Merge head / non-linear down_revision forbidden in {py_file.name}: {down!r}",
            )
            revisions[rev] = down  # type: ignore[index]

        for rev, down in revisions.items():
            if down is not None:
                self.assertIn(down, revisions, f"Missing parent revision '{down}' referenced by '{rev}'")

        parents = {down for down in revisions.values() if down is not None}
        heads = sorted(set(revisions.keys()) - parents)
        self.assertEqual(heads, ["0007_media_assets_persistence"])

        # Walk from single head back to root and verify zero cycles and exact linear order
        walked: list[str] = []
        seen: set[str] = set()
        cursor: str | None = heads[0]
        while cursor is not None:
            self.assertNotIn(cursor, seen, f"Cycle detected at revision '{cursor}'")
            seen.add(cursor)
            walked.append(cursor)
            cursor = revisions[cursor]
        walked.reverse()

        self.assertEqual(
            walked,
            [
                "0001_initial_foundation",
                "0002_metadata_crosslink_jobs",
                "0003_metadata_ver_append_only",
                "0004_abac_clearance",
                "0005_audit_events_append_only",
                "0006_dossiers_triage",
                "0007_media_assets_persistence",
            ],
        )

    def test_promoted_0004_matches_draft_sql_and_links_to_0003(self) -> None:
        self.assertTrue(ACTIVE_0004.is_file())
        self.assertFalse(CANDIDATE_0004.exists(), "0004 must not remain duplicated in versions_candidate/")
        self.assertTrue(DRAFT_0004_SQL.is_file())

        rev, down = _extract_revision_meta(ACTIVE_0004)
        self.assertEqual(rev, "0004_abac_clearance")
        self.assertEqual(down, "0003_metadata_ver_append_only")

        active_src = ACTIVE_0004.read_text(encoding="utf-8")
        draft_src = DRAFT_0004_SQL.read_text(encoding="utf-8")

        self.assertIn("def upgrade() -> None:", active_src)
        self.assertIn("def downgrade() -> None:", active_src)
        active_tree = ast.parse(active_src, filename=str(ACTIVE_0004))
        sql_literals = [
            node.args[0].value
            for node in ast.walk(active_tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "execute"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ]
        self.assertGreaterEqual(len(sql_literals), 7)
        for sql in sql_literals:
            self.assertNotIn("CASCADE", sql.upper())

        draft_constraints = set(re.findall(r"CONSTRAINT\s+(chk_subject_clearances_[a-z_]+)", draft_src))
        self.assertEqual(len(draft_constraints), 6)
        for cname in sorted(draft_constraints):
            self.assertIn(cname, active_src, f"Missing constraint in promoted 0004: {cname}")

        for obj in (
            "CREATE TABLE IF NOT EXISTS subject_clearances",
            "ix_subject_clearances_active_user",
            "ix_subject_clearances_granted_by",
            "ON DELETE RESTRICT",
            "isfinite(granted_at_utc)",
            "DROP INDEX IF EXISTS ix_subject_clearances_granted_by;",
            "DROP INDEX IF EXISTS ix_subject_clearances_active_user;",
            "DROP TABLE IF EXISTS subject_clearances;",
        ):
            self.assertIn(obj, active_src)

        main_src = MAIN_PY.read_text(encoding="utf-8")
        self.assertIn("CLEARANCE_PROVIDER: ClearanceProvider = UnconfiguredClearanceProvider()", main_src)


if __name__ == "__main__":
    unittest.main()
