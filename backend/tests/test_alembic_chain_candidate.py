from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VERSIONS_DIR = ROOT / "backend" / "alembic" / "versions"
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
    def test_active_alembic_head_is_strictly_0003(self) -> None:
        files = sorted(p for p in VERSIONS_DIR.glob("*.py") if not p.name.startswith("__"))
        self.assertEqual(len(files), 3, f"Unexpected active Alembic revisions: {[f.name for f in files]}")

        revisions: dict[str, str | None] = {}
        for py_file in files:
            self.assertFalse(py_file.name.startswith("0004"), f"0004 must not be active: {py_file.name}")
            self.assertFalse(py_file.name.startswith("0005"), f"0005 must not be active: {py_file.name}")
            rev, down = _extract_revision_meta(py_file)
            self.assertIsNotNone(rev, f"Missing revision in {py_file.name}")
            revisions[rev] = down  # type: ignore[index]

        parents = {down for down in revisions.values() if down is not None}
        heads = sorted(set(revisions.keys()) - parents)
        self.assertEqual(heads, ["0003_metadata_ver_append_only"])
        self.assertEqual(revisions["0003_metadata_ver_append_only"], "0002_metadata_crosslink_jobs")
        self.assertEqual(revisions["0002_metadata_crosslink_jobs"], "0001_initial_foundation")
        self.assertIsNone(revisions["0001_initial_foundation"])

    def test_candidate_0004_matches_draft_sql_and_links_to_0003(self) -> None:
        self.assertTrue(CANDIDATE_0004.is_file())
        self.assertTrue(DRAFT_0004_SQL.is_file())

        rev, down = _extract_revision_meta(CANDIDATE_0004)
        self.assertEqual(rev, "0004_abac_clearance")
        self.assertEqual(down, "0003_metadata_ver_append_only")

        cand_src = CANDIDATE_0004.read_text(encoding="utf-8")
        draft_src = DRAFT_0004_SQL.read_text(encoding="utf-8")

        self.assertIn("def upgrade() -> None:", cand_src)
        self.assertIn("def downgrade() -> None:", cand_src)
        cand_tree = ast.parse(cand_src, filename=str(CANDIDATE_0004))
        sql_literals = [
            node.args[0].value
            for node in ast.walk(cand_tree)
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
            self.assertIn(cname, cand_src, f"Missing constraint in candidate 0004: {cname}")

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
            self.assertIn(obj, cand_src)

        main_src = MAIN_PY.read_text(encoding="utf-8")
        self.assertIn("CLEARANCE_PROVIDER: ClearanceProvider = UnconfiguredClearanceProvider()", main_src)


if __name__ == "__main__":
    unittest.main()
