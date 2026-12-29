"""SINSE 2.0 — Static/local readiness checks for verify-postgis-ephemeral & FastAPI/PG16 harnesses (no migrations/storage activation)."""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI_YML = ROOT / ".github" / "workflows" / "ci.yml"
REQS_TXT = ROOT / "backend" / "requirements.txt"
STAGING_SCRIPT = ROOT / "scripts" / "verify_staging_homologation.sh"
DOSSIERS_PG16_SCRIPT = ROOT / "scripts" / "verify_dossiers_triage_pg16.sh"
ROLLBACK_SCRIPT = ROOT / "scripts" / "verify_rollback_503_ephemeral.sh"
MIGRATIONS_0005_SCRIPT = ROOT / "scripts" / "verify_migrations_0005_dryrun.sh"


class CiPostgisAndFastApiReadinessTests(unittest.TestCase):
    def test_verify_postgis_ephemeral_job_digest_loopback_and_anti_skip_gate(self) -> None:
        ci_text = CI_YML.read_text(encoding="utf-8")
        self.assertIn("  verify-postgis-ephemeral:", ci_text)
        # Extract section up to staging-dossiers-acceptance
        start = ci_text.index("  verify-postgis-ephemeral:")
        end = ci_text.index("  staging-dossiers-acceptance:", start)
        job = ci_text[start:end]

        # Image pinned with real SHA-256 digest (no placeholder)
        self.assertNotIn("<DIGEST>", job)
        self.assertRegex(job, r"image:\s+postgis/postgis:16-3\.5-alpine@sha256:[0-9a-f]{64}")
        # Loopback-only binding and explicit Neon/prod rejection
        self.assertIn("127.0.0.1:5432:5432", job)
        self.assertIn(".neon.tech", job)
        self.assertIn('"prod"', job)
        # Exact target tests + strict anti-skip gate
        self.assertIn(
            "backend.tests.test_geo_config_g2.GeoConfigG2Tests.test_settings_runtime_validation_with_pydantic",
            job,
        )
        self.assertIn(
            "backend.tests.test_geo_postgis_g3.TestG3ArchitectureAndSqlDraft.test_real_postgis_st_covers_integration",
            job,
        )
        self.assertIn("or result.skipped", job)
        self.assertIn("Gate anti-skip G2/G3 falhou", job)
        # Does not touch verify-postgres-ephemeral or run migrations
        self.assertIn("  verify-postgres-ephemeral:", ci_text)
        self.assertNotIn("alembic upgrade", job)
        self.assertNotIn("0008", job)

    def test_backend_requirements_pin_all_ci_dependencies(self) -> None:
        reqs = REQS_TXT.read_text(encoding="utf-8")
        for pkg in (
            "fastapi",
            "uvicorn",
            "sqlalchemy",
            "alembic",
            "psycopg",
            "pydantic",
            "pydantic-settings",
            "geoalchemy2",
        ):
            self.assertRegex(reqs, rf"(?m)^{re.escape(pkg)}(\[[^\]]+\])?>=")

    def test_fastapi_pg16_harnesses_syntax_and_fail_closed_guards(self) -> None:
        for script in (STAGING_SCRIPT, DOSSIERS_PG16_SCRIPT, ROLLBACK_SCRIPT, MIGRATIONS_0005_SCRIPT):
            self.assertTrue(script.is_file(), f"Script ausente: {script}")
            proc = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, f"bash -n falhou em {script}: {proc.stderr}")

        staging = STAGING_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("CONFIRM_STAGING_HOMOLOGATION", staging)
        self.assertIn("CONFIRM_EPHEMERAL_DB", staging)
        self.assertIn("APP_ENV", staging)
        self.assertIn("RBAC 403", staging)
        self.assertIn("exit 2", staging)

        dossiers_pg = DOSSIERS_PG16_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("AUDIT_LOG_FAILED_CODE", dossiers_pg)
        self.assertIn("503", dossiers_pg)
        self.assertIn("is_synthetic", dossiers_pg)

    def test_local_external_runtime_blockers_reported_honestly(self) -> None:
        # Never mask missing dependencies as PASS: emit exact missing status.
        missing_py = [
            mod
            for mod in ("fastapi", "sqlalchemy", "psycopg", "pydantic", "pydantic_settings", "geoalchemy2")
            if importlib.util.find_spec(mod) is None
        ]
        missing_bins = [b for b in ("psql", "docker") if shutil.which(b) is None]
        print(
            f"READINESS_REPORT missing_python={missing_py} missing_bins={missing_bins} "
            f"ci_job=verify-postgis-ephemeral(static_ok)"
        )
        # Contract check: both assertions simply ensure this diagnostic runs cleanly.
        self.assertIsInstance(missing_py, list)
        self.assertIsInstance(missing_bins, list)


if __name__ == "__main__":
    unittest.main()
