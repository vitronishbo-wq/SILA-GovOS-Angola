"""Fail-closed contract tests for scripts/verify_watchlists_0009_staging.sh and CI manual staging job."""

from __future__ import annotations

import os
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "verify_watchlists_0009_staging.sh"
CI_YML = ROOT / ".github" / "workflows" / "ci.yml"


class Watchlists0009StagingScriptTests(unittest.TestCase):
    def test_script_exists_passes_bash_and_python_syntax(self) -> None:
        self.assertTrue(SCRIPT.is_file(), f"Missing script: {SCRIPT}")
        proc = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)

        content = SCRIPT.read_text(encoding="utf-8")
        py_blocks = re.findall(r"<<'PY'\n(.*?)\nPY", content, re.S)
        self.assertGreaterEqual(len(py_blocks), 3)
        for idx, block in enumerate(py_blocks):
            with self.subTest(block=idx):
                compile(block, f"{SCRIPT.name}:PY{idx}", "exec")

    def test_script_safety_invariants(self) -> None:
        content = SCRIPT.read_text(encoding="utf-8")
        for token in (
            "set -euo pipefail",
            "umask 077",
            "CLEANUP_DONE=0",
            "trap 'cleanup $?' EXIT",
            "trap 'cleanup 130' INT",
            "trap 'cleanup 143' TERM",
            "trap 'cleanup 129' HUP",
            "staging|test|ci",
            "CONFIRM_STAGING_WATCHLISTS_0009",
            "CONFIRM_EPHEMERAL_DB",
            "CONFIRM_STAGING_ROLLBACK_DROPS_0009_DATA",
            "validate_disposable_db_url",
            "BLOCKED:",
            "exit 2",
            "0008_role_permission_bootstrap",
            "0009_watchlists_outbox",
            "uq_watchlists_creator_client_request",
            "chk_watchlist_outbox_processing_lease",
            "trg_watchlist_versions_append_only",
            "trg_watchlist_dead_letters_append_only",
            "trg_watchlist_alert_transitions_append_only",
            "engine1.dispose()",
            "diff -u",
            "is_synthetic=True",
            "mask_url_in_ci",
        ):
            with self.subTest(token=token):
                self.assertIn(token, content)

        self.assertNotIn("0003_metadata_versions_append_only", content)
        self.assertNotIn("user_sessions", content)
        self.assertNotIn("CASCADE", content)

    def test_fail_closed_env_and_confirmation_guards(self) -> None:
        base_env = {
            k: v
            for k, v in os.environ.items()
            if k
            not in {
                "APP_ENV",
                "CONFIRM_STAGING_WATCHLISTS_0009",
                "CONFIRM_EPHEMERAL_DB",
                "VERIFY_ROLLBACK",
                "CONFIRM_STAGING_ROLLBACK_DROPS_0009_DATA",
            }
        }
        for bad_env in ("", "production", "PRODUCTION", "prod", "live", "dev"):
            with self.subTest(app_env=bad_env or "<unset>"):
                env = dict(base_env)
                if bad_env:
                    env["APP_ENV"] = bad_env
                proc = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn("Recusado", proc.stderr)

        with self.subTest(case="missing_confirm"):
            proc = subprocess.run(
                ["bash", str(SCRIPT)],
                env={**base_env, "APP_ENV": "staging"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertIn("CONFIRM_STAGING_WATCHLISTS_0009", proc.stderr)

        with self.subTest(case="isolated_missing_ephemeral_confirm"):
            proc = subprocess.run(
                ["bash", str(SCRIPT), "--isolated"],
                env={**base_env, "APP_ENV": "staging", "CONFIRM_STAGING_WATCHLISTS_0009": "true"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertIn("CONFIRM_EPHEMERAL_DB", proc.stderr)

        with self.subTest(case="external_rollback_missing_drop_confirm"):
            proc = subprocess.run(
                ["bash", str(SCRIPT)],
                env={
                    **base_env,
                    "APP_ENV": "staging",
                    "CONFIRM_STAGING_WATCHLISTS_0009": "true",
                    "VERIFY_ROLLBACK": "true",
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertIn("CONFIRM_STAGING_ROLLBACK_DROPS_0009_DATA", proc.stderr)

    def test_url_validator_rejects_bad_schemes_prod_names_and_nonlocal_without_opt_in(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        marker = 'python3 - "${raw_url}" "${allow_nonlocal}" <<\'PY\'\n'
        start = text.index(marker) + len(marker)
        end = text.index("\nPY\n", start)
        py_body = text[start:end]

        for url, allow_nonlocal, msg in (
            ("mysql://u:p@127.0.0.1:3306/test_db", "false", "Esquema"),
            ("postgresql://u:p@127.0.0.1:5432/", "false", "sem nome"),
            ("postgresql://u:p@127.0.0.1:5432/sinse_production", "false", "operacional/produção"),
            ("postgresql://u:p@127.0.0.1:5432/app_prod", "false", "operacional/produção"),
            ("postgresql://u:p@db.internal:5432/sinse_staging", "false", "loopback"),
        ):
            with self.subTest(url=url):
                proc = subprocess.run(
                    ["python3", "-c", py_body, url, allow_nonlocal],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertIn(msg, proc.stderr)

        proc = subprocess.run(
            ["python3", "-c", py_body, "postgresql+psycopg://u:p@staging.db:5432/sinse_staging", "true"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "sinse_staging")

    def test_reports_blocked_when_runtime_deps_missing(self) -> None:
        proc = subprocess.run(
            ["/bin/bash", str(SCRIPT)],
            env={
                "PATH": str(ROOT / "scripts"),
                "APP_ENV": "staging",
                "CONFIRM_STAGING_WATCHLISTS_0009": "true",
            },
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("BLOCKED:", proc.stderr)

    def test_ci_workflow_adds_manual_staging_0009_job_and_aligns_migrate_db_to_0009(self) -> None:
        ci_text = CI_YML.read_text(encoding="utf-8")
        self.assertIn("run_staging_watchlists_0009:", ci_text)
        self.assertIn("verify_watchlists_0009_rollback:", ci_text)
        self.assertIn("  staging-watchlists-0009-acceptance:", ci_text)

        start = ci_text.index("  staging-watchlists-0009-acceptance:")
        end = ci_text.index("  migrate-db:", start)
        staging_job = ci_text[start:end]
        self.assertIn("workflow_dispatch", staging_job)
        self.assertIn("github.event.inputs.run_staging_watchlists_0009 == 'true'", staging_job)
        self.assertIn("STAGING_WATCHLISTS_DATABASE_URL", staging_job)
        self.assertIn("bash scripts/verify_watchlists_0009_staging.sh", staging_job)

        migrate_section = ci_text[end : ci_text.index("  detect-frontend-changes:", end)]
        self.assertIn('TARGET_REV="0009_watchlists_outbox"', migrate_section)
        self.assertIn("0008_role_permission_bootstrap|0009_watchlists_outbox)", migrate_section)


if __name__ == "__main__":
    unittest.main()
