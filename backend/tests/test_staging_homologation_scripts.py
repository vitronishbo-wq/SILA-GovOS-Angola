from __future__ import annotations

import os
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"

HOMOLOG_SCRIPT = SCRIPTS_DIR / "verify_staging_homologation.sh"
ROLLBACK_SCRIPT = SCRIPTS_DIR / "verify_rollback_503_ephemeral.sh"
MIG_DRYRUN_SCRIPT = SCRIPTS_DIR / "verify_migrations_0004_dryrun.sh"
ALL_NEW_SCRIPTS = (HOMOLOG_SCRIPT, ROLLBACK_SCRIPT, MIG_DRYRUN_SCRIPT)


class StagingHomologationScriptsTest(unittest.TestCase):
    def test_all_scripts_exist_and_pass_bash_syntax(self) -> None:
        for script in ALL_NEW_SCRIPTS:
            with self.subTest(script=script.name):
                self.assertTrue(script.is_file(), f"Missing script: {script}")
                proc = subprocess.run(
                    ["bash", "-n", str(script)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_safety_invariants_and_exact_schema_identifiers(self) -> None:
        for script in ALL_NEW_SCRIPTS:
            content = script.read_text(encoding="utf-8")
            with self.subTest(script=script.name):
                self.assertIn("set -euo pipefail", content)
                self.assertIn("umask 077", content)
                self.assertIn("CLEANUP_DONE=0", content)
                self.assertIn("trap 'cleanup 130' INT", content)
                self.assertIn("trap 'cleanup 143' TERM", content)
                self.assertIn("trap 'cleanup 129' HUP", content)
                self.assertIn("trap 'cleanup $?' EXIT", content)
                self.assertIn("staging|test|ci", content)
                self.assertIn("BLOCKED:", content)
                self.assertIn("exit 2", content)
                self.assertNotIn("user_sessions", content)
                self.assertNotIn("0003_metadata_versions_append_only", content)
                self.assertIn("validate_disposable_db_url", content)
                self.assertIn("CONFIRM_NONLOCAL_EPHEMERAL_HOST", content)
                self.assertNotIn("DROP TABLE IF EXISTS subject_clearances CASCADE", content)

        homolog_text = HOMOLOG_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("--isolated", homolog_text)
        self.assertIn("CONFIRM_STAGING_HOMOLOGATION", homolog_text)
        self.assertIn("CONFIRM_EPHEMERAL_DB", homolog_text)
        self.assertIn("ALLOW_SYNTHETIC_STAGING_AUTH", homolog_text)
        self.assertIn("ROLE_MATRIX", homolog_text)
        self.assertIn("SYNTHETIC_ANALYST_UID", homolog_text)
        self.assertIn("SYNTHETIC_AUDITOR_UID", homolog_text)
        self.assertIn("SYNTHETIC_HARNESS_DENY_UNKNOWN_SUBJECT", homolog_text)
        self.assertIn("sinse_homolog_", homolog_text)
        self.assertIn("/api/system/status", homolog_text)
        self.assertIn("/api/connectors/status", homolog_text)
        self.assertIn("/api/connectors/consulta_entidade/query", homolog_text)
        self.assertIn("CONNECTOR_QUERY", homolog_text)
        self.assertIn("ACCESS_ALLOWED", homolog_text)
        self.assertIn("METADATA_CREATED", homolog_text)
        self.assertIn("METADATA_UPDATED", homolog_text)
        self.assertIn("METADATA_ARCHIVED", homolog_text)
        self.assertIn("--data-binary @-", homolog_text)
        self.assertIn("--connect-timeout", homolog_text)

        rollback_text = ROLLBACK_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("CONFIRM_EPHEMERAL_DB", rollback_text)
        self.assertIn("ALLOW_SYNTHETIC_STAGING_AUTH", rollback_text)
        self.assertIn("EPHEMERAL_PROBE_DENY_UNKNOWN_SUBJECT", rollback_text)
        self.assertIn("REVOKE INSERT ON TABLE audit_events", rollback_text)
        self.assertIn("AUDIT_LOG_FAILED", rollback_text)
        self.assertIn("503", rollback_text)
        self.assertIn("DROP DATABASE IF EXISTS", rollback_text)
        self.assertIn("DROP ROLE IF EXISTS", rollback_text)
        self.assertIn("pg_terminate_backend", rollback_text)
        self.assertIn("CROSSLINK_EXECUTED", rollback_text)
        self.assertIn("current_database()", rollback_text)

        mig_text = MIG_DRYRUN_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("CONFIRM_EPHEMERAL_DB", mig_text)
        self.assertIn("0003_metadata_ver_append_only", mig_text)
        self.assertIn("0002_metadata_crosslink_jobs", mig_text)
        self.assertIn("trg_metadata_versions_append_only", mig_text)
        self.assertIn("TRG_ON_0002", mig_text)
        self.assertIn("catalog_before.txt", mig_text)
        self.assertIn("catalog_after.txt", mig_text)
        self.assertIn("diff -u", mig_text)
        self.assertIn("sessions", mig_text)
        self.assertIn("DROP INDEX IF EXISTS ix_subject_clearances_granted_by;", mig_text)
        self.assertIn("DROP INDEX IF EXISTS ix_subject_clearances_active_user;", mig_text)
        self.assertIn("DROP TABLE IF EXISTS subject_clearances;", mig_text)
        self.assertIn("to_regclass", mig_text)

    def test_scripts_fail_closed_for_invalid_or_missing_env_and_confirmation(self) -> None:
        base_env = {
            k: v
            for k, v in os.environ.items()
            if k
            not in {
                "APP_ENV",
                "CONFIRM_STAGING_HOMOLOGATION",
                "CONFIRM_EPHEMERAL_DB",
                "ALLOW_SYNTHETIC_STAGING_AUTH",
            }
        }
        invalid_envs = ("", "production", "PRODUCTION", "prod", "live", "dev")
        for script in ALL_NEW_SCRIPTS:
            for env_val in invalid_envs:
                with self.subTest(script=script.name, app_env=env_val or "<unset>"):
                    env = dict(base_env)
                    if env_val:
                        env["APP_ENV"] = env_val
                    proc = subprocess.run(
                        ["bash", str(script)],
                        env=env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 1, proc.stderr)
                    self.assertIn("Recusado", proc.stderr)

            with self.subTest(case="missing_confirm", script=script.name):
                proc = subprocess.run(
                    ["bash", str(script)],
                    env={**base_env, "APP_ENV": "staging"},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn("Recusado", proc.stderr)

    def test_isolated_homolog_and_rollback_require_explicit_synthetic_auth_opt_in(self) -> None:
        base_env = {
            k: v
            for k, v in os.environ.items()
            if k
            not in {
                "APP_ENV",
                "CONFIRM_STAGING_HOMOLOGATION",
                "CONFIRM_EPHEMERAL_DB",
                "ALLOW_SYNTHETIC_STAGING_AUTH",
            }
        }
        proc = subprocess.run(
            ["bash", str(HOMOLOG_SCRIPT), "--isolated"],
            env={
                **base_env,
                "APP_ENV": "staging",
                "CONFIRM_STAGING_HOMOLOGATION": "true",
            },
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("CONFIRM_EPHEMERAL_DB", proc.stderr)

        proc = subprocess.run(
            ["bash", str(HOMOLOG_SCRIPT), "--isolated"],
            env={
                **base_env,
                "APP_ENV": "staging",
                "CONFIRM_STAGING_HOMOLOGATION": "true",
                "CONFIRM_EPHEMERAL_DB": "true",
            },
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("ALLOW_SYNTHETIC_STAGING_AUTH", proc.stderr)

        proc = subprocess.run(
            ["bash", str(ROLLBACK_SCRIPT)],
            env={
                **base_env,
                "APP_ENV": "staging",
                "CONFIRM_EPHEMERAL_DB": "true",
            },
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("ALLOW_SYNTHETIC_STAGING_AUTH", proc.stderr)

    def test_disposable_db_url_validator_rejects_prod_nonlocal_and_bad_schemes(self) -> None:
        # Execute the real validate_disposable_db_url function extracted from each script
        for script in ALL_NEW_SCRIPTS:
            text = script.read_text(encoding="utf-8")
            start = text.index("python3 - \"${raw_url}\" \"${allow_nonlocal}\" <<'PY'\n") + len(
                "python3 - \"${raw_url}\" \"${allow_nonlocal}\" <<'PY'\n"
            )
            end = text.index("\nPY\n", start)
            py_body = text[start:end]

            bad_cases = (
                ("mysql://u:p@127.0.0.1:3306/test_db", "false", "Esquema"),
                ("postgresql://u:p@127.0.0.1:5432/", "false", "sem nome"),
                ("postgresql://u:p@127.0.0.1:5432/sinse_production", "false", "operacional/produção"),
                ("postgresql://u:p@127.0.0.1:5432/app_prod", "false", "operacional/produção"),
                ("postgresql://u:p@db.internal:5432/sinse_staging", "false", "loopback"),
            )
            for url, allow_nonlocal, expected_msg in bad_cases:
                with self.subTest(script=script.name, url=url):
                    proc = subprocess.run(
                        ["python3", "-c", py_body, url, allow_nonlocal],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                    self.assertIn(expected_msg, proc.stderr)

            ok_cases = (
                ("postgresql://u:p@127.0.0.1:5432/postgres", "false", "postgres"),
                ("postgresql+psycopg://u:p@localhost:5432/sinse_staging", "false", "sinse_staging"),
                ("postgresql://u:p@[::1]:5432/postgres", "false", "postgres"),
                ("postgresql://u:p@ephemeral-pg:5432/postgres", "true", "postgres"),
            )
            for url, allow_nonlocal, expected_db in ok_cases:
                with self.subTest(script=script.name, ok_url=url):
                    proc = subprocess.run(
                        ["python3", "-c", py_body, url, allow_nonlocal],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(proc.stdout.strip(), expected_db)

    def test_scripts_report_blocked_when_runtime_deps_missing_in_restricted_path(self) -> None:
        empty_bin = REPO_ROOT / "scripts"
        cases = (
            ([str(HOMOLOG_SCRIPT), "--isolated"], {
                "CONFIRM_STAGING_HOMOLOGATION": "true",
                "CONFIRM_EPHEMERAL_DB": "true",
                "ALLOW_SYNTHETIC_STAGING_AUTH": "true",
            }),
            ([str(ROLLBACK_SCRIPT)], {
                "CONFIRM_EPHEMERAL_DB": "true",
                "ALLOW_SYNTHETIC_STAGING_AUTH": "true",
            }),
            ([str(MIG_DRYRUN_SCRIPT)], {
                "CONFIRM_EPHEMERAL_DB": "true",
            }),
        )
        for cmd_args, extra_env in cases:
            with self.subTest(script=Path(cmd_args[0]).name):
                proc = subprocess.run(
                    ["/bin/bash", *cmd_args],
                    env={"PATH": str(empty_bin), "APP_ENV": "staging", **extra_env},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertIn("BLOCKED:", proc.stderr)

    def test_cleanup_runs_on_sigterm_exit_trap_without_leaking_tmpdir(self) -> None:
        # Exercise the exact cleanup pattern from verify_staging_homologation.sh with TERM
        script = HOMOLOG_SCRIPT.read_text(encoding="utf-8")
        marker = Path("/tmp") / f"sinse_cleanup_probe_{os.getpid()}"
        if marker.exists():
            marker.unlink()
        self.assertIn("trap 'cleanup 130' INT", script)
        self.assertIn("trap 'cleanup 143' TERM", script)
        self.assertIn("trap 'cleanup 129' HUP", script)
        self.assertIn('rm -rf "${TMP_DIR}"', script)
        self.assertIn("kill -KILL", script)
        harness = f"""
set -euo pipefail
TMP_DIR="$(mktemp -d)"
echo "$TMP_DIR" > "{marker}"
CLEANUP_DONE=0
cleanup() {{
  local exit_code="${{1:-$?}}"
  if [[ "${{CLEANUP_DONE}}" -eq 1 ]]; then return; fi
  CLEANUP_DONE=1
  set +e
  rm -rf "${{TMP_DIR}}"
  exit "${{exit_code}}"
}}
trap 'cleanup 130' INT
trap 'cleanup 143' TERM
trap 'cleanup 129' HUP
trap 'cleanup $?' EXIT
kill -TERM $$
"""
        proc = subprocess.run(["/bin/bash", "-c", harness], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 143, proc.stderr)
        tmp_path = Path(marker.read_text(encoding="utf-8").strip())
        marker.unlink()
        self.assertFalse(tmp_path.exists(), f"Temp dir leaked after SIGTERM: {tmp_path}")


if __name__ == "__main__":
    unittest.main()
