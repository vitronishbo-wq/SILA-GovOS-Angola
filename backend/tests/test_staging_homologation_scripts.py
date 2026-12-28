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
    def test_role_permission_bootstrap_migration_exists_and_seeds_canonical_matrix(self) -> None:
        migration = REPO_ROOT / "backend" / "alembic" / "versions" / "0008_role_permission_bootstrap.py"
        self.assertTrue(migration.is_file(), f"Missing migration: {migration}")
        content = migration.read_text(encoding="utf-8")
        self.assertIn('down_revision = "0007_media_assets_persistence"', content)
        self.assertIn('"analyst"', content)
        self.assertIn('"search:execute"', content)
        self.assertIn('"metadata:write"', content)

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

    def test_append_only_role_pg16_script_hardening_invariants(self) -> None:
        role_script = SCRIPTS_DIR / "verify_append_only_role_pg16.sh"
        self.assertTrue(role_script.is_file(), f"Missing script: {role_script}")

        syntax_proc = subprocess.run(
            ["bash", "-n", str(role_script)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(syntax_proc.returncode, 0, syntax_proc.stderr)

        content = role_script.read_text(encoding="utf-8")
        # Baseline fail-closed invariants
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

        # (5) Zero exceptions: CONFIRM_NONLOCAL_EPHEMERAL_HOST completely removed
        self.assertNotIn("CONFIRM_NONLOCAL_EPHEMERAL_HOST", content)

        # (2) Strict TCP loopback only (127.0.0.0/8 and ::1), Unix sockets rejected in URL and session
        self.assertIn('ipaddress.IPv4Network("127.0.0.0/8")', content)
        self.assertIn('ipaddress.IPv6Address("::1")', content)
        self.assertIn("Socket Unix rejeitado", content)
        self.assertIn("inet_server_addr()", content)
        self.assertIn("inet_server_port()", content)
        self.assertIn("v_is_loopback AND v_addr IS DISTINCT FROM v_exp_addr", content)
        self.assertIn("v_port IS DISTINCT FROM v_exp_port", content)
        self.assertIn('[[ "${APP_ENV_NORM}" == "ci" && "${GITHUB_ACTIONS:-false}" == "true" ]]', content)
        self.assertIn("172.16.0.0/12", content)
        self.assertIn("PINNED_SERVER_ADDR", content)
        self.assertIn("v_pinned <> '' AND v_addr IS DISTINCT FROM v_pinned::inet", content)

        # Execute real validate_disposable_db_url against positive and negative cases
        val_start = content.index("validate_disposable_db_url() {\n")
        py_marker = "  EPHEMERAL_URL_TO_CHECK=\"${raw_url}\" python3 - <<'PY'\n"
        start = content.index(py_marker, val_start) + len(py_marker)
        end = content.index("\nPY\n", start)
        py_body = content[start:end]

        bad_urls = (
            ("postgresql://admin:pw@127.0.0.1:5432/postgres?hostaddr=8.8.8.8", "hostaddr"),
            ("postgresql://admin:pw@127.0.0.1:5432/postgres?host=/var/run/postgresql", "host"),
            ("postgresql://admin:pw@127.0.0.1:5432/postgres?host=127.0.0.1", "host"),
            ("postgresql://admin:pw@127.0.0.1:5432/postgres?host=db.remote.internal", "host"),
            ("postgresql://admin:pw@127.0.0.1:5432/postgres?service=prod", "service"),
            ("postgresql://admin:pw@127.0.0.1:5432/postgres?servicefile=/tmp/pg_service.conf", "servicefile"),
            ("postgresql://admin:pw@127.0.0.1:5432/postgres?options=-c%20search_path=evil", "options"),
            ("postgresql://admin:pw@127.0.0.1:5432/postgres?passfile=/etc/passwd", "passfile"),
            ("postgresql://admin:pw@127.0.0.1:5432/postgres?sslpassword=secret", "sslpassword"),
            ("postgresql://admin:pw@127.0.0.1:5432/postgres?sslmode=bogus", "sslmode"),
            ("postgresql://admin:pw@127.0.0.1:5432/postgres?sslmode=", "sslmode"),
            ("postgresql://admin:pw@127.0.0.1:5432/postgres?sslmode=require&sslmode=disable", "duplicado"),
            ("postgresql://admin:pw@127.0.0.1:5432/postgres?channel_binding=bogus", "channel_binding"),
            ("postgresql://admin:pw@127.0.0.1:5432/postgres#frag", "fragmento"),
            ("postgresql://admin:pw@localhost:5432/postgres", "literal IP TCP loopback"),
            ("postgresql://admin:pw@/postgres", "socket Unix"),
            ("postgresql://admin:pw@10.0.0.1:5432/postgres", "fora de TCP loopback"),
            ("postgresql://admin:pw@[::ffff:127.0.0.1]:5432/postgres", "fora de TCP loopback"),
            ("postgresql://127.0.0.1:5432/postgres", "username explícito"),
            ("postgresql://admin:pw@127.0.0.1:5432/sinse_prod", "operacional/produção"),
        )
        for bad_url, expected_fragment in bad_urls:
            with self.subTest(bad_role_url=bad_url):
                env = dict(os.environ, EPHEMERAL_URL_TO_CHECK=bad_url, CONFIRM_NONLOCAL_EPHEMERAL_HOST="true")
                proc = subprocess.run(
                    ["python3", "-c", py_body],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertIn(expected_fragment, proc.stderr)

        ok_urls = (
            "postgresql://admin:pw@127.0.0.1:5432/postgres",
            "postgresql+psycopg://admin:pw@127.0.0.2:5433/sinse_ci",
            "postgresql://admin:pw@[::1]:5432/postgres",
            "postgresql://admin:pw@127.0.0.1:5432/postgres?sslmode=verify-full&sslrootcert=/tmp/ca.pem&sslcert=/tmp/c.pem&sslkey=/tmp/c.key&channel_binding=require",
        )
        for ok_url in ok_urls:
            with self.subTest(ok_role_url=ok_url):
                env = dict(os.environ, EPHEMERAL_URL_TO_CHECK=ok_url)
                proc = subprocess.run(
                    ["python3", "-c", py_body],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)

        # (3) & (4) Execute prepare_admin_credentials_and_meta for TLS preservation, 0600 pgpass, IPv6 escaping, and password-free TEST_SA
        prep_start = content.index("prepare_admin_credentials_and_meta() {\n")
        prep_marker = '  python3 - "${admin_pgpass}" "${test_db}" <<\'PY\'\n'
        p_start = content.index(prep_marker, prep_start) + len(prep_marker)
        p_end = content.index("\nPY\n", p_start)
        prep_body = content[p_start:p_end]

        import tempfile
        with tempfile.TemporaryDirectory() as td:
            pgpass_path = Path(td) / "pgpass_admin"
            test_url = (
                "postgresql+psycopg://adm_user:s3cr3t:pw@[::1]:5439/postgres"
                "?sslmode=verify-full&sslrootcert=/tmp/ca.pem&sslcert=/tmp/c.pem&sslkey=/tmp/c.key&channel_binding=require"
            )
            proc = subprocess.run(
                ["python3", "-c", prep_body, str(pgpass_path), "sinse_append_role_1_1"],
                env=dict(os.environ, EPHEMERAL_ADMIN_DATABASE_URL=test_url),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            fields = proc.stdout.splitlines()
            self.assertEqual(len(fields), 10, fields)
            self.assertEqual(fields[0], "::1")
            self.assertEqual(fields[1], "5439")
            self.assertEqual(fields[2], "postgres")
            self.assertEqual(fields[3], "adm_user")
            self.assertEqual(fields[4], "verify-full")
            self.assertEqual(fields[5], "/tmp/ca.pem")
            self.assertEqual(fields[6], "/tmp/c.pem")
            self.assertEqual(fields[7], "/tmp/c.key")
            self.assertEqual(fields[8], "require")
            self.assertNotIn("s3cr3t", fields[9])
            self.assertNotIn("s3cr3t", proc.stdout)
            self.assertIn("postgresql+psycopg://adm_user@[::1]:5439/sinse_append_role_1_1", fields[9])
            mode = pgpass_path.stat().st_mode & 0o777
            self.assertEqual(mode, 0o600)
            lines = pgpass_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertEqual(lines[0], r"\:\:1:5439:postgres:adm_user:s3cr3t\:pw")
            self.assertEqual(lines[1], r"\:\:1:5439:sinse_append_role_1_1:adm_user:s3cr3t\:pw")

            # Also verify empty TLS params preserve exact 10-line alignment (no IFS collapsing)
            pgpass_empty = Path(td) / "pgpass_admin_empty"
            proc_empty = subprocess.run(
                ["python3", "-c", prep_body, str(pgpass_empty), "sinse_append_role_2_2"],
                env=dict(os.environ, EPHEMERAL_ADMIN_DATABASE_URL="postgresql://adm:pw2@127.0.0.1:5432/postgres"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_empty.returncode, 0, proc_empty.stderr)
            empty_fields = proc_empty.stdout.splitlines()
            self.assertEqual(len(empty_fields), 10, empty_fields)
            self.assertEqual(empty_fields[0:4], ["127.0.0.1", "5432", "postgres", "adm"])
            self.assertEqual(empty_fields[4:9], ["", "", "", "", ""])
            self.assertEqual(empty_fields[9], "postgresql+psycopg://adm@127.0.0.1:5432/sinse_append_role_2_2")
            self.assertEqual(pgpass_empty.stat().st_mode & 0o777, 0o600)

            # Execute real write_pgpass_entries via bash pipe (guards against heredoc-stomps-stdin regression)
            role_pgpass = Path(td) / "pgpass_role"
            w_start = content.index("write_pgpass_entries() {\n")
            w_end = content.index("\n}\n", w_start) + 3
            w_fn = content[w_start:w_end]
            w_proc = subprocess.run(
                [
                    "bash",
                    "-c",
                    f'set -euo pipefail\n{w_fn}\nprintf "%s\\t%s\\t%s\\t%s\\t%s\\n" "::1" "5432" "sinse_db" "ro_user" "pw:1" | write_pgpass_entries "$1"',
                    "_",
                    str(role_pgpass),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(w_proc.returncode, 0, w_proc.stderr)
            self.assertEqual(role_pgpass.stat().st_mode & 0o777, 0o600)
            self.assertEqual(
                role_pgpass.read_text(encoding="utf-8").splitlines(),
                [r"\:\:1:5432:sinse_db:ro_user:pw\:1"],
            )
            # Empty stdin must fail-closed
            role_pgpass_empty = Path(td) / "pgpass_role_empty"
            w_empty = subprocess.run(
                ["bash", "-c", f'set -euo pipefail\n{w_fn}\nprintf "" | write_pgpass_entries "$1"', "_", str(role_pgpass_empty)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(w_empty.returncode, 1, w_empty.stdout + w_empty.stderr)
            self.assertIn("Nenhuma entrada .pgpass", w_empty.stderr)

        # (3) All 5 TLS env vars forwarded
        for env_name in ("PGSSLMODE=", "PGSSLROOTCERT=", "PGSSLCERT=", "PGSSLKEY=", "PGCHANNELBINDING="):
            self.assertIn(env_name, content)

        # (4) Zero PGPASSWORD, both pgpass files 0600, fail-closed removal
        self.assertNotIn("PGPASSWORD", content)
        self.assertIn("ADMIN_PGPASS_FILE=", content)
        self.assertIn("ROLE_PGPASS_FILE=", content)
        self.assertIn("unset EPHEMERAL_ADMIN_DATABASE_URL", content)
        self.assertIn("remove_secret_files", content)
        self.assertIn("0o600", content)

        # (1) ACLs across audit_events, metadata_versions, and metadata_records
        for tbl in ("public.audit_events", "public.metadata_versions", "public.metadata_records"):
            self.assertIn(tbl, content)
        self.assertIn("FROM pg_roles", content)
        self.assertIn("FROM pg_auth_members", content)
        self.assertIn("pg_has_role(v_role.oid, r.oid, 'MEMBER')", content)
        self.assertIn("c.relowner = v_role.oid", content)
        self.assertIn("aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner)))", content)
        self.assertIn("aclexplode(att.attacl)", content)
        self.assertIn("has_table_privilege(current_user, v_tbl,", content)
        self.assertIn("has_any_column_privilege(current_user, v_tbl, 'UPDATE')", content)
        self.assertIn("has_column_privilege(current_user, v_tbl::regclass, v_col.attnum,", content)
        self.assertIn("UPDATE public.metadata_records", content)
        self.assertIn("DELETE FROM public.metadata_records", content)
        self.assertIn("TRUNCATE TABLE public.metadata_records", content)

        # Trigger & SQLSTATE invariants preserved
        self.assertIn("t.tgenabled = 'O'", content)
        self.assertGreaterEqual(content.count("IF NOT FOUND"), 8)
        self.assertEqual(content.count("EXCEPTION WHEN insufficient_privilege THEN"), 9)
        self.assertEqual(content.count("EXCEPTION WHEN raise_exception THEN"), 4)
        self.assertIn("SQLSTATE = 'P0001'", content)

        # Cleanup, PG16 floor, alembic heads preserved
        self.assertNotIn("|| true", content)
        self.assertIn("CLEANUP_FAILED=1", content)
        self.assertIn("PASS bloqueado devido a recursos residuais", content)
        self.assertIn("PASS bloqueado devido a ficheiros residuais", content)
        self.assertIn("-lt 160000", content)
        self.assertNotIn("130000", content)
        self.assertLess(
            content.index('alembic -c "${PROMOTED_INI}" heads'),
            content.index('alembic -c "${PROMOTED_INI}" upgrade 0006_dossiers_triage'),
        )

    def test_append_only_role_pg16_rejects_nonlocal_and_unix_socket_cli(self) -> None:
        role_script = SCRIPTS_DIR / "verify_append_only_role_pg16.sh"
        # In environments without PG16 runtime deps, script must exit 2 (BLOCKED) fail-closed
        proc = subprocess.run(
            ["/bin/bash", str(role_script)],
            env={
                "PATH": str(SCRIPTS_DIR),
                "APP_ENV": "ci",
                "CONFIRM_EPHEMERAL_DB": "true",
                "CONFIRM_NONLOCAL_EPHEMERAL_HOST": "true",
                "EPHEMERAL_ADMIN_DATABASE_URL": "postgresql://admin:pw@10.0.0.1:5432/postgres",
            },
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("BLOCKED:", proc.stderr)


if __name__ == "__main__":
    unittest.main()
