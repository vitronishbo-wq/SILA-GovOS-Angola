#!/usr/bin/env bash
set -euo pipefail
umask 077

# SINSE 2.0 — Harness de integração real PostgreSQL 16 para a Fase B (persistência multimédia 0007).
#
# Valida, numa base efémera isolada (sinse_media_pg16_*):
#   1. Upgrade até 0006_dossiers_triage + snapshot do catálogo public.
#   2. Upgrade incremental até 0007_media_assets_persistence.
#   3. Invariantes reais PG16 (3 tabelas, 6 índices, 8 FKs ON DELETE RESTRICT,
#      byte_size BIGINT, uq_media_assets_sha256, checks CAS/read-back/promoção bloqueada).
#   4. Compatibilidade dossiers_storage_gating.py com 0007 (somente quando 8 tabelas + audit INSERT ok).
#   5. Operações reais via SqlAlchemyMediaAssetRepository + DurableLocalBlobStore +
#      persist_media_asset_safely (insert, read, dedup concorrente SHA-256, compensação segura,
#      rejeição de promoção automática e PERSISTED sem read-back).
#   6. Downgrade 0007 -> 0006 sem resíduos (diff de catálogo idêntico ao snapshot pré-0007).
#
# INVARIANTES DE SEGURANÇA (FAIL-CLOSED):
#   - Executa EXCLUSIVAMENTE em base efémera criada e destruída por este script.
#   - Exige APP_ENV em {staging, test, ci}, CONFIRM_EPHEMERAL_DB=true e URL descartável.
#   - Sai com código 2 (BLOCKED) quando binários ou pacotes Python obrigatórios faltam.

APP_ENV_NORM="${APP_ENV:-}"
APP_ENV_NORM="${APP_ENV_NORM,,}"
APP_ENV_NORM="${APP_ENV_NORM//[[:space:]]/}"
case "${APP_ENV_NORM}" in
  staging|test|ci)
    ;;
  "")
    echo "FAIL: Recusado — APP_ENV não definido (valores permitidos: staging, test, ci)." >&2
    exit 1
    ;;
  *)
    echo "FAIL: Recusado — APP_ENV='${APP_ENV_NORM}' não autorizado (permitidos: staging, test, ci)." >&2
    exit 1
    ;;
esac

if [[ "${CONFIRM_EPHEMERAL_DB:-false}" != "true" ]]; then
  echo "FAIL: Recusado — defina CONFIRM_EPHEMERAL_DB=true para autorizar DB efémera." >&2
  exit 1
fi

MISSING_ITEMS=()
for bin in psql python3 alembic; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    MISSING_ITEMS+=("bin:${bin}")
  fi
done

if command -v python3 >/dev/null 2>&1; then
  for mod in sqlalchemy psycopg alembic; do
    if ! python3 -c "import ${mod}" >/dev/null 2>&1; then
      MISSING_ITEMS+=("py:${mod}")
    fi
  done
fi

if [[ "${#MISSING_ITEMS[@]}" -gt 0 ]]; then
  echo "BLOCKED: Pré-requisitos em falta para integração Fase B PG16: ${MISSING_ITEMS[*]}" >&2
  exit 2
fi

if [[ -z "${EPHEMERAL_ADMIN_DATABASE_URL:-}" ]]; then
  echo "FAIL: EPHEMERAL_ADMIN_DATABASE_URL é obrigatória." >&2
  exit 1
fi

validate_disposable_db_url() {
  local raw_url="$1"
  local allow_nonlocal="$2"
  python3 - "${raw_url}" "${allow_nonlocal}" <<'PY'
import ipaddress
import re
import sys
from urllib.parse import urlparse

raw_url, allow_nonlocal = sys.argv[1], sys.argv[2] == "true"
parsed = urlparse(raw_url)
if parsed.scheme not in {"postgresql", "postgresql+psycopg"}:
    sys.stderr.write("FAIL: Esquema de DB inválido (exigido postgresql ou postgresql+psycopg).\n")
    sys.exit(1)
db_name = (parsed.path or "").lstrip("/")
if not db_name:
    sys.stderr.write("FAIL: URL de DB efémera sem nome de base de dados.\n")
    sys.exit(1)
if re.search(r"(^|[_-])(prod|production|live|operational)([_-]|$)", db_name, re.IGNORECASE):
    sys.stderr.write(f"FAIL: Recusado — nome de DB '{db_name}' parece operacional/produção.\n")
    sys.exit(1)
host = (parsed.hostname or "").strip().lower()
if not host:
    sys.stderr.write("FAIL: URL de DB efémera sem hostname.\n")
    sys.exit(1)
is_local = host == "localhost"
if not is_local:
    try:
        is_local = ipaddress.ip_address(host).is_loopback
    except ValueError:
        is_local = False
if not is_local and not allow_nonlocal:
    sys.stderr.write(
        "FAIL: Recusado — host de DB efémera não é loopback (defina CONFIRM_NONLOCAL_EPHEMERAL_HOST=true se descartável).\n"
    )
    sys.exit(1)
print(db_name)
PY
}

build_db_url() {
  local base_url="$1"
  local db_name="$2"
  local scheme_override="$3"
  python3 - "${base_url}" "${db_name}" "${scheme_override}" <<'PY'
import sys
from urllib.parse import quote, urlparse, urlunparse
parsed = urlparse(sys.argv[1])
db_name, scheme = sys.argv[2], sys.argv[3]
host = parsed.hostname or "127.0.0.1"
if ":" in host and not host.startswith("["):
    host = f"[{host}]"
port = f":{parsed.port}" if parsed.port else ""
userinfo = ""
if parsed.username is not None:
    pw = quote(parsed.password or "", safe="")
    userinfo = f"{quote(parsed.username, safe='')}:{pw}@" if parsed.password is not None else f"{quote(parsed.username, safe='')}@"
print(urlunparse((scheme, f"{userinfo}{host}{port}", f"/{db_name}", "", parsed.query, "")))
PY
}

ADMIN_DB_NAME="$(validate_disposable_db_url "${EPHEMERAL_ADMIN_DATABASE_URL}" "${CONFIRM_NONLOCAL_EPHEMERAL_HOST:-false}")"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
RUN_TS="$(date -u +%Y%m%d%H%M%S)"
EPHEMERAL_DB="sinse_media_pg16_${RUN_TS}_$$"
if [[ "${ADMIN_DB_NAME}" == "${EPHEMERAL_DB}" ]]; then
  echo "FAIL: Base efémera não pode coincidir com a base administrativa." >&2
  exit 1
fi

ADMIN_PSQL_URL="${EPHEMERAL_ADMIN_DATABASE_URL/postgresql+psycopg:\/\//postgresql:\/\/}"
TMP_DIR="$(mktemp -d)"
STORAGE_DIR="${TMP_DIR}/durable_cas"
mkdir -p "${STORAGE_DIR}"
DB_CREATED=0
CLEANUP_DONE=0

cleanup() {
  local rc="${1:-$?}"
  if [[ "${CLEANUP_DONE}" -eq 1 ]]; then
    return
  fi
  CLEANUP_DONE=1
  set +e
  if [[ "${DB_CREATED}" -eq 1 && "${EPHEMERAL_DB}" =~ ^sinse_media_pg16_[0-9]+_[0-9]+$ ]]; then
    PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=0 \
      -v target_db="${EPHEMERAL_DB}" <<'SQL' >/dev/null 2>&1 || true
SELECT pg_terminate_backend(pid) FROM pg_stat_activity
 WHERE datname = :'target_db' AND pid <> pg_backend_pid();
SQL
    PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=0 \
      -c "DROP DATABASE IF EXISTS \"${EPHEMERAL_DB}\";" >/dev/null 2>&1 || true
  fi
  rm -rf "${TMP_DIR}"
  exit "${rc}"
}

trap 'cleanup 130' INT
trap 'cleanup 143' TERM
trap 'cleanup 129' HUP
trap 'cleanup $?' EXIT

PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=1 \
  -c "CREATE DATABASE \"${EPHEMERAL_DB}\";" >/dev/null
DB_CREATED=1

PSQL_URL="$(build_db_url "${ADMIN_PSQL_URL}" "${EPHEMERAL_DB}" "postgresql")"
SA_URL="$(build_db_url "${ADMIN_PSQL_URL}" "${EPHEMERAL_DB}" "postgresql+psycopg")"

catalog_snapshot() {
  PGCONNECT_TIMEOUT=5 psql "${PSQL_URL}" -v ON_ERROR_STOP=1 -tA <<'SQL'
SELECT 'T|' || tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY 1;
SELECT 'I|' || indexname FROM pg_indexes WHERE schemaname = 'public' ORDER BY 1;
SELECT 'C|' || conrelid::regclass::text || '|' || conname || '|' || contype::text
  FROM pg_constraint
 WHERE connamespace = 'public'::regnamespace
 ORDER BY 1;
SQL
}

# 1. Upgrade até 0006 e snapshot pré-0007
(
  cd "${REPO_ROOT}/backend"
  DATABASE_URL="${SA_URL}" alembic -c alembic.ini upgrade 0006_dossiers_triage
)
catalog_snapshot > "${TMP_DIR}/snap_pre_0007.txt"

# 2. Upgrade até 0007_media_assets_persistence
(
  cd "${REPO_ROOT}/backend"
  DATABASE_URL="${SA_URL}" alembic -c alembic.ini upgrade 0007_media_assets_persistence
)

# 3. Verificação real de catálogo PostgreSQL 16 (tabelas, índices, FKs, byte_size bigint)
PGCONNECT_TIMEOUT=5 psql "${PSQL_URL}" -v ON_ERROR_STOP=1 <<'SQL'
DO $$
DECLARE
  v_tbl int; v_idx int; v_fk int; v_type text; v_uq int;
BEGIN
  SELECT count(*) INTO v_tbl FROM pg_tables
   WHERE schemaname='public'
     AND tablename IN ('media_assets','media_asset_compartments','media_asset_attestations');
  SELECT count(*) INTO v_idx FROM pg_indexes
   WHERE schemaname='public'
     AND indexname IN (
       'ix_media_assets_status_received',
       'ix_media_assets_processing_status',
       'ix_media_assets_classification_rank',
       'ix_media_assets_job_id',
       'ix_media_asset_compartments_code',
       'ix_media_asset_attestations_asset'
     );
  SELECT count(*) INTO v_fk FROM pg_constraint
   WHERE contype='f' AND confdeltype='r'
     AND conrelid::regclass::text IN ('media_assets','media_asset_compartments','media_asset_attestations');
  SELECT data_type INTO v_type FROM information_schema.columns
   WHERE table_schema='public' AND table_name='media_assets' AND column_name='byte_size';
  SELECT count(*) INTO v_uq FROM pg_constraint
   WHERE conname='uq_media_assets_sha256' AND conrelid='public.media_assets'::regclass;
  IF v_tbl <> 3 OR v_idx <> 6 OR v_fk <> 8 OR v_type <> 'bigint' OR v_uq <> 1 THEN
    RAISE EXCEPTION 'FAIL: Invariantes 0007 divergentes (tbl=%, idx=%, fk=%, byte_size=%, uq=%)',
      v_tbl, v_idx, v_fk, v_type, v_uq;
  END IF;
END $$;
SQL
echo "PASS: Schema 0007 verificado em PostgreSQL 16 (3 tabelas, 6 índices, 8 FKs RESTRICT, byte_size BIGINT)"

# 4. Teste integrado real: dossiers_storage_gating + SqlAlchemyMediaAssetRepository + DurableLocalBlobStore
PYTHONPATH="${REPO_ROOT}/backend" DATABASE_URL="${SA_URL}" MEDIA_STORAGE_DIR="${STORAGE_DIR}" python3 - <<'PY'
import hashlib
import os
import threading
import uuid
from datetime import datetime, timezone

from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.dossiers_storage_gating import resolve_dossiers_storage_enabled
from app.media.domain.contracts import BlobIntegrityError, CustodyAuditRecord, StorageStatus
from app.media.infrastructure.adapters import (
    DurableLocalBlobStore,
    SqlAlchemyMediaAssetRepository,
    persist_media_asset_safely,
)

engine = create_engine(os.environ["DATABASE_URL"], pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

assert resolve_dossiers_storage_enabled(
    raw_flag="true", use_env=False, session_factory=SessionLocal
) is True, "dossiers_storage_gating deve aceitar 0007 quando tabelas + audit INSERT estão presentes"

class _InMemAudit:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.events: list[str] = []
    def record(self, entry: CustodyAuditRecord) -> None:
        with self._lock:
            self.events.append(entry.event)

repo = SqlAlchemyMediaAssetRepository(SessionLocal)
store = DurableLocalBlobStore(os.environ["MEDIA_STORAGE_DIR"])
audit = _InMemAudit()

payload = b"%PDF-1.4\nsinse-pg16-media-integration"
sha = hashlib.sha256(payload).hexdigest()
rec = {
    "asset_id": "asset-0123456789abcdef",
    "filename": "pg16-probe.pdf",
    "media_kind": "PDF",
    "asset_origin": "SYNTHETIC",
    "sha256": sha,
    "processing_status": "STORED",
    "extraction_status": "NOT_CONFIGURED",
    "extractor_mode": "NONE",
    "extractor_name": "unconfigured",
    "extractor_version": "0",
    "classification_rank": 1,
    "promotion_allowed": False,
    "provenance_json": {"source": "ci_pg16"},
    "technical_metadata_json": {},
    "created_by_actor": "ci-probe",
}

saved, dedup = persist_media_asset_safely(
    asset_record=rec,
    data=payload,
    actor="ci-probe",
    blob_store=store,
    repository=repo,
    audit_port=audit,
    compartments=("CI_ALPHA",),
)
assert dedup is False
assert saved["storage_status"] == StorageStatus.PERSISTED.value
assert saved["read_back_verified"] is True
assert saved["promotion_allowed"] is False
assert repo.list_compartments(saved["asset_id"]) == ("CI_ALPHA",)
assert store.exists(object_key=saved["object_key"])

# Concurrent duplicate uploads against an existing row must all deduplicate cleanly
results: list[tuple[str, bool]] = []
errors: list[Exception] = []
res_lock = threading.Lock()
def _dup_worker(idx: int) -> None:
    try:
        dup_rec = {**rec, "asset_id": f"asset-{idx:016x}"}
        row, was_dup = persist_media_asset_safely(
            asset_record=dup_rec,
            data=payload,
            actor=f"ci-dup-{idx}",
            blob_store=store,
            repository=repo,
            audit_port=audit,
        )
        with res_lock:
            results.append((row["asset_id"], was_dup))
    except Exception as exc:
        with res_lock:
            errors.append(exc)

threads = [threading.Thread(target=_dup_worker, args=(i,)) for i in range(1, 5)]
for t in threads:
    t.start()
for t in threads:
    t.join(timeout=15)
assert not errors, f"Erros em workers duplicados: {errors}"
assert len(results) == 4, f"Esperados 4 resultados, obtidos {len(results)}"
assert all(aid == saved["asset_id"] and was_dup for aid, was_dup in results), results
assert store.exists(object_key=saved["object_key"])

# Fresh concurrent race: 4 workers upload new identical bytes simultaneously
race_payload = b"%PDF-1.4\nsinse-pg16-concurrent-race"
race_sha = hashlib.sha256(race_payload).hexdigest()
race_results: list[tuple[str, bool]] = []
race_errors: list[Exception] = []
def _race_worker(idx: int) -> None:
    try:
        r_rec = {
            **rec,
            "asset_id": f"asset-f{idx:015x}",
            "sha256": race_sha,
            "filename": f"race-{idx}.pdf",
        }
        row, was_dup = persist_media_asset_safely(
            asset_record=r_rec,
            data=race_payload,
            actor=f"ci-race-{idx}",
            blob_store=store,
            repository=repo,
            audit_port=audit,
        )
        with res_lock:
            race_results.append((row["asset_id"], was_dup))
    except Exception as exc:
        with res_lock:
            race_errors.append(exc)

race_threads = [threading.Thread(target=_race_worker, args=(i,)) for i in range(1, 5)]
for t in race_threads:
    t.start()
for t in race_threads:
    t.join(timeout=15)
assert not race_errors, f"Erros na corrida concorrente: {race_errors}"
assert len(race_results) == 4, f"Esperados 4 resultados de corrida, obtidos {len(race_results)}"
assert len({aid for aid, _ in race_results}) == 1, race_results
assert sum(1 for _, was_dup in race_results if not was_dup) == 1, race_results
assert sum(1 for _, was_dup in race_results if was_dup) == 3, race_results
assert store.exists(object_key=f"{race_sha[:2]}/{race_sha}")

# Real DB failure after blob write must compensate (delete) only the uncommitted blob
comp_payload = b"%PDF-1.4\nsinse-pg16-compensate-probe"
comp_sha = hashlib.sha256(comp_payload).hexdigest()
comp_key = f"{comp_sha[:2]}/{comp_sha}"
comp_rec = {
    **rec,
    "asset_id": "INVALID_ASSET_ID_CHECK",
    "sha256": comp_sha,
    "filename": "comp.pdf",
}
try:
    persist_media_asset_safely(
        asset_record=comp_rec,
        data=comp_payload,
        actor="ci-comp",
        blob_store=store,
        repository=repo,
        audit_port=audit,
    )
    raise AssertionError("CHECK chk_media_assets_id_format falhou")
except IntegrityError:
    pass
assert not store.exists(object_key=comp_key), "Blob não comprometido deveria ter sido compensado"
assert repo.get_by_sha256(comp_sha) is None
assert "MEDIA_STORAGE_COMPENSATED" in audit.events

# DB-level FK must reject nonexistent job_id
fk_payload = b"%PDF-1.4\nsinse-pg16-fk-probe"
fk_sha = hashlib.sha256(fk_payload).hexdigest()
try:
    repo.save_received_asset({
        **rec,
        "asset_id": "asset-9999999999abcdef",
        "sha256": fk_sha,
        "byte_size": len(fk_payload),
        "storage_status": StorageStatus.EPHEMERAL.value,
        "storage_backend": "local-ephemeral-fs",
        "object_key": f"{fk_sha[:2]}/{fk_sha}",
        "read_back_verified": True,
        "job_id": str(uuid.uuid4()),
    })
    raise AssertionError("FK fk_media_assets_job falhou")
except IntegrityError:
    pass

# DB-level CHECK must block promotion_allowed = TRUE
with SessionLocal() as db:
    try:
        db.execute(
            text("UPDATE media_assets SET promotion_allowed = TRUE WHERE asset_id = :aid"),
            {"aid": saved["asset_id"]},
        )
        db.commit()
        raise AssertionError("CHECK chk_media_assets_promotion_blocked falhou")
    except IntegrityError:
        db.rollback()

# DB-level CHECK must block PERSISTED without read_back_verified
with SessionLocal() as db:
    try:
        db.execute(
            text("UPDATE media_assets SET read_back_verified = FALSE WHERE asset_id = :aid"),
            {"aid": saved["asset_id"]},
        )
        db.commit()
        raise AssertionError("CHECK chk_media_assets_persisted_verified falhou")
    except IntegrityError:
        db.rollback()

repo.record_attestation(saved["asset_id"], attestor_actor="ci-reviewer", note="ok")
assert repo.list_attestations(saved["asset_id"]) == ("ci-reviewer",)

# Simulated restart recovery: dispose pool/instances and reload metadata + bytes from scratch
engine.dispose()
engine_restart = create_engine(os.environ["DATABASE_URL"], pool_pre_ping=True)
SessionRestart = sessionmaker(bind=engine_restart, autoflush=False, autocommit=False)
repo_restart = SqlAlchemyMediaAssetRepository(SessionRestart)
store_restart = DurableLocalBlobStore(os.environ["MEDIA_STORAGE_DIR"])

reloaded = repo_restart.get_by_asset_id(saved["asset_id"])
assert reloaded is not None, "Activo persistido desapareceu após reinício simulado"
assert reloaded["storage_status"] == StorageStatus.PERSISTED.value
assert reloaded["read_back_verified"] is True
assert reloaded["promotion_allowed"] is False
assert reloaded["sha256"] == sha
assert repo_restart.list_compartments(saved["asset_id"]) == ("CI_ALPHA",)
assert repo_restart.list_attestations(saved["asset_id"]) == ("ci-reviewer",)

read_back = store_restart.get(object_key=reloaded["object_key"], expected_sha256=sha)
assert read_back.data == payload
assert read_back.sha256 == sha
assert read_back.byte_size == len(payload)

try:
    store_restart.get(object_key=reloaded["object_key"], expected_sha256="0" * 64)
    raise AssertionError("store_restart.get deveria rejeitar SHA-256 divergente")
except BlobIntegrityError as exc:
    assert exc.code == "READ_BACK_SHA256_MISMATCH", exc.code

engine_restart.dispose()
print("PASS: Integração real PG16 Fase B concluída (insert, read, dedup concorrente, compensação, FK, CHECKs, gating 0007, reinício + read-back SHA-256)")
PY

# 5. Downgrade 0007 -> 0006 e confirmação de zero resíduos
(
  cd "${REPO_ROOT}/backend"
  DATABASE_URL="${SA_URL}" alembic -c alembic.ini downgrade 0006_dossiers_triage
)
catalog_snapshot > "${TMP_DIR}/snap_post_downgrade.txt"
diff -u "${TMP_DIR}/snap_pre_0007.txt" "${TMP_DIR}/snap_post_downgrade.txt"
echo "PASS: Downgrade 0007 -> 0006 limpo (diff de catálogo idêntico ao snapshot pré-0007)"
