from __future__ import annotations

import json
import math
import os
import re
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session, sessionmaker
from urllib.parse import urlparse

import uuid
from .config import get_settings
from .demo_documents import (
    build_storage_unavailable_payload,
    is_eligible_for_operational_search,
    is_synthetic_demo_documents_enabled,
    matches_document_query,
    resolve_documents_source,
)
from .connectors import (
    AuditPersistenceError,
    ConnectorRegistry,
    ConnectorValidationError,
    build_default_registry,
    execute_connector_query,
    get_connectors_status,
)
from .connectors.osint_triage_service import (
    OsintProviderRegistry,
    TriageStorageNotConfiguredError,
    build_osint_registry,
    execute_osint_provider_query,
    execute_triage_mutation_blocked,
    get_osint_providers_status,
    get_triage_queue_status,
)
from .domain import (
    CONTRACT,
    CORRELATION_DEFAULT_MAX_RESULTS,
    CORRELATION_MAX_RESULTS,
    CORRELATION_RULE_VERSION,
    DEFAULT_RULE_VERSION,
    PAGINATION_DEFAULT_LIMIT,
    PAGINATION_MAX_LIMIT,
    compute_cross_links,
    correlate_metadata,
    validate_envelope,
)
from .authz_abac import (
    CLEARANCE_PUBLICO,
    ResourceAttributes,
    clearance_label,
    evaluate_access,
    resolve_active_compartments,
)
from .clearance_provider import (
    ClearanceAuditError,
    UnconfiguredClearanceProvider,
    activate_clearance_provider,
    parse_clearance_provider_enabled_flag,
    resolve_runtime_clearance_provider,
)
from .disclosure import (
    DisclosureError,
    export_dossier_briefing_pdf,
)
from .dossiers import (
    DossierArtifact,
    DossierRecord,
    DossierValidationError,
    EvidenceBucket,
    GraphEdge,
    GraphNode,
    TimelineEvent,
    ValidationState,
    build_crosslink_graph_projection,
)
from .dossiers_storage_gating import (
    DossiersStorageDisabledError,
    parse_dossiers_storage_enabled_flag,
    resolve_dossiers_storage_enabled,
)
from .dossiers_triage_ports import (
    DOSSIER_TRIAGE_PAGE_DEFAULT,
    DOSSIER_TRIAGE_PAGE_MAX,
    DossierArtifactCreateInput,
    DossierCompartmentAssignInput,
    DossierCreateInput,
    DossierEdgeCreateInput,
    DossierNodeCreateInput,
    DossierTemporalEventCreateInput,
    DossierTriageAuditError,
    DossierTriageDomainError,
    DossierUpdateInput,
    TriageDiscardInput,
    TriageItemCreateInput,
    TriagePromoteInput,
    TriageStatus,
    validate_evidence_bucket,
    validate_triage_status,
    validate_validation_state,
)
from .dossiers_triage_repository import SqlAlchemyDossierTriageRepository
from .geo.domain import (
    OFFICIAL_COMMUNES_COUNT,
    OFFICIAL_COMMUNES_SEED,
    OFFICIAL_MUNICIPALITIES_COUNT,
    OFFICIAL_MUNICIPALITIES_SEED,
    OFFICIAL_PROVINCES_COUNT,
    OFFICIAL_PROVINCES_SEED,
    TERRITORIAL_DATASET_VERSION,
    TERRITORIAL_GEOMETRY_STATUS,
    TERRITORIAL_KNOWN_LIMITATIONS,
    TERRITORIAL_SEED_ORIGIN,
    TERRITORIAL_SRID,
    normalize_province_id,
)
from .models import AuditEvent, Role, RolePermission, User, UserSession
from .pep import (
    ClearanceProvider,
    PolicyAuditError,
    PolicyDeniedError,
    TrustedPolicyConfig,
    build_effective_role_matrix,
    enforce_policy,
    resolve_resource_policy,
    resolve_subject_claims,
)
from .repositories import (
    CoreRepository,
    MemoryCoreRepository,
    PersistenceConfigError,
    SqlAlchemyCoreRepository,
    commit_with_mandatory_audit,
    resolve_fail_closed_memory_flag,
)
from .security import (
    ROLE_MATRIX,
    LoginRateLimiter,
    hash_password,
    hash_token,
    normalize_identifier,
    timing_safe_equal,
    verify_password,
)
from .media.domain.contracts import (
    AssetOrigin,
    CustodyAuditError,
    CustodyAuditRecord,
    InvalidAudioError,
    InvalidImageError,
    InvalidPdfError,
    InvalidVideoError,
)
from .media.vertical_slice import (
    MediaIngestHttpError,
    MediaVerticalSliceController,
    RepositoryMediaJobAdapter,
    decode_media_base64,
    is_valid_asset_id,
)
from .watchlists.domain import (
    CLEARANCE_PROVIDER_UNCONFIGURED as WL_CLEARANCE_UNCONFIGURED,
    WATCHLIST_CLEARANCE_CEILING_LEVEL as WL_CLEARANCE_LEVEL,
    WATCHLIST_CLEARANCE_CEILING_RANK as WL_CLEARANCE_RANK,
    WatchlistClearanceError,
    WatchlistDomainError,
    reject_pii_keys,
)
from .watchlists.infrastructure.adapters.sqlalchemy_repository import (
    SqlAlchemyWatchlistRepository,
)
from .search.domain import (
    DEFAULT_SEARCH_LIMIT,
    InvalidSearchCursorError,
    MAX_SEARCH_LIMIT,
    SearchPageRequest,
    decode_cursor,
)
from .search.infrastructure.adapters.sqlalchemy_adapter import (
    SearchIndexUnavailableError,
    SqlAlchemySearchAdapter,
)
from .search.reference_adapter import ReferenceSearchAdapter
from .watchlists.worker import (
    PersistedFeedDeliverySink,
    WatchlistOutboxWorker,
    WatchlistWorkerRunner,
)

settings = get_settings()
STARTED_AT = time.monotonic()
RATE_LIMITER = LoginRateLimiter(
    max_attempts=settings.rate_limit_max_attempts,
    window_seconds=settings.rate_limit_window_seconds,
)

engine = create_engine(settings.database_url, pool_pre_ping=True) if settings.database_url else None
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False) if engine else None
_MEMORY_REPO_SINGLETON: MemoryCoreRepository | None = None
CONNECTOR_REGISTRY: ConnectorRegistry = build_default_registry()
OSINT_REGISTRY: OsintProviderRegistry = build_osint_registry()
POLICY_CONFIG: TrustedPolicyConfig = TrustedPolicyConfig.from_env()
CLEARANCE_PROVIDER: ClearanceProvider = UnconfiguredClearanceProvider()
DOSSIERS_STORAGE_ENABLED: bool = False
ALLOW_SYNTHETIC_HTTP_WRITES: bool = False
WATCHLIST_WORKER_RUNNER: WatchlistWorkerRunner | None = None


def _parse_allow_synthetic_http_writes(
    raw_flag: str | None = None,
    *,
    app_env: str | None = None,
) -> bool:
    """Fail-closed guard enabling synthetic HTTP writes ONLY outside production."""
    resolved_env = (app_env if app_env is not None else settings.app_env).strip().lower()
    if resolved_env == "production":
        return False
    raw = os.environ.get("ALLOW_SYNTHETIC_HTTP_WRITES") if raw_flag is None else raw_flag
    if raw is None:
        return False
    norm = raw.strip().lower()
    if norm in ("", "false"):
        return False
    if norm == "true":
        return True
    raise ValueError(
        "ALLOW_SYNTHETIC_HTTP_WRITES inválido: permitidos 'true', 'false' ou ausente."
    )


def _parse_watchlist_worker_enabled(raw_flag: str | None = None) -> bool:
    """Fail-closed flag for Watchlists outbox worker (disabled unless explicitly enabled)."""
    raw = os.environ.get("WATCHLIST_WORKER_ENABLED", "false") if raw_flag is None else raw_flag
    return raw.strip().lower() in {"true", "1", "yes", "on"}


def _parse_watchlist_worker_poll_seconds(raw_value: str | None = None, *, default: float = 5.0) -> float:
    """Parse positive finite polling interval for Watchlists outbox worker."""
    raw = os.environ.get("WATCHLIST_WORKER_POLL_SECONDS") if raw_value is None else raw_value
    if raw is None or not raw.strip():
        return default
    try:
        parsed = float(raw)
    except ValueError:
        return default
    if not math.isfinite(parsed) or parsed <= 0:
        return default
    return parsed


def _parse_search_fts_pg_enabled(raw_flag: str | None = None) -> bool:
    """Fail-closed flag for PostgreSQL 16 FTS + pg_trgm adapter (TD-11.L3)."""
    raw = os.environ.get("SEARCH_FTS_PG_ENABLED", "false") if raw_flag is None else raw_flag
    return raw.strip().lower() in {"true", "1", "yes", "on"}


def _write_clearance_audit_fail_closed(
    event: str, actor: str, outcome: str, ip: str, detail: str
) -> None:
    """Persist CLEARANCE_POLICY_ROW_REJECTED in an isolated fail-closed DB transaction."""
    if SessionLocal is None:
        raise RuntimeError("SessionLocal indisponível para auditoria de credenciação.")
    with SessionLocal() as audit_db:
        try:
            audit_db.add(
                AuditEvent(
                    event=event,
                    actor=actor,
                    outcome=outcome,
                    ip_address=ip,
                    detail=detail,
                )
            )
            audit_db.commit()
        except Exception:
            audit_db.rollback()
            raise


def _build_draft_clearance_provider(*, schema_0004_approved: bool = False) -> ClearanceProvider:
    """Explicit opt-in wiring reusing existing SessionLocal; blocked until 0004 is approved."""
    return activate_clearance_provider(
        "sqlalchemy-draft-0004",
        session_factory=SessionLocal,
        authorized_break_glass_grantors=POLICY_CONFIG.authorized_break_glass_grantors,
        schema_0004_approved=schema_0004_approved,
        audit_writer=_write_clearance_audit_fail_closed,
    )


def _envelope(data, meta: dict | None = None) -> dict:
    payload = {"contractVersion": settings.api_contract_version, "requestId": str(uuid.uuid4()), "data": data}
    if meta is not None:
        payload["meta"] = meta
    return validate_envelope(payload)


def _get_repo() -> CoreRepository:
    global _MEMORY_REPO_SINGLETON
    try:
        use_memory = resolve_fail_closed_memory_flag(
            database_url=settings.database_url,
            app_env=settings.app_env,
            allow_memory_repo=settings.sinse_allow_memory_repo,
        )
    except PersistenceConfigError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if use_memory:
        if _MEMORY_REPO_SINGLETON is None:
            _MEMORY_REPO_SINGLETON = MemoryCoreRepository(
                app_env=settings.app_env,
                allow_memory_repo=settings.sinse_allow_memory_repo,
            )
        return _MEMORY_REPO_SINGLETON
    if SessionLocal is None:
        raise HTTPException(status_code=503, detail="DATABASE_URL não configurada neste ambiente.")
    db = SessionLocal()
    try:
        yield SqlAlchemyCoreRepository(db)
    finally:
        db.close()


def _repo_for_session(db: Session) -> CoreRepository:
    """Bind repository to the caller's existing request-scoped SQLAlchemy session.

    Ensures data mutations and mandatory ``audit_events`` inserts share a single
    database transaction without opening a second connection or engine.
    """
    global _MEMORY_REPO_SINGLETON
    try:
        use_memory = resolve_fail_closed_memory_flag(
            database_url=settings.database_url,
            app_env=settings.app_env,
            allow_memory_repo=settings.sinse_allow_memory_repo,
        )
    except PersistenceConfigError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if use_memory:
        if _MEMORY_REPO_SINGLETON is None:
            _MEMORY_REPO_SINGLETON = MemoryCoreRepository(
                app_env=settings.app_env,
                allow_memory_repo=settings.sinse_allow_memory_repo,
            )
        return _MEMORY_REPO_SINGLETON
    return SqlAlchemyCoreRepository(db)


def get_db():
    if SessionLocal is None:
        raise HTTPException(status_code=503, detail="DATABASE_URL não configurada neste ambiente.")
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class IdentifyRequest(BaseModel):
    identifier: str = Field(min_length=3, max_length=120)


class CredentialRequest(BaseModel):
    identifier: str = Field(min_length=3, max_length=120)
    password: str = Field(min_length=1, max_length=128)
    bootstrapToken: str | None = Field(default=None, max_length=256)


@asynccontextmanager
async def _app_lifespan(_app: FastAPI):
    global CLEARANCE_PROVIDER, DOSSIERS_STORAGE_ENABLED, ALLOW_SYNTHETIC_HTTP_WRITES
    raw_flag = os.environ.get("CLEARANCE_PROVIDER_ENABLED")
    if parse_clearance_provider_enabled_flag(raw_flag):
        CLEARANCE_PROVIDER = resolve_runtime_clearance_provider(
            raw_flag=raw_flag,
            use_env=False,
            session_factory=SessionLocal,
            audit_writer=_write_clearance_audit_fail_closed,
            authorized_break_glass_grantors=POLICY_CONFIG.authorized_break_glass_grantors,
        )
    elif isinstance(CLEARANCE_PROVIDER, UnconfiguredClearanceProvider):
        CLEARANCE_PROVIDER = UnconfiguredClearanceProvider()

    raw_dossiers_flag = os.environ.get("DOSSIERS_STORAGE_ENABLED")
    if parse_dossiers_storage_enabled_flag(raw_dossiers_flag):
        DOSSIERS_STORAGE_ENABLED = resolve_dossiers_storage_enabled(
            raw_flag=raw_dossiers_flag,
            use_env=False,
            session_factory=SessionLocal,
        )
    else:
        DOSSIERS_STORAGE_ENABLED = False

    ALLOW_SYNTHETIC_HTTP_WRITES = _parse_allow_synthetic_http_writes()

    # Auto-start transactional watchlist outbox worker ONLY when explicitly enabled (fail-closed)
    global WATCHLIST_WORKER_RUNNER
    if SessionLocal is not None and _parse_watchlist_worker_enabled():
        poll_sec = _parse_watchlist_worker_poll_seconds()
        wl_repo = SqlAlchemyWatchlistRepository(SessionLocal)
        wl_worker = WatchlistOutboxWorker(
            worker_id=f"fastapi-wl-{os.getpid()}",
            repository=wl_repo,
            sink=PersistedFeedDeliverySink(),
            max_allowed_rank_provider=_resolve_watchlist_max_rank,
        )
        WATCHLIST_WORKER_RUNNER = WatchlistWorkerRunner(wl_worker, poll_interval_seconds=poll_sec)
        WATCHLIST_WORKER_RUNNER.start()

    try:
        yield
    finally:
        if WATCHLIST_WORKER_RUNNER is not None:
            WATCHLIST_WORKER_RUNNER.stop(timeout_seconds=5.0)
            WATCHLIST_WORKER_RUNNER = None


app = FastAPI(
    title="SINSE API",
    description="Serviço de Informações e Segurança do Estado (DP n.º 114/19) — Contrato REST portátil.",
    version=settings.api_contract_version,
    lifespan=_app_lifespan,
)


_HTTP_DEFAULT_ERROR_CODES = {
    400: "BAD_REQUEST",
    401: "UNAUTHORIZED",
    403: "FORBIDDEN",
    404: "NOT_FOUND",
    409: "CONFLICT",
    422: "VALIDATION_ERROR",
    429: "RATE_LIMITED",
    503: "SERVICE_UNAVAILABLE",
}


def _derive_http_error_code(status_code: int, detail_text: str) -> str:
    match = re.search(
        r"\b(DENY_[A-Z0-9_]+|AUDIT_LOG_FAILED|CSRF_ORIGIN_INVALID|CLIENT_AUTHORITY_OVERRIDE_FORBIDDEN)\b",
        detail_text,
    )
    if match:
        return match.group(1)
    return _HTTP_DEFAULT_ERROR_CODES.get(status_code, "HTTP_ERROR")


@app.exception_handler(HTTPException)
async def http_exception_handler(_request: Request, exc: HTTPException):
    detail_text = str(exc.detail)
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": detail_text,
            "code": _derive_http_error_code(exc.status_code, detail_text),
        },
    )


@app.exception_handler(PolicyAuditError)
async def policy_audit_exception_handler(_request: Request, _exc: PolicyAuditError):
    return JSONResponse(
        status_code=503,
        content={
            "error": "Falha ao registar auditoria obrigatória.",
            "code": "AUDIT_LOG_FAILED",
        },
    )


@app.exception_handler(ClearanceAuditError)
async def clearance_audit_exception_handler(_request: Request, exc: ClearanceAuditError):
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "contractVersion": settings.api_contract_version,
            "error": str(exc),
            "code": exc.code,
        },
    )


@app.exception_handler(DossierTriageDomainError)
async def dossier_triage_domain_exception_handler(_request: Request, exc: DossierTriageDomainError):
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "contractVersion": settings.api_contract_version,
            "error": str(exc),
            "code": exc.code,
        },
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, _exc: Exception):
    headers: dict[str, str] = {}
    origin = request.headers.get("origin")
    if origin and _is_origin_allowed(origin, request.headers.get("x-forwarded-host") or request.headers.get("host")):
        parsed = urlparse(origin.strip().rstrip("/"))
        headers["Access-Control-Allow-Origin"] = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
        headers["Access-Control-Allow-Credentials"] = "true"
        headers["Vary"] = "Origin"
    return JSONResponse(status_code=500, content={"error": "Erro interno do servidor."}, headers=headers)


origins = settings.parsed_origins()
allowed_origin_set = set(origins)
if origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-Requested-With", "X-Bootstrap-Token", "Authorization"],
    )


def _is_origin_allowed(origin: str, host: str | None) -> bool:
    parsed = urlparse(origin.strip().rstrip("/"))
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    if scheme not in {"http", "https"} or not netloc or parsed.username or parsed.password:
        return False
    canonical = f"{scheme}://{netloc}"
    if allowed_origin_set:
        return canonical in allowed_origin_set
    first_host = host.split(",", 1)[0].strip().lower() if host else ""
    return bool(first_host) and netloc == first_host


@app.middleware("http")
async def csrf_protection_middleware(request: Request, call_next):
    if request.url.path.startswith("/api/") and request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        origin = request.headers.get("origin")
        host = request.headers.get("x-forwarded-host") or request.headers.get("host")
        if origin:
            if not _is_origin_allowed(origin, host):
                return JSONResponse(
                    status_code=403,
                    content={
                        "error": "Origem ou cabeçalho de segurança inválido.",
                        "code": "CSRF_ORIGIN_INVALID",
                    },
                    headers={"Vary": "Origin"},
                )
        elif request.headers.get("x-requested-with") != "SINSE-Client":
            return JSONResponse(
                status_code=403,
                content={
                    "error": "Origem ou cabeçalho de segurança inválido.",
                    "code": "CSRF_ORIGIN_INVALID",
                },
            )
    return await call_next(request)


def _client_ip(request: Request) -> str:
    return (request.client.host if request.client else "unknown")[:64]


def _should_use_secure_cookie(request: Request) -> bool:
    if settings.app_env.lower() == "production":
        return True
    if request.url.scheme == "https":
        return True
    proto = request.headers.get("x-forwarded-proto", "")
    return proto.split(",")[0].strip().lower() == "https"


def _set_session_cookie(request: Request, response: Response, raw_token: str) -> None:
    secure = _should_use_secure_cookie(request)
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        httponly=True,
        secure=secure,
        samesite="none" if secure else "lax",
        max_age=settings.session_ttl_seconds,
        path="/",
    )


def _clear_session_cookie(request: Request, response: Response) -> None:
    secure = _should_use_secure_cookie(request)
    response.delete_cookie(
        key=settings.session_cookie_name,
        path="/",
        httponly=True,
        secure=secure,
        samesite="none" if secure else "lax",
    )


def _record_audit(db: Session, event: str, actor: str, outcome: str, ip: str, detail: str) -> None:
    db.add(AuditEvent(event=event, actor=actor, outcome=outcome, ip_address=ip, detail=detail))
    db.commit()


def _bootstrap_allowed(db: Session) -> bool:
    if not settings.sinse_enable_bootstrap or len(settings.sinse_bootstrap_token.strip()) < 16:
        return False
    return db.scalar(select(User.id).limit(1)) is None


def _current_session(request: Request, db: Session = Depends(get_db)) -> tuple[UserSession, User, list[str]]:
    raw_token = request.cookies.get(settings.session_cookie_name)
    if not raw_token:
        raise HTTPException(status_code=401, detail="Sessão não autenticada.")
    token_hash = hash_token(raw_token)
    sess = db.scalar(select(UserSession).where(UserSession.token_hash == token_hash))
    if not sess or sess.revoked_at is not None or sess.expires_at <= datetime.now(timezone.utc):
        raise HTTPException(status_code=401, detail="Sessão expirada ou inválida.")
    user = db.get(User, sess.user_id)
    if not user or not user.active:
        raise HTTPException(status_code=401, detail="Conta inactiva.")
    perms = list(db.scalars(select(RolePermission.permission).where(RolePermission.role_id == user.role_id)))
    return sess, user, perms


def _build_trusted_subject(sess: UserSession, user: User, db: Session | None = None):
    return resolve_subject_claims(
        user_id=str(user.id),
        role_id=user.role_id,
        active=bool(user.active),
        token_expires_at_utc=sess.expires_at,
        clearance_provider=CLEARANCE_PROVIDER,
        db_session=db,
    )


def _require_permission(permission: str):
    def dependency(
        request: Request,
        ctx: tuple[UserSession, User, list[str]] = Depends(_current_session),
        db: Session = Depends(get_db),
    ):
        sess, user, perms = ctx
        route = request.scope.get("route")
        route_path = getattr(route, "path", None) or request.url.path
        resource = resolve_resource_policy(request.method, route_path, permission)
        subject = _build_trusted_subject(sess, user, db=db)
        effective_matrix = build_effective_role_matrix(user.role_id, perms)
        try:
            enforce_policy(
                subject=subject,
                resource=resource,
                actor=user.identifier,
                ip=_client_ip(request),
                audit_writer=lambda ev, act, out, addr, det: _record_audit_fail_closed(
                    db, ev, act, out, addr, det
                ),
                policy_config=POLICY_CONFIG,
                role_matrix=effective_matrix,
                audit_on_allow=True,
            )
        except PolicyDeniedError as exc:
            raise HTTPException(
                status_code=403,
                detail=f"Permissão insuficiente ({exc.reason_code}).",
            ) from exc
        return sess, user, perms

    return dependency


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "service": "SINSE",
        "legalDesignation": "Serviço de Informações e Segurança do Estado",
        "apiContractVersion": settings.api_contract_version,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/system/status")
def system_status(request: Request):
    authenticated = False
    bootstrap_required = False
    db_reachable = False
    can_read_jobs = False
    if SessionLocal is not None:
        db = SessionLocal()
        try:
            bootstrap_required = _bootstrap_allowed(db)
            raw_token = request.cookies.get(settings.session_cookie_name)
            if raw_token:
                try:
                    _sess, _user, perms = _current_session(request, db)
                    authenticated = True
                    can_read_jobs = "jobs:read" in perms
                except HTTPException:
                    authenticated = False
                    can_read_jobs = False
            db_reachable = True
        except Exception:
            authenticated = False
            bootstrap_required = False
            db_reachable = False
            can_read_jobs = False
        finally:
            db.close()

    response: dict[str, Any] = {
        "status": "operational" if db_reachable else "degraded",
        "service": "SINSE",
        "legalDesignation": "Serviço de Informações e Segurança do Estado",
        "legalReference": "Decreto Presidencial n.º 114/19",
        "runtime": "fastapi-postgresql",
        "apiContractVersion": settings.api_contract_version,
        "persistenceTarget": "postgresql+postgis (fastapi-alembic)",
        "activePersistence": "postgresql" if engine else "unconfigured",
        "dossiersStorageEnabled": bool(globals().get("DOSSIERS_STORAGE_ENABLED", False)),
        "identityMode": "local-scrypt-httponly",
        "futureIdentityProvider": "keycloak",
        "uptimeSeconds": int(time.monotonic() - STARTED_AT),
        "serverTime": datetime.now(timezone.utc).isoformat(),
        "authenticated": authenticated,
        "bootstrapRequired": bootstrap_required,
    }
    if authenticated and can_read_jobs:
        runner = globals().get("WATCHLIST_WORKER_RUNNER")
        if runner is not None:
            response["watchlistWorker"] = runner.get_telemetry_snapshot()
        else:
            response["watchlistWorker"] = {
                "isRunning": False,
                "workerEnabled": _parse_watchlist_worker_enabled(),
            }
        if SessionLocal is not None and db_reachable:
            try:
                wl_repo = SqlAlchemyWatchlistRepository(SessionLocal)
                response["outboxMetrics"] = wl_repo.collect_outbox_metrics_snapshot(limit=5000)
            except Exception as exc:  # noqa: BLE001 — fail-honest status without leaking DB internals
                response["outboxMetrics"] = {
                    "status": "UNAVAILABLE",
                    "reasonCode": "OUTBOX_METRICS_UNAVAILABLE",
                    "errorType": type(exc).__name__,
                }
        else:
            response["outboxMetrics"] = {
                "status": "UNAVAILABLE",
                "reasonCode": "OUTBOX_METRICS_UNAVAILABLE",
            }
    return response


@app.get("/api/auth/session")
def get_session(request: Request, db: Session = Depends(get_db)):
    raw_token = request.cookies.get(settings.session_cookie_name)
    boot_allowed = _bootstrap_allowed(db)
    if not raw_token:
        return {"authenticated": False, "bootstrapRequired": boot_allowed}
    try:
        sess, user, perms = _current_session(request, db)
    except HTTPException:
        return {"authenticated": False, "bootstrapRequired": boot_allowed}
    effective_matrix = build_effective_role_matrix(user.role_id, perms)
    role_label, safe_perms = effective_matrix.get(
        user.role_id,
        (ROLE_MATRIX.get(user.role_id, (user.role_id, []))[0], ()),
    )
    return {
        "authenticated": True,
        "bootstrapRequired": False,
        "user": {
            "id": str(user.id),
            "identifier": user.identifier,
            "role": user.role_id,
            "roleLabel": role_label,
            "permissions": list(safe_perms),
        },
        "session": {
            "id": str(sess.id),
            "createdAt": sess.created_at.isoformat(),
            "expiresAt": sess.expires_at.isoformat(),
        },
    }


@app.post("/api/auth/identify")
def identify(payload: IdentifyRequest, request: Request, db: Session = Depends(get_db)):
    identifier = normalize_identifier(payload.identifier)
    if not identifier:
        raise HTTPException(status_code=400, detail="Identificador inválido.")
    ip = _client_ip(request)
    allowed, retry_after = RATE_LIMITER.check(f"{ip}:{identifier}", time.monotonic())
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Demasiadas tentativas. Aguarde antes de repetir.",
            headers={"Retry-After": str(retry_after)},
        )
    _record_audit_fail_closed(db, "AUTH_IDENTIFY_SUBMITTED", identifier, "INFO", ip, "Passo 01 submetido.")
    return {"accepted": True, "identifier": identifier, "bootstrapRequired": _bootstrap_allowed(db)}


@app.post("/api/auth/bootstrap", status_code=201)
def bootstrap_admin(
    payload: CredentialRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    identifier = normalize_identifier(payload.identifier)
    ip = _client_ip(request)
    if not identifier or len(payload.password) < 10:
        raise HTTPException(status_code=400, detail="Identificador válido e credencial >= 10 caracteres obrigatórios.")

    expected_token = settings.sinse_bootstrap_token.strip()
    if not settings.sinse_enable_bootstrap or len(expected_token) < 16:
        _record_audit_fail_closed(db, "AUTH_BOOTSTRAP_REJECTED", identifier, "DENIED", ip, "Bootstrap desactivado no servidor.")
        raise HTTPException(status_code=403, detail="Configuração inicial não autorizada.")

    existing = db.scalar(select(User.id).limit(1))
    if existing is not None:
        _record_audit_fail_closed(db, "AUTH_BOOTSTRAP_REJECTED", identifier, "DENIED", ip, "Configuração inicial já concluída.")
        raise HTTPException(status_code=409, detail="Configuração inicial já concluída.")

    provided_token = request.headers.get("x-bootstrap-token") or payload.bootstrapToken
    if not timing_safe_equal(provided_token, expected_token):
        _record_audit_fail_closed(db, "AUTH_BOOTSTRAP_REJECTED", identifier, "DENIED", ip, "Token de bootstrap inválido.")
        raise HTTPException(status_code=403, detail="Configuração inicial não autorizada.")

    pw_hash, pw_salt = hash_password(payload.password)
    user = User(identifier=identifier, role_id="administrator", password_hash=pw_hash, password_salt=pw_salt)
    db.add(user)
    db.flush()

    raw_token = secrets.token_urlsafe(32)
    sess = UserSession(
        token_hash=hash_token(raw_token),
        user_id=user.id,
        ip_address=ip,
        expires_at=datetime.now(timezone.utc) + timedelta(seconds=settings.session_ttl_seconds),
    )
    db.add(sess)
    _record_audit_fail_closed(db, "AUTH_BOOTSTRAP_COMPLETED", identifier, "ALLOWED", ip, "Credencial inicial definida.")
    _set_session_cookie(request, response, raw_token)
    role_label, perms = ROLE_MATRIX["administrator"]
    return {
        "authenticated": True,
        "user": {
            "id": str(user.id),
            "identifier": user.identifier,
            "role": user.role_id,
            "roleLabel": role_label,
            "permissions": perms,
        },
        "session": {
            "id": str(sess.id),
            "createdAt": sess.created_at.isoformat(),
            "expiresAt": sess.expires_at.isoformat(),
        },
    }


@app.post("/api/auth/login")
def login(
    payload: CredentialRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    identifier = normalize_identifier(payload.identifier)
    ip = _client_ip(request)
    if not identifier:
        raise HTTPException(status_code=400, detail="Identificador inválido.")

    now = time.monotonic()
    rate_key = f"{ip}:{identifier}"
    allowed, retry_after = RATE_LIMITER.check(rate_key, now)
    if not allowed:
        _record_audit_fail_closed(db, "AUTH_RATE_LIMITED", identifier, "DENIED", ip, f"Tentativas excedidas ({retry_after}s).")
        raise HTTPException(
            status_code=429,
            detail="Limite de tentativas excedido. Tente novamente mais tarde.",
            headers={"Retry-After": str(retry_after)},
        )

    user = db.scalar(select(User).where(User.identifier == identifier))
    if not user or not user.active:
        hash_password(payload.password, "00000000000000000000000000000000")
        blocked, retry = RATE_LIMITER.register_failure(rate_key, now)
        _record_audit_fail_closed(
            db,
            "AUTH_RATE_LIMITED" if blocked else "AUTH_LOGIN_FAILED",
            identifier,
            "DENIED",
            ip,
            f"Limite atingido ({retry}s)." if blocked else "Credenciais inválidas.",
        )
        if blocked:
            raise HTTPException(
                status_code=429,
                detail="Limite de tentativas excedido. Tente novamente mais tarde.",
                headers={"Retry-After": str(retry)},
            )
        raise HTTPException(status_code=401, detail="Credenciais inválidas.")

    if not verify_password(payload.password, user.password_hash, user.password_salt):
        blocked, retry = RATE_LIMITER.register_failure(rate_key, now)
        _record_audit_fail_closed(
            db,
            "AUTH_RATE_LIMITED" if blocked else "AUTH_LOGIN_FAILED",
            identifier,
            "DENIED",
            ip,
            f"Limite atingido ({retry}s)." if blocked else "Credenciais inválidas.",
        )
        if blocked:
            raise HTTPException(
                status_code=429,
                detail="Limite de tentativas excedido. Tente novamente mais tarde.",
                headers={"Retry-After": str(retry)},
            )
        raise HTTPException(status_code=401, detail="Credenciais inválidas.")

    RATE_LIMITER.clear(rate_key)
    raw_token = secrets.token_urlsafe(32)
    sess = UserSession(
        token_hash=hash_token(raw_token),
        user_id=user.id,
        ip_address=ip,
        expires_at=datetime.now(timezone.utc) + timedelta(seconds=settings.session_ttl_seconds),
    )
    db.add(sess)
    _record_audit_fail_closed(db, "AUTH_LOGIN_SUCCESS", identifier, "ALLOWED", ip, f"Sessão criada ({user.role_id}).")
    _set_session_cookie(request, response, raw_token)
    raw_perms = list(db.scalars(select(RolePermission.permission).where(RolePermission.role_id == user.role_id)))
    effective_matrix = build_effective_role_matrix(user.role_id, raw_perms)
    role_label, safe_perms = effective_matrix.get(
        user.role_id,
        (ROLE_MATRIX.get(user.role_id, (user.role_id, []))[0], ()),
    )
    return {
        "authenticated": True,
        "user": {
            "id": str(user.id),
            "identifier": user.identifier,
            "role": user.role_id,
            "roleLabel": role_label,
            "permissions": list(safe_perms),
        },
        "session": {
            "id": str(sess.id),
            "createdAt": sess.created_at.isoformat(),
            "expiresAt": sess.expires_at.isoformat(),
        },
    }


@app.post("/api/auth/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    raw_token = request.cookies.get(settings.session_cookie_name)
    if raw_token:
        sess = db.scalar(select(UserSession).where(UserSession.token_hash == hash_token(raw_token)))
        if sess:
            sess.revoked_at = datetime.now(timezone.utc)
            user = db.get(User, sess.user_id)
            _record_audit_fail_closed(
                db,
                "AUTH_LOGOUT",
                user.identifier if user else "unknown",
                "ALLOWED",
                _client_ip(request),
                "Sessão encerrada.",
            )
    _clear_session_cookie(request, response)
    return {"authenticated": False}


@app.get("/api/commands")
def list_commands(ctx=Depends(_current_session), db: Session = Depends(get_db)):
    sess, user, perms = ctx
    subject = _build_trusted_subject(sess, user, db=db)
    effective_matrix = build_effective_role_matrix(user.role_id, perms)
    now_utc = datetime.now(timezone.utc)
    catalog = [
        {"id": "open-search", "label": "Pesquisa Operacional", "category": "Operações", "shortcut": "Ctrl+K", "requiredPermission": "search:execute", "windowType": "search", "available": True, "description": "Abrir janela independente de pesquisa com filtros essenciais."},
        {"id": "open-document", "label": "Leitura Documental", "category": "Operações", "shortcut": "Ctrl+Shift+D", "requiredPermission": "documents:read", "windowType": "document", "available": True, "description": "Abrir janela documental independente para consulta e expansão."},
        {"id": "open-audit", "label": "Registo de Auditoria", "category": "Segurança", "shortcut": "Ctrl+Shift+A", "requiredPermission": "audit:read", "windowType": "audit", "available": True, "description": "Consultar eventos de segurança e sessões registados no servidor."},
        {"id": "open-access", "label": "Controlo de Acesso", "category": "Segurança", "shortcut": "Ctrl+Shift+P", "requiredPermission": "access:read", "windowType": "access", "available": True, "description": "Verificar sessão activa, perfil e matriz de permissões."},
        {"id": "open-access-tearline", "label": "Controlo de Acesso — Tear-Line / ABAC", "category": "Segurança", "requiredPermission": "access:read", "windowType": "access", "available": True, "description": "Abrir separador Tear-Line & ABAC (read-only fail-closed)."},
        {"id": "open-connectors", "label": "Conectores & Triagem OSINT", "category": "Operações", "requiredPermission": "search:execute", "windowType": "connectors", "available": True, "description": "Abrir janela isolada de conectores agnósticos, OSINT preview e triagem."},
        {"id": "open-workspace", "label": "Dossiers, Grafo & Linha Temporal", "category": "Operações", "requiredPermission": "search:execute", "windowType": "workspace", "available": True, "description": "Abrir workspace analítico isolado de dossiers, grafo e linha temporal."},
        {"id": "open-geo", "label": "Inteligência Territorial (GEO)", "category": "Operações", "requiredPermission": "search:execute", "windowType": "geo", "available": True, "description": "Abrir mapa situacional provisório das 21 províncias (PROVISIONAL_DERIVED)."},
        {"id": "open-watchlists", "label": "Watchlists & Alertas", "category": "Operações", "requiredPermission": "metadata:read", "windowType": "watchlists", "available": True, "description": "Gerir watchlists e receber alertas incrementais por cursor."},
        {"id": "open-status", "label": "Estado do Sistema", "category": "Sistema", "shortcut": "Ctrl+Shift+S", "requiredPermission": "system:read", "windowType": "status", "available": True, "description": "Consultar estado técnico mínimo e verificável do servidor."},
    ]
    visible = []
    for cmd in catalog:
        decision = evaluate_access(
            subject,
            ResourceAttributes(
                resource_id=f"cmd:{cmd['id']}",
                required_permission=cmd["requiredPermission"],
                clearance_rank=CLEARANCE_PUBLICO,
                required_compartments=(),
                require_all_compartments=True,
            ),
            now_utc=now_utc,
            role_matrix=effective_matrix,
            authorized_break_glass_grantors=POLICY_CONFIG.authorized_break_glass_grantors,
        )
        if decision.allowed:
            visible.append(cmd)
    return {"commands": visible}


def _resolve_document_store_or_503(db: Session) -> dict[str, Any] | JSONResponse:
    """Resolve real metadata store, returning 503 STORAGE_UNAVAILABLE on any read failure.

    Synthetic demo records are served strictly when no DB is configured AND explicit
    non-production opt-in (SINSE_DEMO_DOCUMENTS=true) is enabled. DB read failures
    ALWAYS fail closed with HTTP 503.
    """
    allow_demo = is_synthetic_demo_documents_enabled(settings.app_env)
    metadata_records: list[dict[str, Any]] | None = None
    try:
        repo = _repo_for_session(db)
        metadata_records = repo.list_metadata(include_archived=False)
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        if not settings.database_url.strip() and allow_demo:
            metadata_records = None
        else:
            return JSONResponse(status_code=503, content=build_storage_unavailable_payload())

    source = resolve_documents_source(metadata_records, allow_synthetic_fallback=allow_demo)
    if not source["available"]:
        return JSONResponse(status_code=503, content=build_storage_unavailable_payload(source.get("error")))
    return source


@app.get("/api/search")
def search(
    request: Request,
    q: str = Query(default="", max_length=120),
    scope: str = Query(default="all", max_length=40),
    limit: int = Query(default=DEFAULT_SEARCH_LIMIT, ge=1, le=MAX_SEARCH_LIMIT),
    cursor: str | None = Query(default=None, max_length=1024),
    ctx=Depends(_require_permission("search:execute")),
    db: Session = Depends(get_db),
):
    _sess, user, _perms = ctx
    query_clean = q.strip()
    scope_clean = scope.strip() or "all"
    cursor_clean = cursor.strip() if isinstance(cursor, str) and cursor.strip() else None

    try:
        if cursor_clean is not None:
            decode_cursor(cursor_clean)
        page_request = SearchPageRequest(
            query=query_clean,
            scope=scope_clean,
            limit=limit,
            cursor=cursor_clean,
            allow_synthetic_source=False,
        )
    except (InvalidSearchCursorError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if _parse_search_fts_pg_enabled():
        adapter = SqlAlchemySearchAdapter(db)
        try:
            page = adapter.search_page(page_request)
        except SearchIndexUnavailableError as exc:
            return JSONResponse(
                status_code=503,
                content={
                    "error": str(exc),
                    "code": exc.code,
                    "sourceConnected": False,
                    "isSynthetic": False,
                    "origin": "unavailable",
                    "objectStorageStatus": OBJECT_STORAGE_STATUS,
                    "engine": adapter.engine_name,
                },
            )
        items = page["items"]
        _audit_protected_fail_closed(
            db,
            "SEARCH_EXECUTED",
            user.identifier,
            "ALLOWED",
            _client_ip(request),
            f"Pesquisa FTS executada (motor: {page['engine']}, âmbito: {scope_clean}, resultados: {len(items)}, origem: metadata-persisted, sintético: False).",
        )
        return {
            "query": query_clean,
            "scope": scope_clean,
            "items": items,
            "total": len(items),
            "hasMore": page["hasMore"],
            "nextCursor": page["nextCursor"],
            "limit": page["limit"],
            "engine": page["engine"],
            "sourceConnected": True,
            "isSynthetic": False,
            "sourceBadge": None,
            "origin": "metadata-persisted",
            "objectStorageStatus": OBJECT_STORAGE_STATUS,
            "message": (
                "Consulta FTS concluída sem resultados na fonte documental activa."
                if len(items) == 0
                else "Resultados obtidos via índice PostgreSQL 16 FTS (portuguese) + pg_trgm."
            ),
            "executedAt": datetime.now(timezone.utc).isoformat(),
        }

    source = _resolve_document_store_or_503(db)
    if isinstance(source, JSONResponse):
        return source

    allow_synthetic = bool(source["isSynthetic"])
    ref_request = SearchPageRequest(
        query=query_clean,
        scope=scope_clean,
        limit=limit,
        cursor=cursor_clean,
        allow_synthetic_source=allow_synthetic,
    )
    eligible_docs = [
        doc
        for doc in source["docs"]
        if is_eligible_for_operational_search(doc, allow_synthetic_source=allow_synthetic)
    ]
    page = ReferenceSearchAdapter(eligible_docs).search_page(ref_request)
    items = [
        {
            "id": doc["id"],
            "title": doc["title"],
            "scope": doc["scope"],
            "updatedAt": doc["updatedAt"],
            "excerpt": doc["excerpt"],
            "entityType": doc.get("entityType"),
            "sourceRef": doc.get("sourceRef"),
            "isSynthetic": doc.get("isSynthetic", False),
            "sourceBadge": doc.get("sourceBadge"),
        }
        for doc in page["items"]
    ]
    _audit_protected_fail_closed(
        db,
        "SEARCH_EXECUTED",
        user.identifier,
        "ALLOWED",
        _client_ip(request),
        f"Pesquisa executada (motor: {page['engine']}, âmbito: {scope_clean}, resultados: {len(items)}, origem: {source['origin']}, sintético: {source['isSynthetic']}).",
    )
    return {
        "query": query_clean,
        "scope": scope_clean,
        "items": items,
        "total": len(items),
        "hasMore": page["hasMore"],
        "nextCursor": page["nextCursor"],
        "limit": page["limit"],
        "engine": page["engine"],
        "sourceConnected": source["sourceConnected"],
        "isSynthetic": source["isSynthetic"],
        "sourceBadge": source["sourceBadge"],
        "origin": source["origin"],
        "objectStorageStatus": source["objectStorageStatus"],
        "message": (
            "Modo de demonstração explícito — a apresentar registos sintéticos de Angola (DADOS FICTÍCIOS)."
            if source["isSynthetic"]
            else (
                "Consulta concluída sem resultados na fonte documental activa."
                if len(items) == 0
                else "Resultados obtidos a partir dos registos activos de metadados."
            )
        ),
        "executedAt": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/documents")
def list_documents(
    request: Request,
    q: str = Query(default="", max_length=120),
    scope: str = Query(default="all", max_length=40),
    ctx=Depends(_require_permission("documents:read")),
    db: Session = Depends(get_db),
):
    _sess, user, _perms = ctx
    source = _resolve_document_store_or_503(db)
    if isinstance(source, JSONResponse):
        return source

    items = [doc for doc in source["docs"] if matches_document_query(doc, q.strip(), scope)]
    _audit_protected_fail_closed(
        db,
        "DOCUMENT_LIST_VIEWED",
        user.identifier,
        "ALLOWED",
        _client_ip(request),
        f"Lista documental consultada ({len(items)} documentos, origem: {source['origin']}, sintético: {source['isSynthetic']}).",
    )
    return {
        "items": items,
        "total": len(items),
        "sourceConnected": source["sourceConnected"],
        "isSynthetic": source["isSynthetic"],
        "sourceBadge": source["sourceBadge"],
        "origin": source["origin"],
        "objectStorageStatus": source["objectStorageStatus"],
    }


@app.get("/api/documents/{doc_id}")
def get_document(
    doc_id: str,
    request: Request,
    ctx=Depends(_require_permission("documents:read")),
    db: Session = Depends(get_db),
):
    _sess, user, _perms = ctx
    source = _resolve_document_store_or_503(db)
    if isinstance(source, JSONResponse):
        return source

    found = next((doc for doc in source["docs"] if doc["id"] == doc_id.strip()), None)
    if found is None:
        raise HTTPException(status_code=404, detail="Documento não encontrado.")

    _audit_protected_fail_closed(
        db,
        "DOCUMENT_VIEWED",
        user.identifier,
        "ALLOWED",
        _client_ip(request),
        f"Documento consultado ({found['sourceRef']}, origem: {source['origin']}, sintético: {found['isSynthetic']}).",
    )
    return {
        "document": found,
        "sourceConnected": source["sourceConnected"],
        "isSynthetic": bool(found["isSynthetic"]),
        "origin": source["origin"],
        "objectStorageStatus": source["objectStorageStatus"],
    }


_AUDIT_GLOBAL_PERMISSION = "audit:read:global"
_AUDIT_ACTOR_OVERRIDE_PARAMS = ("actor", "actor_id", "actorId", "user", "user_id", "userId", "identifier")
_AUDIT_ACTOR_OVERRIDE_PARAMS_LOWER = frozenset(p.lower() for p in _AUDIT_ACTOR_OVERRIDE_PARAMS)
_AUDIT_SENSITIVE_KEY_RE = re.compile(
    r"^(?:password|passwd|senha|secret|secret_ref|token|access[_-]?token|refresh[_-]?token|authorization|cookie|set-cookie|api[_-]?key|credential|sinse_session)$",
    re.IGNORECASE,
)
_AUDIT_QUOTED_KV_RE = re.compile(
    r"""(["'])(password|passwd|senha|secret|secret_ref|token|access[_-]?token|refresh[_-]?token|authorization|cookie|set-cookie|api[_-]?key|credential|sinse_session)\1(\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;&"'\}\]]+)""",
    re.IGNORECASE,
)
_AUDIT_KV_SECRET_RE = re.compile(
    r"\b(password|passwd|senha|secret|secret_ref|token|access[_-]?token|refresh[_-]?token|authorization|cookie|set-cookie|api[_-]?key|credential|sinse_session)(\s*[:=]\s*)((?:Bearer|Basic)\s+[A-Za-z0-9._\-~+/=]+|[^\s,;&\"'}\]]+)",
    re.IGNORECASE,
)
_AUDIT_AUTH_SCHEME_RE = re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._\-~+/=]+", re.IGNORECASE)
_AUDIT_KEY_TOKEN_RE = re.compile(r"\b(sk-[A-Za-z0-9_\-]{8,}|ghp_[A-Za-z0-9]{8,}|AIza[0-9A-Za-z_\-]{8,})\b")


def _sanitize_audit_text(detail: str) -> str:
    cleaned = _AUDIT_QUOTED_KV_RE.sub(lambda m: f'{m.group(1)}{m.group(2)}{m.group(1)}{m.group(3)}"[REDACTED]"', detail)
    cleaned = _AUDIT_KV_SECRET_RE.sub(r"\1\2[REDACTED]", cleaned)
    cleaned = _AUDIT_AUTH_SCHEME_RE.sub(r"\1 [REDACTED]", cleaned)
    cleaned = _AUDIT_KEY_TOKEN_RE.sub("[REDACTED]", cleaned)
    return cleaned


def _redact_audit_json_value(value: Any) -> Any:
    if isinstance(value, list):
        return [_redact_audit_json_value(item) for item in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and _AUDIT_SENSITIVE_KEY_RE.match(k):
                out[k] = "[REDACTED]"
            else:
                out[k] = _redact_audit_json_value(v)
        return out
    if isinstance(value, str):
        return _sanitize_audit_text(value)
    return value


def _sanitize_audit_detail(detail: str) -> str:
    if not isinstance(detail, str):
        return ""
    stripped = detail.strip()
    if (stripped.startswith("{") and stripped.endswith("}")) or (
        stripped.startswith("[") and stripped.endswith("]")
    ):
        try:
            parsed = json.loads(stripped)
            return json.dumps(_redact_audit_json_value(parsed), ensure_ascii=False)
        except Exception:
            pass
    return _sanitize_audit_text(detail)


@app.get("/api/audit")
def list_audit(
    request: Request,
    scope: str = Query(default="operational"),
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx=Depends(_require_permission("audit:read")),
    db: Session = Depends(get_db),
):
    _sess, user, perms = ctx
    if len(request.query_params.getlist("scope")) > 1:
        raise HTTPException(status_code=400, detail="Escopo de auditoria inválido.")
    norm_scope = scope.strip().lower()
    if norm_scope not in {"operational", "admin"}:
        raise HTTPException(status_code=400, detail="Escopo de auditoria inválido.")

    if norm_scope == "operational" and any(
        key.lower() in _AUDIT_ACTOR_OVERRIDE_PARAMS_LOWER for key in request.query_params.keys()
    ):
        _audit_protected_fail_closed(
            db,
            "ACCESS_DENIED",
            user.identifier,
            "DENIED",
            _client_ip(request),
            "Tentativa bloqueada de especificar actor no âmbito operacional de auditoria.",
        )
        raise HTTPException(
            status_code=403,
            detail="Não é permitido consultar eventos de outro actor no âmbito operacional.",
        )

    effective_matrix = build_effective_role_matrix(user.role_id, perms)
    effective_perms = set(effective_matrix.get(user.role_id, ("", ()))[1])
    # Never assume role_id == "administrator" grants global audit access
    if norm_scope == "admin" and _AUDIT_GLOBAL_PERMISSION not in effective_perms:
        _audit_protected_fail_closed(
            db,
            "ACCESS_DENIED",
            user.identifier,
            "DENIED",
            _client_ip(request),
            "Permissão explícita audit:read:global ausente para leitura global de auditoria.",
        )
        raise HTTPException(
            status_code=403,
            detail="Permissão insuficiente para leitura global de auditoria.",
        )

    stmt = select(AuditEvent)
    count_stmt = select(func.count()).select_from(AuditEvent)
    if norm_scope == "operational":
        actor_key = user.identifier.strip().lower()
        stmt = stmt.where(func.lower(AuditEvent.actor) == actor_key)
        count_stmt = count_stmt.where(func.lower(AuditEvent.actor) == actor_key)
    else:
        actor_params = request.query_params.getlist("actor")
        if len(actor_params) > 1:
            raise HTTPException(status_code=400, detail="Parâmetro actor inválido.")
        if actor_params:
            actor_filter = actor_params[0].strip().lower()
            if actor_filter:
                stmt = stmt.where(func.lower(AuditEvent.actor) == actor_filter)
                count_stmt = count_stmt.where(func.lower(AuditEvent.actor) == actor_filter)

    # Compute total strictly inside the authorized scope BEFORE offset/limit
    total = int(db.scalar(count_stmt) or 0)
    rows = list(db.scalars(stmt.order_by(AuditEvent.timestamp.desc()).offset(offset).limit(limit)))
    has_more = (offset + len(rows)) < total

    # Record a single non-recursive audit event after snapshot capture
    _audit_protected_fail_closed(
        db,
        "AUDIT_VIEWED",
        user.identifier,
        "ALLOWED",
        _client_ip(request),
        f"Consulta de auditoria (scope={norm_scope}, {len(rows)}/{total} eventos).",
    )
    return {
        "events": [
            {
                "id": str(ev.id),
                "timestamp": ev.timestamp.isoformat(),
                "event": ev.event,
                "actor": ev.actor,
                "outcome": ev.outcome,
                "ip": ev.ip_address,
                "detail": _sanitize_audit_detail(ev.detail),
            }
            for ev in rows
        ],
        "total": total,
        "hasMore": has_more,
        "scope": norm_scope,
        "limit": limit,
        "offset": offset,
    }


def _serialize_effective_roles(rows: list[tuple[object, object]]) -> list[dict[str, object]]:
    """Project DB role rows strictly through canonical ROLE_MATRIX (fail-closed)."""
    out: list[dict[str, object]] = []
    seen: set[str] = set()
    for role_id, db_perms in rows:
        if not isinstance(role_id, str) or not role_id.strip():
            raise ValueError("INVALID_ROLE_MATRIX_ROW")
        clean_role_id = role_id.strip()
        if db_perms is None or isinstance(db_perms, (str, bytes)) or not isinstance(db_perms, (list, tuple, set)):
            raise ValueError("INVALID_ROLE_PERMISSIONS_ROW")
        if any(not isinstance(p, str) or not p.strip() for p in db_perms):
            raise ValueError("INVALID_ROLE_PERMISSION_ENTRY")
        effective = build_effective_role_matrix(clean_role_id, db_perms)
        entry = effective.get(clean_role_id)
        if entry is None:
            continue
        if clean_role_id in seen:
            raise ValueError("DUPLICATE_ROLE_MATRIX_ROW")
        seen.add(clean_role_id)
        canonical_label, canonical_perms = entry
        out.append(
            {
                "id": clean_role_id,
                "label": canonical_label,
                "permissions": list(canonical_perms),
            }
        )
    out.sort(key=lambda item: str(item["id"]))
    return out


@app.get("/api/access/roles")
def list_roles(ctx=Depends(_require_permission("access:read")), db: Session = Depends(get_db)):
    _ = ctx
    roles = list(db.scalars(select(Role)))
    rows: list[tuple[object, object]] = []
    for role in roles:
        perms = list(db.scalars(select(RolePermission.permission).where(RolePermission.role_id == role.id)))
        rows.append((role.id, perms))
    try:
        out = _serialize_effective_roles(rows)
    except ValueError as exc:
        raise HTTPException(
            status_code=503,
            detail="Matriz de perfis indisponível ou corrompida no servidor.",
        ) from exc
    return {"roles": out}


class MetadataCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recordKey: str = Field(min_length=2, max_length=120)
    entityType: str = Field(min_length=2, max_length=64)
    entityRef: str = Field(min_length=2, max_length=120)
    provenance: str = Field(min_length=2, max_length=160)
    sourceRef: str = Field(min_length=2, max_length=160)
    windowStart: str | None = None
    windowEnd: str | None = None
    tags: list[str] = Field(default_factory=list, max_length=24)
    attributes: dict[str, str | int | float | bool | None] = Field(default_factory=dict)


class MetadataUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recordKey: str | None = Field(default=None, min_length=2, max_length=120)
    entityType: str | None = Field(default=None, min_length=2, max_length=64)
    entityRef: str | None = Field(default=None, min_length=2, max_length=120)
    provenance: str | None = Field(default=None, min_length=2, max_length=160)
    sourceRef: str | None = Field(default=None, min_length=2, max_length=160)
    windowStart: str | None = None
    windowEnd: str | None = None
    tags: list[str] | None = None
    attributes: dict[str, str | int | float | bool | None] | None = None


class CrossLinkQueryRequest(BaseModel):
    keys: list[str] = Field(default_factory=list, max_length=32)
    entityType: str | None = Field(default=None, max_length=64)
    entityRef: str | None = Field(default=None, max_length=120)
    windowStart: str | None = None
    windowEnd: str | None = None
    ruleVersion: str = Field(default=DEFAULT_RULE_VERSION, max_length=32)
    minScore: float = Field(default=0.35, ge=0.0, le=1.0)


class MetadataCorrelateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    keys: list[str] = Field(default_factory=list, max_length=32)
    entityType: str | None = Field(default=None, max_length=64)
    entityRef: str | None = Field(default=None, max_length=120)
    windowStart: str | None = None
    windowEnd: str | None = None
    ruleVersion: str = Field(default=CORRELATION_RULE_VERSION, max_length=32)
    maxResults: int = Field(default=CORRELATION_DEFAULT_MAX_RESULTS, ge=1, le=CORRELATION_MAX_RESULTS)


@app.get("/api/contracts/core.v1")
def get_core_contract():
    return CONTRACT


@app.get("/api/metadata")
def list_metadata(
    entityType: str | None = Query(default=None, max_length=64),
    includeArchived: bool = Query(default=False),
    limit: int = Query(default=PAGINATION_DEFAULT_LIMIT, ge=1, le=PAGINATION_MAX_LIMIT),
    offset: int = Query(default=0, ge=0),
    ctx=Depends(_require_permission("metadata:read")),
    repo: CoreRepository = Depends(_get_repo),
):
    _ = ctx
    rows, total = repo.list_metadata_page(
        entity_type=entityType,
        include_archived=includeArchived,
        limit=limit,
        offset=offset,
    )
    return _envelope(
        rows,
        {
            "total": total,
            "limit": limit,
            "offset": offset,
            "hasMore": offset + len(rows) < total,
        },
    )


def _metadata_reject_event(message: str) -> str:
    return "METADATA_REJECTED_PII" if "anti-PII" in message else "METADATA_REJECTED_SCHEMA"


def _sanitize_validation_audit_detail(event: str, exc: Exception) -> str:
    """Return a closed, PII/secret-free reason code for audit_events.detail."""
    msg = str(exc)
    if event == "METADATA_REJECTED_PII" or "anti-PII" in msg:
        return "METADATA_PII_REJECTED"
    if "arquivado" in msg.lower():
        return "METADATA_ARCHIVED_IMMUTABLE"
    if event == "CORRELATION_REJECTED":
        return "CORRELATION_VALIDATION_FAILED"
    if event == "CROSSLINK_REJECTED":
        return "CROSSLINK_VALIDATION_FAILED"
    return "METADATA_SCHEMA_INVALID"


@app.post("/api/metadata", status_code=201)
def create_metadata(
    payload: MetadataCreateRequest,
    request: Request,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    _sess, user, _perms = ctx
    repo = _repo_for_session(db)
    try:
        created = repo.create_metadata(payload.model_dump(), user.identifier, commit=False)
    except ValueError as exc:
        db.rollback()
        ev = _metadata_reject_event(str(exc))
        _audit_protected_fail_closed(
            db,
            ev,
            user.identifier,
            "DENIED",
            _client_ip(request),
            _sanitize_validation_audit_detail(ev, exc),
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _commit_protected_audit(
        db,
        "METADATA_CREATED",
        user.identifier,
        "ALLOWED",
        _client_ip(request),
        f"Metadado criado ({created['recordKey']} v{created['version']}).",
    )
    return _envelope(created)


@app.get("/api/metadata/{record_id}")
def get_metadata(
    record_id: str,
    ctx=Depends(_require_permission("metadata:read")),
    repo: CoreRepository = Depends(_get_repo),
):
    _ = ctx
    row = repo.get_metadata(record_id)
    if not row:
        raise HTTPException(status_code=404, detail="Registo de metadados não encontrado.")
    return _envelope(row)


@app.put("/api/metadata/{record_id}")
@app.patch("/api/metadata/{record_id}")
def update_metadata(
    record_id: str,
    payload: MetadataUpdateRequest,
    request: Request,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    _sess, user, _perms = ctx
    repo = _repo_for_session(db)
    try:
        updated = repo.update_metadata(
            record_id,
            payload.model_dump(exclude_unset=True),
            user.identifier,
            commit=False,
        )
    except ValueError as exc:
        db.rollback()
        ev = _metadata_reject_event(str(exc))
        _audit_protected_fail_closed(
            db,
            ev,
            user.identifier,
            "DENIED",
            _client_ip(request),
            _sanitize_validation_audit_detail(ev, exc),
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not updated:
        db.rollback()
        raise HTTPException(status_code=404, detail="Registo de metadados não encontrado.")
    _commit_protected_audit(
        db,
        "METADATA_UPDATED",
        user.identifier,
        "ALLOWED",
        _client_ip(request),
        f"Metadado actualizado ({updated['recordKey']} v{updated['version']}).",
    )
    return _envelope(updated)


@app.delete("/api/metadata/{record_id}")
def archive_metadata(
    record_id: str,
    request: Request,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    _sess, user, _perms = ctx
    repo = _repo_for_session(db)
    archived = repo.archive_metadata(record_id, user.identifier, commit=False)
    if not archived:
        db.rollback()
        raise HTTPException(status_code=404, detail="Registo de metadados não encontrado.")
    _commit_protected_audit(
        db,
        "METADATA_ARCHIVED",
        user.identifier,
        "ALLOWED",
        _client_ip(request),
        f"Metadado arquivado ({archived['recordKey']} v{archived['version']}).",
    )
    return _envelope(archived)


@app.get("/api/metadata/{record_id}/history")
@app.get("/api/metadata/{record_id}/versions")
def get_metadata_history(
    record_id: str,
    ctx=Depends(_require_permission("metadata:read")),
    repo: CoreRepository = Depends(_get_repo),
):
    _ = ctx
    history = repo.list_metadata_history(record_id)
    if not history:
        raise HTTPException(status_code=404, detail="Histórico não encontrado.")
    return _envelope(history, {"recordId": record_id, "total": len(history)})


@app.post("/api/metadata/correlate")
def correlate_metadata_endpoint(
    payload: MetadataCorrelateRequest,
    request: Request,
    ctx=Depends(_require_permission("crosslink:execute")),
    db: Session = Depends(get_db),
):
    _sess, user, _perms = ctx
    repo = _repo_for_session(db)
    try:
        records = repo.list_metadata(entity_type=payload.entityType, include_archived=False)
        result = correlate_metadata(records, payload.model_dump())
    except ValueError as exc:
        _audit_protected_fail_closed(
            db,
            "CORRELATION_REJECTED",
            user.identifier,
            "DENIED",
            _client_ip(request),
            _sanitize_validation_audit_detail("CORRELATION_REJECTED", exc),
        )
        return JSONResponse(
            status_code=400,
            content={
                "contractVersion": settings.api_contract_version,
                "error": str(exc),
                "code": "CORRELATION_VALIDATION_ERROR",
            },
        )
    _audit_protected_fail_closed(
        db,
        "METADATA_CORRELATED",
        user.identifier,
        "ALLOWED",
        _client_ip(request),
        f"Correlação síncrona {result['rule_version']}: {result['total_matches']} correspondências ({result['evaluated_records']} avaliados).",
    )
    return _envelope(result)


@app.post("/api/cross-link/query", status_code=202)
def execute_cross_link(
    payload: CrossLinkQueryRequest,
    request: Request,
    ctx=Depends(_require_permission("crosslink:execute")),
    db: Session = Depends(get_db),
):
    _sess, user, _perms = ctx
    repo = _repo_for_session(db)
    job = repo.create_job("crosslink.correlate", user.identifier, commit=False)
    try:
        repo.update_job(job["id"], status="running", progress=25, commit=False)
        records = repo.list_metadata(entity_type=payload.entityType, include_archived=False)
        result = compute_cross_links(records, payload.model_dump())
        graph_projection = build_crosslink_graph_projection(
            records=records,
            cross_link_result=result,
            correlation_id=f"corr-{job['id']}",
            classification_level=CLEARANCE_PUBLICO,
        )
        result = {**result, "graphProjection": graph_projection}
        completed = repo.update_job(
            job["id"],
            status="completed",
            progress=100,
            result=result,
            commit=False,
        )
    except (ValueError, DossierValidationError) as exc:
        db.rollback()
        failed_job = repo.create_job("crosslink.correlate", user.identifier, commit=False)
        repo.update_job(
            failed_job["id"],
            status="failed",
            error="Falha de validação.",
            commit=False,
        )
        _commit_protected_audit(
            db,
            "CROSSLINK_REJECTED",
            user.identifier,
            "DENIED",
            _client_ip(request),
            _sanitize_validation_audit_detail("CROSSLINK_REJECTED", exc),
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _commit_protected_audit(
        db,
        "CROSSLINK_EXECUTED",
        user.identifier,
        "ALLOWED",
        _client_ip(request),
        (
            f"Correlação {result['ruleVersion']}: {result['matchCount']} correspondências, "
            f"{graph_projection['contestedCount']} contestadas, persisted=false (job {job['id']})."
        ),
    )
    return _envelope(completed)


@app.get("/api/jobs")
def list_jobs(
    limit: int = Query(default=50, ge=1, le=200),
    ctx=Depends(_require_permission("jobs:read")),
    repo: CoreRepository = Depends(_get_repo),
):
    _ = ctx
    jobs = repo.list_jobs(limit=limit)
    return _envelope(jobs, {"total": len(jobs)})


@app.get("/api/jobs/{job_id}")
def get_job(
    job_id: str,
    ctx=Depends(_require_permission("jobs:read")),
    repo: CoreRepository = Depends(_get_repo),
):
    _ = ctx
    job = repo.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Tarefa não encontrada.")
    return _envelope(job)


@app.post("/api/jobs/{job_id}/cancel")
def cancel_job(
    job_id: str,
    request: Request,
    ctx=Depends(_require_permission("jobs:cancel")),
    db: Session = Depends(get_db),
):
    _sess, user, _perms = ctx
    repo = _repo_for_session(db)
    job = repo.cancel_job(job_id, commit=False)
    if not job:
        db.rollback()
        raise HTTPException(status_code=404, detail="Tarefa não encontrada.")
    _commit_protected_audit(
        db,
        "TASKJOB_CANCELLED",
        user.identifier,
        "ALLOWED",
        _client_ip(request),
        f"Tarefa {job['id']} no estado {job['status']}.",
    )
    return _envelope(job)


class ConnectorQueryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=120)
    limit: int = Field(default=5, ge=1, le=20)
    correlation_id: str | None = Field(default=None, min_length=1, max_length=128)


def _get_connector_registry() -> ConnectorRegistry:
    return CONNECTOR_REGISTRY


def _record_audit_fail_closed(
    db: Session,
    event: str,
    actor: str,
    outcome: str,
    ip: str,
    detail: str,
) -> None:
    try:
        _record_audit(db, event, actor, outcome, ip, detail)
    except Exception as exc:
        db.rollback()
        raise PolicyAuditError("Falha ao registar auditoria obrigatória.") from exc


def _audit_protected_fail_closed(
    db: Session,
    event: str,
    actor: str,
    outcome: str,
    ip: str,
    detail: str,
) -> None:
    try:
        _record_audit_fail_closed(db, event, actor, outcome, ip, detail)
    except Exception as exc:
        raise PolicyAuditError("Falha ao registar auditoria obrigatória.") from exc


def _commit_protected_audit(
    db: Session,
    event: str,
    actor: str,
    outcome: str,
    ip: str,
    detail: str,
) -> None:
    """Atomically commit staged repository writes + mandatory AuditEvent on one Session."""
    try:
        commit_with_mandatory_audit(
            db,
            AuditEvent(event=event, actor=actor, outcome=outcome, ip_address=ip, detail=detail),
        )
    except Exception as exc:
        raise PolicyAuditError("Falha ao registar auditoria obrigatória.") from exc


@app.get("/api/connectors/status")
def connectors_status(
    request: Request,
    ctx=Depends(_require_permission("search:execute")),
    registry: ConnectorRegistry = Depends(_get_connector_registry),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    subject = _build_trusted_subject(sess, user, db=db)
    effective_matrix = build_effective_role_matrix(user.role_id, perms)
    try:
        items = get_connectors_status(
            registry,
            subject=subject,
            actor=user.identifier,
            ip=_client_ip(request),
            audit_writer=lambda ev, act, out, addr, det: _record_audit_fail_closed(
                db, ev, act, out, addr, det
            ),
            policy_config=POLICY_CONFIG,
            role_matrix=effective_matrix,
        )
    except PolicyDeniedError as exc:
        raise HTTPException(
            status_code=403,
            detail=f"Permissão insuficiente ({exc.reason_code}).",
        ) from exc
    except AuditPersistenceError:
        return JSONResponse(
            status_code=503,
            content={
                "error": "Falha ao registar auditoria obrigatória.",
                "code": "AUDIT_LOG_FAILED",
            },
        )
    return {"connectors": items}


@app.post("/api/connectors/{domain}/query")
def query_connector(
    domain: str,
    payload: ConnectorQueryRequest,
    request: Request,
    ctx=Depends(_require_permission("search:execute")),
    registry: ConnectorRegistry = Depends(_get_connector_registry),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    ip = _client_ip(request)
    subject = _build_trusted_subject(sess, user, db=db)
    effective_matrix = build_effective_role_matrix(user.role_id, perms)
    try:
        envelope = execute_connector_query(
            registry,
            domain=domain,
            query=payload.query,
            limit=payload.limit,
            correlation_id=payload.correlation_id,
            actor=user.identifier,
            ip=ip,
            subject=subject,
            policy_config=POLICY_CONFIG,
            role_matrix=effective_matrix,
            audit_writer=lambda ev, act, out, addr, det: _record_audit_fail_closed(
                db, ev, act, out, addr, det
            ),
            # Route-level _require_permission("search:execute") already emitted ACCESS_ALLOWED
            # for this logical request; domain PEP still evaluates policy, emits ACCESS_DENIED
            # on denial, and CONNECTOR_QUERY remains mandatory and fail-closed.
            audit_on_allow=False,
        )
    except PolicyDeniedError as exc:
        raise HTTPException(
            status_code=403,
            detail=f"Permissão insuficiente ({exc.reason_code}).",
        ) from exc
    except ConnectorValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except (AuditPersistenceError, PolicyAuditError):
        return JSONResponse(
            status_code=503,
            content={
                "error": "Falha ao registar auditoria obrigatória.",
                "code": "AUDIT_LOG_FAILED",
            },
        )
    return envelope.to_dict()


class OsintQueryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=120)
    limit: int = Field(default=5, ge=1, le=20)
    correlation_id: str | None = Field(default=None, min_length=1, max_length=128)


def _get_osint_registry() -> OsintProviderRegistry:
    return OSINT_REGISTRY


@app.get("/api/connectors/osint/status")
def osint_providers_status(
    request: Request,
    ctx=Depends(_require_permission("search:execute")),
    registry: OsintProviderRegistry = Depends(_get_osint_registry),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    subject = _build_trusted_subject(sess, user, db=db)
    effective_matrix = build_effective_role_matrix(user.role_id, perms)
    try:
        items = get_osint_providers_status(
            registry,
            subject=subject,
            actor=user.identifier,
            ip=_client_ip(request),
            audit_writer=lambda ev, act, out, addr, det: _audit_protected_fail_closed(
                db, ev, act, out, addr, det
            ),
            policy_config=POLICY_CONFIG,
            role_matrix=effective_matrix,
            audit_on_allow=False,
        )
    except PolicyDeniedError as exc:
        raise HTTPException(
            status_code=403,
            detail=f"Permissão insuficiente ({exc.reason_code}).",
        ) from exc
    except (AuditPersistenceError, PolicyAuditError):
        return JSONResponse(
            status_code=503,
            content={
                "error": "Falha ao registar auditoria obrigatória.",
                "code": "AUDIT_LOG_FAILED",
            },
        )
    return {"providers": items, "live_enabled": bool(registry.settings.live_enabled)}


@app.post("/api/connectors/osint/{provider_id}/query")
def query_osint_provider(
    provider_id: str,
    payload: OsintQueryRequest,
    request: Request,
    ctx=Depends(_require_permission("search:execute")),
    registry: OsintProviderRegistry = Depends(_get_osint_registry),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    ip = _client_ip(request)
    subject = _build_trusted_subject(sess, user, db=db)
    effective_matrix = build_effective_role_matrix(user.role_id, perms)
    try:
        result = execute_osint_provider_query(
            registry,
            provider_id=provider_id,
            query=payload.query,
            limit=payload.limit,
            correlation_id=payload.correlation_id,
            actor=user.identifier,
            ip=ip,
            subject=subject,
            policy_config=POLICY_CONFIG,
            role_matrix=effective_matrix,
            audit_writer=lambda ev, act, out, addr, det: _audit_protected_fail_closed(
                db, ev, act, out, addr, det
            ),
            audit_on_allow=False,
        )
    except PolicyDeniedError as exc:
        raise HTTPException(
            status_code=403,
            detail=f"Permissão insuficiente ({exc.reason_code}).",
        ) from exc
    except ConnectorValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except (AuditPersistenceError, PolicyAuditError):
        return JSONResponse(
            status_code=503,
            content={
                "error": "Falha ao registar auditoria obrigatória.",
                "code": "AUDIT_LOG_FAILED",
            },
        )
    return result


class DossierCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dossier_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=280)
    classification_rank: int = Field(default=CLEARANCE_PUBLICO, ge=1, le=4)
    validation_state: str = Field(default=ValidationState.UNVERIFIED.value, min_length=1, max_length=24)
    correlation_id: str = Field(min_length=1, max_length=128)
    is_synthetic: StrictBool | None = None


class DossierUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=280)
    classification_rank: int | None = Field(default=None, ge=1, le=4)
    validation_state: str | None = Field(default=None, min_length=1, max_length=24)
    archived_at_utc: str | None = Field(default=None, min_length=1, max_length=64)
    set_archived: bool = False


class TriagePromoteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    promoted_dossier_id: str = Field(min_length=1, max_length=128)
    decision_reason: str | None = Field(default=None, min_length=1, max_length=280)


class TriageDiscardRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision_reason: str | None = Field(default=None, min_length=1, max_length=280)


class TriageEnqueueRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item_id: str = Field(min_length=1, max_length=128)
    provider_id: str = Field(min_length=1, max_length=64)
    source_id: str = Field(min_length=1, max_length=128)
    correlation_id: str = Field(min_length=1, max_length=128)
    query_hash: str = Field(min_length=64, max_length=64)
    classification_rank: int = Field(default=CLEARANCE_PUBLICO, ge=1, le=4)
    payload_json: dict[str, Any]
    is_synthetic: StrictBool | None = None


class DossierArtifactCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_id: str = Field(min_length=1, max_length=128)
    source: str = Field(min_length=1, max_length=128)
    artifact_type: str = Field(min_length=1, max_length=64)
    bucket: str = Field(min_length=1, max_length=32)
    classification_rank: int = Field(default=CLEARANCE_PUBLICO, ge=1, le=4)
    validation_state: str = Field(default=ValidationState.UNVERIFIED.value, min_length=1, max_length=24)
    correlation_id: str = Field(min_length=1, max_length=128)
    summary: str = Field(min_length=1, max_length=500)
    source_triage_item_id: str | None = Field(default=None, min_length=1, max_length=128)
    provenance_date_utc: str | None = Field(default=None, min_length=1, max_length=64)


class DossierNodeCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(min_length=1, max_length=128)
    label: str = Field(min_length=1, max_length=200)
    node_type: str = Field(min_length=1, max_length=64)
    source: str = Field(min_length=1, max_length=128)
    classification_rank: int = Field(default=CLEARANCE_PUBLICO, ge=1, le=4)
    validation_state: str = Field(default=ValidationState.UNVERIFIED.value, min_length=1, max_length=24)
    correlation_id: str = Field(min_length=1, max_length=128)
    provenance_date_utc: str | None = Field(default=None, min_length=1, max_length=64)


class DossierNodeArtifactLinkRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_id: str = Field(min_length=1, max_length=128)


class DossierEdgeCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    edge_id: str = Field(min_length=1, max_length=128)
    source_node_id: str = Field(min_length=1, max_length=128)
    target_node_id: str = Field(min_length=1, max_length=128)
    relation_type: str = Field(min_length=1, max_length=64)
    explicit_basis: str = Field(min_length=4, max_length=280)
    evidence_artifact_id: str = Field(min_length=1, max_length=128)
    source: str = Field(min_length=1, max_length=128)
    classification_rank: int = Field(default=CLEARANCE_PUBLICO, ge=1, le=4)
    validation_state: str = Field(default=ValidationState.UNVERIFIED.value, min_length=1, max_length=24)


class DossierTemporalEventCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=1, max_length=128)
    artifact_id: str = Field(min_length=1, max_length=128)
    label: str = Field(min_length=1, max_length=240)
    source: str = Field(min_length=1, max_length=128)
    bucket: str = Field(min_length=1, max_length=32)
    classification_rank: int = Field(default=CLEARANCE_PUBLICO, ge=1, le=4)
    validation_state: str = Field(default=ValidationState.UNVERIFIED.value, min_length=1, max_length=24)
    correlation_id: str = Field(min_length=1, max_length=128)
    node_id: str | None = Field(default=None, min_length=1, max_length=128)
    occurred_at_utc: str | None = Field(default=None, min_length=1, max_length=64)


class DossierCompartmentAssignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    compartment_code: str = Field(min_length=2, max_length=64)


def _get_dossiers_triage_repo(db: Session, *, domain: str) -> SqlAlchemyDossierTriageRepository:
    if not DOSSIERS_STORAGE_ENABLED:
        raise DossiersStorageDisabledError(domain=domain)
    return SqlAlchemyDossierTriageRepository(db)


def _resolve_requested_synthetic_flag(
    db: Session,
    request: Request,
    user: User,
    *,
    is_synthetic_provided: bool,
    requested_is_synthetic: bool | None,
    resource_id: str,
    required_rank: int,
    effective_rank: int | None,
    correlation_id: str | None = None,
) -> bool:
    if not is_synthetic_provided:
        return False
    if not ALLOW_SYNTHETIC_HTTP_WRITES or settings.app_env.strip().lower() == "production":
        _audit_access_denied(
            db,
            request,
            user,
            resource_id=resource_id,
            permission="metadata:write",
            reason_code="CLIENT_AUTHORITY_OVERRIDE_FORBIDDEN",
            effective_rank=effective_rank,
            required_rank=required_rank,
            correlation_id=correlation_id,
        )
        raise HTTPException(
            status_code=422,
            detail="Autoridade de marcação is_synthetic pertence ao servidor (CLIENT_AUTHORITY_OVERRIDE_FORBIDDEN).",
        )
    if not isinstance(requested_is_synthetic, bool):
        raise HTTPException(
            status_code=422,
            detail="is_synthetic deve ser booleano estrito (CLIENT_AUTHORITY_OVERRIDE_FORBIDDEN).",
        )
    return requested_is_synthetic


def _resolve_subject_active_compartments(subject: Any) -> frozenset[str]:
    active, _expired, _revoked = resolve_active_compartments(
        subject.compartments,
        datetime.now(timezone.utc),
        subject_user_id=subject.user_id,
        authorized_break_glass_grantors=POLICY_CONFIG.authorized_break_glass_grantors,
    )
    return active


def _audit_access_denied(
    db: Session,
    request: Request,
    user: User,
    *,
    resource_id: str,
    permission: str,
    reason_code: str,
    effective_rank: int | None,
    required_rank: int | None,
    correlation_id: str | None = None,
) -> None:
    detail = json.dumps(
        {
            "resource_id": resource_id,
            "permission": permission,
            "reason_code": reason_code,
            "subject_role": user.role_id,
            "effective_clearance_rank": effective_rank,
            "required_clearance_rank": required_rank,
            "correlation_id": correlation_id,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    _audit_protected_fail_closed(
        db,
        "ACCESS_DENIED",
        user.identifier,
        "DENIED",
        _client_ip(request),
        detail,
    )


def _authorize_resource_for_subject(
    db: Session,
    request: Request,
    sess: UserSession,
    user: User,
    perms: list[str],
    *,
    resource_id: str,
    required_permission: str,
    required_rank: int,
    required_compartments: tuple[str, ...] = (),
    correlation_id: str | None = None,
    subject: Any | None = None,
):
    resolved_subject = subject if subject is not None else _build_trusted_subject(sess, user, db=db)
    effective_matrix = build_effective_role_matrix(user.role_id, perms)
    resource = ResourceAttributes(
        resource_id=resource_id,
        required_permission=required_permission,
        clearance_rank=required_rank,
        required_compartments=required_compartments,
        require_all_compartments=True,
    )
    decision = evaluate_access(
        resolved_subject,
        resource,
        now_utc=datetime.now(timezone.utc),
        role_matrix=effective_matrix,
        authorized_break_glass_grantors=POLICY_CONFIG.authorized_break_glass_grantors,
    )
    if not decision.allowed:
        _audit_access_denied(
            db,
            request,
            user,
            resource_id=resource_id,
            permission=required_permission,
            reason_code=decision.reason_code,
            effective_rank=decision.effective_clearance_rank,
            required_rank=decision.required_clearance_rank,
            correlation_id=correlation_id,
        )
        raise HTTPException(
            status_code=403,
            detail=f"Acesso negado ({decision.reason_code}).",
        )
    return resolved_subject, int(decision.effective_clearance_rank or resolved_subject.clearance_rank)


def _authorize_dossier_access(
    db: Session,
    request: Request,
    sess: UserSession,
    user: User,
    perms: list[str],
    *,
    detail: Any,
    resource_id: str,
    required_permission: str,
    subject: Any | None = None,
):
    resolved_subject = subject if subject is not None else _build_trusted_subject(sess, user, db=db)
    if str(detail.dossier.created_by_user_id) != str(user.id):
        _audit_access_denied(
            db,
            request,
            user,
            resource_id=resource_id,
            permission=required_permission,
            reason_code="DENY_OWNER_ISOLATION",
            effective_rank=int(resolved_subject.clearance_rank) if resolved_subject.claims_valid else None,
            required_rank=int(detail.dossier.classification_rank),
            correlation_id=detail.dossier.correlation_id,
        )
        raise HTTPException(
            status_code=403,
            detail="Acesso negado (DENY_OWNER_ISOLATION).",
        )
    required_compartments = tuple(c.compartment_code for c in detail.required_compartments)
    return _authorize_resource_for_subject(
        db,
        request,
        sess,
        user,
        perms,
        resource_id=resource_id,
        required_permission=required_permission,
        required_rank=int(detail.dossier.classification_rank),
        required_compartments=required_compartments,
        correlation_id=detail.dossier.correlation_id,
        subject=resolved_subject,
    )


def _check_triage_payload_owner_scope(
    db: Session,
    request: Request,
    user: User,
    *,
    payload_json: dict[str, Any] | None,
    resource_id: str,
    required_permission: str,
    required_rank: int,
    effective_rank: int,
    correlation_id: str | None = None,
) -> None:
    if not isinstance(payload_json, dict):
        return
    owner_tag = payload_json.get("owner_user_id")
    if owner_tag is not None and str(owner_tag).strip() != str(user.id):
        _audit_access_denied(
            db,
            request,
            user,
            resource_id=resource_id,
            permission=required_permission,
            reason_code="DENY_OWNER_ISOLATION",
            effective_rank=effective_rank,
            required_rank=required_rank,
            correlation_id=correlation_id,
        )
        raise HTTPException(
            status_code=403,
            detail="Acesso negado (DENY_OWNER_ISOLATION).",
        )


def _serialize_dossier_detail_for_clearance(detail: Any, *, max_rank: int) -> dict[str, Any]:
    """Project DossierDetailDTO enforcing server-derived clearance ceiling."""
    withheld = 0
    visible_artifacts = []
    buckets: dict[str, list[dict[str, Any]]] = {b.value: [] for b in EvidenceBucket}
    for art in detail.artifacts:
        if art.classification_rank > max_rank:
            withheld += 1
            continue
        item = art.to_dict()
        item["type"] = item.get("artifact_type", "")
        item["provenance_date"] = item.get("provenance_date_utc")
        visible_artifacts.append(item)
        buckets.setdefault(art.bucket.value, []).append(item)

    visible_nodes = []
    for node in detail.nodes:
        if node.classification_rank > max_rank:
            withheld += 1
            continue
        nd = node.to_dict()
        nd["provenance_date"] = nd.get("provenance_date_utc")
        visible_nodes.append(nd)

    visible_edges = []
    for edge in detail.edges:
        if edge.classification_rank > max_rank:
            withheld += 1
            continue
        visible_edges.append(edge.to_dict())

    visible_events = []
    for ev in detail.temporal_events:
        if ev.classification_rank > max_rank:
            withheld += 1
            continue
        visible_events.append(ev.to_dict())

    locked_reason = (
        "CLEARANCE_PROVIDER_UNCONFIGURED"
        if isinstance(CLEARANCE_PROVIDER, UnconfiguredClearanceProvider)
        else None
    )
    ceiling_label = clearance_label(max_rank)
    dossier_dict = detail.dossier.to_dict()
    return {
        **dossier_dict,
        "clearance_ceiling": ceiling_label,
        "clearance_locked_reason": locked_reason,
        "withheld_classified_items": withheld,
        "buckets": buckets,
        "artifacts": visible_artifacts,
        "graph": {
            "nodes": visible_nodes,
            "edges": visible_edges,
        },
        "timeline": visible_events,
        "required_compartments": [c.to_dict() for c in detail.required_compartments],
    }


@app.get("/api/triage")
def list_triage_items(
    request: Request,
    limit: int = Query(default=DOSSIER_TRIAGE_PAGE_DEFAULT, ge=1, le=DOSSIER_TRIAGE_PAGE_MAX),
    offset: int = Query(default=0, ge=0),
    status: str | None = Query(default=None),
    is_synthetic: bool | None = Query(default=None),
    correlation_id: str | None = Query(default=None, min_length=1, max_length=128),
    min_rank: int | None = Query(default=None, ge=1, le=4),
    max_rank: int | None = Query(default=None, ge=1, le=4),
    ctx=Depends(_require_permission("search:execute")),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    if not DOSSIERS_STORAGE_ENABLED:
        try:
            return get_triage_queue_status(
                triage_repo=None,
                actor=user.identifier,
                ip=_client_ip(request),
                audit_writer=lambda ev, act, out, addr, det: _audit_protected_fail_closed(
                    db, ev, act, out, addr, det
                ),
            )
        except TriageStorageNotConfiguredError as exc:
            return JSONResponse(status_code=503, content=exc.to_response_payload())
        except (AuditPersistenceError, PolicyAuditError):
            return JSONResponse(
                status_code=503,
                content={
                    "error": "Falha ao registar auditoria obrigatória.",
                    "code": "AUDIT_LOG_FAILED",
                },
            )
    subject, ceiling_rank = _authorize_resource_for_subject(
        db,
        request,
        sess,
        user,
        perms,
        resource_id="api:triage:list",
        required_permission="search:execute",
        required_rank=min_rank if min_rank is not None else CLEARANCE_PUBLICO,
        correlation_id=correlation_id,
    )
    effective_max_rank = min(max_rank, ceiling_rank) if max_rank is not None else ceiling_rank
    active_compartments = _resolve_subject_active_compartments(subject)
    try:
        status_enum: TriageStatus | None = (
            validate_triage_status(status) if status is not None else None
        )
        repo = _get_dossiers_triage_repo(db, domain="triage")
        page = repo.list_triage_items(
            limit=limit,
            offset=offset,
            status=status_enum,
            is_synthetic=is_synthetic,
            correlation_id=correlation_id,
            min_rank=min_rank,
            max_rank=effective_max_rank,
            owner_user_id=str(user.id),
            allowed_compartments=active_compartments,
        )
        return {
            "contractVersion": settings.api_contract_version,
            "requestId": str(uuid.uuid4()),
            "storage_mode": "postgresql",
            "repository_available": True,
            "is_synthetic": False,
            "clearanceCeiling": clearance_label(ceiling_rank),
            "items": [item.to_dict() for item in page.items],
            "total": page.total,
            "limit": page.limit,
            "offset": page.offset,
            "actionsEnabled": True,
            "actionsDisabledReason": "",
        }
    except DossiersStorageDisabledError as exc:
        return JSONResponse(
            status_code=503,
            content=exc.to_response_payload(contract_version=settings.api_contract_version),
        )
    except DossierTriageAuditError as exc:
        return JSONResponse(
            status_code=503,
            content={"error": str(exc), "code": exc.code},
        )


@app.post("/api/triage")
def enqueue_triage_item(
    payload: TriageEnqueueRequest,
    request: Request,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    if not DOSSIERS_STORAGE_ENABLED:
        err = DossiersStorageDisabledError(domain="triage")
        return JSONResponse(
            status_code=503,
            content=err.to_response_payload(contract_version=settings.api_contract_version),
        )
    _subject, ceiling_rank = _authorize_resource_for_subject(
        db,
        request,
        sess,
        user,
        perms,
        resource_id=f"api:triage:{payload.item_id}",
        required_permission="metadata:write",
        required_rank=payload.classification_rank,
        correlation_id=payload.correlation_id,
    )
    _check_triage_payload_owner_scope(
        db,
        request,
        user,
        payload_json=payload.payload_json,
        resource_id=f"api:triage:{payload.item_id}",
        required_permission="metadata:write",
        required_rank=payload.classification_rank,
        effective_rank=ceiling_rank,
        correlation_id=payload.correlation_id,
    )
    is_synthetic_flag = _resolve_requested_synthetic_flag(
        db,
        request,
        user,
        is_synthetic_provided="is_synthetic" in payload.model_fields_set,
        requested_is_synthetic=payload.is_synthetic,
        resource_id=f"api:triage:{payload.item_id}",
        required_rank=payload.classification_rank,
        effective_rank=ceiling_rank,
        correlation_id=payload.correlation_id,
    )
    repo = _get_dossiers_triage_repo(db, domain="triage")
    item = repo.enqueue_triage_item(
        TriageItemCreateInput(
            item_id=payload.item_id,
            provider_id=payload.provider_id,
            source_id=payload.source_id,
            correlation_id=payload.correlation_id,
            query_hash=payload.query_hash,
            classification_rank=payload.classification_rank,
            payload_json=payload.payload_json,
            is_synthetic=is_synthetic_flag,
        ),
        actor=user.identifier,
        ip_address=_client_ip(request),
    )
    return _envelope(item.to_dict())


@app.post("/api/triage/{item_id}/promote")
def promote_triage_item(
    item_id: str,
    request: Request,
    payload: TriagePromoteRequest | None = None,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    if not DOSSIERS_STORAGE_ENABLED:
        try:
            execute_triage_mutation_blocked(
                action="promote",
                item_id=item_id,
                triage_repo=None,
                actor=user.identifier,
                ip=_client_ip(request),
                audit_writer=lambda ev, act, out, addr, det: _audit_protected_fail_closed(
                    db, ev, act, out, addr, det
                ),
            )
        except ConnectorValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except TriageStorageNotConfiguredError as exc:
            return JSONResponse(status_code=503, content=exc.to_response_payload())
        except (AuditPersistenceError, PolicyAuditError):
            return JSONResponse(
                status_code=503,
                content={
                    "error": "Falha ao registar auditoria obrigatória.",
                    "code": "AUDIT_LOG_FAILED",
                },
            )
    if payload is None:
        raise HTTPException(status_code=400, detail="promoted_dossier_id é obrigatório.")
    repo = _get_dossiers_triage_repo(db, domain="triage")
    triage_item = repo.get_triage_item(item_id)
    if triage_item is None:
        raise HTTPException(status_code=404, detail="Item de triagem não encontrado.")
    subject, ceiling_rank = _authorize_resource_for_subject(
        db,
        request,
        sess,
        user,
        perms,
        resource_id=f"api:triage:{item_id}:promote",
        required_permission="metadata:write",
        required_rank=int(triage_item.classification_rank),
        correlation_id=triage_item.correlation_id,
    )
    _check_triage_payload_owner_scope(
        db,
        request,
        user,
        payload_json=triage_item.payload_json,
        resource_id=f"api:triage:{item_id}:promote",
        required_permission="metadata:write",
        required_rank=int(triage_item.classification_rank),
        effective_rank=ceiling_rank,
        correlation_id=triage_item.correlation_id,
    )
    if triage_item.decision_by_user_id is not None and str(triage_item.decision_by_user_id) != str(user.id):
        _audit_access_denied(
            db,
            request,
            user,
            resource_id=f"api:triage:{item_id}:promote",
            permission="metadata:write",
            reason_code="DENY_OWNER_ISOLATION",
            effective_rank=ceiling_rank,
            required_rank=int(triage_item.classification_rank),
            correlation_id=triage_item.correlation_id,
        )
        raise HTTPException(
            status_code=403,
            detail="Acesso negado (DENY_OWNER_ISOLATION).",
        )
    target_detail = repo.get_dossier_detail(payload.promoted_dossier_id)
    if target_detail is None:
        raise HTTPException(status_code=404, detail="Dossier destino não encontrado.")
    _authorize_dossier_access(
        db,
        request,
        sess,
        user,
        perms,
        detail=target_detail,
        resource_id=f"api:dossiers:{payload.promoted_dossier_id}:promote",
        required_permission="metadata:write",
        subject=subject,
    )
    if int(triage_item.classification_rank) > int(target_detail.dossier.classification_rank):
        _audit_access_denied(
            db,
            request,
            user,
            resource_id=f"api:triage:{item_id}:promote",
            permission="metadata:write",
            reason_code="DENY_CLASSIFICATION_MISMATCH",
            effective_rank=int(target_detail.dossier.classification_rank),
            required_rank=int(triage_item.classification_rank),
            correlation_id=triage_item.correlation_id,
        )
        raise HTTPException(
            status_code=403,
            detail="Acesso negado (DENY_CLASSIFICATION_MISMATCH).",
        )
    item = repo.promote_triage_item(
        TriagePromoteInput(
            item_id=item_id,
            promoted_dossier_id=payload.promoted_dossier_id,
            decision_by_user_id=str(user.id),
            decision_reason=payload.decision_reason,
        ),
        actor=user.identifier,
        ip_address=_client_ip(request),
    )
    return _envelope(item.to_dict())


@app.post("/api/triage/{item_id}/discard")
def discard_triage_item(
    item_id: str,
    request: Request,
    payload: TriageDiscardRequest | None = None,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    if not DOSSIERS_STORAGE_ENABLED:
        try:
            execute_triage_mutation_blocked(
                action="discard",
                item_id=item_id,
                triage_repo=None,
                actor=user.identifier,
                ip=_client_ip(request),
                audit_writer=lambda ev, act, out, addr, det: _audit_protected_fail_closed(
                    db, ev, act, out, addr, det
                ),
            )
        except ConnectorValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except TriageStorageNotConfiguredError as exc:
            return JSONResponse(status_code=503, content=exc.to_response_payload())
        except (AuditPersistenceError, PolicyAuditError):
            return JSONResponse(
                status_code=503,
                content={
                    "error": "Falha ao registar auditoria obrigatória.",
                    "code": "AUDIT_LOG_FAILED",
                },
            )
    repo = _get_dossiers_triage_repo(db, domain="triage")
    triage_item = repo.get_triage_item(item_id)
    if triage_item is None:
        raise HTTPException(status_code=404, detail="Item de triagem não encontrado.")
    _subject, ceiling_rank = _authorize_resource_for_subject(
        db,
        request,
        sess,
        user,
        perms,
        resource_id=f"api:triage:{item_id}:discard",
        required_permission="metadata:write",
        required_rank=int(triage_item.classification_rank),
        correlation_id=triage_item.correlation_id,
    )
    _check_triage_payload_owner_scope(
        db,
        request,
        user,
        payload_json=triage_item.payload_json,
        resource_id=f"api:triage:{item_id}:discard",
        required_permission="metadata:write",
        required_rank=int(triage_item.classification_rank),
        effective_rank=ceiling_rank,
        correlation_id=triage_item.correlation_id,
    )
    if triage_item.decision_by_user_id is not None and str(triage_item.decision_by_user_id) != str(user.id):
        _audit_access_denied(
            db,
            request,
            user,
            resource_id=f"api:triage:{item_id}:discard",
            permission="metadata:write",
            reason_code="DENY_OWNER_ISOLATION",
            effective_rank=ceiling_rank,
            required_rank=int(triage_item.classification_rank),
            correlation_id=triage_item.correlation_id,
        )
        raise HTTPException(
            status_code=403,
            detail="Acesso negado (DENY_OWNER_ISOLATION).",
        )
    item = repo.discard_triage_item(
        TriageDiscardInput(
            item_id=item_id,
            decision_by_user_id=str(user.id),
            decision_reason=payload.decision_reason if payload is not None else None,
        ),
        actor=user.identifier,
        ip_address=_client_ip(request),
    )
    return _envelope(item.to_dict())


@app.get("/api/dossiers")
def list_dossiers(
    request: Request,
    limit: int = Query(default=DOSSIER_TRIAGE_PAGE_DEFAULT, ge=1, le=DOSSIER_TRIAGE_PAGE_MAX),
    offset: int = Query(default=0, ge=0),
    is_synthetic: bool | None = Query(default=None),
    include_archived: bool = Query(default=False),
    min_rank: int | None = Query(default=None, ge=1, le=4),
    max_rank: int | None = Query(default=None, ge=1, le=4),
    ctx=Depends(_require_permission("search:execute")),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    if not DOSSIERS_STORAGE_ENABLED:
        err = DossiersStorageDisabledError(domain="dossier")
        return JSONResponse(
            status_code=503,
            content=err.to_response_payload(contract_version=settings.api_contract_version),
        )
    subject, ceiling_rank = _authorize_resource_for_subject(
        db,
        request,
        sess,
        user,
        perms,
        resource_id="api:dossiers:list",
        required_permission="search:execute",
        required_rank=min_rank if min_rank is not None else CLEARANCE_PUBLICO,
    )
    effective_max_rank = min(max_rank, ceiling_rank) if max_rank is not None else ceiling_rank
    active_compartments = _resolve_subject_active_compartments(subject)
    repo = _get_dossiers_triage_repo(db, domain="dossier")
    page = repo.list_dossiers(
        limit=limit,
        offset=offset,
        is_synthetic=is_synthetic,
        include_archived=include_archived,
        min_rank=min_rank,
        max_rank=effective_max_rank,
        created_by_user_id=str(user.id),
        allowed_compartments=active_compartments,
    )
    locked_reason = (
        "CLEARANCE_PROVIDER_UNCONFIGURED"
        if isinstance(CLEARANCE_PROVIDER, UnconfiguredClearanceProvider)
        else None
    )
    return {
        "contractVersion": settings.api_contract_version,
        "requestId": str(uuid.uuid4()),
        "storageMode": "postgresql",
        "repositoryAvailable": True,
        "is_synthetic": False,
        "clearanceCeiling": clearance_label(ceiling_rank),
        "clearanceLockedReason": locked_reason,
        "actionsEnabled": True,
        "actionsDisabledReason": "",
        "items": [item.to_dict() for item in page.items],
        "total": page.total,
        "limit": page.limit,
        "offset": page.offset,
        "checkedAt": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/api/dossiers")
def create_dossier(
    payload: DossierCreateRequest,
    request: Request,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    if not DOSSIERS_STORAGE_ENABLED:
        err = DossiersStorageDisabledError(domain="dossier")
        return JSONResponse(
            status_code=503,
            content=err.to_response_payload(contract_version=settings.api_contract_version),
        )
    _subject, ceiling_rank = _authorize_resource_for_subject(
        db,
        request,
        sess,
        user,
        perms,
        resource_id=f"api:dossiers:{payload.dossier_id}",
        required_permission="metadata:write",
        required_rank=payload.classification_rank,
        correlation_id=payload.correlation_id,
    )
    is_synthetic_flag = _resolve_requested_synthetic_flag(
        db,
        request,
        user,
        is_synthetic_provided="is_synthetic" in payload.model_fields_set,
        requested_is_synthetic=payload.is_synthetic,
        resource_id=f"api:dossiers:{payload.dossier_id}",
        required_rank=payload.classification_rank,
        effective_rank=ceiling_rank,
        correlation_id=payload.correlation_id,
    )
    try:
        state = ValidationState(payload.validation_state.strip().upper())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="validation_state inválido.") from exc
    repo = _get_dossiers_triage_repo(db, domain="dossier")
    dto = repo.create_dossier(
        DossierCreateInput(
            dossier_id=payload.dossier_id,
            title=payload.title,
            classification_rank=payload.classification_rank,
            validation_state=state,
            correlation_id=payload.correlation_id,
            created_by_user_id=str(user.id),
            is_synthetic=is_synthetic_flag,
        ),
        actor=user.identifier,
        ip_address=_client_ip(request),
    )
    return _envelope(dto.to_dict())


@app.get("/api/dossiers/{dossier_id}")
def get_dossier_detail(
    dossier_id: str,
    request: Request,
    ctx=Depends(_require_permission("search:execute")),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    if not DOSSIERS_STORAGE_ENABLED:
        err = DossiersStorageDisabledError(domain="dossier")
        return JSONResponse(
            status_code=503,
            content=err.to_response_payload(contract_version=settings.api_contract_version),
        )
    repo = _get_dossiers_triage_repo(db, domain="dossier")
    detail = repo.get_dossier_detail(dossier_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Dossier não encontrado.")
    _subject, ceiling_rank = _authorize_dossier_access(
        db,
        request,
        sess,
        user,
        perms,
        detail=detail,
        resource_id=f"api:dossiers:{dossier_id}",
        required_permission="search:execute",
    )
    return _envelope(_serialize_dossier_detail_for_clearance(detail, max_rank=ceiling_rank))


@app.get("/api/dossiers/{dossier_id}/briefing.pdf")
def export_dossier_briefing_pdf_route(
    dossier_id: str,
    request: Request,
    ctx=Depends(_require_permission("search:execute")),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    if not DOSSIERS_STORAGE_ENABLED:
        err = DossiersStorageDisabledError(domain="dossier")
        return JSONResponse(
            status_code=503,
            content=err.to_response_payload(contract_version=settings.api_contract_version),
        )
    repo = _get_dossiers_triage_repo(db, domain="dossier")
    detail = repo.get_dossier_detail(dossier_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Dossier não encontrado.")
    subject, _ceiling_rank = _authorize_dossier_access(
        db,
        request,
        sess,
        user,
        perms,
        detail=detail,
        resource_id=f"api:dossiers:{dossier_id}:briefing_pdf",
        required_permission="search:execute",
    )
    record = DossierRecord(
        dossier_id=detail.dossier.dossier_id,
        title=detail.dossier.title,
        classification_level=int(detail.dossier.classification_rank),
        validation_state=detail.dossier.validation_state,
        correlation_id=detail.dossier.correlation_id,
        is_synthetic=bool(detail.dossier.is_synthetic),
        artifacts=tuple(
            DossierArtifact(
                artifact_id=a.artifact_id,
                source=a.source,
                artifact_type=a.artifact_type,
                bucket=a.bucket,
                classification_level=int(a.classification_rank),
                provenance_date=(
                    a.provenance_date_utc.astimezone(timezone.utc).isoformat()
                    if a.provenance_date_utc is not None
                    else None
                ),
                validation_state=a.validation_state,
                correlation_id=a.correlation_id,
                is_synthetic=bool(a.is_synthetic),
                summary=a.summary,
            )
            for a in detail.artifacts
        ),
        graph_nodes=tuple(
            GraphNode(
                node_id=n.node_id,
                label=n.label,
                node_type=n.node_type,
                source=n.source,
                classification_level=int(n.classification_rank),
                provenance_date=(
                    n.provenance_date_utc.astimezone(timezone.utc).isoformat()
                    if n.provenance_date_utc is not None
                    else None
                ),
                validation_state=n.validation_state,
                correlation_id=n.correlation_id,
                is_synthetic=bool(n.is_synthetic),
                artifact_ids=tuple(n.artifact_ids),
            )
            for n in detail.nodes
        ),
        graph_edges=tuple(
            GraphEdge(
                edge_id=e.edge_id,
                source_node_id=e.source_node_id,
                target_node_id=e.target_node_id,
                relation_type=e.relation_type,
                explicit_basis=e.explicit_basis,
                evidence_artifact_id=e.evidence_artifact_id,
                source=e.source,
                classification_level=int(e.classification_rank),
                validation_state=e.validation_state,
                is_synthetic=bool(e.is_synthetic),
            )
            for e in detail.edges
        ),
        timeline_events=tuple(
            TimelineEvent(
                event_id=ev.event_id,
                node_id=ev.node_id,
                artifact_id=ev.artifact_id,
                occurred_at_utc=(
                    ev.occurred_at_utc.astimezone(timezone.utc).isoformat()
                    if ev.occurred_at_utc is not None
                    else None
                ),
                label=ev.label,
                source=ev.source,
                bucket=ev.bucket,
                classification_level=int(ev.classification_rank),
                validation_state=ev.validation_state,
                correlation_id=ev.correlation_id,
                is_synthetic=bool(ev.is_synthetic),
            )
            for ev in detail.temporal_events
        ),
    )
    query_params = dict(request.query_params.items())
    effective_matrix = build_effective_role_matrix(user.role_id, perms)
    try:
        artifact = export_dossier_briefing_pdf(
            record,
            subject=subject,
            actor=user.identifier,
            ip=_client_ip(request),
            audit_writer=lambda ev, act, out, addr, det: _audit_protected_fail_closed(
                db, ev, act, out, addr, det
            ),
            clearance_provider=CLEARANCE_PROVIDER,
            role_matrix=effective_matrix,
            client_payload=query_params or None,
        )
    except DisclosureError as exc:
        return JSONResponse(status_code=exc.http_status, content=exc.to_response_payload())

    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "-", dossier_id).strip("-") or "dossier"
    return Response(
        content=artifact.pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="sinse-briefing-{safe_name}.pdf"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-SINSE-Artifact-ID": artifact.artifact_id,
            "X-SINSE-Artifact-SHA256": artifact.pdf_sha256,
            "X-SINSE-Content-SHA256": artifact.content_sha256,
            "X-SINSE-Classification": artifact.classification_level,
            "X-SINSE-Synthetic": "true" if artifact.is_synthetic else "false",
            "X-SINSE-Redacted-Count": str(len(artifact.redacted_fields)),
            "X-SINSE-Withheld-Count": str(artifact.withheld_classified_items),
        },
    )


@app.patch("/api/dossiers/{dossier_id}")
def update_dossier(
    dossier_id: str,
    payload: DossierUpdateRequest,
    request: Request,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    if not DOSSIERS_STORAGE_ENABLED:
        err = DossiersStorageDisabledError(domain="dossier")
        return JSONResponse(
            status_code=503,
            content=err.to_response_payload(contract_version=settings.api_contract_version),
        )
    repo = _get_dossiers_triage_repo(db, domain="dossier")
    detail = repo.get_dossier_detail(dossier_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Dossier não encontrado.")
    _subject, ceiling_rank = _authorize_dossier_access(
        db,
        request,
        sess,
        user,
        perms,
        detail=detail,
        resource_id=f"api:dossiers:{dossier_id}",
        required_permission="metadata:write",
    )
    state: ValidationState | None = None
    if payload.validation_state is not None:
        try:
            state = ValidationState(payload.validation_state.strip().upper())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="validation_state inválido.") from exc
    updated = repo.update_dossier(
        dossier_id,
        DossierUpdateInput(
            title=payload.title,
            classification_rank=payload.classification_rank,
            validation_state=state,
            archived_at_utc=payload.archived_at_utc,
            set_archived=payload.set_archived,
        ),
        actor=user.identifier,
        ip_address=_client_ip(request),
        subject_clearance_rank=ceiling_rank,
        classification_field_provided="classification_rank" in payload.model_fields_set,
        archived_at_provided="archived_at_utc" in payload.model_fields_set,
        title_field_provided="title" in payload.model_fields_set,
    )
    if updated is None:
        raise HTTPException(status_code=404, detail="Dossier não encontrado.")
    return _envelope(updated.to_dict())


@app.post("/api/dossiers/{dossier_id}/artifacts")
def attach_dossier_artifact(
    dossier_id: str,
    payload: DossierArtifactCreateRequest,
    request: Request,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    if not DOSSIERS_STORAGE_ENABLED:
        err = DossiersStorageDisabledError(domain="dossier")
        return JSONResponse(
            status_code=503,
            content=err.to_response_payload(contract_version=settings.api_contract_version),
        )
    repo = _get_dossiers_triage_repo(db, domain="dossier")
    detail = repo.get_dossier_detail(dossier_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Dossier não encontrado.")
    subject, _ceiling_rank = _authorize_dossier_access(
        db,
        request,
        sess,
        user,
        perms,
        detail=detail,
        resource_id=f"api:dossiers:{dossier_id}:artifacts",
        required_permission="metadata:write",
    )
    _authorize_resource_for_subject(
        db,
        request,
        sess,
        user,
        perms,
        resource_id=f"api:dossiers:{dossier_id}:artifacts:{payload.artifact_id}",
        required_permission="metadata:write",
        required_rank=payload.classification_rank,
        required_compartments=tuple(c.compartment_code for c in detail.required_compartments),
        correlation_id=payload.correlation_id,
        subject=subject,
    )
    dto = repo.attach_artifact(
        DossierArtifactCreateInput(
            artifact_id=payload.artifact_id,
            dossier_id=dossier_id,
            source=payload.source,
            artifact_type=payload.artifact_type,
            bucket=validate_evidence_bucket(payload.bucket),
            classification_rank=payload.classification_rank,
            validation_state=validate_validation_state(payload.validation_state),
            correlation_id=payload.correlation_id,
            summary=payload.summary,
            is_synthetic=bool(detail.dossier.is_synthetic),
            source_triage_item_id=payload.source_triage_item_id,
            provenance_date_utc=payload.provenance_date_utc,
        ),
        actor=user.identifier,
        ip_address=_client_ip(request),
    )
    return _envelope(dto.to_dict())


@app.post("/api/dossiers/{dossier_id}/nodes")
def create_dossier_node(
    dossier_id: str,
    payload: DossierNodeCreateRequest,
    request: Request,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    if not DOSSIERS_STORAGE_ENABLED:
        err = DossiersStorageDisabledError(domain="dossier")
        return JSONResponse(
            status_code=503,
            content=err.to_response_payload(contract_version=settings.api_contract_version),
        )
    repo = _get_dossiers_triage_repo(db, domain="dossier")
    detail = repo.get_dossier_detail(dossier_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Dossier não encontrado.")
    subject, _ceiling_rank = _authorize_dossier_access(
        db,
        request,
        sess,
        user,
        perms,
        detail=detail,
        resource_id=f"api:dossiers:{dossier_id}:nodes",
        required_permission="metadata:write",
    )
    _authorize_resource_for_subject(
        db,
        request,
        sess,
        user,
        perms,
        resource_id=f"api:dossiers:{dossier_id}:nodes:{payload.node_id}",
        required_permission="metadata:write",
        required_rank=payload.classification_rank,
        required_compartments=tuple(c.compartment_code for c in detail.required_compartments),
        correlation_id=payload.correlation_id,
        subject=subject,
    )
    dto = repo.create_node(
        DossierNodeCreateInput(
            node_id=payload.node_id,
            dossier_id=dossier_id,
            label=payload.label,
            node_type=payload.node_type,
            source=payload.source,
            classification_rank=payload.classification_rank,
            validation_state=validate_validation_state(payload.validation_state),
            correlation_id=payload.correlation_id,
            is_synthetic=bool(detail.dossier.is_synthetic),
            provenance_date_utc=payload.provenance_date_utc,
        ),
        actor=user.identifier,
        ip_address=_client_ip(request),
    )
    return _envelope(dto.to_dict())


@app.post("/api/dossiers/{dossier_id}/nodes/{node_id}/artifacts")
def link_dossier_node_artifact(
    dossier_id: str,
    node_id: str,
    payload: DossierNodeArtifactLinkRequest,
    request: Request,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    if not DOSSIERS_STORAGE_ENABLED:
        err = DossiersStorageDisabledError(domain="dossier")
        return JSONResponse(
            status_code=503,
            content=err.to_response_payload(contract_version=settings.api_contract_version),
        )
    repo = _get_dossiers_triage_repo(db, domain="dossier")
    detail = repo.get_dossier_detail(dossier_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Dossier não encontrado.")
    _authorize_dossier_access(
        db,
        request,
        sess,
        user,
        perms,
        detail=detail,
        resource_id=f"api:dossiers:{dossier_id}:nodes:{node_id}:artifacts",
        required_permission="metadata:write",
    )
    repo.link_node_artifact(
        node_id=node_id,
        artifact_id=payload.artifact_id,
        dossier_id=dossier_id,
        is_synthetic=bool(detail.dossier.is_synthetic),
        actor=user.identifier,
        ip_address=_client_ip(request),
    )
    return _envelope(
        {
            "dossier_id": dossier_id,
            "node_id": node_id,
            "artifact_id": payload.artifact_id,
            "linked": True,
        }
    )


@app.post("/api/dossiers/{dossier_id}/edges")
def create_dossier_edge(
    dossier_id: str,
    payload: DossierEdgeCreateRequest,
    request: Request,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    if not DOSSIERS_STORAGE_ENABLED:
        err = DossiersStorageDisabledError(domain="dossier")
        return JSONResponse(
            status_code=503,
            content=err.to_response_payload(contract_version=settings.api_contract_version),
        )
    repo = _get_dossiers_triage_repo(db, domain="dossier")
    detail = repo.get_dossier_detail(dossier_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Dossier não encontrado.")
    subject, _ceiling_rank = _authorize_dossier_access(
        db,
        request,
        sess,
        user,
        perms,
        detail=detail,
        resource_id=f"api:dossiers:{dossier_id}:edges",
        required_permission="metadata:write",
    )
    _authorize_resource_for_subject(
        db,
        request,
        sess,
        user,
        perms,
        resource_id=f"api:dossiers:{dossier_id}:edges:{payload.edge_id}",
        required_permission="metadata:write",
        required_rank=payload.classification_rank,
        required_compartments=tuple(c.compartment_code for c in detail.required_compartments),
        correlation_id=detail.dossier.correlation_id,
        subject=subject,
    )
    dto = repo.create_edge(
        DossierEdgeCreateInput(
            edge_id=payload.edge_id,
            dossier_id=dossier_id,
            source_node_id=payload.source_node_id,
            target_node_id=payload.target_node_id,
            relation_type=payload.relation_type,
            explicit_basis=payload.explicit_basis,
            evidence_artifact_id=payload.evidence_artifact_id,
            source=payload.source,
            classification_rank=payload.classification_rank,
            validation_state=validate_validation_state(payload.validation_state),
            is_synthetic=bool(detail.dossier.is_synthetic),
        ),
        actor=user.identifier,
        ip_address=_client_ip(request),
    )
    return _envelope(dto.to_dict())


@app.post("/api/dossiers/{dossier_id}/timeline")
def create_dossier_temporal_event(
    dossier_id: str,
    payload: DossierTemporalEventCreateRequest,
    request: Request,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    if not DOSSIERS_STORAGE_ENABLED:
        err = DossiersStorageDisabledError(domain="dossier")
        return JSONResponse(
            status_code=503,
            content=err.to_response_payload(contract_version=settings.api_contract_version),
        )
    repo = _get_dossiers_triage_repo(db, domain="dossier")
    detail = repo.get_dossier_detail(dossier_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Dossier não encontrado.")
    subject, _ceiling_rank = _authorize_dossier_access(
        db,
        request,
        sess,
        user,
        perms,
        detail=detail,
        resource_id=f"api:dossiers:{dossier_id}:timeline",
        required_permission="metadata:write",
    )
    _authorize_resource_for_subject(
        db,
        request,
        sess,
        user,
        perms,
        resource_id=f"api:dossiers:{dossier_id}:timeline:{payload.event_id}",
        required_permission="metadata:write",
        required_rank=payload.classification_rank,
        required_compartments=tuple(c.compartment_code for c in detail.required_compartments),
        correlation_id=payload.correlation_id,
        subject=subject,
    )
    dto = repo.create_temporal_event(
        DossierTemporalEventCreateInput(
            event_id=payload.event_id,
            dossier_id=dossier_id,
            artifact_id=payload.artifact_id,
            label=payload.label,
            source=payload.source,
            bucket=validate_evidence_bucket(payload.bucket),
            classification_rank=payload.classification_rank,
            validation_state=validate_validation_state(payload.validation_state),
            correlation_id=payload.correlation_id,
            is_synthetic=bool(detail.dossier.is_synthetic),
            node_id=payload.node_id,
            occurred_at_utc=payload.occurred_at_utc,
        ),
        actor=user.identifier,
        ip_address=_client_ip(request),
    )
    return _envelope(dto.to_dict())


@app.post("/api/dossiers/{dossier_id}/compartments")
def assign_dossier_required_compartment(
    dossier_id: str,
    payload: DossierCompartmentAssignRequest,
    request: Request,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    if not DOSSIERS_STORAGE_ENABLED:
        err = DossiersStorageDisabledError(domain="dossier")
        return JSONResponse(
            status_code=503,
            content=err.to_response_payload(contract_version=settings.api_contract_version),
        )
    repo = _get_dossiers_triage_repo(db, domain="dossier")
    detail = repo.get_dossier_detail(dossier_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Dossier não encontrado.")
    _authorize_dossier_access(
        db,
        request,
        sess,
        user,
        perms,
        detail=detail,
        resource_id=f"api:dossiers:{dossier_id}:compartments",
        required_permission="metadata:write",
    )
    dto = repo.assign_required_compartment(
        DossierCompartmentAssignInput(
            dossier_id=dossier_id,
            compartment_code=payload.compartment_code,
            assigned_by_user_id=str(user.id),
        ),
        actor=user.identifier,
        ip_address=_client_ip(request),
    )
    return _envelope(dto.to_dict())


# Controlled vertical slice: PDF media reception (EPHEMERAL, fail-closed audit & promotion guard)
MEDIA_CONTROLLER = MediaVerticalSliceController()


class _DbCustodyAuditAdapter:
    def __init__(self, db: Session, ip: str) -> None:
        self._db = db
        self._ip = ip

    def record(self, entry: CustodyAuditRecord) -> None:
        try:
            _audit_protected_fail_closed(
                self._db,
                entry.event,
                entry.actor,
                entry.outcome,
                self._ip,
                f"[asset={entry.asset_id}] {entry.detail}",
            )
        except Exception as exc:
            raise CustodyAuditError("Falha ao registar auditoria obrigatória de mídia.") from exc


class MediaIngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    filename: str = Field(default="documento.pdf", min_length=1, max_length=220)
    contentBase64: str = Field(min_length=1, max_length=14_500_000)
    assetOrigin: str = Field(default="ORIGINAL", min_length=1, max_length=20)
    classificationRank: int = Field(default=1, ge=1, le=4)


class MediaPromoteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    humanValidated: bool = Field(
        default=False,
        description=(
            "Campo opcional ignorado pelo servidor; nunca constitui prova de validação "
            "humana. Apenas atestação independente registada no servidor é aceite."
        ),
    )
    validationNote: str | None = Field(
        default=None,
        max_length=500,
        description="Nota opcional de contexto (até 500 caracteres).",
    )
    requestedClassificationRank: StrictInt | None = Field(
        default=None,
        ge=1,
        le=4,
        description=(
            "Classificação alvo opcional (inteiro 1..4). Quando omitido, assume a "
            "classificação actual do activo. Valores explícitos null, booleanos, "
            "decimais ou fora de 1..4 devolvem HTTP 400 INVALID_PROMOTION_PAYLOAD."
        ),
    )


@app.post("/api/media/ingest")
def ingest_media_pdf(
    payload: MediaIngestRequest,
    request: Request,
    ctx=Depends(_require_permission("media:ingest")),
    db: Session = Depends(get_db),
):
    _sess, user, _perms = ctx
    try:
        origin = AssetOrigin(payload.assetOrigin.strip().upper())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="assetOrigin inválido (esperado ORIGINAL ou SYNTHETIC).") from exc
    try:
        media_bytes, _kind = decode_media_base64(payload.contentBase64)
    except (InvalidPdfError, InvalidImageError, InvalidAudioError, InvalidVideoError) as exc:
        if exc.code in {
            "PDF_TOO_LARGE",
            "IMAGE_TOO_LARGE",
            "AUDIO_TOO_LARGE",
            "VIDEO_TOO_LARGE",
            "MEDIA_TOO_LARGE",
        }:
            status = 413
        elif exc.code in {
            "INVALID_PDF_MAGIC",
            "INVALID_IMAGE_MAGIC",
            "INVALID_AUDIO_MAGIC",
            "INVALID_VIDEO_MAGIC",
            "UNSUPPORTED_MEDIA_FORMAT",
        }:
            status = 415
        else:
            status = 400
        return JSONResponse(status_code=status, content={"error": exc.message, "code": exc.code})

    audit_port = _DbCustodyAuditAdapter(db, _client_ip(request))
    job_port = RepositoryMediaJobAdapter(_repo_for_session(db))
    try:
        data = MEDIA_CONTROLLER.ingest_media(
            filename=payload.filename,
            media_bytes=media_bytes,
            actor=user.identifier,
            audit_port=audit_port,
            job_port=job_port,
            asset_origin=origin,
            classification_rank=payload.classificationRank,
        )
    except MediaIngestHttpError as exc:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": exc.message, "code": exc.code},
        )
    status_code = 200 if data.get("deduplicated") else 201
    return JSONResponse(status_code=status_code, content=_envelope(data))


@app.get("/api/media")
def list_media_assets(
    request: Request,
    ctx=Depends(_require_permission("documents:read")),
    db: Session = Depends(get_db),
):
    _sess, user, _perms = ctx
    job_port = RepositoryMediaJobAdapter(_repo_for_session(db))
    items = MEDIA_CONTROLLER.list_assets(job_port=job_port)
    _audit_protected_fail_closed(
        db,
        "MEDIA_LIST_VIEWED",
        user.identifier,
        "ALLOWED",
        _client_ip(request),
        f"Lista de activos de mídia consultada ({len(items)} itens).",
    )
    return _envelope(items, {"total": len(items), "storageStatus": "EPHEMERAL"})


@app.get("/api/media/{asset_id}")
def get_media_asset(
    asset_id: str,
    request: Request,
    ctx=Depends(_require_permission("documents:read")),
    db: Session = Depends(get_db),
):
    _sess, user, _perms = ctx
    if not is_valid_asset_id(asset_id):
        raise HTTPException(status_code=404, detail="Activo de mídia não encontrado.")
    job_port = RepositoryMediaJobAdapter(_repo_for_session(db))
    found = MEDIA_CONTROLLER.get_asset(asset_id, job_port=job_port)
    if found is None:
        raise HTTPException(status_code=404, detail="Activo de mídia não encontrado.")
    _audit_protected_fail_closed(
        db,
        "MEDIA_VIEWED",
        user.identifier,
        "ALLOWED",
        _client_ip(request),
        f"Activo de mídia consultado ({found['assetId']}, storageStatus={found['storageStatus']}).",
    )
    return _envelope(found)


_MEDIA_PROMOTE_ALLOWED_KEYS = frozenset(
    {"humanValidated", "validationNote", "requestedClassificationRank"}
)
_MEDIA_PROMOTE_MAX_BODY_BYTES = 65536


async def _read_media_promote_raw_body(request: Request) -> bytes:
    return await request.body()


def _parse_media_promote_payload(
    raw_bytes: bytes,
) -> tuple[str | None, int | None, str | None]:
    """Validate POST /api/media/{asset_id}/promote body locally as HTTP 400.

    Returns `(validation_note, requested_classification_rank, error_message)`.
    When `error_message` is not None, the endpoint returns 400 INVALID_PROMOTION_PAYLOAD.
    """
    if len(raw_bytes) > _MEDIA_PROMOTE_MAX_BODY_BYTES:
        return None, None, "Payload de promoção excede o limite permitido."
    if not raw_bytes or not raw_bytes.strip():
        return None, None, None
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None, None, "Payload de promoção inválido (codificação UTF-8 inválida)."

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"Constante JSON não permitida: {token}")

    try:
        body = json.loads(text, parse_constant=_reject_constant)
    except (ValueError, json.JSONDecodeError):
        return None, None, "Payload de promoção inválido."

    if not isinstance(body, dict):
        return None, None, "Payload de promoção inválido."

    extra_keys = sorted(k for k in body.keys() if k not in _MEDIA_PROMOTE_ALLOWED_KEYS)
    if extra_keys:
        return (
            None,
            None,
            f"Campos não permitidos no payload de promoção: {', '.join(extra_keys)}.",
        )

    if "humanValidated" in body and not isinstance(body["humanValidated"], bool):
        return None, None, "humanValidated deve ser booleano."

    validation_note: str | None = None
    if "validationNote" in body:
        raw_note = body["validationNote"]
        if raw_note is not None and (not isinstance(raw_note, str) or len(raw_note) > 500):
            return None, None, "validationNote deve ser texto até 500 caracteres."
        validation_note = raw_note

    requested_rank: int | None = None
    if "requestedClassificationRank" in body:
        raw_rank = body["requestedClassificationRank"]
        if (
            not isinstance(raw_rank, int)
            or isinstance(raw_rank, bool)
            or not (1 <= raw_rank <= 4)
        ):
            return None, None, "requestedClassificationRank deve ser um inteiro entre 1 e 4."
        requested_rank = raw_rank

    return validation_note, requested_rank, None


_MEDIA_PROMOTE_OPENAPI_EXTRA: dict[str, Any] = {
    "requestBody": {
        "required": False,
        "description": (
            "Corpo JSON opcional validado manualmente no endpoint (sem intercepção "
            "422 do Pydantic). Campos desconhecidos, tipos inválidos ou corpo > 64 KiB "
            "devolvem HTTP 400 INVALID_PROMOTION_PAYLOAD."
        ),
        "content": {
            "application/json": {
                "schema": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "humanValidated": {
                            "type": "boolean",
                            "description": (
                                "Campo opcional ignorado pelo servidor; nunca constitui "
                                "prova de validação humana. Apenas atestação independente "
                                "(4 olhos) registada no servidor é aceite."
                            ),
                        },
                        "validationNote": {
                            "anyOf": [
                                {"type": "string", "maxLength": 500},
                                {"type": "null"},
                            ],
                            "description": "Nota opcional de contexto (até 500 caracteres).",
                        },
                        "requestedClassificationRank": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 4,
                            "description": (
                                "Classificação alvo opcional (inteiro 1..4). Quando omitido, "
                                "assume a classificação actual do activo. Explicitamente null, "
                                "booleanos, decimais ou valores fora de 1..4 devolvem "
                                "HTTP 400 INVALID_PROMOTION_PAYLOAD."
                            ),
                        },
                    },
                }
            }
        },
    }
}

_MEDIA_PROMOTE_RESPONSES: dict[int | str, dict[str, Any]] = {
    400: {
        "description": (
            "INVALID_PROMOTION_PAYLOAD — JSON/UTF-8 inválido, corpo acima de 64 KiB, "
            "campos desconhecidos, tipos inválidos, booleanos, decimais, null explícito "
            "ou requestedClassificationRank fora de 1..4."
        )
    },
    401: {"description": "Autenticação obrigatória (sessão ausente ou inválida)."},
    403: {
        "description": (
            "Acesso negado (RBAC metadata:write ausente, PROMOTION_UNAUTHORIZED, "
            "PROMOTION_CLASSIFICATION_DOWNGRADE_FORBIDDEN ou PROMOTION_CLEARANCE_INSUFFICIENT)."
        )
    },
    404: {"description": "MEDIA_NOT_FOUND — activo de mídia não encontrado ou ID inválido."},
    409: {
        "description": (
            "Promoção bloqueada (PROMOTION_INTEGRITY_FAILED, PROMOTION_REQUIRES_PERSISTED_STORAGE, "
            "PROMOTION_REQUIRES_HUMAN_VALIDATION, PROMOTION_SELF_APPROVAL_FORBIDDEN ou "
            "PROMOTION_NOT_ENABLED_IN_STAGE_1)."
        )
    },
    503: {
        "description": "AUDIT_LOG_FAILED — falha fail-closed ao persistir auditoria."
    },
}


@app.post(
    "/api/media/{asset_id}/promote",
    openapi_extra=_MEDIA_PROMOTE_OPENAPI_EXTRA,
    responses=_MEDIA_PROMOTE_RESPONSES,
)
def promote_media_asset(
    asset_id: str,
    request: Request,
    ctx=Depends(_require_permission("metadata:write")),
    raw_body: bytes = Depends(_read_media_promote_raw_body),
    db: Session = Depends(get_db),
):
    sess, user, perms = ctx
    validation_note, requested_rank, parse_error = _parse_media_promote_payload(raw_body)
    if parse_error is not None:
        return JSONResponse(
            status_code=400,
            content={
                "error": parse_error,
                "code": "INVALID_PROMOTION_PAYLOAD",
                "promotionAllowed": False,
            },
        )
    if not is_valid_asset_id(asset_id) or MEDIA_CONTROLLER.get_asset(asset_id) is None:
        return JSONResponse(
            status_code=404,
            content={
                "error": "Activo de mídia não encontrado.",
                "code": "MEDIA_NOT_FOUND",
                "promotionAllowed": False,
            },
        )
    subject = _build_trusted_subject(sess, user, db=db)
    route = request.scope.get("route")
    route_path = getattr(route, "path", None) or request.url.path
    resource = resolve_resource_policy(request.method, route_path, "metadata:write")
    effective_matrix = build_effective_role_matrix(user.role_id, perms)
    authz_decision = evaluate_access(
        subject,
        ResourceAttributes(
            resource_id=f"media:{asset_id.strip()}",
            required_permission=resource.required_permission,
            clearance_rank=CLEARANCE_PUBLICO,
            required_compartments=resource.required_compartments,
            require_all_compartments=resource.require_all_compartments,
        ),
        now_utc=datetime.now(timezone.utc),
        role_matrix=effective_matrix,
        authorized_break_glass_grantors=POLICY_CONFIG.authorized_break_glass_grantors,
    )
    audit_port = _DbCustodyAuditAdapter(db, _client_ip(request))
    try:
        MEDIA_CONTROLLER.attempt_promotion(
            asset_id=asset_id,
            actor=user.identifier,
            audit_port=audit_port,
            actor_authorized=bool(authz_decision.allowed),
            actor_max_rank=int(subject.clearance_rank),
            human_validated=False,
            validation_note=validation_note,
            requested_classification_rank=requested_rank,
        )
    except MediaIngestHttpError as exc:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": exc.message,
                "code": exc.code,
                "promotionAllowed": False,
            },
        )
    return JSONResponse(
        status_code=409,
        content={
            "error": "Promoção bloqueada: requer armazenamento persistente confirmado.",
            "code": "PROMOTION_REQUIRES_PERSISTED_STORAGE",
            "promotionAllowed": False,
        },
    )


@app.get("/api/geo/catalog")
def get_geo_catalog(
    province: str | None = Query(default=None, max_length=80),
    _ctx=Depends(_require_permission("search:execute")),
):
    """Read-only territorial catalog (Lei n.º 14/24, PROVISIONAL_DERIVED).

    Strictly fail-closed:
    - 401/403 enforced by `_require_permission("search:execute")` + PEP audit.
    - 503 when GEO is disabled, config is invalid, or catalog flag is off.
    - 400 when `province` filter does not match any official province.
    - Official jurisdiction (OFFICIAL_IGCA / PostGIS ST_Covers) stays BLOCKED.
    """
    geo_state = get_settings().geo_runtime_state()
    if geo_state.error_code is not None:
        return JSONResponse(
            status_code=503,
            content={
                "code": geo_state.error_code,
                "error": "Configuração geoespacial inválida ou indisponível (fail-closed).",
                "errors": list(geo_state.validation_errors),
                "jurisdictionAvailable": False,
                "authoritativeJurisdictionAllowed": False,
                "jurisdictionStatus": "BLOCKED",
                "postgisStatus": "UNAVAILABLE_NOT_PROMOTED",
            },
        )
    if not geo_state.geo_enabled:
        return JSONResponse(
            status_code=503,
            content={
                "code": "GEO_DISABLED",
                "error": "Módulo geoespacial desactivado (GEO_ENABLED=false).",
                "jurisdictionAvailable": False,
                "authoritativeJurisdictionAllowed": False,
                "jurisdictionStatus": "BLOCKED",
                "postgisStatus": "UNAVAILABLE_NOT_PROMOTED",
            },
        )
    if not geo_state.capabilities.get("territorial_catalog_read", False):
        return JSONResponse(
            status_code=503,
            content={
                "code": "GEO_CATALOG_DISABLED",
                "error": "Catálogo territorial desactivado (GEO_CATALOG_ENABLED=false).",
                "jurisdictionAvailable": False,
                "authoritativeJurisdictionAllowed": False,
                "jurisdictionStatus": "BLOCKED",
                "postgisStatus": "UNAVAILABLE_NOT_PROMOTED",
            },
        )

    mun_counts: dict[str, int] = {}
    for mun in OFFICIAL_MUNICIPALITIES_SEED:
        mun_counts[mun.province_id] = mun_counts.get(mun.province_id, 0) + 1

    com_counts_by_prov: dict[str, int] = {}
    com_counts_by_mun: dict[str, int] = {}
    for com in OFFICIAL_COMMUNES_SEED:
        com_counts_by_prov[com.province_id] = com_counts_by_prov.get(com.province_id, 0) + 1
        com_counts_by_mun[com.municipality_id] = com_counts_by_mun.get(com.municipality_id, 0) + 1

    province_summaries = [
        {
            "id": p.id,
            "code": p.code,
            "officialCode": p.official_code,
            "name": p.name,
            "legacyName": p.legacy_name,
            "capital": p.capital,
            "region": p.region,
            "diplomaRef": p.diploma_ref,
            "status": p.status,
            "municipalityCount": mun_counts.get(p.id, 0),
            "communeCount": com_counts_by_prov.get(p.id, 0),
        }
        for p in OFFICIAL_PROVINCES_SEED
    ]
    summary_by_id = {row["id"]: row for row in province_summaries}

    selected_payload: dict[str, Any] | None = None
    if province is not None and province.strip():
        resolved_id = normalize_province_id(province)
        if resolved_id is None or resolved_id not in summary_by_id:
            return JSONResponse(
                status_code=400,
                content={
                    "code": "INVALID_PROVINCE_ID",
                    "error": "Identificador de província inválido ou desconhecido.",
                    "jurisdictionAvailable": False,
                    "authoritativeJurisdictionAllowed": False,
                },
            )
        selected_payload = {
            "province": summary_by_id[resolved_id],
            "municipalities": [
                {
                    "id": m.id,
                    "provinceId": m.province_id,
                    "officialCode": m.official_code,
                    "name": m.name,
                    "isProvincialSeat": m.is_provincial_seat,
                    "diplomaRef": m.diploma_ref,
                    "status": m.status,
                    "communeCount": com_counts_by_mun.get(m.id, 0),
                }
                for m in OFFICIAL_MUNICIPALITIES_SEED
                if m.province_id == resolved_id
            ],
            "communes": [
                {
                    "id": c.id,
                    "municipalityId": c.municipality_id,
                    "provinceId": c.province_id,
                    "officialCode": c.official_code,
                    "name": c.name,
                    "diplomaRef": c.diploma_ref,
                    "status": c.status,
                }
                for c in OFFICIAL_COMMUNES_SEED
                if c.province_id == resolved_id
            ],
        }

    # Official jurisdiction remains strictly blocked until OFFICIAL_IGCA + PostGIS 0009 validation.
    data: dict[str, Any] = {
        "seedOrigin": TERRITORIAL_SEED_ORIGIN,
        "datasetVersion": geo_state.dataset_version or TERRITORIAL_DATASET_VERSION,
        "srid": TERRITORIAL_SRID,
        "geometryStatus": TERRITORIAL_GEOMETRY_STATUS,
        "sourceStatus": geo_state.source_status,
        "authoritativeJurisdictionAllowed": False,
        "jurisdictionAvailable": False,
        "jurisdictionStatus": "BLOCKED",
        "postgisStatus": "UNAVAILABLE_NOT_PROMOTED",
        "counts": {
            "provinces": OFFICIAL_PROVINCES_COUNT,
            "municipalities": OFFICIAL_MUNICIPALITIES_COUNT,
            "communes": OFFICIAL_COMMUNES_COUNT,
        },
        "knownLimitations": list(TERRITORIAL_KNOWN_LIMITATIONS),
        "provinces": province_summaries,
    }
    if selected_payload is not None:
        data["selectedProvince"] = selected_payload

    return _envelope(data)


# ---------------------------------------------------------------------------
# Watchlists, Alerts & Transactional Outbox (PostgreSQL-only; zero memory fallback)
# Express preview stays isolated at /api/preview/watchlists* (DADOS FICTÍCIOS).
# ---------------------------------------------------------------------------


def _resolve_watchlist_max_rank() -> int:
    if isinstance(CLEARANCE_PROVIDER, UnconfiguredClearanceProvider):
        return WL_CLEARANCE_RANK
    return 4


def _resolve_subject_max_watchlist_rank(sess: UserSession, user: User, db: Session) -> int:
    if isinstance(CLEARANCE_PROVIDER, UnconfiguredClearanceProvider):
        return WL_CLEARANCE_RANK
    subject = _build_trusted_subject(sess, user, db=db)
    return int(subject.clearance_rank)


def _get_watchlist_repo() -> SqlAlchemyWatchlistRepository:
    if SessionLocal is None:
        raise HTTPException(
            status_code=503,
            detail="PERSISTENCE_NOT_CONFIGURED: DATABASE_URL PostgreSQL obrigatória para watchlists (sem fallback em memória).",
        )
    return SqlAlchemyWatchlistRepository(SessionLocal)


def _watchlist_meta(extra: dict[str, Any] | None = None) -> dict[str, Any]:
    unconfigured = isinstance(CLEARANCE_PROVIDER, UnconfiguredClearanceProvider)
    meta: dict[str, Any] = {
        "storageMode": "postgresql",
        "isSynthetic": False,
        "clearanceCeiling": WL_CLEARANCE_LEVEL if unconfigured else "DYNAMIC",
        "clearanceLockedReason": WL_CLEARANCE_UNCONFIGURED if unconfigured else None,
        "deliveryMode": "outbox-cursor-polling",
        "workerRunning": bool(WATCHLIST_WORKER_RUNNER and WATCHLIST_WORKER_RUNNER.is_running),
        "serverTime": datetime.now(timezone.utc).isoformat(),
    }
    if extra:
        meta.update(extra)
    return meta


class WatchlistTogglePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    active: StrictBool
    reason: str | None = Field(default=None, max_length=280)


class WatchlistAckPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str | None = Field(default=None, max_length=500)


@app.get("/api/watchlists")
def list_watchlists(
    status: str | None = Query(default=None, max_length=24),
    q: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=PAGINATION_DEFAULT_LIMIT, ge=1, le=PAGINATION_MAX_LIMIT),
    offset: int = Query(default=0, ge=0),
    ctx=Depends(_require_permission("metadata:read")),
    db: Session = Depends(get_db),
):
    sess, user, _perms = ctx
    repo = _get_watchlist_repo()
    max_rank = _resolve_subject_max_watchlist_rank(sess, user, db)
    try:
        result = repo.list_watchlists(
            status=status,
            query=q,
            limit=limit,
            offset=offset,
            max_classification_rank=max_rank,
        )
    except WatchlistDomainError as exc:
        raise HTTPException(status_code=400, detail=f"{exc.code}: {exc}") from exc
    except Exception as exc:
        raise PolicyAuditError("Falha ao consultar watchlists PostgreSQL.") from exc
    return _envelope(
        result["items"],
        _watchlist_meta(
            {
                "total": result["total"],
                "limit": result["limit"],
                "offset": result["offset"],
            }
        ),
    )


@app.post("/api/watchlists", status_code=201)
def create_watchlist(
    payload: dict[str, Any],
    request: Request,
    response: Response,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    sess, user, _perms = ctx
    repo = _get_watchlist_repo()
    ip = _client_ip(request)
    try:
        reject_pii_keys(payload)
        if "status" in payload:
            raise WatchlistDomainError("Não é permitido definir status manualmente na criação.")
        raw_interval = payload["intervalSeconds"] if "intervalSeconds" in payload else payload.get("interval_seconds")
        parsed_interval = 30 if raw_interval is None else int(raw_interval)
        raw_rank = payload["classificationRank"] if "classificationRank" in payload else payload.get("classification_rank")
        raw_level = payload["classificationLevel"] if "classificationLevel" in payload else payload.get("classification_level")
        created, deduplicated = repo.create_watchlist(
            name=str(payload.get("name") or ""),
            keywords=payload.get("keywords"),
            scope=str(payload.get("scope") or "all"),
            entity_type=payload.get("entityType") if "entityType" in payload else payload.get("entity_type"),
            severity=str(payload.get("severity") or "MEDIUM"),
            interval_seconds=parsed_interval,
            actor=user.identifier,
            actor_user_id=str(user.id),
            client_request_id=payload.get("clientRequestId") if "clientRequestId" in payload else payload.get("client_request_id"),
            classification_rank=raw_rank,
            classification_level=raw_level,
            is_synthetic=False,
        )
    except WatchlistClearanceError as exc:
        _audit_protected_fail_closed(db, "WATCHLIST_REJECTED", user.identifier, "DENIED", ip, exc.code)
        raise HTTPException(status_code=403, detail=f"{exc.code}: {exc}") from exc
    except (WatchlistDomainError, ValueError, TypeError) as exc:
        _audit_protected_fail_closed(db, "WATCHLIST_REJECTED", user.identifier, "DENIED", ip, "WATCHLIST_VALIDATION_ERROR")
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise PolicyAuditError("Falha ao persistir watchlist ou auditoria obrigatória.") from exc

    if deduplicated:
        response.status_code = 200
    return _envelope(created, _watchlist_meta({"deduplicated": deduplicated}))


@app.get("/api/watchlists/alerts")
def poll_watchlist_alerts(
    since: int = Query(default=0, ge=0),
    limit: int = Query(default=PAGINATION_DEFAULT_LIMIT, ge=1, le=PAGINATION_MAX_LIMIT),
    status: str | None = Query(default=None, max_length=24),
    watchlistId: str | None = Query(default=None, max_length=80),
    ctx=Depends(_require_permission("metadata:read")),
    db: Session = Depends(get_db),
):
    sess, user, _perms = ctx
    repo = _get_watchlist_repo()
    max_rank = _resolve_subject_max_watchlist_rank(sess, user, db)
    try:
        feed = repo.poll_alerts(
            since_seq=since,
            limit=limit,
            status=status,
            watchlist_id=watchlistId,
            max_classification_rank=max_rank,
        )
    except WatchlistDomainError as exc:
        raise HTTPException(status_code=400, detail=f"{exc.code}: {exc}") from exc
    except Exception as exc:
        raise PolicyAuditError("Falha ao consultar feed persistido de alertas.") from exc

    return _envelope(
        feed["items"],
        _watchlist_meta(
            {
                "nextCursor": feed["nextCursor"],
                "highWaterSeq": feed["highWaterSeq"],
                "hasMore": feed["hasMore"],
                "total": feed["total"],
            }
        ),
    )


@app.post("/api/watchlists/alerts/{alert_id}/ack")
def acknowledge_watchlist_alert(
    alert_id: str,
    payload: WatchlistAckPayload,
    request: Request,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    sess, user, _perms = ctx
    repo = _get_watchlist_repo()
    max_rank = _resolve_subject_max_watchlist_rank(sess, user, db)
    ip = _client_ip(request)
    try:
        raw_payload = payload.model_dump()
        reject_pii_keys(raw_payload)
        updated, already_acked = repo.acknowledge_alert(
            alert_id=alert_id,
            actor=user.identifier,
            note=payload.note,
            max_classification_rank=max_rank,
        )
    except WatchlistDomainError as exc:
        _audit_protected_fail_closed(db, "WATCHLIST_REJECTED", user.identifier, "DENIED", ip, exc.code)
        status_code = 403 if exc.code == WL_CLEARANCE_UNCONFIGURED else 400
        raise HTTPException(status_code=status_code, detail=f"{exc.code}: {exc}") from exc
    except Exception as exc:
        raise PolicyAuditError("Falha ao reconhecer alerta ou persistir auditoria obrigatória.") from exc

    if updated is None:
        raise HTTPException(status_code=404, detail="Alerta não encontrado.")
    return _envelope(updated, _watchlist_meta({"alreadyAcknowledged": already_acked}))


@app.get("/api/watchlists/{watchlist_id}")
def get_watchlist_detail(
    watchlist_id: str,
    ctx=Depends(_require_permission("metadata:read")),
    db: Session = Depends(get_db),
):
    sess, user, _perms = ctx
    repo = _get_watchlist_repo()
    max_rank = _resolve_subject_max_watchlist_rank(sess, user, db)
    try:
        detail = repo.get_watchlist_detail(watchlist_id, max_classification_rank=max_rank)
    except WatchlistDomainError as exc:
        status_code = 403 if exc.code == WL_CLEARANCE_UNCONFIGURED else 400
        raise HTTPException(status_code=status_code, detail=f"{exc.code}: {exc}") from exc
    except Exception as exc:
        raise PolicyAuditError("Falha ao consultar detalhe da watchlist.") from exc
    if detail is None:
        raise HTTPException(status_code=404, detail="Watchlist não encontrada.")
    return _envelope(detail, _watchlist_meta())


@app.patch("/api/watchlists/{watchlist_id}")
def update_watchlist(
    watchlist_id: str,
    payload: dict[str, Any],
    request: Request,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    sess, user, _perms = ctx
    repo = _get_watchlist_repo()
    max_rank = _resolve_subject_max_watchlist_rank(sess, user, db)
    ip = _client_ip(request)
    try:
        reject_pii_keys(payload)
        if "status" in payload:
            raise WatchlistDomainError("Não é permitido alterar status manualmente via PATCH.")
        updated = repo.update_watchlist(
            watchlist_id,
            actor=user.identifier,
            actor_user_id=str(user.id),
            name=payload.get("name"),
            keywords=payload.get("keywords"),
            scope=payload.get("scope"),
            entity_type=payload.get("entityType") if "entityType" in payload else payload.get("entity_type"),
            severity=payload.get("severity"),
            interval_seconds=payload.get("intervalSeconds") if "intervalSeconds" in payload else payload.get("interval_seconds"),
            classification_rank=payload.get("classificationRank") if "classificationRank" in payload else payload.get("classification_rank"),
            classification_level=payload.get("classificationLevel") if "classificationLevel" in payload else payload.get("classification_level"),
            max_classification_rank=max_rank,
        )
    except WatchlistClearanceError as exc:
        _audit_protected_fail_closed(db, "WATCHLIST_REJECTED", user.identifier, "DENIED", ip, exc.code)
        raise HTTPException(status_code=403, detail=f"{exc.code}: {exc}") from exc
    except (WatchlistDomainError, ValueError, TypeError) as exc:
        _audit_protected_fail_closed(db, "WATCHLIST_REJECTED", user.identifier, "DENIED", ip, "WATCHLIST_VALIDATION_ERROR")
        status_code = 403 if isinstance(exc, WatchlistDomainError) and exc.code == WL_CLEARANCE_UNCONFIGURED else 400
        raise HTTPException(status_code=status_code, detail=str(exc)) from exc
    except Exception as exc:
        raise PolicyAuditError("Falha ao actualizar watchlist ou persistir auditoria obrigatória.") from exc

    if updated is None:
        raise HTTPException(status_code=404, detail="Watchlist não encontrada.")
    return _envelope(updated, _watchlist_meta())


@app.post("/api/watchlists/{watchlist_id}/toggle")
def toggle_watchlist(
    watchlist_id: str,
    payload: WatchlistTogglePayload,
    request: Request,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    sess, user, _perms = ctx
    repo = _get_watchlist_repo()
    max_rank = _resolve_subject_max_watchlist_rank(sess, user, db)
    ip = _client_ip(request)
    try:
        updated = repo.set_watchlist_active(
            watchlist_id,
            active=payload.active,
            actor=user.identifier,
            actor_user_id=str(user.id),
            reason=payload.reason,
            max_classification_rank=max_rank,
        )
    except WatchlistDomainError as exc:
        _audit_protected_fail_closed(db, "WATCHLIST_REJECTED", user.identifier, "DENIED", ip, exc.code)
        status_code = 403 if exc.code == WL_CLEARANCE_UNCONFIGURED else 400
        raise HTTPException(status_code=status_code, detail=f"{exc.code}: {exc}") from exc
    except Exception as exc:
        raise PolicyAuditError("Falha ao alternar estado da watchlist ou persistir auditoria obrigatória.") from exc

    if updated is None:
        raise HTTPException(status_code=404, detail="Watchlist não encontrada.")
    return _envelope(updated, _watchlist_meta())


@app.post("/api/watchlists/{watchlist_id}/evaluate")
def evaluate_watchlist(
    watchlist_id: str,
    request: Request,
    ctx=Depends(_require_permission("metadata:write")),
    db: Session = Depends(get_db),
):
    sess, user, _perms = ctx
    repo = _get_watchlist_repo()
    core_repo = _repo_for_session(db)
    if isinstance(core_repo, MemoryCoreRepository):
        raise HTTPException(
            status_code=503,
            detail="PERSISTENCE_NOT_CONFIGURED: avaliação operacional exige PostgreSQL real.",
        )
    max_rank = _resolve_subject_max_watchlist_rank(sess, user, db)
    ip = _client_ip(request)
    try:
        records = core_repo.list_metadata(include_archived=False)
        result = repo.evaluate_watchlist_records(
            watchlist_id=watchlist_id,
            actor=user.identifier,
            metadata_records=records,
            max_classification_rank=max_rank,
        )
    except WatchlistDomainError as exc:
        _audit_protected_fail_closed(db, "WATCHLIST_REJECTED", user.identifier, "DENIED", ip, exc.code)
        status_code = 403 if exc.code == WL_CLEARANCE_UNCONFIGURED else (409 if exc.code == "WATCHLIST_NOT_ACTIVE" else 400)
        raise HTTPException(status_code=status_code, detail=f"{exc.code}: {exc}") from exc
    except Exception as exc:
        raise PolicyAuditError("Falha ao avaliar watchlist ou persistir outbox/auditoria.") from exc

    if result is None:
        raise HTTPException(status_code=404, detail="Watchlist não encontrada.")
    return _envelope(result, _watchlist_meta())




