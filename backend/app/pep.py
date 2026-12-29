"""Central Policy Enforcement Point (PEP) integrating ABAC/MAC and tear-line.

Pure stdlib module (no DB, FastAPI, or network imports).
- Reuses ``app.security.ROLE_MATRIX``, ``app.authz_abac``, and ``app.tear_line``.
- Never accepts privilege claims, grantors, or release authorities from clients.
- Fails closed on missing resource policies, missing claims, or audit failures.
"""
from __future__ import annotations

import json
import os
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Final

from .authz_abac import (
    CLEARANCE_PUBLICO,
    AccessDecision,
    CompartmentGrant,
    ResourceAttributes,
    SubjectClaims,
    evaluate_access,
    parse_clearance_rank,
)
from .clearance_provider import (
    ClearanceLoadResult,
    ClearanceProviderProtocol,
    ClearanceProviderStatus,
)
from .security import ROLE_MATRIX
from .tear_line import MIN_RELEASE_AUTHORITY_LEN, TearLineProjection, project_tear_line

AuditWriter = Callable[[str, str, str, str, str], None]
ClearanceProvider = (
    ClearanceProviderProtocol
    | Callable[
        [str, str],
        tuple[int | str, tuple[CompartmentGrant, ...], bool | None] | None,
    ]
)

ENV_BREAK_GLASS_GRANTORS: Final[str] = "SINSE_BREAK_GLASS_GRANTORS"
ENV_RELEASE_AUTHORITIES: Final[str] = "SINSE_RELEASE_AUTHORITIES"


class PolicyDeniedError(PermissionError):
    """Raised when the PEP denies access to a protected resource."""

    def __init__(self, decision: AccessDecision, message: str | None = None) -> None:
        self.decision = decision
        self.reason_code = decision.reason_code
        super().__init__(message or f"Acesso negado ({decision.reason_code}).")


class PolicyAuditError(RuntimeError):
    """Raised when mandatory fail-closed audit logging cannot be persisted."""


@dataclass(frozen=True, slots=True)
class TrustedPolicyConfig:
    """Server-side allowlists for break-glass grantors and tear-line authorities.

    Both sets default to empty (fail-closed) when not explicitly configured
    from trusted server-side environment/storage.
    """

    authorized_break_glass_grantors: frozenset[str] = frozenset()
    authorized_release_authorities: frozenset[str] = frozenset()

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "TrustedPolicyConfig":
        source = os.environ if env is None else env
        raw_grantors = source.get(ENV_BREAK_GLASS_GRANTORS, "")
        raw_authorities = source.get(ENV_RELEASE_AUTHORITIES, "")

        grantors = frozenset(
            item.strip().lower()
            for item in str(raw_grantors).split(",")
            if item.strip()
        )
        authorities = frozenset(
            item.strip()
            for item in str(raw_authorities).split(",")
            if len(item.strip()) >= MIN_RELEASE_AUTHORITY_LEN
        )
        return cls(
            authorized_break_glass_grantors=grantors,
            authorized_release_authorities=authorities,
        )


def _public_resource(resource_id: str, required_permission: str) -> ResourceAttributes:
    return ResourceAttributes(
        resource_id=resource_id,
        required_permission=required_permission,
        clearance_rank=CLEARANCE_PUBLICO,
        required_compartments=(),
        require_all_compartments=True,
    )


# Closed registry of ALL protected FastAPI routes (method, route_template).
# Any route calling _require_permission without an entry here fails closed.
PROTECTED_RESOURCE_POLICIES: Final[dict[tuple[str, str], ResourceAttributes]] = {
    ("GET", "/api/search"): _public_resource("api:search", "search:execute"),
    ("GET", "/api/documents"): _public_resource("api:documents:list", "documents:read"),
    ("GET", "/api/documents/{doc_id}"): _public_resource("api:documents:read", "documents:read"),
    ("GET", "/api/audit"): _public_resource("api:audit", "audit:read"),
    ("GET", "/api/access/roles"): _public_resource("api:access:roles", "access:read"),
    ("GET", "/api/metadata"): _public_resource("api:metadata:list", "metadata:read"),
    ("POST", "/api/metadata"): _public_resource("api:metadata:create", "metadata:write"),
    ("GET", "/api/metadata/{record_id}"): _public_resource("api:metadata:read", "metadata:read"),
    ("PUT", "/api/metadata/{record_id}"): _public_resource("api:metadata:update", "metadata:write"),
    ("PATCH", "/api/metadata/{record_id}"): _public_resource("api:metadata:update", "metadata:write"),
    ("DELETE", "/api/metadata/{record_id}"): _public_resource("api:metadata:archive", "metadata:write"),
    ("GET", "/api/metadata/{record_id}/history"): _public_resource("api:metadata:history", "metadata:read"),
    ("GET", "/api/metadata/{record_id}/versions"): _public_resource("api:metadata:versions", "metadata:read"),
    ("POST", "/api/metadata/correlate"): _public_resource("api:metadata:correlate", "crosslink:execute"),
    ("POST", "/api/cross-link/query"): _public_resource("api:crosslink:query", "crosslink:execute"),
    ("GET", "/api/jobs"): _public_resource("api:jobs:list", "jobs:read"),
    ("GET", "/api/jobs/{job_id}"): _public_resource("api:jobs:read", "jobs:read"),
    ("POST", "/api/jobs/{job_id}/cancel"): _public_resource("api:jobs:cancel", "jobs:cancel"),
    ("GET", "/api/connectors/status"): _public_resource("api:connectors:status", "search:execute"),
    ("POST", "/api/connectors/{domain}/query"): _public_resource("api:connectors:query", "search:execute"),
    ("GET", "/api/connectors/osint/status"): _public_resource("api:connectors:osint:status", "search:execute"),
    ("POST", "/api/connectors/osint/{provider_id}/query"): _public_resource("api:connectors:osint:query", "search:execute"),
    ("GET", "/api/triage"): _public_resource("api:triage:list", "search:execute"),
    ("POST", "/api/triage"): _public_resource("api:triage:enqueue", "metadata:write"),
    ("POST", "/api/triage/{item_id}/promote"): _public_resource("api:triage:promote", "metadata:write"),
    ("POST", "/api/triage/{item_id}/discard"): _public_resource("api:triage:discard", "metadata:write"),
    ("GET", "/api/dossiers"): _public_resource("api:dossiers:list", "search:execute"),
    ("POST", "/api/dossiers"): _public_resource("api:dossiers:create", "metadata:write"),
    ("GET", "/api/dossiers/{dossier_id}"): _public_resource("api:dossiers:read", "search:execute"),
    ("GET", "/api/dossiers/{dossier_id}/briefing.pdf"): _public_resource("api:dossiers:briefing_pdf", "search:execute"),
    ("GET", "/api/geo/catalog"): _public_resource("api:geo:catalog", "search:execute"),
    ("PATCH", "/api/dossiers/{dossier_id}"): _public_resource("api:dossiers:update", "metadata:write"),
    ("POST", "/api/dossiers/{dossier_id}/artifacts"): _public_resource("api:dossiers:artifacts:create", "metadata:write"),
    ("POST", "/api/dossiers/{dossier_id}/nodes"): _public_resource("api:dossiers:nodes:create", "metadata:write"),
    ("POST", "/api/dossiers/{dossier_id}/nodes/{node_id}/artifacts"): _public_resource("api:dossiers:nodes:link_artifact", "metadata:write"),
    ("POST", "/api/dossiers/{dossier_id}/edges"): _public_resource("api:dossiers:edges:create", "metadata:write"),
    ("POST", "/api/dossiers/{dossier_id}/timeline"): _public_resource("api:dossiers:timeline:create", "metadata:write"),
    ("POST", "/api/dossiers/{dossier_id}/compartments"): _public_resource("api:dossiers:compartments:assign", "metadata:write"),
    ("POST", "/api/media/ingest"): _public_resource("api:media:ingest", "media:ingest"),
    ("GET", "/api/media"): _public_resource("api:media:list", "documents:read"),
    ("GET", "/api/media/{asset_id}"): _public_resource("api:media:read", "documents:read"),
    ("POST", "/api/media/{asset_id}/promote"): _public_resource("api:media:promote", "metadata:write"),
    ("GET", "/api/watchlists"): _public_resource("api:watchlists:list", "metadata:read"),
    ("POST", "/api/watchlists"): _public_resource("api:watchlists:create", "metadata:write"),
    ("GET", "/api/watchlists/alerts"): _public_resource("api:watchlists:alerts:poll", "metadata:read"),
    ("POST", "/api/watchlists/alerts/{alert_id}/ack"): _public_resource("api:watchlists:alerts:ack", "metadata:write"),
    ("GET", "/api/watchlists/{watchlist_id}"): _public_resource("api:watchlists:read", "metadata:read"),
    ("PATCH", "/api/watchlists/{watchlist_id}"): _public_resource("api:watchlists:update", "metadata:write"),
    ("POST", "/api/watchlists/{watchlist_id}/toggle"): _public_resource("api:watchlists:toggle", "metadata:write"),
    ("POST", "/api/watchlists/{watchlist_id}/evaluate"): _public_resource("api:watchlists:evaluate", "metadata:write"),
}

# Closed registry for direct connector service execution (prevents service bypass).
CONNECTOR_RESOURCE_POLICIES: Final[dict[str, ResourceAttributes]] = {
    "consulta_entidade": _public_resource("connector:consulta_entidade", "search:execute"),
    "registo_fiscal": _public_resource("connector:registo_fiscal", "search:execute"),
    "registo_automovel": _public_resource("connector:registo_automovel", "search:execute"),
    "fontes_abertas": _public_resource("connector:fontes_abertas", "search:execute"),
}

# Closed registry for direct OSINT provider service execution (prevents service bypass).
OSINT_RESOURCE_POLICIES: Final[dict[str, ResourceAttributes]] = {
    "osm_nominatim": _public_resource("osint:osm_nominatim", "search:execute"),
    "rdap_network": _public_resource("osint:rdap_network", "search:execute"),
    "gdelt_events": _public_resource("osint:gdelt_events", "search:execute"),
    "gleif_entities": _public_resource("osint:gleif_entities", "search:execute"),
}


@dataclass(frozen=True, slots=True)
class RouteAccessPolicy:
    """Explicit security classification metadata for every registered FastAPI route."""

    category: str
    required_permission: str | None
    clearance_rank: int | None
    required_compartments: tuple[str, ...]
    audit_mode: str


# Explicit, exhaustive access matrix for all 59 FastAPI route registrations.
# Public routes are declared explicitly — never inferred from missing clearance.
# Categories:
#   - public_unauthenticated: health/status/contract endpoints (no session, no clearance)
#   - auth_lifecycle: session bootstrap/login/logout/identify (audited where applicable)
#   - session_filtered: authenticated UI catalog filtered strictly by evaluate_access
#   - protected_public: PEP-enforced rank 1 (PUBLICO), zero compartments
#   - protected_admin: PEP-enforced administrative/audit visibility (RBAC restricted)
ROUTE_ACCESS_MATRIX: Final[dict[tuple[str, str], RouteAccessPolicy]] = {
    ("GET", "/api/health"): RouteAccessPolicy("public_unauthenticated", None, None, (), "none"),
    ("GET", "/api/system/status"): RouteAccessPolicy("public_unauthenticated", None, None, (), "none"),
    ("GET", "/api/contracts/core.v1"): RouteAccessPolicy("public_unauthenticated", None, None, (), "none"),
    ("GET", "/api/auth/session"): RouteAccessPolicy("auth_lifecycle", None, None, (), "none"),
    ("POST", "/api/auth/identify"): RouteAccessPolicy("auth_lifecycle", None, None, (), "auth_audit"),
    ("POST", "/api/auth/bootstrap"): RouteAccessPolicy("auth_lifecycle", None, None, (), "auth_audit"),
    ("POST", "/api/auth/login"): RouteAccessPolicy("auth_lifecycle", None, None, (), "auth_audit"),
    ("POST", "/api/auth/logout"): RouteAccessPolicy("auth_lifecycle", None, None, (), "auth_audit"),
    ("GET", "/api/commands"): RouteAccessPolicy("session_filtered", None, CLEARANCE_PUBLICO, (), "none"),
    ("GET", "/api/search"): RouteAccessPolicy("protected_public", "search:execute", CLEARANCE_PUBLICO, (), "pre_and_post_mandatory"),
    ("GET", "/api/documents"): RouteAccessPolicy("protected_public", "documents:read", CLEARANCE_PUBLICO, (), "pre_and_post_mandatory"),
    ("GET", "/api/documents/{doc_id}"): RouteAccessPolicy("protected_public", "documents:read", CLEARANCE_PUBLICO, (), "pre_and_post_mandatory"),
    ("GET", "/api/audit"): RouteAccessPolicy("protected_admin", "audit:read", CLEARANCE_PUBLICO, (), "pre_and_post_mandatory"),
    ("GET", "/api/access/roles"): RouteAccessPolicy("protected_admin", "access:read", CLEARANCE_PUBLICO, (), "pre_op_mandatory"),
    ("GET", "/api/metadata"): RouteAccessPolicy("protected_public", "metadata:read", CLEARANCE_PUBLICO, (), "pre_op_mandatory"),
    ("POST", "/api/metadata"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("GET", "/api/metadata/{record_id}"): RouteAccessPolicy("protected_public", "metadata:read", CLEARANCE_PUBLICO, (), "pre_op_mandatory"),
    ("PUT", "/api/metadata/{record_id}"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("PATCH", "/api/metadata/{record_id}"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("DELETE", "/api/metadata/{record_id}"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("GET", "/api/metadata/{record_id}/history"): RouteAccessPolicy("protected_public", "metadata:read", CLEARANCE_PUBLICO, (), "pre_op_mandatory"),
    ("GET", "/api/metadata/{record_id}/versions"): RouteAccessPolicy("protected_public", "metadata:read", CLEARANCE_PUBLICO, (), "pre_op_mandatory"),
    ("POST", "/api/metadata/correlate"): RouteAccessPolicy("protected_public", "crosslink:execute", CLEARANCE_PUBLICO, (), "pre_and_post_mandatory"),
    ("POST", "/api/cross-link/query"): RouteAccessPolicy("protected_public", "crosslink:execute", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("GET", "/api/jobs"): RouteAccessPolicy("protected_public", "jobs:read", CLEARANCE_PUBLICO, (), "pre_op_mandatory"),
    ("GET", "/api/jobs/{job_id}"): RouteAccessPolicy("protected_public", "jobs:read", CLEARANCE_PUBLICO, (), "pre_op_mandatory"),
    ("POST", "/api/jobs/{job_id}/cancel"): RouteAccessPolicy("protected_public", "jobs:cancel", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("GET", "/api/connectors/status"): RouteAccessPolicy("protected_public", "search:execute", CLEARANCE_PUBLICO, (), "pre_and_service_mandatory"),
    ("POST", "/api/connectors/{domain}/query"): RouteAccessPolicy("protected_public", "search:execute", CLEARANCE_PUBLICO, (), "pre_and_service_mandatory"),
    ("GET", "/api/connectors/osint/status"): RouteAccessPolicy("protected_public", "search:execute", CLEARANCE_PUBLICO, (), "pre_and_service_mandatory"),
    ("POST", "/api/connectors/osint/{provider_id}/query"): RouteAccessPolicy("protected_public", "search:execute", CLEARANCE_PUBLICO, (), "pre_and_service_mandatory"),
    ("GET", "/api/triage"): RouteAccessPolicy("protected_public", "search:execute", CLEARANCE_PUBLICO, (), "pre_op_mandatory"),
    ("POST", "/api/triage"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("POST", "/api/triage/{item_id}/promote"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("POST", "/api/triage/{item_id}/discard"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("GET", "/api/dossiers"): RouteAccessPolicy("protected_public", "search:execute", CLEARANCE_PUBLICO, (), "pre_op_mandatory"),
    ("POST", "/api/dossiers"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("GET", "/api/dossiers/{dossier_id}"): RouteAccessPolicy("protected_public", "search:execute", CLEARANCE_PUBLICO, (), "pre_op_mandatory"),
    ("GET", "/api/dossiers/{dossier_id}/briefing.pdf"): RouteAccessPolicy("protected_public", "search:execute", CLEARANCE_PUBLICO, (), "pre_and_post_mandatory"),
    ("GET", "/api/geo/catalog"): RouteAccessPolicy("protected_public", "search:execute", CLEARANCE_PUBLICO, (), "pre_op_mandatory"),
    ("PATCH", "/api/dossiers/{dossier_id}"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("POST", "/api/dossiers/{dossier_id}/artifacts"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("POST", "/api/dossiers/{dossier_id}/nodes"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("POST", "/api/dossiers/{dossier_id}/nodes/{node_id}/artifacts"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("POST", "/api/dossiers/{dossier_id}/edges"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("POST", "/api/dossiers/{dossier_id}/timeline"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("POST", "/api/dossiers/{dossier_id}/compartments"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("POST", "/api/media/ingest"): RouteAccessPolicy("protected_public", "media:ingest", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("GET", "/api/media"): RouteAccessPolicy("protected_public", "documents:read", CLEARANCE_PUBLICO, (), "pre_op_mandatory"),
    ("GET", "/api/media/{asset_id}"): RouteAccessPolicy("protected_public", "documents:read", CLEARANCE_PUBLICO, (), "pre_op_mandatory"),
    ("POST", "/api/media/{asset_id}/promote"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("GET", "/api/watchlists"): RouteAccessPolicy("protected_public", "metadata:read", CLEARANCE_PUBLICO, (), "pre_op_mandatory"),
    ("POST", "/api/watchlists"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("GET", "/api/watchlists/alerts"): RouteAccessPolicy("protected_public", "metadata:read", CLEARANCE_PUBLICO, (), "pre_op_mandatory"),
    ("POST", "/api/watchlists/alerts/{alert_id}/ack"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("GET", "/api/watchlists/{watchlist_id}"): RouteAccessPolicy("protected_public", "metadata:read", CLEARANCE_PUBLICO, (), "pre_op_mandatory"),
    ("PATCH", "/api/watchlists/{watchlist_id}"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("POST", "/api/watchlists/{watchlist_id}/toggle"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
    ("POST", "/api/watchlists/{watchlist_id}/evaluate"): RouteAccessPolicy("protected_public", "metadata:write", CLEARANCE_PUBLICO, (), "pre_and_post_atomic"),
}


def resolve_resource_policy(
    method: str,
    route_path: str,
    expected_permission: str,
) -> ResourceAttributes | None:
    """Lookup closed route policy and verify permission alignment (fail-closed)."""
    if not isinstance(method, str) or not isinstance(route_path, str):
        return None
    policy = PROTECTED_RESOURCE_POLICIES.get((method.strip().upper(), route_path.strip()))
    if policy is None:
        return None
    if policy.required_permission != expected_permission:
        return None
    return policy


def build_effective_role_matrix(
    role_id: str,
    db_permissions: Iterable[str] | None,
) -> dict[str, tuple[str, tuple[str, ...]]]:
    """Intersect DB-loaded permissions with canonical ROLE_MATRIX (fail-closed).

    Prevents either a tampered DB row or stale role table from escalating privileges.
    """
    if not isinstance(role_id, str) or not role_id.strip():
        return {}
    clean_role = role_id.strip()
    canonical_entry = ROLE_MATRIX.get(clean_role)
    if canonical_entry is None:
        return {}
    label, canonical_perms = canonical_entry
    if db_permissions is None:
        return {clean_role: (label, tuple(canonical_perms))}
    if isinstance(db_permissions, (str, bytes)) or not isinstance(db_permissions, Iterable):
        return {}
    canonical_set = set(canonical_perms)
    effective = tuple(
        sorted(
            {
                p.strip()
                for p in db_permissions
                if isinstance(p, str) and p.strip() in canonical_set
            }
        )
    )
    return {clean_role: (label, effective)}


def clearance_provider_status(provider: ClearanceProvider | None) -> dict[str, str]:
    """Return sanitized diagnostic state of the configured clearance provider."""
    if provider is None:
        return {
            "provider": "none",
            "state": ClearanceProviderStatus.UNCONFIGURED.value,
            "reason_code": "CLEARANCE_PROVIDER_NOT_SET",
        }
    status_fn = getattr(provider, "status", None)
    if callable(status_fn):
        try:
            raw = status_fn()
            if isinstance(raw, dict):
                return {
                    "provider": str(raw.get("provider", "custom")),
                    "state": str(raw.get("state", ClearanceProviderStatus.UNAVAILABLE.value)),
                    "reason_code": str(raw.get("reason_code", "UNKNOWN")),
                }
        except Exception:
            return {
                "provider": "custom",
                "state": ClearanceProviderStatus.UNAVAILABLE.value,
                "reason_code": "CLEARANCE_PROVIDER_STATUS_ERROR",
            }
    return {
        "provider": "callable",
        "state": ClearanceProviderStatus.CONFIGURED.value,
        "reason_code": "CLEARANCE_CALLABLE_CONFIGURED",
    }


def resolve_subject_claims(
    *,
    user_id: str,
    role_id: str,
    active: bool,
    token_expires_at_utc: datetime | str | None,
    clearance_provider: ClearanceProvider | None = None,
    allow_unconfigured_public_baseline: bool = False,
    db_session: Any | None = None,
) -> SubjectClaims:
    """Build SubjectClaims strictly from trusted server-side session & provider.

    Fail-closed by default: when ``clearance_provider`` is unset, unconfigured,
    unavailable, or has no record for the user, ``claims_valid=False`` and
    ``clearance_rank=0`` are returned (never silently escalating to
    ``CLEARANCE_PUBLICO``). Only an explicit
    ``allow_unconfigured_public_baseline=True`` permits PUBLICO-only legacy
    fallback for ``None``/``UNCONFIGURED`` providers (never for errors or
    classified resources).
    """
    is_tech_admin: bool | None = True if role_id == "administrator" else False
    clearance_rank: int | str = 0
    compartments: tuple[CompartmentGrant, ...] = ()
    claims_valid = False

    if clearance_provider is None:
        if allow_unconfigured_public_baseline:
            clearance_rank = CLEARANCE_PUBLICO
            claims_valid = True
    else:
        load_with_session_fn = getattr(clearance_provider, "load_with_session", None)
        load_fn = getattr(clearance_provider, "load", None)
        if callable(load_with_session_fn) and db_session is not None:
            try:
                loaded = load_with_session_fn(db_session, str(user_id), str(role_id))
            except Exception:
                loaded = None
        elif callable(load_fn):
            try:
                loaded = load_fn(str(user_id), str(role_id))
            except Exception:
                loaded = None
        else:
            loaded = None

        if callable(load_with_session_fn) or callable(load_fn):
            if isinstance(loaded, ClearanceLoadResult):
                if loaded.is_usable and loaded.clearance_rank is not None:
                    parsed_rank = parse_clearance_rank(loaded.clearance_rank)
                    if parsed_rank is not None and (
                        loaded.is_technical_admin is None
                        or isinstance(loaded.is_technical_admin, bool)
                    ):
                        clearance_rank = parsed_rank
                        compartments = tuple(loaded.compartments)
                        is_tech_admin = (role_id == "administrator") or bool(
                            loaded.is_technical_admin
                        )
                        claims_valid = True
                elif (
                    loaded.status == ClearanceProviderStatus.UNCONFIGURED
                    and allow_unconfigured_public_baseline
                ):
                    clearance_rank = CLEARANCE_PUBLICO
                    claims_valid = True
        else:
            try:
                provided = clearance_provider(str(user_id), str(role_id))
            except Exception:
                provided = None
            if provided is None:
                if allow_unconfigured_public_baseline:
                    clearance_rank = CLEARANCE_PUBLICO
                    claims_valid = True
            elif isinstance(provided, (tuple, list)) and len(provided) == 3:
                prov_rank, prov_compartments, prov_is_admin = provided
                parsed_rank = parse_clearance_rank(prov_rank)
                if (
                    parsed_rank is not None
                    and isinstance(prov_compartments, (tuple, list))
                    and (prov_is_admin is None or isinstance(prov_is_admin, bool))
                ):
                    clearance_rank = parsed_rank
                    compartments = tuple(prov_compartments)
                    is_tech_admin = (role_id == "administrator") or bool(prov_is_admin)
                    claims_valid = True

    return SubjectClaims(
        user_id=str(user_id),
        role_id=str(role_id),
        clearance_rank=clearance_rank,
        compartments=compartments,
        active=active,
        is_technical_admin=is_tech_admin,
        token_expires_at_utc=token_expires_at_utc,
        claims_valid=claims_valid,
    )


def _sanitized_authz_detail(
    resource: ResourceAttributes | None,
    decision: AccessDecision,
    correlation_id: str | None = None,
) -> str:
    payload = {
        "resource_id": resource.resource_id if resource else "unregistered",
        "permission": resource.required_permission if resource else None,
        "reason_code": decision.reason_code,
        "subject_role": decision.subject_role,
        "effective_clearance_rank": decision.effective_clearance_rank,
        "required_clearance_rank": decision.required_clearance_rank,
        "matched_compartments": list(decision.matched_compartments),
        "expired_compartments": list(decision.expired_compartments),
        "revoked_compartments": list(decision.revoked_compartments),
        "correlation_id": correlation_id,
    }
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def _emit_audit_fail_closed(
    audit_writer: AuditWriter,
    event: str,
    actor: str,
    outcome: str,
    ip: str,
    detail: str,
) -> None:
    try:
        audit_writer(event, actor, outcome, ip, detail)
    except Exception as exc:
        raise PolicyAuditError("Falha ao registar auditoria obrigatória.") from exc


def enforce_policy(
    *,
    subject: SubjectClaims | None,
    resource: ResourceAttributes | None,
    actor: str,
    ip: str,
    audit_writer: AuditWriter,
    policy_config: TrustedPolicyConfig | None = None,
    role_matrix: Mapping[str, tuple[str, list[str] | tuple[str, ...]]] | None = None,
    now_utc: datetime | str | None = None,
    correlation_id: str | None = None,
    audit_on_allow: bool = True,
) -> AccessDecision:
    """Central PEP evaluation with mandatory fail-closed auditing."""
    now_value = datetime.now(timezone.utc) if now_utc is None else now_utc
    cfg = policy_config if policy_config is not None else TrustedPolicyConfig.from_env()

    if resource is None:
        iso_now = (
            now_value.isoformat()
            if isinstance(now_value, datetime)
            else str(now_value)
        )
        decision = AccessDecision(
            allowed=False,
            reason_code="DENY_UNREGISTERED_RESOURCE_POLICY",
            evaluated_at_utc=iso_now,
            subject_role=subject.role_id if isinstance(subject, SubjectClaims) else None,
            effective_clearance_rank=None,
            required_clearance_rank=None,
            matched_compartments=(),
            expired_compartments=(),
            revoked_compartments=(),
            checks={"valid_resource": False},
        )
        _emit_audit_fail_closed(
            audit_writer,
            "ACCESS_DENIED",
            actor,
            "DENIED",
            ip,
            _sanitized_authz_detail(None, decision, correlation_id),
        )
        raise PolicyDeniedError(decision)

    if subject is None:
        iso_now = (
            now_value.isoformat()
            if isinstance(now_value, datetime)
            else str(now_value)
        )
        decision = AccessDecision(
            allowed=False,
            reason_code="DENY_MISSING_SUBJECT_CLAIMS",
            evaluated_at_utc=iso_now,
            subject_role=None,
            effective_clearance_rank=None,
            required_clearance_rank=parse_clearance_rank(resource.clearance_rank),
            matched_compartments=(),
            expired_compartments=(),
            revoked_compartments=(),
            checks={"valid_claims": False},
        )
        _emit_audit_fail_closed(
            audit_writer,
            "ACCESS_DENIED",
            actor,
            "DENIED",
            ip,
            _sanitized_authz_detail(resource, decision, correlation_id),
        )
        raise PolicyDeniedError(decision)

    decision = evaluate_access(
        subject,
        resource,
        now_utc=now_value,
        role_matrix=role_matrix,
        authorized_break_glass_grantors=cfg.authorized_break_glass_grantors,
    )
    if not decision.allowed:
        _emit_audit_fail_closed(
            audit_writer,
            "ACCESS_DENIED",
            actor,
            "DENIED",
            ip,
            _sanitized_authz_detail(resource, decision, correlation_id),
        )
        raise PolicyDeniedError(decision)

    if audit_on_allow:
        _emit_audit_fail_closed(
            audit_writer,
            "ACCESS_ALLOWED",
            actor,
            "ALLOWED",
            ip,
            _sanitized_authz_detail(resource, decision, correlation_id),
        )
    return decision


def enforce_tear_line_projection(
    record: Mapping[str, Any],
    *,
    origin_classification: int | str,
    target_classification: int | str,
    release_authority: str,
    actor: str,
    ip: str,
    audit_writer: AuditWriter,
    policy_config: TrustedPolicyConfig | None = None,
    allowed_fields: Iterable[str] | None = None,
    redact_fields: Iterable[str] = (),
    field_classifications: Mapping[str, int | str] | None = None,
    correlation_id: str | None = None,
    parent_correlation_id: str | None = None,
    is_synthetic: bool = False,
    projected_at_utc: datetime | str | None = None,
) -> TearLineProjection:
    """Execute tear-line projection against trusted server authorities with fail-closed audit."""
    cfg = policy_config if policy_config is not None else TrustedPolicyConfig.from_env()
    try:
        projection = project_tear_line(
            record,
            origin_classification=origin_classification,
            target_classification=target_classification,
            release_authority=release_authority,
            authorized_authorities=cfg.authorized_release_authorities,
            allowed_fields=allowed_fields,
            redact_fields=redact_fields,
            field_classifications=field_classifications,
            correlation_id=correlation_id,
            parent_correlation_id=parent_correlation_id,
            is_synthetic=is_synthetic,
            projected_at_utc=projected_at_utc,
        )
    except ValueError as exc:
        detail = json.dumps(
            {
                "outcome": "DENIED",
                "reason": str(exc),
                "origin_classification": str(origin_classification),
                "target_classification": str(target_classification),
                "correlation_id": correlation_id,
                "parent_correlation_id": parent_correlation_id,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        _emit_audit_fail_closed(audit_writer, "TEAR_LINE_DENIED", actor, "DENIED", ip, detail)
        raise

    detail = json.dumps(
        {
            "correlation_id": projection.correlation_id,
            "parent_correlation_id": projection.parent_correlation_id,
            "origin_classification": projection.origin_classification,
            "target_classification": projection.target_classification,
            "release_authority": projection.release_authority,
            "redacted_fields": list(projection.redacted_fields),
            "is_synthetic": projection.is_synthetic,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    _emit_audit_fail_closed(audit_writer, "TEAR_LINE_PROJECTED", actor, "ALLOWED", ip, detail)
    return projection
