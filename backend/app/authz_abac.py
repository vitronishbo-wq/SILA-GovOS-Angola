"""Pure ABAC/MAC authorization evaluator (stdlib only, fail-closed).

Combines:
- RBAC role permissions from ``app.security.ROLE_MATRIX``
- Hierarchical clearance scale (1=PUBLICO, 2=RESERVADO, 3=SECRETO, 4=ULTRASSECRETO)
- Mandatory ALL active compartments policy (no permissive bypass)
- Automatic expiration, revocation, and hardened break-glass validation
- Separation of duties (technical admins receive no implicit classified read)
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import IntEnum
from typing import Any, Final

from app.security import ROLE_MATRIX

CLEARANCE_PUBLICO: Final[int] = 1
CLEARANCE_RESERVADO: Final[int] = 2
CLEARANCE_SECRETO: Final[int] = 3
CLEARANCE_ULTRASSECRETO: Final[int] = 4

MIN_BREAK_GLASS_REASON_LEN: Final[int] = 4


class ClearanceLevel(IntEnum):
    """Canonical MAC clearance ranks."""

    PUBLICO = CLEARANCE_PUBLICO
    RESERVADO = CLEARANCE_RESERVADO
    SECRETO = CLEARANCE_SECRETO
    ULTRASSECRETO = CLEARANCE_ULTRASSECRETO


CLEARANCE_LABELS: Final[dict[int, str]] = {
    ClearanceLevel.PUBLICO.value: "PUBLICO",
    ClearanceLevel.RESERVADO.value: "RESERVADO",
    ClearanceLevel.SECRETO.value: "SECRETO",
    ClearanceLevel.ULTRASSECRETO.value: "ULTRASSECRETO",
}

_LABEL_TO_RANK: Final[dict[str, int]] = {
    label: rank for rank, label in CLEARANCE_LABELS.items()
}

COMPARTMENT_CODE_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Z0-9][A-Z0-9_\-]{1,63}$"
)


def parse_clearance_rank(value: Any) -> int | None:
    """Strictly parse a clearance rank (1..4) or canonical label. Rejects bools."""
    if isinstance(value, bool):
        return None
    if isinstance(value, ClearanceLevel):
        return int(value)
    if isinstance(value, int):
        return value if value in CLEARANCE_LABELS else None
    if isinstance(value, str):
        cleaned = value.strip().upper()
        if cleaned in _LABEL_TO_RANK:
            return _LABEL_TO_RANK[cleaned]
    return None


def clearance_label(rank: int) -> str:
    """Return canonical Portuguese label for a validated clearance rank."""
    return CLEARANCE_LABELS[rank]


def parse_utc_datetime(value: Any) -> datetime | None:
    """Strictly parse a timezone-aware UTC datetime or ISO-8601 UTC string."""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return None
        offset = value.utcoffset()
        if offset is None or offset.total_seconds() != 0:
            return None
        return value.astimezone(timezone.utc)
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return None
        try:
            parsed = datetime.fromisoformat(cleaned)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            return None
        offset = parsed.utcoffset()
        if offset is None or offset.total_seconds() != 0:
            return None
        return parsed.astimezone(timezone.utc)
    return None


def _normalize_compartment_code(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().upper()
    if not COMPARTMENT_CODE_RE.match(cleaned):
        return None
    return cleaned


def _is_non_blank_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _normalize_user_id_set(values: Iterable[str] | None) -> frozenset[str] | None:
    if values is None:
        return None
    if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        return frozenset()
    result: set[str] = set()
    for item in values:
        if isinstance(item, str) and item.strip():
            result.add(item.strip().lower())
    return frozenset(result)


@dataclass(frozen=True, slots=True)
class CompartmentGrant:
    """Immutable compartment clearance assignment with optional expiration/revocation."""

    compartment_code: str
    granted_at_utc: datetime | str
    expires_at_utc: datetime | str | None = None
    revoked_at_utc: datetime | str | None = None
    is_break_glass: bool = False
    granted_by_user_id: str | None = None
    reason_ref: str | None = None


@dataclass(frozen=True, slots=True)
class SubjectClaims:
    """Caller identity and clearance claims supplied to the pure ABAC evaluator."""

    user_id: str
    role_id: str
    clearance_rank: int | str
    compartments: tuple[CompartmentGrant, ...] = ()
    active: bool = True
    is_technical_admin: bool | None = None
    token_expires_at_utc: datetime | str | None = None
    claims_valid: bool = True


@dataclass(frozen=True, slots=True)
class ResourceAttributes:
    """Target resource security classification and mandatory compartment constraints.

    All compartments listed in ``required_compartments`` must be active and
    authorized. Setting ``require_all_compartments=False`` is rejected fail-closed.
    """

    resource_id: str
    required_permission: str
    clearance_rank: int | str
    required_compartments: tuple[str, ...] = ()
    require_all_compartments: bool = True


@dataclass(frozen=True, slots=True)
class AccessDecision:
    """Deterministic fail-closed authorization decision record."""

    allowed: bool
    reason_code: str
    evaluated_at_utc: str
    subject_role: str | None
    effective_clearance_rank: int | None
    required_clearance_rank: int | None
    matched_compartments: tuple[str, ...]
    expired_compartments: tuple[str, ...]
    revoked_compartments: tuple[str, ...]
    checks: dict[str, bool]

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason_code": self.reason_code,
            "evaluated_at_utc": self.evaluated_at_utc,
            "subject_role": self.subject_role,
            "effective_clearance_rank": self.effective_clearance_rank,
            "required_clearance_rank": self.required_clearance_rank,
            "matched_compartments": list(self.matched_compartments),
            "expired_compartments": list(self.expired_compartments),
            "revoked_compartments": list(self.revoked_compartments),
            "checks": dict(self.checks),
        }


def _deny(
    reason_code: str,
    evaluated_at_utc: str,
    *,
    subject_role: str | None = None,
    effective_clearance_rank: int | None = None,
    required_clearance_rank: int | None = None,
    matched_compartments: tuple[str, ...] = (),
    expired_compartments: tuple[str, ...] = (),
    revoked_compartments: tuple[str, ...] = (),
    checks: dict[str, bool] | None = None,
) -> AccessDecision:
    return AccessDecision(
        allowed=False,
        reason_code=reason_code,
        evaluated_at_utc=evaluated_at_utc,
        subject_role=subject_role,
        effective_clearance_rank=effective_clearance_rank,
        required_clearance_rank=required_clearance_rank,
        matched_compartments=matched_compartments,
        expired_compartments=expired_compartments,
        revoked_compartments=revoked_compartments,
        checks=dict(checks or {}),
    )


def _classify_compartments(
    grants: Iterable[CompartmentGrant],
    now_utc: datetime | str,
    *,
    subject_user_id: str | None = None,
    authorized_break_glass_grantors: Iterable[str] | None = None,
) -> tuple[frozenset[str], frozenset[str], frozenset[str], frozenset[str]]:
    """Classify compartment grants at ``now_utc``.

    Returns ``(active, expired, revoked, invalid_break_glass)``.
    Malformed, inconsistent, self-granted, or unverified break-glass entries
    are never added to ``active`` (fail-closed).
    """
    now_dt = parse_utc_datetime(now_utc)
    if now_dt is None:
        return frozenset(), frozenset(), frozenset(), frozenset()

    normalized_subject = (
        subject_user_id.strip().lower()
        if isinstance(subject_user_id, str) and subject_user_id.strip()
        else None
    )
    allowed_grantors = _normalize_user_id_set(authorized_break_glass_grantors)

    active: set[str] = set()
    expired: set[str] = set()
    revoked: set[str] = set()
    invalid_bg: set[str] = set()

    for grant in grants:
        if not isinstance(grant, CompartmentGrant):
            continue
        code = _normalize_compartment_code(grant.compartment_code)
        if code is None:
            continue
        if not isinstance(grant.is_break_glass, bool):
            continue

        # Explicit blank grantor is malformed and rejected on all grants.
        if grant.granted_by_user_id is not None and not _is_non_blank_str(
            grant.granted_by_user_id
        ):
            if grant.is_break_glass:
                invalid_bg.add(code)
            continue

        norm_grantor = (
            grant.granted_by_user_id.strip().lower()
            if isinstance(grant.granted_by_user_id, str)
            else None
        )

        # Case-insensitive self-grant prohibition across all grants.
        if (
            normalized_subject is not None
            and norm_grantor is not None
            and norm_grantor == normalized_subject
        ):
            if grant.is_break_glass:
                invalid_bg.add(code)
            continue

        granted_dt = parse_utc_datetime(grant.granted_at_utc)
        if granted_dt is None or granted_dt > now_dt:
            continue

        if grant.revoked_at_utc is not None:
            revoked_dt = parse_utc_datetime(grant.revoked_at_utc)
            if revoked_dt is None or revoked_dt < granted_dt or revoked_dt <= now_dt:
                revoked.add(code)
                continue

        if grant.is_break_glass:
            # Break-glass requires distinct authorized grantor, justification, and verifiable expiry.
            if (
                norm_grantor is None
                or normalized_subject is None
                or allowed_grantors is None
                or norm_grantor not in allowed_grantors
            ):
                invalid_bg.add(code)
                continue
            if (
                not isinstance(grant.reason_ref, str)
                or len(grant.reason_ref.strip()) < MIN_BREAK_GLASS_REASON_LEN
            ):
                invalid_bg.add(code)
                continue
            if grant.expires_at_utc is None:
                invalid_bg.add(code)
                continue

        if grant.expires_at_utc is not None:
            expires_dt = parse_utc_datetime(grant.expires_at_utc)
            if expires_dt is None or expires_dt <= granted_dt or now_dt >= expires_dt:
                expired.add(code)
                continue

        active.add(code)

    # An active, valid grant supersedes older expired/revoked/invalid historical rows.
    expired -= active
    revoked -= active
    invalid_bg -= active
    return (
        frozenset(active),
        frozenset(expired),
        frozenset(revoked),
        frozenset(invalid_bg),
    )


def resolve_active_compartments(
    grants: Iterable[CompartmentGrant],
    now_utc: datetime | str,
    *,
    subject_user_id: str | None = None,
    authorized_break_glass_grantors: Iterable[str] | None = None,
) -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """Classify compartment grants at ``now_utc``.

    Returns ``(active, expired, revoked)``. Invalid, malformed, self-granted,
    or unverified break-glass entries are never added to ``active`` (fail-closed).
    """
    active, expired, revoked, _ = _classify_compartments(
        grants,
        now_utc,
        subject_user_id=subject_user_id,
        authorized_break_glass_grantors=authorized_break_glass_grantors,
    )
    return active, expired, revoked


def evaluate_access(
    subject: SubjectClaims,
    resource: ResourceAttributes,
    now_utc: datetime | str | None = None,
    *,
    role_matrix: Mapping[str, tuple[str, list[str] | tuple[str, ...]]] | None = None,
    authorized_break_glass_grantors: Iterable[str] | None = None,
) -> AccessDecision:
    """Evaluate RBAC + MAC clearance + ALL required compartments + SoD.

    Fail-closed on any missing, invalid, malformed, inconsistent, or expired
    claim/timestamp, and rejects any permissive compartment bypass option.
    """
    checks: dict[str, bool] = {
        "valid_clock": False,
        "valid_claims": False,
        "valid_resource": False,
        "rbac": False,
        "separation_of_duties": False,
        "clearance_rank": False,
        "compartments": False,
    }

    now_dt = (
        datetime.now(timezone.utc)
        if now_utc is None
        else parse_utc_datetime(now_utc)
    )
    if now_dt is None:
        return _deny("DENY_INVALID_CLOCK", "", checks=checks)
    evaluated_iso = now_dt.isoformat()
    checks["valid_clock"] = True

    if not isinstance(subject, SubjectClaims):
        return _deny("DENY_INVALID_SUBJECT_CLAIMS", evaluated_iso, checks=checks)
    if not isinstance(subject.claims_valid, bool) or not subject.claims_valid:
        return _deny("DENY_INVALID_SUBJECT_CLAIMS", evaluated_iso, checks=checks)
    if not isinstance(subject.active, bool) or not subject.active:
        return _deny("DENY_SUBJECT_INACTIVE", evaluated_iso, checks=checks)
    if not _is_non_blank_str(subject.user_id) or not _is_non_blank_str(subject.role_id):
        return _deny("DENY_INVALID_SUBJECT_CLAIMS", evaluated_iso, checks=checks)

    role_id = subject.role_id.strip()
    if subject.is_technical_admin is not None and not isinstance(
        subject.is_technical_admin, bool
    ):
        return _deny(
            "DENY_INVALID_SUBJECT_CLAIMS",
            evaluated_iso,
            subject_role=role_id,
            checks=checks,
        )

    # Claims expiration is mandatory (fail-closed when missing).
    if subject.token_expires_at_utc is None:
        return _deny(
            "DENY_MISSING_CLAIMS_EXPIRY",
            evaluated_iso,
            subject_role=role_id,
            checks=checks,
        )
    token_exp = parse_utc_datetime(subject.token_expires_at_utc)
    if token_exp is None:
        return _deny(
            "DENY_INVALID_SUBJECT_CLAIMS",
            evaluated_iso,
            subject_role=role_id,
            checks=checks,
        )
    if now_dt >= token_exp:
        return _deny(
            "DENY_CLAIMS_EXPIRED",
            evaluated_iso,
            subject_role=role_id,
            checks=checks,
        )

    subject_rank = parse_clearance_rank(subject.clearance_rank)
    if subject_rank is None:
        return _deny(
            "DENY_INVALID_SUBJECT_CLAIMS",
            evaluated_iso,
            subject_role=role_id,
            checks=checks,
        )

    if not isinstance(subject.compartments, (tuple, list)):
        return _deny(
            "DENY_INVALID_SUBJECT_CLAIMS",
            evaluated_iso,
            subject_role=role_id,
            effective_clearance_rank=subject_rank,
            checks=checks,
        )
    checks["valid_claims"] = True

    if not isinstance(resource, ResourceAttributes):
        return _deny(
            "DENY_INVALID_RESOURCE_CLAIMS",
            evaluated_iso,
            subject_role=role_id,
            effective_clearance_rank=subject_rank,
            checks=checks,
        )
    if not _is_non_blank_str(resource.resource_id) or not _is_non_blank_str(
        resource.required_permission
    ):
        return _deny(
            "DENY_INVALID_RESOURCE_CLAIMS",
            evaluated_iso,
            subject_role=role_id,
            effective_clearance_rank=subject_rank,
            checks=checks,
        )
    if not isinstance(resource.require_all_compartments, bool):
        return _deny(
            "DENY_INVALID_RESOURCE_CLAIMS",
            evaluated_iso,
            subject_role=role_id,
            effective_clearance_rank=subject_rank,
            checks=checks,
        )
    if not resource.require_all_compartments:
        return _deny(
            "DENY_PERMISSIVE_POLICY_FORBIDDEN",
            evaluated_iso,
            subject_role=role_id,
            effective_clearance_rank=subject_rank,
            checks=checks,
        )

    required_rank = parse_clearance_rank(resource.clearance_rank)
    if required_rank is None:
        return _deny(
            "DENY_INVALID_RESOURCE_CLAIMS",
            evaluated_iso,
            subject_role=role_id,
            effective_clearance_rank=subject_rank,
            checks=checks,
        )

    if not isinstance(resource.required_compartments, (tuple, list)):
        return _deny(
            "DENY_INVALID_RESOURCE_CLAIMS",
            evaluated_iso,
            subject_role=role_id,
            effective_clearance_rank=subject_rank,
            required_clearance_rank=required_rank,
            checks=checks,
        )

    required_compartments: set[str] = set()
    for raw_code in resource.required_compartments:
        norm = _normalize_compartment_code(raw_code)
        if norm is None:
            return _deny(
                "DENY_INVALID_RESOURCE_CLAIMS",
                evaluated_iso,
                subject_role=role_id,
                effective_clearance_rank=subject_rank,
                required_clearance_rank=required_rank,
                checks=checks,
            )
        required_compartments.add(norm)
    checks["valid_resource"] = True

    # 1. RBAC permission check against ROLE_MATRIX
    matrix = ROLE_MATRIX if role_matrix is None else role_matrix
    if not isinstance(matrix, Mapping):
        return _deny(
            "DENY_INVALID_ROLE_MATRIX",
            evaluated_iso,
            subject_role=role_id,
            effective_clearance_rank=subject_rank,
            required_clearance_rank=required_rank,
            checks=checks,
        )
    role_entry = matrix.get(role_id)
    if role_entry is None:
        return _deny(
            "DENY_UNKNOWN_ROLE",
            evaluated_iso,
            subject_role=role_id,
            effective_clearance_rank=subject_rank,
            required_clearance_rank=required_rank,
            checks=checks,
        )
    if (
        not isinstance(role_entry, (tuple, list))
        or len(role_entry) != 2
        or not isinstance(role_entry[1], (list, tuple, set, frozenset))
    ):
        return _deny(
            "DENY_INVALID_ROLE_MATRIX",
            evaluated_iso,
            subject_role=role_id,
            effective_clearance_rank=subject_rank,
            required_clearance_rank=required_rank,
            checks=checks,
        )
    _, permissions = role_entry
    required_permission = resource.required_permission.strip()
    if required_permission not in permissions:
        return _deny(
            "DENY_RBAC_PERMISSION",
            evaluated_iso,
            subject_role=role_id,
            effective_clearance_rank=subject_rank,
            required_clearance_rank=required_rank,
            checks=checks,
        )
    checks["rbac"] = True

    # 2. Separation of duties: technical admins have no implicit classified read
    is_tech_admin = (role_id == "administrator") or bool(subject.is_technical_admin)
    if is_tech_admin and required_rank >= CLEARANCE_RESERVADO:
        return _deny(
            "DENY_SOD_TECHNICAL_ADMIN",
            evaluated_iso,
            subject_role=role_id,
            effective_clearance_rank=subject_rank,
            required_clearance_rank=required_rank,
            checks=checks,
        )
    checks["separation_of_duties"] = True

    # 3. MAC clearance_rank check
    if subject_rank < required_rank:
        return _deny(
            "DENY_INSUFFICIENT_CLEARANCE",
            evaluated_iso,
            subject_role=role_id,
            effective_clearance_rank=subject_rank,
            required_clearance_rank=required_rank,
            checks=checks,
        )
    checks["clearance_rank"] = True

    # 4. Mandatory ALL active compartments (automatic expiry, revocation, break-glass verification)
    active, expired, revoked, invalid_bg = _classify_compartments(
        subject.compartments,
        now_dt,
        subject_user_id=subject.user_id,
        authorized_break_glass_grantors=authorized_break_glass_grantors,
    )
    matched = tuple(sorted(active & required_compartments))
    expired_relevant = tuple(sorted(expired & required_compartments))
    revoked_relevant = tuple(sorted(revoked & required_compartments))
    invalid_bg_relevant = tuple(sorted(invalid_bg & required_compartments))

    if required_compartments:
        missing = required_compartments - active
        if missing:
            if invalid_bg_relevant:
                reason = "DENY_INVALID_BREAK_GLASS"
            elif revoked_relevant:
                reason = "DENY_COMPARTMENT_REVOKED"
            elif expired_relevant:
                reason = "DENY_COMPARTMENT_EXPIRED"
            else:
                reason = "DENY_COMPARTMENT_MISSING"
            return _deny(
                reason,
                evaluated_iso,
                subject_role=role_id,
                effective_clearance_rank=subject_rank,
                required_clearance_rank=required_rank,
                matched_compartments=matched,
                expired_compartments=expired_relevant,
                revoked_compartments=revoked_relevant,
                checks=checks,
            )
    checks["compartments"] = True

    return AccessDecision(
        allowed=True,
        reason_code="ALLOW",
        evaluated_at_utc=evaluated_iso,
        subject_role=role_id,
        effective_clearance_rank=subject_rank,
        required_clearance_rank=required_rank,
        matched_compartments=matched,
        expired_compartments=expired_relevant,
        revoked_compartments=revoked_relevant,
        checks=checks,
    )
