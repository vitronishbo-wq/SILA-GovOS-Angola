from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any
from sqlalchemy import (
    BigInteger,
    Boolean,
    CHAR,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Role(Base):
    __tablename__ = "roles"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    label: Mapped[str] = mapped_column(String(120), nullable=False)
    permissions: Mapped[list["RolePermission"]] = relationship(
        back_populates="role", cascade="all, delete-orphan"
    )


class RolePermission(Base):
    __tablename__ = "role_permissions"
    __table_args__ = (UniqueConstraint("role_id", "permission", name="uq_role_permission"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), nullable=False)
    permission: Mapped[str] = mapped_column(String(64), nullable=False)

    role: Mapped[Role] = relationship(back_populates="permissions")


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    identifier: Mapped[str] = mapped_column(String(120), unique=True, index=True, nullable=False)
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id"), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    password_salt: Mapped[str] = mapped_column(String(64), nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class UserSession(Base):
    __tablename__ = "sessions"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    __table_args__ = (
        CheckConstraint("outcome IN ('ALLOWED', 'DENIED', 'INFO')", name="chk_audit_events_outcome"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True, nullable=False)
    event: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    actor: Mapped[str] = mapped_column(String(120), index=True, nullable=False)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown")
    detail: Mapped[str] = mapped_column(Text, nullable=False)


class MetadataRecord(Base):
    __tablename__ = "metadata_records"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    record_key: Mapped[str] = mapped_column(String(120), index=True, nullable=False)
    version: Mapped[int] = mapped_column(default=1, nullable=False)
    entity_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    entity_ref: Mapped[str] = mapped_column(String(120), index=True, nullable=False)
    provenance: Mapped[str] = mapped_column(String(160), nullable=False)
    source_ref: Mapped[str] = mapped_column(String(160), nullable=False)
    window_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True, nullable=True)
    window_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True, nullable=True)
    tags_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    attributes_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    archived: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    created_by: Mapped[str] = mapped_column(String(120), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_by: Mapped[str] = mapped_column(String(120), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class MetadataVersion(Base):
    __tablename__ = "metadata_versions"
    __table_args__ = (UniqueConstraint("record_id", "version", name="uq_metadata_record_version"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    record_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("metadata_records.id", ondelete="CASCADE"), index=True, nullable=False)
    version: Mapped[int] = mapped_column(nullable=False)
    change_type: Mapped[str] = mapped_column(String(24), nullable=False)
    snapshot_json: Mapped[str] = mapped_column(Text, nullable=False)
    changed_by: Mapped[str] = mapped_column(String(120), nullable=False)
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class TaskJob(Base):
    __tablename__ = "task_jobs"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    job_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(24), index=True, nullable=False)
    progress: Mapped[int] = mapped_column(default=0, nullable=False)
    created_by: Mapped[str] = mapped_column(String(120), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    result_json: Mapped[str | None] = mapped_column(Text, nullable=True)


# ---------------------------------------------------------------------------
# Incremental schema 0007_media_assets_persistence (active in versions/)
# Strictly aligned with backend/alembic/versions/0007_media_assets_persistence.py
# All foreign keys use ON DELETE RESTRICT. Zero TEXT[] / ARRAY / CASCADE.
# ---------------------------------------------------------------------------


class MediaAssetModel(Base):
    __tablename__ = "media_assets"
    __table_args__ = (
        CheckConstraint("asset_id ~ '^asset-[a-f0-9]{16,64}$'", name="chk_media_assets_id_format"),
        CheckConstraint("length(btrim(filename)) > 0", name="chk_media_assets_filename_nonempty"),
        CheckConstraint(
            "media_kind IN ('PDF','IMAGE','audio','VIDEO')",
            name="chk_media_assets_kind",
        ),
        CheckConstraint(
            "asset_origin IN ('ORIGINAL','SYNTHETIC')",
            name="chk_media_assets_origin",
        ),
        CheckConstraint(
            "storage_status IN ('PERSISTED','EPHEMERAL','FAILED')",
            name="chk_media_assets_storage_status",
        ),
        CheckConstraint(
            "length(btrim(storage_backend)) > 0",
            name="chk_media_assets_storage_backend_nonempty",
        ),
        CheckConstraint("sha256 ~ '^[a-f0-9]{64}$'", name="chk_media_assets_sha256_format"),
        CheckConstraint("byte_size > 0", name="chk_media_assets_byte_size_positive"),
        CheckConstraint(
            "object_key IS NULL OR object_key = substring(sha256, 1, 2) || '/' || sha256",
            name="chk_media_assets_object_key_cas",
        ),
        CheckConstraint(
            "storage_status <> 'PERSISTED' OR (object_key IS NOT NULL AND read_back_verified = TRUE)",
            name="chk_media_assets_persisted_verified",
        ),
        CheckConstraint(
            "processing_status IN ("
            "'RECEIVED','STORED','COMPLETED','PARTIAL',"
            "'UNAVAILABLE','NOT_CONFIGURED','FAILED','COMPENSATED'"
            ")",
            name="chk_media_assets_processing_status",
        ),
        CheckConstraint(
            "extraction_status IN ('COMPLETED','PARTIAL','UNAVAILABLE','NOT_CONFIGURED','FAILED')",
            name="chk_media_assets_extraction_status",
        ),
        CheckConstraint(
            "ocr_status IS NULL OR ocr_status IN ('COMPLETED','PARTIAL','UNAVAILABLE','NOT_CONFIGURED','FAILED')",
            name="chk_media_assets_ocr_status",
        ),
        CheckConstraint(
            "transcription_status IS NULL OR transcription_status IN ('COMPLETED','PARTIAL','UNAVAILABLE','NOT_CONFIGURED','FAILED')",
            name="chk_media_assets_transcription_status",
        ),
        CheckConstraint(
            "extractor_mode IN ('REAL','DEMO','NONE')",
            name="chk_media_assets_extractor_mode",
        ),
        CheckConstraint("classification_rank BETWEEN 1 AND 4", name="chk_media_assets_classification_rank"),
        CheckConstraint(
            "is_synthetic = (asset_origin = 'SYNTHETIC')",
            name="chk_media_assets_synthetic_origin",
        ),
        CheckConstraint("promotion_allowed = FALSE", name="chk_media_assets_promotion_blocked"),
        CheckConstraint("jsonb_typeof(provenance_json) = 'object'", name="chk_media_assets_provenance_object"),
        CheckConstraint(
            "jsonb_typeof(technical_metadata_json) = 'object'",
            name="chk_media_assets_technical_object",
        ),
        CheckConstraint("length(btrim(created_by_actor)) > 0", name="chk_media_assets_actor_nonempty"),
        CheckConstraint("isfinite(received_at_utc)", name="chk_media_assets_received_finite"),
        CheckConstraint(
            "isfinite(updated_at_utc) AND updated_at_utc >= received_at_utc",
            name="chk_media_assets_updated_after_received",
        ),
        CheckConstraint(
            "finished_at_utc IS NULL OR (isfinite(finished_at_utc) AND finished_at_utc >= received_at_utc)",
            name="chk_media_assets_finished_after_received",
        ),
        UniqueConstraint("sha256", name="uq_media_assets_sha256"),
        ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_media_assets_created_by_user",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["job_id"],
            ["task_jobs.id"],
            name="fk_media_assets_job",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["received_audit_event_id"],
            ["audit_events.id"],
            name="fk_media_assets_received_audit",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["stored_audit_event_id"],
            ["audit_events.id"],
            name="fk_media_assets_stored_audit",
            ondelete="RESTRICT",
        ),
        Index("ix_media_assets_status_received", "storage_status", text("received_at_utc DESC")),
        Index("ix_media_assets_processing_status", "processing_status"),
        Index("ix_media_assets_classification_rank", "classification_rank"),
        Index("ix_media_assets_job_id", "job_id"),
    )

    asset_id: Mapped[str] = mapped_column(String(80), primary_key=True)
    filename: Mapped[str] = mapped_column(String(220), nullable=False)
    media_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    asset_origin: Mapped[str] = mapped_column(String(16), nullable=False)
    storage_status: Mapped[str] = mapped_column(String(16), nullable=False)
    storage_backend: Mapped[str] = mapped_column(String(64), nullable=False)
    object_key: Mapped[str | None] = mapped_column(String(128), nullable=True)
    sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    byte_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    mime_verified: Mapped[str | None] = mapped_column(String(128), nullable=True)
    read_back_verified: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"), nullable=False
    )
    processing_status: Mapped[str] = mapped_column(String(24), nullable=False)
    extraction_status: Mapped[str] = mapped_column(String(24), nullable=False)
    ocr_status: Mapped[str | None] = mapped_column(String(24), nullable=True)
    transcription_status: Mapped[str | None] = mapped_column(String(24), nullable=True)
    extractor_mode: Mapped[str] = mapped_column(String(16), nullable=False)
    extractor_name: Mapped[str] = mapped_column(String(80), nullable=False)
    extractor_version: Mapped[str] = mapped_column(String(40), nullable=False)
    classification_rank: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"), nullable=False
    )
    promotion_allowed: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"), nullable=False
    )
    provenance_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    technical_metadata_json: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, server_default=text("'{}'::jsonb"), nullable=False
    )
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_detail: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_by_actor: Mapped[str] = mapped_column(String(120), nullable=False)
    job_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    received_audit_event_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    stored_audit_event_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    received_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, server_default=text("now()"), nullable=False
    )
    updated_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, server_default=text("now()"), nullable=False
    )
    finished_at_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class MediaAssetCompartmentModel(Base):
    __tablename__ = "media_asset_compartments"
    __table_args__ = (
        CheckConstraint(
            "compartment_code ~ '^[A-Z0-9][A-Z0-9_-]{1,63}$'",
            name="chk_media_asset_comp_code",
        ),
        CheckConstraint(
            "length(btrim(assigned_by_actor)) > 0",
            name="chk_media_asset_comp_actor_nonempty",
        ),
        CheckConstraint("isfinite(assigned_at_utc)", name="chk_media_asset_comp_assigned_finite"),
        ForeignKeyConstraint(
            ["asset_id"],
            ["media_assets.asset_id"],
            name="fk_media_asset_comp_asset",
            ondelete="RESTRICT",
        ),
        Index("ix_media_asset_compartments_code", "compartment_code"),
    )

    asset_id: Mapped[str] = mapped_column(String(80), primary_key=True)
    compartment_code: Mapped[str] = mapped_column(String(64), primary_key=True)
    assigned_by_actor: Mapped[str] = mapped_column(String(120), nullable=False)
    assigned_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, server_default=text("now()"), nullable=False
    )


class MediaAssetAttestationModel(Base):
    __tablename__ = "media_asset_attestations"
    __table_args__ = (
        CheckConstraint(
            "length(btrim(attestor_actor)) > 0",
            name="chk_media_asset_att_actor_nonempty",
        ),
        CheckConstraint("isfinite(recorded_at_utc)", name="chk_media_asset_att_recorded_finite"),
        ForeignKeyConstraint(
            ["asset_id"],
            ["media_assets.asset_id"],
            name="fk_media_asset_att_asset",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["attestor_user_id"],
            ["users.id"],
            name="fk_media_asset_att_user",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["audit_event_id"],
            ["audit_events.id"],
            name="fk_media_asset_att_audit",
            ondelete="RESTRICT",
        ),
        Index("ix_media_asset_attestations_asset", "asset_id", text("recorded_at_utc DESC")),
    )

    attestation_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[str] = mapped_column(String(80), nullable=False)
    attestor_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    attestor_actor: Mapped[str] = mapped_column(String(120), nullable=False)
    note: Mapped[str | None] = mapped_column(String(500), nullable=True)
    audit_event_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    recorded_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, server_default=text("now()"), nullable=False
    )


# ---------------------------------------------------------------------------
# Promoted schema 0006_dossiers_triage (active in versions/)
# Strictly aligned with backend/alembic/versions/0006_dossiers_triage.py
# All foreign keys use ON DELETE RESTRICT. Zero TEXT[] / ARRAY columns.
# ---------------------------------------------------------------------------


class Dossier(Base):
    __tablename__ = "dossiers"
    __table_args__ = (
        CheckConstraint("dossier_id ~ '^[A-Za-z0-9._:-]{1,128}$'", name="chk_dossiers_id_format"),
        CheckConstraint("length(btrim(title)) > 0", name="chk_dossiers_title_nonempty"),
        CheckConstraint("classification_rank BETWEEN 1 AND 4", name="chk_dossiers_classification_rank"),
        CheckConstraint(
            "validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED')",
            name="chk_dossiers_validation_state",
        ),
        CheckConstraint("length(btrim(correlation_id)) > 0", name="chk_dossiers_correlation_id_nonempty"),
        CheckConstraint("isfinite(created_at_utc)", name="chk_dossiers_created_finite"),
        CheckConstraint(
            "isfinite(updated_at_utc) AND updated_at_utc >= created_at_utc",
            name="chk_dossiers_updated_after_created",
        ),
        CheckConstraint(
            "archived_at_utc IS NULL OR (isfinite(archived_at_utc) AND archived_at_utc >= created_at_utc)",
            name="chk_dossiers_archived_after_created",
        ),
        ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_dossiers_created_by_user",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("dossier_id", "is_synthetic", name="uq_dossiers_id_synthetic"),
        Index("ix_dossiers_rank_archived", "classification_rank", "archived_at_utc"),
    )

    dossier_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    title: Mapped[str] = mapped_column(String(280), nullable=False)
    classification_rank: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    validation_state: Mapped[str] = mapped_column(String(24), nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"), nullable=False)
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    created_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, server_default=text("now()"), nullable=False
    )
    updated_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, server_default=text("now()"), nullable=False
    )
    archived_at_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class TriageItem(Base):
    __tablename__ = "triage_items"
    __table_args__ = (
        CheckConstraint("item_id ~ '^[A-Za-z0-9._:-]{1,128}$'", name="chk_triage_items_id_format"),
        CheckConstraint("query_hash ~ '^[0-9a-f]{64}$'", name="chk_triage_items_query_hash"),
        CheckConstraint(
            "triage_status IN ('QUARANTINED','PROMOTED','DISCARDED')",
            name="chk_triage_items_status",
        ),
        CheckConstraint("classification_rank BETWEEN 1 AND 4", name="chk_triage_items_classification_rank"),
        CheckConstraint("isfinite(ingested_at_utc)", name="chk_triage_items_ingested_finite"),
        CheckConstraint(
            "decided_at_utc IS NULL OR (isfinite(decided_at_utc) AND decided_at_utc >= ingested_at_utc)",
            name="chk_triage_items_decided_after_ingested",
        ),
        CheckConstraint(
            "(triage_status = 'QUARANTINED' AND decided_at_utc IS NULL AND decision_by_user_id IS NULL AND promoted_dossier_id IS NULL)"
            " OR (triage_status = 'PROMOTED' AND decided_at_utc IS NOT NULL AND decision_by_user_id IS NOT NULL AND promoted_dossier_id IS NOT NULL)"
            " OR (triage_status = 'DISCARDED' AND decided_at_utc IS NOT NULL AND decision_by_user_id IS NOT NULL AND promoted_dossier_id IS NULL)",
            name="chk_triage_items_lifecycle",
        ),
        CheckConstraint(
            "triage_status <> 'DISCARDED' OR ("
            "jsonb_typeof(payload_json) = 'object'"
            " AND payload_json ?& ARRAY['redacted','reason','redacted_at_utc','original_sha256']"
            " AND payload_json->'redacted' = 'true'::jsonb"
            " AND jsonb_typeof(payload_json->'reason') = 'string'"
            " AND coalesce(payload_json->>'reason', '') = 'DISCARDED_RETENTION_POLICY'"
            " AND jsonb_typeof(payload_json->'redacted_at_utc') = 'string'"
            " AND length(btrim(coalesce(payload_json->>'redacted_at_utc', ''))) > 0"
            " AND jsonb_typeof(payload_json->'original_sha256') = 'string'"
            " AND coalesce(payload_json->>'original_sha256', '') ~ '^[0-9a-f]{64}$'"
            ")",
            name="chk_triage_items_discarded_redacted",
        ),
        ForeignKeyConstraint(
            ["decision_by_user_id"],
            ["users.id"],
            name="fk_triage_items_decision_by_user",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["promoted_dossier_id", "is_synthetic"],
            ["dossiers.dossier_id", "dossiers.is_synthetic"],
            name="fk_triage_items_promoted_dossier_synthetic",
            ondelete="RESTRICT",
        ),
        Index("ix_triage_status_ingested", "triage_status", text("ingested_at_utc DESC")),
        Index("ix_triage_correlation", "correlation_id"),
    )

    item_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    provider_id: Mapped[str] = mapped_column(String(64), nullable=False)
    source_id: Mapped[str] = mapped_column(String(128), nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    query_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    triage_status: Mapped[str] = mapped_column(String(24), nullable=False)
    classification_rank: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"), nullable=False)
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    promoted_dossier_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    decision_by_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    decision_reason: Mapped[str | None] = mapped_column(String(280), nullable=True)
    ingested_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, server_default=text("now()"), nullable=False
    )
    decided_at_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DossierArtifactModel(Base):
    __tablename__ = "dossier_artifacts"
    __table_args__ = (
        CheckConstraint("artifact_id ~ '^[A-Za-z0-9._:-]{1,128}$'", name="chk_dossier_artifacts_id_format"),
        CheckConstraint(
            "bucket IN ('FACT_CONFIRMED','METADATA','UNVERIFIED_CONTENT','SOURCE_UNAVAILABLE')",
            name="chk_dossier_artifacts_bucket",
        ),
        CheckConstraint("classification_rank BETWEEN 1 AND 4", name="chk_dossier_artifacts_classification_rank"),
        CheckConstraint(
            "provenance_date_utc IS NULL OR isfinite(provenance_date_utc)",
            name="chk_dossier_artifacts_provenance_finite",
        ),
        CheckConstraint(
            "validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED')",
            name="chk_dossier_artifacts_validation_state",
        ),
        CheckConstraint("isfinite(created_at_utc)", name="chk_dossier_artifacts_created_finite"),
        ForeignKeyConstraint(
            ["source_triage_item_id"],
            ["triage_items.item_id"],
            name="fk_dossier_artifacts_source_triage_item",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["dossier_id", "is_synthetic"],
            ["dossiers.dossier_id", "dossiers.is_synthetic"],
            name="fk_dossier_artifacts_dossier_synthetic",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "artifact_id",
            "dossier_id",
            "is_synthetic",
            name="uq_dossier_artifacts_id_dossier_synthetic",
        ),
        Index("ix_artifacts_dossier_bucket", "dossier_id", "bucket"),
        Index("ix_artifacts_dossier_rank", "dossier_id", "classification_rank"),
    )

    artifact_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    dossier_id: Mapped[str] = mapped_column(String(128), nullable=False)
    source_triage_item_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    artifact_type: Mapped[str] = mapped_column(String(64), nullable=False)
    bucket: Mapped[str] = mapped_column(String(32), nullable=False)
    classification_rank: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    provenance_date_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    validation_state: Mapped[str] = mapped_column(String(24), nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"), nullable=False)
    summary: Mapped[str] = mapped_column(String(500), nullable=False)
    created_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, server_default=text("now()"), nullable=False
    )


class DossierNode(Base):
    __tablename__ = "dossier_nodes"
    __table_args__ = (
        CheckConstraint("node_id ~ '^[A-Za-z0-9._:-]{1,128}$'", name="chk_dossier_nodes_id_format"),
        CheckConstraint("classification_rank BETWEEN 1 AND 4", name="chk_dossier_nodes_classification_rank"),
        CheckConstraint(
            "provenance_date_utc IS NULL OR isfinite(provenance_date_utc)",
            name="chk_dossier_nodes_provenance_finite",
        ),
        CheckConstraint(
            "validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED')",
            name="chk_dossier_nodes_validation_state",
        ),
        CheckConstraint("isfinite(created_at_utc)", name="chk_dossier_nodes_created_finite"),
        ForeignKeyConstraint(
            ["dossier_id", "is_synthetic"],
            ["dossiers.dossier_id", "dossiers.is_synthetic"],
            name="fk_dossier_nodes_dossier_synthetic",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "node_id",
            "dossier_id",
            "is_synthetic",
            name="uq_dossier_nodes_id_dossier_synthetic",
        ),
        Index("ix_nodes_dossier_type", "dossier_id", "node_type"),
    )

    node_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    dossier_id: Mapped[str] = mapped_column(String(128), nullable=False)
    label: Mapped[str] = mapped_column(String(200), nullable=False)
    node_type: Mapped[str] = mapped_column(String(64), nullable=False)
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    classification_rank: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    provenance_date_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    validation_state: Mapped[str] = mapped_column(String(24), nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"), nullable=False)
    created_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, server_default=text("now()"), nullable=False
    )


class DossierNodeArtifact(Base):
    __tablename__ = "dossier_node_artifacts"
    __table_args__ = (
        ForeignKeyConstraint(
            ["node_id", "dossier_id", "is_synthetic"],
            ["dossier_nodes.node_id", "dossier_nodes.dossier_id", "dossier_nodes.is_synthetic"],
            name="fk_dossier_node_artifacts_node",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["artifact_id", "dossier_id", "is_synthetic"],
            ["dossier_artifacts.artifact_id", "dossier_artifacts.dossier_id", "dossier_artifacts.is_synthetic"],
            name="fk_dossier_node_artifacts_artifact",
            ondelete="RESTRICT",
        ),
    )

    node_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    artifact_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    dossier_id: Mapped[str] = mapped_column(String(128), nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"), nullable=False)


class DossierEdge(Base):
    __tablename__ = "dossier_edges"
    __table_args__ = (
        CheckConstraint("edge_id ~ '^[A-Za-z0-9._:-]{1,128}$'", name="chk_dossier_edges_id_format"),
        CheckConstraint(
            "lower(btrim(relation_type)) NOT IN ("
            "'coincidencia','coincidence','inferred','inferred_association',"
            "'possiveis_lacos','possible_link','rumour','rumor',"
            "'same_person_guess','suspeita','suspicion','unverified_link')",
            name="chk_dossier_edges_relation_type",
        ),
        CheckConstraint("length(btrim(explicit_basis)) >= 4", name="chk_dossier_edges_explicit_basis"),
        CheckConstraint("classification_rank BETWEEN 1 AND 4", name="chk_dossier_edges_classification_rank"),
        CheckConstraint(
            "validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED')",
            name="chk_dossier_edges_validation_state",
        ),
        CheckConstraint("isfinite(created_at_utc)", name="chk_dossier_edges_created_finite"),
        CheckConstraint("source_node_id <> target_node_id", name="chk_dossier_edges_no_self_loop"),
        ForeignKeyConstraint(
            ["dossier_id", "is_synthetic"],
            ["dossiers.dossier_id", "dossiers.is_synthetic"],
            name="fk_dossier_edges_dossier_synthetic",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["source_node_id", "dossier_id", "is_synthetic"],
            ["dossier_nodes.node_id", "dossier_nodes.dossier_id", "dossier_nodes.is_synthetic"],
            name="fk_dossier_edges_source_node",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["target_node_id", "dossier_id", "is_synthetic"],
            ["dossier_nodes.node_id", "dossier_nodes.dossier_id", "dossier_nodes.is_synthetic"],
            name="fk_dossier_edges_target_node",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["evidence_artifact_id", "dossier_id", "is_synthetic"],
            ["dossier_artifacts.artifact_id", "dossier_artifacts.dossier_id", "dossier_artifacts.is_synthetic"],
            name="fk_dossier_edges_evidence_artifact",
            ondelete="RESTRICT",
        ),
        Index("ix_edges_dossier_src_tgt", "dossier_id", "source_node_id", "target_node_id"),
        Index("ix_edges_evidence_artifact", "evidence_artifact_id"),
    )

    edge_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    dossier_id: Mapped[str] = mapped_column(String(128), nullable=False)
    source_node_id: Mapped[str] = mapped_column(String(128), nullable=False)
    target_node_id: Mapped[str] = mapped_column(String(128), nullable=False)
    relation_type: Mapped[str] = mapped_column(String(64), nullable=False)
    explicit_basis: Mapped[str] = mapped_column(String(280), nullable=False)
    evidence_artifact_id: Mapped[str] = mapped_column(String(128), nullable=False)
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    classification_rank: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    validation_state: Mapped[str] = mapped_column(String(24), nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"), nullable=False)
    created_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, server_default=text("now()"), nullable=False
    )


class DossierTemporalEvent(Base):
    __tablename__ = "dossier_temporal_events"
    __table_args__ = (
        CheckConstraint("event_id ~ '^[A-Za-z0-9._:-]{1,128}$'", name="chk_dossier_temporal_events_id_format"),
        CheckConstraint(
            "occurred_at_utc IS NULL OR isfinite(occurred_at_utc)",
            name="chk_dossier_temporal_events_occurred_finite",
        ),
        CheckConstraint(
            "bucket IN ('FACT_CONFIRMED','METADATA','UNVERIFIED_CONTENT','SOURCE_UNAVAILABLE')",
            name="chk_dossier_temporal_events_bucket",
        ),
        CheckConstraint("classification_rank BETWEEN 1 AND 4", name="chk_dossier_temporal_events_classification_rank"),
        CheckConstraint(
            "validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED')",
            name="chk_dossier_temporal_events_validation_state",
        ),
        CheckConstraint("isfinite(created_at_utc)", name="chk_dossier_temporal_events_created_finite"),
        ForeignKeyConstraint(
            ["dossier_id", "is_synthetic"],
            ["dossiers.dossier_id", "dossiers.is_synthetic"],
            name="fk_dossier_temporal_events_dossier_synthetic",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["artifact_id", "dossier_id", "is_synthetic"],
            ["dossier_artifacts.artifact_id", "dossier_artifacts.dossier_id", "dossier_artifacts.is_synthetic"],
            name="fk_dossier_temporal_events_artifact",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["node_id", "dossier_id", "is_synthetic"],
            ["dossier_nodes.node_id", "dossier_nodes.dossier_id", "dossier_nodes.is_synthetic"],
            name="fk_dossier_temporal_events_node",
            ondelete="RESTRICT",
        ),
        Index("ix_temporal_dossier_occurred", "dossier_id", text("occurred_at_utc NULLS LAST")),
    )

    event_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    dossier_id: Mapped[str] = mapped_column(String(128), nullable=False)
    node_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    artifact_id: Mapped[str] = mapped_column(String(128), nullable=False)
    occurred_at_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    label: Mapped[str] = mapped_column(String(240), nullable=False)
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    bucket: Mapped[str] = mapped_column(String(32), nullable=False)
    classification_rank: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    validation_state: Mapped[str] = mapped_column(String(24), nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"), nullable=False)
    created_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, server_default=text("now()"), nullable=False
    )


class DossierRequiredCompartment(Base):
    __tablename__ = "dossier_required_compartments"
    __table_args__ = (
        CheckConstraint(
            "compartment_code ~ '^[A-Z0-9][A-Z0-9_-]{1,63}$'",
            name="chk_dossier_req_comp_code",
        ),
        CheckConstraint("isfinite(assigned_at_utc)", name="chk_dossier_req_comp_assigned_finite"),
        ForeignKeyConstraint(
            ["dossier_id"],
            ["dossiers.dossier_id"],
            name="fk_dossier_req_comp_dossier",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["assigned_by_user_id"],
            ["users.id"],
            name="fk_dossier_req_comp_assigned_by",
            ondelete="RESTRICT",
        ),
        Index("ix_dossier_req_comp_code", "compartment_code"),
    )

    dossier_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    compartment_code: Mapped[str] = mapped_column(String(64), primary_key=True)
    assigned_by_user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    assigned_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, server_default=text("now()"), nullable=False
    )


