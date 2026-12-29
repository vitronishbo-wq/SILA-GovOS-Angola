from __future__ import annotations

import sys
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.authz_abac import (  # noqa: E402
    CLEARANCE_PUBLICO,
    CLEARANCE_RESERVADO,
    CLEARANCE_SECRETO,
)
from app.dossiers import (  # noqa: E402
    CLEARANCE_PROVIDER_UNCONFIGURED,
    DOSSIER_STORAGE_NOT_CONFIGURED,
    DossierRecord,
    DossierStorageNotConfiguredError,
    DossierValidationError,
    EvidenceBucket,
    GraphEdge,
    GraphNode,
    TimelineEvent,
    ValidationState,
    build_dossier_artifact,
    create_dossier_guarded,
    list_dossiers_guarded,
    project_dossier_for_subject,
    sort_timeline_events,
    validate_dossier_integrity,
)
from app.pep import (  # noqa: E402
    PROTECTED_RESOURCE_POLICIES,
    ROUTE_ACCESS_MATRIX,
    PolicyAuditError,
    PolicyDeniedError,
    resolve_subject_claims,
)

FIXED_NOW = datetime(2026, 12, 25, 17, 30, 0, tzinfo=timezone.utc)
FIXED_CLOCK = lambda: FIXED_NOW.isoformat()
VALID_EXP = FIXED_NOW + timedelta(hours=1)


def _valid_subject(role_id: str = "analyst") -> Any:
    return resolve_subject_claims(
        user_id=f"{role_id}-b1-1",
        role_id=role_id,
        active=True,
        token_expires_at_utc=VALID_EXP,
        clearance_provider=None,
        allow_unconfigured_public_baseline=True,
    )


def _sample_record(*, is_synthetic: bool = True) -> DossierRecord:
    art_fact = build_dossier_artifact(
        artifact_id="art-fact-1",
        source="registo_publico:v1",
        artifact_type="documento",
        bucket=EvidenceBucket.FACT_CONFIRMED,
        classification_level=CLEARANCE_PUBLICO,
        provenance_date="2026-12-20T10:00:00Z",
        validation_state=ValidationState.VERIFIED,
        correlation_id="corr-b1-1",
        server_is_synthetic=is_synthetic,
        summary="Facto público verificado com data UTC comprovada.",
    )
    art_meta = build_dossier_artifact(
        artifact_id="art-meta-1",
        source="indice_metadados:v1",
        artifact_type="metadados",
        bucket=EvidenceBucket.METADATA,
        classification_level=CLEARANCE_PUBLICO,
        provenance_date=None,
        validation_state=ValidationState.UNVERIFIED,
        correlation_id="corr-b1-1",
        server_is_synthetic=is_synthetic,
        summary="Metadado sem data comprovada.",
    )
    art_unverified = build_dossier_artifact(
        artifact_id="art-unv-1",
        source="fonte_aberta:v1",
        artifact_type="nota",
        bucket=EvidenceBucket.UNVERIFIED_CONTENT,
        classification_level=CLEARANCE_RESERVADO,
        provenance_date="2026-12-21T12:00:00Z",
        validation_state=ValidationState.UNVERIFIED,
        correlation_id="corr-b1-1",
        server_is_synthetic=is_synthetic,
        summary="Conteúdo reservado não verificado.",
    )
    art_outage = build_dossier_artifact(
        artifact_id="art-out-1",
        source="conector_offline:v1",
        artifact_type="estado",
        bucket=EvidenceBucket.SOURCE_UNAVAILABLE,
        classification_level=CLEARANCE_PUBLICO,
        provenance_date=None,
        validation_state=ValidationState.UNAVAILABLE,
        correlation_id="corr-b1-1",
        server_is_synthetic=is_synthetic,
        summary="Fonte temporariamente indisponível.",
    )

    node_pub_a = GraphNode(
        node_id="node-a",
        label="Entidade A",
        node_type="entidade",
        source="registo_publico:v1",
        classification_level=CLEARANCE_PUBLICO,
        provenance_date="2026-12-20T10:00:00Z",
        validation_state=ValidationState.VERIFIED,
        correlation_id="corr-b1-1",
        is_synthetic=is_synthetic,
        artifact_ids=("art-fact-1", "art-meta-1"),
    )
    node_pub_b = GraphNode(
        node_id="node-b",
        label="Entidade B",
        node_type="documento",
        source="registo_publico:v1",
        classification_level=CLEARANCE_PUBLICO,
        provenance_date="2026-12-20T10:00:00Z",
        validation_state=ValidationState.VERIFIED,
        correlation_id="corr-b1-1",
        is_synthetic=is_synthetic,
        artifact_ids=("art-fact-1",),
    )
    node_secret = GraphNode(
        node_id="node-secret",
        label="Registo Secreto",
        node_type="processo",
        source="fonte_interna:v1",
        classification_level=CLEARANCE_SECRETO,
        provenance_date="2026-12-21T08:00:00Z",
        validation_state=ValidationState.VERIFIED,
        correlation_id="corr-b1-1",
        is_synthetic=is_synthetic,
        artifact_ids=("art-unv-1",),
    )

    edge_pub = GraphEdge(
        edge_id="edge-pub-1",
        source_node_id="node-a",
        target_node_id="node-b",
        relation_type="referenciado_em",
        explicit_basis="Consta explicitamente do artefacto público art-fact-1.",
        evidence_artifact_id="art-fact-1",
        source="registo_publico:v1",
        classification_level=CLEARANCE_PUBLICO,
        validation_state=ValidationState.VERIFIED,
        is_synthetic=is_synthetic,
    )
    edge_secret = GraphEdge(
        edge_id="edge-sec-1",
        source_node_id="node-a",
        target_node_id="node-secret",
        relation_type="vinculo_reservado",
        explicit_basis="Baseada em artefacto reservado art-unv-1.",
        evidence_artifact_id="art-unv-1",
        source="fonte_interna:v1",
        classification_level=CLEARANCE_RESERVADO,
        validation_state=ValidationState.UNVERIFIED,
        is_synthetic=is_synthetic,
    )

    ev_late = TimelineEvent(
        event_id="ev-2",
        node_id="node-b",
        artifact_id="art-fact-1",
        occurred_at_utc="2026-12-22T09:00:00Z",
        label="Evento tardio",
        source="registo_publico:v1",
        bucket=EvidenceBucket.FACT_CONFIRMED,
        classification_level=CLEARANCE_PUBLICO,
        validation_state=ValidationState.VERIFIED,
        correlation_id="corr-b1-1",
        is_synthetic=is_synthetic,
    )
    ev_undated = TimelineEvent(
        event_id="ev-u",
        node_id="node-a",
        artifact_id="art-meta-1",
        occurred_at_utc=None,
        label="Evento sem data comprovada",
        source="indice_metadados:v1",
        bucket=EvidenceBucket.METADATA,
        classification_level=CLEARANCE_PUBLICO,
        validation_state=ValidationState.UNVERIFIED,
        correlation_id="corr-b1-1",
        is_synthetic=is_synthetic,
    )
    ev_early = TimelineEvent(
        event_id="ev-1",
        node_id="node-a",
        artifact_id="art-fact-1",
        occurred_at_utc="2026-12-20T10:00:00Z",
        label="Evento inicial",
        source="registo_publico:v1",
        bucket=EvidenceBucket.FACT_CONFIRMED,
        classification_level=CLEARANCE_PUBLICO,
        validation_state=ValidationState.VERIFIED,
        correlation_id="corr-b1-1",
        is_synthetic=is_synthetic,
    )
    ev_secret = TimelineEvent(
        event_id="ev-s",
        node_id="node-secret",
        artifact_id="art-unv-1",
        occurred_at_utc="2026-12-21T12:00:00Z",
        label="Evento reservado",
        source="fonte_aberta:v1",
        bucket=EvidenceBucket.UNVERIFIED_CONTENT,
        classification_level=CLEARANCE_RESERVADO,
        validation_state=ValidationState.UNVERIFIED,
        correlation_id="corr-b1-1",
        is_synthetic=is_synthetic,
    )

    return DossierRecord(
        dossier_id="dos-b1-1",
        title="Dossier Técnico B1",
        classification_level=CLEARANCE_SECRETO,
        validation_state=ValidationState.VERIFIED,
        correlation_id="corr-b1-1",
        is_synthetic=is_synthetic,
        artifacts=(art_fact, art_meta, art_unverified, art_outage),
        graph_nodes=(node_pub_a, node_pub_b, node_secret),
        graph_edges=(edge_pub, edge_secret),
        timeline_events=(ev_late, ev_undated, ev_early, ev_secret),
    )


class DossiersB1Tests(unittest.TestCase):
    def test_artifact_provenance_rules_and_server_synthetic_authority(self) -> None:
        # Client cannot spoof is_synthetic flag against server authority.
        with self.assertRaises(DossierValidationError):
            build_dossier_artifact(
                artifact_id="art-spoof",
                source="registo_publico:v1",
                artifact_type="documento",
                bucket=EvidenceBucket.METADATA,
                server_is_synthetic=True,
                client_is_synthetic=False,
                summary="Tentativa de spoof.",
            )

        # FACT_CONFIRMED requires VERIFIED and proven UTC ISO date.
        with self.assertRaises(DossierValidationError):
            build_dossier_artifact(
                artifact_id="art-fact-no-ver",
                source="s1",
                artifact_type="doc",
                bucket=EvidenceBucket.FACT_CONFIRMED,
                provenance_date="2026-12-20T10:00:00Z",
                validation_state=ValidationState.UNVERIFIED,
                server_is_synthetic=True,
                summary="Sem verificação.",
            )
        with self.assertRaises(DossierValidationError):
            build_dossier_artifact(
                artifact_id="art-fact-no-date",
                source="s1",
                artifact_type="doc",
                bucket=EvidenceBucket.FACT_CONFIRMED,
                provenance_date=None,
                validation_state=ValidationState.VERIFIED,
                server_is_synthetic=True,
                summary="Sem data.",
            )
        with self.assertRaises(DossierValidationError):
            build_dossier_artifact(
                artifact_id="art-bad-date",
                source="s1",
                artifact_type="doc",
                bucket=EvidenceBucket.METADATA,
                provenance_date="2026-12-20",
                validation_state=ValidationState.UNVERIFIED,
                server_is_synthetic=True,
                summary="Data sem UTC.",
            )
        # SOURCE_UNAVAILABLE requires UNAVAILABLE state.
        with self.assertRaises(DossierValidationError):
            build_dossier_artifact(
                artifact_id="art-out-bad",
                source="s1",
                artifact_type="estado",
                bucket=EvidenceBucket.SOURCE_UNAVAILABLE,
                validation_state=ValidationState.VERIFIED,
                server_is_synthetic=True,
                summary="Estado incompatível.",
            )

    def test_graph_integrity_blocks_inferred_relations_dangling_self_and_synthetic_mix(self) -> None:
        base = _sample_record(is_synthetic=True)
        # Valid baseline passes and sorts timeline deterministically (undated strictly last).
        validated = validate_dossier_integrity(base)
        self.assertEqual([ev.event_id for ev in validated.timeline_events], ["ev-1", "ev-s", "ev-2", "ev-u"])

        # Forbidden inferred relation rejected.
        inferred_edge = GraphEdge(
            edge_id="edge-bad-rel",
            source_node_id="node-a",
            target_node_id="node-b",
            relation_type="Coincidencia",
            explicit_basis="Mesma rua.",
            evidence_artifact_id="art-fact-1",
            source="registo_publico:v1",
            classification_level=CLEARANCE_PUBLICO,
            validation_state=ValidationState.UNVERIFIED,
            is_synthetic=True,
        )
        with self.assertRaises(DossierValidationError):
            validate_dossier_integrity(replace(base, graph_edges=(inferred_edge,)))

        # Self-referencing edge rejected.
        self_edge = replace(
            inferred_edge,
            edge_id="edge-self",
            relation_type="ligacao_verificada",
            target_node_id="node-a",
        )
        with self.assertRaises(DossierValidationError):
            validate_dossier_integrity(replace(base, graph_edges=(self_edge,)))

        # Dangling target node rejected.
        dangling_edge = replace(
            inferred_edge,
            edge_id="edge-dang",
            relation_type="ligacao_verificada",
            target_node_id="node-missing",
        )
        with self.assertRaises(DossierValidationError):
            validate_dossier_integrity(replace(base, graph_edges=(dangling_edge,)))

        # Unreferenced evidence artifact rejected.
        missing_ev_edge = replace(
            inferred_edge,
            edge_id="edge-no-ev",
            relation_type="ligacao_verificada",
            evidence_artifact_id="art-missing",
        )
        with self.assertRaises(DossierValidationError):
            validate_dossier_integrity(replace(base, graph_edges=(missing_ev_edge,)))

        # Duplicate edge ID rejected.
        dup_edge = base.graph_edges[0]
        with self.assertRaises(DossierValidationError):
            validate_dossier_integrity(replace(base, graph_edges=(dup_edge, dup_edge)))

        # Synthetic/real isolation mismatch rejected.
        mixed_edge = replace(dup_edge, edge_id="edge-mix", is_synthetic=False)
        with self.assertRaises(DossierValidationError):
            validate_dossier_integrity(replace(base, graph_edges=(mixed_edge,)))

    def test_projection_withholds_above_publico_and_enforces_pep_and_audit(self) -> None:
        audit_events: list[dict[str, Any]] = []

        def audit(ev: str, act: str, out: str, ip: str, det: str) -> None:
            audit_events.append({"event": ev, "actor": act, "outcome": out, "ip": ip, "detail": det})

        def failing_audit(_ev: str, _act: str, _out: str, _ip: str, _det: str) -> None:
            raise RuntimeError("AUDIT_DOWN")

        rec = _sample_record(is_synthetic=True)
        projected = project_dossier_for_subject(
            rec,
            subject=_valid_subject("analyst"),
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=audit,
            clearance_provider_configured=False,
            now_utc=FIXED_NOW,
        )
        self.assertEqual(projected["clearance_ceiling"], "PUBLICO")
        self.assertEqual(projected["clearance_locked_reason"], CLEARANCE_PROVIDER_UNCONFIGURED)
        self.assertEqual(projected["withheld_classified_items"], 2)  # art-unv-1 + node-secret
        self.assertEqual(len(projected["buckets"]["FACT_CONFIRMED"]), 1)
        self.assertEqual(len(projected["buckets"]["METADATA"]), 1)
        self.assertEqual(len(projected["buckets"]["UNVERIFIED_CONTENT"]), 0)
        self.assertEqual(len(projected["buckets"]["SOURCE_UNAVAILABLE"]), 1)
        self.assertEqual([n["node_id"] for n in projected["graph"]["nodes"]], ["node-a", "node-b"])
        self.assertEqual([e["edge_id"] for e in projected["graph"]["edges"]], ["edge-pub-1"])
        self.assertEqual([ev["event_id"] for ev in projected["timeline"]], ["ev-1", "ev-2", "ev-u"])
        self.assertTrue(any(ev["outcome"] == "ALLOWED" for ev in audit_events))

        # Missing subject fails closed.
        with self.assertRaises(PolicyDeniedError) as ctx_missing:
            project_dossier_for_subject(
                rec,
                subject=None,
                actor="anon",
                ip="127.0.0.1",
                audit_writer=audit,
                now_utc=FIXED_NOW,
            )
        self.assertEqual(ctx_missing.exception.reason_code, "DENY_MISSING_SUBJECT_CLAIMS")

        # Expired claims fail closed deterministically.
        with self.assertRaises(PolicyDeniedError) as ctx_exp:
            project_dossier_for_subject(
                rec,
                subject=_valid_subject("analyst"),
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=audit,
                now_utc=VALID_EXP + timedelta(seconds=1),
            )
        self.assertEqual(ctx_exp.exception.reason_code, "DENY_CLAIMS_EXPIRED")

        # Audit persistence failure fails closed with PolicyAuditError.
        with self.assertRaises(PolicyAuditError):
            project_dossier_for_subject(
                rec,
                subject=_valid_subject("analyst"),
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=failing_audit,
                now_utc=FIXED_NOW,
            )

    def test_storage_guards_fail_closed_with_503_and_preserve_v1_route_matrix(self) -> None:
        audit_events: list[dict[str, Any]] = []

        def audit(ev: str, act: str, out: str, ip: str, det: str) -> None:
            audit_events.append({"event": ev, "actor": act, "outcome": out, "ip": ip, "detail": det})

        def failing_audit(_ev: str, _act: str, _out: str, _ip: str, _det: str) -> None:
            raise RuntimeError("AUDIT_DOWN")

        with self.assertRaises(DossierStorageNotConfiguredError) as ctx_list:
            list_dossiers_guarded(
                dossier_repo=None,
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=audit,
                clock=FIXED_CLOCK,
            )
        payload = ctx_list.exception.to_response_payload()
        self.assertEqual(payload["code"], DOSSIER_STORAGE_NOT_CONFIGURED)
        self.assertEqual(payload["storage_mode"], "unavailable")
        self.assertEqual(payload["clearance_ceiling"], "PUBLICO")
        self.assertEqual(payload["clearance_locked_reason"], CLEARANCE_PROVIDER_UNCONFIGURED)
        self.assertFalse(payload["actionsEnabled"])
        self.assertEqual(payload["items"], [])

        with self.assertRaises(DossierStorageNotConfiguredError) as ctx_create:
            create_dossier_guarded(
                dossier_repo=None,
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=audit,
                clock=FIXED_CLOCK,
            )
        self.assertEqual(ctx_create.exception.error_code, DOSSIER_STORAGE_NOT_CONFIGURED)

        # Audit failure fails closed before returning 503 storage error.
        with self.assertRaises(PolicyAuditError):
            list_dossiers_guarded(
                dossier_repo=None,
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=failing_audit,
                clock=FIXED_CLOCK,
            )

        self.assertEqual(
            [ev["event"] for ev in audit_events],
            ["DOSSIER_LIST_BLOCKED", "DOSSIER_WRITE_BLOCKED"],
        )

        # Existing B2.2 + v1 + Phase 5.4 + Documents + Media + Hardening + GEO catalog + Watchlists PEP matrices remain intact (50 protected / 59 total routes).
        self.assertEqual(len(PROTECTED_RESOURCE_POLICIES), 50)
        self.assertEqual(len(ROUTE_ACCESS_MATRIX), 59)
        self.assertIn(("GET", "/api/connectors/status"), ROUTE_ACCESS_MATRIX)
        self.assertIn(("GET", "/api/connectors/osint/status"), ROUTE_ACCESS_MATRIX)

        # Deterministic tie-breaking for undated events.
        ev_a = TimelineEvent("ev-z", None, "art-1", None, "Z", "s", EvidenceBucket.METADATA, CLEARANCE_PUBLICO, ValidationState.UNVERIFIED, "c1", True)
        ev_b = TimelineEvent("ev-a", None, "art-1", None, "A", "s", EvidenceBucket.METADATA, CLEARANCE_PUBLICO, ValidationState.UNVERIFIED, "c1", True)
        self.assertEqual([e.event_id for e in sort_timeline_events((ev_a, ev_b))], ["ev-a", "ev-z"])


if __name__ == "__main__":
    unittest.main()
