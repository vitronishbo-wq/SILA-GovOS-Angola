"""Reference in-memory adapter implementing SearchIndexPort for offline verification (TD-11).

Strictly for offline contract/parity tests — never replaces PostgreSQL 16 FTS in production.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from .domain import SearchPageRequest, build_pg_fts_plan, build_safe_excerpt, paginate_ranked_records
from .ports import SearchIndexPort


def _is_record_eligible(doc: Mapping[str, Any], *, allow_synthetic_source: bool) -> bool:
    """Fail-closed operational filter matching backend/app/demo_documents.py."""
    if not allow_synthetic_source:
        origin = str(doc.get("assetOrigin") or doc.get("asset_origin") or "").strip().upper()
        if origin == "SYNTHETIC" or doc.get("isSynthetic") is True:
            return False
    if str(doc.get("storageStatus") or doc.get("storage_status") or "").strip().upper() == "FAILED":
        return False
    if str(doc.get("extractorMode") or doc.get("extractor_mode") or "").strip().upper() == "DEMO":
        return False
    if doc.get("eligibleForOperationalSearch") is False:
        return False
    return True


class ReferenceSearchAdapter(SearchIndexPort):
    """Offline deterministic adapter preserving /api/search eligibility and keyset cursor semantics."""

    def __init__(self, records: Sequence[Mapping[str, Any]]) -> None:
        self._records = tuple(dict(r) for r in records)

    @property
    def engine_name(self) -> str:
        return "offline_reference_keyset"

    def search_page(self, request: SearchPageRequest) -> dict[str, Any]:
        eligible = [
            rec
            for rec in self._records
            if _is_record_eligible(rec, allow_synthetic_source=request.allow_synthetic_source)
        ]
        page = paginate_ranked_records(eligible, request)
        sanitized_items = [
            {
                **dict(item),
                "excerpt": build_safe_excerpt(str(item.get("excerpt") or ""), request.query),
            }
            for item in page["items"]
        ]
        pg_plan = build_pg_fts_plan(request)
        return {
            "items": sanitized_items,
            "hasMore": page["hasMore"],
            "nextCursor": page["nextCursor"],
            "limit": page["limit"],
            "engine": self.engine_name,
            "targetPgEngine": pg_plan.engine,
        }
