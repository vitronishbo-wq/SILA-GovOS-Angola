"""PostgreSQL 16 FTS + pg_trgm SQLAlchemy adapter implementing SearchIndexPort (TD-11.L3).

Architecture & security rules:
- Strictly parameterized execution via build_pg_fts_plan(request) and sqlalchemy.text().
- Never interpolates user queries or cursor tokens into SQL strings.
- Fail-honest: raises SearchIndexUnavailableError when PostgreSQL dialect or FTS objects
  (schemas/migrations_draft/0010_search_fts_pg16.sql) are unavailable — never silently
  falls back to unindexed scans or synthetic records.
- Safe excerpts strip HTML tags and control characters strictly on authorized text.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from ...domain import (
    SearchCursor,
    SearchPageRequest,
    build_pg_fts_plan,
    build_safe_excerpt,
    encode_cursor,
)
from ...ports import SearchIndexPort


class SearchIndexUnavailableError(RuntimeError):
    """Raised when the PostgreSQL 16 FTS + pg_trgm search index cannot be queried."""

    def __init__(self, message: str, *, code: str = "SEARCH_INDEX_UNAVAILABLE") -> None:
        super().__init__(message)
        self.code = code


def _format_updated_at(value: Any) -> str:
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    raw = str(value or "").strip()
    if raw:
        return raw
    return "1970-01-01T00:00:00Z"


def _parse_tags_json(raw_tags: Any) -> list[str]:
    if isinstance(raw_tags, list):
        return [str(t) for t in raw_tags]
    if not isinstance(raw_tags, str) or not raw_tags.strip():
        return []
    try:
        parsed = json.loads(raw_tags)
    except (ValueError, TypeError):
        return []
    if not isinstance(parsed, list):
        return []
    return [str(t) for t in parsed]


def _row_to_search_item(row: Any, raw_query: str) -> tuple[dict[str, Any], float, str, str]:
    mapping = row._mapping if hasattr(row, "_mapping") else row
    record_id = str(mapping["id"])
    record_key = str(mapping["record_key"] or "")
    entity_type = str(mapping["entity_type"] or "documento")
    entity_ref = str(mapping["entity_ref"] or "")
    provenance = str(mapping["provenance"] or "")
    source_ref = str(mapping["source_ref"] or "")
    tags = _parse_tags_json(mapping.get("tags_json"))
    updated_at = _format_updated_at(mapping.get("updated_at"))
    raw_rank = mapping.get("rank_score", 0.0)
    try:
        rank_score = float(raw_rank if raw_rank is not None else 0.0)
    except (TypeError, ValueError):
        rank_score = 0.0
    if rank_score != rank_score or rank_score < 0.0:
        rank_score = 0.0
    if rank_score > 100.0:
        rank_score = 100.0

    scope = "events" if entity_type == "evento" else "documents"
    raw_excerpt = f"{provenance} · {entity_ref} ({entity_type})"
    if tags:
        raw_excerpt = f"{raw_excerpt} · [{', '.join(tags)}]"

    item: dict[str, Any] = {
        "id": record_id,
        "title": f"{record_key} — {source_ref}" if source_ref else record_key,
        "scope": scope,
        "updatedAt": updated_at,
        "excerpt": build_safe_excerpt(raw_excerpt, raw_query),
        "entityType": entity_type,
        "entityRef": entity_ref,
        "provenance": provenance,
        "sourceRef": source_ref,
        "tags": tags,
        "isSynthetic": False,
        "sourceBadge": None,
        "rankScore": round(rank_score, 6),
    }
    return item, rank_score, updated_at, record_id


class SqlAlchemySearchAdapter(SearchIndexPort):
    """PostgreSQL 16 FTS (portuguese) + pg_trgm keyset search adapter."""

    def __init__(self, session: Session) -> None:
        self._session = session

    @property
    def engine_name(self) -> str:
        return "pg_fts_portuguese_trgm"

    def _require_postgresql_dialect(self) -> None:
        try:
            bind = self._session.get_bind()
        except Exception as exc:
            raise SearchIndexUnavailableError(
                "Ligação de base de dados indisponível para pesquisa FTS."
            ) from exc
        dialect_name = str(getattr(getattr(bind, "dialect", None), "name", "") or "").lower()
        if dialect_name != "postgresql":
            raise SearchIndexUnavailableError(
                "Pesquisa FTS indexada requer PostgreSQL 16 com extensão pg_trgm."
            )

    def search_page(self, request: SearchPageRequest) -> dict[str, Any]:
        """Execute parameterized PG16 FTS + pg_trgm keyset search (fail-honest)."""
        self._require_postgresql_dialect()
        plan = build_pg_fts_plan(request)
        try:
            result = self._session.execute(text(plan.sql), plan.params)
            rows = list(result.fetchall())
        except SQLAlchemyError as exc:
            try:
                self._session.rollback()
            except Exception:
                pass
            raise SearchIndexUnavailableError(
                "Índice FTS PostgreSQL indisponível ou migração 0010 não aplicada."
            ) from exc

        has_more = len(rows) > request.limit
        page_rows = rows[: request.limit]

        items: list[dict[str, Any]] = []
        last_cursor_tuple: tuple[float, str, str] | None = None
        for row in page_rows:
            item, rank_score, updated_at, record_id = _row_to_search_item(row, request.query)
            items.append(item)
            last_cursor_tuple = (rank_score, updated_at, record_id)

        next_cursor: str | None = None
        if has_more and last_cursor_tuple is not None:
            next_cursor = encode_cursor(
                SearchCursor(
                    rank_score=last_cursor_tuple[0],
                    updated_at=last_cursor_tuple[1],
                    record_id=last_cursor_tuple[2],
                )
            )

        return {
            "items": items,
            "hasMore": has_more,
            "nextCursor": next_cursor,
            "limit": request.limit,
            "engine": self.engine_name,
            "targetPgEngine": plan.engine,
        }
