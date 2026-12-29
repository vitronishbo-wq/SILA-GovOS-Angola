"""Pure domain ports for indexed document search adapters (TD-11).

Architecture rules:
- Zero database, SQLAlchemy, FastAPI, HSM, or network imports.
- Adapters (offline reference or PostgreSQL 16 FTS/pg_trgm) must implement SearchIndexPort.
"""

from __future__ import annotations

from typing import Any, Protocol

from .domain import SearchPageRequest


class SearchIndexPort(Protocol):
    """Port abstracting operational document search across offline and PG16 adapters."""

    @property
    def engine_name(self) -> str: ...

    def search_page(self, request: SearchPageRequest) -> dict[str, Any]:
        """Return a deterministic page with keys: items, hasMore, nextCursor, limit, engine."""
        ...
