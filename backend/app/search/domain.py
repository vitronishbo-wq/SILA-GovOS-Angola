"""Pure domain rules for Portuguese FTS search, keyset cursor pagination, and safe excerpts (TD-11).

Architecture rules:
- Zero database, SQLAlchemy, FastAPI, HSM, or network imports.
- Parameterized SQL query plan generation never interpolates user input.
- Excerpt generation operates strictly on already-authorized (post-tear-line) text.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import re
from typing import Any, Mapping, Sequence
import unicodedata

DEFAULT_SEARCH_LIMIT = 25
MAX_SEARCH_LIMIT = 100
MAX_SEARCH_QUERY_LENGTH = 120
MAX_CURSOR_BYTES = 512
MAX_EXCERPT_LENGTH = 240
MAX_QUERY_TERMS = 12

PORTUGUESE_STOPWORDS = frozenset(
    {
        "a",
        "ao",
        "aos",
        "as",
        "com",
        "da",
        "das",
        "de",
        "do",
        "dos",
        "e",
        "em",
        "na",
        "nas",
        "no",
        "nos",
        "o",
        "os",
        "ou",
        "para",
        "por",
        "que",
        "sem",
        "sobre",
        "um",
        "uma",
    }
)

_ALLOWED_SCOPES = frozenset({"all", "documents", "events"})
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_HTML_TAG_RE = re.compile(r"<[^>]*>")
_WORD_RE = re.compile(r"[a-z0-9]{2,48}")


class InvalidSearchCursorError(ValueError):
    """Raised when an opaque keyset search cursor is malformed or tampered."""


@dataclass(frozen=True)
class SearchCursor:
    """Immutable keyset cursor ordered by (rank_score DESC, updated_at DESC, record_id DESC)."""

    rank_score: float
    updated_at: str  # UTC ISO-8601 timestamp
    record_id: str

    def __post_init__(self) -> None:
        if isinstance(self.rank_score, bool) or not isinstance(self.rank_score, (int, float)):
            raise InvalidSearchCursorError("Cursor rank_score inválido.")
        if self.rank_score != self.rank_score or self.rank_score < 0.0 or self.rank_score > 100.0:
            raise InvalidSearchCursorError("Cursor rank_score fora do intervalo permitido.")
        parsed_dt = _parse_iso_utc(self.updated_at)
        if parsed_dt is None:
            raise InvalidSearchCursorError("Cursor updated_at inválido (esperado ISO-8601 UTC).")
        rid = self.record_id.strip() if isinstance(self.record_id, str) else ""
        if not rid or len(rid) > 128 or _CTRL_CHARS_RE.search(rid):
            raise InvalidSearchCursorError("Cursor record_id inválido.")


@dataclass(frozen=True)
class SearchPageRequest:
    query: str
    scope: str = "all"
    limit: int = DEFAULT_SEARCH_LIMIT
    cursor: str | None = None
    allow_synthetic_source: bool = False

    def __post_init__(self) -> None:
        if self.scope not in _ALLOWED_SCOPES:
            raise ValueError(f"Âmbito de pesquisa inválido: '{self.scope}'.")
        if isinstance(self.limit, bool) or not isinstance(self.limit, int):
            raise ValueError("Limite de paginação deve ser inteiro.")
        if self.limit < 1 or self.limit > MAX_SEARCH_LIMIT:
            raise ValueError(f"Limite de paginação deve estar entre 1 e {MAX_SEARCH_LIMIT}.")


@dataclass(frozen=True)
class ParameterizedSearchPlan:
    """Parameterized PostgreSQL 16 FTS + pg_trgm query plan (never interpolates user strings)."""

    sql: str
    params: dict[str, Any]
    normalized_query: str
    terms: tuple[str, ...]
    engine: str  # "pg_fts_portuguese_trgm"


def _parse_iso_utc(raw: str) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    candidate = raw.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _canonical_iso_utc(raw: str) -> str:
    dt = _parse_iso_utc(raw)
    if dt is None:
        raise InvalidSearchCursorError("Timestamp inválido.")
    return dt.isoformat().replace("+00:00", "Z")


def normalize_search_query(raw_query: str) -> str:
    """Strip control characters, tsquery operators, and bound length safely."""
    if not isinstance(raw_query, str):
        return ""
    cleaned = _CTRL_CHARS_RE.sub(" ", raw_query)
    # Neutralize PostgreSQL tsquery/SQL meta-characters
    cleaned = re.sub(r"[&|!<>():;'\"\\`*$^~{}\[\]]+", " ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:MAX_SEARCH_QUERY_LENGTH]


def tokenize_portuguese_terms(raw_query: str) -> tuple[str, ...]:
    """Extract normalized ASCII-folded Portuguese search terms (stopwords dropped)."""
    normalized = normalize_search_query(raw_query)
    if not normalized:
        return ()
    decomposed = unicodedata.normalize("NFKD", normalized.lower())
    ascii_folded = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    seen: list[str] = []
    for match in _WORD_RE.findall(ascii_folded):
        if match in PORTUGUESE_STOPWORDS or match in seen:
            continue
        seen.append(match)
        if len(seen) >= MAX_QUERY_TERMS:
            break
    return tuple(seen)


def encode_cursor(cursor: SearchCursor) -> str:
    """Encode a keyset cursor as an opaque URL-safe base64 token."""
    payload = {
        "v": 1,
        "r": round(float(cursor.rank_score), 6),
        "t": _canonical_iso_utc(cursor.updated_at),
        "id": cursor.record_id.strip(),
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(raw) > MAX_CURSOR_BYTES:
        raise InvalidSearchCursorError("Cursor excede o tamanho máximo permitido.")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_cursor(token: str) -> SearchCursor:
    """Strictly decode and validate an opaque keyset search cursor."""
    if not isinstance(token, str) or not token or len(token) > MAX_CURSOR_BYTES * 2:
        raise InvalidSearchCursorError("Token de cursor vazio ou excessivamente longo.")
    if _CTRL_CHARS_RE.search(token) or token != token.strip():
        raise InvalidSearchCursorError("Token de cursor contém caracteres inválidos.")
    stripped = token
    padding = "=" * ((4 - len(stripped) % 4) % 4)
    try:
        decoded_bytes = base64.urlsafe_b64decode((stripped + padding).encode("ascii"))
        if len(decoded_bytes) > MAX_CURSOR_BYTES:
            raise InvalidSearchCursorError("Cursor descodificado excede o limite.")
        payload = json.loads(decoded_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise InvalidSearchCursorError("Token de cursor inválido.") from exc
    if not isinstance(payload, dict) or set(payload.keys()) != {"v", "r", "t", "id"}:
        raise InvalidSearchCursorError("Estrutura interna de cursor inválida.")
    if payload["v"] != 1 or isinstance(payload["v"], bool):
        raise InvalidSearchCursorError("Versão de cursor não suportada.")
    return SearchCursor(
        rank_score=payload["r"],
        updated_at=payload["t"],
        record_id=payload["id"],
    )


def build_safe_excerpt(
    authorized_text: str,
    raw_query: str,
    *,
    max_length: int = MAX_EXCERPT_LENGTH,
) -> str:
    """Build a bounded, HTML-stripped excerpt from already-authorized (post-tear-line) text."""
    if not isinstance(authorized_text, str) or not authorized_text:
        return ""
    stripped = _CTRL_CHARS_RE.sub(" ", _HTML_TAG_RE.sub(" ", authorized_text))
    stripped = re.sub(r"\s+", " ", stripped).strip()
    if len(stripped) <= max_length:
        return stripped
    terms = tokenize_portuguese_terms(raw_query)
    lowered = stripped.lower()
    anchor = 0
    for term in terms:
        pos = lowered.find(term)
        if pos >= 0:
            anchor = max(0, pos - 40)
            break
    slice_end = min(len(stripped), anchor + max_length)
    excerpt = stripped[anchor:slice_end].strip()
    prefix = "..." if anchor > 0 else ""
    suffix = "..." if slice_end < len(stripped) else ""
    return f"{prefix}{excerpt}{suffix}"


def build_pg_fts_plan(request: SearchPageRequest) -> ParameterizedSearchPlan:
    """Produce a safe, parameterized PostgreSQL 16 FTS (portuguese) + pg_trgm keyset query plan.

    Note: Does NOT execute SQL and does NOT modify active Alembic migrations.
    Targets schema defined in schemas/migrations_draft/0010_search_fts_pg16.sql.
    """
    normalized = normalize_search_query(request.query)
    terms = tokenize_portuguese_terms(normalized)
    decoded_cursor = decode_cursor(request.cursor) if request.cursor else None

    params: dict[str, Any] = {
        "limit_plus_one": request.limit + 1,
    }
    where_clauses: list[str] = ["mr.archived = FALSE"]

    if request.scope == "documents":
        where_clauses.append("mr.entity_type = 'documento'")
    elif request.scope == "events":
        where_clauses.append("mr.entity_type = 'evento'")

    if normalized:
        params["fts_query"] = normalized
        params["trgm_query"] = normalized
        rank_expr = (
            "GREATEST("
            "ts_rank_cd(sinse_metadata_search_tsv(mr.record_key, mr.entity_type, mr.entity_ref, "
            "mr.provenance, mr.source_ref, mr.tags_json), websearch_to_tsquery('portuguese', :fts_query)), "
            "similarity(mr.record_key || ' ' || mr.entity_ref, :trgm_query)"
            ")"
        )
        where_clauses.append(
            "("
            "sinse_metadata_search_tsv(mr.record_key, mr.entity_type, mr.entity_ref, "
            "mr.provenance, mr.source_ref, mr.tags_json) @@ websearch_to_tsquery('portuguese', :fts_query) "
            "OR mr.record_key % :trgm_query "
            "OR mr.entity_ref % :trgm_query"
            ")"
        )
    else:
        rank_expr = "0.0::double precision"

    if decoded_cursor is not None:
        params["cursor_rank"] = round(float(decoded_cursor.rank_score), 6)
        params["cursor_updated_at"] = _canonical_iso_utc(decoded_cursor.updated_at)
        params["cursor_id"] = decoded_cursor.record_id
        where_clauses.append(
            "(ranked.rank_score, ranked.updated_at, ranked.id::text) "
            "< (:cursor_rank, CAST(:cursor_updated_at AS timestamptz), :cursor_id)"
        )

    inner_where = " AND ".join(
        clause for clause in where_clauses if not clause.startswith("(ranked.")
    )
    outer_where = (
        "WHERE (ranked.rank_score, ranked.updated_at, ranked.id::text) "
        "< (:cursor_rank, CAST(:cursor_updated_at AS timestamptz), :cursor_id)"
        if decoded_cursor is not None
        else ""
    )

    sql = (
        "WITH ranked AS ("
        "SELECT mr.id, mr.record_key, mr.entity_type, mr.entity_ref, "
        "mr.provenance, mr.source_ref, mr.tags_json, mr.updated_at, "
        f"{rank_expr} AS rank_score "
        "FROM metadata_records mr "
        f"WHERE {inner_where}"
        ") "
        "SELECT id, record_key, entity_type, entity_ref, provenance, source_ref, tags_json, updated_at, rank_score "
        "FROM ranked "
        f"{outer_where} "
        "ORDER BY rank_score DESC, updated_at DESC, id::text DESC "
        "LIMIT :limit_plus_one"
    ).strip()

    return ParameterizedSearchPlan(
        sql=sql,
        params=params,
        normalized_query=normalized,
        terms=terms,
        engine="pg_fts_portuguese_trgm",
    )


def paginate_ranked_records(
    records: Sequence[Mapping[str, Any]],
    request: SearchPageRequest,
) -> dict[str, Any]:
    """Reference deterministic keyset pagination for offline verification and contract parity."""
    terms = tokenize_portuguese_terms(request.query)
    decoded_cursor = decode_cursor(request.cursor) if request.cursor else None

    scored: list[tuple[float, str, str, Mapping[str, Any]]] = []
    for rec in records:
        if request.scope == "documents" and rec.get("scope") != "documents":
            continue
        if request.scope == "events" and rec.get("scope") != "events":
            continue
        haystack_raw = " ".join(
            [
                str(rec.get("title") or ""),
                str(rec.get("entityType") or ""),
                str(rec.get("entityRef") or ""),
                str(rec.get("provenance") or ""),
                str(rec.get("sourceRef") or ""),
                str(rec.get("excerpt") or ""),
                " ".join(str(t) for t in rec.get("tags", [])),
            ]
        )
        haystack_tokens = set(tokenize_portuguese_terms(haystack_raw))
        if terms:
            matched = sum(1 for t in terms if t in haystack_tokens)
            if matched == 0:
                continue
            rank = round(matched / float(len(terms)), 6)
        else:
            rank = 0.0
        updated_iso = _canonical_iso_utc(str(rec.get("updatedAt") or "1970-01-01T00:00:00Z"))
        rid = str(rec.get("id") or "")
        scored.append((rank, updated_iso, rid, rec))

    scored.sort(key=lambda row: (row[0], row[1], row[2]), reverse=True)

    if decoded_cursor is not None:
        cursor_key = (
            round(float(decoded_cursor.rank_score), 6),
            _canonical_iso_utc(decoded_cursor.updated_at),
            decoded_cursor.record_id,
        )
        scored = [row for row in scored if (row[0], row[1], row[2]) < cursor_key]

    has_more = len(scored) > request.limit
    page_rows = scored[: request.limit]
    next_cursor: str | None = None
    if has_more and page_rows:
        last = page_rows[-1]
        next_cursor = encode_cursor(
            SearchCursor(rank_score=last[0], updated_at=last[1], record_id=last[2])
        )

    items = [row[3] for row in page_rows]
    return {
        "items": items,
        "hasMore": has_more,
        "nextCursor": next_cursor,
        "limit": request.limit,
    }
