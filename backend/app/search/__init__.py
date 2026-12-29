"""Pure domain module for indexed Portuguese FTS search contracts and cursor pagination."""

from .domain import (
    DEFAULT_SEARCH_LIMIT,
    MAX_SEARCH_LIMIT,
    MAX_SEARCH_QUERY_LENGTH,
    InvalidSearchCursorError,
    ParameterizedSearchPlan,
    SearchCursor,
    SearchPageRequest,
    build_pg_fts_plan,
    build_safe_excerpt,
    decode_cursor,
    encode_cursor,
    normalize_search_query,
    paginate_ranked_records,
    tokenize_portuguese_terms,
)

__all__ = [
    "DEFAULT_SEARCH_LIMIT",
    "MAX_SEARCH_LIMIT",
    "MAX_SEARCH_QUERY_LENGTH",
    "InvalidSearchCursorError",
    "ParameterizedSearchPlan",
    "SearchCursor",
    "SearchPageRequest",
    "build_pg_fts_plan",
    "build_safe_excerpt",
    "decode_cursor",
    "encode_cursor",
    "normalize_search_query",
    "paginate_ranked_records",
    "tokenize_portuguese_terms",
]
