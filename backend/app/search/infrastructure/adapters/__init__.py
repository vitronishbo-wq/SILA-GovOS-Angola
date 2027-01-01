"""Infrastructure adapters implementing SearchIndexPort (TD-11)."""

from .sqlalchemy_adapter import (
    SearchIndexUnavailableError,
    SqlAlchemySearchAdapter,
)

__all__ = [
    "SearchIndexUnavailableError",
    "SqlAlchemySearchAdapter",
]
