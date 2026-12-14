"""Catálogo oficial de estándares OWASP y correspondencias CWE."""

from vulnminer.catalog.owasp_catalog import (
    CWE_TO_OWASP_MAP,
    OWASP_CATALOG,
    get_evaluated_categories,
    get_not_evaluated_categories,
    get_represented_categories,
)

__all__ = [
    "CWE_TO_OWASP_MAP",
    "OWASP_CATALOG",
    "get_evaluated_categories",
    "get_not_evaluated_categories",
    "get_represented_categories",
]
