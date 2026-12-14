"""Limpieza, normalización, validación de etiquetas y aislamiento de entradas (Fase 3: Modify)."""

from __future__ import annotations

from dataclasses import dataclass

import pandas as pd

from vulnminer.catalog.owasp_catalog import OWASP_CATALOG
from vulnminer.domain.enums import DatasetCoverageStatus
from vulnminer.ml.splitting import compute_code_hash

# Columnas prohibidas como entrada predictiva X (evita fuga de etiquetas o metadatos de procedencia)
FORBIDDEN_FEATURE_COLUMNS: tuple[str, ...] = (
    "record_id",
    "split",
    "source_type",
    "source_name",
    "source_url",
    "origin_unit",
    "source_group",
    "source_file",
    "is_vulnerable",
    "cwe_id",
    "owasp_2025",
    "owasp_api_2023",
    "all_owasp_labels",
    "primary_category",
    "vulnerability_type",
    "code_hash",
)


@dataclass(frozen=True)
class CleaningSummary:
    """Resumen auditable de la limpieza y validación sobre un subconjunto de datos."""

    initial_rows: int
    final_rows: int
    empty_code_removed: int
    duplicate_hashes_removed: int
    invalid_label_rows_removed: int


def normalize_source_snippet(code: str) -> str:
    """Normaliza saltos de línea y espacios finales conservando operadores, indentación y símbolos."""
    if not isinstance(code, str):
        code = str(code)
    cleaned = code.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.rstrip() for line in cleaned.split("\n")]
    return "\n".join(lines).strip()


def validate_owasp_label_string(label_str: str) -> bool:
    """Comprueba que todas las etiquetas pertenezcan al catálogo oficial y estén representadas."""
    raw = str(label_str).strip()
    if not raw:
        return True
    for code in raw.split(";"):
        token = code.strip()
        if not token or token not in OWASP_CATALOG:
            return False
        if OWASP_CATALOG[token].dataset_status != DatasetCoverageStatus.REPRESENTADA:
            return False
    return True


def clean_and_validate_dataframe(df: pd.DataFrame) -> tuple[pd.DataFrame, CleaningSummary]:
    """Limpia texto de código, valida coherencia de etiquetas y elimina duplicados/inconsistencias."""
    initial_rows = len(df)
    work = df.copy()

    work["code"] = work["code"].astype(str).map(normalize_source_snippet)
    non_empty_mask = work["code"].str.len() > 0
    empty_removed = int((~non_empty_mask).sum())
    work = work.loc[non_empty_mask].reset_index(drop=True)

    # Recalcular code_hash y eliminar duplicados exactos dentro del subconjunto
    work["code_hash"] = work["code"].map(compute_code_hash)
    before_dedup = len(work)
    work = work.drop_duplicates(subset=["code_hash"], keep="first").reset_index(drop=True)
    dup_removed = before_dedup - len(work)

    # Validar coherencia estricta entre is_vulnerable y etiquetas OWASP
    valid_vuln_flag = work["is_vulnerable"].isin([0, 1])
    valid_labels_syntax = work["all_owasp_labels"].map(validate_owasp_label_string)
    coherent_safe = (work["is_vulnerable"] != 0) | (work["all_owasp_labels"].astype(str).str.strip() == "")
    coherent_vuln = (work["is_vulnerable"] != 1) | (work["all_owasp_labels"].astype(str).str.strip() != "")

    valid_mask = valid_vuln_flag & valid_labels_syntax & coherent_safe & coherent_vuln
    invalid_removed = int((~valid_mask).sum())
    work = work.loc[valid_mask].reset_index(drop=True)

    summary = CleaningSummary(
        initial_rows=initial_rows,
        final_rows=len(work),
        empty_code_removed=empty_removed,
        duplicate_hashes_removed=dup_removed,
        invalid_label_rows_removed=invalid_removed,
    )
    return work, summary


def extract_code_inputs(df: pd.DataFrame) -> list[str]:
    """Extrae únicamente la columna `code` limpia como entrada al pipeline (0 metadatos ni etiquetas)."""
    if "code" not in df.columns:
        raise KeyError("El DataFrame debe contener la columna 'code'")
    return [normalize_source_snippet(c) for c in df["code"].tolist()]
