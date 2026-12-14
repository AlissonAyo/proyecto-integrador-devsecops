"""Script de auditoría técnica reproducible para la Fase 1 (Sample)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pandas as pd

from vulnminer.catalog.owasp_catalog import (
    CWE_TO_OWASP_MAP,
    OWASP_CATALOG,
    get_not_evaluated_categories,
    get_represented_categories,
)
from vulnminer.ml.splitting import extract_token_shingles, jaccard_similarity

ROOT_DIR = Path(__file__).resolve().parents[1]
PROCESSED_DIR = ROOT_DIR / "data" / "processed"

# Patrones prohibidos que delatarían artificialmente la etiqueta (excluyendo APIs reales como yaml.safe_load o SESSION_COOKIE_SECURE)
FORBIDDEN_LEAK_PATTERNS = [
    r"\bsqli\b",
    r"\bcmdi\b",
    r"\bpathtraver\b",
    r"\bweakrand\b",
    r"\bxpathi\b",
    r"\bldapi\b",
    r"\bsecurecookie\b",
    r"\btrustbound\b",
    r"\bcodeinj\b",
    r"benchmarktest\w*",
    r"def\s+\w*(?:safe|secure|insecure|vuln)\w*",
    r"\bpublic\s+\S+\s+\w*(?:safe|secure|insecure|vuln)\w*\s*\(",
    r"\bunbounded_",
    r"\bvuln_app\b",
]


def run_audit() -> dict[str, object]:
    df = pd.read_csv(PROCESSED_DIR / "dataset_v1.csv", keep_default_na=False)
    splits = {s: df[df["split"] == s] for s in ("train", "val", "test")}

    # 1. Cross-split Jaccard y cero duplicados entre los 3 pares (train-val, train-test, val-test)
    cross_jaccard: dict[str, float] = {}
    for s1, s2 in (("train", "val"), ("train", "test"), ("val", "test")):
        max_sim = 0.0
        for lang in ("java", "python", "config"):
            sh1 = [
                extract_token_shingles(c, 4)
                for c in splits[s1][splits[s1]["language"] == lang]["code"]
            ]
            sh2 = [
                extract_token_shingles(c, 4)
                for c in splits[s2][splits[s2]["language"] == lang]["code"]
            ]
            for a in sh1:
                best = max((jaccard_similarity(a, b) for b in sh2), default=0.0)
                if best > max_sim:
                    max_sim = best
        cross_jaccard[f"{s1}_{s2}"] = round(max_sim, 4)

    # 2. Independencia de familias y unidades de origen
    group_overlaps = {
        "train_val_groups": len(set(splits["train"]["source_group"]) & set(splits["val"]["source_group"])),
        "train_test_groups": len(set(splits["train"]["source_group"]) & set(splits["test"]["source_group"])),
        "val_test_groups": len(set(splits["val"]["source_group"]) & set(splits["test"]["source_group"])),
        "train_test_origins": len(set(splits["train"]["origin_unit"]) & set(splits["test"]["origin_unit"])),
    }

    # 5. Búsqueda de tokens artificiales que delaten etiquetas en código o rutas de archivo
    code_leaks: dict[str, int] = {}
    for pat in FORBIDDEN_LEAK_PATTERNS:
        cnt = int(df["code"].str.lower().str.contains(pat, regex=True).sum())
        if cnt > 0:
            code_leaks[pat] = cnt

    file_leaks = int(
        df["source_file"].str.lower().str.contains(r"safe|secure|insecure|vuln", regex=True).sum()
    )

    # 6. Distribución por categoría OWASP en cada split y por lenguaje x clase
    owasp_2025_dist = (
        df.assign(cat=df["owasp_2025"].str.split(";"))
        .explode("cat")
        .loc[lambda d: d["cat"] != ""]
        .pipe(lambda d: pd.crosstab(d["cat"], d["split"]))
        .to_dict(orient="index")
    )
    owasp_api_dist = (
        df.assign(cat=df["owasp_api_2023"].str.split(";"))
        .explode("cat")
        .loc[lambda d: d["cat"] != ""]
        .pipe(lambda d: pd.crosstab(d["cat"], d["split"]))
        .to_dict(orient="index")
    )
    lang_class_dist = pd.crosstab(df["language"], df["is_vulnerable"]).to_dict(orient="index")
    split_class_dist = pd.crosstab(df["split"], df["is_vulnerable"]).to_dict(orient="index")

    # 7. Categorías representadas vs evaluadas vs no evaluadas
    represented = [c.code for c in get_represented_categories()]
    not_evaluated = [c.code for c in get_not_evaluated_categories()]

    report = {
        "total_records": int(len(df)),
        "unique_origin_units": int(df["origin_unit"].nunique()),
        "unique_code_families": int(df["source_group"].nunique()),
        "cross_split_max_jaccard": cross_jaccard,
        "group_overlaps": group_overlaps,
        "code_leak_hits": code_leaks,
        "filename_leak_hits": file_leaks,
        "language_x_vulnerable": lang_class_dist,
        "split_x_vulnerable": split_class_dist,
        "owasp_2025_by_split": owasp_2025_dist,
        "owasp_api_2023_by_split": owasp_api_dist,
        "represented_pre_assess_categories": represented,
        "explicitly_not_evaluated_categories": not_evaluated,
        "cwe_mappings_count": len(CWE_TO_OWASP_MAP),
        "catalog_total": len(OWASP_CATALOG),
    }
    return report


if __name__ == "__main__":
    print(json.dumps(run_audit(), indent=2, ensure_ascii=False))
