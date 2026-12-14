"""Pruebas de auditoría técnica profunda para la Fase 1 (SEMMA — Sample)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pandas as pd

from vulnminer.catalog.owasp_catalog import OWASP_CATALOG
from vulnminer.ml.splitting import extract_token_shingles, jaccard_similarity

PROCESSED_DIR = Path(__file__).resolve().parents[1] / "data" / "processed"


def _load_dataset() -> pd.DataFrame:
    return pd.read_csv(PROCESSED_DIR / "dataset_v1.csv", keep_default_na=False)


def test_sample_files_and_manifest_exist() -> None:
    expected = [
        "dataset_v1.csv",
        "train.csv",
        "val.csv",
        "test.csv",
        "cwe_owasp_mapping.csv",
        "sources_manifest.json",
    ]
    for filename in expected:
        assert (PROCESSED_DIR / filename).exists(), f"Falta el artefacto obligatorio {filename}"

    manifest = json.loads((PROCESSED_DIR / "sources_manifest.json").read_text(encoding="utf-8"))
    assert manifest["total_records"] >= 600
    assert manifest["non_vulnerable_records"] >= 150
    assert len(manifest["sources"]) == 4


def test_dataset_meets_volumes_and_language_class_balance() -> None:
    df = _load_dataset()
    assert len(df) >= 600
    assert int((df["is_vulnerable"] == 0).sum()) >= 150
    assert df["code"].str.strip().ne("").all()

    # Cada lenguaje soportado (java, python, typescript, config) debe tener ejemplos positivos Y negativos suficientes
    ct = pd.crosstab(df["language"], df["is_vulnerable"])
    for lang in ("java", "python", "typescript", "config"):
        assert ct.loc[lang, 0] >= 20, f"Insuficientes ejemplos negativos en {lang}: {ct.loc[lang, 0]}"
        assert ct.loc[lang, 1] >= 20, f"Insuficientes ejemplos positivos en {lang}: {ct.loc[lang, 1]}"


def test_owasp_coverage_and_per_split_minimum_support() -> None:
    df = _load_dataset()
    for col, min_cats in (("owasp_2025", 5), ("owasp_api_2023", 4)):
        exploded = (
            df.assign(cat=df[col].str.split(";"))
            .explode("cat")
            .loc[lambda d: d["cat"].str.strip() != ""]
        )
        cats = set(exploded["cat"])
        assert len(cats) >= min_cats
        for code in cats:
            assert code in OWASP_CATALOG

        # Cada categoría representada debe aparecer en train, val y test con soporte mínimo
        by_split = pd.crosstab(exploded["cat"], exploded["split"])
        for cat_code, row in by_split.iterrows():
            assert row["train"] >= 10, f"Soporte insuficiente en train para {cat_code}: {row.to_dict()}"
            assert row["val"] >= 3, f"Soporte insuficiente en val para {cat_code}: {row.to_dict()}"
            assert row["test"] >= 3, f"Soporte insuficiente en test para {cat_code}: {row.to_dict()}"


def test_zero_duplicates_and_zero_family_or_origin_leakage_all_pairs() -> None:
    df = _load_dataset()
    assert df["code_hash"].nunique() == len(df)

    splits = {
        s: pd.read_csv(PROCESSED_DIR / f"{s}.csv", keep_default_na=False)
        for s in ("train", "val", "test")
    }
    assert sum(len(v) for v in splits.values()) == len(df)

    for s1, s2 in (("train", "val"), ("train", "test"), ("val", "test")):
        assert set(splits[s1]["code_hash"]).isdisjoint(set(splits[s2]["code_hash"]))
        assert set(splits[s1]["source_group"]).isdisjoint(set(splits[s2]["source_group"]))
        assert set(splits[s1]["origin_unit"]).isdisjoint(set(splits[s2]["origin_unit"]))


def test_cross_split_code_family_jaccard_strictly_bounded_all_pairs() -> None:
    splits = {
        s: pd.read_csv(PROCESSED_DIR / f"{s}.csv", keep_default_na=False)
        for s in ("train", "val", "test")
    }
    for s1, s2 in (("train", "val"), ("train", "test"), ("val", "test")):
        for lang in ("java", "python", "typescript", "config"):
            sh1 = [
                extract_token_shingles(c, k=4)
                for c in splits[s1][splits[s1]["language"] == lang]["code"]
            ]
            sh2 = [
                extract_token_shingles(c, k=4)
                for c in splits[s2][splits[s2]["language"] == lang]["code"]
            ]
            for a in sh1:
                max_sim = max((jaccard_similarity(a, b) for b in sh2), default=0.0)
                assert max_sim < 0.55, (
                    f"Fuga de familia de código ({max_sim:.3f} >= 0.55) entre {s1} y {s2} en {lang}"
                )


def test_no_artificial_label_leaking_tokens_in_code_or_filenames() -> None:
    df = _load_dataset()
    assert not df["source_file"].str.lower().str.contains(r"safe|secure|insecure|vuln", regex=True).any()

    forbidden_code_patterns = [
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
        r"\bvuln_app\b",
    ]
    for pat in forbidden_code_patterns:
        hits = int(df["code"].str.lower().str.contains(pat, regex=True).sum())
        assert hits == 0, f"Patrón artificial que revela etiqueta encontrado ({pat}): {hits} casos"


def test_split_proportions_close_to_70_15_15() -> None:
    df = _load_dataset()
    props = df["split"].value_counts(normalize=True).to_dict()
    assert 0.65 <= props["train"] <= 0.75
    assert 0.12 <= props["val"] <= 0.19
    assert 0.12 <= props["test"] <= 0.19
