"""Pruebas reproducibles de verificación de la Fase 2 (SEMMA — Explore)."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[1]
FIG_DIR = ROOT_DIR / "docs" / "figuras" / "explore"
PROCESSED_DIR = ROOT_DIR / "data" / "processed"


def test_explore_notebook_executed_cleanly_without_errors() -> None:
    nb_path = ROOT_DIR / "notebooks" / "02_explore.ipynb"
    assert nb_path.exists()
    nb = json.loads(nb_path.read_text(encoding="utf-8"))
    code_cells = [c for c in nb["cells"] if c.get("cell_type") == "code"]
    assert len(code_cells) >= 10
    for idx, cell in enumerate(code_cells):
        assert cell.get("execution_count") is not None, f"Celda de código {idx} no ejecutada"
        for out in cell.get("outputs", []):
            assert out.get("output_type") != "error", f"Error en celda {idx}: {out.get('evalue')}"


def test_five_minimum_pdf_charts_exported() -> None:
    expected_charts = [
        "01_distribucion_categorias_owasp.png",
        "02_vulnerables_vs_no_vulnerables.png",
        "03_registros_por_lenguaje.png",
        "04_frecuencia_patrones_sintacticos.png",
        "05_desbalance_entre_clases.png",
    ]
    for name in expected_charts:
        fpath = FIG_DIR / name
        assert fpath.exists(), f"Falta gráfico obligatorio: {name}"
        assert fpath.stat().st_size > 10_000, f"Gráfico {name} sospechosamente pequeño"


def test_explore_summary_matches_real_train_csv_and_conclusions_exist() -> None:
    summary_path = FIG_DIR / "explore_summary.json"
    conclusions_path = ROOT_DIR / "docs" / "EXPLORE_CONCLUSIONES.md"
    assert summary_path.exists()
    assert conclusions_path.exists()

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    train_df = pd.read_csv(PROCESSED_DIR / "train.csv", keep_default_na=False)

    assert summary["train_rows"] == len(train_df)
    assert summary["train_vulnerable"] == int((train_df["is_vulnerable"] == 1).sum())
    assert summary["train_non_vulnerable"] == int((train_df["is_vulnerable"] == 0).sum())
    assert all(v == 0 for v in summary["quality_checks"].values())
    assert len(summary["owasp_counts_train"]) == 12
    assert summary["imbalance_ratio_max_min"] > 1.0
    for row in summary["partition_independence"]:
        assert row["solapamiento_code_hash"] == 0
        assert row["solapamiento_origin_unit"] == 0
        assert row["solapamiento_source_group"] == 0
