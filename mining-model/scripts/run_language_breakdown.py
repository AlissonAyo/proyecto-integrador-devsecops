"""Desglose de métricas de `test` por lenguaje (Fase 5 — Assess, v2).

Usa los artefactos ya entrenados y los umbrales calibrados en `val`; no reajusta nada sobre `test`.
Permite verificar que el soporte de TypeScript agregado en v2 rinde de forma comparable a Java/Python.
"""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from vulnminer.ml.inference import load_model_bundle
from vulnminer.ml.training import apply_thresholds, compute_multilabel_metrics

ROOT_DIR = Path(__file__).resolve().parents[1]
PROCESSED_DIR = ROOT_DIR / "data" / "processed"
OUT_PATH = ROOT_DIR / "artifacts" / "model_metrics_test_by_language.json"


def run_language_breakdown() -> dict[str, object]:
    bundle = load_model_bundle()
    classes = list(bundle.classes)
    test_df = pd.read_csv(PROCESSED_DIR / "test.csv", keep_default_na=False)

    results: dict[str, object] = {}
    for lang, group in test_df.groupby("language"):
        y_true = pd.DataFrame(
            [[int(c in str(labels).split(";")) for c in classes] for labels in group["all_owasp_labels"]]
        ).to_numpy()
        probs = bundle.model.predict_proba(bundle.feature_pipeline.transform(group["code"].tolist()))
        y_pred = apply_thresholds(probs, bundle.thresholds, classes)

        negatives = group["is_vulnerable"].to_numpy() == 0
        flagged = y_pred.sum(axis=1) > 0
        results[str(lang)] = {
            "muestras": int(len(group)),
            "vulnerables": int((~negatives).sum()),
            "no_vulnerables": int(negatives.sum()),
            "metricas": compute_multilabel_metrics(y_true, y_pred),
            # Proporción de fragmentos NO vulnerables a los que el modelo asigna alguna categoría
            "tasa_falsos_positivos_muestras_negativas": round(float(flagged[negatives].mean()), 4)
            if negatives.any()
            else None,
            "deteccion_muestras_vulnerables": round(float(flagged[~negatives].mean()), 4)
            if (~negatives).any()
            else None,
        }

    OUT_PATH.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    return results


if __name__ == "__main__":
    print(json.dumps(run_language_breakdown(), indent=2, ensure_ascii=False))
