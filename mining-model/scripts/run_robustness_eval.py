"""Evaluación de estabilidad v1 vs v2 con particiones repetidas (Fase 5 — Assess, v2).

Con ~150 muestras de `test` y 4-6 positivos por categoría, una única partición 70/15/15 produce
métricas muy variables. Este script repite la partición agrupada y estratificada con varias semillas y,
en cada una, entrena con la MISMA receta de Modify/Model (selección y umbrales F0.5 por validación
cruzada agrupada en train+val, modelo final ajustado solo en train):

- Modelo A (datos v1): solo los registros de las fuentes del Laboratorio 1 dentro de `train`.
- Modelo B (datos v2): todo `train` (v1 + TypeScript + líneas base de código ordinario).

Ambos se evalúan sobre el MISMO `test` de cada semilla, completo y restringido a registros v1,
para responder si los datos nuevos mejoran o empeoran el modelo. No modifica los artefactos de la CLI.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd

from vulnminer.features import (
    OwaspMultiLabelEncoder,
    build_feature_pipeline,
    clean_and_validate_dataframe,
    extract_code_inputs,
)
from vulnminer.ml.splitting import grouped_stratified_split
from vulnminer.ml.training import apply_thresholds, compute_multilabel_metrics, select_with_grouped_cv

ROOT_DIR = Path(__file__).resolve().parents[1]
PROCESSED_DIR = ROOT_DIR / "data" / "processed"
OUT_PATH = ROOT_DIR / "artifacts" / "model_robustness_v1_vs_v2.json"
SEEDS = (7, 21, 42, 84, 123)
V2_ORIGIN_PREFIXES = ("ts_", "npm_", "base_", "base2_", "inj_")


def _is_v2_record(row: pd.Series) -> bool:
    return str(row["origin_unit"]).startswith(V2_ORIGIN_PREFIXES)


def _pipeline_factory():
    return build_feature_pipeline(max_tfidf_features=3000, ngram_range=(1, 2), min_df=2, max_df=0.95)


def _fit_and_evaluate(
    train_df: pd.DataFrame, val_df: pd.DataFrame, test_sets: dict[str, pd.DataFrame], seed: int
) -> dict[str, object]:
    """Misma receta que `run_model_training.py`: selección y umbrales por CV agrupada en train+val,
    modelo final entrenado sobre train."""
    encoder = OwaspMultiLabelEncoder()
    y_train = encoder.fit_transform(train_df["all_owasp_labels"])
    y_val = encoder.transform(val_df["all_owasp_labels"])
    classes = list(encoder.classes_)
    dev_df = pd.concat([train_df, val_df], ignore_index=True)

    result = select_with_grouped_cv(
        codes=extract_code_inputs(dev_df),
        y=np.vstack([y_train, y_val]),
        groups=dev_df["source_group"].to_numpy(),
        strata=dev_df["primary_category"].to_numpy(),
        class_names=classes,
        pipeline_factory=_pipeline_factory,
        random_state=seed,
    )
    pipeline = _pipeline_factory()
    best = result["best_spec"].build()
    best.fit(pipeline.fit_transform(extract_code_inputs(train_df)), y_train)
    thresholds = result["best_result"].thresholds

    metrics: dict[str, object] = {"modelo": result["best_result"].model_name}
    for name, test_df in test_sets.items():
        probs = best.predict_proba(pipeline.transform(extract_code_inputs(test_df)))
        y_pred = apply_thresholds(probs, thresholds, classes)
        y_true = encoder.transform(test_df["all_owasp_labels"])
        scores = compute_multilabel_metrics(y_true, y_pred)
        negatives = test_df["is_vulnerable"].to_numpy() == 0
        scores["tasa_fp_muestras_negativas"] = round(float((y_pred.sum(axis=1) > 0)[negatives].mean()), 4)
        metrics[name] = scores
    return metrics


def _summary(runs: list[dict[str, object]], model_key: str, test_key: str) -> dict[str, dict[str, float]]:
    keys = runs[0][model_key][test_key].keys()  # type: ignore[index]
    return {
        k: {
            "media": round(float(np.mean([r[model_key][test_key][k] for r in runs])), 4),  # type: ignore[index]
            "desv": round(float(np.std([r[model_key][test_key][k] for r in runs])), 4),  # type: ignore[index]
        }
        for k in keys
    }


def run_robustness_eval() -> dict[str, object]:
    full = pd.read_csv(PROCESSED_DIR / "dataset_v1.csv", keep_default_na=False).drop(columns=["split"])
    runs: list[dict[str, object]] = []
    for seed in SEEDS:
        split_df = grouped_stratified_split(full, group_col="source_group", random_state=seed)
        parts = {s: clean_and_validate_dataframe(split_df[split_df["split"] == s].reset_index(drop=True))[0]
                 for s in ("train", "val", "test")}
        v1_mask = {s: ~parts[s].apply(_is_v2_record, axis=1) for s in parts}
        test_sets = {
            "test_completo": parts["test"],
            "test_solo_v1": parts["test"][v1_mask["test"]].reset_index(drop=True),
        }
        model_a = _fit_and_evaluate(
            parts["train"][v1_mask["train"]].reset_index(drop=True),
            parts["val"][v1_mask["val"]].reset_index(drop=True),
            test_sets,
            seed,
        )
        model_b = _fit_and_evaluate(parts["train"], parts["val"], test_sets, seed)
        runs.append({"semilla": seed, "modelo_A_datos_v1": model_a, "modelo_B_datos_v2": model_b})
        print(f"semilla {seed}: listo", flush=True)

    report = {
        "semillas": list(SEEDS),
        "resumen": {
            model: {test: _summary(runs, model, test) for test in ("test_completo", "test_solo_v1")}
            for model in ("modelo_A_datos_v1", "modelo_B_datos_v2")
        },
        "ejecuciones": runs,
    }
    OUT_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report


if __name__ == "__main__":
    summary = run_robustness_eval()["resumen"]
    print(json.dumps(summary, indent=2, ensure_ascii=False))
