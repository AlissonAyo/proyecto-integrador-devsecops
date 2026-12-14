"""Script reproducible de la Fase 4 (SEMMA — Model).

Verifica que los artefactos de Modify estén completos, entrena los clasificadores
supervisados multietiqueta (Regresión Logística y Random Forest One-vs-Rest) sobre
`X_train`/`y_train`, compara y selecciona el mejor modelo + umbrales EXCLUSIVAMENTE
sobre `X_val`/`y_val`, y serializa el modelo y metadatos para la CLI y Fase 5 (Assess).
"""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from scipy import sparse

from vulnminer.features import build_feature_pipeline, clean_and_validate_dataframe, extract_code_inputs
from vulnminer.ml.training import (
    THRESHOLD_BETA,
    apply_thresholds,
    compute_multilabel_metrics,
    compute_per_class_metrics,
    select_with_grouped_cv,
)

ROOT_DIR = Path(__file__).resolve().parents[1]
PROCESSED_DIR = ROOT_DIR / "data" / "processed"
FEATURES_DIR = ROOT_DIR / "data" / "processed" / "features"
ARTIFACTS_DIR = ROOT_DIR / "artifacts"
CV_FOLDS = 5


def verify_modify_prerequisites() -> None:
    """Comprueba que todos los artefactos requeridos de la Fase 3: Modify existan."""
    required_features = [
        "X_train.npz",
        "X_val.npz",
        "y_train.npy",
        "y_val.npy",
        "modify_summary.json",
    ]
    for fname in required_features:
        if not (FEATURES_DIR / fname).exists():
            raise FileNotFoundError(f"Falta artefacto de Fase 3 Modify: {FEATURES_DIR / fname}")

    for aname in ("feature_pipeline.joblib", "label_binarizer.joblib"):
        if not (ARTIFACTS_DIR / aname).exists():
            raise FileNotFoundError(f"Falta artefacto serializado de Modify: {ARTIFACTS_DIR / aname}")


def run_model_training(random_state: int = 42) -> dict[str, object]:
    """Ejecuta entrenamiento, comparación en `val`, selección y serialización."""
    verify_modify_prerequisites()

    X_train = sparse.load_npz(FEATURES_DIR / "X_train.npz")
    X_val = sparse.load_npz(FEATURES_DIR / "X_val.npz")
    y_train = np.load(FEATURES_DIR / "y_train.npy")
    y_val = np.load(FEATURES_DIR / "y_val.npy")

    label_encoder = joblib.load(ARTIFACTS_DIR / "label_binarizer.joblib")
    class_names = list(label_encoder.classes_)

    # v2: selección y umbrales con validación cruzada agrupada sobre train + val (código crudo;
    # el pipeline se reajusta dentro de cada fold). `test` no se lee en esta fase.
    train_df = clean_and_validate_dataframe(pd.read_csv(PROCESSED_DIR / "train.csv", keep_default_na=False))[0]
    val_df = clean_and_validate_dataframe(pd.read_csv(PROCESSED_DIR / "val.csv", keep_default_na=False))[0]
    dev_df = pd.concat([train_df, val_df], ignore_index=True)
    results = select_with_grouped_cv(
        codes=extract_code_inputs(dev_df),
        y=np.vstack([y_train, y_val]),
        groups=dev_df["source_group"].to_numpy(),
        strata=dev_df["primary_category"].to_numpy(),
        class_names=class_names,
        pipeline_factory=lambda: build_feature_pipeline(
            max_tfidf_features=3000, ngram_range=(1, 2), min_df=2, max_df=0.95
        ),
        n_splits=CV_FOLDS,
        random_state=random_state,
    )

    experiments = results["experiments"]
    best_res = results["best_result"]

    # Modelo final: la configuración elegida se entrena sobre `train` con el pipeline de Modify
    best_est = results["best_spec"].build()
    best_est.fit(X_train, y_train)
    y_pred_val = apply_thresholds(best_est.predict_proba(X_val), best_res.thresholds, class_names)
    per_class_val_df = compute_per_class_metrics(y_val, y_pred_val, class_names)
    per_class_oof_df: pd.DataFrame = results["per_class_oof_df"]
    per_class_oof_df.to_csv(FEATURES_DIR / "per_class_metrics_cv.csv", index=False, encoding="utf-8")

    # Exportar tabla comparativa de todos los experimentos en `val`
    comp_rows = []
    for exp in experiments:
        row = asdict(exp)
        row["hyperparams"] = json.dumps(row["hyperparams"], ensure_ascii=False)
        row.pop("thresholds", None)
        comp_rows.append(row)
    comp_df = pd.DataFrame(comp_rows).sort_values(
        ["f1_macro_opt", "f1_micro_opt"], ascending=False
    ).reset_index(drop=True)
    comp_df.to_csv(FEATURES_DIR / "model_comparison_val.csv", index=False, encoding="utf-8")
    per_class_val_df.to_csv(FEATURES_DIR / "per_class_metrics_val.csv", index=False, encoding="utf-8")

    # Serializar modelo seleccionado y metadatos para la CLI y Assess
    joblib.dump(best_est, ARTIFACTS_DIR / "model.joblib")

    metadata = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "random_state": random_state,
        "selected_model_name": best_res.model_name,
        "selected_algorithm": best_res.algorithm,
        "hyperparams": best_res.hyperparams,
        "uses_class_weight": best_res.uses_class_weight,
        "selection_criterion": (
            f"f1_macro_opt sobre predicciones out-of-fold ({CV_FOLDS} folds agrupados por familia, train+val; "
            "desempate f1_micro_opt, -hamming_loss_opt)"
        ),
        "threshold_criterion": (
            f"F{THRESHOLD_BETA} por clase sobre predicciones out-of-fold "
            "(prioriza precisión: un falso positivo bloquea un merge legítimo)"
        ),
        "final_fit": "configuración seleccionada reentrenada sobre train con el pipeline de Modify",
        "dataset_version": "v2 (Java + Python + TypeScript + configuración)",
        "classes": class_names,
        "thresholds": best_res.thresholds,
        "cv_oof_metrics_default_05": {
            "precision_macro": best_res.precision_macro_05,
            "recall_macro": best_res.recall_macro_05,
            "f1_macro": best_res.f1_macro_05,
            "precision_micro": best_res.precision_micro_05,
            "recall_micro": best_res.recall_micro_05,
            "f1_micro": best_res.f1_micro_05,
            "hamming_loss": best_res.hamming_loss_05,
        },
        "cv_oof_metrics_optimized_thresholds": {
            "precision_macro": best_res.precision_macro_opt,
            "recall_macro": best_res.recall_macro_opt,
            "f1_macro": best_res.f1_macro_opt,
            "precision_micro": best_res.precision_micro_opt,
            "recall_micro": best_res.recall_micro_opt,
            "f1_micro": best_res.f1_micro_opt,
            "hamming_loss": best_res.hamming_loss_opt,
        },
        # Referencia: modelo final sobre val (val participó en la calibración CV, es optimista)
        "val_metrics_optimized_thresholds": compute_multilabel_metrics(y_val, y_pred_val),
        "artifacts": {
            "model": "artifacts/model.joblib",
            "feature_pipeline": "artifacts/feature_pipeline.joblib",
            "label_binarizer": "artifacts/label_binarizer.joblib",
        },
    }
    (ARTIFACTS_DIR / "model_metadata.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    metrics_payload = {
        "generated_at_utc": metadata["generated_at_utc"],
        "selected_model_name": best_res.model_name,
        "experiments": [asdict(e) for e in experiments],
        "per_class_val": per_class_val_df.to_dict(orient="records"),
    }
    (ARTIFACTS_DIR / "model_metrics_val.json").write_text(
        json.dumps(metrics_payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return metadata


if __name__ == "__main__":
    print(json.dumps(run_model_training(), indent=2, ensure_ascii=False))
