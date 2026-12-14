"""Ejecuta Assess únicamente sobre test, sin reentrenar ni modificar umbrales."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from scipy import sparse

from vulnminer.ml.evaluation import evaluate_test_predictions

ROOT_DIR = Path(__file__).resolve().parents[1]
FEATURES_DIR = ROOT_DIR / "data" / "processed" / "features"
ARTIFACTS_DIR = ROOT_DIR / "artifacts"


def _build_error_analysis(
    records: pd.DataFrame,
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: np.ndarray,
    class_names: list[str],
    thresholds: dict[str, float],
) -> pd.DataFrame:
    """Relaciona decisiones incorrectas con identificadores de filas del test sin exportar código."""
    rows: list[dict[str, Any]] = []
    for row_index, record in records.reset_index(drop=True).iterrows():
        true_labels = [name for col, name in enumerate(class_names) if y_true[row_index, col] == 1]
        predicted_labels = [name for col, name in enumerate(class_names) if y_pred[row_index, col] == 1]
        for col, category in enumerate(class_names):
            actual = int(y_true[row_index, col])
            predicted = int(y_pred[row_index, col])
            if actual == predicted:
                continue
            rows.append(
                {
                    "record_id": record["record_id"],
                    "language": record["language"],
                    "source_name": record["source_name"],
                    "source_file": record["source_file"],
                    "vulnerability_type": record["vulnerability_type"],
                    "error_type": "false_positive" if predicted else "false_negative",
                    "owasp_category": category,
                    "true_labels": "|".join(true_labels),
                    "predicted_labels": "|".join(predicted_labels),
                    "probability": round(float(y_prob[row_index, col]), 6),
                    "threshold": float(thresholds[category]),
                }
            )
    return pd.DataFrame(
        rows,
        columns=[
            "record_id",
            "language",
            "source_name",
            "source_file",
            "vulnerability_type",
            "error_type",
            "owasp_category",
            "true_labels",
            "predicted_labels",
            "probability",
            "threshold",
        ],
    )


def run_model_assessment(root_dir: Path = ROOT_DIR) -> dict[str, Any]:
    """Mide el modelo congelado sobre test y exporta métricas, confusiones y errores."""
    features_dir = root_dir / "data" / "processed" / "features"
    artifacts_dir = root_dir / "artifacts"
    required = [
        features_dir / "X_test.npz",
        features_dir / "y_test.npy",
        root_dir / "data" / "processed" / "test.csv",
        artifacts_dir / "model.joblib",
        artifacts_dir / "model_metadata.json",
    ]
    missing = [path for path in required if not path.is_file()]
    if missing:
        raise FileNotFoundError(f"Faltan artefactos requeridos para Assess: {missing}")

    metadata = json.loads((artifacts_dir / "model_metadata.json").read_text(encoding="utf-8"))
    records = pd.read_csv(root_dir / "data" / "processed" / "test.csv", keep_default_na=False)
    if set(records["split"].unique()) != {"test"}:
        raise ValueError("El archivo de evaluación debe contener exclusivamente filas del split test.")

    X_test = sparse.load_npz(features_dir / "X_test.npz")
    y_test = np.load(features_dir / "y_test.npy")
    if X_test.shape[0] != len(records) or y_test.shape[0] != len(records):
        raise ValueError("Las filas de test.csv, X_test y y_test no están alineadas.")

    model = joblib.load(artifacts_dir / "model.joblib")
    class_names = list(metadata["classes"])
    thresholds = {name: float(value) for name, value in metadata["thresholds"].items()}
    y_prob = model.predict_proba(X_test)
    assessment = evaluate_test_predictions(y_test, y_prob, class_names, thresholds)
    errors = _build_error_analysis(
        records, y_test, assessment.y_pred, y_prob, class_names, thresholds
    )

    confusion_rows = []
    for index, category in enumerate(class_names):
        tn, fp, fn, tp = (int(value) for value in assessment.confusion_matrices[index].ravel())
        confusion_rows.append(
            {"owasp_category": category, "tn": tn, "fp": fp, "fn": fn, "tp": tp}
        )
    confusion_df = pd.DataFrame(confusion_rows)
    per_class_path = features_dir / "per_class_metrics_test.csv"
    confusion_path = features_dir / "confusion_matrices_test.csv"
    errors_path = features_dir / "error_analysis_test.csv"
    assessment.per_class.to_csv(per_class_path, index=False, encoding="utf-8")
    confusion_df.to_csv(confusion_path, index=False, encoding="utf-8")
    errors.to_csv(errors_path, index=False, encoding="utf-8")

    val_metrics = metadata["val_metrics_optimized_thresholds"]
    comparison = {
        metric: round(float(assessment.metrics[metric]) - float(val_metrics[metric]), 4)
        for metric in assessment.metrics
    }
    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "evaluation_split": "test",
        "test_sample_count": int(len(records)),
        "selected_model_name": metadata["selected_model_name"],
        "hyperparams": metadata["hyperparams"],
        "thresholds_source": "artifacts/model_metadata.json (calibrated on val; unchanged)",
        "thresholds": thresholds,
        "metrics_test": assessment.metrics,
        "metrics_val_reference": val_metrics,
        "test_minus_val": comparison,
        "per_class_test": assessment.per_class.to_dict(orient="records"),
        "confusion_matrices": confusion_rows,
        "error_counts": {
            "false_positive": int((errors["error_type"] == "false_positive").sum()),
            "false_negative": int((errors["error_type"] == "false_negative").sum()),
        },
        "artifacts": {
            "per_class_metrics": str(per_class_path.relative_to(root_dir)),
            "confusion_matrices": str(confusion_path.relative_to(root_dir)),
            "error_analysis": str(errors_path.relative_to(root_dir)),
        },
    }
    (artifacts_dir / "model_metrics_test.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return payload


if __name__ == "__main__":
    print(json.dumps(run_model_assessment(), indent=2, ensure_ascii=False))
