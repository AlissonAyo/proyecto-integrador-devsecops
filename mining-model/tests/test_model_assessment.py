"""Pruebas de métricas y evaluación independiente de la Fase 5 (Assess)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

import numpy as np
import pandas as pd

from vulnminer.ml.evaluation import evaluate_test_predictions

ROOT_DIR = Path(__file__).resolve().parents[1]


def test_test_assessment_metrics_and_confusion_counts() -> None:
    y_true = np.array([[1, 0], [1, 1], [0, 0], [0, 1]], dtype=np.int32)
    y_prob = np.array([[0.8, 0.7], [0.2, 0.8], [0.6, 0.1], [0.2, 0.4]])
    result = evaluate_test_predictions(
        y_true,
        y_prob,
        ["A01:2025", "API1:2023"],
        {"A01:2025": 0.5, "API1:2023": 0.5},
    )

    assert result.metrics["f1_macro"] == 0.5
    assert result.metrics["f1_micro"] == 0.5
    assert result.metrics["hamming_loss"] == 0.5
    assert result.per_class[["tn", "fp", "fn", "tp"]].values.tolist() == [
        [1, 1, 1, 1],
        [1, 1, 1, 1],
    ]


def test_assessment_uses_saved_validation_thresholds_and_only_test_rows() -> None:
    completed = subprocess.run(
        [sys.executable, str(ROOT_DIR / "scripts" / "run_model_assessment.py")],
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
        check=True,
    )
    result = json.loads(completed.stdout)
    metadata = json.loads((ROOT_DIR / "artifacts" / "model_metadata.json").read_text(encoding="utf-8"))

    assert result["evaluation_split"] == "test"
    test_rows = len(pd.read_csv(ROOT_DIR / "data" / "processed" / "test.csv", keep_default_na=False))
    assert result["test_sample_count"] == test_rows
    assert result["thresholds"] == metadata["thresholds"]
    assert set(result["metrics_test"]) == {
        "precision_macro",
        "recall_macro",
        "f1_macro",
        "precision_micro",
        "recall_micro",
        "f1_micro",
        "hamming_loss",
    }
    assert len(result["per_class_test"]) == len(metadata["classes"]) == 12
    assert len(result["confusion_matrices"]) == 12
    assert result["error_counts"]["false_positive"] + result["error_counts"]["false_negative"] > 0
