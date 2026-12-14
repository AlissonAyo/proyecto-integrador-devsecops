"""Métricas y análisis de errores para la Fase 5: Assess."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.metrics import multilabel_confusion_matrix

from vulnminer.ml.training import apply_thresholds, compute_multilabel_metrics


@dataclass(frozen=True)
class TestAssessment:
    """Resultados del modelo sobre un conjunto de prueba independiente."""

    metrics: dict[str, float]
    per_class: pd.DataFrame
    confusion_matrices: np.ndarray
    y_pred: np.ndarray


def evaluate_test_predictions(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    class_names: list[str],
    thresholds: dict[str, float],
) -> TestAssessment:
    """Calcula métricas multietiqueta y matrices con umbrales fijados previamente en validación."""
    if y_true.ndim != 2 or y_prob.ndim != 2:
        raise ValueError("y_true y y_prob deben ser matrices bidimensionales.")
    if y_true.shape != y_prob.shape:
        raise ValueError(f"Dimensiones incompatibles: y_true={y_true.shape}, y_prob={y_prob.shape}.")
    if y_true.shape[1] != len(class_names):
        raise ValueError("El número de columnas debe coincidir con class_names.")
    if set(thresholds) != set(class_names):
        raise ValueError("Debe existir exactamente un umbral de validación por categoría.")
    if not np.isin(y_true, (0, 1)).all():
        raise ValueError("y_true debe contener etiquetas binarias (0/1).")
    if not np.isfinite(y_prob).all() or (y_prob < 0).any() or (y_prob > 1).any():
        raise ValueError("y_prob debe contener probabilidades finitas entre 0 y 1.")
    if any(not 0 <= float(value) <= 1 for value in thresholds.values()):
        raise ValueError("Los umbrales deben estar dentro del intervalo [0, 1].")

    y_pred = apply_thresholds(y_prob, thresholds, class_names)
    confusion = multilabel_confusion_matrix(y_true, y_pred, labels=np.arange(len(class_names)))
    rows: list[dict[str, int | float | str]] = []
    for index, category in enumerate(class_names):
        tn, fp, fn, tp = (int(value) for value in confusion[index].ravel())
        rows.append(
            {
                "owasp_category": category,
                "support_true": int(y_true[:, index].sum()),
                "predicted_positive": int(y_pred[:, index].sum()),
                "tn": tn,
                "fp": fp,
                "fn": fn,
                "tp": tp,
                "precision": round(tp / (tp + fp), 4) if tp + fp else 0.0,
                "recall": round(tp / (tp + fn), 4) if tp + fn else 0.0,
                "f1": round(2 * tp / (2 * tp + fp + fn), 4) if 2 * tp + fp + fn else 0.0,
            }
        )

    return TestAssessment(
        metrics=compute_multilabel_metrics(y_true, y_pred),
        per_class=pd.DataFrame(rows),
        confusion_matrices=confusion,
        y_pred=y_pred,
    )
