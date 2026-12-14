"""Entrenamiento, ajuste de hiperparÃ¡metros, comparaciÃ³n y selecciÃ³n de modelos (Fase 4: Model).

Reglas estrictas de integridad cientÃ­fica y cero fuga de datos:
- Todos los modelos se ajustan EXCLUSIVAMENTE sobre `X_train` e `y_train`.
- La bÃºsqueda de hiperparÃ¡metros, la comparaciÃ³n experimental, la selecciÃ³n del modelo
  y la calibraciÃ³n de umbrales por clase se realizan EXCLUSIVAMENTE sobre `X_val` e `y_val`.
- El conjunto `test` no se carga ni se consulta en ningÃºn punto de esta fase (reservado para Assess).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    f1_score,
    fbeta_score,
    hamming_loss,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.multiclass import OneVsRestClassifier


@dataclass(frozen=True)
class ModelExperimentResult:
    """Resultado experimental reproducible de un modelo candidato evaluado sobre `val`."""

    model_name: str
    algorithm: str
    hyperparams: dict[str, Any]
    uses_class_weight: bool
    precision_macro_05: float
    recall_macro_05: float
    f1_macro_05: float
    precision_micro_05: float
    recall_micro_05: float
    f1_micro_05: float
    hamming_loss_05: float
    precision_macro_opt: float
    recall_macro_opt: float
    f1_macro_opt: float
    precision_micro_opt: float
    recall_micro_opt: float
    f1_micro_opt: float
    hamming_loss_opt: float
    thresholds: dict[str, float]


def compute_multilabel_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, float]:
    """Calcula Precision, Recall, F1 (macro y micro) y Hamming Loss para clasificaciÃ³n multietiqueta."""
    return {
        "precision_macro": round(float(precision_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "recall_macro": round(float(recall_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "f1_macro": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "precision_micro": round(float(precision_score(y_true, y_pred, average="micro", zero_division=0)), 4),
        "recall_micro": round(float(recall_score(y_true, y_pred, average="micro", zero_division=0)), 4),
        "f1_micro": round(float(f1_score(y_true, y_pred, average="micro", zero_division=0)), 4),
        "hamming_loss": round(float(hamming_loss(y_true, y_pred)), 4),
    }


def compute_per_class_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_names: list[str],
) -> pd.DataFrame:
    """Calcula Precision, Recall, F1 y soporte por cada categorÃ­a OWASP."""
    rows: list[dict[str, object]] = []
    for idx, cls_name in enumerate(class_names):
        yt = y_true[:, idx]
        yp = y_pred[:, idx]
        rows.append(
            {
                "owasp_category": cls_name,
                "support_true": int(yt.sum()),
                "predicted_positive": int(yp.sum()),
                "precision": round(float(precision_score(yt, yp, zero_division=0)), 4),
                "recall": round(float(recall_score(yt, yp, zero_division=0)), 4),
                "f1": round(float(f1_score(yt, yp, zero_division=0)), 4),
            }
        )
    return pd.DataFrame(rows)


THRESHOLD_BETA = 0.5
"""v2: los umbrales por clase maximizan F0.5 (la precisiÃ³n pesa el doble que el recall).

En el pipeline de integraciÃ³n continua un falso positivo bloquea un merge legÃ­timo, por lo que se
prioriza la precisiÃ³n. La selecciÃ³n del modelo sigue usando F1 macro con esos umbrales.
"""


def optimize_per_class_thresholds(
    y_true_val: np.ndarray,
    y_prob_val: np.ndarray,
    class_names: list[str],
    threshold_grid: np.ndarray | None = None,
    beta: float = 1.0,
) -> dict[str, float]:
    """Encuentra el umbral Ã³ptimo por categorÃ­a OWASP en `val` maximizando F-beta sin tocar `test`."""
    if threshold_grid is None:
        threshold_grid = np.round(np.arange(0.20, 0.91, 0.05), 2)

    thresholds: dict[str, float] = {}
    for idx, cls_name in enumerate(class_names):
        yt = y_true_val[:, idx]
        probs = y_prob_val[:, idx]
        best_thr = 0.50
        best_f1 = float(fbeta_score(yt, (probs >= 0.50).astype(int), beta=beta, zero_division=0))

        for thr in threshold_grid:
            yp = (probs >= thr).astype(int)
            score = float(fbeta_score(yt, yp, beta=beta, zero_division=0))
            # En empate de F1, preferir el umbral mÃ¡s cercano a 0.50 para mayor estabilidad
            if score > best_f1 + 1e-9 or (
                abs(score - best_f1) <= 1e-9 and abs(float(thr) - 0.50) < abs(best_thr - 0.50)
            ):
                best_f1 = score
                best_thr = float(thr)

        thresholds[cls_name] = round(best_thr, 2)
    return thresholds


def apply_thresholds(
    y_prob: np.ndarray,
    thresholds: dict[str, float],
    class_names: list[str],
) -> np.ndarray:
    """Convierte probabilidades multietiqueta `(N, C)` en predicciones binarias aplicando umbrales por clase."""
    y_pred = np.zeros_like(y_prob, dtype=np.int32)
    for idx, cls_name in enumerate(class_names):
        thr = float(thresholds.get(cls_name, 0.50))
        y_pred[:, idx] = (y_prob[:, idx] >= thr).astype(np.int32)
    return y_pred


def _build_ovr_logreg(
    c_value: float,
    class_weight: str | None,
    max_iter: int = 2000,
    random_state: int = 42,
) -> OneVsRestClassifier:
    base = LogisticRegression(
        C=c_value,
        class_weight=class_weight,
        max_iter=max_iter,
        solver="lbfgs",
        random_state=random_state,
    )
    return OneVsRestClassifier(base)


def _build_ovr_rf(
    n_estimators: int,
    max_depth: int | None,
    min_samples_leaf: int,
    class_weight: str | None,
    random_state: int = 42,
) -> OneVsRestClassifier:
    base = RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        min_samples_leaf=min_samples_leaf,
        class_weight=class_weight,
        n_jobs=1,
        random_state=random_state,
    )
    return OneVsRestClassifier(base)


def _evaluate_candidate(
    model_name: str,
    algorithm: str,
    hyperparams: dict[str, Any],
    uses_class_weight: bool,
    estimator: OneVsRestClassifier,
    X_train: sparse.spmatrix | np.ndarray,
    y_train: np.ndarray,
    X_val: sparse.spmatrix | np.ndarray,
    y_val: np.ndarray,
    class_names: list[str],
) -> tuple[OneVsRestClassifier, ModelExperimentResult, np.ndarray]:
    """Entrena un candidato en `train` y lo evalÃºa en `val` (umbral 0.50 y umbrales calibrados)."""
    estimator.fit(X_train, y_train)
    y_prob_val = estimator.predict_proba(X_val)
    result = _result_from_probabilities(
        model_name, algorithm, hyperparams, uses_class_weight, y_val, y_prob_val, class_names
    )
    return estimator, result, y_prob_val


def _result_from_probabilities(
    model_name: str,
    algorithm: str,
    hyperparams: dict[str, Any],
    uses_class_weight: bool,
    y_val: np.ndarray,
    y_prob_val: np.ndarray,
    class_names: list[str],
) -> ModelExperimentResult:
    """MÃ©tricas con umbral 0.50 y con umbrales calibrados (F-beta) a partir de probabilidades."""
    default_thrs = {c: 0.50 for c in class_names}
    y_pred_05 = apply_thresholds(y_prob_val, default_thrs, class_names)
    m05 = compute_multilabel_metrics(y_val, y_pred_05)

    opt_thrs = optimize_per_class_thresholds(y_val, y_prob_val, class_names, beta=THRESHOLD_BETA)
    y_pred_opt = apply_thresholds(y_prob_val, opt_thrs, class_names)
    mopt = compute_multilabel_metrics(y_val, y_pred_opt)

    result = ModelExperimentResult(
        model_name=model_name,
        algorithm=algorithm,
        hyperparams=hyperparams,
        uses_class_weight=uses_class_weight,
        precision_macro_05=m05["precision_macro"],
        recall_macro_05=m05["recall_macro"],
        f1_macro_05=m05["f1_macro"],
        precision_micro_05=m05["precision_micro"],
        recall_micro_05=m05["recall_micro"],
        f1_micro_05=m05["f1_micro"],
        hamming_loss_05=m05["hamming_loss"],
        precision_macro_opt=mopt["precision_macro"],
        recall_macro_opt=mopt["recall_macro"],
        f1_macro_opt=mopt["f1_macro"],
        precision_micro_opt=mopt["precision_micro"],
        recall_micro_opt=mopt["recall_micro"],
        f1_micro_opt=mopt["f1_micro"],
        hamming_loss_opt=mopt["hamming_loss"],
        thresholds=opt_thrs,
    )
    return result


@dataclass(frozen=True)
class CandidateSpec:
    """ConfiguraciÃ³n candidata reproducible (nombre, algoritmo, hiperparÃ¡metros y constructor)."""

    model_name: str
    algorithm: str
    hyperparams: dict[str, Any]
    uses_class_weight: bool
    build: Callable[[], OneVsRestClassifier]


def candidate_specs(random_state: int = 42) -> list[CandidateSpec]:
    """Rejilla de 10 candidatos: 2 baselines sin pesos, 5 LogReg balanceadas y 3 Random Forest balanceados."""
    specs = [
        CandidateSpec(
            "logreg_baseline_unweighted", "LogisticRegression (OvR)",
            {"C": 1.0, "class_weight": None, "max_iter": 2000}, False,
            lambda: _build_ovr_logreg(1.0, None, random_state=random_state),
        ),
        CandidateSpec(
            "rf_baseline_unweighted", "RandomForestClassifier (OvR)",
            {"n_estimators": 100, "max_depth": None, "min_samples_leaf": 1, "class_weight": None}, False,
            lambda: _build_ovr_rf(100, None, 1, None, random_state=random_state),
        ),
    ]
    for c_val in (0.1, 0.5, 1.0, 2.0, 5.0):
        specs.append(
            CandidateSpec(
                f"logreg_balanced_C{c_val}", "LogisticRegression (OvR)",
                {"C": c_val, "class_weight": "balanced", "max_iter": 2000}, True,
                lambda c=c_val: _build_ovr_logreg(c, "balanced", random_state=random_state),
            )
        )
    for n_est, max_d, min_leaf, cw in ((150, None, 1, "balanced"), (150, 30, 1, "balanced_subsample"), (150, 20, 2, "balanced")):
        depth_tag = "none" if max_d is None else str(max_d)
        cw_tag = "bal_sub" if cw == "balanced_subsample" else "bal"
        specs.append(
            CandidateSpec(
                f"rf_{cw_tag}_n{n_est}_d{depth_tag}_l{min_leaf}", "RandomForestClassifier (OvR)",
                {"n_estimators": n_est, "max_depth": max_d, "min_samples_leaf": min_leaf, "class_weight": cw}, True,
                lambda n=n_est, d=max_d, leaf=min_leaf, w=cw: _build_ovr_rf(n, d, leaf, w, random_state=random_state),
            )
        )
    return specs


def _selection_key(res: ModelExperimentResult) -> tuple[float, float, float]:
    return (res.f1_macro_opt, res.f1_micro_opt, -res.hamming_loss_opt)


def select_with_grouped_cv(
    codes: list[str],
    y: np.ndarray,
    groups: np.ndarray,
    strata: np.ndarray,
    class_names: list[str],
    pipeline_factory: Callable[[], Any],
    n_splits: int = 5,
    random_state: int = 42,
) -> dict[str, Any]:
    """v2: selecciÃ³n de modelo y calibraciÃ³n de umbrales con validaciÃ³n cruzada agrupada (train + val).

    Con un Ãºnico `val` de ~150 muestras los umbrales cambiaban mucho segÃºn la particiÃ³n. AquÃ­ cada
    candidato produce probabilidades *out-of-fold* para todas las muestras de train+val:
    - el pipeline de caracterÃ­sticas (TF-IDF + escalado) se ajusta DENTRO de cada fold (sin fuga);
    - `StratifiedGroupKFold` mantiene familias de cÃ³digo completas en un mismo fold;
    - los umbrales F0.5 y la mÃ©trica de selecciÃ³n se calculan sobre las predicciones out-of-fold.
    `test` no participa (reservado para Assess).
    """
    specs = candidate_specs(random_state)
    oof = {spec.model_name: np.zeros((len(codes), len(class_names)), dtype=np.float64) for spec in specs}
    splitter = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=random_state)
    codes_arr = np.asarray(codes, dtype=object)

    for fit_idx, held_idx in splitter.split(codes_arr, strata, groups):
        pipeline = pipeline_factory()
        X_fit = pipeline.fit_transform(codes_arr[fit_idx].tolist())
        X_held = pipeline.transform(codes_arr[held_idx].tolist())
        for spec in specs:
            estimator = spec.build()
            estimator.fit(X_fit, y[fit_idx])
            oof[spec.model_name][held_idx] = estimator.predict_proba(X_held)

    results = [
        _result_from_probabilities(
            spec.model_name, spec.algorithm, spec.hyperparams, spec.uses_class_weight,
            y, oof[spec.model_name], class_names,
        )
        for spec in specs
    ]
    best_res = max(results, key=_selection_key)
    best_spec = next(spec for spec in specs if spec.model_name == best_res.model_name)
    y_pred_oof = apply_thresholds(oof[best_res.model_name], best_res.thresholds, class_names)
    return {
        "experiments": results,
        "best_spec": best_spec,
        "best_result": best_res,
        "per_class_oof_df": compute_per_class_metrics(y, y_pred_oof, class_names),
        "n_splits": n_splits,
    }


def train_and_select_models(
    X_train: sparse.spmatrix | np.ndarray,
    y_train: np.ndarray,
    X_val: sparse.spmatrix | np.ndarray,
    y_val: np.ndarray,
    class_names: list[str],
    random_state: int = 42,
) -> dict[str, Any]:
    """Ejecuta baseline, bÃºsqueda de hiperparÃ¡metros y selecciÃ³n de mejor modelo usando solo `train` y `val`."""
    experiments = [
        _evaluate_candidate(
            model_name=spec.model_name,
            algorithm=spec.algorithm,
            hyperparams=spec.hyperparams,
            uses_class_weight=spec.uses_class_weight,
            estimator=spec.build(),
            X_train=X_train,
            y_train=y_train,
            X_val=X_val,
            y_val=y_val,
            class_names=class_names,
        )
        for spec in candidate_specs(random_state)
    ]

    # Seleccionar el mejor modelo segÃºn f1_macro_opt en `val` (desempate por f1_micro_opt y menor hamming_loss_opt)
    best_est, best_res, best_prob_val = max(
        experiments,
        key=lambda item: (item[1].f1_macro_opt, item[1].f1_micro_opt, -item[1].hamming_loss_opt),
    )

    y_pred_best_val = apply_thresholds(best_prob_val, best_res.thresholds, class_names)
    per_class_val_df = compute_per_class_metrics(y_val, y_pred_best_val, class_names)

    return {
        "experiments": [res for _, res, _ in experiments],
        "best_estimator": best_est,
        "best_result": best_res,
        "best_prob_val": best_prob_val,
        "per_class_val_df": per_class_val_df,
    }


def predict_with_artifacts(
    snippets: list[str],
    feature_pipeline: Any,
    model: OneVsRestClassifier,
    class_names: list[str],
    thresholds: dict[str, float],
    review_floor: float = 0.25,
) -> list[dict[str, Any]]:
    """Realiza inferencia lista para la CLI usando pipeline, modelo y umbrales serializados."""
    if not snippets:
        return []
    X_feat = feature_pipeline.transform(snippets)
    probs = model.predict_proba(X_feat)
    preds = apply_thresholds(probs, thresholds, class_names)

    outputs: list[dict[str, Any]] = []
    for i in range(len(snippets)):
        row_probs = {cls: round(float(probs[i, j]), 4) for j, cls in enumerate(class_names)}
        predicted_labels = [cls for j, cls in enumerate(class_names) if preds[i, j] == 1]
        max_prob = float(probs[i].max()) if len(class_names) > 0 else 0.0
        # Si no supera ningÃºn umbral pero hay seÃ±al moderada (>= review_floor), marcar para revisiÃ³n
        needs_review = len(predicted_labels) == 0 and max_prob >= review_floor
        outputs.append(
            {
                "predicted_labels": predicted_labels,
                "max_confidence": round(max_prob, 4),
                "needs_manual_review": needs_review,
                "probabilities": row_probs,
            }
        )
    return outputs
