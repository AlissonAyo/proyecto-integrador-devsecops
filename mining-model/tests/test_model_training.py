"""Pruebas unitarias y de integración para la Fase 4 (SEMMA — Model)."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np

from vulnminer.ml.training import (
    apply_thresholds,
    compute_multilabel_metrics,
    optimize_per_class_thresholds,
    predict_with_artifacts,
    select_with_grouped_cv,
    train_and_select_models,
)

ROOT_DIR = Path(__file__).resolve().parents[1]
FEATURES_DIR = ROOT_DIR / "data" / "processed" / "features"
ARTIFACTS_DIR = ROOT_DIR / "artifacts"


def test_multilabel_metrics_and_threshold_optimization() -> None:
    y_true = np.array(
        [
            [1, 0, 0],
            [0, 1, 0],
            [1, 1, 0],
            [0, 0, 1],
        ],
        dtype=np.int32,
    )
    y_prob = np.array(
        [
            [0.80, 0.10, 0.05],
            [0.20, 0.35, 0.10],
            [0.75, 0.32, 0.05],
            [0.10, 0.15, 0.90],
        ],
        dtype=np.float64,
    )
    classes = ["A01:2025", "A05:2025", "API1:2023"]

    opt_thrs = optimize_per_class_thresholds(y_true, y_prob, classes)
    y_pred_opt = apply_thresholds(y_prob, opt_thrs, classes)
    metrics_opt = compute_multilabel_metrics(y_true, y_pred_opt)

    assert metrics_opt["f1_macro"] == 1.0
    assert metrics_opt["f1_micro"] == 1.0
    assert metrics_opt["hamming_loss"] == 0.0


def test_train_and_select_models_on_synthetic_multilabel_data() -> None:
    rng = np.random.default_rng(42)
    X_train = rng.normal(size=(60, 20))
    y_train = np.zeros((60, 3), dtype=np.int32)
    y_train[:20, 0] = 1
    y_train[20:40, 1] = 1
    y_train[40:50, 2] = 1
    # Señal lineal clara para que ambos modelos aprendan
    X_train[:20, 0] += 3.0
    X_train[20:40, 1] += 3.0
    X_train[40:50, 2] += 3.0

    X_val = rng.normal(size=(18, 20))
    y_val = np.zeros((18, 3), dtype=np.int32)
    y_val[:6, 0] = 1
    y_val[6:12, 1] = 1
    y_val[12:15, 2] = 1
    X_val[:6, 0] += 3.0
    X_val[6:12, 1] += 3.0
    X_val[12:15, 2] += 3.0

    res = train_and_select_models(X_train, y_train, X_val, y_val, ["C1", "C2", "C3"], random_state=42)
    assert len(res["experiments"]) == 10
    assert res["best_result"].f1_macro_opt >= 0.70
    assert set(res["best_result"].thresholds.keys()) == {"C1", "C2", "C3"}


def test_grouped_cv_selection_keeps_families_together_and_calibrates_thresholds() -> None:
    from vulnminer.features import build_feature_pipeline

    families = {
        "A05:2025": "query = f\"SELECT * FROM t WHERE id = {}\"\ncursor.execute(query)",
        "A04:2025": "SECRET_KEY = \"hardcoded_{}_value\"\napi_key = SECRET_KEY",
        "NONE": "def total(items):\n    return sum(i.price for i in items[:{}])",
    }
    codes, labels, groups = [], [], []
    for label, template in families.items():
        for i in range(30):
            codes.append(template.format(i))
            labels.append(label)
            groups.append(f"{label}-{i // 3}")
    classes = ["A04:2025", "A05:2025"]
    y = np.array([[int(lbl == c) for c in classes] for lbl in labels], dtype=np.int32)

    res = select_with_grouped_cv(
        codes=codes,
        y=y,
        groups=np.asarray(groups),
        strata=np.asarray(labels),
        class_names=classes,
        pipeline_factory=lambda: build_feature_pipeline(max_tfidf_features=200, min_df=1),
        n_splits=3,
    )

    assert len(res["experiments"]) == 10
    assert set(res["best_result"].thresholds) == set(classes)
    assert res["best_result"].f1_macro_opt >= 0.9
    assert res["best_spec"].model_name == res["best_result"].model_name


def test_serialized_model_artifacts_load_and_infer_for_cli() -> None:
    model = joblib.load(ARTIFACTS_DIR / "model.joblib")
    pipe = joblib.load(ARTIFACTS_DIR / "feature_pipeline.joblib")
    enc = joblib.load(ARTIFACTS_DIR / "label_binarizer.joblib")
    metadata = json.loads((ARTIFACTS_DIR / "model_metadata.json").read_text(encoding="utf-8"))
    metrics_val = json.loads((ARTIFACTS_DIR / "model_metrics_val.json").read_text(encoding="utf-8"))

    assert len(metadata["classes"]) == 12
    assert set(metadata["thresholds"].keys()) == set(enc.classes_)
    assert len(metrics_val["experiments"]) == 10
    assert (FEATURES_DIR / "model_comparison_val.csv").exists()
    assert (FEATURES_DIR / "per_class_metrics_val.csv").exists()

    snippets = [
        "query = f\"SELECT * FROM users WHERE name = '{user}'\"\ncursor.execute(query)",
        "claims = jwt.decode(token, options={'verify_signature': False})",
        "PreparedStatement ps = conn.prepareStatement(\"SELECT id FROM items WHERE id = ?\");\nps.setInt(1, id);",
    ]
    preds = predict_with_artifacts(
        snippets=snippets,
        feature_pipeline=pipe,
        model=model,
        class_names=metadata["classes"],
        thresholds=metadata["thresholds"],
    )
    assert len(preds) == 3
    for item in preds:
        assert 0.0 <= item["max_confidence"] <= 1.0
        assert isinstance(item["predicted_labels"], list)
        assert isinstance(item["needs_manual_review"], bool)
        assert len(item["probabilities"]) == 12

    # El fragmento SQLi con f-string debe obtener señal clara de inyección (A05:2025)
    assert "A05:2025" in preds[0]["predicted_labels"]
