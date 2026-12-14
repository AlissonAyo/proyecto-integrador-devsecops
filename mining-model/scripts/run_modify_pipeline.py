"""Script reproducible de la Fase 3 (SEMMA — Modify).

Ajusta (`fit`) el pipeline híbrido `FeatureUnion` (TF-IDF + StaticFeatureExtractor escalado)
y el codificador `OwaspMultiLabelEncoder` EXCLUSIVAMENTE sobre `train.csv`, aplicando únicamente
`transform` sobre `val.csv` y `test.csv`. Exporta matrices de características, diccionario de
características, análisis de pesos de clase y artefactos `.joblib` reutilizables por la CLI.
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

from vulnminer.features import (
    OwaspMultiLabelEncoder,
    build_feature_dictionary,
    build_feature_pipeline,
    clean_and_validate_dataframe,
    compute_class_weight_analysis,
    extract_code_inputs,
)

ROOT_DIR = Path(__file__).resolve().parents[1]
PROCESSED_DIR = ROOT_DIR / "data" / "processed"
FEATURES_DIR = PROCESSED_DIR / "features"
ARTIFACTS_DIR = ROOT_DIR / "artifacts"


def run_modify() -> dict[str, object]:
    FEATURES_DIR.mkdir(parents=True, exist_ok=True)
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)

    train_raw = pd.read_csv(PROCESSED_DIR / "train.csv", keep_default_na=False)
    val_raw = pd.read_csv(PROCESSED_DIR / "val.csv", keep_default_na=False)
    test_raw = pd.read_csv(PROCESSED_DIR / "test.csv", keep_default_na=False)

    train_df, clean_train = clean_and_validate_dataframe(train_raw)
    val_df, clean_val = clean_and_validate_dataframe(val_raw)
    test_df, clean_test = clean_and_validate_dataframe(test_raw)

    # Extraer EXCLUSIVAMENTE el código fuente/configuración limpio (cero metadatos ni etiquetas)
    X_train_code = extract_code_inputs(train_df)
    X_val_code = extract_code_inputs(val_df)
    X_test_code = extract_code_inputs(test_df)

    # Ajustar (`fit_transform`) EXCLUSIVAMENTE sobre `train` y `transform` sobre `val` y `test`
    feature_pipeline = build_feature_pipeline(
        max_tfidf_features=3000,
        ngram_range=(1, 2),
        min_df=2,
        max_df=0.95,
    )
    X_train = feature_pipeline.fit_transform(X_train_code)
    X_val = feature_pipeline.transform(X_val_code)
    X_test = feature_pipeline.transform(X_test_code)

    # Codificación multietiqueta ajustada sobre `train`
    label_encoder = OwaspMultiLabelEncoder()
    y_train = label_encoder.fit_transform(train_df["all_owasp_labels"])
    y_val = label_encoder.transform(val_df["all_owasp_labels"])
    y_test = label_encoder.transform(test_df["all_owasp_labels"])

    # Guardar matrices dispersas CSR y vectores objetivo
    sparse.save_npz(FEATURES_DIR / "X_train.npz", X_train)
    sparse.save_npz(FEATURES_DIR / "X_val.npz", X_val)
    sparse.save_npz(FEATURES_DIR / "X_test.npz", X_test)

    np.save(FEATURES_DIR / "y_train.npy", y_train)
    np.save(FEATURES_DIR / "y_val.npy", y_val)
    np.save(FEATURES_DIR / "y_test.npy", y_test)

    np.save(FEATURES_DIR / "y_train_binary.npy", train_df["is_vulnerable"].to_numpy(dtype=np.int32))
    np.save(FEATURES_DIR / "y_val_binary.npy", val_df["is_vulnerable"].to_numpy(dtype=np.int32))
    np.save(FEATURES_DIR / "y_test_binary.npy", test_df["is_vulnerable"].to_numpy(dtype=np.int32))

    # Generar diccionario de características y análisis de pesos de clase
    feat_dict_df = build_feature_dictionary(feature_pipeline)
    feat_dict_df.to_csv(FEATURES_DIR / "feature_dictionary.csv", index=False, encoding="utf-8")

    cw_df = compute_class_weight_analysis(y_train, label_encoder.classes_)
    cw_df.to_csv(FEATURES_DIR / "class_weights_train.csv", index=False, encoding="utf-8")

    # Serializar preprocesador y binarizador para reutilización en Fase 4 (Model) y Fase 6 (CLI)
    joblib.dump(feature_pipeline, ARTIFACTS_DIR / "feature_pipeline.joblib")
    joblib.dump(label_encoder, ARTIFACTS_DIR / "label_binarizer.joblib")

    tfidf_vec = feature_pipeline.named_transformers["tfidf"]
    n_tfidf = len(tfidf_vec.get_feature_names_out())
    n_static = int(X_train.shape[1] - n_tfidf)
    density = float(X_train.nnz / (X_train.shape[0] * X_train.shape[1]))

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "cleaning": {
            "train": asdict(clean_train),
            "val": asdict(clean_val),
            "test": asdict(clean_test),
        },
        "matrix_shapes": {
            "X_train": list(X_train.shape),
            "X_val": list(X_val.shape),
            "X_test": list(X_test.shape),
            "y_train": list(y_train.shape),
            "y_val": list(y_val.shape),
            "y_test": list(y_test.shape),
        },
        "feature_breakdown": {
            "total_features": int(X_train.shape[1]),
            "tfidf_features": int(n_tfidf),
            "tfidf_unigrams": int(sum(1 for t in tfidf_vec.get_feature_names_out() if " " not in t)),
            "tfidf_bigrams": int(sum(1 for t in tfidf_vec.get_feature_names_out() if " " in t)),
            "static_features": n_static,
            "train_matrix_nnz": int(X_train.nnz),
            "train_matrix_density": round(density, 5),
            "train_matrix_sparsity": round(1.0 - density, 5),
        },
        "multilabel_classes": label_encoder.classes_,
        "class_weight_decision": {
            "use_class_weight_balanced": True,
            "min_neg_to_pos_ratio": float(cw_df["neg_to_pos_ratio"].min()),
            "max_neg_to_pos_ratio": float(cw_df["neg_to_pos_ratio"].max()),
            "justification": (
                "En One-vs-Rest sobre train.csv (498 muestras), la razón negativos/positivos varía "
                "desde 4.35:1 (A05:2025) hasta 40.50:1 (API7:2023). Sin ponderación, la función de "
                "pérdida favorecería predecir 0 en las categorías minoritarias elevando falsos negativos."
            ),
        },
    }
    (FEATURES_DIR / "modify_summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return summary


if __name__ == "__main__":
    print(json.dumps(run_modify(), indent=2, ensure_ascii=False))
