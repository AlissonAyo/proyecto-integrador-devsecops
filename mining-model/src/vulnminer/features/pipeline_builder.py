"""Construcción del Pipeline híbrido reproducible (TF-IDF + StaticFeatureExtractor) y análisis de pesos."""

from __future__ import annotations

import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler

from vulnminer.features.code_tokenizer import tokenize_security_code
from vulnminer.features.static_extractor import STATIC_FEATURE_SPECS, StaticFeatureExtractor


class DenseToSparseMatrix(BaseEstimator, TransformerMixin):
    """Convierte matrices densas escaladas a formato CSR disperso para unión eficiente con TF-IDF."""

    def fit(self, X: np.ndarray, y: object = None) -> DenseToSparseMatrix:
        self.n_features_in_ = int(X.shape[1])
        return self

    def transform(self, X: np.ndarray) -> sparse.csr_matrix:
        return sparse.csr_matrix(X)

    def get_feature_names_out(self, input_features: object = None) -> np.ndarray:
        if input_features is None:
            return np.asarray([name for name, _, _ in STATIC_FEATURE_SPECS], dtype=object)
        return np.asarray(input_features, dtype=object)


def build_feature_pipeline(
    max_tfidf_features: int = 3000,
    ngram_range: tuple[int, int] = (1, 2),
    min_df: int = 2,
    max_df: float = 0.95,
) -> FeatureUnion:
    """Construye el pipeline híbrido `FeatureUnion` listo para ajustarse exclusivamente sobre `train`.

    Recibe `Sequence[str]` (fragmentos de código/configuración) tanto en entrenamiento como en la CLI.
    """
    tfidf_branch = TfidfVectorizer(
        tokenizer=tokenize_security_code,
        token_pattern=None,
        lowercase=False,
        ngram_range=ngram_range,
        min_df=min_df,
        max_df=max_df,
        max_features=max_tfidf_features,
        sublinear_tf=True,
        norm="l2",
        dtype=np.float64,
    )

    static_branch = Pipeline(
        steps=[
            ("extractor", StaticFeatureExtractor()),
            ("scaler", StandardScaler()),
            ("to_sparse", DenseToSparseMatrix()),
        ]
    )

    return FeatureUnion(
        transformer_list=[
            ("tfidf", tfidf_branch),
            ("static", static_branch),
        ]
    )


def build_feature_dictionary(fitted_union: FeatureUnion) -> pd.DataFrame:
    """Genera el diccionario completo de características del pipeline ya ajustado sobre `train`."""
    tfidf: TfidfVectorizer = fitted_union.named_transformers["tfidf"]
    tfidf_names = tfidf.get_feature_names_out()
    idf_values = tfidf.idf_

    rows: list[dict[str, object]] = []
    for idx, (term, idf_val) in enumerate(zip(tfidf_names, idf_values)):
        n_gram_order = term.count(" ") + 1
        rows.append(
            {
                "feature_index": idx,
                "feature_name": f"tfidf__{term}",
                "source_branch": "tfidf",
                "family": f"TF-IDF ({n_gram_order}-grama)",
                "scale_or_stat": f"idf={idf_val:.4f}",
                "description": f"Término léxico de código/configuración '{term}' ponderado con sublinear TF + L2.",
            }
        )

    offset = len(rows)
    static_pipe: Pipeline = fitted_union.named_transformers["static"]
    scaler: StandardScaler = static_pipe.named_steps["scaler"]
    for pos, (feat_name, family, desc) in enumerate(STATIC_FEATURE_SPECS):
        mean_v = float(scaler.mean_[pos])
        scale_v = float(scaler.scale_[pos])
        rows.append(
            {
                "feature_index": offset + pos,
                "feature_name": f"static__{feat_name}",
                "source_branch": "static",
                "family": f"Estática — {family}",
                "scale_or_stat": f"mean={mean_v:.3f}, std={scale_v:.3f}",
                "description": desc,
            }
        )

    return pd.DataFrame(rows)


def compute_class_weight_analysis(
    y_train_bin: np.ndarray, class_names: list[str]
) -> pd.DataFrame:
    """Analiza el desbalance One-vs-Rest en `train` y calcula los pesos exactos `class_weight='balanced'`."""
    n_samples = y_train_bin.shape[0]
    rows: list[dict[str, object]] = []
    for idx, cls_name in enumerate(class_names):
        pos = int(y_train_bin[:, idx].sum())
        neg = int(n_samples - pos)
        w_pos = n_samples / (2.0 * max(pos, 1))
        w_neg = n_samples / (2.0 * max(neg, 1))
        rows.append(
            {
                "owasp_category": cls_name,
                "positives_train": pos,
                "negatives_train": neg,
                "neg_to_pos_ratio": round(neg / max(pos, 1), 2),
                "balanced_weight_pos": round(w_pos, 4),
                "balanced_weight_neg": round(w_neg, 4),
                "requires_class_weight": bool(neg / max(pos, 1) >= 3.0),
            }
        )
    return pd.DataFrame(rows).sort_values("positives_train", ascending=False).reset_index(drop=True)
