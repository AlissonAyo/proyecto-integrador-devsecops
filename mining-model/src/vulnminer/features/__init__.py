"""Subpaquete de preprocesamiento e ingeniería de características (Fase 3: Modify)."""

from vulnminer.features.code_tokenizer import (
    strip_comments_preserving_strings,
    tokenize_security_code,
)
from vulnminer.features.dataset_cleaner import (
    FORBIDDEN_FEATURE_COLUMNS,
    CleaningSummary,
    clean_and_validate_dataframe,
    extract_code_inputs,
    normalize_source_snippet,
    validate_owasp_label_string,
)
from vulnminer.features.label_encoder import OwaspMultiLabelEncoder, parse_label_string
from vulnminer.features.pipeline_builder import (
    DenseToSparseMatrix,
    build_feature_dictionary,
    build_feature_pipeline,
    compute_class_weight_analysis,
)
from vulnminer.features.static_extractor import STATIC_FEATURE_SPECS, StaticFeatureExtractor

__all__ = [
    "CleaningSummary",
    "DenseToSparseMatrix",
    "FORBIDDEN_FEATURE_COLUMNS",
    "OwaspMultiLabelEncoder",
    "STATIC_FEATURE_SPECS",
    "StaticFeatureExtractor",
    "build_feature_dictionary",
    "build_feature_pipeline",
    "clean_and_validate_dataframe",
    "compute_class_weight_analysis",
    "extract_code_inputs",
    "normalize_source_snippet",
    "parse_label_string",
    "strip_comments_preserving_strings",
    "tokenize_security_code",
    "validate_owasp_label_string",
]
