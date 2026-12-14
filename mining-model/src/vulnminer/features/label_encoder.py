"""Codificación multietiqueta reproducible para estándares OWASP mediante MultiLabelBinarizer."""

from __future__ import annotations

from collections.abc import Iterable

import numpy as np
from sklearn.preprocessing import MultiLabelBinarizer

from vulnminer.catalog.owasp_catalog import get_represented_categories


def parse_label_string(label_str: str) -> list[str]:
    """Convierte `'A01:2025;API1:2023'` en `['A01:2025', 'API1:2023']` y `''` en `[]`."""
    if not label_str:
        return []
    return [tok.strip() for tok in str(label_str).split(";") if tok.strip()]


class OwaspMultiLabelEncoder:
    """Envoltorio tipado y serializable sobre `MultiLabelBinarizer` para las categorías representadas."""

    def __init__(self, classes: list[str] | None = None) -> None:
        default_classes = sorted(c.code for c in get_represented_categories())
        self.classes = classes if classes is not None else default_classes
        self.mlb = MultiLabelBinarizer(classes=self.classes)
        self._is_fitted = False

    def fit(self, label_strings: Iterable[str]) -> OwaspMultiLabelEncoder:
        parsed = [parse_label_string(s) for s in label_strings]
        self.mlb.fit(parsed)
        self._is_fitted = True
        return self

    def transform(self, label_strings: Iterable[str]) -> np.ndarray:
        if not self._is_fitted:
            raise RuntimeError("OwaspMultiLabelEncoder debe ajustarse con fit() sobre train antes de transform()")
        parsed = [parse_label_string(s) for s in label_strings]
        return np.asarray(self.mlb.transform(parsed), dtype=np.int32)

    def fit_transform(self, label_strings: Iterable[str]) -> np.ndarray:
        return self.fit(label_strings).transform(label_strings)

    def inverse_transform(self, binary_matrix: np.ndarray) -> list[tuple[str, ...]]:
        if not self._is_fitted:
            raise RuntimeError("OwaspMultiLabelEncoder no ha sido ajustado con fit()")
        return list(self.mlb.inverse_transform(binary_matrix))

    @property
    def classes_(self) -> list[str]:
        return [str(c) for c in self.mlb.classes_]
