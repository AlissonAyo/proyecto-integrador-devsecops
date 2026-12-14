"""Motor de inferencia sin reentrenamiento usando el pipeline y modelo serializados."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib

from vulnminer.catalog.owasp_catalog import OWASP_CATALOG
from vulnminer.domain.enums import Severity, Standard, VerificationStatus
from vulnminer.domain.models import CodeUnit, Finding
from vulnminer.features.static_extractor import _COMPILED_PATTERNS
from vulnminer.ml.training import predict_with_artifacts

DEFAULT_ARTIFACTS_DIR = Path(__file__).resolve().parents[3] / "artifacts"

# Reglas complementarias de localización de línea y CWE (NO reemplazan al modelo ML)
_CATEGORY_SIGNAL_HINTS: dict[str, tuple[tuple[str, str | None], ...]] = {
    "A05:2025": (
        ("dynamic_query_concat", "CWE-89"),
        ("os_or_code_exec_signal", "CWE-78"),
        ("sql_keyword_count", "CWE-89"),
    ),
    "A04:2025": (
        ("hardcoded_secret_signal", "CWE-798"),
        ("weak_crypto_or_rng_signal", "CWE-327"),
    ),
    "A07:2025": (
        ("jwt_weak_verification_signal", "CWE-347"),
        ("jwt_or_token_usage", "CWE-287"),
    ),
    "API2:2023": (
        ("jwt_weak_verification_signal", "CWE-347"),
        ("jwt_or_token_usage", "CWE-287"),
    ),
    "A01:2025": (
        ("permissive_access_signal", "CWE-284"),
        ("path_or_object_id_param", "CWE-639"),
        ("outbound_http_client_signal", "CWE-918"),
    ),
    "API1:2023": (
        ("path_or_object_id_param", "CWE-639"),
        ("permissive_access_signal", "CWE-639"),
    ),
    "A02:2025": (
        ("exception_or_stacktrace_exposure", "CWE-209"),
        ("supply_chain_and_misconfig_signal", "CWE-16"),
        ("permissive_access_signal", "CWE-16"),
    ),
    "API8:2023": (
        ("exception_or_stacktrace_exposure", "CWE-209"),
        ("supply_chain_and_misconfig_signal", "CWE-16"),
        ("permissive_access_signal", "CWE-16"),
    ),
    "A03:2025": (
        ("supply_chain_and_misconfig_signal", "CWE-1104"),
    ),
    "A08:2025": (
        ("unsafe_deserialization_signal", "CWE-502"),
    ),
    "API4:2023": (
        ("unbounded_resource_signal", "CWE-400"),
    ),
    "API7:2023": (
        ("outbound_http_client_signal", "CWE-918"),
    ),
}

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICA: 5,
    Severity.ALTA: 4,
    Severity.MEDIA: 3,
    Severity.BAJA: 2,
    Severity.INFORMATIVA: 1,
}


@dataclass(frozen=True)
class LoadedModelBundle:
    """Artefactos serializados cargados para inferencia CLI sin reentrenamiento."""

    feature_pipeline: Any
    model: Any
    classes: tuple[str, ...]
    thresholds: dict[str, float]
    metadata: dict[str, Any]


def load_model_bundle(artifacts_dir: Path | None = None) -> LoadedModelBundle:
    """Carga el pipeline, modelo y umbrales serializados desde `artifacts/`."""
    target_dir = artifacts_dir or DEFAULT_ARTIFACTS_DIR
    model_path = target_dir / "model.joblib"
    pipeline_path = target_dir / "feature_pipeline.joblib"
    metadata_path = target_dir / "model_metadata.json"

    for required in (model_path, pipeline_path, metadata_path):
        if not required.exists():
            raise FileNotFoundError(
                f"Artefacto requerido no encontrado para inferencia: {required}. "
                "Ejecuta primero el entrenamiento SEMMA o verifica la carpeta artifacts/."
            )

    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    model = joblib.load(model_path)
    feature_pipeline = joblib.load(pipeline_path)
    classes = tuple(metadata["classes"])
    thresholds = {str(k): float(v) for k, v in metadata["thresholds"].items()}

    return LoadedModelBundle(
        feature_pipeline=feature_pipeline,
        model=model,
        classes=classes,
        thresholds=thresholds,
        metadata=metadata,
    )


def _locate_evidence_and_cwe(
    unit: CodeUnit,
    categories: list[str],
) -> tuple[int, str, str | None]:
    """Localiza la línea más representativa, el fragmento de evidencia y el CWE probable."""
    lines = unit.code.splitlines()
    for cat in categories:
        for signal_name, cwe_id in _CATEGORY_SIGNAL_HINTS.get(cat, ()):
            pattern: re.Pattern[str] | None = _COMPILED_PATTERNS.get(signal_name)
            if pattern is None:
                continue
            for offset, line in enumerate(lines):
                if pattern.search(line):
                    return unit.start_line + offset, line.strip()[:180], cwe_id

    for offset, line in enumerate(lines):
        stripped = line.strip()
        if stripped and not stripped.startswith(("#", "//", "/*", "*")):
            return unit.start_line + offset, stripped[:180], None

    return unit.start_line, (lines[0].strip()[:180] if lines else ""), None


def infer_findings(
    units: list[CodeUnit],
    bundle: LoadedModelBundle,
    standards: tuple[Standard, ...],
    review_floor: float = 0.35,
) -> list[Finding]:
    """Ejecuta inferencia multietiqueta sobre `CodeUnit`s y construye objetos `Finding`."""
    if not units:
        return []

    snippets = [unit.code for unit in units]
    predictions = predict_with_artifacts(
        snippets=snippets,
        feature_pipeline=bundle.feature_pipeline,
        model=bundle.model,
        class_names=list(bundle.classes),
        thresholds=bundle.thresholds,
        review_floor=review_floor,
    )

    include_owasp2025 = Standard.OWASP_TOP_10_2025 in standards
    include_api2023 = Standard.OWASP_API_2023 in standards

    findings: list[Finding] = []
    counter = 1

    for unit, pred in zip(units, predictions):
        raw_labels: list[str] = list(pred["predicted_labels"])
        probs: dict[str, float] = dict(pred["probabilities"])

        owasp_2025 = tuple(
            lbl for lbl in raw_labels if include_owasp2025 and not lbl.startswith("API")
        )
        owasp_api = tuple(
            lbl for lbl in raw_labels if include_api2023 and lbl.startswith("API")
        )
        active_labels = list(owasp_2025) + list(owasp_api)

        if active_labels:
            # Elegir categoría principal por severidad de dominio (y probabilidad en empate)
            primary_code = max(
                active_labels,
                key=lambda code: (
                    _SEVERITY_RANK[OWASP_CATALOG[code].default_severity],
                    probs.get(code, 0.0),
                ),
            )
            primary_cat = OWASP_CATALOG[primary_code]
            line_num, evidence, cwe_id = _locate_evidence_and_cwe(unit, active_labels)
            confidence = max(probs.get(lbl, 0.0) for lbl in active_labels)

            findings.append(
                Finding(
                    finding_id=f"VM-{counter:03d}",
                    service_name=unit.service_name,
                    file_path=unit.file_path,
                    line_number=line_num,
                    description=f"Posible {primary_cat.name_es} ({primary_code})",
                    technical_evidence=evidence,
                    owasp_top10_2025=owasp_2025,
                    owasp_api_2023=owasp_api,
                    cwe_id=cwe_id,
                    model_confidence=confidence,
                    estimated_severity=primary_cat.default_severity,
                    severity_justification=(
                        f"{primary_cat.severity_justification} "
                        "(Severidad determinada por impacto de la categoría OWASP, independiente de la probabilidad del modelo)."
                    ),
                    remediation=primary_cat.remediation,
                    verification_status=VerificationStatus.REQUIERE_VERIFICACION,
                )
            )
            counter += 1
        elif bool(pred["needs_manual_review"]) and not raw_labels:
            # PDF Secc. 4.2: sin evidencia suficiente -> pendiente de revisión, sin asignación arbitraria
            line_num, evidence, _ = _locate_evidence_and_cwe(unit, [])
            findings.append(
                Finding(
                    finding_id=f"VM-{counter:03d}",
                    service_name=unit.service_name,
                    file_path=unit.file_path,
                    line_number=line_num,
                    description="Señal moderada sin evidencia suficiente para asignar categoría OWASP",
                    technical_evidence=evidence,
                    owasp_top10_2025=(),
                    owasp_api_2023=(),
                    cwe_id=None,
                    model_confidence=float(pred["max_confidence"]),
                    estimated_severity=Severity.INFORMATIVA,
                    severity_justification=(
                        "Ninguna categoría superó su umbral calibrado; se marca como pendiente de revisión "
                        "sin asignar categoría OWASP arbitraria."
                    ),
                    remediation="Realizar revisión manual o validación dinámica sobre este fragmento.",
                    verification_status=VerificationStatus.PENDIENTE_REVISION,
                )
            )
            counter += 1

    return findings
