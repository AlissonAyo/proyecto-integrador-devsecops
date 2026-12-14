"""Construcción estructurada del reporte de escaneo de seguridad (RF08, RF09, Secc. 8.3)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from vulnminer import __version__
from vulnminer.catalog.owasp_catalog import OWASP_CATALOG
from vulnminer.discovery.project_scanner import DiscoveryResult
from vulnminer.domain.enums import DatasetCoverageStatus, Standard, VerificationStatus
from vulnminer.domain.models import Finding

DISCLAIMER_POTENTIAL_VS_CONFIRMED = (
    "Los hallazgos reportados por VulnMiner son predicciones probabilísticas (hallazgos potenciales) "
    "que requieren verificación técnica o validación dinámica antes de considerarse vulnerabilidades confirmadas."
)

DISCLAIMER_NO_FINDINGS_NOT_GUARANTEE = (
    "La ausencia de hallazgos NO constituye garantía de seguridad: el modelo supervisado presenta "
    "limitaciones de generalización (F1 macro en test = 0.6710) y 8 de las 20 categorías OWASP "
    "permanecen declaradas como 'No evaluada' en v1."
)


@dataclass(frozen=True)
class ScanReport:
    """Contenedor completo del resultado de escaneo listo para consola, JSON y HTML."""

    payload: dict[str, Any]
    findings: tuple[Finding, ...]


def build_scan_report(
    discovery: DiscoveryResult,
    findings: list[Finding],
    standards: tuple[Standard, ...],
    code_units_count: int,
    model_metadata: dict[str, Any],
) -> ScanReport:
    """Construye el diccionario estructurado del reporte con trazabilidad y cobertura OWASP."""
    evaluated_classes = set(model_metadata.get("classes", []))

    category_counts: dict[str, int] = {code: 0 for code in OWASP_CATALOG}
    service_counts: dict[str, int] = {ms.name: 0 for ms in discovery.microservices}

    pending_review_count = 0
    requires_verification_count = 0
    confirmed_count = 0

    for finding in findings:
        service_counts[finding.service_name] = service_counts.get(finding.service_name, 0) + 1
        for code in finding.owasp_top10_2025:
            category_counts[code] = category_counts.get(code, 0) + 1
        for code in finding.owasp_api_2023:
            category_counts[code] = category_counts.get(code, 0) + 1

        if finding.verification_status == VerificationStatus.PENDIENTE_REVISION:
            pending_review_count += 1
        elif finding.verification_status == VerificationStatus.REQUIERE_VERIFICACION:
            requires_verification_count += 1
        elif finding.verification_status == VerificationStatus.CONFIRMADA:
            confirmed_count += 1

    catalog_coverage: list[dict[str, Any]] = []
    for code, cat in OWASP_CATALOG.items():
        if cat.standard not in standards:
            continue
        is_evaluated = (
            cat.dataset_status == DatasetCoverageStatus.REPRESENTADA
            and code in evaluated_classes
        )
        catalog_coverage.append(
            {
                "codigo": code,
                "estandar": cat.standard.value,
                "nombre_es": cat.name_es,
                "estado_evaluacion": "Evaluada" if is_evaluated else "No evaluada",
                "hallazgos_detectados": category_counts.get(code, 0),
                "referencia_oficial": cat.official_reference,
            }
        )

    payload: dict[str, Any] = {
        "metadata": {
            "herramienta": "VulnMiner",
            "version": __version__,
            "fecha_utc": datetime.now(timezone.utc).isoformat(),
            "proyecto": discovery.project_name,
            "directorio_raiz": str(discovery.root_path),
            "estandares_solicitados": [std.value for std in standards],
            "modelo_utilizado": {
                "nombre": model_metadata.get("selected_model_name", "desconocido"),
                "algoritmo": model_metadata.get("selected_algorithm", "desconocido"),
                "umbrales_calibrados": model_metadata.get("thresholds", {}),
            },
            "advertencias": {
                "potenciales_vs_confirmadas": DISCLAIMER_POTENTIAL_VS_CONFIRMED,
                "ausencia_no_es_garantia": DISCLAIMER_NO_FINDINGS_NOT_GUARANTEE,
            },
        },
        "resumen": {
            "microservicios_identificados": len(discovery.microservices),
            "archivos_analizados": len(discovery.files),
            "archivos_omitidos_invalidos": len(discovery.skipped_files),
            "unidades_codigo_analizadas": code_units_count,
            "hallazgos_potenciales": len(findings),
            "requieren_verificacion": requires_verification_count,
            "pendientes_revision": pending_review_count,
            "vulnerabilidades_confirmadas": confirmed_count,
            "hallazgos_por_microservicio": service_counts,
            "hallazgos_por_categoria": {
                k: v for k, v in category_counts.items() if v > 0
            },
        },
        "microservicios": [
            {
                "nombre": ms.name,
                "ruta": ms.root_path,
                "lenguajes": [lang.value for lang in ms.languages],
                "manifiestos": list(ms.manifest_files),
                "hallazgos_potenciales": service_counts.get(ms.name, 0),
            }
            for ms in discovery.microservices
        ],
        "archivos_omitidos": [
            {"archivo": sf.file_path, "motivo": sf.reason}
            for sf in discovery.skipped_files
        ],
        "cobertura_owasp": catalog_coverage,
        "hallazgos": [f.to_dict() for f in findings],
    }

    return ScanReport(payload=payload, findings=tuple(findings))
