"""Entidades de dominio inmutables de VulnMiner (Clean Code + tipado estático)."""

from dataclasses import dataclass, field

from vulnminer.domain.enums import (
    CategoryEvaluationStatus,
    DatasetCoverageStatus,
    Language,
    Severity,
    Standard,
    VerificationStatus,
)


@dataclass(frozen=True)
class OwaspCategory:
    """Representa una categoría oficial del catálogo OWASP diferenciando cobertura de dataset vs evaluación."""

    code: str
    standard: Standard
    name_es: str
    name_en: str
    dataset_status: DatasetCoverageStatus
    evaluation_status: CategoryEvaluationStatus
    default_severity: Severity
    severity_justification: str
    remediation: str
    official_reference: str
    related_cwes: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class Microservice:
    """Microservicio descubierto dentro de un proyecto raíz (RF06)."""

    name: str
    root_path: str
    languages: tuple[Language, ...]
    manifest_files: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class CodeUnit:
    """Unidad lógica de código o configuración con rango de líneas (RF08)."""

    service_name: str
    file_path: str
    language: Language
    start_line: int
    end_line: int
    code: str


@dataclass(frozen=True)
class Finding:
    """Hallazgo potencial con los 13 campos obligatorios de la Sección 8.3.2 del PDF."""

    finding_id: str
    service_name: str
    file_path: str
    line_number: int | None
    description: str
    technical_evidence: str
    owasp_top10_2025: tuple[str, ...]
    owasp_api_2023: tuple[str, ...]
    cwe_id: str | None
    model_confidence: float
    estimated_severity: Severity
    severity_justification: str
    remediation: str
    verification_status: VerificationStatus

    def to_dict(self) -> dict[str, object]:
        """Serializa el hallazgo preservando los 13 campos exigidos para reportes JSON."""
        return {
            "id": self.finding_id,
            "servicio": self.service_name,
            "archivo": self.file_path,
            "linea": self.line_number,
            "descripcion": self.description,
            "evidencia_tecnica": self.technical_evidence,
            "owasp_top_10_2025": list(self.owasp_top10_2025),
            "owasp_api_2023": list(self.owasp_api_2023),
            "cwe": self.cwe_id,
            "confianza_modelo": round(self.model_confidence, 4),
            "severidad_estimada": self.estimated_severity.value,
            "justificacion_severidad": self.severity_justification,
            "recomendacion_remediacion": self.remediation,
            "estado_verificacion": self.verification_status.value,
        }
