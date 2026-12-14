"""Enumeraciones del dominio de VulnMiner."""

from enum import Enum


class Language(str, Enum):
    """Lenguajes y formatos de archivos analizados por VulnMiner."""

    JAVA = "java"
    PYTHON = "python"
    TYPESCRIPT = "typescript"
    CONFIG = "config"
    UNKNOWN = "unknown"


class Standard(str, Enum):
    """Estándares oficiales de seguridad soportados."""

    OWASP_TOP_10_2025 = "owasp2025"
    OWASP_API_2023 = "api2023"


class Severity(str, Enum):
    """Severidad técnica estimada (independiente de la confianza del modelo)."""

    CRITICA = "Critica"
    ALTA = "Alta"
    MEDIA = "Media"
    BAJA = "Baja"
    INFORMATIVA = "Informativa"


class VerificationStatus(str, Enum):
    """Estado de verificación del hallazgo (Sección 8.3.2 del PDF)."""

    REQUIERE_VERIFICACION = "Requiere verificacion"
    PENDIENTE_REVISION = "Pendiente de revision"
    CONFIRMADA = "Confirmada"
    DESCARTADA = "Descartada"


class DatasetCoverageStatus(str, Enum):
    """Distingue si una categoría OWASP tiene soporte de datos en el dataset (Fase 1 Sample)."""

    REPRESENTADA = "Representada en dataset"
    SIN_SOPORTE_DATOS = "Sin soporte de datos en v1"


class CategoryEvaluationStatus(str, Enum):
    """Distingue si la capacidad de detección de una categoría ya fue evaluada empíricamente (Fase 5 Assess)."""

    EVALUADA = "Evaluada"
    PENDIENTE_ASSESS = "Representada (pendiente de evaluacion en Assess)"
    NO_EVALUADA = "No evaluada"
