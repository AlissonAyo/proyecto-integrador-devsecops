"""Política de bloqueo (security gate) para integración continua (Proyecto Integrador Parcial II).

Traduce los hallazgos del modelo en una decisión binaria de integración:
un Pull Request se rechaza cuando existe al menos un hallazgo cuya severidad
estimada alcanza el umbral configurado con `--fail-on`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from vulnminer.domain.enums import Severity
from vulnminer.domain.models import Finding

EXIT_OK = 0
EXIT_VULNERABILITIES = 1
EXIT_EXECUTION_ERROR = 2

FAIL_ON_DISABLED = "none"

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICA: 5,
    Severity.ALTA: 4,
    Severity.MEDIA: 3,
    Severity.BAJA: 2,
    Severity.INFORMATIVA: 1,
}

_FAIL_ON_CHOICES: dict[str, Severity] = {sev.value.lower(): sev for sev in Severity}


@dataclass(frozen=True)
class GateDecision:
    """Resultado de aplicar la política de bloqueo sobre los hallazgos de un escaneo."""

    fail_on: Severity | None
    blocking_findings: tuple[Finding, ...]

    @property
    def blocked(self) -> bool:
        return bool(self.blocking_findings)

    @property
    def exit_code(self) -> int:
        return EXIT_VULNERABILITIES if self.blocked else EXIT_OK


def parse_fail_on(raw: str) -> Severity | None:
    """Convierte `--fail-on` en la severidad mínima bloqueante (`none` desactiva el bloqueo)."""
    token = raw.strip().lower()
    if token == FAIL_ON_DISABLED:
        return None
    severity = _FAIL_ON_CHOICES.get(token)
    if severity is None:
        valid = ", ".join([*(sev.value for sev in Severity), FAIL_ON_DISABLED])
        raise ValueError(f"Severidad no soportada en --fail-on '{raw}'. Opciones válidas: {valid}.")
    return severity


def evaluate_gate(findings: list[Finding], fail_on: Severity | None) -> GateDecision:
    """Selecciona los hallazgos cuya severidad estimada alcanza el umbral bloqueante."""
    if fail_on is None:
        return GateDecision(fail_on=None, blocking_findings=())
    threshold = _SEVERITY_RANK[fail_on]
    blocking = tuple(f for f in findings if _SEVERITY_RANK[f.estimated_severity] >= threshold)
    return GateDecision(fail_on=fail_on, blocking_findings=blocking)


def attach_ci_context(
    payload: dict[str, Any],
    decision: GateDecision,
    commit: str | None,
    changed_files: tuple[str, ...] | None,
) -> None:
    """Agrega al reporte el commit, el alcance del diff y el resultado general del control."""
    payload["metadata"]["commit"] = commit
    payload["metadata"]["modo_analisis"] = "diff" if changed_files is not None else "proyecto_completo"
    if changed_files is not None:
        payload["metadata"]["archivos_cambiados"] = list(changed_files)

    affected_services = sorted({f.service_name for f in decision.blocking_findings})
    payload["resultado"] = {
        "estado": "RECHAZADO" if decision.blocked else "APROBADO",
        "codigo_salida": decision.exit_code,
        "politica_bloqueo": {
            "severidad_minima_bloqueante": decision.fail_on.value if decision.fail_on else FAIL_ON_DISABLED,
        },
        "hallazgos_bloqueantes": len(decision.blocking_findings),
        "microservicios_afectados": affected_services,
        "ids_bloqueantes": [f.finding_id for f in decision.blocking_findings],
    }


def format_gate_summary(decision: GateDecision) -> str:
    """Línea de consola con la decisión del control de seguridad."""
    if decision.fail_on is None:
        return "Security gate: desactivado (--fail-on none)"
    status = "RECHAZADO" if decision.blocked else "APROBADO"
    return (
        f"Security gate: {status} — {len(decision.blocking_findings)} hallazgo(s) con severidad "
        f">= {decision.fail_on.value} (codigo de salida {decision.exit_code})"
    )
