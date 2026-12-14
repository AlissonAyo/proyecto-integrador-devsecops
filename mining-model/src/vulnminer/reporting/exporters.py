"""Exportadores de reportes (JSON, HTML con Jinja2 y resumen en consola)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Protocol

from jinja2 import Environment, select_autoescape

from vulnminer.reporting.report_builder import ScanReport

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>VulnMiner — Reporte de Seguridad ({{ payload.metadata.proyecto }})</title>
  <style>
    :root {
      --bg: #f8fafc;
      --card: #ffffff;
      --text: #0f172a;
      --muted: #475569;
      --border: #cbd5e1;
      --accent: #1d4ed8;
      --warn-bg: #fef3c7;
      --warn-border: #f59e0b;
      --crit: #991b1b;
      --high: #c2410c;
      --med: #b45309;
      --low: #0369a1;
      --info: #475569;
    }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      margin: 0;
      padding: 24px;
      line-height: 1.5;
    }
    .container { max-width: 1200px; margin: 0 auto; }
    h1, h2, h3 { margin-top: 0; }
    .header {
      background: #0f172a;
      color: #f8fafc;
      padding: 20px 24px;
      border-radius: 8px;
      margin-bottom: 20px;
    }
    .header small { color: #cbd5e1; }
    .disclaimer {
      background: var(--warn-bg);
      border-left: 5px solid var(--warn-border);
      padding: 14px 18px;
      border-radius: 6px;
      margin-bottom: 20px;
    }
    .cards {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 14px;
      margin-bottom: 24px;
    }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 16px;
    }
    .card .value { font-size: 1.8rem; font-weight: 700; color: var(--accent); }
    .card .label { font-size: 0.85rem; color: var(--muted); }
    section {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 18px 20px;
      margin-bottom: 20px;
    }
    table { width: 100%; border-collapse: collapse; font-size: 0.92rem; }
    th, td { border-bottom: 1px solid var(--border); padding: 10px 8px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; font-weight: 600; }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 600;
      background: #e2e8f0;
      color: #1e293b;
    }
    .sev-Critica { background: #fee2e2; color: var(--crit); }
    .sev-Alta { background: #ffedd5; color: var(--high); }
    .sev-Media { background: #fef3c7; color: var(--med); }
    .sev-Baja { background: #e0f2fe; color: var(--low); }
    .sev-Informativa { background: #f1f5f9; color: var(--info); }
    .status-no-eval { background: #e2e8f0; color: #475569; }
    .status-eval { background: #dcfce7; color: #166534; }
    code, pre {
      background: #f1f5f9;
      padding: 2px 5px;
      border-radius: 4px;
      font-family: Consolas, Monaco, monospace;
      font-size: 0.85rem;
      word-break: break-word;
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>VulnMiner — Reporte de Análisis de Seguridad</h1>
      <small>
        Proyecto: <strong>{{ payload.metadata.proyecto }}</strong> |
        Modelo: {{ payload.metadata.modelo_utilizado.nombre }} ({{ payload.metadata.modelo_utilizado.algoritmo }}) |
        Fecha UTC: {{ payload.metadata.fecha_utc }}
      </small>
    </div>

    <div class="disclaimer">
      <strong>Nota Metodológica Obligatoria:</strong><br />
      {{ payload.metadata.advertencias.potenciales_vs_confirmadas }}<br />
      {{ payload.metadata.advertencias.ausencia_no_es_garantia }}
    </div>

    <div class="cards">
      <div class="card">
        <div class="value">{{ payload.resumen.microservicios_identificados }}</div>
        <div class="label">Microservicios identificados</div>
      </div>
      <div class="card">
        <div class="value">{{ payload.resumen.archivos_analizados }}</div>
        <div class="label">Archivos analizados</div>
      </div>
      <div class="card">
        <div class="value">{{ payload.resumen.hallazgos_potenciales }}</div>
        <div class="label">Hallazgos potenciales</div>
      </div>
      <div class="card">
        <div class="value">{{ payload.resumen.vulnerabilidades_confirmadas }}</div>
        <div class="label">Vulnerabilidades confirmadas (automáticas)</div>
      </div>
      <div class="card">
        <div class="value">{{ payload.resumen.archivos_omitidos_invalidos }}</div>
        <div class="label">Archivos omitidos / inválidos</div>
      </div>
    </div>

    <section>
      <h2>1. Resumen por Microservicio</h2>
      {% if payload.microservicios %}
      <table>
        <thead>
          <tr>
            <th>Microservicio</th>
            <th>Ruta</th>
            <th>Lenguajes</th>
            <th>Manifiestos</th>
            <th>Hallazgos potenciales</th>
          </tr>
        </thead>
        <tbody>
          {% for ms in payload.microservicios %}
          <tr>
            <td><strong>{{ ms.nombre }}</strong></td>
            <td><code>{{ ms.ruta }}</code></td>
            <td>{{ ms.lenguajes | join(", ") if ms.lenguajes else "—" }}</td>
            <td>{{ ms.manifiestos | join(", ") if ms.manifiestos else "—" }}</td>
            <td>{{ ms.hallazgos_potenciales }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
      {% else %}
      <p>No se identificaron microservicios analizables en la ruta objetivo.</p>
      {% endif %}
    </section>

    <section>
      <h2>2. Cobertura por Categoría OWASP</h2>
      <table>
        <thead>
          <tr>
            <th>Código</th>
            <th>Estándar</th>
            <th>Categoría</th>
            <th>Estado</th>
            <th>Hallazgos potenciales</th>
          </tr>
        </thead>
        <tbody>
          {% for cat in payload.cobertura_owasp %}
          <tr>
            <td><strong>{{ cat.codigo }}</strong></td>
            <td>{{ cat.estandar }}</td>
            <td>{{ cat.nombre_es }}</td>
            <td>
              <span class="badge {{ 'status-eval' if cat.estado_evaluacion == 'Evaluada' else 'status-no-eval' }}">
                {{ cat.estado_evaluacion }}
              </span>
            </td>
            <td>{{ cat.hallazgos_detectados }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </section>

    <section>
      <h2>3. Detalle de Hallazgos Potenciales</h2>
      {% if payload.hallazgos %}
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th>Ubicación</th>
            <th>OWASP / CWE</th>
            <th>Problema y Evidencia</th>
            <th>Confianza / Severidad</th>
            <th>Remediación y Estado</th>
          </tr>
        </thead>
        <tbody>
          {% for h in payload.hallazgos %}
          <tr>
            <td><strong>{{ h.id }}</strong></td>
            <td>
              <strong>{{ h.servicio }}</strong><br />
              <code>{{ h.archivo }}</code><br />
              Línea: {{ h.linea if h.linea is not none else "N/A" }}
            </td>
            <td>
              Top 10: {{ h.owasp_top_10_2025 | join(", ") if h.owasp_top_10_2025 else "—" }}<br />
              API: {{ h.owasp_api_2023 | join(", ") if h.owasp_api_2023 else "—" }}<br />
              CWE: {{ h.cwe if h.cwe else "No establecido" }}
            </td>
            <td>
              <strong>{{ h.descripcion }}</strong><br />
              <code>{{ h.evidencia_tecnica }}</code>
            </td>
            <td>
              Confianza: <strong>{{ "%.2f"|format(h.confianza_modelo) }}</strong><br />
              Severidad: <span class="badge sev-{{ h.severidad_estimada }}">{{ h.severidad_estimada }}</span><br />
              <small>{{ h.justificacion_severidad }}</small>
            </td>
            <td>
              {{ h.recomendacion_remediacion }}<br />
              <span class="badge">{{ h.estado_verificacion }}</span>
            </td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
      {% else %}
      <p>
        No se detectaron hallazgos potenciales que superen los umbrales calibrados del modelo.
        <strong>Importante:</strong> esto no garantiza la ausencia de vulnerabilidades.
      </p>
      {% endif %}
    </section>

    {% if payload.archivos_omitidos %}
    <section>
      <h2>4. Archivos Omitidos o Inválidos</h2>
      <table>
        <thead>
          <tr>
            <th>Archivo</th>
            <th>Motivo</th>
          </tr>
        </thead>
        <tbody>
          {% for sf in payload.archivos_omitidos %}
          <tr>
            <td><code>{{ sf.archivo }}</code></td>
            <td>{{ sf.motivo }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </section>
    {% endif %}
  </div>
</body>
</html>
"""


class ReportExporter(Protocol):
    """Contrato de exportación para formatos de reporte (OCP/DIP)."""

    format_name: str

    def export(self, report: ScanReport, output_dir: Path) -> Path:
        """Escribe el reporte en `output_dir` y devuelve la ruta generada."""


class JsonReportExporter:
    """Exportador de reporte estructurado en JSON."""

    format_name = "json"

    def export(self, report: ScanReport, output_dir: Path) -> Path:
        output_dir.mkdir(parents=True, exist_ok=True)
        out_path = output_dir / "analisis.json"
        out_path.write_text(
            json.dumps(report.payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return out_path


class HtmlReportExporter:
    """Exportador de reporte HTML auto-contenido usando Jinja2 con autoescape."""

    format_name = "html"

    def export(self, report: ScanReport, output_dir: Path) -> Path:
        output_dir.mkdir(parents=True, exist_ok=True)
        out_path = output_dir / "analisis.html"
        env = Environment(autoescape=select_autoescape(["html", "xml"]))
        template = env.from_string(_HTML_TEMPLATE)
        rendered = template.render(payload=report.payload)
        out_path.write_text(rendered, encoding="utf-8")
        return out_path


EXPORTER_REGISTRY: dict[str, ReportExporter] = {
    "json": JsonReportExporter(),
    "html": HtmlReportExporter(),
}


def export_reports(
    report: ScanReport,
    formats: tuple[str, ...],
    output_dir: Path,
) -> list[Path]:
    """Exporta el reporte en todos los formatos solicitados."""
    generated: list[Path] = []
    for fmt in formats:
        exporter = EXPORTER_REGISTRY.get(fmt)
        if exporter is None:
            raise ValueError(f"Formato de reporte no soportado: {fmt}")
        generated.append(exporter.export(report, output_dir))
    return generated


def format_console_report(report: ScanReport, generated_files: list[Path]) -> str:
    """Formatea la salida en consola siguiendo la Sección 8.3.1 del PDF."""
    resumen = report.payload["resumen"]
    meta = report.payload["metadata"]
    lines: list[str] = [
        "========================================",
        "VULNMINER - SECURITY SCAN",
        "========================================",
        "",
        f"Proyecto: {meta['proyecto']}",
        f"Microservicios identificados: {resumen['microservicios_identificados']}",
        f"Archivos analizados: {resumen['archivos_analizados']}",
        f"Archivos omitidos/invalidos: {resumen['archivos_omitidos_invalidos']}",
        (
            f"Hallazgos potenciales: {resumen['hallazgos_potenciales']} "
            f"(Confirmados automaticamente: {resumen['vulnerabilidades_confirmadas']})"
        ),
        "",
    ]

    if not report.findings:
        lines.extend(
            [
                "Sin hallazgos potenciales por encima de los umbrales del modelo.",
                "NOTA: La ausencia de hallazgos NO garantiza la seguridad del proyecto.",
                "",
            ]
        )
    else:
        for idx, finding in enumerate(report.findings, start=1):
            owasp_2025_str = ", ".join(finding.owasp_top10_2025) if finding.owasp_top10_2025 else "N/A"
            owasp_api_str = ", ".join(finding.owasp_api_2023) if finding.owasp_api_2023 else "N/A"
            lines.extend(
                [
                    "----------------------------------------",
                    f"HALLAZGO {idx:03d} ({finding.finding_id})",
                    "----------------------------------------",
                    f"Servicio: {finding.service_name}",
                    f"Archivo: {finding.file_path}",
                    f"Linea: {finding.line_number if finding.line_number is not None else 'N/A'}",
                    f"OWASP Top 10: {owasp_2025_str}",
                    f"OWASP API: {owasp_api_str}",
                    f"CWE: {finding.cwe_id or 'No establecido'}",
                    "Problema potencial:",
                    f"{finding.description}",
                    f"Evidencia: {finding.technical_evidence}",
                    f"Confianza del modelo: {finding.model_confidence:.2f}",
                    f"Severidad estimada: {finding.estimated_severity.value}",
                    f"Estado: {finding.verification_status.value}",
                    "",
                ]
            )

    lines.extend(
        [
            "----------------------------------------",
            "ADVERTENCIA DE ALCANCE",
            "----------------------------------------",
            meta["advertencias"]["potenciales_vs_confirmadas"],
            meta["advertencias"]["ausencia_no_es_garantia"],
            "",
            "----------------------------------------",
            "REPORTES GENERADOS",
            "----------------------------------------",
        ]
    )
    for path in generated_files:
        lines.append(path.as_posix())
    lines.append("========================================")
    return "\n".join(lines)
