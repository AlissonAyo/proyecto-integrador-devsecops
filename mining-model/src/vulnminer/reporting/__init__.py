"""Módulo de generación y exportación de reportes JSON, HTML y consola (RF09, Secc. 8.3)."""

from vulnminer.reporting.exporters import (
    EXPORTER_REGISTRY,
    HtmlReportExporter,
    JsonReportExporter,
    ReportExporter,
    export_reports,
    format_console_report,
)
from vulnminer.reporting.report_builder import ScanReport, build_scan_report

__all__ = [
    "EXPORTER_REGISTRY",
    "HtmlReportExporter",
    "JsonReportExporter",
    "ReportExporter",
    "ScanReport",
    "build_scan_report",
    "export_reports",
    "format_console_report",
]
