"""Interfaz de línea de comandos (CLI) funcional de VulnMiner (RF07, Secc. 8.2)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from vulnminer import __version__
from vulnminer.discovery import discover_project, restrict_to_paths, segment_file
from vulnminer.discovery.diff_scope import DiffScope, parse_unified_diff
from vulnminer.domain.enums import Standard
from vulnminer.domain.models import CodeUnit
from vulnminer.ml.inference import infer_findings, load_model_bundle
from vulnminer.reporting import (
    EXPORTER_REGISTRY,
    build_scan_report,
    export_reports,
    format_console_report,
)
from vulnminer.reporting.security_gate import (
    EXIT_EXECUTION_ERROR,
    FAIL_ON_DISABLED,
    attach_ci_context,
    evaluate_gate,
    format_gate_summary,
    parse_fail_on,
)

_STANDARD_MAP: dict[str, Standard] = {
    "owasp2025": Standard.OWASP_TOP_10_2025,
    "api2023": Standard.OWASP_API_2023,
}


def parse_standards(raw: str) -> tuple[Standard, ...]:
    """Valida y convierte el parámetro `--standards` en una tupla de estándares."""
    tokens = [tok.strip().lower() for tok in raw.split(",") if tok.strip()]
    if not tokens:
        raise ValueError("Debe especificar al menos un estándar en --standards (owasp2025, api2023).")

    selected: list[Standard] = []
    for tok in tokens:
        std = _STANDARD_MAP.get(tok)
        if std is None:
            valid = ", ".join(sorted(_STANDARD_MAP.keys()))
            raise ValueError(f"Estándar no soportado '{tok}'. Opciones válidas: {valid}.")
        if std not in selected:
            selected.append(std)
    return tuple(selected)


def parse_formats(raw: str) -> tuple[str, ...]:
    """Valida y convierte el parámetro `--format` en formatos de reporte soportados."""
    tokens = [tok.strip().lower() for tok in raw.split(",") if tok.strip()]
    if not tokens:
        raise ValueError("Debe especificar al menos un formato en --format (json, html).")

    selected: list[str] = []
    for tok in tokens:
        if tok not in EXPORTER_REGISTRY:
            valid = ", ".join(sorted(EXPORTER_REGISTRY.keys()))
            raise ValueError(f"Formato no soportado '{tok}'. Opciones válidas: {valid}.")
        if tok not in selected:
            selected.append(tok)
    return tuple(selected)


def _relative_to_cwd(path: Path) -> str:
    try:
        return path.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def read_changed_files(list_path: Path) -> tuple[str, ...]:
    """Lee la lista de archivos modificados (una ruta por línea, salida de `git diff --name-only`)."""
    lines = list_path.read_text(encoding="utf-8").splitlines()
    return tuple(dict.fromkeys(line.strip() for line in lines if line.strip()))


def build_parser() -> argparse.ArgumentParser:
    """Construye el parser de argumentos CLI compatible con la Sección 8.2 del PDF."""
    parser = argparse.ArgumentParser(
        prog="vulnminer",
        description="VulnMiner — Análisis de seguridad basado en minería de datos (SEMMA) para microservicios.",
    )
    parser.add_argument("--version", action="version", version=f"vulnminer {__version__}")

    subparsers = parser.add_subparsers(dest="command", help="Comandos disponibles")
    scan_parser = subparsers.add_parser(
        "scan",
        help="Analiza un proyecto de microservicios desde su directorio raíz.",
    )
    scan_parser.add_argument("target", help="Directorio raíz del proyecto a analizar (ej. .)")
    scan_parser.add_argument(
        "--standards",
        default="owasp2025,api2023",
        help="Estándares a reportar separados por coma (default: owasp2025,api2023)",
    )
    scan_parser.add_argument(
        "--format",
        default="json,html",
        help="Formatos de salida separados por coma (default: json,html)",
    )
    scan_parser.add_argument(
        "--output",
        default="./reportes",
        help="Directorio de salida para los reportes generados",
    )
    scan_parser.add_argument(
        "--artifacts-dir",
        default=None,
        help="Ruta opcional a la carpeta de artefactos serializados (.joblib y model_metadata.json)",
    )
    scan_parser.add_argument(
        "--changed-files",
        default=None,
        help=(
            "Archivo con las rutas modificadas (una por línea, p. ej. `git diff --name-only`), "
            "relativas al directorio actual. Si se indica, solo se analizan esos archivos."
        ),
    )
    scan_parser.add_argument(
        "--exclude",
        default="",
        help=(
            "Carpetas a excluir separadas por coma, relativas al objetivo (p. ej. mining-model,docs). "
            "Útil para no analizar el propio modelo, cuyos casos de entrenamiento contienen código vulnerable."
        ),
    )
    scan_parser.add_argument(
        "--diff",
        default=None,
        help=(
            "Archivo con la salida de `git diff -U0 <base>...<head>` (rutas relativas al directorio actual). "
            "Solo se reportan las unidades de código que se solapan con líneas modificadas."
        ),
    )
    scan_parser.add_argument(
        "--commit",
        default=None,
        help="Identificador del commit analizado (se registra en el reporte JSON).",
    )
    scan_parser.add_argument(
        "--fail-on",
        default=FAIL_ON_DISABLED,
        help=(
            "Severidad mínima que bloquea la integración (Critica, Alta, Media, Baja, Informativa) "
            "o 'none'. Códigos de salida: 0 aprobado, 1 vulnerabilidades bloqueantes, 2 error."
        ),
    )
    return parser


def run_scan(args: argparse.Namespace) -> int:
    """Ejecuta el flujo completo de escaneo CLI sin reentrenamiento."""
    try:
        standards = parse_standards(args.standards)
        formats = parse_formats(args.format)
        fail_on = parse_fail_on(args.fail_on)
    except ValueError as exc:
        print(f"Error de argumentos: {exc}", file=sys.stderr)
        return 2

    changed_files: tuple[str, ...] | None = None
    if args.changed_files:
        try:
            changed_files = read_changed_files(Path(args.changed_files))
        except (OSError, UnicodeDecodeError) as exc:
            print(f"Error al leer la lista de archivos modificados: {exc}", file=sys.stderr)
            return 2

    diff_scope: DiffScope | None = None
    if args.diff:
        try:
            diff_scope = parse_unified_diff(Path(args.diff).read_text(encoding="utf-8"), Path.cwd())
        except (OSError, UnicodeDecodeError) as exc:
            print(f"Error al leer el diff de la solicitud de integración: {exc}", file=sys.stderr)
            return 2
        changed_files = tuple(
            sorted(_relative_to_cwd(path) for path in diff_scope.files)
        )

    target_path = Path(args.target)
    output_dir = Path(args.output)
    if output_dir.exists() and not output_dir.is_dir():
        print(
            f"Error de salida: '{output_dir}' existe y es un archivo; se requiere un directorio.",
            file=sys.stderr,
        )
        return 2

    try:
        excluded = tuple(target_path / part.strip() for part in args.exclude.split(",") if part.strip())
        discovery = discover_project(target_path, exclude_paths=(output_dir, *excluded))
    except (FileNotFoundError, NotADirectoryError) as exc:
        print(f"Error en ruta objetivo: {exc}", file=sys.stderr)
        return 2

    if diff_scope is not None:
        discovery = restrict_to_paths(discovery, diff_scope.files)
    elif changed_files is not None:
        discovery = restrict_to_paths(discovery, frozenset(Path(p) for p in changed_files))

    try:
        artifacts_dir = Path(args.artifacts_dir) if args.artifacts_dir else None
        bundle = load_model_bundle(artifacts_dir=artifacts_dir)
    except (FileNotFoundError, ValueError, KeyError) as exc:
        print(f"Error al cargar artefactos del modelo: {exc}", file=sys.stderr)
        return 2

    code_units: list[CodeUnit] = []
    for item in discovery.files:
        units = segment_file(
            service_name=item.service_name,
            file_path=item.relative_path,
            content=item.content,
            language=item.language,
        )
        if diff_scope is not None:
            # El archivo completo aporta contexto, pero solo se evalúan las unidades que el PR modificó
            units = [unit for unit in units if diff_scope.touches(item.absolute_path, unit)]
        code_units.extend(units)

    findings = infer_findings(
        units=code_units,
        bundle=bundle,
        standards=standards,
    )

    report = build_scan_report(
        discovery=discovery,
        findings=findings,
        standards=standards,
        code_units_count=len(code_units),
        model_metadata=bundle.metadata,
    )

    decision = evaluate_gate(findings, fail_on)
    attach_ci_context(report.payload, decision, commit=args.commit, changed_files=changed_files)

    try:
        generated_files = export_reports(report=report, formats=formats, output_dir=output_dir)
    except OSError as exc:
        print(f"Error al escribir reportes en '{output_dir}': {exc}", file=sys.stderr)
        return 2

    print(format_console_report(report=report, generated_files=generated_files))
    print(format_gate_summary(decision))
    return decision.exit_code


def main(argv: list[str] | None = None) -> int:
    """Punto de entrada principal del CLI.

    Cualquier excepción no controlada se traduce en el código 2 (error de ejecución) para que
    el pipeline bloquee el merge de forma preventiva en lugar de interpretarla como hallazgo.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "scan":
        try:
            return run_scan(args)
        except Exception as exc:  # noqa: BLE001 - frontera del proceso: todo error debe ser exit 2
            print(f"Error inesperado durante el análisis: {exc!r}", file=sys.stderr)
            return EXIT_EXECUTION_ERROR
    return 0


if __name__ == "__main__":
    sys.exit(main())
