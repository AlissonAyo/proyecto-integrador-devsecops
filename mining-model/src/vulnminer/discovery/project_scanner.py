"""Descubrimiento automático de microservicios y archivos analizables (RF06)."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, replace
from pathlib import Path

from vulnminer.domain.enums import Language
from vulnminer.domain.models import Microservice

MAX_FILE_BYTES = 1_048_576  # 1 MB para evitar archivos generados o binarios masivos

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "target",
        "build",
        "dist",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".idea",
        ".vscode",
        "coverage",
        # Código de pruebas: no se despliega y contiene fixtures intencionalmente inseguros
        # (claves de prueba, SQL de preparación), fuente principal de falsos positivos (v2).
        "test",
        "tests",
        "__tests__",
    }
)

# Archivos de prueba reconocibles por nombre aunque convivan con el código productivo
_TEST_FILE_RE = re.compile(
    r"(?:\.(?:spec|test|e2e-spec)\.tsx?$|^test_.*\.py$|_test\.py$|^conftest\.py$|(?:Tests?|IT)\.java$)"
)

MANIFEST_FILENAMES: frozenset[str] = frozenset(
    {
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "requirements.txt",
        "pyproject.toml",
        "package.json",
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
    }
)

CONFIG_FILENAMES: frozenset[str] = frozenset(
    {
        "application.yml",
        "application.yaml",
        "application.properties",
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "requirements.txt",
        "pyproject.toml",
        "openapi.yml",
        "openapi.yaml",
        "openapi.json",
        "swagger.yml",
        "swagger.yaml",
        "swagger.json",
        "security.yml",
        "security.yaml",
        "package.json",
        ".npmrc",
    }
)


@dataclass(frozen=True)
class SkippedFile:
    """Registro de archivo omitido o inválido durante el escaneo."""

    file_path: str
    reason: str


@dataclass(frozen=True)
class AnalysableFile:
    """Archivo válido listo para segmentación e inferencia."""

    service_name: str
    absolute_path: Path
    relative_path: str
    language: Language
    content: str


@dataclass(frozen=True)
class DiscoveryResult:
    """Resultado completo del descubrimiento de microservicios y archivos."""

    project_name: str
    root_path: Path
    microservices: tuple[Microservice, ...]
    files: tuple[AnalysableFile, ...]
    skipped_files: tuple[SkippedFile, ...]


def classify_file_language(path: Path) -> Language | None:
    """Determina el lenguaje o tipo de configuración soportado para un archivo."""
    name_lower = path.name.lower()
    suffix_lower = path.suffix.lower()

    if _TEST_FILE_RE.search(path.name):
        return None
    if suffix_lower == ".py":
        return Language.PYTHON
    if suffix_lower == ".java":
        return Language.JAVA
    if suffix_lower in {".ts", ".tsx"} and not name_lower.endswith(".d.ts"):
        return Language.TYPESCRIPT
    if (
        name_lower in CONFIG_FILENAMES
        or name_lower.startswith("dockerfile.")
        or name_lower.endswith(".dockerfile")
        or (
            suffix_lower in {".yml", ".yaml", ".properties"}
            and any(
                key in name_lower
                for key in ("application", "security", "openapi", "swagger", "docker", "compose")
            )
        )
    ):
        return Language.CONFIG
    return None


def _read_valid_text_file(path: Path) -> tuple[str | None, str | None]:
    """Lee un archivo validando tamaño, ausencia de bytes nulos y codificación UTF-8."""
    try:
        size = path.stat().st_size
    except OSError as exc:
        return None, f"No se pudo acceder al archivo: {exc}"

    if size == 0:
        return None, "Archivo vacío"
    if size > MAX_FILE_BYTES:
        return None, f"Archivo excede el tamaño máximo permitido ({MAX_FILE_BYTES // 1024} KB)"

    try:
        raw = path.read_bytes()
    except OSError as exc:
        return None, f"Error de lectura: {exc}"

    if b"\x00" in raw:
        return None, "Archivo binario o corrupto (contiene bytes nulos)"

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, "Codificación UTF-8 inválida o archivo binario"

    if not text.strip():
        return None, "Archivo sin contenido útil (solo espacios en blanco)"

    return text, None


def _walk_directory(base_dir: Path, excluded_resolved: set[Path]) -> list[Path]:
    """Recorre recursivamente un directorio ignorando carpetas excluidas."""
    collected: list[Path] = []
    for current_root, dirs, files in os.walk(base_dir):
        current_path = Path(current_root)
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in IGNORED_DIRS
            and (current_path / d).resolve() not in excluded_resolved
        )
        for filename in sorted(files):
            collected.append(current_path / filename)
    return collected


def discover_project(
    root_dir: Path,
    exclude_paths: tuple[Path, ...] = (),
) -> DiscoveryResult:
    """Descubre microservicios, archivos soportados y archivos inválidos desde el directorio raíz."""
    resolved_root = root_dir.resolve()
    if not resolved_root.exists():
        raise FileNotFoundError(f"La ruta objetivo no existe: {root_dir}")
    if not resolved_root.is_dir():
        raise NotADirectoryError(f"La ruta objetivo debe ser un directorio raíz de proyecto: {root_dir}")

    excluded_resolved = {p.resolve() for p in exclude_paths}

    subdirs = sorted(
        d
        for d in resolved_root.iterdir()
        if d.is_dir() and d.name not in IGNORED_DIRS and d.resolve() not in excluded_resolved
    )

    service_dirs: list[tuple[str, Path]] = []
    for subdir in subdirs:
        sub_files = _walk_directory(subdir, excluded_resolved)
        has_relevant = any(
            classify_file_language(f) is not None or f.name.lower() in MANIFEST_FILENAMES
            for f in sub_files
        )
        if has_relevant:
            service_dirs.append((subdir.name, subdir))

    analysable_files: list[AnalysableFile] = []
    skipped_files: list[SkippedFile] = []
    microservices: list[Microservice] = []

    if service_dirs:
        # Proyecto multi-servicio: analizar cada subdirectorio como microservicio
        for service_name, service_path in service_dirs:
            langs: set[Language] = set()
            manifests: list[str] = []
            for file_path in _walk_directory(service_path, excluded_resolved):
                rel_str = file_path.relative_to(resolved_root).as_posix()
                if file_path.name.lower() in MANIFEST_FILENAMES:
                    manifests.append(file_path.relative_to(service_path).as_posix())
                lang = classify_file_language(file_path)
                if lang is None:
                    continue
                content, err = _read_valid_text_file(file_path)
                if err is not None or content is None:
                    skipped_files.append(SkippedFile(file_path=rel_str, reason=err or "Archivo inválido"))
                    continue
                langs.add(lang)
                analysable_files.append(
                    AnalysableFile(
                        service_name=service_name,
                        absolute_path=file_path,
                        relative_path=rel_str,
                        language=lang,
                        content=content,
                    )
                )
            microservices.append(
                Microservice(
                    name=service_name,
                    root_path=service_path.relative_to(resolved_root).as_posix(),
                    languages=tuple(sorted(langs, key=lambda x: x.value)),
                    manifest_files=tuple(sorted(manifests)),
                )
            )

        # Archivos en la raíz del proyecto (ej. docker-compose.yml global)
        root_langs: set[Language] = set()
        root_manifests: list[str] = []
        root_has_analysable = False
        for item in sorted(resolved_root.iterdir()):
            if not item.is_file():
                continue
            rel_str = item.relative_to(resolved_root).as_posix()
            if item.name.lower() in MANIFEST_FILENAMES:
                root_manifests.append(rel_str)
            lang = classify_file_language(item)
            if lang is None:
                continue
            content, err = _read_valid_text_file(item)
            if err is not None or content is None:
                skipped_files.append(SkippedFile(file_path=rel_str, reason=err or "Archivo inválido"))
                continue
            root_has_analysable = True
            root_langs.add(lang)
            analysable_files.append(
                AnalysableFile(
                    service_name="root-infra",
                    absolute_path=item,
                    relative_path=rel_str,
                    language=lang,
                    content=content,
                )
            )
        if root_has_analysable:
            microservices.append(
                Microservice(
                    name="root-infra",
                    root_path=".",
                    languages=tuple(sorted(root_langs, key=lambda x: x.value)),
                    manifest_files=tuple(sorted(root_manifests)),
                )
            )
    else:
        # Proyecto de servicio único o sin subcarpetas de microservicios
        service_name = resolved_root.name or "servicio-principal"
        langs = set()
        manifests = []
        for file_path in _walk_directory(resolved_root, excluded_resolved):
            rel_str = file_path.relative_to(resolved_root).as_posix()
            if file_path.name.lower() in MANIFEST_FILENAMES:
                manifests.append(rel_str)
            lang = classify_file_language(file_path)
            if lang is None:
                continue
            content, err = _read_valid_text_file(file_path)
            if err is not None or content is None:
                skipped_files.append(SkippedFile(file_path=rel_str, reason=err or "Archivo inválido"))
                continue
            langs.add(lang)
            analysable_files.append(
                AnalysableFile(
                    service_name=service_name,
                    absolute_path=file_path,
                    relative_path=rel_str,
                    language=lang,
                    content=content,
                )
            )
        if analysable_files or manifests:
            microservices.append(
                Microservice(
                    name=service_name,
                    root_path=".",
                    languages=tuple(sorted(langs, key=lambda x: x.value)),
                    manifest_files=tuple(sorted(manifests)),
                )
            )

    return DiscoveryResult(
        project_name=resolved_root.name or str(resolved_root),
        root_path=resolved_root,
        microservices=tuple(microservices),
        files=tuple(analysable_files),
        skipped_files=tuple(skipped_files),
    )


def restrict_to_paths(discovery: DiscoveryResult, paths: frozenset[Path]) -> DiscoveryResult:
    """Conserva solo los archivos indicados (p. ej. los de un `git diff`) manteniendo el contexto del proyecto.

    Los microservicios descubiertos se preservan para que el reporte identifique el servicio
    afectado; los archivos fuera de `paths` (o fuera del proyecto) simplemente no se analizan.
    """
    resolved = {p.resolve() for p in paths}
    return replace(
        discovery,
        files=tuple(f for f in discovery.files if f.absolute_path.resolve() in resolved),
        skipped_files=tuple(
            sf for sf in discovery.skipped_files if (discovery.root_path / sf.file_path).resolve() in resolved
        ),
    )
