"""Segmentación de archivos de código y configuración en unidades lógicas (`CodeUnit`) con rango de líneas."""

from __future__ import annotations

import ast
import re

from vulnminer.domain.enums import Language
from vulnminer.domain.models import CodeUnit
from vulnminer.features.dataset_cleaner import normalize_source_snippet


def _chunk_by_lines(
    service_name: str,
    file_path: str,
    language: Language,
    lines: list[str],
    window: int = 45,
    overlap: int = 10,
) -> list[CodeUnit]:
    """Divide un archivo en ventanas superpuestas de líneas cuando no se segmenta por AST."""
    total = len(lines)
    if total == 0:
        return []
    if total <= window + 15:
        snippet = normalize_source_snippet("\n".join(lines))
        if not snippet:
            return []
        return [
            CodeUnit(
                service_name=service_name,
                file_path=file_path,
                language=language,
                start_line=1,
                end_line=total,
                code=snippet,
            )
        ]

    units: list[CodeUnit] = []
    step = max(1, window - overlap)
    start_idx = 0
    while start_idx < total:
        end_idx = min(total, start_idx + window)
        snippet = normalize_source_snippet("\n".join(lines[start_idx:end_idx]))
        if snippet:
            units.append(
                CodeUnit(
                    service_name=service_name,
                    file_path=file_path,
                    language=language,
                    start_line=start_idx + 1,
                    end_line=end_idx,
                    code=snippet,
                )
            )
        if end_idx >= total:
            break
        start_idx += step
    return units


def _segment_python(
    service_name: str,
    file_path: str,
    content: str,
    lines: list[str],
) -> list[CodeUnit]:
    """Segmenta código Python por funciones/métodos mediante `ast`, con respaldo por ventanas."""
    if len(lines) <= 50:
        return _chunk_by_lines(service_name, file_path, Language.PYTHON, lines, window=50)

    try:
        tree = ast.parse(content)
    except SyntaxError:
        return _chunk_by_lines(service_name, file_path, Language.PYTHON, lines)

    func_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef] = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and getattr(node, "end_lineno", None) is not None
    ]
    if not func_nodes:
        return _chunk_by_lines(service_name, file_path, Language.PYTHON, lines)

    # Ordenar por línea de inicio y evitar duplicar funciones anidadas dentro de otras ya extraídas
    func_nodes.sort(key=lambda n: (n.lineno, -(n.end_lineno or n.lineno)))
    units: list[CodeUnit] = []
    covered_until = 0
    for node in func_nodes:
        start = node.lineno
        if node.decorator_list:
            start = min(start, min(d.lineno for d in node.decorator_list))
        end = node.end_lineno or node.lineno
        if start <= covered_until:
            continue
        covered_until = max(covered_until, end)
        snippet = normalize_source_snippet("\n".join(lines[start - 1 : end]))
        if snippet:
            units.append(
                CodeUnit(
                    service_name=service_name,
                    file_path=file_path,
                    language=Language.PYTHON,
                    start_line=start,
                    end_line=end,
                    code=snippet,
                )
            )

    return units if units else _chunk_by_lines(service_name, file_path, Language.PYTHON, lines)


_BRACE_NOISE_RE = re.compile(
    r"""/\*[\s\S]*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`"""
)
_CLASS_DECL_RE = re.compile(r"\b(?:class|interface|enum|record)\s+[A-Za-z_]\w*")
_MAX_MEMBER_LINES = 80
_MIN_MEMBER_LINES = 6
_MAX_PACK_LINES = 30
_NON_EVIDENCE_LINE_RE = re.compile(r"^(?:import\b|package\b|from\s+\S+\s+import\b|export\s+\*|[{}()\[\];,]+$)")


def has_minimum_evidence(code: str) -> bool:
    """Indica si una unidad contiene al menos 2 líneas con contenido analizable.

    Se descartan unidades formadas solo por imports, `package`, llaves o separadores: no contienen
    lógica evaluable y el modelo les asignaba categorías arbitrarias (falsos positivos, v2).
    """
    meaningful = [
        line
        for line in (raw.strip() for raw in code.splitlines())
        if line and not line.startswith(("//", "#", "/*", "*")) and not _NON_EVIDENCE_LINE_RE.match(line)
    ]
    return len(meaningful) >= 2


def _blank_strings_and_comments(text: str) -> str:
    """Reemplaza cadenas y comentarios por espacios (conservando saltos de línea) para contar llaves."""
    return _BRACE_NOISE_RE.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def _line_depths(masked_lines: list[str]) -> list[int] | None:
    """Profundidad de llaves al inicio de cada línea; `None` si el archivo está desbalanceado."""
    depths: list[int] = []
    depth = 0
    for line in masked_lines:
        depths.append(depth)
        depth += line.count("{") - line.count("}")
        if depth < 0:
            return None
    return depths


def _segment_brace_language(
    service_name: str,
    file_path: str,
    language: Language,
    content: str,
    lines: list[str],
) -> list[CodeUnit]:
    """Segmenta Java/TypeScript por miembros (métodos, handlers) usando la profundidad de llaves.

    Los ejemplos de entrenamiento son métodos de 5-25 líneas; analizar ventanas de 45 líneas que mezclan
    varios métodos producía falsos positivos (v2). Las anotaciones/decoradores previos se incluyen en el
    miembro, el resto (imports, campos) se agrupa en bloques de contexto. Si el archivo no se puede
    analizar se usa el respaldo por ventanas.
    """
    if len(lines) <= 30:
        return _chunk_by_lines(service_name, file_path, language, lines, window=45)

    masked_lines = _blank_strings_and_comments(content).split("\n")
    depths = _line_depths(masked_lines)
    if depths is None:
        return _chunk_by_lines(service_name, file_path, language, lines)

    # Nivel de miembro por línea: 1 dentro del cuerpo de una clase de nivel superior, 0 fuera de ella
    # (funciones sueltas, handlers de Express, imports).
    member_levels = [0] * len(lines)
    for i in range(len(lines)):
        if depths[i] == 0 and _CLASS_DECL_RE.search(masked_lines[i]):
            j = i + 1
            while j < len(lines) and depths[j] > 0:
                member_levels[j] = 1
                j += 1

    spans: list[tuple[int, int]] = []  # rangos [inicio, fin] 0-indexados e inclusivos
    pending_start: int | None = None
    i = 0
    while i < len(lines):
        member_level = member_levels[i]
        if depths[i] != member_level or not masked_lines[i].strip():
            i += 1
            continue
        if depths[i] == 0 and _CLASS_DECL_RE.search(masked_lines[i]) and i + 1 < len(lines) and depths[i + 1] > 0:
            # Declaración de clase: sus miembros se segmentan individualmente (decoradores previos se descartan)
            pending_start = None
            i += 1
            continue
        start = pending_start if pending_start is not None else i
        stripped = masked_lines[i].strip()
        opens_block = masked_lines[i].count("{") > masked_lines[i].count("}")
        if not opens_block and not stripped.endswith((";", "}")):
            # Anotación/decorador o firma multilínea: se adjunta al siguiente miembro
            pending_start = start
            i += 1
            continue
        end = i
        if opens_block:
            j = i + 1
            while j < len(lines) and depths[j] > member_level:
                j += 1
            end = min(j, len(lines) - 1)
        spans.append((start, end))
        pending_start = None
        i = end + 1

    if not spans:
        return _chunk_by_lines(service_name, file_path, language, lines)

    # Empaquetar miembros cortos consecutivos (campos, DTOs, constantes, getters) en bloques de contexto:
    # un fragmento de 1-2 líneas no aporta evidencia suficiente y queda fuera de la distribución de
    # entrenamiento (métodos de 5-25 líneas), lo que producía falsos positivos con confianza ~1.0 (v2).
    merged: list[tuple[int, int]] = []
    pack_open = False
    for start, end in spans:
        is_short = end - start + 1 < _MIN_MEMBER_LINES
        can_join = (
            pack_open
            and merged
            and start - merged[-1][1] <= 3
            and end - merged[-1][0] + 1 <= _MAX_PACK_LINES
        )
        if is_short and can_join:
            merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))
            pack_open = is_short

    units: list[CodeUnit] = []
    for start, end in merged:
        member_lines = lines[start : end + 1]
        if len(member_lines) > _MAX_MEMBER_LINES:
            for sub in _chunk_by_lines(service_name, file_path, language, member_lines):
                units.append(
                    CodeUnit(
                        service_name=service_name,
                        file_path=file_path,
                        language=language,
                        start_line=start + sub.start_line,
                        end_line=start + sub.end_line,
                        code=sub.code,
                    )
                )
            continue
        snippet = normalize_source_snippet("\n".join(member_lines))
        if snippet:
            units.append(
                CodeUnit(
                    service_name=service_name,
                    file_path=file_path,
                    language=language,
                    start_line=start + 1,
                    end_line=end + 1,
                    code=snippet,
                )
            )
    return units if units else _chunk_by_lines(service_name, file_path, language, lines)


def segment_file(
    service_name: str,
    file_path: str,
    content: str,
    language: Language,
) -> list[CodeUnit]:
    """Segmenta un archivo en unidades lógicas (`CodeUnit`) preservando líneas exactas."""
    normalized_raw = content.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized_raw.split("\n")

    if language == Language.PYTHON:
        units = _segment_python(service_name, file_path, normalized_raw, lines)
    elif language == Language.CONFIG:
        units = _chunk_by_lines(service_name, file_path, language, lines, window=70, overlap=10)
    elif language in (Language.JAVA, Language.TYPESCRIPT):
        units = _segment_brace_language(service_name, file_path, language, normalized_raw, lines)
    else:
        units = _chunk_by_lines(service_name, file_path, language, lines, window=45, overlap=10)
    return [unit for unit in units if has_minimum_evidence(unit.code)]
