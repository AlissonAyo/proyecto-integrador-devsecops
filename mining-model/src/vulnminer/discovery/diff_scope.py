"""Alcance de análisis a partir de un `git diff` unificado (Proyecto Integrador, integración continua).

En una solicitud de integración solo deben evaluarse los cambios del desarrollador: se analizan los
archivos modificados completos (contexto) pero únicamente se reportan las unidades de código que se
solapan con líneas añadidas o modificadas. Así un Pull Request no se bloquea por código preexistente
que el desarrollador no tocó.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from vulnminer.domain.models import CodeUnit

_NEW_FILE_RE = re.compile(r"^\+\+\+ (?:b/)?(.+?)\s*$")
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


@dataclass(frozen=True)
class DiffScope:
    """Líneas modificadas por archivo (rutas absolutas resueltas)."""

    changed_lines: dict[Path, tuple[tuple[int, int], ...]]

    @property
    def files(self) -> frozenset[Path]:
        return frozenset(self.changed_lines)

    def touches(self, absolute_path: Path, unit: CodeUnit) -> bool:
        """Indica si la unidad se solapa con alguna línea modificada de su archivo."""
        ranges = self.changed_lines.get(absolute_path.resolve(), ())
        return any(start <= unit.end_line and unit.start_line <= end for start, end in ranges)


def parse_unified_diff(diff_text: str, base_dir: Path) -> DiffScope:
    """Interpreta la salida de `git diff -U0 <base>...<head>` (rutas relativas a `base_dir`)."""
    changed: dict[Path, list[tuple[int, int]]] = {}
    current: Path | None = None
    for line in diff_text.splitlines():
        file_match = _NEW_FILE_RE.match(line)
        if file_match:
            target = file_match.group(1)
            current = None if target == "/dev/null" else (base_dir / target).resolve()
            if current is not None:
                changed.setdefault(current, [])
            continue
        hunk_match = _HUNK_RE.match(line)
        if hunk_match and current is not None:
            start = int(hunk_match.group(1))
            count = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
            # count == 0: solo se eliminaron líneas; se marca la línea vecina como modificada
            changed[current].append((start, start + max(count, 1) - 1))
    return DiffScope(changed_lines={path: tuple(ranges) for path, ranges in changed.items()})
