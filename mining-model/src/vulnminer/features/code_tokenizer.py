"""Tokenizador especializado para código fuente (Java/Python) y configuraciones de seguridad.

A diferencia del tokenizador por defecto de Scikit-learn (que destruye símbolos como `*`, `../`,
`==`, `http://`, `:latest` o `${`), este tokenizador:
  1. Elimina comentarios de línea/bloque respetando literales entre comillas para evitar sesgos de autor.
  2. Preserva operadores y símbolos críticos de seguridad (`../`, `http://`, `https://`, `0.0.0.0`,
     `:latest`, `${`, `==`, `!=`, `*`, `?`, `@annotation`).
  3. Descompone identificadores `camelCase` / `PascalCase` / `snake_case` en sub-tokens semánticos
     conservando también el identificador completo en minúsculas.
"""

from __future__ import annotations

import re

# Elimina comentarios //..., /*...*/ y #... preservando cadenas entre comillas simples o dobles
_STRING_OR_COMMENT_RE = re.compile(
    r"""("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(/\*[\s\S]*?\*/|//[^\n]*|#[^\n]*)"""
)

# Extrae tokens compuestos de seguridad, anotaciones, identificadores, números y operadores relevantes
_SECURITY_TOKEN_RE = re.compile(
    r"""(?x)
    https?://
    | \.\./ | \.\.\\
    | 0\.0\.0\.0 | 127\.0\.0\.1
    | :latest\b
    | --trusted-host\b | --allow-untrusted\b | --extra-index-url\b
    | \$\{ | %\{
    | @[A-Za-z_][A-Za-z0-9_]*
    | [A-Za-z_][A-Za-z0-9_]*
    | == | != | <= | >= | -> | ::
    | [*?+|]
    """
)

_CAMEL_SPLIT_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z][a-z]|\d|\b)|\d+")


def strip_comments_preserving_strings(code: str) -> str:
    """Elimina comentarios de código o configuración sin alterar el contenido dentro de comillas."""

    def _replacer(match: re.Match[str]) -> str:
        if match.group(1) is not None:
            return match.group(1)
        return " "

    return _STRING_OR_COMMENT_RE.sub(_replacer, code)


def _split_identifier_subtokens(identifier: str) -> list[str]:
    """Descompone camelCase y snake_case (ej. `executeQuery` -> `['executequery', 'execute', 'query']`)."""
    clean_id = identifier.lstrip("@")
    full_lower = identifier.lower()
    parts: list[str] = []
    for chunk in clean_id.split("_"):
        if not chunk:
            continue
        subparts = [p.lower() for p in _CAMEL_SPLIT_RE.findall(chunk) if len(p) >= 2]
        parts.extend(subparts)

    if len(parts) <= 1:
        return [full_lower]
    dedup_sub = [p for p in parts if p != full_lower]
    return [full_lower, *dedup_sub]


def tokenize_security_code(code: str) -> list[str]:
    """Función top-level serializable con `joblib` para `TfidfVectorizer`."""
    if not code:
        return []
    code_no_comments = strip_comments_preserving_strings(code)
    raw_tokens = _SECURITY_TOKEN_RE.findall(code_no_comments)

    output_tokens: list[str] = []
    for tok in raw_tokens:
        if tok[0].isalpha() or tok[0] in ("_", "@"):
            output_tokens.extend(_split_identifier_subtokens(tok))
        else:
            output_tokens.append(tok.lower())
    return output_tokens
