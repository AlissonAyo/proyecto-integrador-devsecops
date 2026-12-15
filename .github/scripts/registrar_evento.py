"""Serializa un evento del repositorio (push / pull_request) a JSON para notificar_telegram.py.

Lee únicamente variables de entorno definidas por eventos-repo.yml; no contiene secretos.
Uso: python registrar_evento.py <ruta-salida.json>
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

MAX_COMMITS = 5


def main() -> None:
    out = Path(sys.argv[1])
    out.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.get
    evento: dict[str, object] = {"tipo": env("EVENTO", ""), "actor": env("ACTOR", "")}

    if evento["tipo"] == "push":
        commits = json.loads(env("COMMITS") or "[]") or []
        evento.update(
            {
                "rama": env("RAMA", ""),
                "rama_creada": env("RAMA_CREADA") == "true",
                "total_commits": len(commits),
                # Solo la primera línea del mensaje; nunca el diff ni el código
                "commits": [
                    {"sha": str(c.get("id", ""))[:7], "mensaje": str(c.get("message", "")).splitlines()[0][:100]}
                    for c in commits[-MAX_COMMITS:]
                ],
                "url": env("URL_COMPARAR", ""),
            }
        )
    else:
        evento.update(
            {
                "accion": env("ACCION", ""),
                "numero": int(env("PR_NUMERO") or 0),
                "titulo": env("PR_TITULO", ""),
                "origen": env("PR_ORIGEN", ""),
                "destino": env("PR_DESTINO", ""),
                "autor": env("PR_AUTOR", ""),
                "mergeado": env("PR_MERGEADO") == "true",
                "etiqueta": env("ETIQUETA", ""),
                "url": env("PR_URL", ""),
            }
        )

    out.write_text(json.dumps(evento, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Evento registrado: {evento['tipo']} {evento.get('accion', '')}")


if __name__ == "__main__":
    main()
