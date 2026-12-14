"""Registra el contexto de la solicitud de integración junto al reporte (trazabilidad + notificación).

Lee únicamente variables de entorno definidas por el workflow; no contiene secretos.
Uso: python contexto_pr.py <ruta-salida.json>
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path


def main() -> None:
    out = Path(sys.argv[1])
    out.parent.mkdir(parents=True, exist_ok=True)
    exit_code = os.environ.get("EXIT_CODE", "")
    context = {
        "repositorio": os.environ.get("REPO", ""),
        "pull_request": int(os.environ.get("PR_NUMBER", "0") or 0),
        "autor": os.environ.get("AUTOR", ""),
        "commit": os.environ.get("COMMIT_SHA", ""),
        "rama_origen": os.environ.get("HEAD_REF", ""),
        "rama_destino": os.environ.get("BASE_REF", ""),
        "codigo_salida_modelo": int(exit_code) if exit_code.isdigit() else None,
        "politica_fail_on": os.environ.get("FAIL_ON", ""),
        "etiquetas": json.loads(os.environ.get("ETIQUETAS", "[]") or "[]"),
        "url_ejecucion": os.environ.get("RUN_URL", ""),
        "fecha_utc": datetime.now(timezone.utc).isoformat(),
    }
    out.write_text(json.dumps(context, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Contexto registrado en {out}")


if __name__ == "__main__":
    main()
