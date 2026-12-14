"""Genera un resumen Markdown del reporte de VulnMiner para el resumen de la ejecución de GitHub Actions.

Uso: python resumen_reporte.py <carpeta-reportes>   (escribe en stdout)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

MAX_FILAS = 25


def _celda(texto: object) -> str:
    return str(texto).replace("|", "\\|").replace("\n", " ")[:120]


def main() -> None:
    carpeta = Path(sys.argv[1])
    reporte_path = carpeta / "analisis.json"
    contexto_path = carpeta / "contexto.json"
    contexto = json.loads(contexto_path.read_text(encoding="utf-8")) if contexto_path.exists() else {}

    print("## Análisis de seguridad — VulnMiner\n")
    if contexto:
        print(f"- **Integración:** `{contexto.get('rama_origen')}` → `{contexto.get('rama_destino')}`")
        print(f"- **Commit:** `{str(contexto.get('commit', ''))[:12]}` · **Autor:** {contexto.get('autor')}")
        print(f"- **Política:** bloquear severidad ≥ `{contexto.get('politica_fail_on')}`")

    if not reporte_path.exists():
        print("\n> ⛔ **El modelo no generó reporte** (error de ejecución). El merge queda bloqueado preventivamente.")
        return

    reporte = json.loads(reporte_path.read_text(encoding="utf-8"))
    resultado = reporte.get("resultado", {})
    resumen = reporte.get("resumen", {})
    estado = resultado.get("estado", "DESCONOCIDO")
    icono = "✅" if estado == "APROBADO" else "⛔"
    print(f"- **Resultado:** {icono} **{estado}** (código de salida {resultado.get('codigo_salida')})")
    print(f"- **Archivos analizados:** {resumen.get('archivos_analizados')} · "
          f"**Hallazgos:** {resumen.get('hallazgos_potenciales')} · "
          f"**Bloqueantes:** {resultado.get('hallazgos_bloqueantes')}")

    bloqueantes = set(resultado.get("ids_bloqueantes", []))
    hallazgos = [h for h in reporte.get("hallazgos", []) if h.get("severidad_estimada") != "Informativa"]
    if not hallazgos:
        print("\nSin hallazgos con categoría OWASP en los cambios analizados.")
        return

    print("\n| | Microservicio | Archivo:línea | Categorías | Severidad | Confianza | Mitigación |")
    print("|---|---|---|---|---|---|---|")
    for h in hallazgos[:MAX_FILAS]:
        categorias = ", ".join(h.get("owasp_top_10_2025", []) + h.get("owasp_api_2023", []))
        marca = "⛔" if h.get("id") in bloqueantes else "⚠️"
        print(
            f"| {marca} | {_celda(h.get('servicio'))} | `{_celda(h.get('archivo'))}:{h.get('linea')}` | "
            f"{_celda(categorias)} | {h.get('severidad_estimada')} | {h.get('confianza_modelo')} | "
            f"{_celda(h.get('recomendacion_remediacion'))} |"
        )
    if len(hallazgos) > MAX_FILAS:
        print(f"\n… y {len(hallazgos) - MAX_FILAS} hallazgos más en el artefacto `reporte-seguridad`.")


if __name__ == "__main__":
    main()
