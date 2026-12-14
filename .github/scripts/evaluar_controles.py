"""Decide el check obligatorio "Resultado del control DevSecOps" a partir de los jobs previos.

Recibe `toJSON(needs)` en la variable RESULTADOS. Un job omitido (skipped) solo se acepta cuando no
corresponde a la etapa (p. ej. la validación final fuera de main); cualquier otro resultado distinto
de `success` bloquea el merge, incluido un control que no pudo ejecutarse (bloqueo preventivo).
"""

from __future__ import annotations

import json
import os
import sys

OBLIGATORIOS_POR_ETAPA = {
    "dev": ("validar-ramas", "analisis-seguridad", "pruebas"),
    "test": ("validar-ramas", "analisis-seguridad", "pruebas"),
    "main": ("validar-ramas", "analisis-seguridad", "pruebas", "validacion-final"),
}

NOMBRES = {
    "validar-ramas": "Validación de ramas",
    "analisis-seguridad": "Modelo de minería de datos",
    "pruebas": "Compilación y pruebas",
    "validacion-final": "Validación final de seguridad",
}


def main() -> int:
    resultados = {job: datos.get("result") for job, datos in json.loads(os.environ["RESULTADOS"]).items()}
    etapa = os.environ.get("BASE_REF", "")
    obligatorios = OBLIGATORIOS_POR_ETAPA.get(etapa)
    if obligatorios is None:
        print(f"::error::Rama destino no controlada: {etapa!r}")
        return 1

    fallidos = []
    for job in obligatorios:
        resultado = resultados.get(job, "missing")
        icono = "OK " if resultado == "success" else "XX "
        print(f"{icono}{NOMBRES[job]}: {resultado}")
        if resultado != "success":
            fallidos.append(f"{NOMBRES[job]} ({resultado})")

    if fallidos:
        print(f"::error title=Merge bloqueado::Controles obligatorios no superados: {', '.join(fallidos)}")
        return 1
    print(f"Todos los controles obligatorios de la etapa '{etapa}' fueron satisfactorios: merge habilitado.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
