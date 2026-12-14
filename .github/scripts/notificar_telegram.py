"""Envía la alerta de seguridad a Telegram (Bot API, HTTPS) a partir del reporte de VulnMiner.

Seguridad (sección 4.5.2 del PDF):
- El token y el chat se leen solo de variables de entorno (GitHub Secrets TELEGRAM_BOT_TOKEN/TELEGRAM_CHAT_ID)
  y nunca se imprimen.
- El reporte y el contexto provienen de la ejecución del PR: se tratan como datos no confiables
  (se escapan para HTML y se truncan). No se envía código fuente, solo archivo, línea y categoría.
- Cualquier error de comunicación se registra como advertencia y el script termina con código 0:
  el bloqueo del merge lo decide otro workflow y no depende del envío.

Uso: python notificar_telegram.py <carpeta-con-analisis.json-y-contexto.json>
"""

from __future__ import annotations

import html
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

API_URL = "https://api.telegram.org/bot{token}/sendMessage"
MAX_HALLAZGOS = 8
SIMULAR_FALLO = "simular-fallo-telegram"


def _t(value: object, limit: int = 120) -> str:
    """Texto seguro para parse_mode=HTML."""
    return html.escape(str(value), quote=False)[:limit]


def _cargar(carpeta: Path, nombre: str) -> dict:
    ruta = carpeta / nombre
    if not ruta.exists():
        return {}
    try:
        return json.loads(ruta.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def construir_mensaje(contexto: dict, reporte: dict) -> str | None:
    codigo = contexto.get("codigo_salida_modelo")
    if codigo not in (1, 2):
        return None

    lineas = ["🛡️ <b>ALERTA DE SEGURIDAD: MERGE BLOQUEADO</b>", ""]
    lineas.append(f"📦 <b>Repositorio:</b> {_t(contexto.get('repositorio'))}")
    lineas.append(f"👤 <b>Desarrollador:</b> {_t(contexto.get('autor'))}")
    lineas.append(f"🔀 <b>Pull Request:</b> #{_t(contexto.get('pull_request'))}")
    lineas.append(f"🔖 <b>Commit:</b> <code>{_t(str(contexto.get('commit', ''))[:7])}</code>")
    lineas.append(
        f"🌿 <b>Integración:</b> {_t(contexto.get('rama_origen'))} → {_t(contexto.get('rama_destino'))}"
    )

    if codigo == 2:
        lineas += ["", "⚙️ <b>El modelo no pudo completar el análisis.</b>",
                   "El merge se bloquea de forma preventiva hasta que el análisis se ejecute correctamente."]
    else:
        resultado = reporte.get("resultado", {})
        bloqueantes = set(resultado.get("ids_bloqueantes", []))
        hallazgos = [h for h in reporte.get("hallazgos", []) if h.get("id") in bloqueantes]
        servicios = resultado.get("microservicios_afectados") or sorted({h.get("servicio") for h in hallazgos})
        lineas.append(f"🧩 <b>Microservicios:</b> {_t(', '.join(map(str, servicios)), 200)}")
        lineas += ["", "🔍 <b>Resultados del análisis</b>"]
        for i, h in enumerate(hallazgos[:MAX_HALLAZGOS], start=1):
            categorias = ", ".join(h.get("owasp_top_10_2025", []) + h.get("owasp_api_2023", []))
            lineas.append(
                f"⚠️ <b>{i}. {_t(h.get('severidad_estimada'))}</b> — {_t(categorias)}\n"
                f"    <code>{_t(h.get('archivo'), 90)}:{_t(h.get('linea'))}</code> "
                f"(confianza {_t(h.get('confianza_modelo'))})"
            )
        if len(hallazgos) > MAX_HALLAZGOS:
            lineas.append(f"… y {len(hallazgos) - MAX_HALLAZGOS} más en el reporte.")
        por_severidad = Counter(str(h.get("severidad_estimada")) for h in hallazgos)
        resumen = ", ".join(f"{sev}: {n}" for sev, n in por_severidad.most_common())
        lineas.append(f"🛡️ <b>Total de vulnerabilidades detectadas:</b> {len(hallazgos)} ({_t(resumen)})")

    lineas += ["", "🔒 <b>Estado: Integración rechazada</b>"]
    url = str(contexto.get("url_ejecucion", ""))
    if url.startswith("https://github.com/"):
        lineas.append(f'🔗 <a href="{html.escape(url, quote=True)}">Consultar reporte en GitHub Actions</a>')
    return "\n".join(lineas)


def enviar(token: str, chat_id: str, mensaje: str) -> None:
    datos = urllib.parse.urlencode(
        {"chat_id": chat_id, "text": mensaje, "parse_mode": "HTML", "disable_web_page_preview": "true"}
    ).encode("utf-8")
    peticion = urllib.request.Request(API_URL.format(token=token), data=datos, method="POST")
    with urllib.request.urlopen(peticion, timeout=15) as respuesta:  # noqa: S310 - URL https fija
        cuerpo = json.loads(respuesta.read().decode("utf-8"))
    if not cuerpo.get("ok"):
        raise RuntimeError(f"Telegram respondió ok=false: {cuerpo.get('description', 'sin descripción')}")


def main() -> int:
    carpeta = Path(sys.argv[1])
    contexto = _cargar(carpeta, "contexto.json")
    reporte = _cargar(carpeta, "analisis.json")

    mensaje = construir_mensaje(contexto, reporte)
    if mensaje is None:
        print("El análisis no detectó vulnerabilidades ni errores: no se envía notificación.")
        return 0

    token = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "")
    if SIMULAR_FALLO in contexto.get("etiquetas", []):
        print("::warning title=Escenario E12::Se simula un fallo de Telegram (chat inexistente).")
        chat_id = "0"
    if not token or not chat_id:
        print("::warning title=Telegram no configurado::Faltan los secrets TELEGRAM_BOT_TOKEN/TELEGRAM_CHAT_ID.")
        return 0

    try:
        enviar(token, chat_id, mensaje)
    except urllib.error.HTTPError as exc:
        # El cuerpo de error de Telegram no contiene el token; la URL sí, por eso no se imprime
        detalle = exc.read().decode("utf-8", errors="replace")[:200]
        print(f"::warning title=Fallo en la notificación::Telegram HTTP {exc.code}: {detalle}. "
              "El bloqueo del merge no se modifica.")
        return 0
    except (urllib.error.URLError, TimeoutError, RuntimeError, ValueError) as exc:
        print(f"::warning title=Fallo en la notificación::{type(exc).__name__}: {str(exc)[:200]}. "
              "El bloqueo del merge no se modifica.")
        return 0

    print("Notificación enviada a Telegram.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
