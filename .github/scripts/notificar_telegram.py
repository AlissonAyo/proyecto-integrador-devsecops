"""Envía a Telegram (Bot API, HTTPS) la actividad del pipeline DevSecOps.

Tipos de mensaje según el workflow que terminó (variable FLUJO):
- "DevSecOps PR": aprobado, o bloqueado por ramas inválidas, vulnerabilidades, error del modelo,
  pruebas fallidas o validación final.
- "Integración post-merge": resultado en dev/test/main y versión estable publicada.
- "Eventos del repositorio": pushes a ramas feature, Pull Requests abiertos/cerrados/mergeados, etiquetas.

Seguridad (sección 4.5.2 del PDF):
- El token y el chat se leen solo de variables de entorno (GitHub Secrets) y nunca se imprimen.
- Los artefactos y datos del evento provienen de ramas/PR: se tratan como no confiables (se escapan para
  HTML y se truncan). No se envía código fuente: solo archivo, línea, categoría y primeras líneas de commits.
- Cualquier error de comunicación se registra como advertencia y termina con código 0: el bloqueo del
  merge lo decide otro workflow y no depende del envío (escenario E12).

Uso: python notificar_telegram.py <carpeta-con-artefactos-descargados>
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
MAX_MENSAJE = 3900
SIMULAR_FALLO = "simular-fallo-telegram"
FLUJO_VALIDO = "feature/* → dev, dev → test, test → main"


def _t(value: object, limit: int = 120) -> str:
    """Texto seguro para parse_mode=HTML."""
    return html.escape(str(value), quote=False)[:limit]


def _buscar_json(carpeta: Path, nombre: str) -> dict:
    """Busca un JSON en la carpeta de artefactos (download-artifact crea una subcarpeta por artefacto)."""
    for ruta in sorted(carpeta.rglob(nombre)):
        try:
            return json.loads(ruta.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
    return {}


def _jobs(carpeta: Path) -> list[dict]:
    ruta = carpeta / "jobs.jsonl"
    if not ruta.exists():
        return []
    jobs = []
    for linea in ruta.read_text(encoding="utf-8").splitlines():
        try:
            jobs.append(json.loads(linea))
        except ValueError:
            continue
    return jobs


def _enlace(url: object, texto: str = "Ver ejecución en GitHub Actions") -> str:
    url = str(url or "")
    if url.startswith("https://github.com/"):
        return f'🔗 <a href="{html.escape(url, quote=True)}">{texto}</a>'
    return ""


def _cabecera_pr(ctx: dict) -> list[str]:
    return [
        f"📦 <b>Repositorio:</b> {_t(ctx.get('repositorio'))}",
        f"👤 <b>Desarrollador:</b> {_t(ctx.get('autor'))}",
        f"🔀 <b>Pull Request:</b> #{_t(ctx.get('pull_request'))}",
        f"🔖 <b>Commit:</b> <code>{_t(str(ctx.get('commit', ''))[:7])}</code>",
        f"🌿 <b>Integración:</b> {_t(ctx.get('rama_origen'))} → {_t(ctx.get('rama_destino'))}",
    ]


# ----------------------------------------------------------------- DevSecOps PR

def construir_mensaje(contexto: dict, reporte: dict) -> str | None:
    """Mensaje del análisis de VulnMiner: vulnerabilidades (código 1) o error del modelo (código 2)."""
    codigo = contexto.get("codigo_salida_modelo")
    if codigo not in (1, 2):
        return None

    lineas = ["🛡️ <b>ALERTA DE SEGURIDAD: MERGE BLOQUEADO</b>", "", *_cabecera_pr(contexto)]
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

    lineas += ["", "🔒 <b>Estado: Integración rechazada</b>", _enlace(contexto.get("url_ejecucion"),
                                                                     "Consultar reporte en GitHub Actions")]
    return "\n".join(l for l in lineas if l is not None)


def _contexto_pr(contexto: dict, env: dict[str, str]) -> dict:
    """Completa el contexto con los datos de workflow_run (p. ej. si el análisis no llegó a ejecutarse)."""
    base = {
        "repositorio": env.get("REPO", ""),
        "autor": env.get("ACTOR", ""),
        "pull_request": env.get("PR_NUMERO", "") or "?",
        "commit": env.get("COMMIT", ""),
        "rama_origen": env.get("RAMA", ""),
        "rama_destino": env.get("PR_DESTINO", ""),
        "url_ejecucion": env.get("URL_EJECUCION", ""),
    }
    return {**base, **{k: v for k, v in contexto.items() if v not in (None, "", [])}}


def mensaje_pr(carpeta: Path, env: dict[str, str]) -> str:
    ctx = _contexto_pr(_buscar_json(carpeta, "contexto.json"), env)
    ctx["url_ejecucion"] = env.get("URL_EJECUCION") or ctx.get("url_ejecucion")
    reporte = _buscar_json(carpeta, "analisis.json")
    fallidos = [j["nombre"] for j in _jobs(carpeta) if j.get("resultado") == "failure"]

    if env.get("CONCLUSION") == "success":
        resumen = reporte.get("resumen", {})
        lineas = ["✅ <b>CONTROLES APROBADOS: MERGE HABILITADO</b>", "", *_cabecera_pr(ctx)]
        if resumen:
            lineas.append(
                f"🔍 <b>Análisis:</b> {_t(resumen.get('archivos_analizados'))} archivo(s), "
                f"0 vulnerabilidades bloqueantes ({_t(resumen.get('hallazgos_potenciales'))} hallazgo(s) informativos)"
            )
        lineas += ["🧪 Compilación y pruebas de la etapa superadas", "", _enlace(ctx["url_ejecucion"])]
        return "\n".join(lineas)

    if any(n.startswith("Validación de ramas") for n in fallidos):
        return "\n".join([
            "⛔ <b>MERGE BLOQUEADO: FLUJO DE RAMAS INVÁLIDO</b>", "", *_cabecera_pr(ctx), "",
            f"🚫 La integración <b>{_t(ctx.get('rama_origen'))} → {_t(ctx.get('rama_destino'))}</b> no está permitida.",
            f"Únicas integraciones válidas: {FLUJO_VALIDO}.", "", _enlace(ctx["url_ejecucion"]),
        ])

    mensaje_modelo = construir_mensaje(ctx, reporte)
    if mensaje_modelo:
        return mensaje_modelo

    pruebas = [n.split("/", 1)[-1].strip() for n in fallidos if n.startswith("Pruebas")]
    if pruebas:
        return "\n".join([
            "⛔ <b>MERGE BLOQUEADO: PRUEBAS FALLIDAS</b>", "", *_cabecera_pr(ctx), "",
            "🧪 <b>Controles que fallaron:</b>", *[f"• {_t(p, 150)}" for p in pruebas], "",
            "🔒 <b>Estado: Integración rechazada</b>", _enlace(ctx["url_ejecucion"]),
        ])

    detalle = [f"• {_t(n, 150)}" for n in fallidos if not n.startswith("Resultado del control")]
    return "\n".join([
        "⛔ <b>MERGE BLOQUEADO</b>", "", *_cabecera_pr(ctx), "",
        "Controles obligatorios no superados:", *(detalle or ["• (ver ejecución)"]), "",
        _enlace(ctx["url_ejecucion"]),
    ])


# ----------------------------------------------------------------- Post-merge

def mensaje_post_merge(carpeta: Path, env: dict[str, str]) -> str:
    rama = env.get("RAMA", "")
    ok = env.get("CONCLUSION") == "success"
    lineas = [
        f"{'📦' if ok else '⚠️'} <b>INTEGRACIÓN EN {_t(rama.upper())}: {'EXITOSA' if ok else 'FALLIDA'}</b>", "",
        f"📦 <b>Repositorio:</b> {_t(env.get('REPO'))}",
        f"🔖 <b>Commit:</b> <code>{_t(env.get('COMMIT', '')[:7])}</code>",
        f"👤 <b>Por:</b> {_t(env.get('ACTOR'))}",
    ]
    if ok:
        lineas.append("✔️ Análisis de seguridad y pruebas sobre el código integrado superados")
        release = carpeta / "release.txt"
        if rama == "main" and release.exists() and release.read_text(encoding="utf-8").strip():
            lineas.append(f"🚀 <b>Versión estable publicada:</b> {_t(release.read_text(encoding='utf-8').strip(), 30)}")
    else:
        fallidos = [j["nombre"] for j in _jobs(carpeta) if j.get("resultado") == "failure"]
        lineas += ["Controles que fallaron:", *[f"• {_t(n, 150)}" for n in fallidos]]
    lineas += ["", _enlace(env.get("URL_EJECUCION"))]
    return "\n".join(lineas)


# ----------------------------------------------------------------- Eventos

def mensaje_evento(carpeta: Path) -> str | None:
    ev = _buscar_json(carpeta, "evento.json")
    if not ev:
        return None

    if ev.get("tipo") == "push":
        nueva = " (rama nueva)" if ev.get("rama_creada") else ""
        lineas = [f"📤 <b>{_t(ev.get('actor'))}</b> subió {_t(ev.get('total_commits'))} commit(s) a "
                  f"<code>{_t(ev.get('rama'))}</code>{nueva}"]
        for c in ev.get("commits", []):
            lineas.append(f"• <code>{_t(c.get('sha'), 7)}</code> {_t(c.get('mensaje'), 100)}")
        lineas.append(_enlace(ev.get("url"), "Ver cambios"))
        return "\n".join(lineas)

    accion = ev.get("accion")
    pr = f"PR #{_t(ev.get('numero'))}"
    flujo = f"<code>{_t(ev.get('origen'))}</code> → <code>{_t(ev.get('destino'))}</code>"
    if accion in ("opened", "reopened", "ready_for_review"):
        titulo = "abierto" if accion != "reopened" else "reabierto"
        cuerpo = [f"🔀 <b>{pr} {titulo}</b>: {flujo}", f"📝 {_t(ev.get('titulo'), 150)}",
                  f"👤 {_t(ev.get('autor'))}", "⏳ Ejecutando controles DevSecOps…"]
    elif accion == "closed" and ev.get("mergeado"):
        cuerpo = [f"🟢 <b>{pr} mergeado</b> en <code>{_t(ev.get('destino'))}</code>", f"📝 {_t(ev.get('titulo'), 150)}",
                  f"👤 Merge por {_t(ev.get('actor'))}"]
    elif accion == "closed":
        cuerpo = [f"⚪ <b>{pr} cerrado sin merge</b>: {flujo}", f"📝 {_t(ev.get('titulo'), 150)}"]
    elif accion in ("labeled", "unlabeled"):
        verbo = "agregada a" if accion == "labeled" else "quitada de"
        cuerpo = [f"🏷️ Etiqueta <code>{_t(ev.get('etiqueta'), 50)}</code> {verbo} <b>{pr}</b> por {_t(ev.get('actor'))}"]
    else:
        return None
    return "\n".join([*cuerpo, _enlace(ev.get("url"), "Ver Pull Request")])


# ----------------------------------------------------------------- Envío

def enviar(token: str, chat_id: str, mensaje: str) -> None:
    datos = urllib.parse.urlencode(
        {"chat_id": chat_id, "text": mensaje[:MAX_MENSAJE], "parse_mode": "HTML", "disable_web_page_preview": "true"}
    ).encode("utf-8")
    peticion = urllib.request.Request(API_URL.format(token=token), data=datos, method="POST")
    with urllib.request.urlopen(peticion, timeout=15) as respuesta:  # noqa: S310 - URL https fija
        cuerpo = json.loads(respuesta.read().decode("utf-8"))
    if not cuerpo.get("ok"):
        raise RuntimeError(f"Telegram respondió ok=false: {cuerpo.get('description', 'sin descripción')}")


def main() -> int:
    carpeta = Path(sys.argv[1])
    env = dict(os.environ)
    flujo = env.get("FLUJO", "")

    if flujo == "DevSecOps PR":
        mensaje = mensaje_pr(carpeta, env)
    elif flujo == "Integración post-merge":
        mensaje = mensaje_post_merge(carpeta, env)
    elif flujo == "Eventos del repositorio":
        mensaje = mensaje_evento(carpeta)
    else:
        mensaje = None
    if not mensaje:
        print("Sin evento notificable.")
        return 0

    token = env.get("TELEGRAM_BOT_TOKEN", "")
    chat_id = env.get("TELEGRAM_CHAT_ID", "")
    if SIMULAR_FALLO in _buscar_json(carpeta, "contexto.json").get("etiquetas", []):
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
