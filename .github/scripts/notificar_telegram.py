"""Envía a Telegram (Bot API, HTTPS) la actividad del pipeline DevSecOps.

Tipos de mensaje según el workflow que terminó (variable FLUJO):
- "DevSecOps PR": aprobado, o bloqueado por ramas inválidas, vulnerabilidades, error del modelo,
  pruebas fallidas o validación final.
- "Integración post-merge": resultado en dev/test/main y versión estable publicada.
- "Eventos del repositorio": pushes a ramas feature, Pull Requests abiertos/cerrados/mergeados, etiquetas.

Formato: título con un único indicador de estado, datos en líneas "Etiqueta: valor" y una línea en
blanco entre secciones para que el mensaje se lea con facilidad en el móvil.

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
MAX_HALLAZGOS = 6
MAX_MENSAJE = 3900
SIMULAR_FALLO = "simular-fallo-telegram"
FLUJO_VALIDO = "feature/* → dev, dev → test, test → main"
BLOQUEADO = "⛔"
APROBADO = "✅"


def _t(value: object, limit: int = 120) -> str:
    """Texto seguro para parse_mode=HTML."""
    return html.escape(str(value), quote=False)[:limit]


def _dato(etiqueta: str, valor: object, limit: int = 120) -> str:
    return f"<b>{etiqueta}:</b> {_t(valor, limit)}"


def _bloques(*bloques: list[str]) -> str:
    """Une bloques de líneas con una línea en blanco entre ellos (omite bloques vacíos)."""
    return "\n\n".join("\n".join(b) for b in bloques if b)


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


def _enlace(url: object, texto: str = "Ver la ejecución en GitHub Actions") -> list[str]:
    url = str(url or "")
    if url.startswith("https://github.com/"):
        return [f'<a href="{html.escape(url, quote=True)}">{texto}</a>']
    return []


def _datos_pr(ctx: dict) -> list[str]:
    return [
        _dato("Repositorio", ctx.get("repositorio")),
        _dato("Desarrollador", ctx.get("autor")),
        _dato("Pull Request", f"#{ctx.get('pull_request')}"),
        _dato("Commit", str(ctx.get("commit", ""))[:7]),
        _dato("Integración", f"{ctx.get('rama_origen')} → {ctx.get('rama_destino')}"),
    ]


def _severidad(hallazgo: dict) -> str:
    valor = str(hallazgo.get("severidad_estimada", ""))
    return {"Critica": "Crítica"}.get(valor, valor)


def _nombre_categoria(hallazgo: dict) -> str:
    """'Inyección (A05:2025)' + otras categorías asignadas al mismo fragmento."""
    principal = str(hallazgo.get("descripcion", "")).removeprefix("Posible ").strip()
    codigos = hallazgo.get("owasp_top_10_2025", []) + hallazgo.get("owasp_api_2023", [])
    otras = [c for c in codigos if c not in principal]
    return principal + (f", también {', '.join(otras)}" if otras else "")


# ----------------------------------------------------------------- DevSecOps PR

def construir_mensaje(contexto: dict, reporte: dict) -> str | None:
    """Mensaje del análisis de VulnMiner: vulnerabilidades (código 1) o error del modelo (código 2)."""
    codigo = contexto.get("codigo_salida_modelo")
    if codigo not in (1, 2):
        return None

    if codigo == 2:
        return _bloques(
            [f"{BLOQUEADO} <b>Error del análisis de seguridad: merge bloqueado</b>"],
            _datos_pr(contexto),
            ["El modelo de minería de datos no pudo completar el análisis.",
             "El merge queda bloqueado de forma preventiva hasta que el análisis se ejecute correctamente."],
            [_dato("Estado", "integración rechazada")],
            _enlace(contexto.get("url_ejecucion")),
        )

    resultado = reporte.get("resultado", {})
    bloqueantes = set(resultado.get("ids_bloqueantes", []))
    hallazgos = [h for h in reporte.get("hallazgos", []) if h.get("id") in bloqueantes]
    servicios = resultado.get("microservicios_afectados") or sorted({str(h.get("servicio")) for h in hallazgos})
    por_severidad = Counter(_severidad(h) for h in hallazgos)
    resumen = ", ".join(f"{n} {sev.lower()}" for sev, n in por_severidad.most_common())

    detalle = []
    for i, h in enumerate(hallazgos[:MAX_HALLAZGOS], start=1):
        confianza = round(float(h.get("confianza_modelo") or 0) * 100)
        detalle.append(
            f"{i}. <b>{_t(_nombre_categoria(h), 160)}</b>\n"
            f"Severidad: {_t(_severidad(h))} · Confianza del modelo: {confianza} %\n"
            f"Archivo: {_t(h.get('archivo'), 110)}, línea {_t(h.get('linea'))}"
        )
    if len(hallazgos) > MAX_HALLAZGOS:
        detalle.append(f"Y {len(hallazgos) - MAX_HALLAZGOS} más en el reporte.")

    return _bloques(
        [f"{BLOQUEADO} <b>Alerta de seguridad: merge bloqueado</b>"],
        [*_datos_pr(contexto), _dato("Microservicios afectados", ", ".join(map(str, servicios)), 200)],
        [f"<b>Vulnerabilidades detectadas: {len(hallazgos)}</b> ({_t(resumen)})"],
        ["\n\n".join(detalle)] if detalle else [],
        [_dato("Estado", "integración rechazada")],
        _enlace(contexto.get("url_ejecucion"), "Ver el reporte en GitHub Actions"),
    )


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
        analisis = (
            [f"Análisis de seguridad: {resumen.get('archivos_analizados')} archivo(s) revisados, "
             "sin vulnerabilidades bloqueantes."] if resumen else []
        )
        return _bloques(
            [f"{APROBADO} <b>Controles aprobados: merge habilitado</b>"],
            _datos_pr(ctx),
            [*analisis, "Compilación y pruebas de la etapa superadas."],
            _enlace(ctx["url_ejecucion"]),
        )

    if any(n.endswith("de ramas") for n in fallidos):
        return _bloques(
            [f"{BLOQUEADO} <b>Merge bloqueado: flujo de ramas no permitido</b>"],
            _datos_pr(ctx),
            [f"La integración {_t(ctx.get('rama_origen'))} → {_t(ctx.get('rama_destino'))} no está permitida.",
             f"Integraciones válidas: {FLUJO_VALIDO}."],
            _enlace(ctx["url_ejecucion"]),
        )

    mensaje_modelo = construir_mensaje(ctx, reporte)
    if mensaje_modelo:
        return mensaje_modelo

    pruebas = [n.split("/", 1)[-1].strip() for n in fallidos if n.startswith("Pruebas")]
    if pruebas:
        return _bloques(
            [f"{BLOQUEADO} <b>Merge bloqueado: pruebas fallidas</b>"],
            _datos_pr(ctx),
            ["<b>Controles que fallaron:</b>", *[f"- {_t(p, 150)}" for p in pruebas]],
            [_dato("Estado", "integración rechazada")],
            _enlace(ctx["url_ejecucion"]),
        )

    detalle = [f"- {_t(n, 150)}" for n in fallidos if not n.startswith("Resultado del control")]
    return _bloques(
        [f"{BLOQUEADO} <b>Merge bloqueado</b>"],
        _datos_pr(ctx),
        ["<b>Controles obligatorios no superados:</b>", *(detalle or ["- ver la ejecución"])],
        _enlace(ctx["url_ejecucion"]),
    )


# ----------------------------------------------------------------- Post-merge

def mensaje_post_merge(carpeta: Path, env: dict[str, str]) -> str:
    rama = env.get("RAMA", "")
    ok = env.get("CONCLUSION") == "success"
    titulo = (f"{APROBADO} <b>Integración en {_t(rama)} completada</b>" if ok
              else f"{BLOQUEADO} <b>Integración en {_t(rama)} con fallos</b>")
    datos = [
        _dato("Repositorio", env.get("REPO")),
        _dato("Commit", env.get("COMMIT", "")[:7]),
        _dato("Integrado por", env.get("ACTOR")),
    ]
    if ok:
        cuerpo = ["Análisis de seguridad y pruebas superados sobre el código integrado."]
        release = carpeta / "release.txt"
        version = release.read_text(encoding="utf-8").strip() if release.exists() else ""
        if rama == "main" and version:
            cuerpo.append(_dato("Versión estable publicada", version, 30))
    else:
        fallidos = [j["nombre"] for j in _jobs(carpeta) if j.get("resultado") == "failure"]
        cuerpo = ["<b>Controles que fallaron:</b>", *[f"- {_t(n, 150)}" for n in fallidos]]
    return _bloques([titulo], datos, cuerpo, _enlace(env.get("URL_EJECUCION")))


# ----------------------------------------------------------------- Eventos

def mensaje_evento(carpeta: Path) -> str | None:
    ev = _buscar_json(carpeta, "evento.json")
    if not ev:
        return None

    if ev.get("tipo") == "push":
        commits = [f"- {_t(c.get('sha'), 7)}: {_t(c.get('mensaje'), 100)}" for c in ev.get("commits", [])]
        rama = f"{ev.get('rama')}{' (rama nueva)' if ev.get('rama_creada') else ''}"
        return _bloques(
            [f"<b>Nuevos commits en {_t(rama)}</b>"],
            [_dato("Autor", ev.get("actor")), _dato("Commits", ev.get("total_commits"))],
            commits,
            _enlace(ev.get("url"), "Ver los cambios"),
        )

    accion = ev.get("accion")
    pr = f"Pull Request #{_t(ev.get('numero'))}"
    datos = [
        _dato("Título", ev.get("titulo"), 150),
        _dato("Integración", f"{ev.get('origen')} → {ev.get('destino')}"),
        _dato("Autor", ev.get("autor")),
    ]
    if accion in ("opened", "reopened", "ready_for_review"):
        titulo, extra = f"<b>{pr} {'reabierto' if accion == 'reopened' else 'abierto'}</b>", ["Ejecutando controles DevSecOps."]
    elif accion == "closed" and ev.get("mergeado"):
        titulo, extra = f"{APROBADO} <b>{pr} integrado en {_t(ev.get('destino'))}</b>", [_dato("Merge realizado por", ev.get("actor"))]
    elif accion == "closed":
        titulo, extra = f"<b>{pr} cerrado sin integrar</b>", []
    elif accion in ("labeled", "unlabeled"):
        verbo = "agregada" if accion == "labeled" else "quitada"
        titulo = f"<b>{pr}: etiqueta {verbo}</b>"
        datos = [_dato("Etiqueta", ev.get("etiqueta"), 50), _dato("Por", ev.get("actor")), _dato("Título", ev.get("titulo"), 150)]
        extra = []
    else:
        return None
    return _bloques([titulo], datos, extra, _enlace(ev.get("url"), "Ver el Pull Request"))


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
