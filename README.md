# SecureShop DevSecOps — Proyecto Integrador Parcial II

Pipeline DevSecOps con **GitHub Actions** que detecta y clasifica vulnerabilidades (OWASP Top 10 2025 y
OWASP API Security Top 10 2023) con un **modelo de minería de datos** (VulnMiner, metodología SEMMA),
controla el flujo de ramas `feature/* → dev → test → main`, bloquea las integraciones inseguras y
notifica por **Telegram**.

Universidad de las Fuerzas Armadas ESPE — Desarrollo de Software Seguro — Prof. Geovanny Cudco.

---

## 1. Arquitectura

```mermaid
flowchart LR
    Dev[Desarrolladores<br/>ramas feature/*] -- commit / push --> GH[(Repositorio GitHub<br/>feature · dev · test · main)]
    GH -- Pull Request --> GA[GitHub Actions<br/>devsecops-pr.yml]
    GA -- ejecuta CLI --> VM[VulnMiner<br/>modelo SEMMA]
    VM -- reporte JSON + exit 0/1/2 --> POL{Políticas de seguridad<br/>--fail-on · reglas de ramas}
    POL -- check obligatorio --> GH
    POL -- workflow_run --> TG[notificar-telegram.yml]
    TG -- HTTPS Bot API --> T[Grupo de Telegram]
    subgraph MS[Proyecto de microservicios]
      O[order<br/>Java Spring]
      P[product-service<br/>Python FastAPI]
      U[ms-users-nestjs<br/>TypeScript NestJS]
      GW[api-gateway<br/>Traefik]
    end
    GA -- compila y prueba --> MS
```

| Componente | Ubicación | Rol |
|---|---|---|
| Microservicios | `order/`, `product-service/`, `ms-users-nestjs/`, `api-gateway/`, `compose.yaml` | Proyecto analizado (SecureShop) |
| Modelo de minería de datos | `mining-model/` | VulnMiner v2 (Java, Python, TypeScript, configuración) |
| Pipeline de PR | `.github/workflows/devsecops-pr.yml` | Validación de ramas, modelo, pruebas, validación final y check obligatorio |
| Controles por servicio | `.github/workflows/controles-servicios.yml` | Compilación, unitarias, integración, funcionales, API y autenticación |
| Notificación | `.github/workflows/notificar-telegram.yml` + `.github/scripts/notificar_telegram.py` | Un mensaje por resultado de cada PR: aprobado, vulnerabilidades, ramas no permitidas, error del modelo o pruebas fallidas; aislado del código del PR |
| Post-merge | `.github/workflows/integracion-post-merge.yml` | Etapas 4-6: controles sobre el código integrado y versión estable |
| Protección de ramas | `.github/rulesets/rama-{dev,test,main}.json`, `.github/CODEOWNERS` | Un ruleset por rama y responsables del pipeline/modelo |

---

## 2. Flujo de ramas

```mermaid
flowchart LR
    F[feature/*] -- PR --> D[dev] -- PR --> T[test] -- PR --> M[main]
    F -. bloqueado .-> T
    F -. bloqueado .-> M
    D -. bloqueado .-> M
```

| Integración | Resultado |
|---|---|
| `feature/<nombre>` → `dev` | Permitida |
| `dev` → `test` | Permitida |
| `test` → `main` | Permitida |
| Cualquier otra (feature→test, feature→main, dev→main, desde forks...) | Bloqueada por el job **Validación de ramas** |
| `git push` directo a dev/test/main | Rechazado por el ruleset |

Cada integrante crea su rama desde `dev`: `git checkout dev && git pull && git checkout -b feature/<nombre>`.

---

## 3. Controles por etapa (Tabla 2)

| Control | dev | test | main | Job |
|---|---|---|---|---|
| Validación de ramas | ✓ | ✓ | ✓ | `Validación de ramas` |
| Compilación del código fuente | ✓ | ✓ | ✓ | `Pruebas / order · users · product` |
| Modelo de minería de datos | ✓ | ✓ | ✓ | `Modelo de minería de datos (VulnMiner)` |
| Pruebas unitarias | ✓ | ✓ | ✓ | `mvn verify`, `vitest`, `pytest -m unit` |
| Pruebas de integración | ✓ | ✓ | ✓ | Testcontainers MySQL, `pytest -m integration` |
| Pruebas funcionales | – | ✓ | ✓ | `Pruebas funcionales, de API y de autenticación` (Compose + `scripts/evidencias/pruebas-api.mjs`) |
| Pruebas de API | – | ✓ | ✓ | ídem + `pytest -m api` |
| Pruebas de autenticación y autorización | – | ✓ | ✓ | ídem (sin token, firma alterada, roles, IDOR) + `pytest -m auth` |
| Validación final de seguridad | – | – | ✓ | `Validación final de seguridad (main)`: procedencia, resultados en test, SHA-256 de artefactos, reporte aprobado |
| Generación de reportes | ✓ | ✓ | ✓ | Artefacto `reporte-seguridad` (JSON + HTML) y resumen de la ejecución |
| Notificación de vulnerabilidades | ✓ | ✓ | ✓ | `Notificación Telegram` |

Cada rama tiene su ruleset y exige **un único check propio de su etapa**: `Resultado del control DevSecOps (dev)`,
`(test)` o `(main)`. Solo es exitoso si todos los controles obligatorios de la etapa terminaron en `success` (un
control omitido o que no pudo ejecutarse bloquea el merge de forma preventiva). El nombre por etapa evita que el
resultado de una promoción habilite otra sobre el mismo commit (ver [`docs/INCIDENTE-CHECK-COMPARTIDO.md`](docs/INCIDENTE-CHECK-COMPARTIDO.md)).

---

## 4. Modelo de minería de datos (VulnMiner)

- Reutiliza el modelo SEMMA del Laboratorio 1 (`mining-model/`, notebooks `01_sample` … `05_assess`),
  reentrenado en v2 para TypeScript: [`mining-model/docs/REENTRENAMIENTO_V2_TYPESCRIPT.md`](mining-model/docs/REENTRENAMIENTO_V2_TYPESCRIPT.md).
- En cada PR: `git diff -U0 origin/<destino>...HEAD` → `vulnminer scan --diff` analiza los archivos
  modificados (contexto completo) y **reporta solo las unidades de código que el PR cambió**.
- La herramienta se instala **desde la rama destino protegida**: un PR no puede alterar el modelo, la CLI ni
  los scripts que deciden si él mismo se bloquea. Los artefactos se verifican con `SHA256SUMS`.

| Código de salida | Estado | Acción |
|---|---|---|
| `0` | Exitoso | Sin vulnerabilidades con severidad ≥ política → continúan las pruebas |
| `1` | Vulnerabilidades | Merge bloqueado + notificación Telegram |
| `2` | Error de ejecución | Merge bloqueado preventivamente + notificación Telegram |

Reporte JSON por hallazgo: commit, microservicio, archivo, línea, categorías OWASP/API, CWE, severidad,
descripción, confianza del modelo, mitigación y resultado general (`resultado.estado`).

**Política de seguridad:** severidad mínima bloqueante = variable de repositorio `VULNMINER_FAIL_ON`
(por defecto `Alta`: bloquean Alta y Crítica; Media se reporta sin bloquear).

> La ausencia de hallazgos no garantiza la seguridad: por eso cada etapa complementa el modelo con pruebas.

---

## 5. Instalación y configuración

### 5.1 Requisitos locales
Git, Python 3.12, JDK 21 + Maven, Node.js 24, Docker.

```bash
# Modelo
cd mining-model && python -m venv .venv && .venv/Scripts/activate   # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt && pip install -e .
pytest -q
vulnminer scan .. --exclude mining-model,docs,.github,scripts --fail-on Alta --output ../reportes

# Microservicios
cd order && mvn verify
cd ms-users-nestjs && npm ci && npm run build && npx vitest run
cd product-service && pip install -r requirements-dev.txt && pytest -q
cp .env.example .env   # completar valores
docker compose up --build
```

### 5.2 Bot de Telegram
1. En Telegram, `@BotFather` → `/newbot` → copiar el token.
2. Agregar el bot al grupo del equipo y enviar un mensaje en el grupo.
3. Obtener el `chat_id`: `https://api.telegram.org/bot<TOKEN>/getUpdates` → `chat.id` (negativo para grupos).
4. GitHub → *Settings → Secrets and variables → Actions*:
   - `TELEGRAM_BOT_TOKEN`
   - `TELEGRAM_CHAT_ID`

Los secrets solo los lee `notificar-telegram.yml` (evento `workflow_run`, código de la rama principal);
los PR nunca tienen acceso a ellos. El bot solo necesita enviar mensajes al grupo.

### 5.3 Protección de ramas (ruleset)
```bash
for rama in dev test main; do
  gh api -X POST repos/<owner>/<repo>/rulesets --input .github/rulesets/rama-$rama.json
done
```
Cada ruleset bloquea borrado y force-push, exige Pull Request, revisión de CODEOWNERS para `.github/` y
`mining-model/`, y el check `Resultado del control DevSecOps (<rama>)` con la rama actualizada. Sin bypass.

### 5.4 Etiquetas de simulación (escenarios E08 y E12)
```bash
gh label create simular-fallo-modelo   --color B60205 --description "E08: simula un fallo del modelo"
gh label create simular-fallo-telegram --color FBCA04 --description "E12: simula un fallo de Telegram"
```

---

## 6. Escenarios de validación

| ID | Cómo reproducirlo | Resultado esperado |
|---|---|---|
| E01 | PR `feature/x → dev` con un cambio limpio | Controles exitosos, merge habilitado |
| E02 | PR `feature/x → dev` que introduce, p. ej., SQL concatenado o un secreto embebido | Merge bloqueado + Telegram |
| E03 | PR `feature/x → test` | Bloqueado (Validación de ramas) |
| E04 | PR `feature/x → main` | Bloqueado |
| E05 | PR `dev → main` | Bloqueado |
| E06 | PR `dev → test` con controles exitosos | Promoción habilitada |
| E07 | PR `test → main` con controles exitosos | Integración final + tag/release `vX.Y.0` |
| E08 | Etiqueta `simular-fallo-modelo` en un PR | Exit 2 → bloqueo preventivo + Telegram |
| E09 | Commit que rompe una prueba | Integración bloqueada |
| E10 | Corregir la vulnerabilidad de E02 y hacer push al mismo PR | El pipeline se ejecuta de nuevo y aprueba |
| E11 | `git push origin dev` directo | Rechazado por el ruleset |
| E12 | Etiqueta `simular-fallo-telegram` en un PR con hallazgos | Error registrado (warning), el merge sigue bloqueado |

Evidencias: [`docs/evidencias/`](docs/evidencias/).

---

## 7. Seguridad del propio pipeline

- `permissions: contents: read` por defecto; escritura solo para crear el release en main.
- Nombres de rama y datos del PR solo como variables de entorno (sin interpolación en scripts).
- Rechazo de PR desde forks; checkout con `persist-credentials: false`.
- Modelo, CLI y script del check obligatorio tomados de la rama protegida; integridad SHA-256 de artefactos.
- Credenciales de las pruebas de sistema generadas aleatoriamente en cada ejecución y enmascaradas.
- Telegram: token en GitHub Secrets, HTTPS, mensajes sin código fuente, errores sin alterar el bloqueo.

Principios aplicados: *Secure by Design*, *Shift Left Security* y DevSecOps.
