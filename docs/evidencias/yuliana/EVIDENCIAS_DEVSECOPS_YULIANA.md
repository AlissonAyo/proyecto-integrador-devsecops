# Evidencias de Validación DevSecOps — Yuliana Valencia (`Yulianavv`)

- **Integrante:** Yuliana Valencia (GitHub: [`Yulianavv`](https://github.com/Yulianavv))
- **Repositorio:** [`AlissonAyo/proyecto-integrador-devsecops`](https://github.com/AlissonAyo/proyecto-integrador-devsecops)
- **Microservicio asignado:** `product-service` (Python / FastAPI / Pytest)
- **Flujo obligatorio validado:** `feature/* → dev → test → main`
- **Política de códigos de salida de VulnMiner:** `0` exitoso · `1` vulnerabilidades bloqueantes · `2` error de ejecución (bloqueo preventivo)
- **Checks obligatorios por etapa (rulesets `rama-dev.json`, `rama-test.json`, `rama-main.json`):**
  - `dev`: `Resultado del control DevSecOps (dev)`
  - `test`: `Resultado del control DevSecOps (test)`
  - `main`: `Resultado del control DevSecOps (main)`

---

## Parte 1 — Validación Vigente (Ronda 2: Checks por etapa + Notificaciones Telegram)

Ejecución secuencial (uno por uno) tras la actualización de los workflows y rulesets por etapa (`PR #9` y promociones posteriores hasta `v1.3.0`).

### Resumen Ejecutivo (Ronda 2)

| Escenario | Descripción | Ramas (`origen → destino`) | Pull Request | `DevSecOps PR` | `Notificación Telegram` | Check obligatorio fallido (`Required`) | Estado del merge |
|---|---|---|---|---|---|---|---|
| **E04** | Integración `feature/*` hacia `main` | `feature/e04-integracion-feature-main → main` | [PR #28](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/28) | [Run #43](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49461379393?pr=28) | [Run #65](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49461413497) ✅ (`Notificación enviada a Telegram.`) | `Resultado del control DevSecOps (main)` ❌ | **Bloqueado** (abierto, sin merge) |
| **E08** | Error de ejecución de VulnMiner (`exit 2`) | `feature/e08-error-vulnminer → dev` (etiqueta `simular-fallo-modelo`) | [PR #29](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/29) | [Run #45](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49463157949?pr=29) | [Run #67](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49463262283) ✅ (`Notificación enviada a Telegram.`) | `Resultado del control DevSecOps (dev)` ❌ | **Bloqueado** (abierto, sin merge) |
| **E09** | Fallo de pruebas automatizadas (`product-service`) | `feature/e09-fallo-pruebas-productos → dev` | [PR #30](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/30) | [Run #46](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49463816532?pr=30) | [Run #68](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49464044084) ✅ (`Notificación enviada a Telegram.`) | `Resultado del control DevSecOps (dev)` ❌ | **Bloqueado** (abierto, sin merge) |
| **E05** | Integración `dev` hacia `main` | `dev → main` | [PR #32](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/32) | [Run #48](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49936816705?pr=32) / [Run #49](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49936925284?pr=32) | [Run #71](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49936962162) ✅ (`Notificación enviada a Telegram.`) | `Resultado del control DevSecOps (main)` ❌ | **Bloqueado** (abierto, sin merge) |

---

### E04 (Ronda 2) — Integración `feature/*` hacia `main` (PR #28)

#### Procedimiento
1. Se actualizó la rama `feature/e04-integracion-feature-main` con `origin/dev` (`221cae9` → commit `e080ff3`, sin conflictos).
2. Con la cuenta `Yulianavv` se abrió el [PR #28](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/28) desde `feature/e04-integracion-feature-main` directamente hacia `main`.
3. Se esperó la finalización completa de `DevSecOps PR` y `Notificación Telegram`.

#### Resultado esperado
- `Validación de ramas` debe rechazar la integración `feature/e04-integracion-feature-main -> main`.
- El check obligatorio de la etapa `main` (`Resultado del control DevSecOps (main)`) debe fallar e impedir el merge.
- `Notificación Telegram` debe ejecutarse y enviar la alerta correspondiente.

#### Resultado obtenido
- **PR:** https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/28
- **Workflow `DevSecOps PR` (#43):** https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49461379393?pr=28
  - ❌ `Validación de ramas` — **Failed** (4s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49461379393/job/152259021167?pr=28))
  - ⏭️ `Modelo de minería de datos (VulnMiner)` — **Skipped**
  - ⏭️ `Pruebas` — **Skipped**
  - ⏭️ `Validación final de seguridad (main)` — **Skipped**
  - ❌ `Resultado del control DevSecOps (main)` (**Required**) — **Failed** (4s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49461379393/job/152259065966?pr=28))
- **Botón `Merge pull request`:** deshabilitado (merge bloqueado).
- **Workflow `Notificación Telegram` (#65):** https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49461413497 — ✅ **Success** ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49461413497/job/152259135367)): `Notificación enviada a Telegram.`

```text
# Job: Validación de ramas (PR #28)
Solicitud de integración: feature/e04-integracion-feature-main -> main (origen: AlissonAyo/proyecto-integrador-devsecops)
Error: 'feature/e04-integracion-feature-main -> main' no está permitido. Únicas integraciones válidas: feature/<nombre> -> dev, dev -> test, test -> main.
Error: Process completed with exit code 1.
```

#### Capturas (E04 — Ronda 2)
- **PR #28 — Check `Resultado del control DevSecOps (main)` (`Required`) fallido y merge bloqueado:**
  ![E04 Ronda 2 PR #28 merge bloqueado](./ronda2/E04/01_pr28_checks_merge_bloqueado.png)
- **Log de `Validación de ramas`:**
  ![E04 Ronda 2 Log Validación de ramas](./ronda2/E04/02_log_validacion_ramas.png)
- **Log de `Notificación Telegram` (#65):**
  ![E04 Ronda 2 Log Telegram](./ronda2/E04/03_log_telegram_enviado.png)

---

### E08 (Ronda 2) — Error de ejecución de VulnMiner (`exit 2`) (PR #29)

#### Procedimiento
1. Se actualizó la rama `feature/e08-error-vulnminer` con `origin/dev` (`221cae9` → commit `a4f2f73`, sin conflictos).
2. Con la cuenta `Yulianavv` se abrió el [PR #29](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/29) hacia `dev` aplicando la etiqueta **`simular-fallo-modelo`**.
3. Se esperó la finalización completa de `DevSecOps PR` y `Notificación Telegram`.

#### Resultado esperado
- `Validación de ramas` debe aprobar.
- `VulnMiner` debe fallar de forma controlada al cargar `/ruta/inexistente/model.joblib` retornando **código de salida `2`** y activando bloqueo preventivo.
- `Resultado del control DevSecOps (dev)` (`Required`) debe fallar e impedir el merge.
- `Notificación Telegram` debe enviar la alerta correspondiente.

#### Resultado obtenido
- **PR:** https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/29 (etiqueta `simular-fallo-modelo`)
- **Workflow `DevSecOps PR` (#45):** https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49463157949?pr=29
  - ✅ `Validación de ramas` — **Successful** (2s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49463157949/job/152265045429?pr=29))
  - ❌ `Modelo de minería de datos (VulnMiner)` — **Failed** (25s, **código de salida `2`**) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49463157949/job/152265080038?pr=29))
  - ⏭️ `Pruebas` — **Skipped**
  - ⏭️ `Validación final de seguridad (main)` — **Skipped**
  - ❌ `Resultado del control DevSecOps (dev)` (**Required**) — **Failed** (6s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49463157949/job/152265275212?pr=29))
- **Botón `Merge pull request`:** deshabilitado (merge bloqueado preventivamente).
- **Workflow `Notificación Telegram` (#67):** https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49463262283 — ✅ **Success** ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49463262283/job/152265352438)): `Notificación enviada a Telegram.`

```text
# Job: Modelo de minería de datos (VulnMiner) (PR #29)
Warning: Se simula un fallo del modelo (artefactos inexistentes).
Error al cargar artefactos del modelo: Artefacto requerido no encontrado para inferencia: /ruta/inexistente/model.joblib. Ejecuta primero el entrenamiento SEMMA o verifica la carpeta artifacts/.
Código de salida del modelo: 2

# Paso: Evaluar resultado del análisis
Error: El modelo no pudo completar el análisis (código 2). Merge bloqueado preventivamente.
Error: Process completed with exit code 1.
```

#### Capturas (E08 — Ronda 2)
- **PR #29 — Etiqueta `simular-fallo-modelo`, check `Resultado del control DevSecOps (dev)` (`Required`) fallido y merge bloqueado:**
  ![E08 Ronda 2 PR #29 merge bloqueado](./ronda2/E08/01_pr29_etiqueta_checks_merge_bloqueado.png)
- **Log de `VulnMiner` (`Código de salida del modelo: 2` y bloqueo preventivo):**
  ![E08 Ronda 2 Log VulnMiner exit 2](./ronda2/E08/02_log_vulnminer_exit_code_2.png)
- **Log de `Notificación Telegram` (#67):**
  ![E08 Ronda 2 Log Telegram](./ronda2/E08/03_log_telegram_enviado.png)

---

### E09 (Ronda 2) — Fallo de pruebas automatizadas en `product-service` (PR #30)

#### Procedimiento
1. Se actualizó la rama `feature/e09-fallo-pruebas-productos` con `origin/dev` (`221cae9` → commit `50cdb09`, sin conflictos), conservando la prueba unitaria fallida `test_product_create_e09_intentional_failure` en `product-service/tests/test_unit.py`.
2. Con la cuenta `Yulianavv` se abrió el [PR #30](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/30) hacia `dev`.
3. Se esperó la finalización completa de `DevSecOps PR` y `Notificación Telegram`.

#### Resultado esperado
- `Validación de ramas` y `VulnMiner` (código `0`) deben aprobar.
- `order (Java)` y `ms-users-nestjs (TypeScript)` deben aprobar.
- `product-service (Python)` debe fallar únicamente en `test_product_create_e09_intentional_failure`.
- `Resultado del control DevSecOps (dev)` (`Required`) debe fallar e impedir el merge.
- `Notificación Telegram` debe enviar la alerta correspondiente.

#### Resultado obtenido
- **PR:** https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/30
- **Workflow `DevSecOps PR` (#46):** https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49463816532?pr=30
  - ✅ `Validación de ramas` — **Successful** (4s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49463816532/job/152267191514?pr=30))
  - ✅ `Modelo de minería de datos (VulnMiner)` — **Successful** (35s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49463816532/job/152267239222?pr=30))
  - ✅ `Pruebas / order (Java)` — **Successful** (47s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49463816532/job/152267514383?pr=30))
  - ✅ `Pruebas / ms-users-nestjs (TypeScript)` — **Successful** (25s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49463816532/job/152267514438?pr=30))
  - ❌ `Pruebas / product-service (Python) — compilación y pruebas` — **Failed** (16s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49463816532/job/152267514505?pr=30))
  - ❌ `Resultado del control DevSecOps (dev)` (**Required**) — **Failed** (4s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49463816532/job/152267889926?pr=30))
- **Botón `Merge pull request`:** deshabilitado (merge bloqueado).
- **Workflow `Notificación Telegram` (#68):** https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49464044084 — ✅ **Success** ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49464044084/job/152267954655)): `Notificación enviada a Telegram.`

```text
# Job: Pruebas / product-service (Python) — compilación y pruebas (PR #30)
tests/test_unit.py:151: AssertionError
=========================== short test summary info ============================
FAILED tests/test_unit.py::test_product_create_e09_intentional_failure - AssertionError: assert Decimal('10.50') == Decimal('99.99')
 +  where Decimal('10.50') = ProductCreate(sku='SKU-96deb84c', nombre='Producto de prueba', descripcion='desc', marca='Marca', precio_venta=Decimal('10.50'), stock=10, stock_minimo=2, estado=True).precio_venta
 +  and   Decimal('99.99') = Decimal('99.99')
1 failed, 47 passed, 26 deselected, 1 warning in 0.51s
Error: Process completed with exit code 1.
```

#### Capturas (E09 — Ronda 2)
- **PR #30 — Check `Resultado del control DevSecOps (dev)` (`Required`) fallido y merge bloqueado:**
  ![E09 Ronda 2 PR #30 merge bloqueado](./ronda2/E09/01_pr30_checks_merge_bloqueado.png)
- **Log de `pytest` en `product-service`:**
  ![E09 Ronda 2 Log pytest](./ronda2/E09/02_log_pytest_fallo_intencional.png)
- **Log de `Notificación Telegram` (#68):**
  ![E09 Ronda 2 Log Telegram](./ronda2/E09/03_log_telegram_enviado.png)

---

### E05 (Ronda 2) — Integración `dev` hacia `main` (PR #32)

#### Procedimiento
1. Tras integrarse el [PR #31](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/31) en `dev` (commit `e8e0b31`), se ejecutó `git fetch origin --prune` y se comprobó mediante `git rev-list --left-right --count origin/dev...origin/main` que `origin/dev` contaba con **4 commits nuevos** por delante de `origin/main` sin modificar ramas compartidas.
2. Con la cuenta `Yulianavv` se abrió el [PR #32](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/32) directamente desde `dev` hacia `main`.
3. Se esperó la finalización completa de `DevSecOps PR` y `Notificación Telegram`.

#### Resultado esperado
- `Validación de ramas` debe rechazar la integración `dev -> main` por intentar omitir la etapa obligatoria `test`.
- El check obligatorio de `main` (`Resultado del control DevSecOps (main)`) debe fallar e impedir efectivamente el merge (aun cuando `Integración post-merge` haya aprobado en `dev`).
- `Notificación Telegram` debe ejecutarse y enviar la alerta correspondiente.

#### Resultado obtenido
- **PR:** https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/32
- **Workflow `DevSecOps PR` (#48 / #49):** https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49936816705?pr=32 (y re-ejecución al ajustar título: https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49936925284?pr=32)
  - ❌ `Validación de ramas` — **Failed** ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49936816705/job/153914344175?pr=32))
  - ⏭️ `Modelo de minería de datos (VulnMiner)` — **Skipped**
  - ⏭️ `Pruebas` — **Skipped**
  - ⏭️ `Validación final de seguridad (main)` — **Skipped**
  - ❌ `Resultado del control DevSecOps (main)` (**Required**) — **Failed** ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49936816705/job/153914404605?pr=32))
- **Botón `Merge pull request`:** deshabilitado (merge bloqueado).
- **Workflow `Notificación Telegram` (#71):** https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49936962162 — ✅ **Success** ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49936962162/job/153914856427)): `Notificación enviada a Telegram.` (con `PR_NUMERO: 32`, `RAMA: dev`, `PR_DESTINO: main`, `CONCLUSION: failure`).

```text
# Job: Validación de ramas (PR #32)
Solicitud de integración: dev -> main (origen: AlissonAyo/proyecto-integrador-devsecops)
Error: 'dev -> main' no está permitido. Únicas integraciones válidas: feature/<nombre> -> dev, dev -> test, test -> main.
Error: Process completed with exit code 1.
```

#### Capturas (E05 — Ronda 2)
- **PR #32 — Check `Resultado del control DevSecOps (main)` (`Required`) fallido y merge bloqueado:**
  ![E05 Ronda 2 PR #32 merge bloqueado](./ronda2/E05/01_pr32_checks_merge_bloqueado.png)
- **Log de `Validación de ramas`:**
  ![E05 Ronda 2 Log Validación de ramas](./ronda2/E05/02_log_validacion_ramas.png)
- **Log de `Notificación Telegram` (#71):**
  ![E05 Ronda 2 Log Telegram](./ronda2/E05/03_log_telegram_enviado.png)

---

## Parte 2 — Historial de Ejecución Anterior (Ronda 1 — PRs #4, #5, #6, #7)

> Se conserva íntegro el registro de la primera ronda ejecutada antes de la corrección de checks por etapa (`PR #9`), la cual permitió detectar el incidente documentado en `docs/INCIDENTE-CHECK-COMPARTIDO.md`.

### Resumen Ejecutivo (Ronda 1 — Historial)

| Escenario | Descripción | Ramas (`origen → destino`) | Pull Request | Ejecución GitHub Actions | Causa específica del bloqueo |
|---|---|---|---|---|---|
| **E05** | Integración `dev` hacia `main` | `dev → main` | [PR #4](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/4) | [Run #5](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49437928045?pr=4) | `Validación de ramas` rechazó `dev -> main` |
| **E09** | Fallo de pruebas automatizadas | `feature/e09-fallo-pruebas-productos → dev` | [PR #5](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/5) | [Run #8](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49438725754?pr=5) | Falló `product-service (Python)` (`AssertionError`) |
| **E08** | Error de ejecución de VulnMiner | `feature/e08-error-vulnminer → dev` (`simular-fallo-modelo`) | [PR #6](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/6) | [Run #10](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49438927634?pr=6) | `VulnMiner` retornó código de salida `2` (bloqueo preventivo) |
| **E04** | Integración `feature/*` hacia `main` | `feature/e04-integracion-feature-main → main` | [PR #7](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/7) | [Run #11](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49439012754?pr=7) | `Validación de ramas` rechazó `feature/e04-integracion-feature-main -> main` |

### Capturas históricas (Ronda 1)
- **E05 (PR #4):** [PR #4](./E05/01_pr4_checks_merge_bloqueado.png) · [Log Validación de ramas](./E05/02_log_validacion_ramas.png) · [Log Resultado](./E05/03_log_resultado_control.png) · [Resumen](./E05/04_resumen_workflow.png)
- **E09 (PR #5):** [PR #5](./E09/01_pr5_checks_merge_bloqueado.png) · [Log Pytest](./E09/02_log_pytest_fallo_intencional.png) · [Resumen](./E09/03_resumen_workflow.png)
- **E08 (PR #6):** [PR #6](./E08/01_pr6_etiqueta_checks_merge_bloqueado.png) · [Log VulnMiner](./E08/02_log_vulnminer_exit_code_2.png) · [Resumen](./E08/03_resumen_workflow.png)
- **E04 (PR #7):** [PR #7](./E04/01_pr7_checks_merge_bloqueado.png) · [Log Validación de ramas](./E04/02_log_validacion_ramas.png) · [Resumen](./E04/03_resumen_workflow.png)

---

## Verificación de Reglas Obligatorias

- [x] Escenarios ejecutados **uno por uno** (secuencialmente), esperando todos los controles y `Notificación Telegram` antes de iniciar el siguiente.
- [x] Flujo único `feature/* → dev → test → main` verificado y respetado.
- [x] Códigos de salida de VulnMiner verificados en ejecución real (`0` en E09, `2` en E08).
- [x] Checks obligatorios por etapa (`Resultado del control DevSecOps (main)` en E04 y E05; `Resultado del control DevSecOps (dev)` en E08 y E09) bloquearon efectivamente el merge.
- [x] Notificaciones reales de Telegram verificadas en GitHub Actions (`Notificación enviada a Telegram.`) para E04 (#65), E08 (#67), E09 (#68) y E05 (#71).
- [x] Todos los PR de prueba (#28, #29, #30, #32) permanecen abiertos, sin aprobación y sin merge.
- [x] No se modificaron workflows, protecciones ni ramas compartidas (`dev`, `test`, `main`).
- [x] Historial de Ronda 1 conservado intacto.
