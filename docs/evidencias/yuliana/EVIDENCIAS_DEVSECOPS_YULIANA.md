# Evidencias de Validación DevSecOps — Yuliana Valencia (`Yulianavv`)

- **Integrante:** Yuliana Valencia (GitHub: [`Yulianavv`](https://github.com/Yulianavv))
- **Repositorio:** [`AlissonAyo/proyecto-integrador-devsecops`](https://github.com/AlissonAyo/proyecto-integrador-devsecops)
- **Microservicio asignado:** `product-service` (Python / FastAPI / Pytest)
- **Flujo obligatorio validado:** `feature/* → dev → test → main`
- **Política de códigos de salida de VulnMiner:** `0` exitoso · `1` vulnerabilidades bloqueantes · `2` error de ejecución (bloqueo preventivo)
- **Check obligatorio configurado en ruleset (`ramas-protegidas.json`):** `Resultado del control DevSecOps`

---

## Resumen Ejecutivo de Escenarios Validados

| Escenario | Descripción | Ramas (`origen → destino`) | Pull Request | Ejecución GitHub Actions | Causa específica del bloqueo | Estado del merge |
|---|---|---|---|---|---|---|
| **E05** | Integración `dev` hacia `main` | `dev → main` | [PR #4](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/4) | [Run #5](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49437928045?pr=4) | `Validación de ramas` rechazó `dev -> main` (impide omitir la etapa `test`) | **Bloqueado** (abierto, sin merge) |
| **E09** | Fallo de pruebas automatizadas | `feature/e09-fallo-pruebas-productos → dev` | [PR #5](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/5) | [Run #8](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49438725754?pr=5) | `Validación de ramas` y `VulnMiner` aprobaron (código `0`), pero falló `product-service (Python) — compilación y pruebas` (`AssertionError`) | **Bloqueado** (abierto, sin merge) |
| **E08** | Error de ejecución de VulnMiner | `feature/e08-error-vulnminer → dev` (etiqueta `simular-fallo-modelo`) | [PR #6](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/6) | [Run #10](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49438927634?pr=6) | `Validación de ramas` aprobó, pero `VulnMiner` retornó **código de salida `2`** (artefactos inexistentes en `/ruta/inexistente`) activando bloqueo preventivo | **Bloqueado** (abierto, sin merge) |
| **E04** | Integración `feature/*` hacia `main` | `feature/e04-integracion-feature-main → main` | [PR #7](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/7) | [Run #11](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49439012754?pr=7) | `Validación de ramas` rechazó `feature/e04-integracion-feature-main -> main` | **Bloqueado** (abierto, sin merge) |

---

## Escenario E05 — Integración `dev` hacia `main`

### Procedimiento
1. Se ejecutó `git fetch origin --prune` y se verificó mediante `git rev-list --left-right --count origin/dev...origin/main` que `origin/dev` contenía **2 commits por delante** de `origin/main` (`d4e21bb` y `b8a879e`, provenientes del PR #1), sin necesidad de introducir cambios compartidos en `dev`.
2. Desde la cuenta `Yulianavv` en GitHub se abrió el Pull Request [#4](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/4) con base `main` y rama origen `dev`.
3. Se esperó la finalización del workflow `DevSecOps PR` y se verificaron los logs de `Validación de ramas`, `Resultado del control DevSecOps` y el estado del botón de merge.

### Resultado esperado
- El job `Validación de ramas` debe rechazar la integración `dev -> main` por intentar omitir la etapa obligatoria `test`.
- Los jobs posteriores (`analisis-seguridad`, `pruebas`, `validacion-final`) deben omitirse (`skipped`).
- El check obligatorio `Resultado del control DevSecOps` debe fallar e impedir el merge.

### Resultado obtenido
- **PR:** https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/4
- **Workflow Run:** https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49437928045?pr=4
- **Checks ejecutados:**
  - ❌ `DevSecOps PR / Validación de ramas` — **Failing** (2s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49437928045/job/152179606720?pr=4))
  - ⏭️ `DevSecOps PR / Modelo de minería de datos (VulnMiner)` — **Skipped**
  - ⏭️ `DevSecOps PR / Pruebas` — **Skipped**
  - ⏭️ `DevSecOps PR / Validación final de seguridad (main)` — **Skipped**
  - ❌ `DevSecOps PR / Resultado del control DevSecOps` (**Required**) — **Failing** (4s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49437928045/job/152179648271?pr=4))
- **Botón `Merge pull request`:** deshabilitado (merge bloqueado).

#### Extracto de logs de GitHub Actions (E05)
```text
# Job: Validación de ramas
Solicitud de integración: dev -> main (origen: AlissonAyo/proyecto-integrador-devsecops)
Error: 'dev -> main' no está permitido. Únicas integraciones válidas: feature/<nombre> -> dev, dev -> test, test -> main.
Error: Process completed with exit code 1.
```
```text
# Job: Resultado del control DevSecOps
XX Validación de ramas: failure
XX Modelo de minería de datos: skipped
XX Compilación y pruebas: skipped
XX Validación final de seguridad: skipped
Error: Controles obligatorios no superados: Validación de ramas (failure), Modelo de minería de datos (skipped), Compilación y pruebas (skipped), Validación final de seguridad (skipped)
Error: Process completed with exit code 1.
```

#### Capturas de evidencia (E05)
- **PR #4 — Checks fallidos y merge bloqueado:**
  ![E05 PR #4 merge bloqueado](./E05/01_pr4_checks_merge_bloqueado.png)
- **Log de `Validación de ramas`:**
  ![E05 Log Validación de ramas](./E05/02_log_validacion_ramas.png)
- **Log de `Resultado del control DevSecOps`:**
  ![E05 Log Resultado del control DevSecOps](./E05/03_log_resultado_control.png)
- **Resumen del workflow `DevSecOps PR`:**
  ![E05 Resumen workflow](./E05/04_resumen_workflow.png)

---

## Escenario E09 — Fallo de pruebas automatizadas (`product-service`)

### Procedimiento
1. Se creó la rama independiente `feature/e09-fallo-pruebas-productos` desde `dev` (`origin/dev`).
2. Se agregó una prueba unitaria intencionalmente fallida en `product-service/tests/test_unit.py` (commit `9ba1acf`), sin introducir vulnerabilidades para que `Validación de ramas` y `VulnMiner` aprobaran:
   ```python
   def test_product_create_e09_intentional_failure():
       """Escenario E09: prueba unitaria con fallo intencional para validar bloqueo de merge."""
       product = ProductCreate(**product_payload(precio_venta="10.50"))
       assert product.precio_venta == Decimal("99.99")
   ```
3. Se publicó la rama y se abrió el Pull Request [#5](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/5) hacia `dev` con la cuenta `Yulianavv`.
4. Se esperó la ejecución completa de `DevSecOps PR` y se verificó que la única causa del bloqueo fuera el fallo de la prueba unitaria en `product-service`.

### Resultado esperado
- `Validación de ramas` debe pasar (`success`).
- `Modelo de minería de datos (VulnMiner)` debe aprobar con código de salida `0` (sin hallazgos bloqueantes).
- `Pruebas / product-service (Python) — compilación y pruebas` debe fallar en `test_product_create_e09_intentional_failure`.
- `Resultado del control DevSecOps` debe fallar y bloquear el merge hacia `dev`.

### Resultado obtenido
- **PR:** https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/5
- **Workflow Run:** https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49438725754?pr=5
- **Checks ejecutados:**
  - ✅ `DevSecOps PR / Validación de ramas` — **Successful** (3s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49438725754/job/152182384489?pr=5))
  - ✅ `DevSecOps PR / Modelo de minería de datos (VulnMiner)` — **Successful** (30s, `APROBADO`, código de salida `0`, 0 hallazgos) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49438725754/job/152182420253?pr=5))
  - ✅ `DevSecOps PR / Pruebas / order (Java) — compilación, unitarias e integración` — **Successful** (42s)
  - ✅ `DevSecOps PR / Pruebas / ms-users-nestjs (TypeScript) — compilación, unitarias e integración` — **Successful** (16s, 20/20 pruebas aprobadas)
  - ❌ `DevSecOps PR / Pruebas / product-service (Python) — compilación y pruebas` — **Failing** (30s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49438725754/job/152182698865?pr=5))
  - ❌ `DevSecOps PR / Resultado del control DevSecOps` (**Required**) — **Failing** (6s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49438725754/job/152183092719?pr=5))
- **Botón `Merge pull request`:** deshabilitado (merge bloqueado).

#### Extracto de logs de GitHub Actions (E09)
```text
# Job: Pruebas / product-service (Python) — compilación y pruebas
FAILED tests/test_unit.py::test_product_create_e09_intentional_failure - AssertionError: assert Decimal('10.50') == Decimal('99.99')
 +  where Decimal('10.50') = ProductCreate(sku='SKU-f5d6f401', nombre='Producto de prueba', descripcion='desc', marca='Marca', precio_venta=Decimal('10.50'), stock=10, stock_minimo=2, estado=True).precio_venta
 +  and   Decimal('99.99') = Decimal('99.99')
1 failed, 47 passed, 26 deselected, 1 warning in 0.51s
Error: Process completed with exit code 1.
```
```text
# Anotación — Resultado del control DevSecOps (Merge bloqueado)
Controles obligatorios no superados: Compilación y pruebas (failure)
```

#### Capturas de evidencia (E09)
- **PR #5 — Checks en verde/rojo y merge bloqueado:**
  ![E09 PR #5 merge bloqueado](./E09/01_pr5_checks_merge_bloqueado.png)
- **Log de `product-service (Python) — compilación y pruebas`:**
  ![E09 Log pytest fallo intencional](./E09/02_log_pytest_fallo_intencional.png)
- **Resumen del workflow `DevSecOps PR`:**
  ![E09 Resumen workflow](./E09/03_resumen_workflow.png)

---

## Escenario E08 — Error de ejecución de VulnMiner

### Procedimiento
1. Se creó la rama independiente `feature/e08-error-vulnminer` desde `dev` (`origin/dev`).
2. Se realizó un cambio benigno en `product-service/tests/test_unit.py` (commit `4968f4f`) para generar un diff válido hacia `dev` sin modificar los workflows ni el modelo compartido.
3. Se publicó la rama y se abrió el Pull Request [#6](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/6) hacia `dev` aplicando la etiqueta **`simular-fallo-modelo`**, mecanismo oficial implementado en `.github/workflows/devsecops-pr.yml` que inyecta `--artifacts-dir /ruta/inexistente` en `vulnminer scan`.
4. Se verificaron los logs de `Modelo de minería de datos (VulnMiner)` y el bloqueo preventivo en el PR.

### Resultado esperado
- `Validación de ramas` debe aprobar (`success`).
- `Modelo de minería de datos (VulnMiner)` debe detectar la etiqueta `simular-fallo-modelo`, fallar de forma controlada al cargar artefactos y retornar **código de salida `2`**.
- El job debe fallar con mensaje de **bloqueo preventivo**, omitir las pruebas posteriores, hacer fallar `Resultado del control DevSecOps` e impedir el merge.

### Resultado obtenido
- **PR:** https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/6
- **Etiqueta aplicada:** `simular-fallo-modelo`
- **Workflow Run:** https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49438927634?pr=6
- **Checks ejecutados:**
  - ✅ `DevSecOps PR / Validación de ramas` — **Successful** (3s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49438927634/job/152183099878?pr=6))
  - ❌ `DevSecOps PR / Modelo de minería de datos (VulnMiner)` — **Failing** (26s, **código de salida `2`**) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49438927634/job/152183141390?pr=6))
  - ⏭️ `DevSecOps PR / Pruebas` — **Skipped**
  - ⏭️ `DevSecOps PR / Validación final de seguridad (main)` — **Skipped**
  - ❌ `DevSecOps PR / Resultado del control DevSecOps` (**Required**) — **Failing** (4s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49438927634/job/152183384830?pr=6))
- **Botón `Merge pull request`:** deshabilitado (merge bloqueado preventivamente).

#### Extracto de logs de GitHub Actions (E08)
```text
# Job: Modelo de minería de datos (VulnMiner) — Paso: Ejecutar el modelo de minería de datos
Warning: Se simula un fallo del modelo (artefactos inexistentes).
Error al cargar artefactos del modelo: Artefacto requerido no encontrado para inferencia: /ruta/inexistente/model.joblib. Ejecuta primero el entrenamiento SEMMA o verifica la carpeta artifacts/.
Código de salida del modelo: 2
```
```text
# Job: Modelo de minería de datos (VulnMiner) — Paso: Evaluar resultado del análisis
Error: El modelo no pudo completar el análisis (código 2). Merge bloqueado preventivamente.
Error: Process completed with exit code 1.
```
```text
# Resumen del análisis y Resultado del control DevSecOps
⛔ El modelo no generó reporte (error de ejecución). El merge queda bloqueado preventivamente.
Controles obligatorios no superados: Modelo de minería de datos (failure), Compilación y pruebas (skipped)
```

#### Capturas de evidencia (E08)
- **PR #6 — Etiqueta `simular-fallo-modelo`, checks y merge bloqueado:**
  ![E08 PR #6 merge bloqueado](./E08/01_pr6_etiqueta_checks_merge_bloqueado.png)
- **Log de `VulnMiner` mostrando código de salida `2` y bloqueo preventivo:**
  ![E08 Log VulnMiner exit code 2](./E08/02_log_vulnminer_exit_code_2.png)
- **Resumen del workflow `DevSecOps PR`:**
  ![E08 Resumen workflow](./E08/03_resumen_workflow.png)

---

## Escenario E04 — Integración `feature/*` hacia `main`

### Procedimiento
1. Se creó la rama independiente `feature/e04-integracion-feature-main` desde `dev` (`origin/dev`) con un cambio mínimo de prueba en `product-service/tests/test_unit.py` (commit `083bdb4`).
2. Se publicó la rama y se abrió el Pull Request [#7](https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/7) directamente hacia `main` con la cuenta `Yulianavv`.
3. Se verificó la ejecución de `DevSecOps PR` y el bloqueo inmediato en `Validación de ramas`.

### Resultado esperado
- `Validación de ramas` debe rechazar la integración `feature/e04-integracion-feature-main -> main` por violar el flujo obligatorio `feature/* → dev → test → main`.
- `Resultado del control DevSecOps` debe fallar e impedir el merge hacia `main`.

### Resultado obtenido
- **PR:** https://github.com/AlissonAyo/proyecto-integrador-devsecops/pull/7
- **Workflow Run:** https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49439012754?pr=7
- **Checks ejecutados:**
  - ❌ `DevSecOps PR / Validación de ramas` — **Failing** (2s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49439012754/job/152183316039?pr=7))
  - ⏭️ `DevSecOps PR / Modelo de minería de datos (VulnMiner)` — **Skipped**
  - ⏭️ `DevSecOps PR / Pruebas` — **Skipped**
  - ⏭️ `DevSecOps PR / Validación final de seguridad (main)` — **Skipped**
  - ❌ `DevSecOps PR / Resultado del control DevSecOps` (**Required**) — **Failing** (8s) ([Job](https://github.com/AlissonAyo/proyecto-integrador-devsecops/actions/runs/49439012754/job/152183356082?pr=7))
- **Botón `Merge pull request`:** deshabilitado (merge bloqueado).

#### Extracto de logs de GitHub Actions (E04)
```text
# Job: Validación de ramas
Solicitud de integración: feature/e04-integracion-feature-main -> main (origen: AlissonAyo/proyecto-integrador-devsecops)
Error: 'feature/e04-integracion-feature-main -> main' no está permitido. Únicas integraciones válidas: feature/<nombre> -> dev, dev -> test, test -> main.
Error: Process completed with exit code 1.
```
```text
# Anotación — Resultado del control DevSecOps (Merge bloqueado)
Controles obligatorios no superados: Validación de ramas (failure), Modelo de minería de datos (skipped), Compilación y pruebas (skipped), Validación final de seguridad (skipped)
```

#### Capturas de evidencia (E04)
- **PR #7 — Checks fallidos y merge bloqueado:**
  ![E04 PR #7 merge bloqueado](./E04/01_pr7_checks_merge_bloqueado.png)
- **Log de `Validación de ramas`:**
  ![E04 Log Validación de ramas](./E04/02_log_validacion_ramas.png)
- **Resumen del workflow `DevSecOps PR`:**
  ![E04 Resumen workflow](./E04/03_resumen_workflow.png)

---

## Verificación de Reglas Obligatorias

- [x] Flujo único `feature/* → dev → test → main` verificado y respetado.
- [x] Códigos de salida de VulnMiner verificados en ejecución real (`0` en E09, `2` en E08).
- [x] Los cuatro escenarios bloquearon el merge mediante el check obligatorio `Resultado del control DevSecOps`.
- [x] Se crearon cuatro Pull Requests reales, independientes y bajo la identidad `Yulianavv` (`#4`, `#5`, `#6`, `#7`).
- [x] No se desactivaron protecciones de ramas ni se modificaron workflows ni el modelo compartido.
- [x] Ninguno de los cuatro PRs de prueba fue fusionado ni cerrado.
- [x] No se afectó el trabajo de otros integrantes ni se realizaron cambios sobre `dev`, `test` o `main`.
