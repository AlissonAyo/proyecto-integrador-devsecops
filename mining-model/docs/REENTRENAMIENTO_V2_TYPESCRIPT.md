# Reentrenamiento v2 — Soporte TypeScript y reducción de falsos positivos

> Proyecto Integrador Parcial II (DevSecOps). Versión v1 = Laboratorio 1. Todas las cifras provienen de
> ejecuciones reales de los scripts listados al final; los artefactos v1 se conservan en `artifacts/v1/`.

---

## 1. Motivo del reentrenamiento

| Problema en v1 | Impacto en el pipeline CI |
|---|---|
| No analizaba TypeScript (`.ts`), solo Java, Python y configuración | El microservicio `ms-users-nestjs` (NestJS) quedaba sin control de seguridad |
| Falsos positivos en código ordinario (p. ej. `requirements.txt` → A03, `token = var.set(...)` → A04) | Un falso positivo bloquea un merge legítimo (exit code 1) |
| SQL injection con f-string no detectada como A05 (prueba fallida heredada) | Falso negativo en la categoría más crítica |
| Umbrales calibrados con un único `val` de ~110 muestras | Umbrales inestables: cambiaban mucho con cualquier cambio en los datos |

---

## 2. Cambios realizados (por fase SEMMA)

### Sample — datos

| Fuente nueva (casos controlados curados) | Archivo | Registros |
|---|---|---|
| TypeScript núcleo: BOLA, path traversal, autenticación, criptografía, inyección | `controlled_cases_typescript_core.py` | 62 (33 vuln. / 29 control) |
| TypeScript plataforma: SSRF, consumo de recursos, deserialización, configuración, supply chain npm | `controlled_cases_typescript_platform.py` | 64 (35 / 29) |
| Inyección en controladores modernos (FastAPI, Spring, NestJS) con pares parametrizados | `controlled_cases_injection_services.py` | 66 (36 / 30) |
| Línea base de código productivo ordinario (TS, Java, Python, config) | `controlled_cases_benign_baseline.py` | 94 (no vulnerables) |
| Segunda línea base: capa de servicios, listados paginados, código declarativo, autenticación | `controlled_cases_benign_services.py` | 83 (no vulnerables) |

- Mismas reglas que v1: nombres neutros (sin `safe`, `vuln`, `bad`...), pares contrastivos con `origin_unit`
  compartido, deduplicación Jaccard ≥ 0.80 y familias Jaccard ≥ 0.55 antes de particionar (cero fuga).
- Son **casos controlados escritos para el proyecto** (`source_type = controlled_case`), no datos públicos.
- Las líneas base **no copian código de SecureShop**: reproducen familias genéricas de código ordinario, por lo
  que SecureShop sigue siendo una evaluación externa válida.
- Un ejemplo de secreto embebido de v1 usaba un formato de clave Stripe falsa (`rk_live_...`) que el escáner de
  secretos de GitHub bloquea; se reemplazó por un valor genérico (`pgw_prod_...`) con la misma etiqueta A04.

**Dataset resultante:** 1 200 registros → **1 093** tras deduplicar (107 casi-duplicados eliminados).

| Lenguaje | No vulnerables | Vulnerables |
|---|---|---|
| config | 56 | 47 |
| java | 199 | 175 |
| python | 220 | 207 |
| typescript | 121 | 68 |

Particiones: train 758 · val 165 · test 170.

### Modify — características

- **Mismas 26 variables estáticas**, extendidas a TypeScript/Node.js: NestJS (`@Get`, `@Param`, `ForbiddenException`,
  `ValidationPipe`), Express, TypeORM/Prisma (`find()`, `$queryRawUnsafe`, `$1`), template literals con SQL,
  axios/fetch, `child_process`, `node-serialize`, `process.env`, `enableCors`, versiones npm `"*"`/`"latest"`.
- **Señal de secretos embebidos corregida**: exige un valor literal y excluye nombres de cabeceras/tipos
  (`API_KEY_HEADER = 'x-api-key'`, `tokenType: 'Bearer'`).

### Discovery / segmentación (CLI)

| Cambio | Por qué |
|---|---|
| `.ts`/`.tsx`, `package.json`, `.npmrc` se analizan | Soporte TypeScript/npm |
| Se excluye código de pruebas (`test/`, `*.spec.ts`, `test_*.py`, `*Tests.java`) | Contiene claves y SQL de prueba intencionales; no se despliega |
| Java/TS se segmentan **por método** (profundidad de llaves) | Los ejemplos de entrenamiento son métodos de 5–25 líneas; ventanas de 45 líneas mezclaban métodos |
| Se descartan unidades sin evidencia (solo imports, llaves) y se agrupan declaraciones cortas | Fragmentos de 1–2 líneas recibían confianza ~1.0 por extrapolación |

### Model — entrenamiento

| | v1 | v2 |
|---|---|---|
| Selección de modelo | F1 macro en un único `val` | F1 macro sobre predicciones **out-of-fold** (5 folds agrupados por familia, train+val) |
| Umbrales por categoría | F1 en `val` | **F0.5** out-of-fold (la precisión pesa el doble: un falso positivo bloquea un merge) |
| Modelo final | entrenado en train | configuración elegida, entrenada en train con el pipeline de Modify |

En cada fold el pipeline TF-IDF + escalado se ajusta solo con los datos de entrenamiento del fold (sin fuga);
`StratifiedGroupKFold` mantiene cada familia de código en un solo fold. `test` no participa. Seleccionado:
`logreg_balanced_C5.0`.

---

## 3. Resultados

### 3.1 Partición única (`test`)

| Métrica | v1 (test v1, 114 muestras) | v2 (test v2, 170 muestras) |
|---|---|---|
| Precisión micro | 0.675 | **0.813** |
| Recall micro | 0.709 | 0.604 |
| F1 micro | 0.691 | **0.693** |
| Precisión macro | 0.679 | 0.662 |
| F1 macro | 0.671 | 0.617 |
| Hamming loss | 0.0365 | **0.0265** |
| Falsos positivos / falsos negativos | 27 / 23 | **14** / 40 |

⚠️ Los dos test son conjuntos distintos (v2 incluye TypeScript y nuevas familias); la comparación justa es 3.2.

### 3.2 Estabilidad: 5 particiones, mismo test y misma receta para ambos

`scripts/run_robustness_eval.py` — semillas 7, 21, 42, 84, 123. Modelo A = solo datos v1; modelo B = datos v2.
Ambos con la receta v2 (CV agrupada + F0.5) y evaluados sobre el **mismo** test de cada semilla.

| Test completo (media ± desv.) | Precisión micro | Recall micro | F1 micro | F1 macro | % negativos marcados |
|---|---|---|---|---|---|
| A (datos v1) | 0.653 ± 0.051 | 0.563 ± 0.085 | 0.602 ± 0.068 | 0.550 ± 0.079 | 17.1 % ± 5.1 |
| **B (datos v2)** | **0.775 ± 0.049** | **0.601 ± 0.082** | **0.675 ± 0.069** | **0.624 ± 0.069** | **10.9 % ± 2.7** |

| Solo registros de las fuentes v1 | Precisión micro | F1 micro | % negativos marcados |
|---|---|---|---|
| A (datos v1) | 0.751 ± 0.080 | 0.690 ± 0.072 | 19.2 % ± 8.1 |
| **B (datos v2)** | **0.841 ± 0.060** | **0.742 ± 0.076** | **11.3 % ± 4.3** |

**B supera a A en las 5 semillas** (F1 micro por semilla: 0.549 vs 0.485 · 0.725 vs 0.652 · 0.693 vs 0.611 ·
0.663 vs 0.580 · 0.746 vs 0.681). Los datos nuevos mejoran también sobre los datos originales del Laboratorio 1.

### 3.3 Detección de casos típicos (modelo final)

| Fragmento | Resultado |
|---|---|
| SQL con f-string (2 líneas, prueba heredada de v1) | A05 (0.74) ✅ |
| Endpoint FastAPI con `text(f"SELECT ...")` | A05 (0.96) ✅ |
| NestJS `dataSource.query(\`... ${name}\`)` | A05 (0.96) ✅ |
| Spring `jdbcTemplate.query("..." + name)` | A05 (0.94) ✅ |
| Secreto JWT embebido en TS | A04 (0.94) ✅ |
| `jwt.decode()` sin verificar firma en TS | A07 + API2 (0.98) ✅ |

### 3.4 Desempeño por categoría y lenguaje (test v2)

Fuertes: A04 (F1 0.93), A08 (1.00), API4 (0.86), API7 (0.80), A01 (0.75), API8 (0.75), A05 (0.68, precisión 0.93).
Débiles: A07 y API2 (0 de 4 en este test) y A02 (recall 0.31). TypeScript tiene solo 23 muestras en test
(8 vulnerables): sus cifras por lenguaje en una sola partición no son concluyentes.

### 3.5 Código real — proyecto externo SecureShop (no usado en entrenamiento)

Mismos archivos (`docs/evaluacion_externa/secureshop_v1.json` y `secureshop_v2.json`); se cuentan hallazgos con
severidad ≥ Media (los que pueden bloquear un merge).

| | v1 | v2 |
|---|---|---|
| Archivos analizados | 95 (sin TypeScript) | 175 (incluye `ms-users-nestjs`) |
| Hallazgos Java + Python (sin archivos de prueba) | 32 | **10** (−69 %) |
| Hallazgos en TypeScript | no analizado | 22 en 80 archivos |

Falsos positivos residuales: llamadas de auditoría con `resourceId` (→ API1), entidades/DTOs (→ A03/A02).

### 3.6 Pruebas automatizadas

`pytest`: **47 passed**, incluida `test_serialized_model_artifacts_load_and_infer_for_cli` (SQLi → A05), que fallaba en v1.

---

## 4. Uso en el pipeline CI

```powershell
git diff -U0 origin/dev...HEAD > pr.diff
vulnminer scan . --diff pr.diff --exclude mining-model,docs,.github,scripts --commit <sha> --fail-on Alta --format json,html --output reportes
```

- `--diff`: analiza los archivos modificados completos (contexto) pero **solo reporta las unidades que tocan
  líneas modificadas**: un PR no se bloquea por código preexistente.
- Códigos de salida: `0` aprobado · `1` hallazgos con severidad ≥ `--fail-on` · `2` error de ejecución.

---

## 5. Limitaciones

1. Modelo léxico (TF-IDF + regex): no sigue el flujo de datos entre funciones ni archivos; BOLA o autenticación
   faltante dependen de guards/controladores que el modelo no ve juntos.
2. A07/API2 y A02 con recall bajo; 8 de 20 categorías OWASP siguen como "No evaluada".
3. Pocos positivos por categoría en test (4–24): métricas con varianza alta, de ahí la evaluación 3.2.
4. Los casos TypeScript e inyección son controlados (curados), no provienen de un benchmark público etiquetado.
5. La ausencia de hallazgos **no** garantiza seguridad; el pipeline lo complementa con pruebas por etapa.

Trabajo futuro: variables de flujo de datos dentro del método (entrada del request → consulta/ejecución) y
etiquetado de hallazgos reales revisados (aprendizaje activo) con un proyecto externo distinto para evaluar.

---

## 6. Reproducir

```powershell
.\.venv\Scripts\python.exe scripts\build_sample_dataset.py      # Sample (requiere data/raw/repos)
.\.venv\Scripts\python.exe scripts\run_modify_pipeline.py       # Modify
.\.venv\Scripts\python.exe scripts\run_model_training.py        # Model (CV agrupada 5 folds, ~1 min)
.\.venv\Scripts\python.exe scripts\run_model_assessment.py      # Assess (test)
.\.venv\Scripts\python.exe scripts\run_language_breakdown.py    # Assess por lenguaje
.\.venv\Scripts\python.exe scripts\run_robustness_eval.py       # Estabilidad v1 vs v2 (5 semillas, ~10 min)
.\.venv\Scripts\pytest.exe -q
```

---

## 7. Preguntas probables en la defensa

1. **¿Por qué reentrenar y no solo leer `.ts`?** El modelo solo había aprendido de Java/Python; sin ejemplos TS sus
   probabilidades en TS no tenían respaldo.
2. **¿Por qué validación cruzada para los umbrales?** Con un único `val` de ~160 muestras los umbrales cambiaban
   con cualquier ajuste de datos; con 5 folds se calibran sobre ~920 predicciones out-of-fold.
3. **¿Por qué F0.5?** En CI un falso positivo bloquea trabajo legítimo; F0.5 prioriza precisión (micro 0.81 en test).
4. **¿Cómo sabes que los datos nuevos ayudan?** Misma receta, mismo test, 5 particiones: B gana en las 5
   (+0.073 F1 micro, −6 puntos de falsos positivos), incluso evaluando solo los datos originales.
5. **¿No hay fuga al usar SecureShop?** No se copió su código; solo se usó para medir.
6. **¿Por qué excluir pruebas del análisis?** No se despliegan y contienen datos inseguros intencionales.
