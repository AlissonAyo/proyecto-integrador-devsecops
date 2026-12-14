# Bitácora de Progreso y Trazabilidad — VulnMiner

## Estado Actual
- **Fase Model verificada**: commit `0da3bf4` (`feat: complete SEMMA Model phase`); modelo, umbrales, notebook y guía serializados/documentados antes de abrir `test`.
- **Fase Assess completada**: evaluación reproducible sobre `test` (`114` filas) y análisis de errores documentados.
- **Fase actual**: **Fase 6: Integración CLI — COMPLETADA Y VERIFICADA** (descubrimiento de microservicios, segmentación AST/ventanas, inferencia sin reentrenamiento, reportes JSON/HTML/consola y pruebas E2E).
- **Revisión de notebooks SEMMA**: Fases 1 Sample, 2 Explore, 3 Modify, 4 Model y 5 Assess revisadas y ejecutadas.
- **Informe técnico final**: `docs/INFORME_TECNICO.md` generado con resultados, requisitos del PDF, citas y 40 figuras existentes; se explicita la falta de `AUDITORIA_FINAL.md` y la demostración docente pendiente.
- **Guía de demostración**: `docs/GUIA_DEMOSTRACION.md` incluye comandos Windows, fixtures reproducibles, resultados E2E reales y el caso de limitación A05.
- **Última actualización**: 2026-11-30 — guía práctica validada: ayuda CLI, E2E (`3 passed`) y tres escaneos manuales.

---

## 1. Resumen de Fases Completadas

### Fase 0B (Entorno y Estructura Base) y Fase 1: Sample — APROBADAS
- Entorno `.venv` Python `3.12.10` con versiones exactas en `requirements.txt` y CLI instalable editable `vulnminer`.
- Dataset auditado `data/processed/dataset_v1.csv`: **724** registros (`393` vulnerables / `331` no vulnerables), **278** familias disjuntas (`Union-Find`, `Jaccard < 0.55` entre splits), `0` fugas léxicas y particiones `train` (`498`), `val` (`112`), `test` (`114`).
- **Notebook 01 revisado y ejecutado**: `notebooks/01_sample.ipynb` presenta la sección PDF 7.1 por actividades, fuentes con commits/licencias, correspondencias CWE–OWASP, diccionario validado de 21 columnas, muestreo/deduplicación y auditoría de independencia. Exporta cinco figuras individuales de Sample a 300 DPI. Se corrigieron cifras contradictorias en la guía: 80 registros (dataset completo) con etiquetas de ambos estándares; splits reales `498/112/114`.
- **Evidencia ejecutada**: 12 celdas de código sin errores; 0 solapamientos de hash, familia u origen; Jaccard máximo `train–test=0.5492`; 5 PNG en `docs/figuras/sample/`.

### Fase 3: Modify (SEMMA) — COMPLETADA Y VERIFICADA
- **Corrección aplicada**: `dynamic_query_concat` en `src/vulnminer/features/static_extractor.py` actualizado para detectar f-strings y concatenaciones SQL en líneas separadas, con pruebas positivas y negativas en `tests/test_modify_pipeline.py`.
- **Pipeline ejecutado**: `scripts/run_modify_pipeline.py` regenerado el 2026-11-30 (`generated_at_utc`: `2026-11-30T16:57:01.973385+00:00`), consistente con el extractor actualizado.
- **Matrices generadas** en `data/processed/features/`: `X_train` (498×3026), `X_val` (112×3026), `X_test` (114×3026), `y_*` con 12 clases OWASP + binario.
- **Artefactos `.joblib`** en `artifacts/`: `feature_pipeline.joblib` (124 KB) + `label_binarizer.joblib`.
- **Features**: 3026 total = 3000 TF-IDF (837 unigramas + 2163 bigramas) + 26 estáticas escaladas.
- **Desbalance**: ratio 4.35x a 40.5x — `class_weight='balanced'` justificado.
- **Pruebas**: `23/23` PASSED (`pytest tests/ -v`).
- **Notebook revisado y ejecutado**: `notebooks/03_modify.ipynb` contiene 40 celdas y 17/17 celdas de código ejecutadas sin errores. Explica las siete actividades del PDF 7.3, muestra código/tokenización y transformaciones reales, y distingue un ejemplo didáctico.
- **Reproducción de artefactos**: las matrices y etiquetas reconstruidas en memoria coinciden con `X_train/val/test.npz` y `y_train/val/test.npy`; se valida el pipeline serializado con una entrada CLI `(1,3026)`. No se reescribieron matrices ni artefactos existentes.
- **Visualizaciones**: seis PNG individuales de paleta pastel en `docs/figuras/modify/`, todos verificados a 300 DPI: soporte OWASP, razón negativo/positivo, composición TF-IDF/estáticas, IDF, diferencias de señales y ejemplo TF-IDF real.
- **Independencia**: cero solapamientos de hash, origen y familia entre los tres pares; Jaccard máximo `0.5492`, con divisiones heredadas de Sample.
- **Prueba específica de revisión**: `pytest tests/test_modify_pipeline.py -q` — `7 passed`. La ejecución histórica de `23/23` corresponde al estado anterior a Model/Assess/CLI.
- **Documentación**: `docs/aprendizaje/03_Modify.md` mantiene la explicación técnica y preguntas/ejercicios; se añadió la tabla de interpretación de las seis figuras y el resultado actual de pruebas.
- **Limpieza y Git**: Scripts temporales eliminados y primer commit local realizado.

### Fase 2: Explore (SEMMA) — COMPLETADA Y VERIFICADA
- **Notebook revisado y ejecutado**: `notebooks/02_explore.ipynb` contiene 39 celdas, 15/15 celdas de código ejecutadas y sin errores. El EDA usa `train.csv` (`498 × 21`); de `val.csv`/`test.csv` solo lee metadatos de identidad para independencia, sin cargar sus etiquetas.
- **Calidad y duplicados**: `0` NaN, `0` códigos vacíos, `0` hashes exactos repetidos, `0` inconsistencias de clase/CWE/OWASP; el sondeo no destructivo de casi duplicados restantes en `train` reporta `0`.
- **Distribuciones reales**: binario `262` vulnerables (`52.61%`) y `236` controles (`47.39%`); Python `246` (`129`/`117`), Java `212` (`108`/`104`), configuración `40` (`25`/`15`). Los diez patrones sintácticos descriptivos evaluados aparecen en ambas clases.
- **Representatividad de `train`**: OWASP BenchmarkJava aporta `174` filas, BenchmarkPython `193`, los casos controlados `120` y VAmPI `11`; benchmarks suman `73.7%` del entrenamiento, limitando la extrapolación a fuentes no observadas.
- **Multietiqueta/desbalance**: `54` registros de train tienen etiquetas de ambos estándares. Las 12 categorías representadas tienen `IR=7.75` (`A05:2025=93`, `API7:2023=12`; promedio `26.33`). Las ocho categorías sin soporte suficiente siguen `No evaluada`.
- **Longitudes**: `line_count` media `35.54`, mediana `34.00`, desv. estándar `25.40`, rango `[2,124]`, `11` outliers IQR; `char_count` media `1156.07`, mediana `794.00`, desv. estándar `1075.90`, rango `[48,5203]`, `25` outliers IQR.
- **Figuras y artefactos**: cinco visualizaciones mínimas de la sección PDF 7.2 más dos histogramas individuales, todas verificadas a 300 DPI en `docs/figuras/explore/`; `explore_summary.json` y `docs/EXPLORE_CONCLUSIONES.md` se regeneraron desde la ejecución.
- **Prueba específica**: `pytest tests/test_explore_artifacts.py -q` — `3 passed`.

### Comandos ejecutados en Fase 2 (Explore)
```powershell
.\.venv\Scripts\jupyter nbconvert --to notebook --execute --inplace notebooks/02_explore.ipynb
.\.venv\Scripts\pytest.exe tests\test_explore_artifacts.py -q
```

### Fase 4: Model (SEMMA) — COMPLETADA CON LIMITACIÓN PREDICTIVA DOCUMENTADA
- **Reutilización de experimentos**: no se reentrenó. `artifacts/model_metrics_val.json` y `data/processed/features/model_comparison_val.csv` conservan diez candidatos (Regresión Logística y Random Forest OvR) evaluados en `val`.
- **Selección**: `logreg_balanced_C5.0`, según máximo `f1_macro_opt` de validación (desempate por `f1_micro_opt` y menor `hamming_loss_opt`); hiperparámetros `C=5.0`, `class_weight=balanced`, `max_iter=2000`.
- **Métricas reales en `val` con umbrales optimizados**: precision macro `0.8028`, recall macro `0.7887`, F1 macro `0.7702`; precision micro `0.7763`, recall micro `0.7564`, F1 micro `0.7662`; Hamming loss `0.0268`. Con umbral fijo 0.50: F1 macro `0.6456`.
- **Integridad de datos**: el entrenamiento y selección respetan `train`/`val`; no se cargó ni evaluó `test` en notebook ni en el diagnóstico.
- **Notebook**: `notebooks/04_model.ipynb` ejecutado sin errores, con salidas guardadas; contiene tabla comparativa de los 10 experimentos, métricas por clase, selección e inferencia serializada. Exporta cuatro figuras individuales de validación en `docs/figuras/model/`.
- **Revisión integral de Model**: notebook estructurado según las siete actividades del PDF 7.4, con portada, índice, objetivos, explicaciones, código y resultados por actividad. Tiene 25 celdas y 8/8 celdas de código ejecutadas sin errores; solo lee matrices `train` y `val`, sin reentrenar ni acceder a `test`.
- **Figuras de Model**: cuatro gráficos individuales en `docs/figuras/model/`, todos a 300 DPI: comparación F1 de experimentos, F1 por categoría, Hamming Loss por experimento y Precision/Recall/F1 por categoría. Se conservó la misma paleta pastel y se muestran valores visibles.
- **Prueba específica tras la revisión**: `pytest tests\test_model_training.py -q` — `2 passed, 1 failed`. El único fallo sigue siendo la expectativa A05 del ejemplo SQL/f-string: probabilidad `0.0638` frente al umbral guardado `0.75`; carga, transformación e inferencia funcionan. No se modificaron modelo, umbrales ni test.
- **Guía actualizada**: `docs/aprendizaje/04_Model.md` documenta los cuatro gráficos, su interpretación y el resultado de ejecución.
- **Inferencia del caso de prueba**: `model.joblib` y `feature_pipeline.joblib` cargan y transforman correctamente. Para el fragmento SQL/f-string, probabilidad A05 `0.0638` queda por debajo del umbral serializado `0.75`, así que no se emite A05. Es una limitación predictiva respecto de la expectativa de la prueba, no un fallo de integración; la prueba y el umbral permanecen intactos.
- **Pruebas completas**: `.\.venv\Scripts\pytest.exe -v` — `25 passed, 1 failed` de `26`. El único fallo es `tests/test_model_training.py::test_serialized_model_artifacts_load_and_infer_for_cli`, que exige que ese ejemplo prediga A05.
- **Cumplimiento de rúbrica Model (PDF, sección 7.4)**: comparar y entrenar dos algoritmos, ajustar mediante validación, comparar métricas, asignar categorías OWASP, justificar la selección y serializar modelo/pipeline. Evidencia: módulo de entrenamiento, artefactos, notebook ejecutado y esta documentación. La condición 10.1.3 (comparar al menos dos algoritmos y justificar el modelo final) queda cubierta.
- **Alcance**: Fase 4 cerrada; detener el trabajo aquí. Evaluación de test y proyectos no vistos corresponde a Assess.

### Fase 5: Assess (SEMMA) — TEST INDEPENDIENTE EVALUADO
- **Integridad del procedimiento**: se verificó el cierre de Model en el commit local `0da3bf4`. Assess usó únicamente `X_test`/`y_test` (`114` filas) para las predicciones y métricas; no entrenó ni recalibró. Se conservaron `C=5.0`, `class_weight=balanced`, `max_iter=2000` y los 12 umbrales guardados en `model_metadata.json`.
- **Métricas reales de test**: precision macro `0.6788`, recall macro `0.7415`, F1 macro `0.6710`; precision micro `0.6747`, recall micro `0.7089`, F1 micro `0.6914`; Hamming loss `0.0365`.
- **Comparación con validación**: F1 macro bajó de `0.7702` a `0.6710` (`-0.0992`); F1 micro bajó de `0.7662` a `0.6914` (`-0.0748`); Hamming loss subió de `0.0268` a `0.0365` (`+0.0097`). Es una brecha observada compatible con posible menor generalización, no prueba concluyente de sobreajuste; no se dispone aquí de métricas comparables sobre train.
- **Errores**: `27` falsos positivos y `23` falsos negativos por decisión etiqueta-registro. A04 y A05 acumularon `8` FN cada una; A01 tuvo `9` FP. A07, API2 y API8 tuvieron F1 `0.4000` con soporte de solo `3` casos por clase; deben interpretarse con cautela.
- **Entregables existentes**: reporte de métricas y CSV por categoría, matrices y errores se conservaron; el modelo y umbrales permanecen intactos.
- **Revisión integral de Assess**: `notebooks/05_assess.ipynb` estructurado según las siete actividades del PDF 7.5; 29 celdas, 10/10 celdas de código ejecutadas sin errores. La notebook lee resultados persistidos y no ejecuta el runner que reescribe `model_metrics_test.json`.
- **Visualizaciones**: 18 PNG individuales en `docs/figuras/assess/`, todos a 300 DPI: comparación val-test, Hamming Loss, 12 matrices de confusión separadas, F1 por clase y barras de FP/FN, TP/FN y TN/FP. Las matrices muestran sus cuatro conteos y reciben interpretación debajo de cada salida.
- **Pruebas reproducibles desde la notebook**: prueba unitaria de métricas/matrices — `1 passed`; `tests/test_cli_integration.py -q` — `3 passed` (fixtures vulnerables, benignos e inválidos).
- **Alcance de prueba externa**: los escenarios E2E son fixtures sintéticos de microservicios no incluidos en entrenamiento; no se afirma evaluación en repositorios externos reales.
- **Guía actualizada**: `docs/aprendizaje/05_Assess.md` documenta los resultados, las 18 figuras y sus interpretaciones, además del alcance de las pruebas E2E.
- **Pruebas completas**: `.\.venv\Scripts\pytest.exe -v` — `27 passed, 1 failed` de `28`. El único fallo continúa siendo la aserción predictiva A05 del test de Model; no fue alterada por Assess.
- **Cumplimiento de rúbrica (PDF, sección 7.5)**: evaluación independiente, métricas multilabel, matrices y análisis de errores por categoría, comparación val-test, limitaciones y prueba funcional CLI quedan documentadas. La demostración E2E usa proyectos sintéticos; la generalización a repositorios externos reales permanece sin evaluar.
- **Estado**: revisión de Assess completada. No se ajustó el modelo a partir de test.

### Fase 6: Integración CLI — COMPLETADA Y VERIFICADA
- **Descubrimiento y segmentación (`src/vulnminer/discovery/`)**: `discover_project` identifica microservicios por subdirectorios, lenguajes (`python`, `java`, `config`) y manifiestos (`pom.xml`, `requirements.txt`, `Dockerfile`, `application.yml`, `docker-compose.yml`), omitiendo con trazabilidad archivos vacíos, binarios o con UTF-8 inválido. `segment_file` segmenta Python vía `ast` y Java/configuración por ventanas de líneas.
- **Inferencia sin reentrenamiento (`src/vulnminer/ml/inference.py`)**: `load_model_bundle` y `infer_findings` reutilizan `feature_pipeline.joblib`, `model.joblib` y los 12 umbrales calibrados de `model_metadata.json` (`predict_with_artifacts`), sin ejecutar `fit()`. Diferencian explícitamente **hallazgos potenciales** (`Requiere verificacion` / `Pendiente de revision`) de **vulnerabilidades confirmadas** (`0` automáticas), separando confianza del modelo y severidad del catálogo OWASP.
- **Reportes (`src/vulnminer/reporting/`)**: genera salida en consola (Sección 8.3.1), `analisis.json` y `analisis.html` (Jinja2 con `autoescape`), permitiendo inspeccionar hallazgos por microservicio y por las 20 categorías OWASP (`12 Evaluada` + `8 No evaluada`), e incluyendo advertencia explícita de que la ausencia de hallazgos no es garantía de seguridad.
- **Cobertura funcional de aceptación**: el proyecto vulnerable E2E produjo cinco categorías OWASP (`A01`, `A02`, `A03`, `A07`, `A08`) y cuatro API (`API1`, `API2`, `API4`, `API8`), superando los mínimos del proyecto sin alterar artefactos ni umbrales. Resultado: `3` microservicios, `7` archivos, `7` hallazgos potenciales, `0` confirmadas.
- **Escenario benigno**: `1` hallazgo potencial (`API4:2023`) observado como falso positivo; el reporte mantuvo la advertencia de que ausencia de hallazgos no garantiza seguridad. Se verificó también error explícito ante carpeta de artefactos inexistente.
- **Pruebas E2E (`tests/test_cli_integration.py`)**: `3/3 PASSED` (escenarios vulnerable, benigno e inválido). Suite completa: `30 passed, 1 failed` de `31`. El único fallo continúa siendo la expectativa A05 preexistente de `tests/test_model_training.py`; no se modificaron test, modelo ni umbrales. La probabilidad A05 (`0.0638`) queda bajo el umbral serializado (`0.75`), una limitación predictiva y no un error de integración.
- **Reproducibilidad**: el README documenta instalación con Python 3.12, comandos de escaneo y ejecución de pruebas con rutas de ejemplo portables.

---

## 2. Matriz de Trazabilidad Viva

| Req / Condición | Estado | Módulos / Artefactos Reales | Pruebas (`pytest`) | Evidencia Verificada |
| :--- | :---: | :--- | :--- | :--- |
| **RF01 / CA02** | **Aprobado** | `scripts/build_sample_dataset.py`, `scripts/audit_sample_dataset.py`, `src/vulnminer/data/controlled_cases.py`, `src/vulnminer/ml/splitting.py`, `data/processed/dataset_v1.csv`, `docs/DICCIONARIO_DATOS.md` | `tests/test_sample_dataset.py` (7 tests PASSED) | 724 registros, 278 familias disjuntas (`Jaccard < 0.55`), 0 fugas léxicas |
| **RF02 / CA01** | **Aprobado** | `notebooks/01_sample.ipynb`–`05_assess.ipynb`, `docs/figuras/`, `docs/EXPLORE_CONCLUSIONES.md`, `docs/aprendizaje/01_Sample.md`–`06_CLI.md`, `docs/INFORME_TECNICO.md` | Suite completa ejecutada el 2026-11-30 (`30 passed, 1 fallo predictivo`) | Cinco fases SEMMA + integración CLI documentadas y verificadas; informe técnico cubre problema, método, arquitectura, experimentos, resultados, límites y conclusiones |
| **RF03 / CA03** | **Implementado y documentado (Model)** | `src/vulnminer/ml/training.py`, `scripts/run_model_training.py`, `notebooks/04_model.ipynb`, `docs/aprendizaje/04_Model.md`, `artifacts/model.joblib`, `artifacts/model_metadata.json`, `artifacts/model_metrics_val.json` | `tests/test_model_training.py` (2 passed; 1 integración con expectativa predictiva fallida) | Diez experimentos de Regresión Logística y Random Forest OvR; selección en `val`: F1 macro optimizado `0.7702`; notebook 25 celdas/8 ejecutadas; cuatro figuras a 300 DPI; modelo/pipeline serializados |
| **RF04** | **Implementado y verificado (Modify)** | `src/vulnminer/features/` (`code_tokenizer.py`, `static_extractor.py`, `dataset_cleaner.py`, `label_encoder.py`, `pipeline_builder.py`) | `tests/test_modify_pipeline.py` (7 tests PASSED) | 26 señales estáticas + 3000 TF-IDF = 3026 features; `fit()` exclusivo en `train` |
| **RF05 / CA08** | **Aprobado** | `src/vulnminer/catalog/owasp_catalog.py`, `src/vulnminer/ml/inference.py`, `src/vulnminer/reporting/report_builder.py` | `tests/test_fase0b_base.py`, `tests/test_cli_integration.py` | Catálogo de 20 categorías (`12 Evaluada`: 7 OWASP 2025 + 5 API 2023; `8 No evaluada`) integrado en inferencia y reportes |
| **RF06 / CA06** | **Aprobado** | `src/vulnminer/discovery/project_scanner.py`, `src/vulnminer/discovery/code_segmenter.py` | `tests/test_cli_integration.py` (3 tests PASSED) | Descubrimiento multi-servicio y omisión trazable de archivos inválidos; prueba con 3 servicios |
| **RF07 / CA04 / CA05** | **Aprobado** | `pyproject.toml`, `requirements.txt`, `src/vulnminer/cli/main.py`, `src/vulnminer/ml/inference.py`, `docs/GUIA_DEMOSTRACION.md` | `tests/test_fase0b_base.py`, `tests/test_cli_integration.py` (3 passed; ejecución de guía verificada) | `vulnminer scan <target> --standards ... --format ... --output ...` sin reentrenar; E2E cubre 5 categorías OWASP y 4 API |
| **RF08 / CA07** | **Aprobado** | `src/vulnminer/domain/models.py`, `src/vulnminer/ml/inference.py` | `tests/test_fase0b_base.py`, `tests/test_cli_integration.py` | `Finding` con los 13+ campos mínimos (servicio, archivo, línea, evidencia, CWE, confianza, severidad, remediación, estado) |
| **RF09 / CA09** | **Aprobado** | `src/vulnminer/reporting/report_builder.py`, `src/vulnminer/reporting/exporters.py`, `docs/GUIA_DEMOSTRACION.md` | `tests/test_cli_integration.py` (3 tests PASSED) | Exportación consola, `analisis.json` y `analisis.html` (Jinja2 con autoescape) por microservicio y categoría OWASP |
| **RF10 / CA10** | **Aprobado (Assess + E2E CLI)** | `src/vulnminer/ml/evaluation.py`, `scripts/run_model_assessment.py`, `notebooks/05_assess.ipynb`, `artifacts/model_metrics_test.json`, `tests/test_cli_integration.py`, `docs/GUIA_DEMOSTRACION.md` | Prueba unitaria de métricas/matrices (1 passed); `tests/test_cli_integration.py` (3 passed); suite completa (`30 passed, 1 fallo predictivo`) | Métricas en `test`, 12 matrices individuales, errores, límites y validación E2E CLI en fixtures sintéticos; generalización en repositorios externos reales no evaluada |

### Trazabilidad explícita de notebooks frente al PDF

| Requisito del PDF | Sección | Archivo / entregable | Evidencia comprobada | Estado |
| :--- | :---: | :--- | :--- | :---: |
| Identificar repositorios públicos con ejemplos vulnerables y seguros | 7.1, Actividad 1 | `notebooks/01_sample.ipynb`, `data/processed/sources_manifest.json` | 4 fuentes con URL/referencia, licencia, commit y conteos de extracción/retención | Cumplido |
| Seleccionar fragmentos de código/configuración de aplicaciones y API | 7.1, Actividad 2 | `scripts/build_sample_dataset.py`, `data/processed/dataset_v1.csv` | Benchmark estratificado, unidades VAmPI seleccionadas y casos controlados | Cumplido |
| Registrar lenguaje, procedencia, tipo de vulnerabilidad y categoría | 7.1, Actividad 3 | `data/processed/dataset_v1.csv`, `docs/DICCIONARIO_DATOS.md` | 21 columnas reales, incluyendo lenguaje, origen, CWE y etiquetas OWASP | Cumplido |
| Construir dataset etiquetado vulnerable/no vulnerable | 7.1, Actividad 4 | `data/processed/dataset_v1.csv` | 724 registros: 393 positivos y 331 controles | Cumplido |
| Documentar correspondencia CWE–OWASP | 7.1, Actividad 5 | `data/processed/cwe_owasp_mapping.csv` | 25 correspondencias con referencias CWE/OWASP; ejemplos CWE-639 y CWE-918 visibles | Cumplido |
| Separar train/val/test evitando duplicados y fugas | 7.1, Actividad 6 | `notebooks/01_sample.ipynb`, `src/vulnminer/ml/splitting.py`, `tests/test_sample_dataset.py` | 498/112/114; cero hash/familia/origen compartidos; Jaccard máximo 0.5492 | Cumplido según auditoría |
| Dataset ≥500, ≥100 controles; recomendación aproximada 70/15/15 | 7.1, Condiciones mínimas | CSVs de Sample y `sources_manifest.json` | 724 filas; 331 controles; 68.78%/15.47%/15.75% | Cumplido |
| Entregar dataset, diccionario, fuentes, justificación y tabla CWE–OWASP | 7.1, Entregables | CSV, `docs/DICCIONARIO_DATOS.md`, manifiesto, script y mapping CSV | Archivos presentes y analizados en el notebook ejecutado | Cumplido |
| Describir clases, categorías y frecuencias, incluidos extremos y categorías menos representadas | 7.2, Actividades 1–3 | `notebooks/02_explore.ipynb`, `docs/figuras/explore/01_distribucion_categorias_owasp.png`, `02_vulnerables_vs_no_vulnerables.png` | Tablas de conteos y gráfico; train = 262/236, 12 categorías; mayor 93 y menor 12 | Cumplido |
| Analizar lenguajes y atributos de fragmentos (longitud y patrones sintácticos) | 7.2, Actividades 4–5 | `notebooks/02_explore.ipynb`, figuras `03_registros_por_lenguaje.png`, `04_frecuencia_patrones_sintacticos.png`, `06_histograma_lineas.png`, `07_histograma_caracteres.png` | Conteos por lenguaje/clase, estadísticas por longitud y 10/10 patrones en ambas clases | Cumplido |
| Examinar duplicados, valores faltantes e inconsistencias | 7.2, Actividad 6 | `notebooks/02_explore.ipynb`, `docs/figuras/explore/explore_summary.json` | NaN, vacíos, duplicados exactos/cercanos residuales e inconsistencias reportan cero en train | Cumplido |
| Presentar las cinco visualizaciones mínimas y conclusiones de calidad/representatividad | 7.2, Actividad 7 y Entregables | `notebooks/02_explore.ipynb`, `docs/figuras/explore/`, `docs/EXPLORE_CONCLUSIONES.md`, `docs/aprendizaje/02_Explore.md` | Cinco gráficos mínimos más dos histogramas; siete PNG verificados a 300 DPI; `pytest tests/test_explore_artifacts.py -q` (3 passed) | Cumplido |
| Limpiar duplicados/incompletos/inconsistentes y normalizar datos/etiquetas | 7.3, Actividades 1–2 | `notebooks/03_modify.ipynb`, `src/vulnminer/features/dataset_cleaner.py`, `label_encoder.py` | Reproducción train/val/test sin filas eliminadas; vectores `498/112/114 × 12` | Cumplido |
| Tokenizar código y extraer características de seguridad | 7.3, Actividades 3–4 y Características sugeridas | `notebooks/03_modify.ipynb`, `code_tokenizer.py`, `static_extractor.py` | Ejemplo real antes/después; tokenizador conserva símbolos; 26 señales numéricas sin asignar etiquetas OWASP | Cumplido como extractor complementario |
| Construir TF-IDF y matriz numérica híbrida | 7.3, Actividad 5 y Entregables | `pipeline_builder.py`, `feature_dictionary.csv`, `X_*.npz`, `notebooks/03_modify.ipynb` | 3000 TF-IDF + 26 estáticas; matrices `(498,3026)`, `(112,3026)`, `(114,3026)`; identidad verificada contra artefactos | Cumplido |
| Tratar desbalance cuando resulte necesario | 7.3, Actividad 6 | `class_weights_train.csv`, `notebooks/03_modify.ipynb`, figuras `01_desbalance_clases_modify.png` y `05_ratio_desbalance_modify.png` | Razón negativo/positivo `4.35`–`40.50`; pesos documentados para uso en Model, sin remuestreo artificial | Cumplido |
| Conservar independencia de train/val/test; entregar scripts/pipeline/matriz/justificación | 7.3, Actividad 7 y Entregables | `scripts/run_modify_pipeline.py`, artefactos `.joblib`, `X_*/y_*`, `notebooks/03_modify.ipynb`, `docs/aprendizaje/03_Modify.md` | Cero overlaps de hash/origen/familia; Jaccard máximo `0.5492`; seis PNG individuales a 300 DPI; `pytest tests/test_modify_pipeline.py -q` (7 passed) | Cumplido |
| Seleccionar dos algoritmos, entrenar y ajustar hiperparámetros con validación | 7.4, Actividades 1–3 | `src/vulnminer/ml/training.py`, `scripts/run_model_training.py`, `notebooks/04_model.ipynb` | Diez experimentos Logistic Regression/Random Forest OvR; ajuste/selección en `val`; notebook no reentrena ni carga `test` | Cumplido |
| Comparar desempeño y asignar etiquetas OWASP | 7.4, Actividades 4–5 | `artifacts/model_metrics_val.json`, `model_comparison_val.csv`, `per_class_metrics_val.csv`, `notebooks/04_model.ipynb` | F1 macro/micro, Hamming Loss y métricas por clase; 12 umbrales guardados; cuatro gráficos individuales a 300 DPI | Cumplido |
| Seleccionar con justificación; serializar modelo y pipeline | 7.4, Actividades 6–7 y Entregables | `model_metadata.json`, `artifacts/model.joblib`, `artifacts/feature_pipeline.joblib`, `docs/aprendizaje/04_Model.md` | `logreg_balanced_C5.0`; F1 macro `0.7702`, criterio y umbrales en `val`; inferencia serializada verificada; 2 pruebas pasan y 1 limitación predictiva queda documentada | Cumplido con limitación predictiva documentada |
| Evaluar con conjunto de prueba independiente y calcular métricas | 7.5, Actividades 1–2 y Métricas obligatorias | `artifacts/model_metrics_test.json`, `notebooks/05_assess.ipynb`, `per_class_metrics_test.csv` | 114 filas `test`; Precision/Recall/F1 macro-micro y Hamming Loss; métricas de test conservadas y comparadas con `val` | Cumplido |
| Elaborar matrices, analizar FP/FN y evaluar categorías OWASP | 7.5, Actividades 3–5 y Entregables | `confusion_matrices_test.csv`, `error_analysis_test.csv`, `docs/figuras/assess/`, `docs/aprendizaje/05_Assess.md` | 12 matrices 2×2 individuales; 27 FP y 23 FN; tablas por clase y barras de aciertos/errores; 18 PNG a 300 DPI | Cumplido |
| Identificar generalización/sobreajuste y probar CLI en proyectos no usados en entrenamiento | 7.5, Actividades 6–7 | `notebooks/05_assess.ipynb`, `tests/test_model_assessment.py`, `tests/test_cli_integration.py` | Brecha val-test documentada sin atribuir causalidad; prueba unitaria (1 passed), E2E (3 passed) sobre fixtures sintéticos; repositorios externos reales no evaluados | Cumplido con alcance delimitado |

---

## 3. Pendientes
- [x] **Ejecutar** `notebooks/03_modify.ipynb` y generar gráficos en `docs/figuras/modify/`.
- [x] **Limpiar** scripts temporales `scripts/_patch_regex.py` y `scripts/_test_regex.py` y verificar `.gitignore` antes del commit.
- [x] **Primer commit Git** — respaldar todo el trabajo verificado de Fases 0–3.
- [x] **Fase 4: Model** — notebook ejecutado, guía visual y trazabilidad actualizadas; 25/26 pruebas pasan. La expectativa de predicción A05 del caso SQL/f-string no coincide con la probabilidad/umbral del modelo y se documentó sin alterar test ni umbrales.
- [x] **Fase 5: Assess** — Evaluación con test independiente, notebook ejecutado, métricas/figuras/análisis de errores exportados y guía visual completada. Los umbrales permanecen congelados; los proyectos externos se validarán al existir CLI.
- [x] **Fase 6: CLI completa** — Implementados `src/vulnminer/discovery/`, `src/vulnminer/ml/inference.py`, `src/vulnminer/reporting/`, CLI `vulnminer scan`, pruebas E2E (`tests/test_cli_integration.py`), `README.md` y `docs/aprendizaje/06_CLI.md`.
- [x] **Revisión notebook Sample** — `notebooks/01_sample.ipynb` ejecutado con outputs preservados; guía, figuras, trazabilidad PDF 7.1 y commit local actualizados.
- [x] **Revisión notebook Explore** — `notebooks/02_explore.ipynb` ejecutado con outputs; siete figuras a 300 DPI; guía, conclusiones, pruebas y trazabilidad PDF 7.2 actualizadas; commit local individual.
- [x] **Revisión notebook Modify** — `notebooks/03_modify.ipynb` ejecutado con outputs; 17 celdas de código, seis figuras a 300 DPI, guía y trazabilidad PDF 7.3 actualizadas; validación focal `7 passed`.
- [x] **Revisión notebook Model** — `notebooks/04_model.ipynb` organizado por actividades 7.4 y ejecutado (8 celdas de código); cuatro figuras a 300 DPI; guía y trazabilidad actualizadas; prueba focal `2 passed, 1 fallo predictivo documentado`.
- [x] **Revisión notebook Assess** — `notebooks/05_assess.ipynb` ejecutado (10 celdas de código); métricas preexistentes preservadas; 12 matrices individuales y 18 PNG a 300 DPI; guía y trazabilidad PDF 7.5 actualizadas; pruebas unitarias/E2E `1 + 3 passed`.
- [x] **Informe técnico final** — `docs/INFORME_TECNICO.md` redactado con las cinco fases, arquitectura, dataset, métricas reales, CLI, limitaciones, conclusiones, citas verificables y las 40 figuras exportadas. Se comprobó la suite completa: `30 passed, 1 failed` por la expectativa predictiva A05 ya documentada; no se modificaron modelo, umbrales, prueba ni `artifacts/model_metrics_test.json`.
- [x] **Guía de demostración** — `docs/GUIA_DEMOSTRACION.md`; se verificó la ayuda CLI, E2E (`3 passed`) y escaneos reales en los fixtures vulnerable, benigno y SQL/f-string limitante. No se añadieron funcionalidades ni archivos al producto.

## 4. Trazabilidad del informe técnico final (PDF, Entregable 9.7)

| Requisito exacto | Sección del informe | Evidencia enlazada | Estado |
|---|---|---|---|
| Describir el problema | 1 | Contexto de microservicios, objetivo y pregunta orientadora del PDF | Cumplido |
| Describir la metodología | 3 y 6 | Notebooks ejecutados 01–05 y métricas/artefactos conservados | Cumplido |
| Describir la arquitectura | 4 y 8 | Módulos `src/vulnminer/`, pipeline y flujo CLI | Cumplido |
| Describir experimentos | 6.3 | Diez experimentos reales de `model_metrics_val.json` | Cumplido |
| Presentar resultados | 5–8 | Manifiesto, métricas de val/test, errores, E2E y figuras individuales | Cumplido |
| Describir limitaciones | 7.4 y 9 | Métricas por clase, soporte reducido, brecha val-test y demo externa pendiente | Cumplido |
| Presentar conclusiones | 10 | Conclusiones delimitadas a la evidencia disponible | Cumplido |
| Incluir citas/referencias verificables | 12 | PDF, OWASP, repositorios con commits fijados, MITRE CWE y documentación scikit-learn | Cumplido; el PDF no fija un estilo bibliográfico |
| Incorporar figuras ejecutadas | 5.4, 6.1–6.3 y 7 | 40 PNG reales bajo `docs/figuras/{sample,explore,modify,model,assess}/` | Cumplido |

**Límite documental:** no se encontró `docs/AUDITORIA_FINAL.md` ni una matriz de trazabilidad
independiente. El informe cita la matriz vigente de este archivo y evidencia primaria disponible;
no atribuye información al documento ausente. La demostración sobre un proyecto desconocido
proporcionado por el docente (Entregable 9, punto 8) permanece pendiente de contar con ese proyecto.

## 5. Trazabilidad de la guía de demostración

| Evidencia ejecutada | Resultado |
|---|---|
| `.\.venv\Scripts\vulnminer.exe --help` y `scan --help` | Comandos y opciones disponibles verificados. |
| `.\.venv\Scripts\pytest.exe tests\test_cli_integration.py -v` | `3 passed in 3.30s`. |
| Fixture vulnerable por CLI | 3 servicios, 7 archivos, 7 hallazgos potenciales, 0 confirmados; cinco categorías OWASP y cuatro API. |
| Fixture benigno por CLI | 1 servicio, 2 archivos; falso positivo A03/API4 desde `requirements.txt`. |
| SQL/f-string por CLI | A05 no emitida; se emitieron API4/API8. En la prueba de artefacto la probabilidad A05 fue `0.0638`, bajo el umbral `0.75`. |

## 6. Reentrenamiento v2 — Proyecto Integrador Parcial II (2026-12-14)

| Trabajo | Resultado real |
|---|---|
| Soporte TypeScript (`Language.TYPESCRIPT`, `.ts/.tsx`, `package.json`, `.npmrc`) | Discovery, segmentación por método y 26 señales estáticas extendidas |
| Nuevos casos controlados | +62 TS núcleo, +64 TS plataforma, +66 inyección, +94 y +83 de línea base no vulnerable |
| Dataset v2 | 1 200 → 1 093 registros tras deduplicar (train 758 / val 165 / test 170) |
| Selección y umbrales | CV agrupada de 5 folds sobre train+val, umbrales F0.5 out-of-fold |
| CLI para CI | `--diff`, `--exclude`, `--changed-files`, `--commit`, `--fail-on`; exit codes 0/1/2 |
| Test v2 | Precisión micro 0.813, F1 micro 0.693, Hamming 0.0265 |
| Estabilidad (5 semillas, mismo test y receta) | F1 micro 0.602 ± 0.068 (datos v1) vs 0.675 ± 0.069 (datos v2); v2 gana en 5/5 |
| Código real externo (SecureShop) | Java+Python: 32 → 10 hallazgos ≥ Media (−69 %); TS ahora analizado |
| Pruebas | `pytest`: 47 passed (incluida la prueba A05 que fallaba en v1) |

Detalle: `docs/REENTRENAMIENTO_V2_TYPESCRIPT.md`.