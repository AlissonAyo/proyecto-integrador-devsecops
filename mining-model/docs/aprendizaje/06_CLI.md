# Fase 6: Integración CLI y Reportes — Guía visual de estudio
> VulnMiner · SEMMA · Desarrollo de Software Seguro · ESPE

---

## Propósito de la Fase 6

Integrar el pipeline y el modelo serializado en una herramienta CLI capaz de analizar cualquier repositorio de microservicios sin reentrenar.

```mermaid
flowchart LR
    A["Directorio raíz"] --> B["Discovery (RF06)"]
    B --> C["Segmentación AST / ventanas (RF08)"]
    C --> D["feature_pipeline.transform()"]
    D --> E["model.predict_proba() + umbrales"]
    E --> F["Hallazgos potenciales (13 campos)"]
    F --> G["Consola + analisis.json + analisis.html"]
```

**Regla de oro:** en producción CLI **nunca** se ejecuta `fit()`. Solo se cargan los artefactos congelados de `artifacts/`.

---

## 1. Descubrimiento automático de microservicios (RF06)

1. **¿Qué es?** El proceso que recorre el directorio raíz para identificar microservicios, lenguajes y manifiestos.
2. **¿Para qué sirve?** Agrupa cada archivo bajo su microservicio real (`auth-service`, `order-service`, `root-infra`) y filtra carpetas irrelevantes (`.git`, `.venv`, `node_modules`).
3. **¿Cómo funciona?** Inspecciona subdirectorios buscando archivos `.py`, `.java` y manifiestos (`pom.xml`, `requirements.txt`, `Dockerfile`, `application.yml`).
4. **¿Dónde lo utilizamos en VulnMiner?** En `src/vulnminer/discovery/project_scanner.py` (`discover_project`).
5. **¿Con qué conocimiento previo puedo relacionarlo?** Como un *Project Explorer* de IDE o un escáner de módulos Maven/FastAPI.
6. **¿Qué podría preguntarme el docente?** ¿Cómo distingue VulnMiner un proyecto multi-servicio de un repositorio monolítico o con archivos de infraestructura en la raíz?

---

## 2. Segmentación de código y localización de evidencia (RF08)

1. **¿Qué es?** Dividir cada archivo en unidades lógicas (`CodeUnit`) con `start_line` y `end_line`.
2. **¿Para qué sirve?** El modelo fue entrenado con fragmentos de ~35 líneas en promedio, no con archivos completos de 1000 líneas.
3. **¿Cómo funciona?** Para Python usa `ast.parse` para extraer funciones; para Java/configuración usa ventanas de líneas con solapamiento.
4. **¿Dónde lo utilizamos en VulnMiner?** En `src/vulnminer/discovery/code_segmenter.py` (`segment_file`) y `src/vulnminer/ml/inference.py` (`_locate_evidence_and_cwe`).
5. **¿Con qué conocimiento previo puedo relacionarlo?** Como paginar una consulta grande o usar un *AST* en compiladores.
6. **¿Qué podría preguntarme el docente?** ¿Por qué usamos regex solo como localizador de línea tras la predicción y no como clasificador principal?

---

## 3. Inferencia sin reentrenamiento y umbrales calibrados

1. **¿Qué es?** Cargar `feature_pipeline.joblib`, `model.joblib` y `model_metadata.json` para predecir sobre código nuevo.
2. **¿Para qué sirve?** Garantiza reproducibilidad, rapidez en CLI y respeta la separación estricta entre entrenamiento (SEMMA) y uso operativo.
3. **¿Cómo funciona?** Transforma cada `CodeUnit` a matriz dispersa (`3026` features), obtiene probabilidades por clase y aplica los 12 umbrales guardados en `model_metadata.json`.
4. **¿Dónde lo utilizamos en VulnMiner?** En `src/vulnminer/ml/inference.py` (`load_model_bundle` e `infer_findings`), reutilizando `predict_with_artifacts`.
5. **¿Con qué conocimiento previo puedo relacionarlo?** Como cargar un modelo compilado o pesos entrenados en producción para servir predicciones.
6. **¿Qué podría preguntarme el docente?** ¿Qué ocurre si un fragmento tiene probabilidad moderada (`>= 0.35`) pero no supera ningún umbral? Respuesta: se marca como `Pendiente de revision` sin asignar categoría arbitraria.

### Ejemplo de entrada → procesamiento → salida (Ejemplo didáctico)

| Entrada (`CodeUnit`) | Procesamiento ML | Salida (`Finding`) |
| :--- | :--- | :--- |
| `jwt.decode(token, options={"verify_signature": False})` | `transform()` → `predict_proba()` → umbral `API2:2023 = 0.65` | `A07:2025` / `API2:2023`, severidad `Alta`, estado `Requiere verificacion` |

---

## 4. Hallazgos potenciales vs. vulnerabilidades confirmadas

| Concepto | Significado en VulnMiner | Estado en el reporte |
| :--- | :--- | :--- |
| **Hallazgo potencial** | Patrón detectado probabilísticamente por el modelo ML | `Requiere verificacion` / `Pendiente de revision` |
| **Vulnerabilidad confirmada** | Explotabilidad validada por revisión humana o prueba dinámica | `0` automáticas (`Confirmada` solo tras auditoría) |
| **Confianza del modelo** | Probabilidad `predict_proba` del clasificador (`0.0` a `1.0`) | **Nunca** define la severidad técnica |
| **Severidad estimada** | Impacto de negocio/técnico de la categoría OWASP en catálogo | `Critica`, `Alta`, `Media`, `Baja`, `Informativa` |

### Analogía

Un detector de metales en el aeropuerto emite una **alerta potencial** (requiere revisión manual del guardia); que no suene tampoco **garantiza** al 100% que no exista ningún riesgo.

---

## 5. Reportes estructurados y manejo de archivos inválidos (RF09)

1. **¿Qué es?** La exportación de resultados en consola, JSON (`analisis.json`) y HTML (`analisis.html` con Jinja2).
2. **¿Para qué sirve?** Permite inspeccionar hallazgos por microservicio, por categoría OWASP (incluyendo las 8 `No evaluada`) y auditar archivos omitidos.
3. **¿Cómo funciona?** `HtmlReportExporter` usa `autoescape=True` en Jinja2 para evitar XSS al renderizar fragmentos de código fuente en el navegador.
4. **¿Dónde lo utilizamos en VulnMiner?** En `src/vulnminer/reporting/report_builder.py` y `src/vulnminer/reporting/exporters.py`.
5. **¿Con qué conocimiento previo puedo relacionarlo?** Como vistas MVC con plantillas Jinja2 y serialización JSON en APIs REST.
6. **¿Qué podría preguntarme el docente?** ¿Cómo maneja VulnMiner archivos binarios, vacíos o con codificación corrupta sin detener el análisis?

---

## 6. Resultados reales verificados (Pruebas E2E)

- **Suite de integración CLI (`tests/test_cli_integration.py`)**: `3/3 PASSED`.
  - Proyecto vulnerable sintético: detectó `3` microservicios, analizó `7` archivos y emitió `7` hallazgos potenciales, ninguno confirmado. La salida incluyó `5` categorías OWASP 2025 (`A01`, `A02`, `A03`, `A07`, `A08`) y `4` API 2023 (`API1`, `API2`, `API4`, `API8`), cumpliendo la demostración funcional mínima.
  - Proyecto benigno sintético: terminó correctamente, pero produjo `1` hallazgo potencial (`API4:2023`), observado como falso positivo en este ejemplo. Incluyó la advertencia de que cero hallazgos no garantiza seguridad.
  - Entradas inválidas: rechazó rutas y opciones inválidas (código `2`), notificó artefactos ausentes (código `1`) y omitió tres archivos vacíos, binarios o con UTF-8 inválido, con trazabilidad en `archivos_omitidos`.
  - Ambos proyectos reportaron `0` vulnerabilidades confirmadas. La inferencia conserva el clasificador y los umbrales de validación.
- **Suite completa**: `30 passed, 1 failed` de `31`. El único fallo preexistente es la expectativa A05 del test de Model; permanece intacto y se explica por la limitación predictiva documentada en `docs/PROGRESO.md`.

---

## 7. Ejercicios prácticos

1. **Ejercicio 1**: Ejecuta `vulnminer scan` sobre un proyecto propio con `--standards owasp2025` y luego con `--standards api2023`, y compara cómo cambia `cobertura_owasp` en `analisis.json`.
2. **Ejercicio 2**: Agrega un archivo binario `.py` con bytes nulos (`\x00`) en un proyecto de prueba y verifica que aparezca en la sección *Archivos Omitidos o Inválidos* de `analisis.html`.

---

## 8. Preguntas de defensa oral (Básico → Avanzado)

1. *(Básico)* ¿Por qué `vulnminer scan` no vuelve a entrenar el modelo al analizar un proyecto nuevo?
2. *(Básico)* ¿Cuál es la diferencia entre `confianza_modelo` y `severidad_estimada` en un hallazgo?
3. *(Intermedio)* ¿Por qué la CLI segmenta los archivos por funciones o ventanas antes de pasarlos a `feature_pipeline.transform()`?
4. *(Intermedio)* Si una ejecución termina con `0` hallazgos potenciales, ¿podemos afirmar que el microservicio es seguro? Justifica con métricas reales de Assess y el catálogo OWASP.
5. *(Avanzado)* ¿Cómo cumple VulnMiner la restricción del laboratorio de no basar la clasificación únicamente en regex, pero sí usarlas de forma complementaria en la CLI?
