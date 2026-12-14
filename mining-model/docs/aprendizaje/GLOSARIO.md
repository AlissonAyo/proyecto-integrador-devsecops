# Glosario Visual de VulnMiner

> Este glosario crece fase a fase. Cada término se conecta con conocimientos de Ingeniería en Software.

---

## Fundamentos y Entorno (Fase 0B)

| Término | Definición corta (≤ 2 líneas) | Equivalente que ya conoces | Uso en VulnMiner |
| :--- | :--- | :--- | :--- |
| **Entorno virtual (`.venv`)** | Carpeta aislada con su propio Python y librerías para un proyecto. | Como dependencias locales de un proyecto en Maven (`pom.xml`) sin tocar el sistema global. | Aísla Python 3.12, `scikit-learn`, `pandas`, `jinja2` y `pytest`. |
| **Repositorio Git local** | Historial versionado de cambios del proyecto en tu computadora. | Guardado de versiones/checkpoints del código en `.git/`. | Cumple el Entregable 1 del PDF y registra cada fase SEMMA. |
| **Instalación editable (`pip install -e .`)** | Registra tu paquete local en `.venv` apuntando directo a `src/`. | Enlazar un módulo local para probar cambios sin reinstalar. | Permite ejecutar el comando `vulnminer` desde cualquier carpeta. |
| **CLI (*Command Line Interface*)** | Aplicación que se ejecuta mediante comandos y banderas en terminal. | Igual que `git status` o `uvicorn main:app`. | Ejecuta `vulnminer scan .` sobre proyectos de microservicios. |
| **Prueba unitaria (`pytest`)** | Código automático que verifica que una función cumple su contrato. | Similar a JUnit en Java. | Verifica el catálogo OWASP, integridad del dataset y cero fuga de datos. |

---

## Minería de Datos, ML y Seguridad (Fase 1: Sample)

| Término | Definición corta (≤ 2 líneas) | Equivalente que ya conoces | Uso en VulnMiner |
| :--- | :--- | :--- | :--- |
| **Minería de datos** | Proceso estructurado para descubrir patrones útiles en conjuntos de datos. | Consultas + estadística + ML sobre datos históricos. | Detectar patrones de vulnerabilidades en código y configuraciones. |
| **Inteligencia Artificial (IA)** | Campo amplio que busca que sistemas realicen tareas inteligentes. | Categoría padre que incluye reglas, búsqueda, ML y deep learning. | En `VulnMiner` usamos ML clásico supervisado (**NO** LLMs). |
| **Machine Learning (ML)** | Subcampo de IA donde algoritmos aprenden patrones a partir de ejemplos. | En lugar de escribir 500 `if/else`, el algoritmo ajusta parámetros con datos. | Clasificar fragmentos de código y configuraciones como vulnerables o seguros. |
| **Aprendizaje supervisado** | Entrenamiento usando ejemplos que ya tienen su respuesta correcta (etiqueta). | Estudiar con un banco de preguntas que trae el solucionario. | Entrenar Regresión Logística y Random Forest con código etiquetado. |
| **Metodología SEMMA** | Ciclo de 5 fases: *Sample, Explore, Modify, Model, Assess*. | Un proceso disciplinado por etapas, similar a un ciclo de vida de software. | Estructura obligatoria de datos, notebooks y scripts del Laboratorio 1. |
| **Dataset** | Colección estructurada de ejemplos usada para analizar y entrenar. | Una tabla de base de datos relacional (`CSV` / `DataFrame`). | `data/processed/dataset_v1.csv` y sus particiones `train`/`val`/`test`. |
| **Registros y columnas** | Cada fila es una observación (fragmento) y cada columna un atributo. | Filas y columnas de una tabla SQL o instancias y atributos de una clase POO. | Cada fila es un fragmento Java/Python/Config con sus metadatos y etiquetas. |
| **Características (*Features*, $X$)** | Variables de entrada que describen cada registro para el modelo. | Atributos de entrada de un objeto (`user.age`, `code.length`). | Tokens `TF-IDF` y señales estáticas del código. |
| **Etiquetas (*Labels*, $y$)** | Respuesta objetivo que el modelo debe aprender a predecir. | Campo resultado o clase esperada en un test. | `is_vulnerable` y categorías OWASP 2025 / API 2023. |
| **Clasificación binaria** | Decide entre exactamente 2 clases excluyentes (Sí / No). | Un `boolean` (`true` / `false`). | Determinar si un fragmento es vulnerable (`1`) o no vulnerable (`0`). |
| **Clasificación multiclase** | Elige **una sola** clase entre 3 o más opciones excluyentes. | Un `enum` con un único valor por objeto. | Ejemplo didáctico: clasificar el lenguaje (`java`, `python` o `config`). |
| **Clasificación multietiqueta** | Asigna **cero, una o varias** etiquetas a la vez a un mismo ejemplo. | Un `set[str]` o lista de tags de un mismo registro. | Asignar simultáneamente `A01:2025` y `API1:2023` a un mismo endpoint. |
| **Vulnerabilidad de software** | Debilidad en código o configuración explotable por un atacante. | Un bug con impacto directo en confidencialidad, integridad o disponibilidad. | SQLi, BOLA, SSRF, secretos hardcodeados, CORS abierto, etc. |
| **OWASP** | Organización abierta que publica estándares de riesgos web y API. | Marco de referencia estándar de la industria AppSec. | Catálogo oficial de 20 categorías (`OWASP Top 10:2025` y `API 2023`). |
| **CWE** | Catálogo técnico numerado de debilidades concretas de software. | Códigos de diagnóstico específicos (ej. `CWE-89` = SQL Injection). | Puente verificable `CWE ↔ OWASP` para etiquetar datos con rigor. |
| **Train / Val / Test** | Tres conjuntos separados para entrenar, ajustar y evaluar al final. | Clases, simulacro de examen y examen final inédito. | Partición `70% / 15% / 15%` independiente por grupo de origen. |
| **Muestreo (*Sampling*)** | Selección controlada y representativa de datos desde fuentes reales. | Tomar muestras representativas de distintos servicios en producción. | Selección balanceada de fuentes públicas + casos controlados. |
| **Fuga de datos (*Data Leakage*)** | Filtración de información de `test` hacia el entrenamiento. | Estudiar con las preguntas exactas del examen final. | Evitada deduplicando y agrupando familias con `Union-Find` antes de dividir. |
| **Fuga léxica de etiquetas** | Palabras artificiales en nombres/comentarios que delatan la clase (`_safe`, `/sqli-00/`). | Poner `(RESPUESTA CORRECTA)` al lado de una opción del examen. | Neutralizada en `build_sample_dataset.py` y verificada con `pytest`. |
| **Familia de código (`Union-Find`)** | Conjunto conexo de fragmentos que provienen del mismo servicio o comparten `>= 55%` de 4-gramas. | Componentes conexas en estructuras de datos / grafos. | **278 familias** disjuntas (`source_group`) que nunca se parten entre splits. |
| **Representada vs. Evaluada** | *Representada* = tiene ejemplos en Sample; *Evaluada* = su detección ya se midió en *Assess*. | Tener casos escritos vs. haber ejecutado y aprobado el test suite. | `DatasetCoverageStatus.REPRESENTADA` vs `CategoryEvaluationStatus.PENDIENTE_ASSESS`. |
| **Trazabilidad** | Capacidad de rastrear cada dato y resultado hasta su fuente original. | Auditoría o `git blame` de cada registro y requerimiento. | `sources_manifest.json`, `source_url`, `cwe_id` y matriz en `PROGRESO.md`. |

---

## Análisis Exploratorio de Datos (Fase 2: Explore)

| Término | Definición corta (≤ 2 líneas) | Equivalente que ya conoces | Uso en VulnMiner |
| :--- | :--- | :--- | :--- |
| **EDA** | Inspección estadística y visual previa al preprocesamiento y entrenamiento. | Auditar tablas SQL (`COUNT`, `AVG`, `GROUP BY`) antes de programar reportes. | `notebooks/02_explore.ipynb` sobre `train.csv`. |
| **Frecuencia absoluta / relativa** | Conteo exacto de apariciones y porcentaje respecto al total $N$. | `COUNT(*)` y `COUNT(*) * 100.0 / total`. | Distribución de categorías OWASP, lenguajes y patrones. |
| **Media / Mediana / Desv. Estándar** | Promedio aritmético, valor central (percentil 50) y dispersión respecto al promedio. | Promedio, percentil 50 y variabilidad de latencias en una API REST. | Análisis de longitud (`line_count`, `char_count`) para justificar `TF-IDF` L2. |
| **Outlier (IQR)** | Valor atípico fuera de $[Q1 - 1.5\cdot IQR,\; Q3 + 1.5\cdot IQR]$. | Una petición HTTP que tarda 10 s cuando el resto tarda 80 ms. | Detectamos 11 outliers en líneas y 25 en caracteres en `train.csv`. |
| **Imbalance Ratio ($IR$)** | Razón $\max / \min$ entre la clase más frecuente y la menos frecuente. | Desproporción entre casos de prueba de un módulo grande y uno pequeño. | `IR = 7.75x` (`A05:2025` = 93 vs `API7:2023` = 12) en `train.csv`. |
| **Coexistencia de etiquetas** | Frecuencia con la que dos categorías aparecen juntas en el mismo registro. | Relación muchos-a-muchos (N:M) entre estándares de seguridad. | `54` registros en `train.csv` combinan OWASP 2025 y API 2023. |
