# 01 — Fase Sample: Fundamentos de Minería de Datos, ML y Dataset (Visual)

> Material preparado para diapositivas (NotebookLM). Cada `---` separa un bloque visual.
> **Convención**: Distinguimos explícitamente entre *Ejemplo didáctico* y *Dato real de VulnMiner (`dataset_v1.csv`)*.

---

## Mapa de conceptos: IA vs. Machine Learning vs. Minería de Datos

```mermaid
flowchart TB
    IA["Inteligencia Artificial (IA)\nSistemas que resuelven tareas inteligentes"]
    ML["Machine Learning (ML)\nAlgoritmos que aprenden patrones desde datos"]
    SUP["Aprendizaje Supervisado\nAprende con ejemplos etiquetados (X -> y)"]
    DM["Mineria de Datos (SEMMA)\nProceso completo: datos -> patrones -> valor"]

    IA --> ML --> SUP
    DM -. usa .-> ML
```

| Concepto | ¿Qué es? | ¿Dónde está en VulnMiner? | Analogía con lo que conoces |
| :--- | :--- | :--- | :--- |
| **Inteligencia Artificial** | Campo amplio de sistemas inteligentes (reglas, búsqueda, ML, LLMs). | Marco general (**sin LLMs** por regla del laboratorio). | Categoría padre como "Ingeniería de Software". |
| **Machine Learning** | Subcampo de IA donde el sistema aprende reglas a partir de ejemplos. | Clasificación de código y configuraciones con `scikit-learn`. | En vez de escribir 500 `if/else`, ajustas parámetros desde datos. |
| **Minería de Datos** | Proceso completo de extraer conocimiento útil desde datos crudos. | Las 5 fases **SEMMA** desde repositorios hasta el CLI. | Un pipeline ETL completo más análisis estadístico y modelado. |

- **¿Qué podría preguntar el docente?** *¿Por qué `VulnMiner` usa Machine Learning clásico supervisado y no un LLM?* (Porque el PDF prohíbe LLMs, exige trazabilidad estadística reproducible y ejecución local sin APIs externas).

---

## Aprendizaje Supervisado

1. **¿Qué es?** Tipo de ML donde cada ejemplo de entrenamiento trae su entrada ($X$) y su respuesta correcta ($y$).
2. **¿Para qué sirve?** Permite entrenar modelos que predicen etiquetas sobre código nunca antes visto.
3. **¿Cómo funciona?** El algoritmo compara su predicción contra la etiqueta real y ajusta sus pesos para reducir el error.
4. **¿Dónde lo utilizamos en VulnMiner?** En `OneVsRestClassifier` con Regresión Logística y Random Forest usando `train.csv`.
5. **¿Con qué conocimiento previo lo relaciono?** Como estudiar con un banco de ejercicios que incluye el solucionario oficial.
6. **¿Qué podría preguntarme el docente?** *¿Qué pasaría si no tuviéramos etiquetas CWE/OWASP en nuestro dataset?* (No podríamos aplicar aprendizaje supervisado; habría que etiquetar primero o usar técnicas no supervisadas).

```mermaid
flowchart LR
    X["Entrada X\n(Fragmento de codigo)"] --> M["Modelo Supervisado"]
    Y["Etiqueta real y\n(ej. A05:2025)"] -. corrige error .-> M
    M --> P["Prediccion futura\nsobre codigo nuevo"]
```

---

## Metodología SEMMA

1. **¿Qué es?** Metodología de minería de datos de 5 fases: **S**ample, **E**xplore, **M**odify, **M**odel, **A**ssess.
2. **¿Para qué sirve?** Ordena el trabajo científico evitando saltar directo a entrenar sin entender o limpiar los datos.
3. **¿Cómo funciona?** Cada fase entrega artefactos verificados que alimentan a la siguiente.
4. **¿Dónde lo utilizamos en VulnMiner?** En nuestros 5 notebooks (`01_sample.ipynb` a `05_assess.ipynb`) y módulos `src/vulnminer/ml/`.
5. **¿Con qué conocimiento previo lo relaciono?** Como las etapas de un ciclo de vida de software (Requisitos → Diseño → Implementación → Pruebas).
6. **¿Qué podría preguntarme el docente?** *¿Cuál es el objetivo específico de la fase Sample y qué artefactos genera?*

```mermaid
flowchart LR
    S["1. SAMPLE\n(Estamos aqui)\nConstruir dataset"] --> E["2. EXPLORE\nEDA y graficos"]
    E --> MO["3. MODIFY\nTF-IDF + Features"]
    MO --> MD["4. MODEL\nLogReg vs RF"]
    MD --> A["5. ASSESS\nMetricas en test"]
```

---

## Dataset, Registros, Columnas, Características y Etiquetas

```mermaid
flowchart LR
    subgraph TBL["Tabla SQL = Dataset (dataset_v1.csv)"]
        R1["Fila (Registro) = 1 fragmento de codigo"]
        C1["Columnas de entrada (Features X) = code, patrones"]
        C2["Columnas objetivo (Labels y) = is_vulnerable, OWASP"]
    end
```

- **Puente con Bases de Datos y POO**:
  - **Dataset** = Tabla SQL (`724` filas reales en `data/processed/dataset_v1.csv`).
  - **Registro (fila)** = Una instancia de objeto (`VM-0001`).
  - **Columna** = Un campo de la tabla / atributo de la clase (`language`, `cwe_id`, `code`).
  - **Características (*Features*, $X$)** = Atributos de entrada que el modelo "ve" para decidir.
  - **Etiquetas (*Labels*, $y$)** = Respuesta objetivo que el modelo debe aprender a predecir.

> **Dato real de `VulnMiner` (`data/processed/dataset_v1.csv`)**:
> Nuestro dataset tiene **724 registros** y **21 columnas** (`record_id`, `split`, `language`, `cwe_id`, `owasp_2025`, `owasp_api_2023`, `code`, etc.).

---

## Clasificación Binaria vs. Multiclase vs. Multietiqueta

| Tipo | ¿Cuántas etiquetas puede tener 1 registro? | Equivalente en Java / Python | Ejemplo en VulnMiner |
| :--- | :--- | :--- | :--- |
| **Binaria** | Exactamente 1 de 2 opciones (`0` o `1`). | `bool` (`True` / `False`) | ¿Es vulnerable? (`is_vulnerable`: `1` o `0`). |
| **Multiclase** | Exactamente 1 de $K \ge 3$ opciones excluyentes. | `Enum` (`Language.JAVA`) | *Ejemplo didáctico*: elegir si el archivo es `java`, `python` o `config`. |
| **Multietiqueta** | **Cero, una o varias** etiquetas a la vez. | `set[str]` (`{"A01:2025", "API1:2023"}`) | **Dato real**: **80 registros** tienen etiquetas simultáneas de OWASP 2025 y API 2023. |

- **¿Qué podría preguntarme el docente?** *¿Por qué `VulnMiner` necesita clasificación multietiqueta y no solo multiclase?* (Porque el PDF establece que una misma vulnerabilidad en una API REST puede violar simultáneamente `OWASP Top 10:2025` y `OWASP API Security Top 10:2023`, y un fragmento sano tiene el conjunto vacío de etiquetas).

---

## Vulnerabilidades de Software, CWE y OWASP

```mermaid
flowchart LR
    V["Debilidad en el codigo\n(ej. endpoint /orders/{id} sin validar propietario)"] --> CWE["CWE-639\n(Diagnostico tecnico puntual)"]
    CWE --> O25["OWASP Top 10:2025\nA01:2025 (Broken Access Control)"]
    CWE --> API["OWASP API 2023\nAPI1:2023 (BOLA)"]
```

- **Vulnerabilidad de software**: Defecto en código o configuración que un atacante puede explotar para comprometer confidencialidad, integridad o disponibilidad.
- **CWE (*Common Weakness Enumeration*)**: Catálogo numerado de debilidades técnicas concretas (ej. `CWE-89` = SQL Injection, `CWE-918` = SSRF).
- **OWASP**: Estándar de alto nivel que agrupa riesgos prioritarios web (`OWASP Top 10:2025`) y de APIs (`OWASP API Security Top 10:2023`).
- **¿Con qué lo relaciono?** Como en medicina: el código `CWE` es el diagnóstico específico y `OWASP` es la categoría clínica general.
- **¿Qué podría preguntarme el docente?** *¿Por qué mapeamos primero a CWE y luego a OWASP en `cwe_owasp_mapping.csv`?* (Porque las fuentes públicas como OWASP Benchmark etiquetan por CWE; la tabla CWE→OWASP hace el etiquetado auditable y sin subjetividad).

---

## Muestreo (*Sampling*) y Trazabilidad en VulnMiner

1. **¿Qué es el muestreo?** Seleccionar un subconjunto representativo y equilibrado desde fuentes reales.
2. **¿Qué es la trazabilidad?** Poder rastrear cada registro del dataset hasta su repositorio, URL, commit SHA y archivo exacto.
3. **¿Cómo lo implementamos en VulnMiner?** Con `scripts/build_sample_dataset.py`, que registra todo en `data/processed/sources_manifest.json`.

### Datos reales obtenidos en la Fase 1 (`dataset_v1.csv` — Auditado)

| Fuente Real Verificada | Tipo | Licencia | Commit / Referencia | Registros Finales |
| :--- | :--- | :--- | :--- | :---: |
| **OWASP BenchmarkJava v1.2** | `public_benchmark` | GPL-2.0 | `10dfcc54...` | **251** |
| **OWASP BenchmarkPython v0.1** | `public_benchmark` | GPL-3.0 | `f1291485...` | **281** |
| **erev0s/VAmPI** | `public_api_repo` | MIT | `f16052dc...` | **11** |
| **VulnMiner Controlled Cases** | `controlled_case` | Académica ESPE | `controlled_cases.py` | **181** |
| **Total válido (de 831 extraídos, 107 casi duplicados eliminados)** | — | — | — | **724** (`393` vuln / `331` seguros) |

---

## Entrenamiento, Validación, Prueba y Familias de Código (*Union-Find*)

```mermaid
flowchart LR
    ALL["Dataset limpio: 724 registros\n665 origenes -> 278 familias (Union-Find)"] -->|"Jaccard entre splits < 0.55"| TR["Train: 498 (68.8%)\nAprende patrones"]
    ALL -->|"0 familias compartidas"| VA["Val: 112 (15.5%)\nAjusta hiperparametros y umbrales"]
    ALL -->|"0 familias compartidas"| TE["Test: 114 (15.7%)\nExamen final intocable hasta Assess"]
```

- **Analogía con Estructuras de Datos (Grafos / Conjuntos Disjuntos)**:
  - Imagina cada fragmento como un nodo. Si dos fragmentos vienen del mismo microservicio (`origin_unit`) **o** comparten `>= 55%` de sus 4-gramas de tokens (`Jaccard >= 0.55`), trazamos una arista y los unimos con **`Union-Find`**.
  - Así formamos **278 componentes conexas (familias de código)** que viajan **completas** a `train`, `val` o `test`.
- **Tres capas anti-fuga implementadas en `splitting.py` y `build_sample_dataset.py`**:
  1. **Cero pistas léxicas artificiales**: eliminamos `BenchmarkTestXXXXX`, nombres de categorías en rutas (`/sqli-00/`), comentarios reveladores y nombres de función con `safe`/`secure`/`vuln`.
  2. **Deduplicación (`SHA-256` + `Jaccard >= 0.80`)**: eliminó **107** clones cercanos.
  3. **Aislamiento por familia (`Union-Find Jaccard >= 0.55`)**: máxima similitud real entre `train`–`test` = **`0.5492`**.

```python
# Verificacion real en tests/test_sample_dataset.py
assert set(splits["train"]["source_group"]).isdisjoint(set(splits["test"]["source_group"]))
assert max_sim < 0.55  # Ninguna variante de la misma familia cruza entre splits
```

---

## Diferencia clave: Categoría Representada vs. Categoría Evaluada

```mermaid
flowchart LR
    C20["Catalogo Oficial\n20 Categorias OWASP"] --> R12["12 Representadas en Sample\n(Con datos en train/val/test)"]
    C20 --> N8["8 Sin soporte en v1\nDeclaradas: No evaluada"]
    R12 -->|"Recien en Fase 5 (Assess)"| EV["Capacidad de deteccion Evaluada\n(Precision, Recall, F1 reales)"]
```

- **¿Por qué importa en defensa oral?** Tener ejemplos en el CSV (**representada en Sample**) no significa todavía que el modelo los detecte bien; recién en **Assess** medimos su capacidad real de detección.

| Estándar | Representadas en Sample (`PENDIENTE_ASSESS`) | Conteos Reales (`dataset_v1.csv`) | Declaradas `No evaluada` |
| :--- | :---: | :--- | :--- |
| **OWASP Top 10:2025** | **7** (mín. 5) | `A05` (128), `A01` (73), `A04` (61), `A02` (45), `A08` (25), `A03` (23), `A07` (19) | `A06:2025`, `A09:2025`, `A10:2025` |
| **OWASP API 2023** | **5** (mín. 4) | `API1` (24), `API2` (19), `API4` (19), `API8` (19), `API7` (18) | `API3`, `API5`, `API6`, `API9`, `API10` |

- **Lenguajes reales (con positivos y negativos balanceados)**: `python` (**356**: 193 vuln / 163 no vuln), `java` (**308**: 163 vuln / 145 no vuln), `config` (**60**: 37 vuln / 23 no vuln).

---

## Ejercicios Prácticos (Fase 1: Sample)

### Ejercicio 1 — Trazabilidad y verificación en Python
Abre una terminal en la raíz del proyecto y ejecuta este comando para inspeccionar un registro multietiqueta real (`A01:2025` + `API1:2023`):
```powershell
.\.venv\Scripts\python -c "import pandas as pd; df=pd.read_csv('data/processed/dataset_v1.csv', keep_default_na=False); print(df[(df['owasp_2025']=='A01:2025') & (df['owasp_api_2023']=='API1:2023')][['record_id','split','language','source_name','cwe_id']].head(5))"
```
- **Pregunta**: ¿Qué campo garantiza que ese mismo servicio no aparezca simultáneamente en `train` y `test`?

### Ejercicio 2 — Detección mental de fuga de datos
Supón que tienes 2 endpoints del mismo microservicio `billing-svc` con código casi idéntico (solo cambia `billId` por `invoiceId`).
- **Pregunta**: ¿Qué dos mecanismos implementados en `src/vulnminer/ml/splitting.py` impiden que uno termine en `train` y el otro en `test`?

---

## Cinco Preguntas de Defensa Oral — Fase 1 (Sample)

1. **(Básico)** ¿Cuál es la diferencia entre un **registro**, una **característica ($X$)** y una **etiqueta ($y$)** en `data/processed/dataset_v1.csv`?
2. **(Básico–Intermedio)** ¿Por qué combinamos repositorios públicos (*OWASP BenchmarkJava*, *OWASP BenchmarkPython*, *VAmPI*) con casos controlados documentados, y cómo mantenemos la transparencia académica de cada fuente?
3. **(Intermedio)** Explica con un ejemplo real de nuestro dataset por qué usamos **clasificación multietiqueta** y cómo se relaciona `CWE` con `OWASP Top 10:2025` y `OWASP API Security Top 10:2023`.
4. **(Intermedio–Avanzado)** ¿Por qué no basta con eliminar duplicados exactos por hash `SHA-256` en datasets de código como OWASP Benchmark, y qué problema resuelve nuestra deduplicación por **similitud de Jaccard sobre 4-gramas**?
5. **(Avanzado)** ¿Qué es la **fuga de datos por grupo (*group data leakage*)** y cómo demuestra `tests/test_sample_dataset.py` que nuestras particiones `train` (498), `val` (112) y `test` (114) son independientes?
