# 02 — Fase Explore (EDA): Análisis Exploratorio de Datos

> Material visual preparado para diapositivas (NotebookLM). Cada `---` delimita una diapositiva.
> **Convención**: Todos los datos numéricos de este documento provienen de la ejecución real de `notebooks/02_explore.ipynb` sobre `data/processed/train.csv` (`498` registros), salvo donde se indique *Ejemplo didáctico*.

---

## ¿Qué es EDA (*Exploratory Data Analysis*)?

1. **¿Qué es?** La inspección estadística y visual sistemática de un dataset antes de transformar datos o entrenar modelos.
2. **¿Para qué sirve?** Detecta nulos, duplicados, sesgos de lenguaje, desbalance y patrones reales antes de elegir algoritmos.
3. **¿Cómo funciona?** Combina tablas descriptivas (`pandas`, `numpy`) y gráficos (`matplotlib`) **exclusivamente sobre `train.csv`**.
4. **¿Dónde lo utilizamos en VulnMiner?** En `notebooks/02_explore.ipynb` y sus figuras exportadas en `docs/figuras/explore/`.
5. **¿Con qué conocimiento previo lo relaciono?** Como auditar una base de datos con `SELECT COUNT(*), AVG(), GROUP BY` antes de diseñar índices o consultas críticas.
6. **¿Qué podría preguntarme el docente?** *¿Por qué hacemos el EDA orientado a decisiones sobre `train.csv` y no sobre `test.csv`?* (Para evitar fuga de datos indirecta o *human-in-the-loop leakage*).

```mermaid
flowchart LR
    TR["train.csv (498 filas)"] --> TAB["Tablas descriptivas\n(pandas / numpy)"]
    TR --> FIG["5 graficos obligatorios + 2 histogramas\nPNG a 300 DPI"]
    TAB --> DEC["Decisiones para Modify y Model\n(L2 TF-IDF, class_weight, OneVsRest)"]
    FIG --> DEC
    TE["test.csv (114 filas)"] -. solo metadatos de identidad .-> IND["Independencia de splits"]
```

---

## Frecuencia (Absoluta y Relativa)

1. **¿Qué es?** La **frecuencia absoluta** cuenta cuántas veces aparece una categoría; la **frecuencia relativa** expresa ese conteo en porcentaje sobre $N$.
2. **¿Para qué sirve?** Muestra cuánto soporte real tiene cada lenguaje, cada categoría OWASP y cada patrón sintáctico.
3. **¿Cómo funciona?** Agrupa con `value_counts()` y divide por el total de filas (`498` en `train`).
4. **¿Dónde lo utilizamos en VulnMiner?** En los gráficos `01`, `02`, `03` y `04` de `docs/figuras/explore/`.
5. **¿Con qué conocimiento previo lo relaciono?** Con `SELECT language, COUNT(*) FROM train GROUP BY language`.
6. **¿Qué podría preguntarme el docente?** *¿Cómo interpretas que `config` represente el 8.03% de `train` pero tenga 25 vulnerables y 15 seguros?*

### Resultado real en `train.csv` (`N = 498`)

| Segmento | Frecuencia Absoluta | Frecuencia Relativa | Lectura práctica |
| :--- | :---: | :---: | :--- |
| **Vulnerables (`1`)** | **262** | **52.61%** | Equilibrio binario saludable (`1.11:1`). |
| **No vulnerables (`0`)** | **236** | **47.39%** | Suficiente evidencia de código seguro. |
| **Python** (`129` vuln / `117` no vuln) | **246** | **49.40%** | Balanceado por clase. |
| **Java** (`108` vuln / `104` no vuln) | **212** | **42.57%** | Balanceado por clase. |
| **Config** (`25` vuln / `15` no vuln) | **40** | **8.03%** | Evita atajo "todo config = vulnerable". |

---

## Media, Mediana y Desviación Estándar (Longitud de Fragmentos)

$$\bar{x} = \frac{1}{n}\sum_{i=1}^{n} x_i \qquad\qquad s = \sqrt{\frac{1}{n-1}\sum_{i=1}^{n}(x_i - \bar{x})^2}$$

- **¿Qué son y para qué sirven?**
  - **Media ($\bar{x}$)**: promedio aritmético; se desplaza si hay fragmentos muy largos (*outliers*).
  - **Mediana**: valor exacto del centro (percentil 50); resistente a extremos.
  - **Desviación estándar ($s$)**: mide qué tan dispersas están las longitudes alrededor de la media.
- **Analogía**: Si 4 endpoints responden en 50 ms y 1 tarda 5000 ms, la **media** sube a 1040 ms, pero la **mediana** sigue siendo 50 ms y la **desviación estándar** se dispara avisando dispersión.

### Resultado real en `train.csv` (`498` fragmentos)

| Métrica | Media ($\bar{x}$) | Mediana (Q50) | Desv. Estándar ($s$) | Mín – Máx | Outliers IQR |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`line_count` (líneas)** | **35.54** | **34.00** | **25.40** | `2 – 124` | `11` |
| **`char_count` (caracteres)** | **1156.07** | **794.00** | **1075.90** | `48 – 5203` | `25` |

- **Decisión técnica para *Modify***: Como `char_count` tiene media (`1156`) muy por encima de la mediana (`794`) y `s = 1075.9`, usaremos **normalización `L2` en `TF-IDF`** y **escalado numérico** en características estáticas para que los archivos largos no dominen por volumen bruto.

---

## Desbalance de Clases (*Class Imbalance*)

1. **¿Qué es?** Diferencia marcada entre el número de ejemplos de las clases mayoritarias y minoritarias.
2. **¿Para qué sirve detectarlo?** Evita entrenar modelos que ignoren categorías críticas con pocos ejemplos.
3. **¿Cómo funciona el indicador?** Se calcula el *Imbalance Ratio*: $IR = \frac{\max(\text{clase})}{\min(\text{clase})}$.
4. **¿Dónde lo utilizamos en VulnMiner?** En el gráfico `05_desbalance_entre_clases.png` sobre las 12 categorías OWASP de `train.csv`.
5. **¿Con qué conocimiento previo lo relaciono?** Como probar una API donde el 95% de los tests son `GET /health` y solo el 1% prueban pagos: pasar el 95% no garantiza que pagos funcione.
6. **¿Qué podría preguntarme el docente?** *¿Por qué en `VulnMiner` `Accuracy` puede engañar aunque el balance binario sea 52.6% / 47.4%?* (Porque por cada etiqueta OWASP en `OneVsRest`, hay hasta `40.5` negativos por cada positivo).

### Resultado real de desbalance en `train.csv`

| Nivel de Representación | Categorías OWASP (`train.csv`) | Impacto en Modelado |
| :--- | :--- | :--- |
| **Alta (`>= 40`)** | `A05:2025` (**93**), `A01:2025` (**54**) | Mayor estabilidad estadística. |
| **Media (`20–39`)** | `A04:2025` (**30**), `A02:2025` (**27**) | Soporte intermedio. |
| **Baja (`< 20`)** | `A08` (17), `API1` (16), `A03` (15), `A07`/`API2`/`API4`/`API8` (13), `API7` (**12**) | Requiere `class_weight="balanced"` y `F1-macro`. |

- **Imbalance Ratio real**: $IR = 93 / 12 = \mathbf{7.75\times}$ (media = `26.33` positivos por categoría).

---

## Coexistencia Multietiqueta y Patrones Sintácticos (Hallazgos Reales)

```mermaid
flowchart LR
    P["Patrones sintacticos\n(SQL, REST, JWT, HTTP, YAML)"] -->|"Aparecen en AMBAS clases"| R["Regex aislado = Falsos Positivos"]
    P -->|"Combinado con TF-IDF"| ML["OneVsRestClassifier\n(Aprende contexto seguro vs vulnerable)"]
    ML --> CO["54 casos en train con doble etiqueta\n(A01+API1, A01+API7, A07+API2, A02+API8)"]
```

- **¿Por qué analizamos los datos ANTES de entrenar?**
  1. Confirmamos **0** errores de calidad (`NaN`, vacíos, duplicados o inconsistencias) en `train.csv`.
  2. Comprobamos que los **10 de 10 patrones** contados aparecen tanto en fragmentos vulnerables como seguros, justificando la arquitectura híbrida `TF-IDF + StaticFeatureExtractor` frente a reglas fijas.
  3. Verificamos **54 casos multietiqueta simultáneos** en `train.csv`, justificando `MultiLabelBinarizer` + `OneVsRestClassifier`.
  4. Cuantificamos el desbalance `7.75x`, justificando `class_weight="balanced"` y `F1-macro`.

---

## Lectura de las siete figuras ejecutadas

Las cinco primeras cumplen las visualizaciones mínimas de la sección 7.2. Cada archivo es una figura independiente con paleta pastel, títulos, ejes y valores visibles; los siete PNG se guardaron a **300 DPI**.

| Archivo | Qué representa | Lectura real |
| :--- | :--- | :--- |
| `01_distribucion_categorias_owasp.png` | Conteo por categoría y estándar | 12 categorías con soporte; `A05:2025` = 93 y `API7:2023` = 12. |
| `02_vulnerables_vs_no_vulnerables.png` | Clases binarias | 262 vulnerables (52.61%) y 236 controles (47.39%). |
| `03_registros_por_lenguaje.png` | Lenguaje/tipo separado por clase | Python = 246, Java = 212, configuración = 40; cada grupo contiene positivos y controles. |
| `04_frecuencia_patrones_sintacticos.png` | Diez patrones descriptivos, por clase | Los diez aparecen tanto en ejemplos vulnerables como seguros; su presencia no confirma una vulnerabilidad. |
| `05_desbalance_entre_clases.png` | Positivos por categoría | IR `93 / 12 = 7.75`; el balance binario no elimina el desbalance multietiqueta. |
| `06_histograma_lineas.png` | Frecuencia de longitudes en líneas | Media 35.54; mediana 34; rango 2–124. |
| `07_histograma_caracteres.png` | Frecuencia de longitudes en caracteres | Media 1156.07; mediana 794; rango 48–5203. |

El notebook muestra un par controlado real de `train` con una fila vulnerable y otra de control del mismo origen. Los histogramas añaden contexto sobre tamaño; ningún fragmento se eliminó por ser largo.

---

## Ejercicios Prácticos (Fase 2: Explore)

### Ejercicio 1 — Lectura de gráficos exportados
Abre `docs/figuras/explore/04_frecuencia_patrones_sintacticos.png` y `05_desbalance_entre_clases.png`.
- **Pregunta**: Identifica dos patrones sintácticos que aparezcan frecuentemente tanto en vulnerables como en no vulnerables y explica por qué una expresión regular simple fallaría ahí.

### Ejercicio 2 — Verificación rápida de estadísticos en consola
Ejecuta en PowerShell:
```powershell
.\.venv\Scripts\python -c "import pandas as pd; df=pd.read_csv('data/processed/train.csv'); print(df.groupby('language')['line_count'].agg(['count','mean','median','std']))"
```
- **Pregunta**: ¿Qué lenguaje tiene la mayor dispersión (`std`) de longitud y cómo afecta eso a `TF-IDF`?

---

## Cinco Preguntas de Defensa Oral — Fase 2 (Explore)

1. **(Básico)** ¿Qué es el Análisis Exploratorio de Datos (EDA) y cuáles fueron los cinco gráficos obligatorios que generamos en `notebooks/02_explore.ipynb`?
2. **(Básico–Intermedio)** En `train.csv`, la media de `char_count` es `1156.07` y la mediana es `794.00` (con desviación estándar `1075.90`). ¿Qué indica esa brecha entre media y mediana sobre la forma de la distribución?
3. **(Intermedio)** ¿Por qué el análisis exploratorio orientado a decisiones de características e hiperparámetros se realizó exclusivamente sobre `train.csv` y no sobre `dataset_v1.csv` completo?
4. **(Intermedio–Avanzado)** Aunque `train.csv` está equilibrado a nivel binario (`52.6%` vulnerables vs `47.4%` seguros), ¿por qué afirmamos que existe desbalance de clases (`7.75x`) y qué decisiones de *Modify* y *Model* se derivan de ello?
5. **(Avanzado)** En el gráfico de patrones sintácticos observamos que consultas SQL, rutas REST o llamadas HTTP aparecen tanto en código vulnerable como en código seguro. ¿Cómo respalda ese resultado empírico el uso de aprendizaje supervisado frente a un escáner puramente basado en expresiones regulares?
