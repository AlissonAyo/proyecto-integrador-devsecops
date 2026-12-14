# Informe técnico final

## VulnMiner: minería de datos para clasificación de posibles vulnerabilidades en microservicios

**Universidad de las Fuerzas Armadas ESPE**

Carrera de Ingeniería en Software · Desarrollo de Software Seguro · Laboratorio 1

**Fecha de corte de evidencias:** 30 de noviembre de 2026
**Versión de evidencia:** repositorio local, artefactos y pruebas reproducibles indicados en este informe

---

## Resumen

VulnMiner es una herramienta académica de línea de comandos que utiliza aprendizaje supervisado
multietiqueta para clasificar fragmentos de código y configuración asociados con posibles
vulnerabilidades. El proyecto aplica las cinco fases SEMMA y genera reportes JSON y HTML por
microservicio y categoría, conforme a OWASP Top 10:2025 y OWASP API Security Top 10:2023.

El conjunto etiquetado final contiene 724 registros de Java, Python y configuración. Después de
eliminar 107 casi duplicados y agrupar por familia/origen, se dividió en `train` (498), `val` (112)
y `test` (114). El pipeline combina 3000 características TF-IDF y 26 señales estáticas. En
validación se seleccionó `logreg_balanced_C5.0`; el F1 macro fue 0.7702. En el conjunto de prueba
reservado se obtuvo F1 macro 0.6710, F1 micro 0.6914 y Hamming Loss 0.0365, con 27 falsos positivos
y 23 falsos negativos por decisión etiqueta-registro.

La CLI reutiliza los artefactos serializados, sin volver a entrenar. Las pruebas E2E cubren proyectos
sintéticos vulnerables, benignos e inválidos y demuestran como mínimo cinco categorías OWASP 2025 y
cuatro categorías API 2023. Los reportes contienen hallazgos potenciales, no vulnerabilidades
confirmadas; las ocho categorías sin soporte de datos se declaran `No evaluada`.

**Palabras clave:** SEMMA, minería de datos, aprendizaje supervisado, OWASP, microservicios,
clasificación multietiqueta, análisis estático, CLI.

---

## Contenido

1. [Problema, objetivo y alcance](#1-problema-objetivo-y-alcance)
2. [Requisitos y criterios de aceptación](#2-requisitos-y-criterios-de-aceptación)
3. [Metodología SEMMA](#3-metodología-semma)
4. [Arquitectura de la solución](#4-arquitectura-de-la-solución)
5. [Datos y procedencia](#5-datos-y-procedencia)
6. [Fases de preparación y modelado](#6-fases-de-preparación-y-modelado)
7. [Evaluación y resultados](#7-evaluación-y-resultados)
8. [Integración y uso de la CLI](#8-integración-y-uso-de-la-cli)
9. [Pruebas, limitaciones y riesgos](#9-pruebas-limitaciones-y-riesgos)
10. [Conclusiones](#10-conclusiones)
11. [Trazabilidad del informe](#11-trazabilidad-del-informe)
12. [Referencias](#12-referencias)

---

## 1. Problema, objetivo y alcance

### 1.1 Problema

Los proyectos de microservicios combinan código fuente, dependencias, configuración y contratos
API. Revisar manualmente estos componentes resulta costoso y una señal sintáctica aislada no
demuestra por sí sola que exista una vulnerabilidad explotable. VulnMiner busca priorizar fragmentos
para revisión mediante patrones aprendidos de ejemplos etiquetados, y aportar ubicación, evidencia y
contexto OWASP para cada predicción.

La herramienta no reemplaza una auditoría, una prueba dinámica ni la revisión humana. Una predicción
positiva representa un **hallazgo potencial**. Una predicción negativa no demuestra que el proyecto
sea seguro.

### 1.2 Objetivo

Construir, evaluar e integrar un modelo supervisado que analice proyectos de microservicios y
clasifique posibles vulnerabilidades conforme a los dos estándares definidos por el laboratorio.
La pregunta orientadora del PDF es:

> ¿En qué medida un modelo de minería de datos desarrollado mediante la metodología SEMMA permite
> identificar y clasificar posibles vulnerabilidades de seguridad en proyectos basados en
> arquitecturas de microservicios, conforme a OWASP Top 10:2025 y OWASP API Security Top 10:2023?
> [1]

### 1.3 Alcance

- **Entradas:** proyectos con archivos Java (`.java`), Python (`.py`), configuración y dependencias
  reconocidas por el descubridor, además de manifiestos/contratos compatibles.
- **Etiquetas:** siete categorías OWASP Top 10:2025 y cinco categorías OWASP API Security Top 10:2023
  tienen datos y métricas en la versión evaluada. Las otras ocho categorías del catálogo se declaran
  `No evaluada`.
- **Salida:** resultados en consola, JSON y HTML, agrupados por microservicio y categoría.
- **Componente central:** clasificador aprendido desde el dataset. El análisis estático segmenta,
  localiza evidencia y genera características numéricas; no sustituye al clasificador mediante
  reglas manuales.
- **Restricciones:** no se utilizan LLM ni servicios de IA generativa. No se requiere Docker ni una
  base de datos para ejecutar la CLI.

---

## 2. Requisitos y criterios de aceptación

La tabla resume los diez requisitos funcionales (RF) del PDF y la evidencia correspondiente en el
repositorio. El estado describe evidencia disponible, no una certificación de seguridad de proyectos.

| Requisito | Requisito del laboratorio | Implementación / evidencia |
|---|---|---|
| RF01 | Construir datos con ejemplos vulnerables y no vulnerables. | Dataset etiquetado con 393 positivos y 331 controles; ver [Sample](#51-sample). |
| RF02 | Aplicar y documentar las cinco fases SEMMA. | Cinco notebooks ejecutados, documentación por fase y figuras preservadas. |
| RF03 | Entrenar y comparar al menos dos algoritmos supervisados. | Diez experimentos de Regresión Logística y Random Forest OvR; selección en `val`. |
| RF04 | Implementar análisis estático de patrones en código/configuración. | Descubrimiento, segmentación y 26 características estáticas complementarias. |
| RF05 | Clasificar hallazgos conforme a OWASP Top 10:2025 y OWASP API Security Top 10:2023. | Catálogo de 20 categorías; 12 evaluadas y ocho explícitamente `No evaluada`. |
| RF06 | Identificar automáticamente los microservicios. | Descubrimiento por directorios, manifiestos y tipos de archivo; E2E con tres servicios. |
| RF07 | Proveer CLI ejecutable desde el directorio raíz del proyecto. | `vulnminer scan <target>`; E2E ejecuta `scan .` desde la raíz de un proyecto sintético. |
| RF08 | Identificar servicio, archivo y ubicación de cada posible hallazgo. | `Finding` conserva los campos del PDF, incluida ubicación cuando se determina. |
| RF09 | Generar reportes JSON y HTML. | Exportadores implementados y verificados en pruebas E2E. |
| RF10 | Evaluar métricas y probar proyectos no usados en entrenamiento. | Evaluación independiente en `test` y E2E en proyectos sintéticos; no se afirma validación en repositorios externos reales. |

### 2.1 Diez condiciones de aceptación del PDF

| CA | Condición | Evidencia y estado |
|---|---|---|
| 1 | Demostrar las cinco fases SEMMA con código, resultados y documentación. | **Demostrada:** notebooks 01–05, artefactos y guías de aprendizaje. |
| 2 | Dataset etiquetado que permita reproducir el entrenamiento. | **Demostrada:** CSV, diccionario, manifiesto, scripts y particiones versionadas en el repositorio. |
| 3 | Comparar dos algoritmos y justificar el modelo final. | **Demostrada:** diez candidatos de dos familias; selección por F1 macro de validación. |
| 4 | Usar el modelo previamente entrenado sobre proyectos nuevos, sin reentrenar en cada ejecución. | **Demostrada en E2E sintético:** la CLI carga artefactos y analiza fixtures; no ejecuta `fit`. |
| 5 | Ejecutar con una instrucción CLI desde la raíz del proyecto analizado. | **Demostrada en E2E sintético:** `scan .` se ejecuta con el directorio de trabajo en la raíz del proyecto. |
| 6 | Analizar al menos dos lenguajes. | **Demostrada en E2E:** los fixtures contienen Python y Java; también hay configuración. |
| 7 | Generar hallazgos con categorías OWASP, ubicación, evidencia y recomendaciones. | **Demostrada:** estructura de `Finding` y validación de campos en el JSON E2E. |
| 8 | Demostrar cobertura en cinco categorías OWASP 2025 y cuatro API 2023. | **Demostrada en fixture vulnerable:** la prueba requiere al menos esos mínimos; la bitácora registra cinco y cuatro. |
| 9 | Generar JSON y HTML examinables por microservicio y categoría. | **Demostrada:** ambos formatos y secciones por servicio/categoría verificados por E2E. |
| 10 | Presentar métricas que permitan interpretar precisión, errores y limitaciones. | **Demostrada:** métricas de validación/prueba, matrices, errores y límites en Assess. |

El entregable de demostración funcional de la sección 9 del PDF solicita un proyecto desconocido
proporcionado por el docente. Ese proyecto no forma parte de la evidencia disponible; las pruebas
de esta entrega usan proyectos sintéticos reproducibles y no se presentan como una demostración
sobre el proyecto real del docente.

---

## 3. Metodología SEMMA

SEMMA estructura el trabajo en **Sample, Explore, Modify, Model y Assess**. El particionado se
mantiene independiente durante todas las fases: `train` ajusta transformadores y modelos; `val`
permite comparar y seleccionar; `test` se reserva para la evaluación final. La secuencia y sus
evidencias están descritas en los notebooks [01–05](../notebooks/) y en la matriz de
[PROGRESO](./PROGRESO.md).

| Fase | Propósito en VulnMiner | Evidencia principal |
|---|---|---|
| Sample | Reunir, etiquetar, depurar, documentar procedencia y particionar ejemplos. | `dataset_v1.csv`, manifiesto de fuentes, diccionario y notebook 01. |
| Explore | Describir composición, distribución, calidad, patrones y representatividad. | Notebook 02, conclusiones y siete PNG. |
| Modify | Normalizar/tokenizar y transformar texto y señales estáticas en matrices numéricas. | Pipeline serializado, matrices, diccionario de features y notebook 03. |
| Model | Entrenar/comparar clasificadores, seleccionar usando validación y guardar el modelo. | Diez experimentos, metadatos/umbrales, modelo serializado y notebook 04. |
| Assess | Medir una sola vez en `test`, analizar errores y comparar con `val`. | JSON/CSV de métricas, doce matrices de confusión y notebook 05. |

---

## 4. Arquitectura de la solución

### 4.1 Flujo de datos e inferencia

```mermaid
flowchart LR
    P["Proyecto objetivo"] --> D["Descubrimiento de servicios y archivos"]
    D --> S["Segmentación AST / ventanas"]
    S --> F["Pipeline: TF-IDF + 26 señales"]
    F --> M["LogisticRegression OvR serializada"]
    M --> T["Probabilidades + 12 umbrales guardados"]
    T --> H["Hallazgos potenciales con evidencia"]
    H --> R["Consola / JSON / HTML"]
```

La ruta de entrenamiento está separada de la ruta de ejecución de la herramienta:

```text
train -> ajustar pipeline y candidatos -> seleccionar en val -> guardar artefactos
test  -> evaluar el modelo congelado (Assess)
CLI   -> cargar artefactos -> transformar -> inferir -> reportar; no entrena
```

### 4.2 Componentes

| Componente | Responsabilidad |
|---|---|
| `src/vulnminer/data/` y `scripts/` | Construcción, auditoría y transformación reproducible del dataset. |
| `src/vulnminer/features/` | Normalización, tokenización, extracción numérica y pipeline híbrido. |
| `src/vulnminer/ml/training.py` | Entrenamiento/comparación de estimadores en `train` y selección con `val`. |
| `src/vulnminer/ml/evaluation.py` | Métricas multietiqueta y matrices sobre la partición solicitada. |
| `src/vulnminer/discovery/` | Identificación de servicios/archivos y segmentación del código. |
| `src/vulnminer/ml/inference.py` | Carga de artefactos, probabilidades, umbrales y construcción de hallazgos. |
| `src/vulnminer/domain/models.py` | Tipos del dominio, incluidos `CodeUnit` y `Finding`. |
| `src/vulnminer/reporting/` | Resumen, catálogo y exportación de consola, JSON y HTML. |
| `src/vulnminer/cli/main.py` | Comando `scan`, argumentos, validación y errores de uso. |

### 4.3 Catálogo y semántica de resultados

El catálogo contiene las 20 categorías oficiales de ambos estándares. Doce categorías cuentan con
soporte de datos y métricas en esta versión: `A01`, `A02`, `A03`, `A04`, `A05`, `A07`, `A08` y
`API1`, `API2`, `API4`, `API7`, `API8`. Las restantes —`A06`, `A09`, `A10`, `API3`, `API5`,
`API6`, `API9`, `API10`— se declaran **No evaluada**, no como clases con desempeño implícitamente
nulo.

El informe puede incluir severidad estimada basada en la categoría y su justificación. La confianza
de clasificación no es severidad ni confirmación. El estado permanece como pendiente de revisión o
requiere verificación; la herramienta no declara vulnerabilidades confirmadas automáticamente.

---

## 5. Datos y procedencia

### 5.1 Fuentes y licencias

Las versiones y conteos se toman de `data/processed/sources_manifest.json`. Los repositorios
públicos están fijados a commits para que su procedencia pueda verificarse; los registros retenidos
no se atribuyen a conteos inventados ni a resultados de herramientas externas.

| Fuente | Tipo | Commit / referencia fijada | Licencia declarada | Registros retenidos |
|---|---|---|---|---:|
| OWASP BenchmarkJava v1.2 [4] | Benchmark público | `10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17` | GPL-2.0 | 251 |
| OWASP BenchmarkPython v0.1 [5] | Benchmark público | `f1291485808b66e20ddb6b01b10dc71b3df8c8ba` | GPL-3.0 | 281 |
| erev0s/VAmPI [6] | Repositorio API | `f16052dce83f05847133ec98f01c5193a41de7d8` | MIT | 11 |
| VulnMiner Controlled Microservice Cases | Casos controlados | `local-curated`; código local | Académica ESPE, según manifiesto | 181 |
| **Total** |  |  |  | **724** |

Los datos originales suministraron 831 registros tras eliminar duplicados exactos; se retiraron
107 casi duplicados con el criterio documentado de Jaccard 0.8. Las fuentes públicas, licencias,
commits y cantidades se detallan también en el [diccionario de datos](./DICCIONARIO_DATOS.md).

### 5.2 Composición y etiquetado

| Propiedad | Resultado |
|---|---:|
| Registros finales | 724 |
| Vulnerables | 393 (54.3%) |
| Controles no vulnerables | 331 (45.7%) |
| Python | 356 |
| Java | 308 |
| Configuración | 60 |
| Familias de código agrupadas | 278 |
| Etiquetas multietiqueta representadas | 12 |

Cada registro conserva, entre otros atributos, lenguaje, tipo de archivo, procedencia, unidad de
origen, familia de código, CWE, estándares OWASP, etiqueta binaria, tamaño, hash y fragmento de
código. El [diccionario de datos](./DICCIONARIO_DATOS.md) describe las 21 columnas. La
correspondencia CWE–OWASP se mantiene como entregable separado y enlaza las referencias de CWE [7]
y OWASP [2, 3].

### 5.3 Particionado e independencia

| Partición | Registros | Proporción | Uso |
|---|---:|---:|---|
| Train | 498 | 68.8% | Ajuste del vectorizador y estimadores. |
| Validation | 112 | 15.5% | Comparación, selección y umbrales por clase. |
| Test | 114 | 15.7% | Evaluación final independiente. |

La asignación se hizo agrupando por familia/origen para mantener unidades relacionadas en la misma
partición. La auditoría reporta cero solapamientos de hash, origen y familia. La similitud máxima
entre particiones por Jaccard de 4-gramas fue `0.5492`, por debajo del umbral estricto `0.55`.
Los transformadores no se ajustan con `val` ni `test`.

La mezcla no es equivalente a una muestra aleatoria de todos los repositorios existentes:
BenchmarkJava y BenchmarkPython representan el 73.7% de `train`; la contribución de configuración
y VAmPI es menor. Por ello, las estimaciones no autorizan extrapolar a proyectos, ecosistemas o
patrones que no están representados.

### 5.4 Figuras de Sample

Las cinco figuras exportadas son resultados ejecutados del notebook Sample; las rutas son relativas
a este informe.

![Figura 1. Registros vulnerables y controles del dataset Sample.](./figuras/sample/01_clases_binarias_sample.png)

La figura presenta la composición binaria global. El dataset final tiene 393 ejemplos vulnerables y
331 controles; la diferencia es moderada y no sustituye el análisis del desbalance por categoría.

![Figura 2. Tamaño de las particiones independientes.](./figuras/sample/02_tamano_particiones_sample.png)

La partición mayor corresponde a `train` (498); `val` y `test` contienen 112 y 114 registros.
La distribución se aproxima a 70/15/15 conservando familias agrupadas.

![Figura 3. Lenguaje por clase binaria.](./figuras/sample/03_lenguaje_por_clase_sample.png)

Python y Java tienen ejemplos de ambas clases; configuración es el grupo menor. Esto respalda el
alcance multilenguaje, pero no demuestra por sí solo igual desempeño por lenguaje.

![Figura 4. Distribución OWASP Top 10:2025 por partición.](./figuras/sample/04_owasp_2025_por_split_sample.png)

Se observan las categorías representadas por cada split. La cobertura de una categoría en los datos
no equivale a su rendimiento: ese rendimiento se calcula en Assess.

![Figura 5. Distribución OWASP API Security Top 10:2023 por partición.](./figuras/sample/05_api_2023_por_split_sample.png)

La visualización documenta la presencia de etiquetas API en train, val y test. Ocho categorías del
catálogo no se representan por falta de soporte suficiente.

---

## 6. Fases de preparación y modelado

### 6.1 Explore

Explore describe `train` sin ajustar el clasificador ni usar las etiquetas de `val`/`test` para tomar
decisiones. Se registraron cero valores faltantes, fragmentos vacíos, hashes duplicados exactos e
inconsistencias de etiquetas en el conjunto examinado. Las 12 categorías presentan un índice de
desbalance de 7.75 en `train` (93 registros de la categoría más frecuente frente a 12 de la menos
frecuente). Los diez patrones sintácticos descriptivos se observaron en ambas clases y no se usan
como reglas de clasificación.

La longitud media fue 35.54 líneas y 1156.07 caracteres; las medianas fueron 34 líneas y 794
caracteres. La presencia de benchmarks y casos controlados limita la representatividad, por lo que
Explore no se interpreta como evaluación predictiva.

![Figura 6. Frecuencia de categorías OWASP representadas.](./figuras/explore/01_distribucion_categorias_owasp.png)

La distribución por categoría evidencia que hay soporte desigual; la mayor frecuencia no convierte
la categoría en más severa.

![Figura 7. Vulnerables frente a controles en train.](./figuras/explore/02_vulnerables_vs_no_vulnerables.png)

En las 498 filas de `train` hay 262 vulnerables y 236 controles. Esta tabla/gráfica corresponde a
la partición de exploración, no al total de 724.

![Figura 8. Registros por lenguaje en train.](./figuras/explore/03_registros_por_lenguaje.png)

Python contiene 246 registros de train, Java 212 y configuración 40; cada grupo contiene positivos
y controles.

![Figura 9. Frecuencia de patrones sintácticos descriptivos.](./figuras/explore/04_frecuencia_patrones_sintacticos.png)

Los patrones aparecen en ambas clases. La coincidencia sirve para explorar el corpus, no para
atribuir una vulnerabilidad ni para reemplazar el modelo supervisado.

![Figura 10. Desbalance entre clases/categorías.](./figuras/explore/05_desbalance_entre_clases.png)

El desbalance varía por etiqueta y es más relevante que la diferencia global vulnerable/control.
Esta observación motiva ponderación por clase en experimentos posteriores.

![Figura 11. Histograma de líneas por fragmento.](./figuras/explore/06_histograma_lineas.png)

La distribución permite ver la escala y dispersión del tamaño de los fragmentos. La media y
mediana reportadas son 35.54 y 34 líneas.

![Figura 12. Histograma de caracteres por fragmento.](./figuras/explore/07_histograma_caracteres.png)

La distribución de caracteres es dispersa: media 1156.07 y mediana 794. El tamaño no se interpreta
como indicador directo de severidad.

### 6.2 Modify

Modify limpia y normaliza los fragmentos y etiquetas; tokeniza código preservando operadores
relevantes; construye características textuales y estáticas; y conserva las particiones originales.
El vectorizador TF-IDF [8] se ajusta únicamente con `train`. La matriz híbrida queda así:

| Componente | Cantidad | Tratamiento |
|---|---:|---|
| TF-IDF unigramas | 837 | Vocabulario aprendido en train. |
| TF-IDF bigramas | 2163 | Vocabulario aprendido en train. |
| Señales estáticas | 26 | Indicadores numéricos complementarios. |
| **Total** | **3026** | Matriz dispersa híbrida. |

Las dimensiones son `X_train (498, 3026)`, `X_val (112, 3026)` y `X_test (114, 3026)`. No se
remuestrearon artificialmente los datos. El desbalance por clase, cuyo rango documentado es de
4.35 a 40.5, se atiende entre los candidatos mediante `class_weight`.

![Figura 13. Distribución de clases usada en Modify.](./figuras/modify/01_desbalance_clases_modify.png)

La figura muestra la frecuencia de etiquetas utilizada para justificar pesos de clase, sin cambiar
la partición ni duplicar ejemplos.

![Figura 14. Composición de la matriz de características.](./figuras/modify/02_composicion_features.png)

La matriz combina texto TF-IDF y 26 señales; el texto aporta 3000 de las 3026 columnas.

![Figura 15. Distribución IDF de términos.](./figuras/modify/03_distribucion_idf_modify.png)

La distribución presenta los pesos inversos de frecuencia aprendidos del vocabulario de train.
Los términos raros reciben una ponderación distinta de los términos comunes.

![Figura 16. Diferencias observadas en señales estáticas.](./figuras/modify/03_senales_estaticas_diferencia.png)

La figura compara señales numéricas entre grupos. Estas señales apoyan al clasificador, pero no
emiten categorías OWASP por sí solas.

![Figura 17. Ejemplo real de representación TF-IDF.](./figuras/modify/04_tfidf_ejemplo_fragmento.png)

El ejemplo muestra cómo un fragmento textual real se convierte en valores de características. La
transformación utiliza el vocabulario ajustado en train.

![Figura 18. Razón de desbalance por categoría.](./figuras/modify/05_ratio_desbalance_modify.png)

El rango observado, de 4.35 a 40.5, contextualiza los experimentos ponderados. No implica que el
rendimiento sea uniforme para todas las categorías.

### 6.3 Model

Se compararon Regresión Logística y Random Forest bajo One-vs-Rest (OvR). La Regresión Logística
estima una probabilidad por clase sobre características dispersas; Random Forest aporta una familia
no lineal de árboles aprendidos desde los mismos datos. La comparación y selección se realizaron en
`val`; no se utilizó `test` en Model.

El criterio fue maximizar `f1_macro_opt`, con desempate por `f1_micro_opt` y menor
`hamming_loss_opt`. Los hiperparámetros y métricas siguientes se copiaron de
`artifacts/model_metrics_val.json`; las métricas corresponden a umbrales calibrados por clase en
validación, no al umbral fijo 0.50.

| Experimento | Familia / configuración | F1 macro val | F1 micro val | Hamming Loss val |
|---|---|---:|---:|---:|
| `logreg_baseline_unweighted` | LogisticRegression; C=1; sin pesos | 0.7479 | 0.7353 | 0.0268 |
| `rf_baseline_unweighted` | Random Forest; 100 árboles; sin límite de profundidad; sin pesos | 0.6536 | 0.6623 | 0.0387 |
| `logreg_balanced_C0.1` | LogisticRegression; C=0.1; pesos balanceados | 0.6810 | 0.6632 | 0.0476 |
| `logreg_balanced_C0.5` | LogisticRegression; C=0.5; pesos balanceados | 0.6871 | 0.6772 | 0.0454 |
| `logreg_balanced_C1.0` | LogisticRegression; C=1; pesos balanceados | 0.7530 | 0.7375 | 0.0312 |
| `logreg_balanced_C2.0` | LogisticRegression; C=2; pesos balanceados | 0.7674 | 0.7582 | 0.0275 |
| **`logreg_balanced_C5.0`** | **LogisticRegression; C=5; pesos balanceados** | **0.7702** | **0.7662** | **0.0268** |
| `rf_bal_n150_dnone_l1` | Random Forest; 150 árboles; sin límite; hoja=1; balanceado | 0.6794 | 0.6232 | 0.0387 |
| `rf_bal_sub_n150_d30_l1` | Random Forest; 150 árboles; profundidad=30; hoja=1; balanceado por submuestra | 0.6480 | 0.5984 | 0.0379 |
| `rf_bal_n150_d20_l2` | Random Forest; 150 árboles; profundidad=20; hoja=2; balanceado | 0.6498 | 0.5972 | 0.0432 |

La selección final fue `logreg_balanced_C5.0`, con `C=5.0`, `class_weight='balanced'`,
`max_iter=2000`, `solver='lbfgs'` y estrategia OvR. `C` controla inversamente la fuerza de
regularización [9]. Random Forest se configuró con las cantidades de árboles, profundidades, hojas
y ponderaciones indicadas por experimento [10]. Las figuras y la tabla por categoría se preservan
en el notebook y en las salidas listadas a continuación.

![Figura 19. Comparación de experimentos en validación.](./figuras/model/01_comparacion_experimentos_val.png)

El candidato seleccionado lidera el F1 macro de validación (`0.7702`); `C=2.0` queda cerca
(`0.7674`). La diferencia no se presenta como garantía de superioridad en datos futuros.

![Figura 20. F1 por categoría en validación.](./figuras/model/02_f1_por_categoria_val.png)

A02 obtuvo F1 `0.2727` y API8 `0.5000`; los soportes pequeños limitan la estabilidad de estas
estimaciones.

![Figura 21. Hamming Loss por experimento en validación.](./figuras/model/03_hamming_loss_experimentos_val.png)

El candidato seleccionado alcanzó Hamming Loss `0.0268`; en esta métrica, valores menores
representan menos decisiones etiqueta-registro incorrectas.

![Figura 22. Precision, Recall y F1 por categoría en validación.](./figuras/model/04_metricas_por_categoria_val.png)

Las métricas por clase contextualizan el promedio global y evitan ocultar diferencias entre
categorías.

El artefacto seleccionado y sus transformadores se guardaron en `artifacts/model.joblib`,
`artifacts/feature_pipeline.joblib` y `artifacts/label_binarizer.joblib`. Los metadatos registran
las clases, hiperparámetros, criterio de selección y doce umbrales de validación. La serialización
permite inferencia sin reentrenamiento.

---

## 7. Evaluación y resultados

### 7.1 Protocolo independiente

Assess aplicó el modelo seleccionado a las 114 filas del split `test`. Conservó sin cambios los
hiperparámetros y umbrales de validación registrados en `model_metadata.json`. No se usaron las
métricas de test para recalibrar o volver a seleccionar el modelo.

| Métrica | Validation (referencia) | Test independiente | Test − validation |
|---|---:|---:|---:|
| Precision macro | 0.8028 | 0.6788 | -0.1240 |
| Recall macro | 0.7887 | 0.7415 | -0.0472 |
| F1 macro | 0.7702 | 0.6710 | -0.0992 |
| Precision micro | 0.7763 | 0.6747 | -0.1016 |
| Recall micro | 0.7564 | 0.7089 | -0.0475 |
| F1 micro | 0.7662 | 0.6914 | -0.0748 |
| Hamming Loss | 0.0268 | 0.0365 | +0.0097 |

Precision resume qué proporción de las etiquetas emitidas fue correcta; Recall qué proporción de
las etiquetas reales se encontró; F1 combina ambas. El promedio macro pondera por igual cada
categoría, mientras el micro agrega decisiones de todas las clases [11]. Hamming Loss mide la
fracción de decisiones etiqueta-registro incorrectas.

![Figura 23. Comparación de métricas de validación y prueba.](./figuras/assess/01_metricas_val_test.png)

Se observa una caída en F1 macro y micro en `test`. Esta brecha es descriptiva y no permite atribuir
por sí sola una causa específica.

![Figura 24. Hamming Loss en validación y prueba.](./figuras/assess/02_hamming_loss_val_test.png)

La pérdida pasó de `0.0268` en validación a `0.0365` en prueba; el incremento es `0.0097`.

### 7.2 Resultados por categoría

La matriz de cada categoría es binaria y se interpreta como `[[TN, FP], [FN, TP]]`. Un FP es una
alerta emitida en un control; un FN es un ejemplo positivo que no recibió esa categoría. En las
114 filas se acumularon 27 FP y 23 FN entre las 12 decisiones de clase.

| Categoría | Soporte real | TN | FP | FN | TP | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A01:2025 | 10 | 95 | 9 | 0 | 10 | 0.5263 | 1.0000 | 0.6897 |
| A02:2025 | 4 | 104 | 6 | 0 | 4 | 0.4000 | 1.0000 | 0.5714 |
| A03:2025 | 4 | 108 | 2 | 1 | 3 | 0.6000 | 0.7500 | 0.6667 |
| A04:2025 | 21 | 93 | 0 | 8 | 13 | 1.0000 | 0.6190 | 0.7647 |
| A05:2025 | 17 | 97 | 0 | 8 | 9 | 1.0000 | 0.5294 | 0.6923 |
| A07:2025 | 3 | 110 | 1 | 2 | 1 | 0.5000 | 0.3333 | 0.4000 |
| A08:2025 | 4 | 110 | 0 | 0 | 4 | 1.0000 | 1.0000 | 1.0000 |
| API1:2023 | 4 | 108 | 2 | 0 | 4 | 0.6667 | 1.0000 | 0.8000 |
| API2:2023 | 3 | 110 | 1 | 2 | 1 | 0.5000 | 0.3333 | 0.4000 |
| API4:2023 | 3 | 110 | 1 | 1 | 2 | 0.6667 | 0.6667 | 0.6667 |
| API7:2023 | 3 | 111 | 0 | 0 | 3 | 1.0000 | 1.0000 | 1.0000 |
| API8:2023 | 3 | 106 | 5 | 1 | 2 | 0.2857 | 0.6667 | 0.4000 |

Las categorías A07, API2 y API8 presentan F1 `0.4000` con soporte real de solo tres ejemplos cada
una. A02 generó seis FP con cuatro positivos; A04 y A05 acumularon ocho FN cada una. A08 y API7
alcanzaron F1 1.0 en este split, pero sus soportes pequeños impiden generalizar ese resultado como
garantía de desempeño.

### 7.3 Matrices de confusión individuales

Cada imagen conserva los cuatro conteos de la matriz, separada por categoría, sin agruparlas en un
panel. Las interpretaciones se basan en los conteos de `model_metrics_test.json`.

![Figura 25. Matriz de confusión A01:2025 en test.](./figuras/assess/02_confusion_A01_2025_test.png)

A01:2025 detectó los 10 positivos (`FN=0`) pero generó 9 falsos positivos. La precisión baja a
`0.5263`, por lo que estas alertas requieren revisión.

![Figura 26. Matriz de confusión A02:2025 en test.](./figuras/assess/02_confusion_A02_2025_test.png)

A02:2025 encontró los cuatro positivos y no omitió ninguno; seis controles se marcaron por error
(`precision=0.4000`).

![Figura 27. Matriz de confusión A03:2025 en test.](./figuras/assess/02_confusion_A03_2025_test.png)

A03:2025 tuvo tres aciertos positivos, un FN y dos FP. El soporte real fue cuatro.

![Figura 28. Matriz de confusión A04:2025 en test.](./figuras/assess/02_confusion_A04_2025_test.png)

A04:2025 no produjo FP, pero omitió ocho de 21 positivos (`recall=0.6190`).

![Figura 29. Matriz de confusión A05:2025 en test.](./figuras/assess/02_confusion_A05_2025_test.png)

A05:2025 no produjo FP en esta partición y omitió ocho de 17 positivos (`recall=0.5294`). El
resultado no se corrigió alterando el umbral después de evaluar `test`.

![Figura 30. Matriz de confusión A07:2025 en test.](./figuras/assess/02_confusion_A07_2025_test.png)

A07:2025 detectó uno de tres positivos, omitió dos y generó un FP. Con tres casos positivos, la
métrica varía mucho ante un solo error.

![Figura 31. Matriz de confusión A08:2025 en test.](./figuras/assess/02_confusion_A08_2025_test.png)

A08:2025 obtuvo cuatro TP y cero FP/FN. El resultado corresponde únicamente a cuatro positivos y
110 negativos de este split.

![Figura 32. Matriz de confusión API1:2023 en test.](./figuras/assess/02_confusion_API1_2023_test.png)

API1:2023 encontró los cuatro positivos (`recall=1.0000`) y tuvo dos FP (`precision=0.6667`).

![Figura 33. Matriz de confusión API2:2023 en test.](./figuras/assess/02_confusion_API2_2023_test.png)

API2:2023 detectó uno de tres positivos, omitió dos y generó un FP; F1 es `0.4000`.

![Figura 34. Matriz de confusión API4:2023 en test.](./figuras/assess/02_confusion_API4_2023_test.png)

API4:2023 obtuvo dos TP, un FP y un FN. Precision y Recall fueron ambos `0.6667`.

![Figura 35. Matriz de confusión API7:2023 en test.](./figuras/assess/02_confusion_API7_2023_test.png)

API7:2023 clasificó correctamente los tres positivos y los 111 negativos de esta partición. El
soporte positivo es reducido y no acredita el mismo desempeño en proyectos futuros.

![Figura 36. Matriz de confusión API8:2023 en test.](./figuras/assess/02_confusion_API8_2023_test.png)

API8:2023 tuvo dos TP, un FN y cinco FP. Es la menor precisión por clase (`0.2857`) en esta
partición; las alertas necesitan revisión manual.

### 7.4 Errores, generalización y sobreajuste

![Figura 37. F1 por categoría en test.](./figuras/assess/03_f1_por_categoria_test.png)

La figura hace visibles las diferencias por clase; en particular, A07, API2 y API8 tienen F1 bajo
y poco soporte.

![Figura 38. Falsos positivos y falsos negativos por categoría.](./figuras/assess/04_fp_fn_por_categoria_test.png)

Las barras separan falsas alarmas de casos omitidos. A01 concentra nueve FP; A04 y A05 concentran
ocho FN cada una.

![Figura 39. Verdaderos positivos y falsos negativos por categoría.](./figuras/assess/05_tp_fn_por_categoria_test.png)

La figura permite comparar casos positivos encontrados y omitidos. Los FN de A04 y A05 reducen su
recall aunque la precisión de ambas sea 1.0 en `test`.

![Figura 40. Verdaderos negativos y falsos positivos por categoría.](./figuras/assess/06_tn_fp_por_categoria_test.png)

La gráfica contrasta controles correctamente rechazados con controles que produjeron alertas. API8
tiene cinco FP y A02 seis.

F1 macro disminuyó `0.0992`, F1 micro `0.0748` y Hamming Loss aumentó `0.0097` entre `val` y
`test`. Esto es una **brecha observada** y una señal de que el rendimiento puede cambiar en datos
no vistos; no demuestra por sí sola sobreajuste. No se dispone de una comparación equivalente de
métricas de entrenamiento en estos resultados y varias clases tienen solo tres o cuatro positivos.
Para una conclusión causal harían falta datos independientes adicionales, mayor soporte de clases
y un diseño de evaluación que no reutilice este test.

Un ejemplo registrado en el análisis de errores es un caso real de A05 cuya probabilidad fue
`0.480740`, por debajo del umbral congelado `0.75`; se contabiliza como FN. En otra prueba de
integración del artefacto, el fragmento SQL/f-string tuvo probabilidad A05 `0.0638`, también menor
que `0.75`. Son limitaciones predictivas observadas; no se modificaron el modelo, la prueba ni el
umbral para cambiar esos resultados.

---

## 8. Integración y uso de la CLI

### 8.1 Ejecución reproducible

El README describe instalación con Python 3.12 y dependencias fijadas. Desde PowerShell, una vez
instalado el entorno, el comando documentado es:

```powershell
.\.venv\Scripts\vulnminer.exe scan C:\ruta\a\proyecto-microservicios `
  --standards owasp2025,api2023 `
  --format json,html `
  --output C:\ruta\a\proyecto-microservicios\reportes
```

También se puede usar el comando `vulnminer scan ...` con el entorno virtual activado. La ejecución
carga el pipeline y modelo serializados, no vuelve a entrenar y genera `analisis.json` y
`analisis.html`. Los detalles de instalación y argumentos están en [README.md](../README.md).

### 8.2 Entrada, inferencia y reportes

1. La CLI valida la ruta, los estándares, formatos y artefactos.
2. El descubridor identifica los microservicios, manifiestos y archivos soportados.
3. Python se segmenta con AST; Java/configuración se dividen en unidades de líneas.
4. El pipeline serializado crea las mismas 3026 características usadas en entrenamiento.
5. El modelo produce probabilidades; los umbrales por clase previamente definidos convierten esas
   probabilidades en etiquetas.
6. El sistema construye hallazgos potenciales con servicio, archivo, ubicación, evidencia y
   recomendaciones, y exporta los formatos solicitados.

La sección 8.3.2 del PDF exige trece campos conceptuales por hallazgo [1]. La clase `Finding` y su
serialización cubren:

| N.º | Campo requerido | Representación en VulnMiner |
|---:|---|---|
| 1 | Identificador único | `id` / `finding_id` |
| 2 | Nombre del microservicio | `servicio` |
| 3 | Ruta del archivo | `archivo` |
| 4 | Línea o ubicación, cuando se determina | `linea` |
| 5 | Descripción del posible problema | `descripcion` |
| 6 | Evidencia técnica | `evidencia_tecnica` |
| 7 | OWASP Top 10:2025 | `owasp_top_10_2025` |
| 8 | OWASP API Security Top 10:2023, cuando corresponda | `owasp_api_2023` |
| 9 | CWE, cuando se puede establecer | `cwe` |
| 10 | Confianza de predicción | `confianza_modelo` |
| 11 | Severidad estimada y justificación | `severidad_estimada`, `justificacion_severidad` |
| 12 | Recomendación de remediación | `recomendacion_remediacion` |
| 13 | Estado de verificación | `estado_verificacion` |

El JSON conserva ambos campos de categoría por separado y separa severidad de su justificación; por
eso representa los trece conceptos mediante catorce claves. La confianza del modelo no determina la
severidad. El estado no equivale a confirmación dinámica.

### 8.3 Evidencia E2E

`tests/test_cli_integration.py` construye proyectos temporales y ejecuta la CLI desde la raíz del
proyecto sintético. El escenario vulnerable incorpora Python, Java y configuración; la prueba
verifica artefactos JSON/HTML, agrupación por servicio/categoría, campos del hallazgo, advertencias
y cobertura mínima de cinco categorías OWASP 2025 y cuatro API 2023. La bitácora registra tres
servicios, siete archivos, siete hallazgos potenciales y cero vulnerabilidades confirmadas.

El escenario benigno produce una alerta API4 observada como falso positivo y conserva la advertencia
de que un reporte sin hallazgos no garantiza seguridad. El escenario inválido comprueba rutas,
argumentos y archivos vacíos, binarios o con UTF-8 no válido; los errores son explícitos y los
archivos omitidos quedan trazados.

---

## 9. Pruebas, limitaciones y riesgos

### 9.1 Pruebas automatizadas

Ejecución completa realizada para esta entrega:

```text
.\.venv\Scripts\pytest.exe -v
======================== 1 failed, 30 passed in 10.48s ========================
```

La única falla fue `tests/test_model_training.py::test_serialized_model_artifacts_load_and_infer_for_cli`.
La carga de `model.joblib`, `feature_pipeline.joblib` y `label_binarizer.joblib`, la transformación,
la predicción de tres entradas y la forma de probabilidades pasan dentro de esa prueba. La aserción
espera A05 para el fragmento SQL/f-string; el modelo no la emitió porque su probabilidad es `0.0638`
y el umbral serializado es `0.75`. La evidencia identifica una **limitación predictiva respecto de
esa expectativa**, no una falla de integración. La prueba, el modelo y los umbrales se conservaron.

En el mismo recorrido, las pruebas E2E de CLI (tres), evaluación independiente, dataset,
transformaciones, notebook Explore y catálogo pasaron. Por tanto, el estado no se presenta como
"suite completamente aprobada": el resultado reproducido es **30/31**, con una limitación
predictiva documentada.

### 9.2 Limitaciones

- **Soporte por categoría:** A07, API2 y API8 tienen tres positivos de prueba; las estimaciones son
  inestables ante uno o dos errores.
- **Falsos negativos:** A04 y A05 omitieron ocho positivos cada una. Una predicción negativa no debe
  usarse para descartar una revisión.
- **Falsos positivos:** A01 acumuló nueve, A02 seis y API8 cinco en `test`; requieren triage humano.
- **Brecha val-test:** la diferencia de métricas es real en este split, pero no prueba por sí sola
  sobreajuste ni establece causalidad.
- **Generalización:** la mayoría de `train` proviene de dos benchmarks; la prueba funcional de CLI
  usa fixtures sintéticos. No se ha medido el desempeño en repositorios externos reales ni en el
  proyecto desconocido que debe proporcionar el docente.
- **Cobertura parcial:** ocho de las veinte categorías oficiales permanecen `No evaluada` por falta
  de soporte. La CLI no debe interpretarse como cobertura exhaustiva de OWASP.
- **Naturaleza estática del análisis:** el contexto de autorización, lógica de negocio, despliegue y
  comportamiento en ejecución puede requerir pruebas dinámicas y revisión manual.
- **Umbrales por clase:** son decisiones calibradas en `val`; su resultado depende de la mezcla de
  datos y del objetivo de priorización. No representan probabilidades de explotación ni severidad.
- **Dependencia del catálogo:** la severidad es una estimación con justificación basada en metadatos
  de categoría; no sustituye evaluación de riesgo contextual.

### 9.3 Integridad y uso responsable

No se ajustaron hiperparámetros ni umbrales a partir de `test`. Los reportes distinguen hallazgos
potenciales de vulnerabilidades confirmadas y muestran explícitamente categorías no evaluadas. No
se afirma que una salida vacía certifique seguridad, ni que una alerta del modelo demuestre
explotabilidad.

---

## 10. Conclusiones

1. VulnMiner integra un flujo reproducible de cinco fases SEMMA desde fuentes etiquetadas hasta
   clasificación y reportes CLI; el modelo y sus transformaciones se reutilizan sin reentrenar por
   ejecución.
2. El dataset final tiene 724 registros, particiones auditadas y 3026 características híbridas. La
   agrupación por familia/origen y el ajuste de TF-IDF exclusivamente en `train` reducen riesgos de
   fuga entre particiones.
3. Entre diez candidatos, `logreg_balanced_C5.0` obtuvo el mayor F1 macro optimizado en validación
   (`0.7702`). En test independiente alcanzó F1 macro `0.6710`, F1 micro `0.6914` y Hamming Loss
   `0.0365`.
4. Los resultados muestran errores distintos por categoría: falsos positivos en A01/A02/API8 y
   falsos negativos en A04/A05. Las clases de soporte pequeño impiden conclusiones fuertes sobre su
   generalización.
5. La herramienta satisface la demostración funcional reproducible con fixtures sintéticos y
   evidencia cobertura mínima multietiqueta. La ejecución sobre un proyecto desconocido proporcionado
   por el docente y la validación en repositorios externos reales siguen pendientes.
6. La salida debe emplearse como ayuda de priorización. La verificación de una vulnerabilidad y la
   determinación de su severidad requieren contexto y revisión especializada.

---

## 11. Trazabilidad del informe

La matriz viva requisito–módulo–prueba–evidencia está en [docs/PROGRESO.md](./PROGRESO.md), que se
actualiza junto con este informe. Las evidencias primarias de cifras y resultados son los CSV/JSON
de datos y métricas, los notebooks ejecutados, las figuras exportadas, el código y las pruebas
indicadas en las tablas anteriores.

**Nota de control documental:** no se encontró `docs/AUDITORIA_FINAL.md` ni una matriz de
trazabilidad como archivo independiente. Para este informe se consultó la matriz contenida en
`docs/PROGRESO.md` y se verificaron las fuentes primarias disponibles; no se atribuyen afirmaciones
a un documento ausente.

La sección 9.7 del PDF solicita un informe que describa problema, metodología, arquitectura,
experimentos, resultados, limitaciones y conclusiones [1]. Los apartados 1, 3–10 de este documento
cubren esos elementos. Los notebooks y las figuras enlazadas aportan evidencia visual individual
de Sample, Explore, Modify, Model y Assess. Los requerimientos RF01–RF10 y las diez condiciones de
aceptación quedan relacionados en la sección 2; la evidencia por módulo y prueba permanece en la
matriz de PROGRESO.

---

## 12. Referencias

El PDF no prescribe un estilo bibliográfico concreto. Se usa numeración consecutiva para mantener
trazabilidad entre las citas y los documentos/referencias. Las páginas web se consultaron el
30 de noviembre de 2026; las fuentes del dataset se identifican además por commit SHA en el
manifiesto local.

1. Universidad de las Fuerzas Armadas ESPE. (2026). *Modelo_mineria_datos (1): Desarrollo de
   Software Seguro, Laboratorio 1* [PDF de requisitos del laboratorio, repositorio VulnMiner,
   secciones 7.1–7.5, 8.3.2, 9 y 10].
2. OWASP Foundation. (2025). *OWASP Top 10:2025 — Introduction*.
   <https://top10.owasp.org/2025/0x00_2025-Introduction/>.
3. OWASP API Security Project. (2023). *OWASP API Security Top 10:2023*.
   <https://owasp.org/API-Security/editions/2023/en/0x11-t10/>.
4. OWASP Benchmark Project. (s. f.). *BenchmarkJava v1.2* [código fuente, commit
   `10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17`].
   <https://github.com/OWASP-Benchmark/BenchmarkJava/tree/10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17>.
5. OWASP Benchmark Project. (s. f.). *BenchmarkPython v0.1* [código fuente, commit
   `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`].
   <https://github.com/OWASP-Benchmark/BenchmarkPython/tree/f1291485808b66e20ddb6b01b10dc71b3df8c8ba>.
6. erev0s. (s. f.). *VAmPI* [código fuente, commit
   `f16052dce83f05847133ec98f01c5193a41de7d8`].
   <https://github.com/erev0s/VAmPI/tree/f16052dce83f05847133ec98f01c5193a41de7d8>.
7. MITRE. (s. f.). *Common Weakness Enumeration (CWE)*. <https://cwe.mitre.org/>.
8. Scikit-learn developers. (2026). *TfidfVectorizer* (scikit-learn 1.9).
   <https://scikit-learn.org/1.9/modules/generated/sklearn.feature_extraction.text.TfidfVectorizer.html>.
9. Scikit-learn developers. (2026). *LogisticRegression* (scikit-learn 1.9).
   <https://scikit-learn.org/1.9/modules/generated/sklearn.linear_model.LogisticRegression.html>.
10. Scikit-learn developers. (2026). *RandomForestClassifier* (scikit-learn 1.9).
    <https://scikit-learn.org/1.9/modules/generated/sklearn.ensemble.RandomForestClassifier.html>.
11. Scikit-learn developers. (2026). *Classification metrics* (scikit-learn 1.9).
    <https://scikit-learn.org/1.9/modules/model_evaluation.html#classification-metrics>.

### Fuentes internas consultadas

- [README.md](../README.md): instalación, uso CLI y advertencias.
- [PROGRESO.md](./PROGRESO.md): fases, matriz de trazabilidad y pruebas registradas.
- [DICCIONARIO_DATOS.md](./DICCIONARIO_DATOS.md): esquema, fuentes, deduplicación y particiones.
- [EXPLORE_CONCLUSIONES.md](./EXPLORE_CONCLUSIONES.md): estadísticas y representatividad.
- [sources_manifest.json](../data/processed/sources_manifest.json): URL, commit, licencia y conteo por fuente.
- `artifacts/model_metrics_val.json` y `artifacts/model_metrics_test.json`: métricas reproducibles.
- `artifacts/model_metadata.json`: modelo, hiperparámetros, clases y umbrales.
- `notebooks/01_sample.ipynb`–`notebooks/05_assess.ipynb`: desarrollo SEMMA y salidas ejecutadas.
- `docs/figuras/sample/`, `docs/figuras/explore/`, `docs/figuras/modify/`,
  `docs/figuras/model/` y `docs/figuras/assess/`: 40 figuras individuales exportadas.
- `src/vulnminer/` y `tests/`: implementación, serialización, inferencia, reporting y verificación.
