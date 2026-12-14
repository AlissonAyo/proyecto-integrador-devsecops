# Fase 4: Model — Guía visual de estudio
> VulnMiner · SEMMA · Desarrollo de Software Seguro · ESPE

---

## Propósito de Model

Model aprende patrones a partir de ejemplos etiquetados y compara clasificadores supervisados.
Su salida es un modelo serializado que puede clasificar fragmentos nuevos sin entrenarse en cada ejecución.

```mermaid
flowchart LR
    A["X_train, y_train"] -->|"fit"| B["10 candidatos"]
    B --> C["probabilidades en val"]
    C --> D["umbrales por categoría"]
    D --> E["métricas comparables"]
    E --> F["selección del modelo"]
    F --> G["modelo + pipeline .joblib"]
    T["test"] -. "reservado" .-> H["Assess"]
```

**Regla de independencia:** los experimentos se ajustaron en `train`; selección y calibración de
umbrales usan `val`. `test` no se carga ni se evalúa en esta fase.

---

## 1. Clasificación multietiqueta y One-vs-Rest

1. **¿Qué es?** Un problema donde un fragmento puede recibir varias categorías OWASP. One-vs-Rest
   (OvR) entrena un clasificador binario por cada categoría.
2. **¿Para qué sirve?** Permite que un mismo código tenga, por ejemplo, más de una etiqueta potencial,
   sin imponer que las categorías sean mutuamente excluyentes.
3. **¿Cómo funciona?** Cada estimador calcula evidencia para una categoría contra todas las demás;
   las probabilidades se comparan después con el umbral correspondiente a esa categoría.
4. **¿Dónde lo utilizamos en VulnMiner?** `OneVsRestClassifier` ajusta los modelos del módulo
   `src/vulnminer/ml/training.py` sobre matrices de características de Modify.
5. **¿Con qué conocimiento previo puedo relacionarlo?** Como una lista de campos booleanos en una
   tabla relacional: cada categoría puede valer 0 o 1 independientemente de las otras.
6. **¿Qué podría preguntarme el docente?** ¿Por qué una clasificación multietiqueta no debe
   representarse como una única etiqueta excluyente?

### Analogía

Un fragmento es una solicitud que pasa por doce revisores distintos. Cada revisor evalúa una categoría
OWASP y puede marcarla independientemente; no existe obligación de elegir una sola.

---

## 2. Regresión Logística

1. **¿Qué es?** Un clasificador lineal que estima una probabilidad a partir de una combinación
   ponderada de características.
2. **¿Para qué sirve?** Es una línea base eficiente para matrices grandes y dispersas como TF-IDF,
   y permite comparar señales aprendidas con otros algoritmos.
3. **¿Cómo funciona?** Para cada clase calcula una combinación `z = w·x + b` y la convierte a una
   probabilidad; el parámetro `C` controla la fuerza de regularización.
4. **¿Dónde lo utilizamos en VulnMiner?** En OvR, con `solver='lbfgs'`, `max_iter=2000` y varios
   valores de `C`; el seleccionado usa `C=5.0` y pesos balanceados.
5. **¿Con qué conocimiento previo puedo relacionarlo?** Los pesos `w` se parecen a parámetros de un
   modelo lineal en Python; TF-IDF aporta columnas numéricas por token, como atributos de una tabla.
6. **¿Qué podría preguntarme el docente?** ¿Qué cambia al aumentar `C` y por qué se usa
   `class_weight='balanced'`?

| Hiperparámetro seleccionado | Valor | Interpretación |
|---|---:|---|
| `C` | `5.0` | Inverso de la fuerza de regularización |
| `class_weight` | `balanced` | Aumenta el peso de clases menos frecuentes |
| `max_iter` | `2000` | Límite de iteraciones del optimizador |
| `solver` | `lbfgs` | Algoritmo de optimización utilizado |
| Estrategia | `OneVsRestClassifier` | Un estimador binario por clase |

---

## 3. Random Forest

1. **¿Qué es?** Un conjunto de árboles de decisión ajustados sobre muestras y atributos aleatorios.
2. **¿Para qué sirve?** Aporta un algoritmo supervisado no lineal para contrastar patrones y
   decisiones frente a Regresión Logística.
3. **¿Cómo funciona?** Los árboles producen predicciones y el bosque agrega sus resultados. En esta
   fase se comparan cantidad de árboles, profundidad, tamaño mínimo de hoja y pesos de clase.
4. **¿Dónde lo utilizamos en VulnMiner?** Como candidato OvR en cuatro experimentos, incluyendo un
   baseline y variantes con balanceo.
5. **¿Con qué conocimiento previo puedo relacionarlo?** Como varios árboles `if/else` que votan; a
   diferencia de reglas OWASP escritas a mano, cada árbol se aprende desde datos etiquetados.
6. **¿Qué podría preguntarme el docente?** ¿Por qué comparar un bosque con un modelo lineal y cómo
   se evita afirmar que un candidato gana sin medirlo en validación?

> **Importante:** los árboles son parte de un modelo aprendido. No sustituyen al dataset ni convierten
> las reglas manuales de análisis estático en el clasificador principal.

---

## 4. Métricas, umbrales y selección

1. **¿Qué es?** Métricas resumen distintos tipos de error; un umbral convierte probabilidades en
   decisiones binarias por categoría.
2. **¿Para qué sirve?** Permite comparar precisión y cobertura, especialmente cuando hay
   desbalance entre clases, y explicitar cómo se elige el modelo.
3. **¿Cómo funciona?** Se evalúa `F1 = 2·(precision·recall)/(precision+recall)`. Macro promedia
   categorías por igual; micro agrega sus decisiones. El umbral por clase se busca en `val`.
4. **¿Dónde lo utilizamos en VulnMiner?** `training.py` calcula precision, recall, F1 macro/micro y
   Hamming loss. La selección maximiza F1 macro optimizado; desempata por F1 micro y menor Hamming.
5. **¿Con qué conocimiento previo puedo relacionarlo?** Precision pregunta “de lo que marqué,
   ¿cuánto era correcto?”; recall pregunta “de lo que existía, ¿cuánto encontré?”, como consultas
   sobre filas verdaderas y recuperadas de una tabla.
6. **¿Qué podría preguntarme el docente?** ¿Por qué F1 macro es adecuado para clases desbalanceadas
   y qué riesgo existe al ajustar umbrales sobre `test`?

### Fórmula explicada

```text
precision = VP / (VP + FP)       recall = VP / (VP + FN)
                         F1 = 2 × precision × recall / (precision + recall)
```

`VP`: verdaderos positivos · `FP`: falsos positivos · `FN`: falsos negativos.
Un umbral mayor puede reducir etiquetas emitidas y cambiar el equilibrio entre precision y recall.

### Ejemplo didáctico

Si un detector encuentra 8 de 10 casos existentes y 8 de sus 10 alertas son correctas, entonces
recall y precision son `0.8`, y F1 también es `0.8`. Es solo un ejemplo para explicar la fórmula,
no una medición de VulnMiner.

---

## 5. Persistencia e inferencia

1. **¿Qué es?** Serializar es guardar un objeto Python entrenado para cargarlo posteriormente.
2. **¿Para qué sirve?** Evita repetir el entrenamiento cuando la herramienta procesa otro proyecto.
3. **¿Cómo funciona?** `joblib.dump` escribe modelo y pipeline; `joblib.load` los recupera para
   transformar fragmentos, obtener probabilidades y aplicar umbrales.
4. **¿Dónde lo utilizamos en VulnMiner?** `artifacts/model.joblib`, `feature_pipeline.joblib`,
   `label_binarizer.joblib` y `model_metadata.json`.
5. **¿Con qué conocimiento previo puedo relacionarlo?** Como persistir objetos o registros para
   reutilizarlos entre ejecuciones; la CLI cargará los artefactos en lugar de entrenar de nuevo.
6. **¿Qué podría preguntarme el docente?** ¿Por qué serializar también el pipeline y qué pasaría si
   se transformara texto con un preprocesador distinto al usado en entrenamiento?

---

## Ejecución reproducible y límite de la fase

El notebook `notebooks/04_model.ipynb` sigue las siete actividades del PDF 7.4 y presenta la tabla
de diez experimentos, métricas reales de validación, tablas por clase, cuatro gráficos e inferencia
con los artefactos existentes. No vuelve a entrenar ni carga la matriz `test`.

### Visualizaciones ejecutadas

| PNG (300 DPI) | Representación | Lectura real |
|---|---|---|
| `01_comparacion_experimentos_val.png` | F1 macro y micro de los diez candidatos | `logreg_balanced_C5.0` lidera en F1 macro (`0.7702`); `C2.0` queda cerca (`0.7674`). |
| `02_f1_por_categoria_val.png` | F1 por cada categoría OWASP | A02 obtiene `0.2727`; API8, `0.5000`. |
| `03_hamming_loss_experimentos_val.png` | Hamming Loss por candidato | El seleccionado alcanza `0.0268`; menor es mejor. |
| `04_metricas_por_categoria_val.png` | Precision, Recall y F1 por categoría | Incluye el soporte de validación para contextualizar categorías con pocos casos. |

Cada gráfico se exporta como figura individual, con valores visibles y paleta pastel uniforme. La notebook
se ejecutó con 25 celdas, incluidas 8 celdas de código; los resultados y salidas quedaron guardados.

| Datos / partición | Uso en Model |
|---|---|
| `train` | Ajuste de estimadores (hecho en el script de entrenamiento) |
| `val` | Comparación, selección y umbrales por categoría |
| `test` | **No usado**; queda reservado para Assess |

**Resultado experimental real de VulnMiner:** `logreg_balanced_C5.0` obtuvo F1 macro `0.7702`,
F1 micro `0.7662` y Hamming loss `0.0268` en validación con umbrales optimizados. Con umbral fijo
`0.50`, su F1 macro fue `0.6456`. Estas cifras son exclusivamente de `val`.

| Categoría | Soporte real en val | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| A01:2025 | 9 | 0.6429 | 1.0000 | 0.7826 |
| A02:2025 | 14 | 0.3750 | 0.2143 | 0.2727 |
| A03:2025 | 4 | 1.0000 | 0.7500 | 0.8571 |
| A04:2025 | 10 | 1.0000 | 1.0000 | 1.0000 |
| A05:2025 | 18 | 0.8824 | 0.8333 | 0.8571 |
| A07:2025 | 3 | 0.6667 | 0.6667 | 0.6667 |
| A08:2025 | 4 | 1.0000 | 1.0000 | 1.0000 |
| API1:2023 | 4 | 0.8000 | 1.0000 | 0.8889 |
| API2:2023 | 3 | 0.6667 | 0.6667 | 0.6667 |
| API4:2023 | 3 | 0.6000 | 1.0000 | 0.7500 |
| API7:2023 | 3 | 1.0000 | 1.0000 | 1.0000 |
| API8:2023 | 3 | 1.0000 | 0.3333 | 0.5000 |

**Limitación predictiva observada:** el fragmento SQL/f-string fijado en la prueba de integración
se transforma e infiere con éxito, pero la probabilidad A05 obtenida (`0.0638`) es menor que su
umbral guardado (`0.75`), por lo que A05 no se emite. Esto no es un fallo de carga de artefactos.
Se conserva el ejemplo y el umbral: no deben ajustarse para forzar una predicción favorable.

> La confianza del modelo no es severidad ni confirmación de vulnerabilidad. El resultado representa
> una predicción para revisión; la evaluación independiente y las limitaciones se abordarán en Assess.

---

## Analogía general

Entrenar es enseñar a un equipo con expedientes etiquetados (`train`). Validar es realizar un simulacro
con casos separados para escoger el equipo y los criterios (`val`). El examen final (`test`) se guarda
sin consultar hasta Assess; practicar con sus respuestas falsearía la evaluación.

---

## Preguntas para defensa oral

1. **Básica:** ¿Qué significa que VulnMiner es un clasificador supervisado multietiqueta?
2. **Básica-intermedia:** ¿Qué diferencia hay entre `train`, `val` y `test` en esta fase?
3. **Intermedia:** ¿Por qué se comparan Regresión Logística y Random Forest?
4. **Intermedia-avanzada:** ¿Por qué se seleccionó por F1 macro y qué significa un umbral por clase?
5. **Avanzada:** Si el modelo carga correctamente pero no emite A05 para un ejemplo SQLi, ¿es integración
   o limitación predictiva? ¿Qué evidencia separa ambos casos y qué no se debe manipular?

---

## Ejercicios prácticos

1. Abre `notebooks/04_model.ipynb` y ordena los diez candidatos por F1 macro de validación.
   Explica por qué el ganador por F1 macro no necesariamente es el ganador por F1 micro.
2. Carga los artefactos serializados e inspecciona la probabilidad y el umbral de una categoría para
   un fragmento. Registra la salida observada; no cambies el umbral ni presentes la predicción como
   una vulnerabilidad confirmada.
