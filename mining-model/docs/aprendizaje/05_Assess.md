# Fase 5: Assess — Guía visual de estudio
> VulnMiner · SEMMA · Desarrollo de Software Seguro · ESPE

---

## Propósito de Assess

Assess mide cómo se comporta el modelo seleccionado en datos reservados que no participaron en su
entrenamiento, selección ni calibración.

```mermaid
flowchart LR
    A["modelo congelado"] --> C["probabilidades sobre X_test"]
    B["umbrales de val congelados"] --> D["etiquetas predichas"]
    C --> D
    E["y_test"] --> F["métricas + matrices"]
    D --> F
    F --> G["falsos positivos / falsos negativos"]
    H["métricas val registradas"] -. "solo comparar" .-> I["brecha val-test"]
```

**Regla de independencia:** se evalúa una sola vez en el split `test`. No se ajusta el modelo ni se
modifican hiperparámetros o umbrales a partir de sus resultados.

---

## 1. Conjunto de prueba independiente

1. **¿Qué es?** `test` es una partición reservada para la evaluación final del modelo ya seleccionado.
2. **¿Para qué sirve?** Estima el desempeño sobre observaciones no usadas para tomar decisiones
   durante entrenamiento y selección.
3. **¿Cómo funciona?** El estimador calcula probabilidades en `X_test`; se comparan contra `y_test`
   con los mismos umbrales calibrados anteriormente en `val`.
4. **¿Dónde lo utilizamos en VulnMiner?** `scripts/run_model_assessment.py` carga `X_test.npz`,
   `y_test.npy`, el modelo serializado y los metadatos de Model.
5. **¿Con qué conocimiento previo puedo relacionarlo?** Como separar filas de una base de datos en
   conjuntos independientes antes de sacar conclusiones sobre un sistema.
6. **¿Qué podría preguntarme el docente?** ¿Por qué no se debe elegir el umbral que más favorece al
   modelo después de ver `test`?

### Analogía

`train` es el material de estudio; `val` es el simulacro que permite escoger el procedimiento;
`test` es el examen final que se corrige una sola vez y no se usa para volver a estudiar.

---

## 2. Métricas multietiqueta

1. **¿Qué es?** Medidas que resumen la calidad de las predicciones binarias para cada categoría.
2. **¿Para qué sirve?** Explica tanto qué tan confiables son las etiquetas emitidas como qué proporción
   de las etiquetas reales se encontró.
3. **¿Cómo funciona?** Precision mide aciertos entre alertas; recall mide aciertos entre positivos
   reales; F1 combina ambas. Macro promedia por clase y micro agrega todas las decisiones.
4. **¿Dónde lo utilizamos en VulnMiner?** Se registran Precision, Recall, F1 macro/micro y Hamming
   Loss globales, además de métricas por categoría en `per_class_metrics_test.csv`.
5. **¿Con qué conocimiento previo puedo relacionarlo?** Como comparar conjuntos de filas consultadas
   con filas correctas en una tabla; macro evita que las categorías grandes dominen el promedio.
6. **¿Qué podría preguntarme el docente?** ¿Qué diferencia existe entre F1 macro y F1 micro en un
   conjunto con clases desbalanceadas?

### Fórmulas visuales

```text
Precision = TP / (TP + FP)       Recall = TP / (TP + FN)
F1        = 2 × Precision × Recall / (Precision + Recall)
Hamming   = decisiones incorrectas / todas las decisiones etiqueta-registro
```

`TP`: verdadero positivo · `FP`: falso positivo · `FN`: falso negativo · `TN`: verdadero negativo.

---

## 3. Matrices de confusión y errores

1. **¿Qué es?** Una tabla por categoría que cuenta predicciones correctas e incorrectas frente a
   la etiqueta real.
2. **¿Para qué sirve?** Identifica si una categoría produce principalmente falsas alarmas o casos
   omitidos.
3. **¿Cómo funciona?** Cada categoría es una decisión binaria y su matriz es
   `[[TN, FP], [FN, TP]]`; en multilabel se genera una matriz por clase.
4. **¿Dónde lo utilizamos en VulnMiner?** El runner exporta doce matrices y un CSV de errores con
   identificadores de registro, etiqueta, probabilidad y umbral.
5. **¿Con qué conocimiento previo puedo relacionarlo?** Como una tabla de verdad para una condición
   booleana en Python; FP y FN son errores distintos y tienen implicaciones diferentes para AppSec.
6. **¿Qué podría preguntarme el docente?** ¿Qué riesgo práctico representa un falso negativo y por
   qué una alerta positiva no confirma por sí sola una vulnerabilidad?

### Ejemplo didáctico

Si un fragmento seguro se marca como vulnerable, es un FP. Si un fragmento vulnerable no recibe la
etiqueta, es un FN. Es un ejemplo conceptual, no una medición experimental.

---

## 4. Generalización y posible sobreajuste

1. **¿Qué es?** Generalización es mantener desempeño en datos no vistos; sobreajuste es aprender
   demasiado de particularidades de los datos de entrenamiento.
2. **¿Para qué sirve?** Ayuda a detectar cuándo las métricas de validación pueden sobrestimar el
   comportamiento en nuevos fragmentos.
3. **¿Cómo funciona?** Se comparan métricas registradas de validación con métricas de test obtenidas
   una sola vez, sin recalibrar después de observar la diferencia.
4. **¿Dónde lo utilizamos en VulnMiner?** El notebook compara `val` y `test` con idénticos umbrales y
   muestra la diferencia `test - val`.
5. **¿Con qué conocimiento previo puedo relacionarlo?** Como una prueba en ejercicios conocidos frente
   a un examen con preguntas nuevas; una brecha es una señal que requiere análisis, no una causa probada.
6. **¿Qué podría preguntarme el docente?** ¿Una caída de validación a test demuestra por sí sola
   sobreajuste? ¿Qué evidencia adicional sería útil?

---

## 5. Umbrales congelados y reproducibilidad

1. **¿Qué es?** Un umbral convierte probabilidades en decisiones; congelarlo significa conservar el
   valor definido antes de abrir el conjunto de prueba.
2. **¿Para qué sirve?** Mantiene justa la evaluación y permite repetir las mismas decisiones.
3. **¿Cómo funciona?** `model_metadata.json` contiene un umbral por clase; la evaluación lo aplica
   sin llamar a optimización ni a `fit`.
4. **¿Dónde lo utilizamos en VulnMiner?** El JSON de Assess registra el origen de los umbrales y
   copia sus valores sin alteración.
5. **¿Con qué conocimiento previo puedo relacionarlo?** Como congelar una configuración versionada
   en Git antes de ejecutar una prueba de aceptación.
6. **¿Qué podría preguntarme el docente?** Si un umbral de A05 no detecta un caso en test, ¿por qué
   cambiarlo después invalidaría la evaluación?

---

## Resultado experimental real de VulnMiner

El modelo evaluado fue `logreg_balanced_C5.0`, con hiperparámetros `C=5.0`,
`class_weight='balanced'`, `max_iter=2000` y los umbrales previamente almacenados en Model.
Se mantuvieron sin cambios.

| Métrica | Validación (referencia) | Test independiente | Test − validación |
|---|---:|---:|---:|
| Precision macro | 0.8028 | 0.6788 | -0.1240 |
| Recall macro | 0.7887 | 0.7415 | -0.0472 |
| F1 macro | 0.7702 | 0.6710 | -0.0992 |
| Precision micro | 0.7763 | 0.6747 | -0.1016 |
| Recall micro | 0.7564 | 0.7089 | -0.0475 |
| F1 micro | 0.7662 | 0.6914 | -0.0748 |
| Hamming loss | 0.0268 | 0.0365 | +0.0097 |

En las `114` filas de test se contaron `27` falsos positivos y `23` falsos negativos por decisión
etiqueta-registro. Una misma fila puede contribuir errores en varias categorías.

---

## Visualizaciones ejecutadas

La notebook conserva **18 PNG individuales**, cada uno a 300 DPI. Las doce matrices no se agrupan
en una figura de paneles; cada matriz tiene sus conteos, etiquetas Real/Predicho y una interpretación
concreta debajo de la salida.

| Figura | Contenido |
|---|---|
| `01_metricas_val_test.png` | Precision, Recall y F1 macro/micro de validación y test |
| `02_hamming_loss_val_test.png` | Hamming Loss de validación frente a test |
| `02_confusion_<categoría>_test.png` (12 PNG) | Una matriz `[[TN, FP], [FN, TP]]` por categoría OWASP |
| `03_f1_por_categoria_test.png` | F1 por clase con su soporte test |
| `04_fp_fn_por_categoria_test.png` | Falsos positivos y falsos negativos por clase |
| `05_tp_fn_por_categoria_test.png` | Positivos acertados frente a positivos omitidos |
| `06_tn_fp_por_categoria_test.png` | Controles acertados frente a falsas alarmas |

Cada gráfico usa una paleta pastel uniforme, títulos, ejes y valores visibles. Las barras de aciertos
y errores complementan las matrices, sin reemplazarlas.

---

## Lectura por categoría

| Categoría | Soporte test | FP | FN | F1 |
|---|---:|---:|---:|---:|
| A01:2025 | 10 | 9 | 0 | 0.6897 |
| A02:2025 | 4 | 6 | 0 | 0.5714 |
| A03:2025 | 4 | 2 | 1 | 0.6667 |
| A04:2025 | 21 | 0 | 8 | 0.7647 |
| A05:2025 | 17 | 0 | 8 | 0.6923 |
| A07:2025 | 3 | 1 | 2 | 0.4000 |
| A08:2025 | 4 | 0 | 0 | 1.0000 |
| API1:2023 | 4 | 2 | 0 | 0.8000 |
| API2:2023 | 3 | 1 | 2 | 0.4000 |
| API4:2023 | 3 | 1 | 1 | 0.6667 |
| API7:2023 | 3 | 0 | 0 | 1.0000 |
| API8:2023 | 3 | 5 | 1 | 0.4000 |

Las categorías A07, API2 y API8 tuvieron F1 `0.4000` con soporte de solo tres casos cada una.
A02 obtuvo precision `0.4000` con cuatro positivos: generó seis falsos positivos.
A04 y A05 acumularon ocho falsos negativos cada una.

---

## Ejemplos entrada → procesamiento → salida

| Ejemplo real (ID) | Etiqueta real | Decisión | Evidencia |
|---|---|---|---|
| `VM-0033` | Ninguna (negativo) | FP A01 | Probabilidad A01 `0.471358` supera el umbral congelado `0.30` |
| `VM-0039` | A04:2025 | FN A04 | Probabilidad A04 `0.430934` queda bajo el umbral `0.45` |
| `VM-0366` | A05:2025 | FN A05 | Probabilidad A05 `0.480740` queda bajo el umbral `0.75` |

Los identificadores y valores provienen de `error_analysis_test.csv`. Las probabilidades indican la
decisión del clasificador; no representan severidad ni confirmación de hallazgos.

---

## Interpretación responsable

El F1 macro de test fue `0.0992` puntos menor que el de validación; el F1 micro fue `0.0748` menor.
Hamming loss subió `0.0097`. Esto muestra una brecha observada de generalización para este split.

No demuestra por sí solo sobreajuste: la evaluación no incluye una curva de aprendizaje ni un resultado
comparable de entrenamiento. Además, varias clases tienen soporte de solo 3–4 ejemplos, así que una
predicción cambia bastante su métrica.

**No se modificaron** hiperparámetros ni umbrales tras consultar test. Un ajuste futuro requeriría una
nueva validación y un test independiente no usado para tomar esa decisión.

---

## Pruebas funcionales CLI

La notebook ejecuta la prueba unitaria de métricas/matrices (`1 passed`) y
`tests/test_cli_integration.py` (`3 passed`), con escenarios vulnerables, benignos e inválidos.
Estos son fixtures sintéticos que no pertenecen al entrenamiento; no sustituyen una evaluación
documentada sobre repositorios externos reales.

La notebook lee el reporte de Assess ya generado y no vuelve a ejecutar el runner que lo escribe.
Así conserva la marca temporal y los resultados existentes mientras verifica sus referencias.

---

## Analogía cotidiana

La matriz de confusión es como revisar una lista de invitaciones: los FP son personas agregadas por
error y los FN son personas omitidas. En seguridad, es importante medir ambos tipos, porque las
consecuencias de una falsa alarma y de no detectar un caso pueden ser distintas.

---

## Preguntas para defensa oral

1. **Básica:** ¿Qué significa evaluar con un conjunto de prueba independiente?
2. **Básica-intermedia:** ¿Cuál es la diferencia entre precision y recall?
3. **Intermedia:** ¿Cómo se interpreta una matriz `[[TN, FP], [FN, TP]]`?
4. **Intermedia-avanzada:** ¿Qué indican las diferencias de F1 macro y Hamming loss entre `val` y `test`?
5. **Avanzada:** ¿Por qué una caída en test no prueba por sí sola sobreajuste y por qué no se deben
   ajustar umbrales después de observarla?

---

## Ejercicios prácticos

1. En `notebooks/05_assess.ipynb`, compara A04 y A05. Explica cómo pueden tener precision `1.0` y
   aun así acumular ocho falsos negativos cada una.
2. Selecciona un registro FP y uno FN del CSV de errores. Calcula qué cambio produciría variar el
   umbral como ejercicio didáctico; no guardes ese cambio ni presentes el resultado como métrica oficial.
