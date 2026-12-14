# Fase 3: Modify — Guía de Estudio Visual
> VulnMiner · SEMMA · Desarrollo de Software Seguro · ESPE

---

## ¿Qué hace la Fase Modify?

**Entrada**: Texto crudo de código Java/Python y archivos de configuración.  
**Salida**: Matrices numéricas `X_train`, `X_val`, `X_test` listas para el clasificador.

> El modelo supervisado no "lee" código. Solo aprende de números.  
> Modify es la etapa que convierte texto → números.

---

```mermaid
flowchart TD
    A["code: str\n(fragmento bruto)"] --> B["dataset_cleaner\nnormalizar + deduplicar"]
    B --> C["extract_code_inputs\n→ list[str] puro"]
    C --> D1["TfidfVectorizer\ntokenize_security_code"]
    C --> D2["StaticFeatureExtractor\n26 señales numéricas"]
    D2 --> E["StandardScaler\nmedia=0, std=1"]
    E --> F["DenseToSparseMatrix\n→ CSR"]
    D1 --> G["FeatureUnion.hstack()"]
    F --> G
    G --> H["X_sparse\nN × 3026"]
```

---

## Bloque 1 · Limpieza del Dataset (dataset_cleaner.py)

---

### ¿Qué es?

Un módulo que prepara el DataFrame antes de extraer características.

---

### ¿Qué hace paso a paso?

| Paso | Acción | Por qué |
|---|---|---|
| 1 | Normaliza saltos de línea (`\r\n` → `\n`) | Homogeneidad entre OS |
| 2 | Recalcula `code_hash` SHA-256 | Detectar duplicados exactos |
| 3 | Elimina duplicados por hash | Evitar sobreajuste |
| 4 | Valida coherencia `is_vulnerable ↔ all_owasp_labels` | Integridad de etiquetas |
| 5 | Excluye columnas prohibidas como entrada X | Prevenir data leakage |

---

### Columnas prohibidas como entrada predictiva (X)

```python
FORBIDDEN_FEATURE_COLUMNS = (
    "record_id", "split", "source_type", "source_name",
    "source_url", "origin_unit", "source_group", "source_file",
    "is_vulnerable", "cwe_id", "owasp_2025", "owasp_api_2023",
    "all_owasp_labels", "primary_category", "vulnerability_type", "code_hash",
)
```

> Si el modelo viera `is_vulnerable` como entrada, aprendería a "copiar" la etiqueta. Eso no es aprendizaje.

---

### Resultado real en VulnMiner

| Split | Filas iniciales | Filas finales | Eliminadas |
|---|---|---|---|
| train | 498 | 498 | 0 |
| val | 112 | 112 | 0 |
| test | 114 | 114 | 0 |

---

## Bloque 2 · Tokenizador de Seguridad (code_tokenizer.py)

---

### ¿Qué es?

Un tokenizador custom que reemplaza al tokenizador por defecto de `TfidfVectorizer`.

---

### Analogía

> El tokenizador por defecto separa texto como si fueran palabras de un libro.  
> El tokenizador de seguridad entiende que `../etc/passwd` y `${ENV_VAR}` son **tokens únicos con significado de seguridad**.

---

### ¿Qué preserva que el default destruiría?

```
../        → path traversal
http://    → comunicación insegura
0.0.0.0    → binding a todas las interfaces
:latest    → imagen Docker sin versión fija
${         → interpolación de variable de entorno
==  !=     → operadores de comparación
@GetMapping → anotación REST
```

---

### Descomposición camelCase

```
entrada: executeQuery
         ↓
salida:  ['executequery', 'execute', 'query']
```

> Así el modelo puede aprender tanto del término completo como de sus partes.

---

### Eliminación de comentarios

```python
# Este comentario no contamina el vocabulario
// Ni este
/* Ni este bloque */
```

Los comentarios son eliminados **preservando cadenas entre comillas** para no alterar literales de seguridad.

---

## Bloque 3 · Extractor de Señales Estáticas (static_extractor.py)

---

### ¿Qué es?

Un `TransformerMixin` de scikit-learn que calcula **26 señales numéricas** por fragmento usando expresiones regulares compiladas. No aprende parámetros: su `fit()` solo registra la cantidad de salidas.

---

### Las 26 señales por familia

```mermaid
graph LR
    A["Fragmento de código"] --> B["3 señales\nde Estructura"]
    A --> C["3 señales\nde Consultas BD"]
    A --> D["3 señales\nde Autenticación JWT"]
    A --> E["3 señales\nde Autorización"]
    A --> F["2 señales\nde Validación"]
    A --> G["2 señales\nde Recursos API"]
    A --> H["2 señales\nde Criptografía"]
    A --> I["2 señales\nde Credenciales"]
    A --> J["1 señal\nde Ejecución OS"]
    A --> K["2 señales\nde Deserialización"]
    A --> L["1 señal\nde Excepciones"]
    A --> M["2 señales\nde Red/SSRF + Config"]
```

---

### Corrección aplicada en esta fase: `dynamic_query_concat`

**Problema detectado**: El regex original no capturaba la construcción dinámica de SQL cuando el f-string estaba en una línea separada de la llamada a `execute()`.

**Código vulnerable que ahora se detecta**:
```python
# Patrón multilinea — AHORA detectado ✅
query = f"SELECT * FROM users WHERE name = '{name}'"
db.execute(query)
```

**Código seguro que NO se marca** (sin falsos positivos):
```python
# PreparedStatement parametrizado — sigue limpio ✅
PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
ps.setLong(1, userId);

# SQLAlchemy filter_by — sigue limpio ✅
users = db.session.query(User).filter_by(name=name).all()
```

> Esta señal es **evidencia para el modelo**, no una confirmación de vulnerabilidad.

---

### Señales con mayor diferencia vulnerable vs. seguro (resultado real de VulnMiner)

| Señal | Comportamiento |
|---|---|
| `dynamic_query_concat` | Mayor en vulnerables |
| `hardcoded_secret_signal` | Mayor en vulnerables |
| `unsafe_deserialization_signal` | Mayor en vulnerables |
| `os_or_code_exec_signal` | Mayor en vulnerables |
| `parameterized_query_signal` | Mayor en seguros (protección) |
| `strong_crypto_or_rng_signal` | Mayor en seguros (protección) |
| `input_validation_signal` | Mayor en seguros (protección) |

---

## Bloque 4 · Pipeline Híbrido (pipeline_builder.py)

---

### ¿Qué es?

Un `FeatureUnion` de scikit-learn que combina dos "ramas" en paralelo y las concatena horizontalmente.

---

```mermaid
flowchart LR
    X["list[str]\nfragmentos"] --> TF["TfidfVectorizer\ntokenize_security_code\n3000 features"]
    X --> SE["StaticFeatureExtractor\n26 señales"]
    SE --> SS["StandardScaler\nescala a media=0, std=1"]
    SS --> DS["DenseToSparseMatrix\n→ formato CSR"]
    TF --> FU["FeatureUnion.hstack()\n→ X_sparse (N×3026)"]
    DS --> FU
```

---

### Parámetros del TF-IDF

| Parámetro | Valor | Razón |
|---|---|---|
| `max_features` | 3000 | Limitar dimensionalidad |
| `ngram_range` | (1, 2) | Capturar contexto de 2 tokens |
| `min_df` | 2 | Eliminar hápax no generalizables |
| `max_df` | 0.95 | Eliminar tokens ubicuos (stop-words de código) |
| `sublinear_tf` | True | Comprimir frecuencias altas: `1 + log(tf)` |
| `norm` | l2 | Normalizar longitud del vector |

---

### Resultado real de las matrices generadas

| Matriz | Shape | Formato |
|---|---|---|
| X_train | (498, 3026) | CSR dispersa |
| X_val | (112, 3026) | CSR dispersa |
| X_test | (114, 3026) | CSR dispersa |
| y_train | (498, 12) | densa int32 |
| y_val | (112, 12) | densa int32 |
| y_test | (114, 12) | densa int32 |

**Densidad de X_train**: 6.53 % → 93.47 % ceros.  
Esto es **esperado y eficiente**: la mayoría de los fragmentos solo usan un subconjunto pequeño del vocabulario total.

---

## Bloque 5 · Codificación Multietiqueta (label_encoder.py)

---

### ¿Qué es `MultiLabelBinarizer`?

> Convierte una lista de etiquetas → vector binario de longitud fija.

---

### Ejemplo visual

```
entrada:  "A05:2025;API1:2023"
            ↓
clases:   [A01, A02, A03, A04, A05, A07, A08, API1, API2, API4, API7, API8]
            ↓
salida:   [ 0,   0,   0,   0,   1,   0,   0,   1,    0,   0,   0,   0  ]
```

---

### Anti-leakage del binarizador

```python
label_encoder.fit(train_labels)   # ← aprende clases solo en train
label_encoder.transform(val_labels)   # ← solo aplica
label_encoder.transform(test_labels)  # ← solo aplica
```

---

## Bloque 6 · Desbalance de Clases

---

### Problema

En clasificación One-vs-Rest, cada clase es un problema binario independiente.  
En VulnMiner, **todas las 12 clases están desbalanceadas**.

---

### Resultados reales (train=498 muestras)

| Categoría OWASP | Positivos | Ratio neg/pos | `class_weight` |
|---|---|---|---|
| A05:2025 (Misconfiguration) | 93 | 4.35x | 2.68 |
| A01:2025 (Broken Access) | 54 | 8.22x | 4.61 |
| A04:2025 (Insecure Design) | 30 | 15.60x | 8.30 |
| A02:2025 (Crypto Failures) | 27 | 17.44x | 9.22 |
| A08:2025 (Integrity Failures) | 17 | 28.29x | 14.65 |
| API1:2023 (BOLA) | 16 | 30.12x | 15.56 |
| API7:2023 (SSRF) | 12 | 40.50x | 20.75 |

**Decisión**: `class_weight='balanced'` en todos los clasificadores de la Fase 4.  
**Fórmula**: `w = n_samples / (2 × n_positivos)`

---

## Bloque 7 · Anti-Leakage — Regla de Oro

---

```mermaid
flowchart TD
    TR[("train.csv\n498 filas")] --> FIT["fit_transform()\nAprende vocabulario\nmedia/std, clases"]
    FIT --> PIPE[("pipeline.joblib\nlabel_binarizer.joblib")]
    
    VAL[("val.csv\n112 filas")] --> TRANS1["transform() solo\nNo aprende nada"]
    TEST[("test.csv\n114 filas")] --> TRANS2["transform() solo\nNo aprende nada"]
    
    PIPE --> TRANS1
    PIPE --> TRANS2
    
    TRANS1 --> XV[("X_val.npz")]
    TRANS2 --> XT[("X_test.npz")]
    FIT --> XTR[("X_train.npz")]
```

> **Regla de oro**: Si val o test influyen en `fit()`, cualquier métrica de evaluación será optimista y falsa.

---

## Artefactos generados por la Fase 3

| Archivo | Descripción |
|---|---|
| `data/processed/features/X_train.npz` | Matriz de características train (CSR) |
| `data/processed/features/X_val.npz` | Matriz de características val (CSR) |
| `data/processed/features/X_test.npz` | Matriz de características test (CSR) |
| `data/processed/features/y_train.npy` | Etiquetas multietiqueta train (12 clases) |
| `data/processed/features/y_val.npy` | Etiquetas multietiqueta val |
| `data/processed/features/y_test.npy` | Etiquetas multietiqueta test |
| `data/processed/features/y_*_binary.npy` | Etiqueta binaria (vulnerable/no) |
| `data/processed/features/feature_dictionary.csv` | Diccionario de 3026 características |
| `data/processed/features/class_weights_train.csv` | Pesos para combatir desbalance |
| `data/processed/features/modify_summary.json` | Resumen técnico del pipeline |
| `artifacts/feature_pipeline.joblib` | Pipeline serializado (reutilizable en CLI) |
| `artifacts/label_binarizer.joblib` | Codificador OWASP serializado |
| `notebooks/03_modify.ipynb` | Notebook ejecutado con resultados reales |

---

## Resultados del notebook y visualizaciones ejecutadas

El notebook muestra ejemplos reales de entrada → normalización/tokenización → matriz. También separa un ejemplo didáctico de consulta dinámica de los resultados observados en el dataset.

| PNG (300 DPI) | Qué muestra | Resultado que se interpreta |
|---|---|---|
| `01_desbalance_clases_modify.png` | Positivos por categoría OWASP | `A05:2025` = 93; `API7:2023` = 12. |
| `05_ratio_desbalance_modify.png` | Negativos por positivo, One-vs-Rest | Rango real `4.35:1`–`40.50:1`. |
| `02_composicion_features.png` | Cantidad por rama del pipeline | 3000 TF-IDF y 26 señales estáticas, total 3026. |
| `03_distribucion_idf_modify.png` | Distribución IDF de términos de train | Describe pesos del vocabulario, no rendimiento del clasificador. |
| `03_senales_estaticas_diferencia.png` | Diferencia de medias en 12 señales estáticas | Comparación descriptiva vulnerable/control en `train`; escalas distintas no implican causalidad. |
| `04_tfidf_ejemplo_fragmento.png` | Doce términos de mayor peso en un fragmento real | Los valores son TF-IDF L2, no probabilidades de vulnerabilidad. |

Verificación real del notebook: 40 celdas, 17/17 celdas de código ejecutadas, sin errores. La reproducción coincide con las matrices y etiquetas guardadas; ninguna figura se construye con un panel de cuatro o más gráficas.

---

## Pruebas automatizadas de la Fase 3

| Test | Qué verifica |
|---|---|
| `test_security_code_tokenizer_preserves_operators_and_strips_comments` | Tokenizador preserva símbolos de seguridad |
| `test_static_feature_extractor_dimensions_and_signals` | Extractor produce shape (N,26) con señales correctas |
| `test_dynamic_query_concat_positive_and_negative_cases` | 5 positivos detectados, 5 negativos limpios (sin falsos positivos) |
| `test_multilabel_encoder_handles_benign_single_and_dual_owasp_labels` | Binarizador produce shape (N,12) correcto |
| `test_strict_no_data_leakage_in_tfidf_and_scaler` | Vocabulario TF-IDF y scaler aprendidos solo en train |
| `test_serialized_joblib_pipeline_works_directly_for_cli_snippets` | Pipeline .joblib cargable y funcional para CLI |
| `test_modify_artifacts_and_feature_dictionary_exist` | Todos los artefactos existen y tienen dimensiones correctas |

**Validación de esta revisión**: `pytest tests/test_modify_pipeline.py -q` — **7 passed**. La suite global histórica de 23 pruebas corresponde a un estado anterior a la integración Model/Assess/CLI y no se presenta como conteo actual.

---

## Conexión con tus conocimientos previos

| Concepto nuevo | Lo conoces como |
|---|---|
| `TfidfVectorizer` | Bag of words, pero ponderado por rareza del término |
| `FeatureUnion` | JOIN horizontal de dos columnas en SQL |
| `StandardScaler` | Normalización de datos en estadística |
| `MultiLabelBinarizer` | Tabla pivote binaria en base de datos |
| `CSR matrix` | Tabla dispersa (como una base de datos con muchos NULL) |
| `class_weight='balanced'` | Sobrepeso a la clase minoritaria, como over-sampling |

---

## 5 preguntas de defensa oral — Fase 3: Modify

---

**P1 (Básica)**: ¿Qué significa que `fit()` se llame solo sobre `train`?

> R: Que el pipeline aprende sus parámetros internos (vocabulario TF-IDF, media/std del scaler, clases del binarizador) únicamente con los 498 fragmentos de entrenamiento. Aplicar `.transform()` a val y test usa esos parámetros fijos sin actualizarlos, garantizando que la evaluación mida generalización real.

---

**P2 (Intermedia)**: ¿Por qué se usa `sublinear_tf=True` en el TF-IDF?

> R: Porque sin ello, un token que aparece 100 veces en un fragmento tendría un peso 100 veces mayor que uno que aparece 1 vez. Con `sublinear_tf`, la frecuencia se comprime como `1 + log(tf)`. Esto hace que las palabras de código muy repetidas (como `return` o `if`) no dominen el vector de características.

---

**P3 (Intermedia)**: ¿Qué problema resuelve `class_weight='balanced'` y por qué es necesario en VulnMiner?

> R: El desbalance severo (p.ej. API7:2023 tiene 12 positivos frente a 486 negativos, ratio 40.5x) hace que un clasificador sin ponderación aprenda a predecir siempre 0 (negativo) y aún así obtenga 97% de accuracy binaria, pero con 100% de falsos negativos en la clase minoritaria. `class_weight='balanced'` asigna un peso inversamente proporcional a la frecuencia de cada clase, penalizando más los errores en la clase minoritaria.

---

**P4 (Avanzada)**: El extractor estático NO entrena parámetros. ¿Por qué igualmente se le aplica `StandardScaler` que sí necesita `fit()`?

> R: Aunque el extractor estático no aprende nada (devuelve conteos fijos), las magnitudes de las 26 señales son muy diferentes: `line_count` puede llegar a 124 mientras que `jwt_weak_verification_signal` es 0 o 1. Sin escalar, el clasificador daría más peso a las señales con valores absolutos grandes, independientemente de su importancia real. El `StandardScaler` aprende la media y desviación estándar de cada señal solo sobre train, restando la media y dividiendo por la desviación para que todas las señales tengan la misma escala.

---

**P5 (Avanzada)**: ¿Qué es `FeatureUnion` y cómo garantiza que las matrices TF-IDF y estáticas sean compatibles para concatenarlas?

> R: `FeatureUnion` aplica transformadores en paralelo sobre la misma entrada y los concatena horizontalmente (column-wise). Garantiza compatibilidad porque ambas ramas producen el mismo número de filas (una por fragmento). La rama TF-IDF devuelve una matriz CSR (3000 columnas) y la rama estática devuelve otra CSR (26 columnas, convertida por `DenseToSparseMatrix`). `FeatureUnion` hace `hstack()` para obtener la matriz final de 3026 columnas. El formato CSR en ambas ramas permite el `hstack` eficiente sin materializar matrices densas.

---

## 2 ejercicios prácticos

**Ejercicio 1**: Sin ejecutar código, determina cuántas columnas tendría `X_train` si se cambiara `max_tfidf_features=2000` y se añadiera una señal estática nueva. Respuesta: 2000 + 27 = 2027 columnas.

**Ejercicio 2**: Un fragmento de código contiene `PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?")`. ¿Qué valor esperarías en `dynamic_query_concat`? ¿Y en `parameterized_query_signal`? Justifica usando el regex del código.
