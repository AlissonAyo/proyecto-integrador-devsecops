# Conclusiones - Explore (PDF 7.2)

## Resultados reproducibles sobre train.csv
- 758 registros x 21 columnas; 337 vulnerables y 421 controles.
- Calidad: {'nulos_reales_nan': 0, 'codigos_vacios': 0, 'duplicados_exactos_code_hash': 0, 'inconsistencia_seguro_con_owasp': 0, 'inconsistencia_vuln_sin_owasp': 0, 'inconsistencia_seguro_con_cwe': 0, 'inconsistencia_vuln_sin_cwe': 0}; sin valores NaN/código vacío, duplicados exactos ni contradicciones detectadas.
- Categorías: 12 representadas; IR 7.69x (123 frente a 16); ambos estándares coexisten en 72 registros.
- Fuentes train: OWASP BenchmarkJava v1.2: 165, OWASP BenchmarkPython v0.1: 196, VulnMiner Controlled Microservice Cases: 386, erev0s/VAmPI: 11; benchmarks = 47.6% del conjunto.
- Líneas: media 29.61, mediana 22.0; caracteres: media 1016.98, mediana 614.0.
- Patrones sintácticos descriptivos se observan en ambas clases; no son reglas de clasificación.

## Representatividad y límites
- Python, Java y configuración tienen positivos y controles; configuración es el grupo menor.
- Las fuentes incluyen benchmarks y casos controlados. La mezcla de fuentes/familias limita la generalización a proyectos y tecnologías no observados.
- Se representan 12 de 20 categorías oficiales; 8 siguen `No evaluada`. El EDA no mide rendimiento del clasificador.
- No se ajustó el modelo ni se usaron etiquetas de val/test.

## Independencia
Hashes, orígenes y familias no se solapan entre pares de train/val/test según la verificación incluida en el notebook.

## Figuras exportadas (300 DPI)
- 01_distribucion_categorias_owasp.png
- 02_vulnerables_vs_no_vulnerables.png
- 03_registros_por_lenguaje.png
- 04_frecuencia_patrones_sintacticos.png
- 05_desbalance_entre_clases.png
- 06_histograma_lineas.png
- 07_histograma_caracteres.png
