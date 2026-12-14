# Diccionario de Datos y Auditoría de Trazabilidad — Fase 1 (SEMMA: Sample)

## 1. Resumen Cuantitativo Auditado (`data/processed/dataset_v1.csv`)
- **Total de registros válidos**: **724** (meta `>= 600`, mínimo PDF `>= 500`).
- **Registros vulnerables (`is_vulnerable = 1`)**: **393** (`54.3%`).
- **Registros no vulnerables (`is_vulnerable = 0`)**: **331** (`45.7%`, meta `>= 150`, mínimo PDF `>= 100`).
- **Balance por lenguaje/artefacto**:
  - `python`: **356** (`193` vulnerables / `163` no vulnerables).
  - `java`: **308** (`163` vulnerables / `145` no vulnerables).
  - `config`: **60** (`37` vulnerables / `23` no vulnerables).
- **Unidades de origen (`origin_unit`)**: **665** agrupadas mediante **Union-Find (`Jaccard >= 0.55`)** en **278 familias de código disjuntas (`source_group`)**.
- **Particiones independientes**:
  - `train.csv`: **498** (`68.8%` — `262` vulnerables, `236` no vulnerables).
  - `val.csv`: **112** (`15.5%` — `65` vulnerables, `47` no vulnerables).
  - `test.csv`: **114** (`15.7%` — `66` vulnerables, `48` no vulnerables).
- **Máxima similitud Jaccard (4-gramas) entre particiones**:
  - `train–val`: **`0.5437`** | `train–test`: **`0.5492`** | `val–test`: **`0.5212`** (todas estrictamente `< 0.55`).

---

## 2. Fuentes Verificables (`data/processed/sources_manifest.json`)

| Fuente | Tipo | URL / Referencia | Commit SHA | Licencia Real | Extraídos | Finales |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: |
| **OWASP BenchmarkJava v1.2** | `public_benchmark` | `https://github.com/OWASP-Benchmark/BenchmarkJava` | `10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17` | GPL-2.0 | 319 | **251** |
| **OWASP BenchmarkPython v0.1** | `public_benchmark` | `https://github.com/OWASP-Benchmark/BenchmarkPython` | `f1291485808b66e20ddb6b01b10dc71b3df8c8ba` | GPL-3.0 | 320 | **281** |
| **erev0s/VAmPI** | `public_api_repo` | `https://github.com/erev0s/VAmPI` | `f16052dce83f05847133ec98f01c5193a41de7d8` | MIT | 11 | **11** |
| **VulnMiner Controlled Microservice Cases** | `controlled_case` | `src/vulnminer/data/controlled_cases.py` | `local-curated` | Académica ESPE | 181 | **181** |
| **Total** | — | — | — | — | **831** | **724** |

---

## 3. Controles de Calidad y Prevención de Memorización Artificial
1. **Neutralización de pistas léxicas**: Se eliminaron docstrings de licencia, handlers `GET` auxiliares, rutas `/benchmark/<cat>-00/BenchmarkTestXXXXX`, identificadores `BenchmarkTest*` y comentarios explícitos (`# SQLi Injection`, `# Broken Object Level Authorization`, banderas `vuln`). En los casos controlados se prohibieron nombres de archivo o funciones con `safe`, `secure`, `insecure` o `vuln` (`0` coincidencias verificadas).
2. **Pares contrastivos agrupados**: En los casos controlados, cada microservicio con ejemplos vulnerables y controles seguros comparte el mismo `origin_unit` para viajar unido al mismo split, impidiendo memorizar nombres de dominio.
3. **Diferenciación metodológica (Representada vs. Evaluada)**:
   - **12 categorías representadas en el dataset** (`7` OWASP 2025 + `5` API 2023) con estado `PENDIENTE_ASSESS`: su capacidad real de detección solo se declarará `EVALUADA` tras medir métricas sobre `test.csv` en la Fase 5 (*Assess*).
   - **8 categorías declaradas explícitamente como `No evaluada`** (`SIN_SOPORTE_DATOS` en v1): `A06:2025`, `A09:2025`, `A10:2025`, `API3:2023`, `API5:2023`, `API6:2023`, `API9:2023`, `API10:2023`.

---

## 4. Distribución de Categorías OWASP Representadas por Partición

| Categoría | Estándar | Train | Val | Test | Total |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `A01:2025` | OWASP Top 10:2025 | 54 | 9 | 10 | **73** |
| `A02:2025` | OWASP Top 10:2025 | 27 | 14 | 4 | **45** |
| `A03:2025` | OWASP Top 10:2025 | 15 | 4 | 4 | **23** |
| `A04:2025` | OWASP Top 10:2025 | 30 | 10 | 21 | **61** |
| `A05:2025` | OWASP Top 10:2025 | 93 | 18 | 17 | **128** |
| `A07:2025` | OWASP Top 10:2025 | 13 | 3 | 3 | **19** |
| `A08:2025` | OWASP Top 10:2025 | 17 | 4 | 4 | **25** |
| `API1:2023` | OWASP API 2023 | 16 | 4 | 4 | **24** |
| `API2:2023` | OWASP API 2023 | 13 | 3 | 3 | **19** |
| `API4:2023` | OWASP API 2023 | 13 | 3 | 3 | **19** |
| `API7:2023` | OWASP API 2023 | 12 | 3 | 3 | **18** |
| `API8:2023` | OWASP API 2023 | 13 | 3 | 3 | **19** |

---

## 5. Esquema de Columnas (21 columnas)

| Columna | Tipo | Descripción |
| :--- | :--- | :--- |
| `record_id` | `str` | Identificador único (`VM-0001` a `VM-0724`). |
| `split` | `str` | Partición asignada (`train`, `val`, `test`). |
| `language` | `str` | `java`, `python` o `config`. |
| `file_type` | `str` | `source_code` o `configuration`. |
| `source_type` | `str` | `public_benchmark`, `public_api_repo` o `controlled_case`. |
| `source_name` | `str` | Nombre oficial de la fuente. |
| `source_url` | `str` | URL verificable del repositorio o ruta local curada. |
| `origin_unit` | `str` | Unidad de origen base (repositorio completo o microservicio/caso). |
| `source_group` | `str` | Familia de código disjunta calculada con `Union-Find` (`fam_001_...` a `fam_278_...`). |
| `source_file` | `str` | Ruta neutra del archivo/función de origen. |
| `is_vulnerable` | `int` | `1` (vulnerable) o `0` (no vulnerable). |
| `cwe_id` | `str` | Identificador oficial MITRE CWE o `NONE`. |
| `owasp_2025` | `str` | Código(s) de OWASP Top 10:2025 aplicables. |
| `owasp_api_2023` | `str` | Código(s) de OWASP API Security Top 10:2023 aplicables. |
| `all_owasp_labels` | `str` | Unión multietiqueta de ambos estándares. |
| `primary_category` | `str` | Categoría guía de análisis descriptivo (`NO_VULNERABLE` o código OWASP). |
| `vulnerability_type` | `str` | Subtipo técnico documentado (metadato de auditoría; **no entra al modelo**). |
| `line_count` | `int` | Cantidad de líneas del fragmento. |
| `char_count` | `int` | Cantidad de caracteres del fragmento. |
| `code_hash` | `str` | Hash `SHA-256` sobre código normalizado. |
| `code` | `str` | Fragmento limpio de código fuente o configuración (única entrada textual al modelo). |
