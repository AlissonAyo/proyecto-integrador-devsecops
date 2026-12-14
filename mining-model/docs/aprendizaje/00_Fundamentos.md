# 00 — Fundamentos del Entorno y Arquitectura (Fase 0B)

> Material de estudio visual preparado para diapositivas (NotebookLM). Cada bloque separado por `---` corresponde a una idea principal.

---

## Mapa general del proyecto VulnMiner

`VulnMiner` tiene **dos mundos separados** unidos por un único archivo entrenado (`.joblib`):

```mermaid
flowchart LR
    A["1. Laboratorio SEMMA\n(Notebooks + Dataset)"] -->|"Genera modelo (.joblib)"| B["2. Herramienta CLI\n(vulnminer scan .)"]
    B --> C["Reportes\nConsola + JSON + HTML"]
```

- **Analogía**: Primero estudias y preparas un formulario de examen (*entrenamiento offline*). El día del examen solo aplicas lo aprendido sin volver a estudiar desde cero (*inferencia CLI*).

---

## Entorno virtual de Python (`.venv`)

1. **¿Qué es?** Una carpeta local que contiene su propia copia aislada de Python y sus librerías.
2. **¿Para qué sirve?** Evita conflictos de versiones entre distintos proyectos en tu misma computadora Windows.
3. **¿Cómo funciona?** Al usar `.\.venv\Scripts\python.exe`, Python busca librerías únicamente dentro de `.venv\Lib\site-packages`.
4. **¿Dónde lo utilizamos en VulnMiner?** En la raíz del proyecto (`VulnMiner\.venv`), excluida de Git en `.gitignore`.
5. **¿Con qué conocimiento previo lo relaciono?** Igual que las dependencias locales por proyecto de Maven (`pom.xml`) en Java, pero para Python.
6. **¿Qué podría preguntarme el docente?** *¿Por qué no subimos la carpeta `.venv/` al repositorio Git y en su lugar subimos `requirements.txt`?*

```mermaid
flowchart TD
    SYS["Python 3.12 global en Windows"] -->|"python -m venv .venv"| VENV["Entorno aislado .venv/"]
    REQ["requirements.txt"] -->|"pip install -r"| VENV
    VENV --> LIBS["pandas, numpy, scikit-learn,\njoblib, jinja2, pytest, jupyter"]
```

---

## Comandos ejecutados en la Fase 0B (Windows PowerShell)

| # | Comando ejecutado | ¿Qué hace exactamente? |
| :--- | :--- | :--- |
| 1 | `python --version; git --version` | Verifica que Python 3.12 y Git estén instalados y accesibles en `PATH`. |
| 2 | `git init` | Inicializa un repositorio Git local creando la carpeta oculta `.git/` (sin publicar nada en internet). |
| 3 | `python -m venv .venv` | Crea el entorno virtual aislado `.venv` usando el módulo estándar `venv` de Python 3.12. |
| 4 | `.\.venv\Scripts\pip install -r requirements.txt` | Instala todas las librerías del stack cerrado dentro de `.venv` con versiones controladas. |
| 5 | `.\.venv\Scripts\pip install -e . --no-build-isolation --no-deps` | Instala nuestro paquete `vulnminer` en **modo editable** y registra el comando `vulnminer` en `.venv\Scripts\`. |
| 6 | `.\.venv\Scripts\pytest` | Ejecuta las pruebas automatizadas para comprobar que el catálogo OWASP, el dominio y el CLI funcionan. |
| 7 | `.\.venv\Scripts\vulnminer --help` | Verifica que la interfaz de línea de comandos responde correctamente desde terminal. |

---

## ¿Qué es `.gitignore` y por qué es obligatorio?

1. **¿Qué es?** Un archivo de texto en la raíz que indica a Git qué archivos y carpetas debe ignorar.
2. **¿Para qué sirve?** Mantiene el repositorio liviano, limpio y sin archivos temporales o gigantes.
3. **¿Cómo funciona?** Git compara cada ruta contra los patrones de `.gitignore` antes de hacer `git add`.
4. **¿Dónde lo utilizamos en VulnMiner?** Ignoramos `.venv/`, `__pycache__/`, `.pytest_cache/`, `.ipynb_checkpoints/`, `reportes/` y repositorios crudos clonados en `data/raw/repos/`.
5. **¿Con qué conocimiento previo lo relaciono?** Igual que ignorar `target/` en proyectos Java Maven o `node_modules/`.
6. **¿Qué podría preguntarme el docente?** *Si ignoras `.venv/`, ¿cómo reproduce otro desarrollador tu entorno?* (Con `requirements.txt` y `pyproject.toml`).

---

## Instalación editable (`pyproject.toml` + `pip install -e .`)

1. **¿Qué es?** Un modo de instalación que enlaza el paquete directamente a tu carpeta `src/vulnminer/`.
2. **¿Para qué sirve?** Cada cambio que haces en `src/` se refleja al instante sin tener que reinstalar.
3. **¿Cómo funciona?** `pyproject.toml` declara `[project.scripts] vulnminer = "vulnminer.cli.main:main"`, creando el ejecutable `vulnminer.exe` dentro de `.venv\Scripts\`.
4. **¿Dónde lo utilizamos en VulnMiner?** Para cumplir `RF07`: ejecutar `vulnminer scan .` desde la raíz de cualquier repositorio de microservicios externo.
5. **¿Con qué conocimiento previo lo relaciono?** Similar a definir el `mainClass` de un JAR ejecutable en Java o crear un alias de script.
6. **¿Qué podría preguntarme el docente?** *¿Cómo logra `vulnminer` ejecutarse desde otro directorio distinto al de su código fuente?*

```toml
# Fragmento real de pyproject.toml
[project.scripts]
vulnminer = "vulnminer.cli.main:main"  # Conecta el comando de terminal con main()
```

---

## Arquitectura limpia: Dominio + Catálogo OWASP (POO + SOLID)

```mermaid
flowchart LR
    E["domain/enums.py\n(Language, Severity, Standard)"] --> M["domain/models.py\n(Finding: 13 campos obligatorios)"]
    M --> C["catalog/owasp_catalog.py\n(20 categorias + mapa CWE-OWASP)"]
    C --> T["tests/test_fase0b_base.py\n(Verificacion automatica pytest)"]
```

- **Puente con POO (Java/Python)**:
  - `Finding` es una `@dataclass(frozen=True)`: equivalente a un `record` inmutable en Java.
  - Garantiza por diseño que ningún hallazgo olvide alguno de los **13 campos obligatorios** del PDF (Sección 8.3.2).
  - `OWASP_CATALOG` contiene las **20 categorías oficiales** (10 de `OWASP Top 10:2025` + 10 de `OWASP API Security Top 10:2023`), marcando explícitamente cuáles son `Evaluada` y cuáles son `No evaluada`.

---

## Pruebas automatizadas con `pytest`

1. **¿Qué es?** Un framework de pruebas para verificar automáticamente funciones y contratos de datos en Python.
2. **¿Para qué sirve?** Confirma con evidencia real (y no "a ojo") que el código cumple cada requerimiento.
3. **¿Cómo funciona?** Busca archivos `test_*.py` y ejecuta cada función `test_*()` verificando sentencias `assert`.
4. **¿Dónde lo utilizamos en VulnMiner?** En `tests/test_fase0b_base.py` (y crecerá en cada fase SEMMA).
5. **¿Con qué conocimiento previo lo relaciono?** Equivalente directo a **JUnit** en Java.
6. **¿Qué podría preguntarme el docente?** *¿Qué diferencia hay entre probar el CLI manualmente y tener pruebas automatizadas con `pytest`?*

```python
# Ejemplo real simplificado de tests/test_fase0b_base.py
def test_owasp_catalog_contains_all_20_official_categories() -> None:
    assert len(OWASP_CATALOG) == 20  # Exigencia obligatoria del PDF (Seccion 6)
```

---

## Preguntas rápidas de repaso (Fase 0B)

1. ¿Por qué creamos un `.venv` en vez de usar los paquetes instalados globalmente en Windows?
2. ¿Qué papel cumple `pyproject.toml` para poder ejecutar `vulnminer scan .` desde otro proyecto?
3. ¿Por qué nuestro catálogo declara las **20** categorías OWASP aunque el modelo inicial solo evalúe un subconjunto?
