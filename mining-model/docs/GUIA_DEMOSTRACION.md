# Guía breve de demostración — VulnMiner

Guía práctica para ejecutar la CLI en Windows PowerShell. Las salidas anotadas se obtuvieron el
30-11-2026 con el modelo y umbrales serializados del repositorio. Los proyectos de ejemplo son
fixtures académicos temporales; no son auditorías de software real.

## 1. Iniciar el entorno

Desde la raíz del repositorio:

```powershell
Set-Location C:\Users\USUARIO\Documents\VulnMiner
.\.venv\Scripts\python.exe --version
.\.venv\Scripts\Activate.ps1
vulnminer --help
vulnminer scan --help
```

La versión verificada es Python `3.12.10`. Si se prepara el entorno desde cero:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install -e .
```

Si la política de PowerShell impide activar el entorno, no cambies la política permanente: invoca
directamente `.\.venv\Scripts\vulnminer.exe` y `.\.venv\Scripts\pytest.exe`.

## 2. Ejecutar las pruebas E2E

```powershell
.\.venv\Scripts\pytest.exe tests\test_cli_integration.py -v
```

**Ejecutado:** `3 passed in 3.30s`. La suite crea proyectos temporales y comprueba entradas
vulnerables (Java, Python y configuración), benignas e inválidas, además de JSON/HTML y advertencias.
No requiere copiar fixtures al repositorio.

La suite completa puede ejecutarse con `.\.venv\Scripts\pytest.exe -v`. Su resultado más reciente
fue `30 passed, 1 failed`: la única falla es una expectativa A05 del modelo explicada en la sección
[Resultados observados](#5-resultados-esperados-y-observados). No presentes la suite como totalmente
aprobada. La prueba de Assess puede actualizar el campo de generación UTC de
`artifacts\model_metrics_test.json`; para una demostración breve, el E2E focal es suficiente.

## 3. Preparar entradas reproducibles

El siguiente bloque usa solo la biblioteca estándar de Python para crear tres proyectos debajo de
`$env:TEMP`. No agrega archivos al repositorio. Son las entradas evaluadas previamente con la CLI.
Pégalo desde la raíz de VulnMiner y mantén la misma sesión de PowerShell para los siguientes pasos:

```powershell
$DemoRoot = Join-Path $env:TEMP ("VulnMinerDefenseDemo-" + (Get-Date -Format 'yyyyMMdd-HHmmss'))
$env:VULNMINER_DEMO_ROOT = $DemoRoot
@'
import os
from pathlib import Path

root = Path(os.environ["VULNMINER_DEMO_ROOT"])
files = {
    "vulnerable/auth-service/requirements.txt": "fastapi==0.115.0\npyjwt==2.9.0\n",
    "vulnerable/auth-service/app/auth.py": """import jwt
SECRET_KEY = "super_hardcoded_secret_key_12345"

def verify_token(token: str) -> dict:
    claims = jwt.decode(token, options={"verify_signature": False})
    return claims
""",
    "vulnerable/auth-service/app/members.py": """@app.get('/api/v2/members/{member_id}')
def member_detail(member_id: int, principal=Depends(require_login)):
    record = member_repository.find(member_id)
    return {'id': record.id, 'private_email': record.email, 'billing_address': record.address}
""",
    "vulnerable/order-service/pom.xml": "<project><artifactId>order-service</artifactId></project>\n",
    "vulnerable/order-service/application.yml": """server:
  error:
    include-stacktrace: always
spring:
  security:
    debug: true
""",
    "vulnerable/order-service/src/main/java/com/acme/OrderController.java": """package com.acme;
import java.io.ObjectInputStream;
import java.io.InputStream;
public class OrderController {
    public Object loadOrder(InputStream rawStream) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(rawStream);
        return ois.readObject();
    }
}
""",
    "vulnerable/docker-compose.yml": """services:
  order-service:
    image: acme/order:latest
    privileged: true
""",
    "safe/user-service/requirements.txt": "fastapi==0.115.0\nbcrypt==4.2.0\n",
    "safe/user-service/app/users.py": """import os
import secrets

def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)

def get_db_url() -> str:
    return os.environ["DATABASE_URL"]
""",
    "limit/sql-service/app/query.py": """query = f"SELECT * FROM users WHERE name = '{user}'"
cursor.execute(query)
""",
}

for relative_path, content in files.items():
    path = root / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
print(f"Fixtures listos en: {root}")
'@ | .\.venv\Scripts\python.exe -
```

**Qué observar:** el proyecto vulnerable incluye autenticación JWT sin verificar firma, búsqueda por
ID de miembro sin autorización visible, deserialización Java y configuraciones de riesgo. El proyecto
benigno usa un generador seguro de token y lee la cadena de conexión desde el entorno. El tercer
fragmento reproduce el caso SQL/f-string que el modelo no etiqueta como A05.

## 4. Ejecutar la CLI

Define la ruta del ejecutable mientras sigues en la raíz del repositorio. En cada proyecto, `scan .`
significa analizar ese directorio raíz; los reportes se guardan en una subcarpeta excluida del análisis.

```powershell
$RepoRoot = (Get-Location).Path
$VulnMiner = Join-Path $RepoRoot '.venv\Scripts\vulnminer.exe'

Set-Location (Join-Path $DemoRoot 'vulnerable')
& $VulnMiner scan . --standards owasp2025,api2023 --format json,html --output .\reportes

Set-Location (Join-Path $DemoRoot 'safe')
& $VulnMiner scan . --standards owasp2025,api2023 --format json,html --output .\reportes

Set-Location (Join-Path $DemoRoot 'limit')
& $VulnMiner scan . --standards owasp2025,api2023 --format json,html --output .\reportes
```

Cada ejecución válida termina con código `0` y genera `reportes\analisis.json` y
`reportes\analisis.html`. Para inspeccionar los resultados:

```powershell
Get-ChildItem .\reportes
Get-Content .\reportes\analisis.json -Raw
```

## 5. Resultados esperados y observados

| Entrada | Resultado observado | Interpretación |
|---|---|---|
| `vulnerable` | 3 servicios, 7 archivos, 7 hallazgos potenciales y 0 confirmados. Categorías: A01, A02, A03, A07, A08 y API1, API2, API4, API8. | La ejecución demuestra el mínimo de cobertura del laboratorio. Cada alerta requiere verificación técnica. |
| `safe` | 1 servicio, 2 archivos, 1 hallazgo potencial en `requirements.txt`: A03 y API4, evidencia `fastapi==0.115.0`, confianza 0.9852. | Falso positivo observado para esta entrada benigna. La CLI no confirma vulnerabilidades automáticamente. |
| `limit` | 1 archivo, 1 hallazgo potencial API4/API8; no emitió A05 para el SQL/f-string. Confianza máxima del hallazgo emitido: 0.784. | Limitación predictiva visible. La confianza indicada corresponde a las etiquetas emitidas, no a A05. |

El caso limitante coincide con la prueba de artefactos: la probabilidad A05 fue `0.0638`, menor que
el umbral guardado `0.75`. Se mantienen la entrada, la prueba y el umbral; no se deben modificar
para forzar una detección favorable. La salida representa una clasificación probabilística, no una
confirmación de SQL Injection.

En todos los escenarios, una salida sin alertas tampoco garantiza que el código sea seguro. Ocho de
las veinte categorías del catálogo siguen declaradas `No evaluada`.

## 6. Archivos y módulos que conviene ubicar

| Ruta | Qué explicar durante la defensa |
|---|---|
| `src/vulnminer/cli/main.py` | Argumentos, validación y orquestación del comando `scan`. |
| `src/vulnminer/discovery/project_scanner.py` | Descubrimiento de servicios y archivos. |
| `src/vulnminer/discovery/code_segmenter.py` | Segmentación Python por AST y fragmentos Java/configuración. |
| `src/vulnminer/ml/inference.py` | Carga de artefactos, umbrales, predicción y hallazgos. |
| `src/vulnminer/features/pipeline_builder.py` | Transformación a TF-IDF más señales numéricas. |
| `src/vulnminer/catalog/owasp_catalog.py` | Categorías, estado de evaluación, severidad y recomendaciones. |
| `src/vulnminer/reporting/` | Resumen y exportación consola/JSON/HTML. |
| `artifacts/model.joblib`, `feature_pipeline.joblib`, `model_metadata.json` | Modelo, transformador y clases/umbrales serializados. |
| `notebooks/01_sample.ipynb`–`05_assess.ipynb` | Evidencia ejecutada de las cinco fases SEMMA. |
| `tests/test_cli_integration.py` | Fixtures y pruebas E2E vulnerable, benigno e inválido. |

## 7. Errores previsibles

- **No se encuentra `vulnminer`:** activa `.venv` desde el repositorio o invoca
  `.\.venv\Scripts\vulnminer.exe`.
- **No se encuentran módulos o artefactos:** confirma que instalaste el proyecto con `pip install -e .`
  y que existen los archivos bajo `artifacts\`. Si usas otra ubicación, pasa
  `--artifacts-dir C:\ruta\a\artifacts`.
- **Ruta inválida:** `target` debe ser un directorio existente. Una ruta inexistente o un archivo
  suelto no equivale a la raíz del proyecto.
- **Estándar/formato inválido:** usa `owasp2025,api2023` y `json,html`; valores no soportados
  terminan con código `2`.
- **Acentos extraños en consola:** ocurrió en la captura de esta ejecución. Si el proceso termina
  con código `0`, comprueba el reporte en un editor que lea UTF-8 antes de tratarlo como un error
  de análisis o del modelo.
- **Aparecen alertas en el ejemplo benigno o falta A05:** son resultados observados, no errores que
  deban corregirse durante la defensa cambiando los umbrales.
- **No hay hallazgos:** explica que la cobertura es parcial y el reporte advierte que ausencia de
  alertas no equivale a garantía de seguridad.

## 8. Preguntas técnicas posibles

1. **¿Por qué separar `train`, `val` y `test`?** `train` ajusta, `val` selecciona/calibra y `test`
   estima una sola vez el desempeño independiente.
2. **¿Por qué se eligió Regresión Logística OvR?** Fue el mejor F1 macro de validación entre diez
   experimentos; OvR permite una decisión independiente por categoría.
3. **¿La confianza del modelo equivale a severidad?** No. La severidad estimada proviene del
   catálogo y del contexto de categoría; la confianza expresa salida probabilística.
4. **¿Un hallazgo confirma una vulnerabilidad?** No. Es una alerta potencial que requiere revisión
   manual o validación dinámica.
5. **¿Qué demuestra el caso SQL/f-string?** Que el pipeline funciona, pero A05 puede quedar bajo su
   umbral; cambiarlo después de ver el resultado invalidaría la evaluación.
6. **¿Qué significan las ocho categorías `No evaluada`?** No hay soporte suficiente para afirmar un
   rendimiento medido; no deben interpretarse como categorías seguras.
7. **¿Por qué no basta una expresión regular?** El clasificador aprende de ejemplos etiquetados; las
   señales estáticas complementan la representación y ayudan a ubicar evidencia.

### Limpieza opcional

Después de la demostración, desde cualquier directorio puedes eliminar únicamente los fixtures
temporales que creó esta guía:

```powershell
if (Test-Path -LiteralPath $DemoRoot) {
    Remove-Item -LiteralPath $DemoRoot -Recurse -Force
}
```
