"""Catálogo oficial de las 20 categorías OWASP y correspondencias CWE con referencias verificables.

Nota metodológica clave (Punto 7 de auditoría):
En la Fase 1 (Sample) se diferencia explícitamente entre:
  - `dataset_status = REPRESENTADA`: categorías incluidas con ejemplos reales en el dataset (12 de 20).
  - `evaluation_status = PENDIENTE_ASSESS`: su capacidad real de detección solo se declarará `EVALUADA`
    tras medir Precision, Recall y F1 sobre `test.csv` en la Fase 5 (Assess).
  - `NO_EVALUADA`: las 8 categorías sin soporte de datos en v1 declaradas explícitamente como no evaluadas.
"""

from vulnminer.domain.enums import (
    CategoryEvaluationStatus,
    DatasetCoverageStatus,
    Severity,
    Standard,
)
from vulnminer.domain.models import OwaspCategory

OWASP_2025_URL = "https://owasp.org/Top10/"
OWASP_API_2023_URL = "https://owasp.org/API-Security/editions/2023/en/0x11-t10/"

OWASP_CATALOG: dict[str, OwaspCategory] = {
    # =========================================================================
    # OWASP Top 10:2025 (Tabla 1 del PDF)
    # =========================================================================
    "A01:2025": OwaspCategory(
        code="A01:2025",
        standard=Standard.OWASP_TOP_10_2025,
        name_es="Pérdida de control de acceso",
        name_en="Broken Access Control",
        dataset_status=DatasetCoverageStatus.REPRESENTADA,
        evaluation_status=CategoryEvaluationStatus.PENDIENTE_ASSESS,
        default_severity=Severity.ALTA,
        severity_justification="Permite a usuarios no autorizados leer, modificar o acceder a recursos restringidos o rutas internas (incluye SSRF en 2025).",
        remediation="Aplicar autorización explícita en servidor por recurso/rol, validar propiedad de objetos y restringir rutas/URLs permitidas.",
        official_reference=OWASP_2025_URL,
        related_cwes=("CWE-22", "CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863", "CWE-918"),
    ),
    "A02:2025": OwaspCategory(
        code="A02:2025",
        standard=Standard.OWASP_TOP_10_2025,
        name_es="Configuración de seguridad incorrecta",
        name_en="Security Misconfiguration",
        dataset_status=DatasetCoverageStatus.REPRESENTADA,
        evaluation_status=CategoryEvaluationStatus.PENDIENTE_ASSESS,
        default_severity=Severity.MEDIA,
        severity_justification="Expone superficies innecesarias, permisos elevados, cookies sin atributo Secure o trazas internas en producción.",
        remediation="Endurecer configuraciones (desactivar debug, restringir CORS, ejecutar contenedores como no-root y habilitar Secure/TLS).",
        official_reference=OWASP_2025_URL,
        related_cwes=("CWE-16", "CWE-209", "CWE-250", "CWE-614", "CWE-942"),
    ),
    "A03:2025": OwaspCategory(
        code="A03:2025",
        standard=Standard.OWASP_TOP_10_2025,
        name_es="Fallas en la cadena de suministro de software",
        name_en="Software Supply Chain Failures",
        dataset_status=DatasetCoverageStatus.REPRESENTADA,
        evaluation_status=CategoryEvaluationStatus.PENDIENTE_ASSESS,
        default_severity=Severity.ALTA,
        severity_justification="Dependencias sin fijar versión, imágenes mutables o repositorios HTTP permiten comprometer artefactos de build.",
        remediation="Fijar versiones exactas/hashes en pom.xml, requirements.txt y Dockerfile; exigir repositorios HTTPS verificados.",
        official_reference=OWASP_2025_URL,
        related_cwes=("CWE-829", "CWE-1104", "CWE-1357"),
    ),
    "A04:2025": OwaspCategory(
        code="A04:2025",
        standard=Standard.OWASP_TOP_10_2025,
        name_es="Fallas criptográficas",
        name_en="Cryptographic Failures",
        dataset_status=DatasetCoverageStatus.REPRESENTADA,
        evaluation_status=CategoryEvaluationStatus.PENDIENTE_ASSESS,
        default_severity=Severity.ALTA,
        severity_justification="Algoritmos obsoletos (MD5/SHA-1/DES), PRNG predecibles o secretos embebidos comprometen la confidencialidad.",
        remediation="Utilizar AES-GCM, SHA-256/bcrypt/Argon2, generadores criptográficos seguros y gestión externa de secretos.",
        official_reference=OWASP_2025_URL,
        related_cwes=("CWE-259", "CWE-327", "CWE-328", "CWE-330", "CWE-798"),
    ),
    "A05:2025": OwaspCategory(
        code="A05:2025",
        standard=Standard.OWASP_TOP_10_2025,
        name_es="Inyección",
        name_en="Injection",
        dataset_status=DatasetCoverageStatus.REPRESENTADA,
        evaluation_status=CategoryEvaluationStatus.PENDIENTE_ASSESS,
        default_severity=Severity.CRITICA,
        severity_justification="La interpolación directa de entrada externa en SQL, comandos OS, LDAP, XPath o HTML permite ejecución o exfiltración.",
        remediation="Usar consultas parametrizadas, APIs seguras sin intérprete de comandos y codificación contextual de salida.",
        official_reference=OWASP_2025_URL,
        related_cwes=("CWE-78", "CWE-79", "CWE-89", "CWE-90", "CWE-94", "CWE-643"),
    ),
    "A06:2025": OwaspCategory(
        code="A06:2025",
        standard=Standard.OWASP_TOP_10_2025,
        name_es="Diseño inseguro",
        name_en="Insecure Design",
        dataset_status=DatasetCoverageStatus.SIN_SOPORTE_DATOS,
        evaluation_status=CategoryEvaluationStatus.NO_EVALUADA,
        default_severity=Severity.MEDIA,
        severity_justification="Requiere modelado de amenazas y análisis arquitectónico de negocio más allá de fragmentos locales.",
        remediation="Incorporar modelado de amenazas, requisitos de seguridad por diseño y revisión arquitectónica.",
        official_reference=OWASP_2025_URL,
        related_cwes=("CWE-209", "CWE-256", "CWE-501"),
    ),
    "A07:2025": OwaspCategory(
        code="A07:2025",
        standard=Standard.OWASP_TOP_10_2025,
        name_es="Fallas de autenticación",
        name_en="Authentication Failures",
        dataset_status=DatasetCoverageStatus.REPRESENTADA,
        evaluation_status=CategoryEvaluationStatus.PENDIENTE_ASSESS,
        default_severity=Severity.ALTA,
        severity_justification="Validación omitida de firmas JWT, contraseñas sin hash o endpoints críticos sin autenticación permiten suplantación.",
        remediation="Verificar firma/expiración JWT con algoritmo fijo, usar hashes lentos (bcrypt/Argon2) y exigir autenticación.",
        official_reference=OWASP_2025_URL,
        related_cwes=("CWE-287", "CWE-306", "CWE-347", "CWE-384"),
    ),
    "A08:2025": OwaspCategory(
        code="A08:2025",
        standard=Standard.OWASP_TOP_10_2025,
        name_es="Fallas en la integridad del software o de los datos",
        name_en="Software or Data Integrity Failures",
        dataset_status=DatasetCoverageStatus.REPRESENTADA,
        evaluation_status=CategoryEvaluationStatus.PENDIENTE_ASSESS,
        default_severity=Severity.CRITICA,
        severity_justification="La deserialización de datos no confiables (pickle, yaml.load, ObjectInputStream) permite ejecución arbitraria.",
        remediation="Emplear formatos seguros (JSON, yaml.safe_load) y listas blancas estrictas de tipos al deserializar.",
        official_reference=OWASP_2025_URL,
        related_cwes=("CWE-502", "CWE-345"),
    ),
    "A09:2025": OwaspCategory(
        code="A09:2025",
        standard=Standard.OWASP_TOP_10_2025,
        name_es="Fallas en el registro, alerta y monitoreo de seguridad",
        name_en="Security Logging and Alerting Failures",
        dataset_status=DatasetCoverageStatus.SIN_SOPORTE_DATOS,
        evaluation_status=CategoryEvaluationStatus.NO_EVALUADA,
        default_severity=Severity.BAJA,
        severity_justification="Requiere evaluar cobertura de SIEM, alertas y políticas operativas externas al código fuente.",
        remediation="Registrar eventos de autenticación/autorización con correlación centralizada y alertas activas.",
        official_reference=OWASP_2025_URL,
        related_cwes=("CWE-117", "CWE-223", "CWE-778"),
    ),
    "A10:2025": OwaspCategory(
        code="A10:2025",
        standard=Standard.OWASP_TOP_10_2025,
        name_es="Manejo inadecuado de condiciones excepcionales",
        name_en="Mishandling of Exceptional Conditions",
        dataset_status=DatasetCoverageStatus.SIN_SOPORTE_DATOS,
        evaluation_status=CategoryEvaluationStatus.NO_EVALUADA,
        default_severity=Severity.MEDIA,
        severity_justification="Declarada explícitamente no evaluada en v1 por ausencia de conjunto etiquetado específico.",
        remediation="Aplicar manejo fail-closed de errores evitando bloques catch vacíos o estados inconsistentes ante fallos.",
        official_reference=OWASP_2025_URL,
        related_cwes=("CWE-209", "CWE-390", "CWE-755"),
    ),
    # =========================================================================
    # OWASP API Security Top 10:2023 (Tabla 2 del PDF)
    # =========================================================================
    "API1:2023": OwaspCategory(
        code="API1:2023",
        standard=Standard.OWASP_API_2023,
        name_es="Autorización incorrecta a nivel de objeto",
        name_en="Broken Object Level Authorization",
        dataset_status=DatasetCoverageStatus.REPRESENTADA,
        evaluation_status=CategoryEvaluationStatus.PENDIENTE_ASSESS,
        default_severity=Severity.ALTA,
        severity_justification="La consulta directa por ID recibido en la ruta/query sin comprobar pertenencia expone registros de terceros.",
        remediation="Validar en cada operación que el sujeto autenticado sea propietario o tenga permiso sobre el ID solicitado.",
        official_reference=f"{OWASP_API_2023_URL}2023/en/0xa1-broken-object-level-authorization/",
        related_cwes=("CWE-639", "CWE-284"),
    ),
    "API2:2023": OwaspCategory(
        code="API2:2023",
        standard=Standard.OWASP_API_2023,
        name_es="Autenticación incorrecta",
        name_en="Broken Authentication",
        dataset_status=DatasetCoverageStatus.REPRESENTADA,
        evaluation_status=CategoryEvaluationStatus.PENDIENTE_ASSESS,
        default_severity=Severity.ALTA,
        severity_justification="Debilidades en emisión o validación de tokens/credenciales en APIs permiten tomar control de cuentas.",
        remediation="Exigir verificación criptográfica de tokens, expiración corta y almacenamiento seguro de contraseñas.",
        official_reference=f"{OWASP_API_2023_URL}2023/en/0xa2-broken-authentication/",
        related_cwes=("CWE-287", "CWE-306", "CWE-347"),
    ),
    "API3:2023": OwaspCategory(
        code="API3:2023",
        standard=Standard.OWASP_API_2023,
        name_es="Autorización incorrecta a nivel de propiedades del objeto",
        name_en="Broken Object Property Level Authorization",
        dataset_status=DatasetCoverageStatus.SIN_SOPORTE_DATOS,
        evaluation_status=CategoryEvaluationStatus.NO_EVALUADA,
        default_severity=Severity.MEDIA,
        severity_justification="Requiere contrastar esquemas DTO de negocio contra roles de usuario; declarada no evaluada en v1.",
        remediation="Usar esquemas de respuesta/entrada explícitos por rol evitando mass assignment.",
        official_reference=OWASP_API_2023_URL,
        related_cwes=("CWE-213", "CWE-915"),
    ),
    "API4:2023": OwaspCategory(
        code="API4:2023",
        standard=Standard.OWASP_API_2023,
        name_es="Consumo ilimitado de recursos",
        name_en="Unrestricted Resource Consumption",
        dataset_status=DatasetCoverageStatus.REPRESENTADA,
        evaluation_status=CategoryEvaluationStatus.PENDIENTE_ASSESS,
        default_severity=Severity.MEDIA,
        severity_justification="Consultas masivas sin paginación, cargas sin cota o llamadas sin timeout agotan memoria/CPU/conexiones.",
        remediation="Imponer límites estrictos de paginación, tamaño máximo de archivo, cuotas y timeouts de red.",
        official_reference=f"{OWASP_API_2023_URL}2023/en/0xa4-unrestricted-resource-consumption/",
        related_cwes=("CWE-400", "CWE-770", "CWE-799"),
    ),
    "API5:2023": OwaspCategory(
        code="API5:2023",
        standard=Standard.OWASP_API_2023,
        name_es="Autorización incorrecta a nivel de función",
        name_en="Broken Function Level Authorization",
        dataset_status=DatasetCoverageStatus.SIN_SOPORTE_DATOS,
        evaluation_status=CategoryEvaluationStatus.NO_EVALUADA,
        default_severity=Severity.ALTA,
        severity_justification="Declarada no evaluada en v1 al requerir la matriz funcional de roles de cada organización.",
        remediation="Restringir rutas administrativas mediante RBAC explícito y denegación por defecto.",
        official_reference=OWASP_API_2023_URL,
        related_cwes=("CWE-285", "CWE-862"),
    ),
    "API6:2023": OwaspCategory(
        code="API6:2023",
        standard=Standard.OWASP_API_2023,
        name_es="Acceso ilimitado a flujos de negocio sensibles",
        name_en="Unrestricted Access to Sensitive Business Flows",
        dataset_status=DatasetCoverageStatus.SIN_SOPORTE_DATOS,
        evaluation_status=CategoryEvaluationStatus.NO_EVALUADA,
        default_severity=Severity.MEDIA,
        severity_justification="Depende de la semántica de negocio (compras masivas, reservas) no inferible solo desde sintaxis local.",
        remediation="Limitar tasa por operación de negocio y aplicar controles anti-automatización.",
        official_reference=OWASP_API_2023_URL,
        related_cwes=("CWE-799", "CWE-840"),
    ),
    "API7:2023": OwaspCategory(
        code="API7:2023",
        standard=Standard.OWASP_API_2023,
        name_es="Falsificación de solicitudes del lado del servidor",
        name_en="Server Side Request Forgery",
        dataset_status=DatasetCoverageStatus.REPRESENTADA,
        evaluation_status=CategoryEvaluationStatus.PENDIENTE_ASSESS,
        default_severity=Severity.ALTA,
        severity_justification="El servidor realiza peticiones HTTP hacia destinos suministrados por el cliente sin validar host/IP interna.",
        remediation="Validar esquema HTTPS, lista blanca de dominios y bloqueo de rangos privados/loopback/link-local.",
        official_reference=f"{OWASP_API_2023_URL}2023/en/0xa7-server-side-request-forgery/",
        related_cwes=("CWE-918",),
    ),
    "API8:2023": OwaspCategory(
        code="API8:2023",
        standard=Standard.OWASP_API_2023,
        name_es="Configuración de seguridad incorrecta",
        name_en="Security Misconfiguration",
        dataset_status=DatasetCoverageStatus.REPRESENTADA,
        evaluation_status=CategoryEvaluationStatus.PENDIENTE_ASSESS,
        default_severity=Severity.MEDIA,
        severity_justification="Orígenes CORS abiertos con credenciales, endpoints de depuración activos o transporte sin TLS exponen la API.",
        remediation="Restringir CORS a dominios confiables, desactivar debug/actuators públicos y forzar HTTPS.",
        official_reference=f"{OWASP_API_2023_URL}2023/en/0xa8-security-misconfiguration/",
        related_cwes=("CWE-16", "CWE-209", "CWE-942"),
    ),
    "API9:2023": OwaspCategory(
        code="API9:2023",
        standard=Standard.OWASP_API_2023,
        name_es="Gestión inadecuada del inventario de API",
        name_en="Improper Inventory Management",
        dataset_status=DatasetCoverageStatus.SIN_SOPORTE_DATOS,
        evaluation_status=CategoryEvaluationStatus.NO_EVALUADA,
        default_severity=Severity.MEDIA,
        severity_justification="Requiere inventario de despliegues, DNS y gateways en ejecución; declarada no evaluada en v1.",
        remediation="Documentar todas las versiones de API activas y retirar endpoints obsoletos o de prueba.",
        official_reference=OWASP_API_2023_URL,
        related_cwes=("CWE-1059",),
    ),
    "API10:2023": OwaspCategory(
        code="API10:2023",
        standard=Standard.OWASP_API_2023,
        name_es="Consumo inseguro de API",
        name_en="Unsafe Consumption of APIs",
        dataset_status=DatasetCoverageStatus.SIN_SOPORTE_DATOS,
        evaluation_status=CategoryEvaluationStatus.NO_EVALUADA,
        default_severity=Severity.MEDIA,
        severity_justification="Declarada no evaluada en v1 por ausencia de soporte estadístico suficiente en el dataset inicial.",
        remediation="Validar esquemas y tamaños de respuestas provenientes de terceros antes de procesarlas.",
        official_reference=OWASP_API_2023_URL,
        related_cwes=("CWE-20", "CWE-295"),
    ),
}

# Tabla oficial de correspondencia CWE -> OWASP respaldada por MITRE CWE + OWASP Top 10:2025 / API 2023
CWE_TO_OWASP_MAP: dict[str, dict[str, object]] = {
    "CWE-22": {"name": "Path Traversal", "owasp2025": ("A01:2025",), "api2023": (), "cwe_url": "https://cwe.mitre.org/data/definitions/22.html"},
    "CWE-78": {"name": "OS Command Injection", "owasp2025": ("A05:2025",), "api2023": (), "cwe_url": "https://cwe.mitre.org/data/definitions/78.html"},
    "CWE-79": {"name": "Cross-site Scripting (XSS)", "owasp2025": ("A05:2025",), "api2023": (), "cwe_url": "https://cwe.mitre.org/data/definitions/79.html"},
    "CWE-89": {"name": "SQL Injection", "owasp2025": ("A05:2025",), "api2023": (), "cwe_url": "https://cwe.mitre.org/data/definitions/89.html"},
    "CWE-90": {"name": "LDAP Injection", "owasp2025": ("A05:2025",), "api2023": (), "cwe_url": "https://cwe.mitre.org/data/definitions/90.html"},
    "CWE-94": {"name": "Code Injection", "owasp2025": ("A05:2025",), "api2023": (), "cwe_url": "https://cwe.mitre.org/data/definitions/94.html"},
    "CWE-643": {"name": "XPath Injection", "owasp2025": ("A05:2025",), "api2023": (), "cwe_url": "https://cwe.mitre.org/data/definitions/643.html"},
    "CWE-327": {"name": "Broken or Risky Cryptographic Algorithm", "owasp2025": ("A04:2025",), "api2023": (), "cwe_url": "https://cwe.mitre.org/data/definitions/327.html"},
    "CWE-328": {"name": "Use of Weak Hash", "owasp2025": ("A04:2025",), "api2023": (), "cwe_url": "https://cwe.mitre.org/data/definitions/328.html"},
    "CWE-330": {"name": "Use of Insufficiently Random Values", "owasp2025": ("A04:2025",), "api2023": (), "cwe_url": "https://cwe.mitre.org/data/definitions/330.html"},
    "CWE-798": {"name": "Use of Hard-coded Credentials", "owasp2025": ("A04:2025",), "api2023": (), "cwe_url": "https://cwe.mitre.org/data/definitions/798.html"},
    "CWE-287": {"name": "Improper Authentication", "owasp2025": ("A07:2025",), "api2023": ("API2:2023",), "cwe_url": "https://cwe.mitre.org/data/definitions/287.html"},
    "CWE-306": {"name": "Missing Authentication for Critical Function", "owasp2025": ("A07:2025",), "api2023": ("API2:2023",), "cwe_url": "https://cwe.mitre.org/data/definitions/306.html"},
    "CWE-347": {"name": "Improper Verification of Cryptographic Signature", "owasp2025": ("A07:2025",), "api2023": ("API2:2023",), "cwe_url": "https://cwe.mitre.org/data/definitions/347.html"},
    "CWE-502": {"name": "Deserialization of Untrusted Data", "owasp2025": ("A08:2025",), "api2023": (), "cwe_url": "https://cwe.mitre.org/data/definitions/502.html"},
    "CWE-639": {"name": "Authorization Bypass Through User-Controlled Key", "owasp2025": ("A01:2025",), "api2023": ("API1:2023",), "cwe_url": "https://cwe.mitre.org/data/definitions/639.html"},
    "CWE-918": {"name": "Server-Side Request Forgery (SSRF)", "owasp2025": ("A01:2025",), "api2023": ("API7:2023",), "cwe_url": "https://cwe.mitre.org/data/definitions/918.html"},
    "CWE-16": {"name": "Configuration", "owasp2025": ("A02:2025",), "api2023": ("API8:2023",), "cwe_url": "https://cwe.mitre.org/data/definitions/16.html"},
    "CWE-250": {"name": "Execution with Unnecessary Privileges", "owasp2025": ("A02:2025",), "api2023": (), "cwe_url": "https://cwe.mitre.org/data/definitions/250.html"},
    "CWE-614": {"name": "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute", "owasp2025": ("A02:2025",), "api2023": (), "cwe_url": "https://cwe.mitre.org/data/definitions/614.html"},
    "CWE-942": {"name": "Permissive Cross-domain Policy with Untrusted Domains", "owasp2025": ("A02:2025",), "api2023": ("API8:2023",), "cwe_url": "https://cwe.mitre.org/data/definitions/942.html"},
    "CWE-400": {"name": "Uncontrolled Resource Consumption", "owasp2025": (), "api2023": ("API4:2023",), "cwe_url": "https://cwe.mitre.org/data/definitions/400.html"},
    "CWE-770": {"name": "Allocation of Resources Without Limits or Throttling", "owasp2025": (), "api2023": ("API4:2023",), "cwe_url": "https://cwe.mitre.org/data/definitions/770.html"},
    "CWE-829": {"name": "Inclusion of Functionality from Untrusted Control Sphere", "owasp2025": ("A03:2025",), "api2023": (), "cwe_url": "https://cwe.mitre.org/data/definitions/829.html"},
    "CWE-1104": {"name": "Use of Unmaintained Third Party Components", "owasp2025": ("A03:2025",), "api2023": (), "cwe_url": "https://cwe.mitre.org/data/definitions/1104.html"},
}


def get_represented_categories(standard: Standard | None = None) -> list[OwaspCategory]:
    """Devuelve las categorías con soporte real en el dataset de Sample."""
    return [
        cat
        for cat in OWASP_CATALOG.values()
        if cat.dataset_status == DatasetCoverageStatus.REPRESENTADA
        and (standard is None or cat.standard == standard)
    ]


def get_evaluated_categories(standard: Standard | None = None) -> list[OwaspCategory]:
    """Devuelve las categorías cuya detección ya fue validada empíricamente (o candidatas activas pre-Assess)."""
    return [
        cat
        for cat in OWASP_CATALOG.values()
        if cat.evaluation_status
        in (CategoryEvaluationStatus.EVALUADA, CategoryEvaluationStatus.PENDIENTE_ASSESS)
        and (standard is None or cat.standard == standard)
    ]


def get_not_evaluated_categories(standard: Standard | None = None) -> list[OwaspCategory]:
    """Devuelve las categorías declaradas explícitamente como No evaluadas."""
    return [
        cat
        for cat in OWASP_CATALOG.values()
        if cat.evaluation_status == CategoryEvaluationStatus.NO_EVALUADA
        and (standard is None or cat.standard == standard)
    ]
