"""Pruebas de integración extremo a extremo (E2E) para la CLI de VulnMiner (Fase 6)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from vulnminer.cli.main import main

ROOT_DIR = Path(__file__).resolve().parents[1]


def _create_vulnerable_microservices_project(base_dir: Path) -> None:
    """Crea un proyecto de microservicios sintético con casos vulnerables Java, Python y Config."""
    auth_dir = base_dir / "auth-service"
    (auth_dir / "app").mkdir(parents=True)
    (auth_dir / "requirements.txt").write_text("fastapi==0.115.0\npyjwt==2.9.0\n", encoding="utf-8")
    (auth_dir / "app" / "auth.py").write_text(
        'import jwt\n'
        'SECRET_KEY = "super_hardcoded_secret_key_12345"\n\n'
        'def verify_token(token: str) -> dict:\n'
        '    claims = jwt.decode(token, options={"verify_signature": False})\n'
        '    return claims\n',
        encoding="utf-8",
    )
    (auth_dir / "app" / "members.py").write_text(
        "@app.get('/api/v2/members/{member_id}')\n"
        "def member_detail(member_id: int, principal=Depends(require_login)):\n"
        "    record = member_repository.find(member_id)\n"
        "    return {'id': record.id, 'private_email': record.email, 'billing_address': record.address}\n",
        encoding="utf-8",
    )

    order_dir = base_dir / "order-service"
    (order_dir / "src" / "main" / "java" / "com" / "acme").mkdir(parents=True)
    (order_dir / "pom.xml").write_text("<project><artifactId>order-service</artifactId></project>\n", encoding="utf-8")
    (order_dir / "application.yml").write_text(
        "server:\n"
        "  error:\n"
        "    include-stacktrace: always\n"
        "spring:\n"
        "  security:\n"
        "    debug: true\n",
        encoding="utf-8",
    )
    (order_dir / "src" / "main" / "java" / "com" / "acme" / "OrderController.java").write_text(
        "package com.acme;\n"
        "import java.io.ObjectInputStream;\n"
        "import java.io.InputStream;\n"
        "public class OrderController {\n"
        "    public Object loadOrder(InputStream rawStream) throws Exception {\n"
        "        ObjectInputStream ois = new ObjectInputStream(rawStream);\n"
        "        return ois.readObject();\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    # v2: casos reales de API7 (SSRF) y API4 (consumo ilimitado). En v1 estas categorías solo
    # aparecían como falsos positivos porque el proyecto sintético no contenía ningún caso.
    (auth_dir / "app" / "link_preview.py").write_text(
        "import requests\n\n"
        "@app.post('/api/v1/link-preview')\n"
        "def link_preview(payload: PreviewRequest, principal=Depends(require_login)):\n"
        "    remote = requests.get(payload.url)\n"
        "    return {'status': remote.status_code, 'body': remote.text[:500]}\n",
        encoding="utf-8",
    )
    (order_dir / "src" / "main" / "java" / "com" / "acme" / "OrderExportController.java").write_text(
        "package com.acme;\n"
        "@RestController\n"
        "public class OrderExportController {\n"
        "    @GetMapping(\"/api/orders/export\")\n"
        "    public List<Order> exportAll(@RequestParam int copies) {\n"
        "        List<Order> rows = orderRepository.findAll();\n"
        "        List<Order> out = new ArrayList<>();\n"
        "        for (int i = 0; i < copies; i++) { out.addAll(rows); }\n"
        "        return out;\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    (base_dir / "docker-compose.yml").write_text(
        "services:\n"
        "  order-service:\n"
        "    image: acme/order:latest\n"
        "    privileged: true\n",
        encoding="utf-8",
    )


def _create_safe_microservices_project(base_dir: Path) -> None:
    """Crea un proyecto de microservicios con prácticas seguras para verificar baja falsa alarma y disclaimers."""
    user_dir = base_dir / "user-service"
    (user_dir / "app").mkdir(parents=True)
    (user_dir / "requirements.txt").write_text("fastapi==0.115.0\nbcrypt==4.2.0\n", encoding="utf-8")
    (user_dir / "app" / "users.py").write_text(
        "import os\n"
        "import secrets\n\n"
        "def generate_csrf_token() -> str:\n"
        "    return secrets.token_urlsafe(32)\n\n"
        "def get_db_url() -> str:\n"
        '    return os.environ["DATABASE_URL"]\n',
        encoding="utf-8",
    )


def test_cli_e2e_vulnerable_microservices_project(tmp_path: Path) -> None:
    project_dir = tmp_path / "proyecto-microservicios"
    project_dir.mkdir()
    _create_vulnerable_microservices_project(project_dir)

    report_dir = project_dir / "reportes"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "vulnminer.cli.main",
            "scan",
            ".",
            "--standards",
            "owasp2025,api2023",
            "--format",
            "json,html",
            "--output",
            "./reportes",
        ],
        cwd=project_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr: {proc.stderr}\nstdout: {proc.stdout}"
    assert "VULNMINER - SECURITY SCAN" in proc.stdout
    assert "REPORTES GENERADOS" in proc.stdout
    assert "NO constituye garantía de seguridad" in proc.stdout

    json_path = report_dir / "analisis.json"
    html_path = report_dir / "analisis.html"
    assert json_path.exists()
    assert html_path.exists()

    payload = json.loads(json_path.read_text(encoding="utf-8"))
    resumen = payload["resumen"]
    assert resumen["microservicios_identificados"] == 3  # auth-service, order-service, root-infra
    assert resumen["archivos_analizados"] >= 5
    assert resumen["hallazgos_potenciales"] >= 1
    assert resumen["vulnerabilidades_confirmadas"] == 0

    # Verificar 20 categorías OWASP en cobertura (12 Evaluadas + 8 No evaluadas)
    cobertura = payload["cobertura_owasp"]
    assert len(cobertura) == 20
    no_eval = [c for c in cobertura if c["estado_evaluacion"] == "No evaluada"]
    eval_cats = [c for c in cobertura if c["estado_evaluacion"] == "Evaluada"]
    assert len(no_eval) == 8
    assert len(eval_cats) == 12

    required_keys = {
        "id",
        "servicio",
        "archivo",
        "linea",
        "descripcion",
        "evidencia_tecnica",
        "owasp_top_10_2025",
        "owasp_api_2023",
        "cwe",
        "confianza_modelo",
        "severidad_estimada",
        "justificacion_severidad",
        "recomendacion_remediacion",
        "estado_verificacion",
    }
    for finding in payload["hallazgos"]:
        assert required_keys.issubset(finding.keys())
        assert finding["estado_verificacion"] in {"Requiere verificacion", "Pendiente de revision"}

    detected_owasp = {
        category
        for finding in payload["hallazgos"]
        for category in finding["owasp_top_10_2025"]
    }
    detected_api = {
        category
        for finding in payload["hallazgos"]
        for category in finding["owasp_api_2023"]
    }
    assert len(detected_owasp) >= 5
    assert len(detected_api) >= 4
    assert "A01:2025" in detected_owasp
    assert "API1:2023" in detected_api

    html_text = html_path.read_text(encoding="utf-8")
    assert "Resumen por Microservicio" in html_text
    assert "Cobertura por Categoría OWASP" in html_text
    assert "No evaluada" in html_text
    assert "NO constituye garantía de seguridad" in html_text


def test_cli_e2e_safe_project_and_disclaimers(tmp_path: Path, capsys: object) -> None:
    project_dir = tmp_path / "safe-project"
    project_dir.mkdir()
    _create_safe_microservices_project(project_dir)
    out_dir = tmp_path / "out_safe"

    rc = main(
        [
            "scan",
            str(project_dir),
            "--standards",
            "owasp2025,api2023",
            "--format",
            "json,html",
            "--output",
            str(out_dir),
        ]
    )
    assert rc == 0
    payload = json.loads((out_dir / "analisis.json").read_text(encoding="utf-8"))
    assert payload["resumen"]["vulnerabilidades_confirmadas"] == 0
    assert "NO constituye garantía de seguridad" in payload["metadata"]["advertencias"]["ausencia_no_es_garantia"]


def test_cli_handles_invalid_files_and_invalid_arguments(tmp_path: Path, capsys: object) -> None:
    # 1. Ruta inexistente
    rc_missing = main(["scan", str(tmp_path / "no-existe")])
    assert rc_missing == 2

    # 2. Ruta es un archivo en lugar de directorio
    single_file = tmp_path / "archivo.py"
    single_file.write_text("print('hola')\n", encoding="utf-8")
    rc_file = main(["scan", str(single_file)])
    assert rc_file == 2

    # 3. Estándar o formato inválido
    proj = tmp_path / "proj-invalid-files"
    svc = proj / "billing-service"
    svc.mkdir(parents=True)
    (svc / "empty.py").write_text("", encoding="utf-8")
    (svc / "binary.py").write_bytes(b"\x00\x01\x02\x03")
    (svc / "bad_utf8.java").write_bytes(b"\xff\xfe\xfd\x00invalid")
    (svc / "valid.py").write_text("def ping():\n    return {'ok': True}\n", encoding="utf-8")

    assert main(["scan", str(proj), "--standards", "owasp9999"]) == 2
    assert main(["scan", str(proj), "--format", "xml"]) == 2

    # 3. Carpeta de artefactos inexistentes: error explícito, sin salida de éxito.
    missing_artifacts = tmp_path / "missing-artifacts"
    rc_missing_artifacts = main(
        ["scan", str(proj), "--artifacts-dir", str(missing_artifacts)]
    )
    assert rc_missing_artifacts == 2  # Error de ejecución: el pipeline bloquea preventivamente
    assert "Error al cargar artefactos del modelo" in capsys.readouterr().err

    # 4. Archivos inválidos dentro de un proyecto válido se omiten con trazabilidad
    out_dir = tmp_path / "out_invalid"
    rc_ok = main(["scan", str(proj), "--output", str(out_dir)])
    assert rc_ok == 0

    payload = json.loads((out_dir / "analisis.json").read_text(encoding="utf-8"))
    assert payload["resumen"]["archivos_analizados"] == 1
    assert payload["resumen"]["archivos_omitidos_invalidos"] == 3
    reasons = {item["archivo"]: item["motivo"] for item in payload["archivos_omitidos"]}
    assert "billing-service/empty.py" in reasons
    assert "billing-service/binary.py" in reasons
    assert "billing-service/bad_utf8.java" in reasons
