"""Pruebas de verificación de la Fase 0B (dominio, catálogo OWASP diferenciado y CLI base)."""

import importlib.metadata as md
from pathlib import Path

from vulnminer.catalog import (
    CWE_TO_OWASP_MAP,
    OWASP_CATALOG,
    get_evaluated_categories,
    get_not_evaluated_categories,
    get_represented_categories,
)
from vulnminer.cli.main import build_parser
from vulnminer.domain import (
    CategoryEvaluationStatus,
    DatasetCoverageStatus,
    Finding,
    Severity,
    Standard,
    VerificationStatus,
)


def test_owasp_catalog_contains_all_20_official_categories() -> None:
    owasp_2025 = [c for c in OWASP_CATALOG.values() if c.standard == Standard.OWASP_TOP_10_2025]
    api_2023 = [c for c in OWASP_CATALOG.values() if c.standard == Standard.OWASP_API_2023]
    assert len(OWASP_CATALOG) == 20
    assert len(owasp_2025) == 10
    assert len(api_2023) == 10


def test_represented_vs_evaluated_distinction_is_explicit() -> None:
    rep_2025 = get_represented_categories(Standard.OWASP_TOP_10_2025)
    rep_api = get_represented_categories(Standard.OWASP_API_2023)
    not_eval = get_not_evaluated_categories()

    assert len(rep_2025) >= 5
    assert len(rep_api) >= 4
    assert len(rep_2025) + len(rep_api) + len(not_eval) == 20

    # Antes de Fase 5 (Assess), ninguna categoría debe declararse falsamente como ya EVALUADA experimentalmente
    for cat in rep_2025 + rep_api:
        assert cat.dataset_status == DatasetCoverageStatus.REPRESENTADA
        assert cat.evaluation_status == CategoryEvaluationStatus.PENDIENTE_ASSESS
        assert cat.official_reference.startswith("https://owasp.org/")

    assert len(get_evaluated_categories()) == len(rep_2025) + len(rep_api)


def test_cwe_mapping_references_valid_owasp_codes_and_urls() -> None:
    for cwe, mapping in CWE_TO_OWASP_MAP.items():
        assert cwe.startswith("CWE-")
        assert str(mapping["cwe_url"]).startswith("https://cwe.mitre.org/data/definitions/")
        for code in mapping["owasp2025"]:
            assert code in OWASP_CATALOG
        for code in mapping["api2023"]:
            assert code in OWASP_CATALOG


def test_pinned_requirements_match_installed_environment() -> None:
    req_path = Path(__file__).resolve().parents[1] / "requirements.txt"
    lines = [
        ln.strip()
        for ln in req_path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    assert len(lines) >= 10
    for spec in lines:
        assert "==" in spec, f"Dependencia sin versión exacta fijada: {spec}"
        pkg, expected_ver = spec.split("==", 1)
        assert md.version(pkg) == expected_ver


def test_finding_serialization_has_all_required_fields() -> None:
    finding = Finding(
        finding_id="VM-001",
        service_name="order-service",
        file_path="app/orders.py",
        line_number=42,
        description="Autorización insuficiente sobre objetos",
        technical_evidence="order = db.get(Order, order_id)",
        owasp_top10_2025=("A01:2025",),
        owasp_api_2023=("API1:2023",),
        cwe_id="CWE-639",
        model_confidence=0.86,
        estimated_severity=Severity.ALTA,
        severity_justification="Permite acceder a recursos de otros usuarios.",
        remediation="Verificar propiedad del objeto respecto al usuario autenticado.",
        verification_status=VerificationStatus.REQUIERE_VERIFICACION,
    )
    payload = finding.to_dict()
    expected_keys = {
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
    assert expected_keys.issubset(payload.keys())


def test_cli_parser_accepts_pdf_scan_arguments() -> None:
    parser = build_parser()
    args = parser.parse_args(
        ["scan", ".", "--standards", "owasp2025,api2023", "--format", "json,html", "--output", "./reportes"]
    )
    assert args.command == "scan"
    assert args.target == "."
    assert args.standards == "owasp2025,api2023"
    assert args.format == "json,html"
    assert args.output == "./reportes"
