"""Pruebas del security gate para CI: códigos de salida 0/1/2, modo diff y contexto del commit."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnminer.cli.main import main
from vulnminer.discovery.diff_scope import parse_unified_diff
from vulnminer.domain.enums import Language, Severity, VerificationStatus
from vulnminer.domain.models import CodeUnit, Finding
from vulnminer.reporting.security_gate import evaluate_gate, parse_fail_on
from test_cli_integration import (
    _create_safe_microservices_project,
    _create_vulnerable_microservices_project,
)


def _scan(project: Path, out: Path, *extra: str) -> int:
    return main(["scan", str(project), "--format", "json", "--output", str(out), *extra])


def test_vulnerable_project_is_blocked_with_exit_1(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    _create_vulnerable_microservices_project(project)
    out = tmp_path / "out"

    rc = _scan(project, out, "--fail-on", "Media", "--commit", "abc1234")

    assert rc == 1
    payload = json.loads((out / "analisis.json").read_text(encoding="utf-8"))
    assert payload["metadata"]["commit"] == "abc1234"
    assert payload["metadata"]["modo_analisis"] == "proyecto_completo"
    assert payload["resultado"]["estado"] == "RECHAZADO"
    assert payload["resultado"]["codigo_salida"] == 1
    assert payload["resultado"]["hallazgos_bloqueantes"] >= 1
    assert payload["resultado"]["microservicios_afectados"]


def test_gate_disabled_keeps_exit_0(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    _create_vulnerable_microservices_project(project)

    rc = _scan(project, tmp_path / "out")

    assert rc == 0


def _finding(severity: Severity, service: str = "user-service") -> Finding:
    return Finding(
        finding_id="VM-TEST",
        service_name=service,
        file_path=f"{service}/App.java",
        line_number=1,
        description="Hallazgo controlado de prueba",
        technical_evidence="",
        owasp_top10_2025=("A01:2025",),
        owasp_api_2023=(),
        cwe_id=None,
        model_confidence=0.9,
        estimated_severity=severity,
        severity_justification="",
        remediation="",
        verification_status=VerificationStatus.REQUIERE_VERIFICACION,
    )


def test_findings_below_threshold_are_approved_with_exit_0(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "safe"
    project.mkdir()
    _create_safe_microservices_project(project)
    out = tmp_path / "out"
    monkeypatch.setattr(
        "vulnminer.cli.main.infer_findings", lambda **_kw: [_finding(Severity.MEDIA), _finding(Severity.BAJA)]
    )

    rc = _scan(project, out, "--fail-on", "Alta")

    assert rc == 0
    payload = json.loads((out / "analisis.json").read_text(encoding="utf-8"))
    assert payload["resultado"]["estado"] == "APROBADO"
    assert payload["resultado"]["hallazgos_bloqueantes"] == 0


def test_evaluate_gate_selects_only_blocking_findings() -> None:
    findings = [_finding(Severity.CRITICA, "a"), _finding(Severity.ALTA, "b"), _finding(Severity.MEDIA, "c")]

    decision = evaluate_gate(findings, Severity.ALTA)

    assert decision.blocked
    assert decision.exit_code == 1
    assert {f.service_name for f in decision.blocking_findings} == {"a", "b"}
    assert not evaluate_gate(findings, None).blocked


def test_diff_mode_only_analyses_changed_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    _create_vulnerable_microservices_project(project)
    changed = tmp_path / "changed.txt"
    changed.write_text("auth-service/app/members.py\nREADME.md\n", encoding="utf-8")
    out = tmp_path / "out"
    monkeypatch.chdir(project)

    rc = _scan(project, out, "--changed-files", str(changed))

    assert rc == 0
    payload = json.loads((out / "analisis.json").read_text(encoding="utf-8"))
    assert payload["metadata"]["modo_analisis"] == "diff"
    assert payload["metadata"]["archivos_cambiados"] == ["auth-service/app/members.py", "README.md"]
    assert payload["resumen"]["archivos_analizados"] == 1
    assert {h["archivo"] for h in payload["hallazgos"]} <= {"auth-service/app/members.py"}
    assert payload["resumen"]["microservicios_identificados"] >= 2  # el contexto del proyecto se conserva


def test_diff_mode_blocks_when_changed_file_is_vulnerable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    _create_vulnerable_microservices_project(project)
    changed = tmp_path / "changed.txt"
    changed.write_text("auth-service/app/auth.py\n", encoding="utf-8")
    monkeypatch.chdir(project)

    rc = _scan(project, tmp_path / "out", "--fail-on", "Media", "--changed-files", str(changed))

    assert rc == 1


def test_parse_unified_diff_and_unit_overlap(tmp_path: Path) -> None:
    diff_text = (
        "diff --git a/svc/app.py b/svc/app.py\n"
        "--- a/svc/app.py\n"
        "+++ b/svc/app.py\n"
        "@@ -10,0 +11,3 @@ def handler():\n"
        "+line\n+line\n+line\n"
        "@@ -40 +43 @@\n"
        "-old\n+new\n"
        "diff --git a/svc/gone.py b/svc/gone.py\n"
        "--- a/svc/gone.py\n"
        "+++ /dev/null\n"
        "@@ -1,2 +0,0 @@\n"
    )
    scope = parse_unified_diff(diff_text, tmp_path)
    target = (tmp_path / "svc" / "app.py").resolve()

    assert scope.files == frozenset({target})
    assert scope.changed_lines[target] == ((11, 13), (43, 43))

    def unit(start: int, end: int) -> CodeUnit:
        return CodeUnit("svc", "svc/app.py", Language.PYTHON, start, end, "x")

    assert scope.touches(target, unit(1, 11))
    assert scope.touches(target, unit(40, 50))
    assert not scope.touches(target, unit(14, 42))


def test_diff_mode_reports_only_files_in_the_diff(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    _create_vulnerable_microservices_project(project)
    diff = tmp_path / "pr.diff"
    diff.write_text(
        "+++ b/auth-service/app/members.py\n@@ -0,0 +1,4 @@\n+a\n+b\n+c\n+d\n", encoding="utf-8"
    )
    out = tmp_path / "out"
    monkeypatch.chdir(project)

    _scan(project, out, "--diff", str(diff))

    payload = json.loads((out / "analisis.json").read_text(encoding="utf-8"))
    assert payload["metadata"]["archivos_cambiados"] == ["auth-service/app/members.py"]
    assert payload["resumen"]["archivos_analizados"] == 1
    assert {h["archivo"] for h in payload["hallazgos"]} <= {"auth-service/app/members.py"}


def test_exclude_skips_folders(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    _create_vulnerable_microservices_project(project)
    out = tmp_path / "out"

    _scan(project, out, "--exclude", "auth-service, order-service")

    payload = json.loads((out / "analisis.json").read_text(encoding="utf-8"))
    services = {ms["nombre"] for ms in payload["microservicios"]}
    assert "auth-service" not in services and "order-service" not in services


def test_execution_errors_return_exit_2(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    _create_safe_microservices_project(project)

    assert _scan(project, tmp_path / "o1", "--artifacts-dir", str(tmp_path / "nope")) == 2
    assert _scan(project, tmp_path / "o2", "--changed-files", str(tmp_path / "missing.txt")) == 2
    assert _scan(project, tmp_path / "o3", "--fail-on", "gravisima") == 2


def test_unexpected_exception_returns_exit_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    _create_safe_microservices_project(project)

    def _boom(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("fallo simulado del modelo")

    monkeypatch.setattr("vulnminer.cli.main.infer_findings", _boom)

    assert _scan(project, tmp_path / "out", "--fail-on", "Alta") == 2


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("Alta", Severity.ALTA), ("media", Severity.MEDIA), ("CRITICA", Severity.CRITICA), ("none", None)],
)
def test_parse_fail_on(raw: str, expected: Severity | None) -> None:
    assert parse_fail_on(raw) == expected
