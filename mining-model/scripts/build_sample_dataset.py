"""Script reproducible y auditado de la Fase 1 (SEMMA — Sample).

Construye el dataset etiquetado de VulnMiner garantizando:
  1. Neutralización estricta de metadatos artificiales en OWASP Benchmark y VAmPI
     (cero nombres de categoría, cero `BenchmarkTestXXXXX`, cero comentarios que delaten la etiqueta).
  2. Deduplicación exacta (`SHA-256`) y casi idéntica (`Jaccard >= 0.80` sobre 4-gramas).
  3. Agrupación matemática por familias de código y unidad de origen (`Union-Find` con `Jaccard >= 0.55`),
     evitando que variantes de la misma familia crucen entre `train`, `val` y `test`.
  4. Particionamiento estratificado multietiqueta `70% / 15% / 15%` verificando soporte positivo y negativo.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from vulnminer.catalog.owasp_catalog import CWE_TO_OWASP_MAP, OWASP_CATALOG
from vulnminer.data.controlled_cases import get_controlled_records
from vulnminer.ml.splitting import (
    assign_code_families,
    deduplicate_records,
    grouped_stratified_split,
)

ROOT_DIR = Path(__file__).resolve().parents[1]
REPOS_DIR = ROOT_DIR / "data" / "raw" / "repos"
OUT_DIR = ROOT_DIR / "data" / "processed"

BENCHMARK_ALLOWED_CWES = {
    22: "CWE-22",
    78: "CWE-78",
    79: "CWE-79",
    89: "CWE-89",
    90: "CWE-90",
    94: "CWE-94",
    327: "CWE-327",
    328: "CWE-328",
    330: "CWE-330",
    502: "CWE-502",
    614: "CWE-614",
    643: "CWE-643",
}

# Expresiones para limpiar cualquier rastro léxico de etiquetas/categorías propias del arnés de OWASP Benchmark
_BENCH_CATEGORY_RE = re.compile(
    r"(?i)\b(?:sqli|cmdi|pathtraver|weakrand|xpathi|ldapi|securecookie|trustbound|codeinj|deserialization|crypto|hash|xss)(?:-\d+)?\b"
)
_BENCH_ID_RE = re.compile(r"(?i)BenchmarkTest\w*")
_BENCH_PKG_RE = re.compile(r"org\.owasp\.benchmark\.helpers\.")


def _git_commit_sha(repo_path: Path) -> str:
    return subprocess.check_output(
        ["git", "-C", str(repo_path), "rev-parse", "HEAD"], text=True
    ).strip()


def _parse_strict_bool(value: object) -> bool:
    s = str(value).strip().lower()
    if s == "true":
        return True
    if s == "false":
        return False
    raise ValueError(f"Valor booleano inesperado en verdad terreno: {value!r}")


def _sanitize_benchmark_tokens(code: str) -> str:
    """Elimina nombres artificiales del benchmark sin alterar la semántica del flujo de datos ni el sumidero."""
    cleaned = _BENCH_PKG_RE.sub("app.support.", code)
    cleaned = _BENCH_ID_RE.sub("RequestHandler", cleaned)
    cleaned = _BENCH_CATEGORY_RE.sub("module", cleaned)
    cleaned = re.sub(r"/benchmark/module/RequestHandler", "/api/process", cleaned)
    return cleaned.strip()


def _extract_java_dopost_body(java_text: str) -> str:
    """Extrae únicamente el método `doPost` neutralizando identificadores del benchmark."""
    match = re.search(r"public\s+void\s+doPost\s*\([^)]*\)[^{]*\{", java_text)
    if not match:
        return _sanitize_benchmark_tokens(java_text)
    body = java_text[match.start() :].strip()
    if body.endswith("}"):
        body = body[:-1].strip()
    # Eliminar comentarios internos de plantilla
    body = re.sub(r"//[^\n]*", "", body)
    return _sanitize_benchmark_tokens(body)


def _extract_python_post_handler(py_text: str) -> str:
    """Extrae únicamente el handler POST de BenchmarkPython usando AST (sin docstring GPL ni ruta GET)."""
    tree = ast.parse(py_text)
    lines = py_text.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name.endswith("_post"):
            start = (
                node.decorator_list[0].lineno - 1
                if node.decorator_list
                else node.lineno - 1
            )
            snippet = "\n".join(lines[start : node.end_lineno])
            snippet = re.sub(r"#[^\n]*", "", snippet)
            return _sanitize_benchmark_tokens(snippet)
    return _sanitize_benchmark_tokens(py_text)


def _load_benchmark_java(max_per_stratum: int = 16) -> list[dict[str, object]]:
    repo = REPOS_DIR / "BenchmarkJava"
    df = pd.read_csv(repo / "expectedresults-1.2.csv")
    df.columns = [c.strip().lstrip("# ").lower().replace(" ", "_") for c in df.columns]

    test_dir = repo / "src" / "main" / "java" / "org" / "owasp" / "benchmark" / "testcode"
    records: list[dict[str, object]] = []

    for (category, real_vuln, cwe_num), grp in df.groupby(
        ["category", "real_vulnerability", "cwe"], sort=True
    ):
        cwe_int = int(cwe_num)
        if cwe_int not in BENCHMARK_ALLOWED_CWES:
            continue
        cwe_id = BENCHMARK_ALLOWED_CWES[cwe_int]
        mapping = CWE_TO_OWASP_MAP[cwe_id]
        is_vuln = 1 if _parse_strict_bool(real_vuln) else 0
        sampled = grp.sample(n=min(len(grp), max_per_stratum), random_state=42)

        for _, row in sampled.iterrows():
            test_name = str(row["test_name"]).strip()
            java_file = test_dir / f"{test_name}.java"
            if not java_file.exists():
                continue
            code = _extract_java_dopost_body(java_file.read_text(encoding="utf-8", errors="replace"))
            records.append(
                {
                    "language": "java",
                    "file_type": "source_code",
                    "source_type": "public_benchmark",
                    "source_name": "OWASP BenchmarkJava v1.2",
                    "source_url": "https://github.com/OWASP-Benchmark/BenchmarkJava",
                    "origin_unit": f"bj_{test_name}",
                    "source_file": f"BenchmarkJava/{test_name}.java",
                    "is_vulnerable": is_vuln,
                    "cwe_id": cwe_id if is_vuln else "NONE",
                    "owasp_2025": ";".join(mapping["owasp2025"]) if is_vuln else "",
                    "owasp_api_2023": ";".join(mapping["api2023"]) if is_vuln else "",
                    "vulnerability_type": f"cwe_{cwe_int}_positive" if is_vuln else f"cwe_{cwe_int}_negative_trap",
                    "code": code,
                }
            )
    return records


def _load_benchmark_python(max_per_stratum: int = 16) -> list[dict[str, object]]:
    repo = REPOS_DIR / "BenchmarkPython"
    df = pd.read_csv(repo / "expectedresults-0.1.csv")
    df.columns = [c.strip().lstrip("# ").lower().replace(" ", "_") for c in df.columns]

    test_dir = repo / "testcode"
    records: list[dict[str, object]] = []

    for (category, real_vuln, cwe_num), grp in df.groupby(
        ["category", "real_vulnerability", "cwe"], sort=True
    ):
        cwe_int = int(cwe_num)
        if cwe_int not in BENCHMARK_ALLOWED_CWES:
            continue
        cwe_id = BENCHMARK_ALLOWED_CWES[cwe_int]
        mapping = CWE_TO_OWASP_MAP[cwe_id]
        is_vuln = 1 if _parse_strict_bool(real_vuln) else 0
        sampled = grp.sample(n=min(len(grp), max_per_stratum), random_state=42)

        for _, row in sampled.iterrows():
            test_name = str(row["test_name"]).strip()
            py_file = test_dir / f"{test_name}.py"
            if not py_file.exists():
                continue
            code = _extract_python_post_handler(py_file.read_text(encoding="utf-8", errors="replace"))
            records.append(
                {
                    "language": "python",
                    "file_type": "source_code",
                    "source_type": "public_benchmark",
                    "source_name": "OWASP BenchmarkPython v0.1",
                    "source_url": "https://github.com/OWASP-Benchmark/BenchmarkPython",
                    "origin_unit": f"bp_{test_name}",
                    "source_file": f"BenchmarkPython/{test_name}.py",
                    "is_vulnerable": is_vuln,
                    "cwe_id": cwe_id if is_vuln else "NONE",
                    "owasp_2025": ";".join(mapping["owasp2025"]) if is_vuln else "",
                    "owasp_api_2023": ";".join(mapping["api2023"]) if is_vuln else "",
                    "vulnerability_type": f"cwe_{cwe_int}_positive" if is_vuln else f"cwe_{cwe_int}_negative_trap",
                    "code": code,
                }
            )
    return records


def _extract_python_function_clean(file_path: Path, func_name: str) -> str | None:
    text = file_path.read_text(encoding="utf-8", errors="replace")
    tree = ast.parse(text)
    lines = text.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == func_name:
            snippet = "\n".join(lines[node.lineno - 1 : node.end_lineno])
            # Eliminar comentarios explícitos del autor que revelan la vulnerabilidad y bandera didáctica `vuln`
            snippet = re.sub(r"#[^\n]*", "", snippet)
            snippet = re.sub(r"\bvuln_app\b", "api_app", snippet)
            snippet = re.sub(r"\bvuln\b", "feature_flag", snippet)
            return snippet.strip()
    return None


def _load_vampi_records() -> list[dict[str, object]]:
    """Extrae unidades reales de VAmPI agrupadas en una única unidad de repositorio (`repo_vampi`)."""
    repo = REPOS_DIR / "VAmPI"
    specs = [
        ("api_views/users.py", "get_by_username", "python", "source_code", 1, "CWE-639", "A01:2025", "API1:2023", "vampi_user_lookup"),
        ("api_views/users.py", "debug", "python", "source_code", 1, "CWE-16", "A02:2025", "API8:2023", "vampi_debug_dump"),
        ("api_views/users.py", "get_all_users", "python", "source_code", 1, "CWE-770", "", "API4:2023", "vampi_user_list"),
        ("api_views/users.py", "login_user", "python", "source_code", 1, "CWE-287", "A07:2025", "API2:2023", "vampi_login_handler"),
        ("api_views/users.py", "me", "python", "source_code", 0, "NONE", "", "", "vampi_authenticated_profile"),
        ("api_views/books.py", "get_all_books", "python", "source_code", 1, "CWE-770", "", "API4:2023", "vampi_books_list"),
        ("api_views/books.py", "get_by_title", "python", "source_code", 1, "CWE-639", "A01:2025", "API1:2023", "vampi_book_by_title"),
        ("api_views/books.py", "add_new_book", "python", "source_code", 0, "NONE", "", "", "vampi_authenticated_book_create"),
        ("models/user_model.py", "get_user", "python", "source_code", 1, "CWE-89", "A05:2025", "", "vampi_raw_sql_user"),
        ("Dockerfile", None, "config", "configuration", 1, "CWE-250", "A02:2025", "", "vampi_dockerfile_root"),
        ("requirements.txt", None, "config", "configuration", 1, "CWE-1104", "A03:2025", "", "vampi_requirements"),
    ]
    records: list[dict[str, object]] = []
    for rel_path, func_name, lang, ftype, is_vuln, cwe, o25, a23, vtype in specs:
        fpath = repo / rel_path
        if not fpath.exists():
            continue
        if func_name is not None:
            code = _extract_python_function_clean(fpath, func_name)
        else:
            raw_cfg = fpath.read_text(encoding="utf-8", errors="replace")
            raw_cfg = re.sub(r"#[^\n]*", "", raw_cfg)
            raw_cfg = re.sub(r"\bvulnerable\b", "runtime_mode", raw_cfg)
            code = raw_cfg.strip()
        if not code:
            continue
        records.append(
            {
                "language": lang,
                "file_type": ftype,
                "source_type": "public_api_repo",
                "source_name": "erev0s/VAmPI",
                "source_url": "https://github.com/erev0s/VAmPI",
                # Todo el repositorio VAmPI viaja junto a una sola partición
                "origin_unit": "repo_vampi",
                "source_file": rel_path if func_name is None else f"{rel_path}::{func_name}",
                "is_vulnerable": is_vuln,
                "cwe_id": cwe,
                "owasp_2025": o25,
                "owasp_api_2023": a23,
                "vulnerability_type": vtype,
                "code": code,
            }
        )
    return records


def _load_controlled_cases() -> list[dict[str, object]]:
    return [
        {
            "language": item.language,
            "file_type": item.file_type,
            "source_type": "controlled_case",
            "source_name": "VulnMiner Controlled Microservice Cases",
            "source_url": "local://src/vulnminer/data/controlled_cases.py",
            "origin_unit": item.origin_unit,
            "source_file": item.source_file,
            "is_vulnerable": item.is_vulnerable,
            "cwe_id": item.cwe_id,
            "owasp_2025": item.owasp_2025,
            "owasp_api_2023": item.owasp_api_2023,
            "vulnerability_type": item.vulnerability_type,
            "code": item.code.strip(),
        }
        for item in get_controlled_records()
    ]


def _combine_labels(row: pd.Series) -> str:
    labels: list[str] = []
    for col in ("owasp_2025", "owasp_api_2023"):
        val = str(row[col]).strip()
        if val:
            labels.extend(x.strip() for x in val.split(";") if x.strip())
    return ";".join(dict.fromkeys(labels))


def _compute_primary_category(row: pd.Series) -> str:
    if int(row["is_vulnerable"]) == 0:
        return "NO_VULNERABLE"
    if str(row["owasp_api_2023"]).strip():
        return str(row["owasp_api_2023"]).split(";")[0]
    if str(row["owasp_2025"]).strip():
        return str(row["owasp_2025"]).split(";")[0]
    return "OTHER"


def build_sample_dataset() -> dict[str, object]:
    """Construye y audita el dataset completo de la Fase 1 (Sample)."""
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    bj_records = _load_benchmark_java(max_per_stratum=16)
    bp_records = _load_benchmark_python(max_per_stratum=16)
    vampi_records = _load_vampi_records()
    ctrl_records = _load_controlled_cases()

    raw_df = pd.DataFrame(bj_records + bp_records + vampi_records + ctrl_records)
    raw_counts_by_source = raw_df["source_name"].value_counts().to_dict()

    # 1. Deduplicación estricta (SHA-256 exacto + variantes casi idénticas Jaccard >= 0.80)
    clean_df, dedup_report = deduplicate_records(
        raw_df,
        code_col="code",
        near_dup_threshold=0.80,
        shingle_size=4,
    )

    clean_df["all_owasp_labels"] = clean_df.apply(_combine_labels, axis=1)
    clean_df["primary_category"] = clean_df.apply(_compute_primary_category, axis=1)
    clean_df["line_count"] = clean_df["code"].map(lambda s: len(str(s).splitlines()))
    clean_df["char_count"] = clean_df["code"].map(lambda s: len(str(s)))

    # 2. Agrupación matemática por familias de código + unidad de origen (Jaccard >= 0.55)
    family_df = assign_code_families(
        clean_df,
        origin_col="origin_unit",
        code_col="code",
        family_jaccard_threshold=0.55,
        shingle_size=4,
    )

    # 3. Particionamiento estratificado multietiqueta 70% / 15% / 15% respetando familias íntegras
    final_df = grouped_stratified_split(
        family_df,
        group_col="source_group",
        train_ratio=0.70,
        val_ratio=0.15,
        test_ratio=0.15,
        random_state=42,
    )

    final_df.insert(0, "record_id", [f"VM-{i:04d}" for i in range(1, len(final_df) + 1)])

    column_order = [
        "record_id",
        "split",
        "language",
        "file_type",
        "source_type",
        "source_name",
        "source_url",
        "origin_unit",
        "source_group",
        "source_file",
        "is_vulnerable",
        "cwe_id",
        "owasp_2025",
        "owasp_api_2023",
        "all_owasp_labels",
        "primary_category",
        "vulnerability_type",
        "line_count",
        "char_count",
        "code_hash",
        "code",
    ]
    final_df = final_df[column_order]

    final_df.to_csv(OUT_DIR / "dataset_v1.csv", index=False, encoding="utf-8")
    for split_name in ("train", "val", "test"):
        split_df = final_df[final_df["split"] == split_name].reset_index(drop=True)
        split_df.to_csv(OUT_DIR / f"{split_name}.csv", index=False, encoding="utf-8")

    # Exportar tabla oficial CWE <-> OWASP con referencias
    cwe_rows = [
        {
            "cwe_id": cwe,
            "cwe_name": info["name"],
            "owasp_top_10_2025": ";".join(info["owasp2025"]),
            "owasp_api_2023": ";".join(info["api2023"]),
            "cwe_reference_url": info["cwe_url"],
            "owasp_reference_url": (
                OWASP_CATALOG[info["owasp2025"][0]].official_reference
                if info["owasp2025"]
                else OWASP_CATALOG[info["api2023"][0]].official_reference
            ),
        }
        for cwe, info in CWE_TO_OWASP_MAP.items()
    ]
    pd.DataFrame(cwe_rows).to_csv(OUT_DIR / "cwe_owasp_mapping.csv", index=False, encoding="utf-8")

    manifest = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_records": int(len(final_df)),
        "vulnerable_records": int((final_df["is_vulnerable"] == 1).sum()),
        "non_vulnerable_records": int((final_df["is_vulnerable"] == 0).sum()),
        "unique_origin_units": int(final_df["origin_unit"].nunique()),
        "unique_code_families": int(final_df["source_group"].nunique()),
        "deduplication": {
            "initial_rows": dedup_report.initial_rows,
            "after_exact_dedup": dedup_report.after_exact_dedup,
            "after_near_dedup": dedup_report.after_near_dedup,
            "exact_duplicates_removed": dedup_report.exact_duplicates_removed,
            "near_duplicates_removed": dedup_report.near_duplicates_removed,
            "near_dup_jaccard_threshold": 0.80,
            "family_clustering_jaccard_threshold": 0.55,
        },
        "splits": {k: int(v) for k, v in final_df["split"].value_counts().to_dict().items()},
        "sources": [
            {
                "name": "OWASP BenchmarkJava v1.2",
                "source_type": "public_benchmark",
                "url": "https://github.com/OWASP-Benchmark/BenchmarkJava",
                "commit_sha": _git_commit_sha(REPOS_DIR / "BenchmarkJava"),
                "license": "GPL-2.0",
                "raw_extracted": int(raw_counts_by_source.get("OWASP BenchmarkJava v1.2", 0)),
                "final_kept": int((final_df["source_name"] == "OWASP BenchmarkJava v1.2").sum()),
            },
            {
                "name": "OWASP BenchmarkPython v0.1",
                "source_type": "public_benchmark",
                "url": "https://github.com/OWASP-Benchmark/BenchmarkPython",
                "commit_sha": _git_commit_sha(REPOS_DIR / "BenchmarkPython"),
                "license": "GPL-3.0",
                "raw_extracted": int(raw_counts_by_source.get("OWASP BenchmarkPython v0.1", 0)),
                "final_kept": int((final_df["source_name"] == "OWASP BenchmarkPython v0.1").sum()),
            },
            {
                "name": "erev0s/VAmPI",
                "source_type": "public_api_repo",
                "url": "https://github.com/erev0s/VAmPI",
                "commit_sha": _git_commit_sha(REPOS_DIR / "VAmPI"),
                "license": "MIT",
                "raw_extracted": int(raw_counts_by_source.get("erev0s/VAmPI", 0)),
                "final_kept": int((final_df["source_name"] == "erev0s/VAmPI").sum()),
            },
            {
                "name": "VulnMiner Controlled Microservice Cases",
                "source_type": "controlled_case",
                "url": "local://src/vulnminer/data/controlled_cases.py",
                "commit_sha": "local-curated",
                "license": "Academic-ESPE",
                "raw_extracted": int(
                    raw_counts_by_source.get("VulnMiner Controlled Microservice Cases", 0)
                ),
                "final_kept": int(
                    (final_df["source_name"] == "VulnMiner Controlled Microservice Cases").sum()
                ),
            },
        ],
    }
    (OUT_DIR / "sources_manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return manifest


if __name__ == "__main__":
    summary = build_sample_dataset()
    print(json.dumps(summary, indent=2, ensure_ascii=False))
