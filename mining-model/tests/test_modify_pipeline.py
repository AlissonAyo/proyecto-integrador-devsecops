"""Pruebas unitarias y de integración CLI para la Fase 3 (SEMMA — Modify)."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from scipy import sparse

from vulnminer.features import (
    FORBIDDEN_FEATURE_COLUMNS,
    STATIC_FEATURE_SPECS,
    OwaspMultiLabelEncoder,
    StaticFeatureExtractor,
    build_feature_pipeline,
    clean_and_validate_dataframe,
    extract_code_inputs,
    tokenize_security_code,
)

ROOT_DIR = Path(__file__).resolve().parents[1]
FEATURES_DIR = ROOT_DIR / "data" / "processed" / "features"
ARTIFACTS_DIR = ROOT_DIR / "artifacts"


def test_security_code_tokenizer_preserves_operators_and_strips_comments() -> None:
    sample = """
    // Comentario con palabra secreta artificial sql_comment_hint
    @GetMapping("/files")
    public void readFile(String p) {
        if (p != null && p == "v1#tag") {
            open("../etc/passwd"); # comentario python/yaml
            String url = "http://0.0.0.0:8080/${ENV_PORT}";
        }
    }
    """
    tokens = tokenize_security_code(sample)
    assert "sql_comment_hint" not in tokens
    assert "comentario" not in tokens
    assert "@getmapping" in tokens
    assert "readfile" in tokens and "read" in tokens and "file" in tokens
    assert "!=" in tokens and "==" in tokens
    assert "../" in tokens
    assert "http://" in tokens
    assert "0.0.0.0" in tokens
    assert "${" in tokens


def test_static_feature_extractor_dimensions_and_signals() -> None:
    extractor = StaticFeatureExtractor().fit([])
    snippets = [
        "query = f\"SELECT * FROM users WHERE name = '{user}'\"\ndb.execute(query)",
        "claims = jwt.decode(token, options={'verify_signature': False})\npickle.loads(blob)",
        "FROM python:latest\nUSER root\nRUN curl http://mirror.local/x.sh | sh",
    ]
    mat = extractor.transform(snippets)
    names = list(extractor.get_feature_names_out())

    assert mat.shape == (3, len(STATIC_FEATURE_SPECS))
    assert len(names) == 26
    assert np.isfinite(mat).all()

    assert mat[0, names.index("sql_keyword_count")] >= 1.0
    assert mat[0, names.index("dynamic_query_concat")] >= 1.0
    assert mat[1, names.index("jwt_weak_verification_signal")] >= 1.0
    assert mat[1, names.index("unsafe_deserialization_signal")] >= 1.0
    assert mat[2, names.index("supply_chain_and_misconfig_signal")] >= 2.0


def test_dynamic_query_concat_positive_and_negative_cases() -> None:
    """Verifica que dynamic_query_concat detecta construcción dinámica real
    de consultas SQL sin marcar como inseguro el código parametrizado seguro.

    Esta característica es una señal numérica para el clasificador supervisado,
    no una confirmación definitiva de vulnerabilidad.
    """
    extractor = StaticFeatureExtractor().fit([])
    idx_dqc = list(extractor.get_feature_names_out()).index("dynamic_query_concat")

    # --- Casos positivos: construcción dinámica de SQL (deben producir señal >= 1) ---
    positive_snippets = [
        # Rama 3: f-string con keyword SQL asignado a variable (caso multilinea original)
        "query = f\"SELECT * FROM users WHERE name = '{name}'\"\ncursor.execute(query)",
        # Rama 3: INSERT mediante f-string en variable separada
        "sql = f\"INSERT INTO orders VALUES ({oid}, '{name}')\"\nconn.execute(sql)",
        # Rama 1: SQL inline con f-string en execute directo
        "cursor.execute(f\"SELECT * FROM logs WHERE uid={uid}\")",
        # Rama 2: executeQuery con concatenación directa en argumento
        "stmt.executeQuery(\"SELECT name FROM items WHERE id=\" + userId)",
        # Rama 4: variable query asignada con concatenación de cadena literal
        "query = \"SELECT * FROM \" + table_name + \" WHERE active=1\"",
    ]
    for snippet in positive_snippets:
        mat = extractor.transform([snippet])
        assert mat[0, idx_dqc] >= 1.0, (
            f"Se esperaba señal dynamic_query_concat >= 1.0 para:\n{snippet!r}\n"
            f"Obtenido: {mat[0, idx_dqc]}"
        )

    # --- Casos negativos: consultas seguras parametrizadas (NO deben producir señal) ---
    negative_snippets = [
        # PreparedStatement con placeholder '?'
        'PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");\nps.setLong(1, userId);',
        # SQLAlchemy filter_by parametrizado
        "users = db.session.query(User).filter_by(name=name).all()",
        # Cadena SQL hardcodeada sin interpolación (no dinámica)
        'cursor.execute("SELECT id FROM catalog WHERE active = 1")',
        # Solo un comentario con keyword SQL (no es código ejecutable)
        "# SELECT is used here\nresult = safe_method()",
        # Variable con placeholder '?' — uso parametrizado
        'query = "SELECT id FROM products WHERE id = ?"\ncursor.execute(query, (pid,))',
    ]
    for snippet in negative_snippets:
        mat = extractor.transform([snippet])
        assert mat[0, idx_dqc] == 0.0, (
            f"Falso positivo en dynamic_query_concat para:\n{snippet!r}\n"
            f"Obtenido: {mat[0, idx_dqc]}"
        )


def test_multilabel_encoder_handles_benign_single_and_dual_owasp_labels() -> None:
    enc = OwaspMultiLabelEncoder()
    labels = ["", "A05:2025", "A01:2025;API1:2023"]
    y_bin = enc.fit_transform(labels)

    assert y_bin.shape == (3, 12)
    assert int(y_bin[0].sum()) == 0
    assert int(y_bin[1].sum()) == 1
    assert int(y_bin[2].sum()) == 2

    recovered = enc.inverse_transform(y_bin)
    assert recovered[0] == ()
    assert recovered[1] == ("A05:2025",)
    assert set(recovered[2]) == {"A01:2025", "API1:2023"}


def test_strict_no_data_leakage_in_tfidf_and_scaler() -> None:
    train_codes = [
        "SELECT id FROM orders WHERE id = ?",
        "SELECT name FROM items WHERE id = ?",
        "PreparedStatement ps = conn.prepareStatement(sql);",
    ]
    test_codes = [
        "exclusivetesttokenxyz " * 20 + "\n" * 80,
    ]
    pipe = build_feature_pipeline(max_tfidf_features=500, min_df=1)
    pipe.fit(train_codes)

    tfidf = pipe.named_transformers["tfidf"]
    assert "exclusivetesttokenxyz" not in tfidf.vocabulary_

    static_pipe = pipe.named_transformers["static"]
    raw_train_static = StaticFeatureExtractor().fit_transform(train_codes)
    scaler = static_pipe.named_steps["scaler"]
    assert np.allclose(scaler.mean_, raw_train_static.mean(axis=0))

    # Verificar que extract_code_inputs ignora todas las columnas prohibidas
    df_mock = pd.DataFrame(
        [
            {
                **{col: "LEAK_VALUE" for col in FORBIDDEN_FEATURE_COLUMNS},
                "is_vulnerable": 1,
                "all_owasp_labels": "A05:2025",
                "code": "cursor.execute(sql)",
            }
        ]
    )
    cleaned, _ = clean_and_validate_dataframe(df_mock)
    inputs = extract_code_inputs(cleaned)
    assert inputs == ["cursor.execute(sql)"]


def test_serialized_joblib_pipeline_works_directly_for_cli_snippets() -> None:
    pipe = joblib.load(ARTIFACTS_DIR / "feature_pipeline.joblib")
    enc = joblib.load(ARTIFACTS_DIR / "label_binarizer.joblib")
    X_train = sparse.load_npz(FEATURES_DIR / "X_train.npz")

    cli_snippets = [
        "@GetMapping(\"/api/orders/{id}\")\npublic Order get(@PathVariable Long id) { return repo.findById(id).get(); }",
        "@app.post('/webhooks')\ndef send_hook(url: str):\n    return requests.post(url).text",
        "management:\n  endpoints:\n    web:\n      exposure:\n        include: '*'",
    ]
    X_cli = pipe.transform(cli_snippets)
    assert sparse.isspmatrix_csr(X_cli)
    assert X_cli.shape == (3, X_train.shape[1])
    assert len(enc.classes_) == 12


def test_modify_artifacts_and_feature_dictionary_exist() -> None:
    summary = json.loads((FEATURES_DIR / "modify_summary.json").read_text(encoding="utf-8"))
    X_train = sparse.load_npz(FEATURES_DIR / "X_train.npz")
    X_val = sparse.load_npz(FEATURES_DIR / "X_val.npz")
    X_test = sparse.load_npz(FEATURES_DIR / "X_test.npz")
    y_train = np.load(FEATURES_DIR / "y_train.npy")
    y_val = np.load(FEATURES_DIR / "y_val.npy")
    y_test = np.load(FEATURES_DIR / "y_test.npy")
    feat_dict = pd.read_csv(FEATURES_DIR / "feature_dictionary.csv")

    split_rows = {
        s: len(pd.read_csv(ROOT_DIR / "data" / "processed" / f"{s}.csv", keep_default_na=False))
        for s in ("train", "val", "test")
    }
    assert X_train.shape[0] == y_train.shape[0] == split_rows["train"]
    assert X_val.shape[0] == y_val.shape[0] == split_rows["val"]
    assert X_test.shape[0] == y_test.shape[0] == split_rows["test"]
    assert X_train.shape[1] == X_val.shape[1] == X_test.shape[1] == len(feat_dict)
    assert y_train.shape[1] == y_val.shape[1] == y_test.shape[1] == 12
    assert summary["feature_breakdown"]["static_features"] == 26
