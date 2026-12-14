"""Particionamiento trazable sin fuga de datos (deduplicación + familias de código Union-Find + split 70/15/15)."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

import numpy as np
import pandas as pd

_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[0-9]+|==|!=|<=|>=|->|[{}()\[\].,;:=+\-*/<>]")
_COMMENT_RE = re.compile(r"//[^\n]*|/\*[\s\S]*?\*/|#[^\n]*")


@dataclass(frozen=True)
class DeduplicationReport:
    """Resumen cuantitativo del proceso de deduplicación."""

    initial_rows: int
    after_exact_dedup: int
    after_near_dedup: int
    exact_duplicates_removed: int
    near_duplicates_removed: int


class _UnionFind:
    """Estructura de conjuntos disjuntos para agrupar variantes de la misma familia de código."""

    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if ra < rb:
                self.parent[rb] = ra
            else:
                self.parent[ra] = rb


def normalize_code_for_hash(code: str) -> str:
    """Normaliza código/configuración eliminando comentarios y espacios redundantes."""
    without_comments = _COMMENT_RE.sub(" ", code)
    collapsed = re.sub(r"\s+", " ", without_comments).strip().lower()
    return collapsed


def compute_code_hash(code: str) -> str:
    """Calcula hash SHA-256 del fragmento normalizado."""
    normalized = normalize_code_for_hash(code)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def extract_token_shingles(code: str, k: int = 4) -> set[tuple[str, ...]]:
    """Extrae k-gramas de tokens para medir similitud estructural Jaccard."""
    tokens = _TOKEN_RE.findall(normalize_code_for_hash(code))
    if len(tokens) < k:
        return {tuple(tokens)} if tokens else set()
    return {tuple(tokens[i : i + k]) for i in range(len(tokens) - k + 1)}


def jaccard_similarity(shingles_a: set[tuple[str, ...]], shingles_b: set[tuple[str, ...]]) -> float:
    """Calcula la similitud de Jaccard entre dos conjuntos de k-gramas."""
    len_a, len_b = len(shingles_a), len(shingles_b)
    if len_a == 0 or len_b == 0:
        return 0.0
    inter = len(shingles_a & shingles_b)
    union = len_a + len_b - inter
    return inter / union if union > 0 else 0.0


def deduplicate_records(
    df: pd.DataFrame,
    code_col: str = "code",
    near_dup_threshold: float = 0.80,
    shingle_size: int = 4,
) -> tuple[pd.DataFrame, DeduplicationReport]:
    """Elimina duplicados exactos (SHA-256) y variantes casi idénticas (Jaccard >= umbral)."""
    initial_rows = len(df)
    work = df.copy()
    work["code_hash"] = work[code_col].astype(str).map(compute_code_hash)
    work = work.drop_duplicates(subset=["code_hash"], keep="first").reset_index(drop=True)
    after_exact = len(work)

    kept_indices: list[int] = []
    seen_shingles_by_lang: dict[str, list[set[tuple[str, ...]]]] = {}
    for idx, row in work.iterrows():
        lang = str(row.get("language", "unknown"))
        shingles = extract_token_shingles(str(row[code_col]), k=shingle_size)
        len_s = len(shingles)
        existing_list = seen_shingles_by_lang.setdefault(lang, [])
        is_near_dup = False
        for prev in existing_list:
            len_p = len(prev)
            if len_s == 0 or len_p == 0:
                continue
            if min(len_s, len_p) / max(len_s, len_p) < near_dup_threshold:
                continue
            if jaccard_similarity(shingles, prev) >= near_dup_threshold:
                is_near_dup = True
                break
        if not is_near_dup:
            kept_indices.append(idx)
            existing_list.append(shingles)

    deduped = work.loc[kept_indices].reset_index(drop=True)
    report = DeduplicationReport(
        initial_rows=initial_rows,
        after_exact_dedup=after_exact,
        after_near_dedup=len(deduped),
        exact_duplicates_removed=initial_rows - after_exact,
        near_duplicates_removed=after_exact - len(deduped),
    )
    return deduped, report


def assign_code_families(
    df: pd.DataFrame,
    origin_col: str = "origin_unit",
    code_col: str = "code",
    family_jaccard_threshold: float = 0.55,
    shingle_size: int = 4,
) -> pd.DataFrame:
    """Agrupa registros en familias (`source_group`) combinando unidad de origen y similitud Jaccard.

    Dos registros quedan unidos en el mismo `source_group` si:
      1. Provienen de la misma unidad/repositorio/microservicio (`origin_unit`), O
      2. Comparten el mismo lenguaje y tienen similitud Jaccard de k-gramas >= `family_jaccard_threshold`.

    Esto garantiza matemáticamente que ninguna pareja entre particiones distintas supere dicho umbral.
    """
    work = df.copy().reset_index(drop=True)
    n = len(work)
    uf = _UnionFind(n)

    # 1. Unir por unidad de origen real (mismo repositorio o mismo microservicio par vulnerable/no-vulnerable)
    origin_first_idx: dict[str, int] = {}
    for idx, origin in enumerate(work[origin_col].astype(str)):
        if origin in origin_first_idx:
            uf.union(origin_first_idx[origin], idx)
        else:
            origin_first_idx[origin] = idx

    # 2. Unir por familia estructural de código (Jaccard >= family_jaccard_threshold) dentro del mismo lenguaje
    shingles = [extract_token_shingles(c, k=shingle_size) for c in work[code_col].astype(str)]
    langs = work["language"].astype(str).tolist()

    by_lang: dict[str, list[int]] = {}
    for idx, lang in enumerate(langs):
        by_lang.setdefault(lang, []).append(idx)

    for indices in by_lang.values():
        m = len(indices)
        for a_pos in range(m):
            i = indices[a_pos]
            si = shingles[i]
            len_i = len(si)
            if len_i == 0:
                continue
            for b_pos in range(a_pos + 1, m):
                j = indices[b_pos]
                if uf.find(i) == uf.find(j):
                    continue
                sj = shingles[j]
                len_j = len(sj)
                if len_j == 0 or min(len_i, len_j) / max(len_i, len_j) < family_jaccard_threshold:
                    continue
                if jaccard_similarity(si, sj) >= family_jaccard_threshold:
                    uf.union(i, j)

    roots = [uf.find(i) for i in range(n)]
    unique_roots = sorted(set(roots))
    root_to_label = {
        r: f"fam_{pos:03d}_{work.loc[r, origin_col]}" for pos, r in enumerate(unique_roots, start=1)
    }
    work["source_group"] = [root_to_label[r] for r in roots]
    return work


def _extract_strata_tags(row: pd.Series) -> list[str]:
    """Extrae todas las etiquetas relevantes de estratificación (multietiqueta OWASP + lenguaje/clase)."""
    tags = [f"lang_{row['language']}_v{row['is_vulnerable']}"]
    all_lbl = str(row.get("all_owasp_labels", "")).strip()
    if all_lbl:
        tags.extend(lbl.strip() for lbl in all_lbl.split(";") if lbl.strip())
    else:
        tags.append("NO_VULNERABLE")
    return tags


def grouped_stratified_split(
    df: pd.DataFrame,
    group_col: str = "source_group",
    train_ratio: float = 0.70,
    val_ratio: float = 0.15,
    test_ratio: float = 0.15,
    random_state: int = 42,
) -> pd.DataFrame:
    """Asigna familias íntegras (`source_group`) a train/val/test equilibrando todas las etiquetas OWASP."""
    if not np.isclose(train_ratio + val_ratio + test_ratio, 1.0):
        raise ValueError("Las proporciones train + val + test deben sumar 1.0")

    rng = np.random.default_rng(random_state)
    work = df.copy().reset_index(drop=True)
    row_tags = work.apply(_extract_strata_tags, axis=1)

    tag_totals: dict[str, int] = {}
    for tlist in row_tags:
        for t in tlist:
            tag_totals[t] = tag_totals.get(t, 0) + 1

    groups = []
    for grp_id, grp_df in work.groupby(group_col, sort=True):
        grp_tag_counts: dict[str, int] = {}
        for idx in grp_df.index:
            for t in row_tags.loc[idx]:
                grp_tag_counts[t] = grp_tag_counts.get(t, 0) + 1
        # Priorizar primero grupos con categorías minoritarias y mayor tamaño
        min_cat_total = min(tag_totals[t] for t in grp_tag_counts)
        groups.append((grp_id, len(grp_df), grp_tag_counts, min_cat_total))

    order = rng.permutation(len(groups))
    groups = [groups[i] for i in order]
    # Ordenar primero los grupos de categorías escasas y luego los grupos grandes
    groups.sort(key=lambda item: (item[3], -item[1]))

    total_rows = len(work)
    targets = {"train": train_ratio, "val": val_ratio, "test": test_ratio}
    split_sizes = {"train": 0, "val": 0, "test": 0}
    split_tag_counts = {
        "train": {t: 0 for t in tag_totals},
        "val": {t: 0 for t in tag_totals},
        "test": {t: 0 for t in tag_totals},
    }
    group_assignment: dict[str, str] = {}

    for grp_id, grp_size, grp_tags, _ in groups:
        best_split = None
        best_score = -float("inf")
        for split_name, ratio in targets.items():
            target_size = total_rows * ratio
            global_deficit = (target_size - split_sizes[split_name]) / max(target_size, 1.0)

            # Dar mayor peso a las etiquetas OWASP escasas para garantizar presencia en los 3 splits
            weighted_deficits = []
            weight_sum = 0.0
            for tag, cnt in grp_tags.items():
                expected_tag = tag_totals[tag] * ratio
                scarcity_weight = 3.0 if not tag.startswith("lang_") and tag != "NO_VULNERABLE" else 1.0
                if tag_totals[tag] <= 35:
                    scarcity_weight = 5.0
                tag_def = (expected_tag - split_tag_counts[split_name][tag]) / max(expected_tag, 0.5)
                weighted_deficits.append(tag_def * cnt * scarcity_weight)
                weight_sum += cnt * scarcity_weight
            avg_tag_deficit = sum(weighted_deficits) / max(weight_sum, 1.0)

            overflow_penalty = 0.0
            if split_sizes[split_name] + grp_size > target_size * 1.04:
                overflow_penalty = ((split_sizes[split_name] + grp_size) - target_size) / max(target_size, 1.0)

            score = 1.2 * global_deficit + 1.8 * avg_tag_deficit - 2.5 * overflow_penalty
            if score > best_score:
                best_score = score
                best_split = split_name

        assert best_split is not None
        group_assignment[str(grp_id)] = best_split
        split_sizes[best_split] += grp_size
        for tag, cnt in grp_tags.items():
            split_tag_counts[best_split][tag] += cnt

    work["split"] = work[group_col].astype(str).map(group_assignment)
    return work
