"""Pure deterministic Angolan alias normalization, fuzzy matching, and reversible merge ledger.

Strictly zero infrastructure imports and zero ML/probabilistic black boxes.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable

_NON_ALNUM_RE = re.compile(r"[^a-z0-9\s]+")
_DIGIT_TOKEN_RE = re.compile(r"\d+")

# Strictly orthographic Lusophone/Angolan spelling variants (no geographic renaming).
_ANGOLAN_ORTHO_RULES: tuple[tuple[str, str, str], ...] = (
    ("kwanza", "cuanza", "AO_ORTHO:kwanza->cuanza"),
    ("kwando", "cuando", "AO_ORTHO:kwando->cuando"),
    ("kuando", "cuando", "AO_ORTHO:kuando->cuando"),
    ("kubango", "cubango", "AO_ORTHO:kubango->cubango"),
    ("malange", "malanje", "AO_ORTHO:malange->malanje"),
    ("caxito", "caxito", "NOOP"),
)
_ACTIVE_ORTHO_MAP: dict[str, tuple[str, str]] = {
    src: (dst, rule_id) for src, dst, rule_id in _ANGOLAN_ORTHO_RULES if src != dst
}

# Trailing legal suffixes stripped only from canonical_key (always preserved in original).
_LEGAL_SUFFIXES: tuple[tuple[str, ...], ...] = (
    ("sociedade", "unipessoal"),
    ("s", "a", "r", "l"),
    ("s", "a"),
    ("e", "p"),
    ("e", "i"),
    ("s", "u"),
    ("limitada",),
    ("lda",),
    ("sa",),
    ("ep",),
    ("sarl",),
    ("ei",),
    ("su",),
)

_CONNECTORS = frozenset({"de", "da", "do", "dos", "das", "e"})


class EntityResolutionError(ValueError):
    """Raised on invalid alias input, forbidden synthetic/real merge, or invalid revert."""


@dataclass(frozen=True)
class NormalizedAlias:
    """Reversible canonical representation of an entity alias."""

    original: str
    normalized_full: str
    canonical_key: str
    removed_tokens: tuple[str, ...]
    applied_rules: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "original": self.original,
            "normalizedFull": self.normalized_full,
            "canonicalKey": self.canonical_key,
            "removedTokens": list(self.removed_tokens),
            "appliedRules": list(self.applied_rules),
        }


@dataclass(frozen=True)
class AliasMatchResult:
    """Explainable deterministic comparison between two entity aliases."""

    alias_a: NormalizedAlias
    alias_b: NormalizedAlias
    status: str  # MATCH_EXACT_CANONICAL | MATCH_CANDIDATE_FUZZY | NO_MATCH
    similarity_score: float
    jaro_winkler_score: float
    token_jaccard_score: float
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "aliasA": self.alias_a.to_dict(),
            "aliasB": self.alias_b.to_dict(),
            "status": self.status,
            "similarityScore": self.similarity_score,
            "jaroWinklerScore": self.jaro_winkler_score,
            "tokenJaccardScore": self.token_jaccard_score,
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class MergeRecord:
    """Immutable, reversible merge proposal or audit record."""

    merge_id: str
    canonical_entity_id: str
    merged_entity_id: str
    source_refs: tuple[str, ...]
    score: float
    status: str  # PROPOSED | APPROVED | REVERTED
    reasons: tuple[str, ...]
    before_snapshot: dict[str, Any]
    is_synthetic: bool
    digest_sha256: str
    reverted_by: str | None = None
    revert_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "mergeId": self.merge_id,
            "canonicalEntityId": self.canonical_entity_id,
            "mergedEntityId": self.merged_entity_id,
            "sourceRefs": list(self.source_refs),
            "score": self.score,
            "status": self.status,
            "reasons": list(self.reasons),
            "beforeSnapshot": dict(self.before_snapshot),
            "isSynthetic": self.is_synthetic,
            "digestSha256": self.digest_sha256,
            "revertedBy": self.reverted_by,
            "revertReason": self.revert_reason,
        }


def normalize_angolan_alias(raw: str) -> NormalizedAlias:
    """Normalize an entity name deterministically while preserving original text and rules."""
    if not isinstance(raw, str):
        raise EntityResolutionError("Alias deve ser texto.")
    rules: list[str] = []
    removed: list[str] = []

    stripped = " ".join(raw.strip().split())
    lowered = stripped.lower()
    decomposed = unicodedata.normalize("NFD", lowered)
    folded = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    if folded != lowered:
        rules.append("DIACRITIC_FOLD")

    cleaned = _NON_ALNUM_RE.sub(" ", folded)
    tokens = [tok for tok in cleaned.split() if tok]
    if cleaned.strip() != folded:
        rules.append("PUNCT_COLLAPSE")
    normalized_full = " ".join(tokens)

    working = list(tokens)
    # Strip trailing legal suffixes repeatedly (e.g. "Empresa X Lda." -> "Empresa X").
    while working:
        matched_suffix: tuple[str, ...] | None = None
        for suffix in _LEGAL_SUFFIXES:
            if len(working) > len(suffix) and tuple(working[-len(suffix) :]) == suffix:
                matched_suffix = suffix
                break
        if matched_suffix is None:
            break
        removed.extend(working[-len(matched_suffix) :])
        working = working[: -len(matched_suffix)]
        rules.append(f"LEGAL_SUFFIX_STRIP:{''.join(matched_suffix)}")

    # Strip Portuguese connector prepositions only when non-empty remainder persists.
    filtered: list[str] = []
    for tok in working:
        if tok in _CONNECTORS:
            removed.append(tok)
            rules.append(f"CONNECTOR_STRIP:{tok}")
        else:
            filtered.append(tok)
    if filtered:
        working = filtered
    else:
        # Fail-safe: never erase the entire alias into empty string.
        working = list(tokens)
        removed.clear()

    canonical_tokens: list[str] = []
    for tok in working:
        replacement = _ACTIVE_ORTHO_MAP.get(tok)
        if replacement is not None:
            dst, rule_id = replacement
            canonical_tokens.append(dst)
            if rule_id not in rules:
                rules.append(rule_id)
        else:
            canonical_tokens.append(tok)

    return NormalizedAlias(
        original=raw,
        normalized_full=normalized_full,
        canonical_key=" ".join(canonical_tokens),
        removed_tokens=tuple(removed),
        applied_rules=tuple(rules),
    )


def _jaro_winkler(s1: str, s2: str) -> float:
    if s1 == s2:
        return 1.0
    len1, len2 = len(s1), len(s2)
    if len1 == 0 or len2 == 0:
        return 0.0
    match_distance = max(0, (max(len1, len2) // 2) - 1)
    s1_matches = [False] * len1
    s2_matches = [False] * len2
    matches = 0
    for i in range(len1):
        start = max(0, i - match_distance)
        end = min(i + match_distance + 1, len2)
        for j in range(start, end):
            if s2_matches[j]:
                continue
            if s1[i] != s2[j]:
                continue
            s1_matches[i] = True
            s2_matches[j] = True
            matches += 1
            break
    if matches == 0:
        return 0.0
    t = 0
    k = 0
    for i in range(len1):
        if not s1_matches[i]:
            continue
        while not s2_matches[k]:
            k += 1
        if s1[i] != s2[k]:
            t += 1
        k += 1
    transpositions = t / 2.0
    jaro = (matches / len1 + matches / len2 + (matches - transpositions) / matches) / 3.0
    prefix = 0
    for c1, c2 in zip(s1, s2):
        if c1 == c2:
            prefix += 1
        else:
            break
        if prefix == 4:
            break
    return round(min(1.0, jaro + prefix * 0.1 * (1.0 - jaro)), 6)


def _token_jaccard(s1: str, s2: str) -> float:
    t1 = set(s1.split())
    t2 = set(s2.split())
    if not t1 and not t2:
        return 1.0
    if not t1 or not t2:
        return 0.0
    return round(len(t1 & t2) / len(t1 | t2), 6)


def _trigram_jaccard(s1: str, s2: str) -> float:
    def _grams(value: str) -> set[str]:
        padded = f" {value} "
        if len(padded) < 3:
            return {padded}
        return {padded[i : i + 3] for i in range(len(padded) - 2)}

    g1 = _grams(s1)
    g2 = _grams(s2)
    return round(len(g1 & g2) / len(g1 | g2), 6)


def compare_angolan_aliases(
    raw_a: str,
    raw_b: str,
    *,
    min_fuzzy_similarity: float = 0.85,
) -> AliasMatchResult:
    """Compare two entity aliases fail-closed without inventing matches."""
    if not (0.5 <= min_fuzzy_similarity <= 1.0):
        raise EntityResolutionError("min_fuzzy_similarity deve estar entre 0.5 e 1.0.")
    alias_a = normalize_angolan_alias(raw_a)
    alias_b = normalize_angolan_alias(raw_b)
    key_a = alias_a.canonical_key
    key_b = alias_b.canonical_key

    if not key_a or not key_b:
        return AliasMatchResult(
            alias_a=alias_a,
            alias_b=alias_b,
            status="NO_MATCH",
            similarity_score=0.0,
            jaro_winkler_score=0.0,
            token_jaccard_score=0.0,
            reasons=("EMPTY_CANONICAL_KEY",),
        )

    if key_a == key_b:
        return AliasMatchResult(
            alias_a=alias_a,
            alias_b=alias_b,
            status="MATCH_EXACT_CANONICAL",
            similarity_score=1.0,
            jaro_winkler_score=1.0,
            token_jaccard_score=1.0,
            reasons=("CANONICAL_KEY_EXACT",),
        )

    # Guard 1: numeric conflicts (e.g., Lote 1 vs Lote 2) never fuzzy-match.
    digits_a = tuple(_DIGIT_TOKEN_RE.findall(key_a))
    digits_b = tuple(_DIGIT_TOKEN_RE.findall(key_b))
    if digits_a != digits_b:
        return AliasMatchResult(
            alias_a=alias_a,
            alias_b=alias_b,
            status="NO_MATCH",
            similarity_score=0.0,
            jaro_winkler_score=0.0,
            token_jaccard_score=0.0,
            reasons=("NUMERIC_TOKEN_CONFLICT",),
        )

    # Guard 2: short tokens/acronyms (<4 chars) require exact canonical match.
    if len(key_a) < 4 or len(key_b) < 4:
        return AliasMatchResult(
            alias_a=alias_a,
            alias_b=alias_b,
            status="NO_MATCH",
            similarity_score=0.0,
            jaro_winkler_score=0.0,
            token_jaccard_score=0.0,
            reasons=("SHORT_TOKEN_EXACT_ONLY",),
        )

    jw = _jaro_winkler(key_a, key_b)
    jaccard = _token_jaccard(key_a, key_b)
    trigram = _trigram_jaccard(key_a, key_b)
    combined = round(0.60 * jw + 0.40 * trigram, 6)
    if combined >= min_fuzzy_similarity:
        return AliasMatchResult(
            alias_a=alias_a,
            alias_b=alias_b,
            status="MATCH_CANDIDATE_FUZZY",
            similarity_score=combined,
            jaro_winkler_score=jw,
            token_jaccard_score=jaccard,
            reasons=("FUZZY_THRESHOLD_MET", "REQUIRES_HUMAN_REVIEW"),
        )

    return AliasMatchResult(
        alias_a=alias_a,
        alias_b=alias_b,
        status="NO_MATCH",
        similarity_score=combined,
        jaro_winkler_score=jw,
        token_jaccard_score=jaccard,
        reasons=("BELOW_SIMILARITY_THRESHOLD",),
    )


def _merge_digest(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def create_merge_record(
    *,
    merge_id: str,
    canonical_entity_id: str,
    merged_entity_id: str,
    match_result: AliasMatchResult,
    source_refs: Iterable[str],
    before_snapshot: dict[str, Any],
    canonical_is_synthetic: bool,
    merged_is_synthetic: bool,
) -> MergeRecord:
    """Create a reversible merge proposal preserving original snapshots and provenance."""
    if not merge_id.strip() or not canonical_entity_id.strip() or not merged_entity_id.strip():
        raise EntityResolutionError("Identificadores de fusão obrigatórios.")
    if canonical_entity_id.strip() == merged_entity_id.strip():
        raise EntityResolutionError("Não é possível fundir uma entidade consigo própria.")
    if canonical_is_synthetic != merged_is_synthetic:
        raise EntityResolutionError("Fusão proibida entre registo sintético e registo operacional.")
    if match_result.status == "NO_MATCH":
        raise EntityResolutionError("Fusão recusada: correspondência classificada como NO_MATCH.")

    refs = tuple(sorted({r.strip() for r in source_refs if isinstance(r, str) and r.strip()}))
    if not refs:
        raise EntityResolutionError("Pelo menos um source_ref é obrigatório para fusão auditável.")

    snapshot_copy = json.loads(json.dumps(before_snapshot, sort_keys=True, ensure_ascii=False))
    payload = {
        "mergeId": merge_id.strip(),
        "canonicalEntityId": canonical_entity_id.strip(),
        "mergedEntityId": merged_entity_id.strip(),
        "sourceRefs": list(refs),
        "score": match_result.similarity_score,
        "reasons": list(match_result.reasons),
        "beforeSnapshot": snapshot_copy,
        "isSynthetic": bool(canonical_is_synthetic),
    }
    return MergeRecord(
        merge_id=merge_id.strip(),
        canonical_entity_id=canonical_entity_id.strip(),
        merged_entity_id=merged_entity_id.strip(),
        source_refs=refs,
        score=match_result.similarity_score,
        status="PROPOSED",
        reasons=match_result.reasons,
        before_snapshot=snapshot_copy,
        is_synthetic=bool(canonical_is_synthetic),
        digest_sha256=_merge_digest(payload),
    )


def revert_merge_record(record: MergeRecord, *, actor: str, reason: str) -> MergeRecord:
    """Produce an immutable REVERTED record restoring reference to before_snapshot."""
    clean_actor = actor.strip()
    clean_reason = reason.strip()
    if not clean_actor or not clean_reason:
        raise EntityResolutionError("actor e reason obrigatórios para reversão de fusão.")
    if record.status == "REVERTED":
        raise EntityResolutionError(f"Fusão '{record.merge_id}' já está revertida.")
    return MergeRecord(
        merge_id=record.merge_id,
        canonical_entity_id=record.canonical_entity_id,
        merged_entity_id=record.merged_entity_id,
        source_refs=record.source_refs,
        score=record.score,
        status="REVERTED",
        reasons=record.reasons,
        before_snapshot=json.loads(json.dumps(record.before_snapshot, sort_keys=True, ensure_ascii=False)),
        is_synthetic=record.is_synthetic,
        digest_sha256=record.digest_sha256,
        reverted_by=clean_actor,
        revert_reason=clean_reason,
    )
