"""Pure deterministic PT-AO Named Entity Recognition (SINSE-NER-001).

Architecture rules:
- Zero database, SQLAlchemy, FastAPI, Pydantic, HTTP, LLM, or network imports.
- Zero runtime `assert` statements; all invariants raise `NerDomainError`.
- Preserves exact character offsets and SHA-256 provenance for reversible auditing.
- Enforces high-water-mark classification propagation across multi-document batches.
- Masks sensitive personal identifiers (BI, IBAN, phone) by default (fail-closed).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable, Mapping
import unicodedata

from ..entity_resolution.domain import normalize_angolan_alias

EXTRACTOR_VERSION = "sinse-ner-pt-ao/1.0.0"
MAX_TEXT_LENGTH = 500_000

ENTITY_CATEGORIES = frozenset(
    {"PERSON", "ORGANIZATION", "LOCATION", "DATE", "IDENTIFIER"}
)

CLASSIFICATION_RANK: dict[str, int] = {
    "PUBLICO": 1,
    "RESERVADO": 2,
    "SECRETO": 3,
    "MUITO_SECRETO": 4,
}
CLASSIFICATION_BY_RANK: dict[int, str] = {
    rank: label for label, rank in CLASSIFICATION_RANK.items()
}

VALID_ORIGINS = frozenset(
    {"OFFICIAL", "OPEN_SOURCE", "INTERNAL", "SYNTHETIC", "DEMO", "SIMULATED"}
)
SYNTHETIC_ORIGINS = frozenset({"SYNTHETIC", "DEMO", "SIMULATED"})

_CATEGORY_PRIORITY: dict[str, int] = {
    "IDENTIFIER": 50,
    "DATE": 40,
    "ORGANIZATION": 30,
    "PERSON": 20,
    "LOCATION": 10,
}

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# 21 official provinces of Angola under Lei n.º 14/24 (D.R. I Série).
ANGOLAN_PROVINCES_LEI_14_24: tuple[str, ...] = (
    "Cabinda",
    "Zaire",
    "Uíge",
    "Bengo",
    "Icolo e Bengo",
    "Luanda",
    "Cuanza-Norte",
    "Cuanza-Sul",
    "Malanje",
    "Lunda-Norte",
    "Lunda-Sul",
    "Moxico",
    "Moxico Leste",
    "Bié",
    "Huambo",
    "Benguela",
    "Namibe",
    "Huíla",
    "Cunene",
    "Cubango",
    "Cuando",
)

# Canonical key -> display name for built-in PT-AO geographic lexicon (provinces, capitals, ports, borders).
_BUILTIN_LOCATIONS: tuple[tuple[str, str, str], ...] = (
    # Provinces (Lei n.º 14/24) + common orthographic variants
    *[(p, p, "AO_GEO_PROVINCE") for p in ANGOLAN_PROVINCES_LEI_14_24],
    ("Kwanza-Norte", "Cuanza-Norte", "AO_GEO_PROVINCE_VARIANT"),
    ("Kwanza Norte", "Cuanza-Norte", "AO_GEO_PROVINCE_VARIANT"),
    ("Cuanza Norte", "Cuanza-Norte", "AO_GEO_PROVINCE_VARIANT"),
    ("Kwanza-Sul", "Cuanza-Sul", "AO_GEO_PROVINCE_VARIANT"),
    ("Kwanza Sul", "Cuanza-Sul", "AO_GEO_PROVINCE_VARIANT"),
    ("Cuanza Sul", "Cuanza-Sul", "AO_GEO_PROVINCE_VARIANT"),
    ("Lunda Norte", "Lunda-Norte", "AO_GEO_PROVINCE_VARIANT"),
    ("Lunda Sul", "Lunda-Sul", "AO_GEO_PROVINCE_VARIANT"),
    ("Malange", "Malanje", "AO_GEO_PROVINCE_VARIANT"),
    ("Kwando", "Cuando", "AO_GEO_PROVINCE_VARIANT"),
    ("Kuando", "Cuando", "AO_GEO_PROVINCE_VARIANT"),
    ("Kubango", "Cubango", "AO_GEO_PROVINCE_VARIANT"),
    ("Cuando Cubango", "Cuando / Cubango", "AO_GEO_LEGACY_PROVINCE"),
    ("Kwando Kubango", "Cuando / Cubango", "AO_GEO_LEGACY_PROVINCE"),
    # Provincial capitals, key cities, ports, and border posts
    ("Mbanza Kongo", "Mbanza Kongo", "AO_GEO_CITY"),
    ("Mbanza Congo", "Mbanza Kongo", "AO_GEO_CITY"),
    ("Soyo", "Soyo", "AO_GEO_CITY"),
    ("Noqui", "Noqui", "AO_GEO_BORDER"),
    ("Luvo", "Luvo", "AO_GEO_BORDER"),
    ("Caxito", "Caxito", "AO_GEO_CITY"),
    ("Catete", "Catete", "AO_GEO_CITY"),
    ("Dande", "Dande", "AO_GEO_CITY"),
    ("Viana", "Viana", "AO_GEO_CITY"),
    ("Belas", "Belas", "AO_GEO_CITY"),
    ("Cacuaco", "Cacuaco", "AO_GEO_CITY"),
    ("Talatona", "Talatona", "AO_GEO_CITY"),
    ("N'dalatando", "Ndalatando", "AO_GEO_CITY"),
    ("Ndalatando", "Ndalatando", "AO_GEO_CITY"),
    ("Sumbe", "Sumbe", "AO_GEO_CITY"),
    ("Porto Amboim", "Porto Amboim", "AO_GEO_PORT"),
    ("Dundo", "Dundo", "AO_GEO_CITY"),
    ("Saurimo", "Saurimo", "AO_GEO_CITY"),
    ("Luena", "Luena", "AO_GEO_CITY"),
    ("Luau", "Luau", "AO_GEO_BORDER"),
    ("Cazombo", "Cazombo", "AO_GEO_CITY"),
    ("Kuito", "Kuito", "AO_GEO_CITY"),
    ("Cuíto", "Kuito", "AO_GEO_CITY"),
    ("Lobito", "Lobito", "AO_GEO_PORT"),
    ("Catumbela", "Catumbela", "AO_GEO_CITY"),
    ("Moçâmedes", "Moçâmedes", "AO_GEO_CITY"),
    ("Lubango", "Lubango", "AO_GEO_CITY"),
    ("Ondjiva", "Ondjiva", "AO_GEO_CITY"),
    ("Santa Clara", "Santa Clara", "AO_GEO_BORDER"),
    ("Menongue", "Menongue", "AO_GEO_CITY"),
    ("Mavinga", "Mavinga", "AO_GEO_CITY"),
    ("Cuito Cuanavale", "Cuito Cuanavale", "AO_GEO_CITY"),
    ("Angola", "Angola", "AO_GEO_COUNTRY"),
)

# Institutional names and strategic organizations (matched case-insensitively with word boundaries).
_BUILTIN_ORGANIZATIONS: tuple[tuple[str, str, str], ...] = (
    ("Procuradoria-Geral da República", "Procuradoria-Geral da República", "AO_ORG_LEXICON"),
    ("Procuradoria Geral da República", "Procuradoria-Geral da República", "AO_ORG_LEXICON"),
    ("Assembleia Nacional", "Assembleia Nacional", "AO_ORG_LEXICON"),
    ("Tribunal Constitucional", "Tribunal Constitucional", "AO_ORG_LEXICON"),
    ("Tribunal Supremo", "Tribunal Supremo", "AO_ORG_LEXICON"),
    ("Tribunal de Contas", "Tribunal de Contas", "AO_ORG_LEXICON"),
    ("Polícia Nacional", "Polícia Nacional", "AO_ORG_LEXICON"),
    ("Serviço de Investigação Criminal", "Serviço de Investigação Criminal", "AO_ORG_LEXICON"),
    ("Serviço de Migração e Estrangeiros", "Serviço de Migração e Estrangeiros", "AO_ORG_LEXICON"),
    ("Banco Nacional de Angola", "Banco Nacional de Angola", "AO_ORG_LEXICON"),
    ("Administração Geral Tributária", "Administração Geral Tributária", "AO_ORG_LEXICON"),
    ("Instituto Nacional de Estatística", "Instituto Nacional de Estatística", "AO_ORG_LEXICON"),
    ("Instituto Geográfico e Cadastral de Angola", "Instituto Geográfico e Cadastral de Angola", "AO_ORG_LEXICON"),
    ("Forças Armadas Angolanas", "Forças Armadas Angolanas", "AO_ORG_LEXICON"),
    ("Caminhos de Ferro de Luanda", "Caminhos de Ferro de Luanda", "AO_ORG_LEXICON"),
    ("Caminhos de Ferro de Benguela", "Caminhos de Ferro de Benguela", "AO_ORG_LEXICON"),
    ("Caminhos de Ferro de Moçâmedes", "Caminhos de Ferro de Moçâmedes", "AO_ORG_LEXICON"),
    ("Porto de Luanda", "Porto de Luanda", "AO_ORG_LEXICON"),
    ("Porto do Lobito", "Porto do Lobito", "AO_ORG_LEXICON"),
    ("Porto do Namibe", "Porto do Namibe", "AO_ORG_LEXICON"),
    ("Sonangol", "Sonangol", "AO_ORG_LEXICON"),
    ("Endiama", "Endiama", "AO_ORG_LEXICON"),
    ("TAAG", "TAAG", "AO_ORG_ACRONYM"),
    ("Unitel", "Unitel", "AO_ORG_LEXICON"),
    ("Movicel", "Movicel", "AO_ORG_LEXICON"),
    ("ENSA", "ENSA", "AO_ORG_ACRONYM"),
    ("SINSE", "SINSE", "AO_ORG_ACRONYM"),
    ("SIC", "SIC", "AO_ORG_ACRONYM"),
    ("SME", "SME", "AO_ORG_ACRONYM"),
    ("AGT", "AGT", "AO_ORG_ACRONYM"),
    ("BNA", "BNA", "AO_ORG_ACRONYM"),
    ("PGR", "PGR", "AO_ORG_ACRONYM"),
    ("FAA", "FAA", "AO_ORG_ACRONYM"),
    ("IGCA", "IGCA", "AO_ORG_ACRONYM"),
    ("INE", "INE", "AO_ORG_ACRONYM"),
    ("INACOM", "INACOM", "AO_ORG_ACRONYM"),
    ("ARSEG", "ARSEG", "AO_ORG_ACRONYM"),
    ("AIPEX", "AIPEX", "AO_ORG_ACRONYM"),
    ("MININT", "MININT", "AO_ORG_ACRONYM"),
    ("MIREX", "MIREX", "AO_ORG_ACRONYM"),
    ("MINFIN", "MINFIN", "AO_ORG_ACRONYM"),
    ("MINPET", "MINPET", "AO_ORG_ACRONYM"),
    ("MAPTSS", "MAPTSS", "AO_ORG_ACRONYM"),
    ("BPC", "BPC", "AO_ORG_ACRONYM"),
    ("BAI", "BAI", "AO_ORG_ACRONYM"),
    ("BFA", "BFA", "AO_ORG_ACRONYM"),
)

_PT_MONTHS: dict[str, int] = {
    "janeiro": 1,
    "fevereiro": 2,
    "marco": 3,
    "abril": 4,
    "maio": 5,
    "junho": 6,
    "julho": 7,
    "agosto": 8,
    "setembro": 9,
    "outubro": 10,
    "novembro": 11,
    "dezembro": 12,
}

# Capitalized Portuguese word (supports accented Latin characters).
_CAP_WORD = r"[A-ZÁÀÂÃÉÈÊÍÌÓÒÔÕÚÙÇ][a-záàâãéèêíìóòôõúùçA-ZÁÀÂÃÉÈÊÍÌÓÒÔÕÚÙÇ'-]+"
_CONN = r"(?:de|da|do|dos|das|e)"

# Compiled extraction patterns (linear-time, no nested quantifiers / ReDoS risk).
_ISO_DATE_RE = re.compile(
    r"\b(?P<year>\d{4})-(?P<month>\d{2})-(?P<day>\d{2})(?:T\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:\d{2})?)?\b"
)
_NUMERIC_DATE_RE = re.compile(
    r"\b(?P<day>\d{1,2})[/-](?P<month>\d{1,2})[/-](?P<year>\d{4})\b"
)
_LONG_PT_DATE_RE = re.compile(
    r"\b(?P<day>\d{1,2})\s+de\s+(?P<month>[A-Za-zçÇ]+)\s+de\s+(?P<year>\d{4})\b"
)
_MONTH_YEAR_RE = re.compile(
    r"\b(?P<month>Janeiro|janeiro|Fevereiro|fevereiro|Março|março|Marco|marco|Abril|abril|Maio|maio|Junho|junho|Julho|julho|Agosto|agosto|Setembro|setembro|Outubro|outubro|Novembro|novembro|Dezembro|dezembro)\s+de\s+(?P<year>(?:19|20)\d{2})\b"
)

# Identifiers (legal diplomas, case codes, and PII identifiers masked by default).
_DIPLOMA_RE = re.compile(
    r"\b(?:Lei|Decreto(?:\s+Presidencial|\s+Executivo|\s+Legislativo)?|Despacho(?:\s+Presidencial)?|Resolução|Portaria)\s+n\.?[º°o]?\s*\d{1,5}/\d{2,4}\b"
)
_PROCESS_CODE_RE = re.compile(
    r"\b(?:Processo|Proc\.?|Expediente)\s+n\.?[º°o]?\s*\d{1,6}(?:[/-]\d{2,6}){1,2}\b"
    r"|\b(?:PROC|EXP|DOC|REF|DOS|SINSE)-[A-Z0-9]{2,10}(?:-[A-Z0-9]{2,10}){1,3}\b"
)
_BI_RE = re.compile(r"\b(?P<bi>\d{9}[A-Z]{2}\d{3})\b")
_IBAN_AO_RE = re.compile(r"\b(?P<iban>AO06(?:\s?\d{4}){5}\s?\d)\b")
_NIF_RE = re.compile(r"\bNIF\s*:?\s*(?P<nif>\d{10})\b")
_PHONE_AO_RE = re.compile(r"(?<!\w)(?P<phone>\+244[\s-]?\d{3}[\s-]?\d{3}[\s-]?\d{3})(?!\w)")

# Contextual organization patterns.
_GOV_ORG_RE = re.compile(
    rf"\b(?:Ministério|Secretaria\s+de\s+Estado|Governo\s+Provincial|Administração\s+Municipal|Direcção\s+Nacional|Direção\s+Nacional|Comando\s+Provincial|Delegação\s+Provincial)"
    rf"(?:\s+{_CONN})?(?:\s+{_CAP_WORD}){{1,4}}"
)
_COMPANY_SUFFIX_RE = re.compile(
    rf"\b{_CAP_WORD}(?:\s+(?:{_CONN}|{_CAP_WORD})){{0,4}},?\s+(?:Lda\.|Limitada|S\.A\.R\.L\.|S\.A\.|E\.P\.|S\.U\.|E\.I\.)"
)

# Contextual person names preceded by honorifics/titles (avoids false positives on random capitalized words).
_PERSON_TITLE_RE = re.compile(
    r"\b(?P<title>Sr\.ª?|Sra\.|Dr\.ª?|Dra\.|Eng\.ª?|Prof\.ª?|Comissário(?:-Geral|-Chefe)?|Subcomissário|"
    r"Inspector(?:-Geral|-Chefe)?|Director(?:-Geral)?|Diretor(?:-Geral)?|Ministr[oa]|"
    r"Governador(?:a)?|Vice-Governador(?:a)?|Secretári[oa]\s+de\s+Estado|General|Coronel|"
    r"Major|Capitão|Juiz(?:a)?|Procurador(?:a)?|Embaixador(?:a)?|Administrador(?:a)?|Analista)\s+"
    rf"(?P<name>{_CAP_WORD}(?:\s+{_CONN}\s+{_CAP_WORD}|\s+{_CAP_WORD}){{1,4}})"
)

# Contextual location prefix pattern (e.g. "Província de Luanda", "Município do Lobito").
_CONTEXT_LOC_RE = re.compile(
    rf"\b(?P<prefix>Província|Município|Comuna)\s+(?:de|do|da|dos|das)\s+(?P<place>{_CAP_WORD}(?:\s+(?:{_CONN}|{_CAP_WORD})){{0,3}})"
)

# Stopwords that must never be absorbed into a PERSON name span.
_NON_PERSON_FIRST_TOKENS = frozenset(
    {
        "de",
        "da",
        "do",
        "dos",
        "das",
        "e",
        "angola",
        "ministerio",
        "governo",
        "provincia",
        "municipio",
        "tribunal",
        "policia",
        "servico",
        "administracao",
        "banco",
        "nacional",
        "geral",
        "provincial",
        "municipal",
    }
)


class NerDomainError(ValueError):
    """Raised when NER inputs, provenance metadata, or reversibility checks fail."""


@dataclass(frozen=True)
class EntityProvenance:
    """Immutable provenance record attached to every extracted entity."""

    source_ref: str
    origin: str
    source_sha256: str
    start_offset: int
    end_offset: int
    rule_id: str
    extractor_version: str
    classification_rank: int
    span_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "sourceRef": self.source_ref,
            "origin": self.origin,
            "sourceSha256": self.source_sha256,
            "startOffset": self.start_offset,
            "endOffset": self.end_offset,
            "ruleId": self.rule_id,
            "extractorVersion": self.extractor_version,
            "classificationRank": self.classification_rank,
            "spanSha256": self.span_sha256,
        }


@dataclass(frozen=True)
class ExtractedEntity:
    """Single deterministic entity extracted with provenance and safe display value."""

    category: str
    canonical_value: str
    canonical_key: str
    display_value: str
    confidence: float
    sensitive_pii: bool
    provenance: EntityProvenance
    subtype: str = "GENERIC"

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "subtype": self.subtype,
            "canonicalValue": self.canonical_value,
            "canonicalKey": self.canonical_key,
            "displayValue": self.display_value,
            "confidence": self.confidence,
            "sensitivePii": self.sensitive_pii,
            "provenance": self.provenance.to_dict(),
        }


@dataclass(frozen=True)
class NerSourceDocument:
    """Input document descriptor with explicit origin and classification ceiling."""

    source_ref: str
    text: str
    origin: str = "OFFICIAL"
    classification: str = "RESERVADO"
    source_sha256: str | None = None

    def resolve_classification_rank(self) -> int:
        if self.classification not in CLASSIFICATION_RANK:
            raise NerDomainError(
                f"Classificação inválida para '{self.source_ref}': '{self.classification}'."
            )
        return CLASSIFICATION_RANK[self.classification]


@dataclass(frozen=True)
class NerExtractionReport:
    """Complete deterministic extraction result for a single document."""

    source_ref: str
    origin: str
    source_sha256: str
    classification: str
    classification_rank: int
    contains_synthetic: bool
    extractor_version: str
    entities: tuple[ExtractedEntity, ...]
    counts_by_category: dict[str, int]
    redacted_count: int
    digest_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "sourceRef": self.source_ref,
            "origin": self.origin,
            "sourceSha256": self.source_sha256,
            "classification": self.classification,
            "classificationRank": self.classification_rank,
            "containsSynthetic": self.contains_synthetic,
            "extractorVersion": self.extractor_version,
            "countsByCategory": dict(self.counts_by_category),
            "redactedCount": self.redacted_count,
            "entities": [e.to_dict() for e in self.entities],
            "digestSha256": self.digest_sha256,
        }


@dataclass(frozen=True)
class NerMultiDocumentReport:
    """Aggregated extraction report enforcing high-water-mark classification across inputs."""

    effective_classification: str
    effective_classification_rank: int
    contains_synthetic: bool
    source_refs: tuple[str, ...]
    origins: tuple[str, ...]
    reports: tuple[NerExtractionReport, ...]
    total_entities: int
    counts_by_category: dict[str, int]
    digest_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "effectiveClassification": self.effective_classification,
            "effectiveClassificationRank": self.effective_classification_rank,
            "containsSynthetic": self.contains_synthetic,
            "sourceRefs": list(self.source_refs),
            "origins": list(self.origins),
            "totalEntities": self.total_entities,
            "countsByCategory": dict(self.counts_by_category),
            "reports": [r.to_dict() for r in self.reports],
            "digestSha256": self.digest_sha256,
        }


@dataclass(frozen=True)
class _Candidate:
    start: int
    end: int
    category: str
    subtype: str
    canonical_value: str
    canonical_key: str
    display_value: str
    confidence: float
    sensitive_pii: bool
    rule_id: str


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _fold_ascii(text: str) -> str:
    decomposed = unicodedata.normalize("NFD", text.lower())
    return "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")


def _compute_digest(payload: Mapping[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return _sha256_text(canonical)


def _normalize_key(raw: str) -> str:
    return normalize_angolan_alias(raw).canonical_key


def _mask_bi(value: str) -> str:
    return f"{value[:3]}****{value[-5:]}"


def _mask_iban(value: str) -> str:
    compact = re.sub(r"\s+", "", value)
    return f"{compact[:4]}***{compact[-4:]}"


def _mask_nif(value: str) -> str:
    return f"{value[:2]}******{value[-2:]}"


def _mask_phone(value: str) -> str:
    digits = re.sub(r"\D+", "", value)
    return f"+244***{digits[-3:]}"


def _validate_calendar_date(year: int, month: int, day: int) -> str | None:
    try:
        return date(year, month, day).isoformat()
    except ValueError:
        return None


def _build_counts(entities: Iterable[ExtractedEntity]) -> dict[str, int]:
    counts: dict[str, int] = {cat: 0 for cat in sorted(ENTITY_CATEGORIES)}
    for entity in entities:
        counts[entity.category] = counts.get(entity.category, 0) + 1
    return counts


def _compile_lexicon_pattern(entries: Iterable[tuple[str, str, str]]) -> list[tuple[re.Pattern[str], str, str]]:
    # Longest phrases first so multi-word names match cleanly before shorter prefixes.
    sorted_entries = sorted(entries, key=lambda item: (-len(item[0]), item[0]))
    compiled: list[tuple[re.Pattern[str], str, str]] = []
    for surface, canonical, rule_id in sorted_entries:
        escaped = re.escape(surface)
        flags = 0 if rule_id.endswith("_ACRONYM") else re.IGNORECASE
        pattern = re.compile(rf"(?<!\w){escaped}(?!\w)", flags)
        compiled.append((pattern, canonical, rule_id))
    return compiled


_COMPILED_LOCATIONS = _compile_lexicon_pattern(_BUILTIN_LOCATIONS)
_COMPILED_ORGS = _compile_lexicon_pattern(_BUILTIN_ORGANIZATIONS)


def load_angolan_geo_lexicon_from_seed(seed_path: str | Path) -> dict[str, str]:
    """Optional explicit helper to load provinces and municipalities from the local territorial seed JSON."""
    path = Path(seed_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    lexicon: dict[str, str] = {}
    for bucket in ("provinces", "municipalities"):
        items = data.get(bucket)
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, Mapping):
                continue
            name = item.get("name")
            if isinstance(name, str) and len(name.strip()) >= 3:
                clean = name.strip()
                lexicon[clean] = clean
    return lexicon


def _validate_inputs(
    text: str,
    source_ref: str,
    origin: str,
    classification_rank: int,
    expected_sha256: str | None,
) -> str:
    if not isinstance(text, str):
        raise NerDomainError("Texto de entrada deve ser string.")
    if len(text) > MAX_TEXT_LENGTH:
        raise NerDomainError(
            f"Texto excede o limite máximo permitido ({MAX_TEXT_LENGTH} caracteres)."
        )
    if not isinstance(source_ref, str) or not source_ref.strip():
        raise NerDomainError("source_ref obrigatório.")
    if origin not in VALID_ORIGINS:
        raise NerDomainError(f"Modo de origem inválido: '{origin}'.")
    if (
        isinstance(classification_rank, bool)
        or not isinstance(classification_rank, int)
        or classification_rank not in CLASSIFICATION_BY_RANK
    ):
        raise NerDomainError(f"classification_rank inválido: {classification_rank}.")
    computed = _sha256_text(text)
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or not _SHA256_RE.fullmatch(expected_sha256):
            raise NerDomainError("source_sha256 inválido (esperado SHA-256 hex de 64 caracteres).")
        if expected_sha256.lower() != computed:
            raise NerDomainError("Integridade falhada: source_sha256 não corresponde ao texto.")
    return computed


def _collect_candidates(
    text: str,
    *,
    include_raw_sensitive: bool,
    extra_locations: Mapping[str, str] | None,
) -> list[_Candidate]:
    candidates: list[_Candidate] = []

    def add(
        start: int,
        end: int,
        category: str,
        subtype: str,
        canonical_value: str,
        display_value: str,
        confidence: float,
        rule_id: str,
        *,
        sensitive_pii: bool = False,
        canonical_key: str | None = None,
    ) -> None:
        if end <= start:
            return
        key = canonical_key if canonical_key is not None else _normalize_key(canonical_value)
        candidates.append(
            _Candidate(
                start=start,
                end=end,
                category=category,
                subtype=subtype,
                canonical_value=canonical_value,
                canonical_key=key or _fold_ascii(canonical_value),
                display_value=display_value,
                confidence=round(confidence, 2),
                sensitive_pii=sensitive_pii,
                rule_id=rule_id,
            )
        )

    # 1. IDENTIFIER (legal diplomas, process refs, and PII-masked national identifiers)
    for m in _DIPLOMA_RE.finditer(text):
        raw = m.group(0)
        add(m.start(), m.end(), "IDENTIFIER", "LEGAL_DIPLOMA", raw, raw, 0.96, "AO_ID_DIPLOMA")

    for m in _PROCESS_CODE_RE.finditer(text):
        raw = m.group(0)
        add(m.start(), m.end(), "IDENTIFIER", "PROCESS_CODE", raw, raw, 0.92, "AO_ID_PROCESS")

    for m in _BI_RE.finditer(text):
        raw = m.group("bi")
        masked = _mask_bi(raw)
        add(
            m.start("bi"),
            m.end("bi"),
            "IDENTIFIER",
            "AO_BI",
            raw if include_raw_sensitive else masked,
            raw if include_raw_sensitive else masked,
            0.97,
            "AO_ID_BI",
            sensitive_pii=True,
            canonical_key=f"sha256:{_sha256_text(raw)[:16]}",
        )

    for m in _IBAN_AO_RE.finditer(text):
        raw = m.group("iban")
        masked = _mask_iban(raw)
        compact = re.sub(r"\s+", "", raw)
        add(
            m.start("iban"),
            m.end("iban"),
            "IDENTIFIER",
            "AO_IBAN",
            raw if include_raw_sensitive else masked,
            raw if include_raw_sensitive else masked,
            0.98,
            "AO_ID_IBAN",
            sensitive_pii=True,
            canonical_key=f"sha256:{_sha256_text(compact)[:16]}",
        )

    for m in _NIF_RE.finditer(text):
        raw = m.group("nif")
        masked = _mask_nif(raw)
        add(
            m.start("nif"),
            m.end("nif"),
            "IDENTIFIER",
            "AO_NIF",
            raw if include_raw_sensitive else masked,
            raw if include_raw_sensitive else masked,
            0.95,
            "AO_ID_NIF",
            sensitive_pii=True,
            canonical_key=f"sha256:{_sha256_text(raw)[:16]}",
        )

    for m in _PHONE_AO_RE.finditer(text):
        raw = m.group("phone")
        masked = _mask_phone(raw)
        digits = re.sub(r"\D+", "", raw)
        add(
            m.start("phone"),
            m.end("phone"),
            "IDENTIFIER",
            "AO_PHONE",
            raw if include_raw_sensitive else masked,
            raw if include_raw_sensitive else masked,
            0.94,
            "AO_ID_PHONE",
            sensitive_pii=True,
            canonical_key=f"sha256:{_sha256_text(digits)[:16]}",
        )

    # 2. DATE (calendar-validated ISO, numeric DD/MM/YYYY, long PT, and month-year)
    for m in _ISO_DATE_RE.finditer(text):
        iso = _validate_calendar_date(int(m.group("year")), int(m.group("month")), int(m.group("day")))
        if iso is not None:
            add(m.start(), m.end(), "DATE", "ISO_DATE", iso, m.group(0), 0.99, "PT_DATE_ISO", canonical_key=iso)

    for m in _NUMERIC_DATE_RE.finditer(text):
        iso = _validate_calendar_date(int(m.group("year")), int(m.group("month")), int(m.group("day")))
        if iso is not None:
            add(m.start(), m.end(), "DATE", "NUMERIC_PT_DATE", iso, m.group(0), 0.95, "PT_DATE_NUMERIC", canonical_key=iso)

    for m in _LONG_PT_DATE_RE.finditer(text):
        month_num = _PT_MONTHS.get(_fold_ascii(m.group("month")))
        if month_num is not None:
            iso = _validate_calendar_date(int(m.group("year")), month_num, int(m.group("day")))
            if iso is not None:
                add(m.start(), m.end(), "DATE", "LONG_PT_DATE", iso, m.group(0), 0.97, "PT_DATE_LONG_PT", canonical_key=iso)

    for m in _MONTH_YEAR_RE.finditer(text):
        prefix = text[max(0, m.start() - 16) : m.start()]
        if re.search(r"\b\d{1,2}\s+de\s+$", prefix):
            continue
        month_num = _PT_MONTHS.get(_fold_ascii(m.group("month")))
        if month_num is not None:
            ym = f"{int(m.group('year')):04d}-{month_num:02d}"
            add(m.start(), m.end(), "DATE", "MONTH_YEAR_PT", ym, m.group(0), 0.85, "PT_DATE_MONTH_YEAR", canonical_key=ym)

    # 3. ORGANIZATION (curated lexicon + acronyms + government bodies + legal suffixes)
    for pattern, canonical, rule_id in _COMPILED_ORGS:
        for m in pattern.finditer(text):
            add(
                m.start(),
                m.end(),
                "ORGANIZATION",
                "ACRONYM" if rule_id.endswith("_ACRONYM") else "INSTITUTION",
                canonical,
                m.group(0),
                0.93 if rule_id.endswith("_LEXICON") else 0.84,
                rule_id,
            )

    for m in _GOV_ORG_RE.finditer(text):
        raw = m.group(0).strip()
        add(m.start(), m.start() + len(raw), "ORGANIZATION", "GOVERNMENT_BODY", raw, raw, 0.88, "AO_ORG_GOV_PATTERN")

    for m in _COMPANY_SUFFIX_RE.finditer(text):
        raw = m.group(0).strip()
        add(m.start(), m.start() + len(raw), "ORGANIZATION", "LEGAL_ENTITY", raw, raw, 0.91, "AO_ORG_LEGAL_SUFFIX")

    # 4. PERSON (title/honorific anchored compound PT-AO names)
    for m in _PERSON_TITLE_RE.finditer(text):
        name = m.group("name").strip()
        tokens = [_fold_ascii(t) for t in name.split()]
        if len(tokens) < 2 or tokens[0] in _NON_PERSON_FIRST_TOKENS:
            continue
        add(
            m.start("name"),
            m.start("name") + len(name),
            "PERSON",
            "NAMED_PERSON",
            name,
            name,
            0.86,
            "PT_PERSON_TITLE_PREFIX",
        )

    # 5. LOCATION (built-in Lei n.º 14/24 lexicon + optional extra seed + contextual prefix)
    for pattern, canonical, rule_id in _COMPILED_LOCATIONS:
        for m in pattern.finditer(text):
            subtype = "PROVINCE" if "PROVINCE" in rule_id else ("COUNTRY" if "COUNTRY" in rule_id else "PLACE")
            add(m.start(), m.end(), "LOCATION", subtype, canonical, m.group(0), 0.92, rule_id)

    if extra_locations:
        extra_entries = [
            (surface, canonical, "AO_GEO_SEED_EXTRA")
            for surface, canonical in extra_locations.items()
            if isinstance(surface, str) and len(surface.strip()) >= 3
        ]
        for pattern, canonical, rule_id in _compile_lexicon_pattern(extra_entries):
            for m in pattern.finditer(text):
                add(m.start(), m.end(), "LOCATION", "MUNICIPALITY", canonical, m.group(0), 0.89, rule_id)

    for m in _CONTEXT_LOC_RE.finditer(text):
        place = m.group("place").strip()
        if len(place) >= 3:
            add(
                m.start("place"),
                m.start("place") + len(place),
                "LOCATION",
                m.group("prefix").upper(),
                place,
                place,
                0.83,
                "AO_GEO_CONTEXT_PREFIX",
            )

    return candidates


def _resolve_overlaps(candidates: Iterable[_Candidate]) -> list[_Candidate]:
    """Deterministic greedy selection: longest span -> highest category priority -> earliest start -> rule_id."""
    ordered = sorted(
        candidates,
        key=lambda c: (
            -(c.end - c.start),
            -_CATEGORY_PRIORITY.get(c.category, 0),
            c.start,
            c.rule_id,
            c.canonical_value,
        ),
    )
    selected: list[_Candidate] = []
    for cand in ordered:
        if any(not (cand.end <= kept.start or cand.start >= kept.end) for kept in selected):
            continue
        selected.append(cand)
    selected.sort(key=lambda c: (c.start, c.end, c.category, c.rule_id))
    return selected


def extract_entities(
    text: str,
    *,
    source_ref: str,
    origin: str = "OFFICIAL",
    classification: str = "RESERVADO",
    source_sha256: str | None = None,
    include_raw_sensitive: bool = False,
    extra_locations: Mapping[str, str] | None = None,
) -> NerExtractionReport:
    """Deterministically extract PT-AO entities with exact offset provenance and SHA-256 digest."""
    if classification not in CLASSIFICATION_RANK:
        raise NerDomainError(f"Classificação inválida: '{classification}'.")
    classification_rank = CLASSIFICATION_RANK[classification]
    computed_sha256 = _validate_inputs(text, source_ref, origin, classification_rank, source_sha256)

    candidates = _collect_candidates(
        text,
        include_raw_sensitive=include_raw_sensitive,
        extra_locations=extra_locations,
    )
    resolved = _resolve_overlaps(candidates)

    entities: list[ExtractedEntity] = []
    for cand in resolved:
        raw_span = text[cand.start : cand.end]
        provenance = EntityProvenance(
            source_ref=source_ref.strip(),
            origin=origin,
            source_sha256=computed_sha256,
            start_offset=cand.start,
            end_offset=cand.end,
            rule_id=cand.rule_id,
            extractor_version=EXTRACTOR_VERSION,
            classification_rank=classification_rank,
            span_sha256=_sha256_text(raw_span),
        )
        entities.append(
            ExtractedEntity(
                category=cand.category,
                subtype=cand.subtype,
                canonical_value=cand.canonical_value,
                canonical_key=cand.canonical_key,
                display_value=cand.display_value,
                confidence=cand.confidence,
                sensitive_pii=cand.sensitive_pii,
                provenance=provenance,
            )
        )

    counts = _build_counts(entities)
    contains_synthetic = origin in SYNTHETIC_ORIGINS
    digest_payload = {
        "sourceRef": source_ref.strip(),
        "origin": origin,
        "sourceSha256": computed_sha256,
        "classificationRank": classification_rank,
        "extractorVersion": EXTRACTOR_VERSION,
        "entities": [e.to_dict() for e in entities],
    }
    return NerExtractionReport(
        source_ref=source_ref.strip(),
        origin=origin,
        source_sha256=computed_sha256,
        classification=classification,
        classification_rank=classification_rank,
        contains_synthetic=contains_synthetic,
        extractor_version=EXTRACTOR_VERSION,
        entities=tuple(entities),
        counts_by_category=counts,
        redacted_count=0,
        digest_sha256=_compute_digest(digest_payload),
    )


def extract_from_documents(
    documents: Iterable[NerSourceDocument],
    *,
    include_raw_sensitive: bool = False,
    extra_locations: Mapping[str, str] | None = None,
) -> NerMultiDocumentReport:
    """Extract entities across multiple documents with high-water-mark classification propagation."""
    docs = list(documents)
    if not docs:
        raise NerDomainError("Lista de documentos não pode ser vazia.")

    reports = tuple(
        extract_entities(
            doc.text,
            source_ref=doc.source_ref,
            origin=doc.origin,
            classification=doc.classification,
            source_sha256=doc.source_sha256,
            include_raw_sensitive=include_raw_sensitive,
            extra_locations=extra_locations,
        )
        for doc in docs
    )
    max_rank = max(r.classification_rank for r in reports)
    contains_synthetic = any(r.contains_synthetic for r in reports)
    source_refs = tuple(r.source_ref for r in reports)
    origins = tuple(sorted({r.origin for r in reports}))
    counts: dict[str, int] = {cat: 0 for cat in sorted(ENTITY_CATEGORIES)}
    total_entities = 0
    for report in reports:
        total_entities += len(report.entities)
        for cat, value in report.counts_by_category.items():
            counts[cat] = counts.get(cat, 0) + value

    digest_payload = {
        "effectiveClassificationRank": max_rank,
        "containsSynthetic": contains_synthetic,
        "reports": [r.digest_sha256 for r in reports],
    }
    return NerMultiDocumentReport(
        effective_classification=CLASSIFICATION_BY_RANK[max_rank],
        effective_classification_rank=max_rank,
        contains_synthetic=contains_synthetic,
        source_refs=source_refs,
        origins=origins,
        reports=reports,
        total_entities=total_entities,
        counts_by_category=counts,
        digest_sha256=_compute_digest(digest_payload),
    )


def filter_ner_result_for_clearance(
    report: NerExtractionReport,
    max_clearance_rank: int,
) -> NerExtractionReport:
    """Fail-closed clearance redaction: hides entities above caller's clearance without leaking labels."""
    if (
        isinstance(max_clearance_rank, bool)
        or not isinstance(max_clearance_rank, int)
        or max_clearance_rank not in CLASSIFICATION_BY_RANK
    ):
        raise NerDomainError(f"max_clearance_rank inválido: {max_clearance_rank}.")

    visible = tuple(
        entity
        for entity in report.entities
        if entity.provenance.classification_rank <= max_clearance_rank
    )
    redacted_count = report.redacted_count + (len(report.entities) - len(visible))
    effective_rank = min(report.classification_rank, max_clearance_rank)
    counts = _build_counts(visible)
    digest_payload = {
        "sourceRef": report.source_ref,
        "origin": report.origin,
        "sourceSha256": report.source_sha256,
        "classificationRank": effective_rank,
        "redactedCount": redacted_count,
        "entities": [e.to_dict() for e in visible],
    }
    return NerExtractionReport(
        source_ref=report.source_ref,
        origin=report.origin,
        source_sha256=report.source_sha256,
        classification=CLASSIFICATION_BY_RANK[effective_rank],
        classification_rank=effective_rank,
        contains_synthetic=report.contains_synthetic,
        extractor_version=report.extractor_version,
        entities=visible,
        counts_by_category=counts,
        redacted_count=redacted_count,
        digest_sha256=_compute_digest(digest_payload),
    )


def verify_extraction_reversibility(
    source_text: str,
    report: NerExtractionReport,
) -> bool:
    """Verify source SHA-256 and every entity's exact span hash against the original text."""
    if not isinstance(source_text, str):
        raise NerDomainError("source_text deve ser string.")
    if _sha256_text(source_text) != report.source_sha256:
        return False
    prev_end = -1
    for entity in report.entities:
        start = entity.provenance.start_offset
        end = entity.provenance.end_offset
        if start < 0 or end <= start or end > len(source_text):
            return False
        if start < prev_end:
            return False
        prev_end = end
        raw_span = source_text[start:end]
        if _sha256_text(raw_span) != entity.provenance.span_sha256:
            return False
        if not entity.sensitive_pii and entity.display_value != raw_span:
            return False
    return True
