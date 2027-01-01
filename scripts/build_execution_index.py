#!/usr/bin/env python3
"""Deterministic Execution Index generator and DAG validator for SINSE.

Single source of truth:
  docs/TECHNOLOGY_DEBT_REGISTER.md (embedded JSON block delimited by
  <!-- EXECUTION_MANIFEST_START --> and <!-- EXECUTION_MANIFEST_END -->).

Derived artifact:
  docs/EXECUTION_INDEX.md (generated deterministically; never hand-edited).

Zero third-party dependencies (Python 3.11 standard library only).
"""

from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
import unicodedata
from typing import Any

MANIFEST_START = "<!-- EXECUTION_MANIFEST_START -->"
MANIFEST_END = "<!-- EXECUTION_MANIFEST_END -->"

VALID_STATES = (
    "PLANEADA",
    "EM_EXECUCAO",
    "BLOQUEADA_HUMANO",
    "IMPLEMENTADA",
    "VALIDADA_LOCALMENTE",
    "VALIDADA_CI",
    "VALIDADA_REAL",
    "CONCLUIDA",
    "REABERTA",
)
VALID_STATES_SET = frozenset(VALID_STATES)
VALID_PRIORITIES = ("P0", "P1", "P2")
VALID_PRIORITIES_SET = frozenset(VALID_PRIORITIES)
VALID_OWNERS = ("agente", "humano", "misto")
VALID_OWNERS_SET = frozenset(VALID_OWNERS)
PRIORITY_RANK = {"P0": 0, "P1": 1, "P2": 2}
SATISFIED_DEP_STATES = frozenset({"CONCLUIDA"})

DEFAULT_REGISTER = Path("docs/TECHNOLOGY_DEBT_REGISTER.md")
DEFAULT_INDEX = Path("docs/EXECUTION_INDEX.md")

STOPWORDS = frozenset(
    {
        "a",
        "ao",
        "aos",
        "as",
        "com",
        "da",
        "das",
        "de",
        "do",
        "dos",
        "e",
        "em",
        "na",
        "nas",
        "no",
        "nos",
        "o",
        "os",
        "ou",
        "para",
        "por",
        "sem",
        "sobre",
        "um",
        "uma",
    }
)


STRATEGIC_WEIGHTS = {
    "operational_impact": 30.0,
    "risk": 20.0,
    "unlocks": 25.0,
    "effort_roi": 15.0,
    "parallelism": 10.0,
}
DEFAULT_STRATEGIC_BY_PRIORITY = {
    "P0": {"operational_impact": 5, "risk": 5, "effort": 3},
    "P1": {"operational_impact": 4, "risk": 4, "effort": 3},
    "P2": {"operational_impact": 3, "risk": 2, "effort": 3},
}
MAX_UNLOCK_SATURATION = 6


class ManifestError(ValueError):
    """Raised when the execution manifest fails schema, DAG, or rule checks."""


@dataclass(frozen=True)
class StrategicBreakdown:
    operational_impact: int  # 1..5
    risk: int  # 1..5
    effort: int  # 1..5 (1=menor esforço, 5=maior esforço)
    unlocked_direct: int
    unlocked_transitive: int
    parallel_peers: tuple[str, ...]
    parallel_safe: bool
    impact_pts: float
    risk_pts: float
    unlock_pts: float
    effort_roi_pts: float
    parallel_pts: float
    total_score: float
    is_defaulted: bool


VALID_SLICE_STATUSES = ("OPEN", "DONE", "BLOCKED_EXTERNAL")
VALID_SLICE_STATUSES_SET = frozenset(VALID_SLICE_STATUSES)


@dataclass(frozen=True)
class LocalSliceComputed:
    id: str
    parent_task_id: str
    parent_priority: str
    title: str
    execution_domain: str
    status: str  # OPEN | DONE | BLOCKED_EXTERNAL
    depends_on_local: tuple[str, ...]
    unmet_local_deps: tuple[str, ...]
    operational_impact: int
    risk: int
    effort: int
    acceptance_criterion: str
    next_step: str
    external_blocker: str | None
    is_actionable: bool
    strategic_score: float
    approved_for_autopilot: bool = False


@dataclass(frozen=True)
class TaskComputed:
    id: str
    alias: str | None
    title: str
    priority: str
    owner: str
    state: str
    operational_required: bool
    depends_on: tuple[str, ...]
    human_blockers: tuple[str, ...]
    implementation_pct: int
    validation_pct: int
    operational_readiness: str
    unmet_deps: tuple[str, ...]
    completion_criterion: str
    next_step: str
    regression_note: str | None
    impacted_by_reopened: tuple[str, ...]
    is_eligible: bool
    is_blocked: bool
    blocked_reasons: tuple[str, ...]
    execution_domain: str
    strategic: StrategicBreakdown
    local_slices: tuple[LocalSliceComputed, ...]
    approved_for_autopilot: bool = False


@dataclass(frozen=True)
class GapEvaluated:
    id: str
    title: str
    priority: str
    source: str
    related_to: str | None
    status: str  # UNIQUE | DUPLICATE
    matched_task_id: str | None
    reason: str


@dataclass(frozen=True)
class ExecutionPlan:
    schema_version: str
    reference_date: str
    source_path: str
    tasks: tuple[TaskComputed, ...]
    topo_order: tuple[str, ...]
    eligible_ids: tuple[str, ...]
    ranked_eligible_ids: tuple[str, ...]
    selected_next_id: str | None
    selected_next_kind: str | None  # "task" | "local_slice" | None
    actionable_slices: tuple[LocalSliceComputed, ...]
    local_slices_total: int
    local_slices_done: int
    blocked_ids: tuple[str, ...]
    parallel_ids: tuple[str, ...]
    reopened_ids: tuple[str, ...]
    gaps: tuple[GapEvaluated, ...]
    state_counts: dict[str, int]


def extract_manifest_from_markdown(markdown_text: str) -> dict[str, Any]:
    """Extract and parse the single JSON manifest block from Markdown."""
    start_count = markdown_text.count(MANIFEST_START)
    end_count = markdown_text.count(MANIFEST_END)
    if start_count != 1 or end_count != 1:
        raise ManifestError(
            f"Esperado exactamente 1 par de marcadores {MANIFEST_START} / {MANIFEST_END} "
            f"(encontrados: start={start_count}, end={end_count})."
        )
    start_idx = markdown_text.index(MANIFEST_START) + len(MANIFEST_START)
    end_idx = markdown_text.index(MANIFEST_END)
    if end_idx <= start_idx:
        raise ManifestError("Ordem inválida dos marcadores de manifesto JSON.")
    section = markdown_text[start_idx:end_idx].strip()
    match = re.fullmatch(r"```json\s*\n(.*)\n```", section, flags=re.DOTALL)
    if not match:
        raise ManifestError("O bloco entre os marcadores deve conter exactamente um fenced block ```json.")
    try:
        parsed = json.loads(match.group(1))
    except json.JSONDecodeError as exc:
        raise ManifestError(f"JSON do manifesto inválido: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ManifestError("O manifesto JSON deve ser um objecto no nível raiz.")
    return parsed


def _require_non_empty_str(obj: dict[str, Any], field: str, ctx: str) -> str:
    val = obj.get(field)
    if not isinstance(val, str) or not val.strip():
        raise ManifestError(f"{ctx}: campo obrigatório '{field}' deve ser string não vazia.")
    return val.strip()


def _compute_weighted_pct(criteria: Any, ctx: str, field_name: str) -> int:
    if not isinstance(criteria, list) or not criteria:
        raise ManifestError(f"{ctx}: '{field_name}' deve ser uma lista não vazia de critérios.")
    seen_ids: set[str] = set()
    total_weight = 0
    done_weight = 0
    for idx, crit in enumerate(criteria):
        if not isinstance(crit, dict):
            raise ManifestError(f"{ctx}: {field_name}[{idx}] deve ser objecto.")
        cid = _require_non_empty_str(crit, "id", f"{ctx}.{field_name}[{idx}]")
        if cid in seen_ids:
            raise ManifestError(f"{ctx}: critério duplicado '{cid}' em '{field_name}'.")
        seen_ids.add(cid)
        _require_non_empty_str(crit, "description", f"{ctx}.{field_name}.{cid}")
        weight = crit.get("weight")
        if isinstance(weight, bool) or not isinstance(weight, int) or weight <= 0:
            raise ManifestError(f"{ctx}.{field_name}.{cid}: 'weight' deve ser inteiro > 0.")
        done = crit.get("done")
        if not isinstance(done, bool):
            raise ManifestError(f"{ctx}.{field_name}.{cid}: 'done' deve ser booleano.")
        total_weight += weight
        if done:
            done_weight += weight
    return round((done_weight * 100) / total_weight)


def _normalize_tokens(text: str) -> set[str]:
    decomposed = unicodedata.normalize("NFKD", text.lower())
    ascii_text = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    words = re.findall(r"[a-z0-9]+", ascii_text)
    return {w for w in words if len(w) >= 3 and w not in STOPWORDS}


def _detect_cycle(nodes: list[str], deps: dict[str, tuple[str, ...]]) -> list[str]:
    """Return a concrete cycle path if one exists, otherwise an empty list."""
    # 0=unvisited, 1=visiting, 2=visited
    color: dict[str, int] = {n: 0 for n in nodes}
    stack: list[str] = []

    def dfs(node: str) -> list[str]:
        color[node] = 1
        stack.append(node)
        for nxt in deps[node]:
            if color[nxt] == 1:
                idx = stack.index(nxt)
                return stack[idx:] + [nxt]
            if color[nxt] == 0:
                found = dfs(nxt)
                if found:
                    return found
        stack.pop()
        color[node] = 2
        return []

    for node in nodes:
        if color[node] == 0:
            found = dfs(node)
            if found:
                return found
    return []


def _topological_sort(nodes: list[str], deps: dict[str, tuple[str, ...]]) -> tuple[str, ...]:
    """Deterministic Kahn topological sort (ties broken by order of input IDs)."""
    dependents: dict[str, list[str]] = {n: [] for n in nodes}
    in_degree: dict[str, int] = {n: len(deps[n]) for n in nodes}
    for node in nodes:
        for dep in deps[node]:
            dependents[dep].append(node)

    queue: deque[str] = deque(sorted(n for n in nodes if in_degree[n] == 0))
    order: list[str] = []
    while queue:
        current = queue.popleft()
        order.append(current)
        next_ready: list[str] = []
        for child in dependents[current]:
            in_degree[child] -= 1
            if in_degree[child] == 0:
                next_ready.append(child)
        if next_ready:
            combined = sorted(list(queue) + next_ready)
            queue = deque(combined)

    if len(order) != len(nodes):
        cycle = _detect_cycle(nodes, deps)
        cycle_text = " -> ".join(cycle) if cycle else "ciclo não especificado"
        raise ManifestError(f"Dependência circular detectada no grafo de tarefas: {cycle_text}")
    return tuple(order)


def _evaluate_gaps(
    raw_gaps: Any,
    task_map: dict[str, TaskComputed],
) -> tuple[GapEvaluated, ...]:
    if raw_gaps is None:
        return ()
    if not isinstance(raw_gaps, list):
        raise ManifestError("'candidate_gaps' deve ser uma lista.")

    seen_gap_ids: set[str] = set()
    task_tokens = {tid: _normalize_tokens(t.title) for tid, t in task_map.items()}
    alias_to_id = {t.alias: tid for tid, t in task_map.items() if t.alias}
    evaluated: list[GapEvaluated] = []

    for idx, gap in enumerate(raw_gaps):
        if not isinstance(gap, dict):
            raise ManifestError(f"candidate_gaps[{idx}] deve ser objecto.")
        gid = _require_non_empty_str(gap, "id", f"candidate_gaps[{idx}]")
        if gid in seen_gap_ids or gid in task_map:
            raise ManifestError(f"ID de lacuna duplicado ou colide com tarefa existente: '{gid}'.")
        seen_gap_ids.add(gid)
        title = _require_non_empty_str(gap, "title", f"candidate_gaps.{gid}")
        priority = _require_non_empty_str(gap, "priority", f"candidate_gaps.{gid}")
        if priority not in VALID_PRIORITIES_SET:
            raise ManifestError(f"candidate_gaps.{gid}: prioridade inválida '{priority}'.")
        source = _require_non_empty_str(gap, "source", f"candidate_gaps.{gid}")
        related_to_raw = gap.get("related_to")
        related_to: str | None = None
        if related_to_raw is not None:
            if not isinstance(related_to_raw, str) or related_to_raw not in task_map:
                raise ManifestError(
                    f"candidate_gaps.{gid}: 'related_to' referencia tarefa inexistente '{related_to_raw}'."
                )
            related_to = related_to_raw

        duplicate_of_raw = gap.get("duplicate_of")
        if duplicate_of_raw is not None:
            if not isinstance(duplicate_of_raw, str) or duplicate_of_raw not in task_map:
                raise ManifestError(
                    f"candidate_gaps.{gid}: 'duplicate_of' referencia tarefa inexistente '{duplicate_of_raw}'."
                )
            evaluated.append(
                GapEvaluated(
                    id=gid,
                    title=title,
                    priority=priority,
                    source=source,
                    related_to=related_to,
                    status="DUPLICATE",
                    matched_task_id=duplicate_of_raw,
                    reason=f"Marcada explicitamente como coberta por `{duplicate_of_raw}`.",
                )
            )
            continue

        # Check explicit alias collision
        if gid in alias_to_id:
            matched = alias_to_id[gid]
            evaluated.append(
                GapEvaluated(
                    id=gid,
                    title=title,
                    priority=priority,
                    source=source,
                    related_to=related_to,
                    status="DUPLICATE",
                    matched_task_id=matched,
                    reason=f"Colisão de alias com `{matched}`.",
                )
            )
            continue

        # Token Jaccard similarity deduplication against existing task titles
        g_tokens = _normalize_tokens(title)
        best_match: str | None = None
        best_score = 0.0
        for tid in sorted(task_tokens):
            t_toks = task_tokens[tid]
            if not g_tokens or not t_toks:
                continue
            overlap = len(g_tokens & t_toks)
            union = len(g_tokens | t_toks)
            score = overlap / union
            if score > best_score:
                best_score = score
                best_match = tid

        if best_match is not None and best_score >= 0.55:
            evaluated.append(
                GapEvaluated(
                    id=gid,
                    title=title,
                    priority=priority,
                    source=source,
                    related_to=related_to,
                    status="DUPLICATE",
                    matched_task_id=best_match,
                    reason=f"Sobreposição lexical ({best_score:.2f}) com `{best_match}` — rever antes de promover.",
                )
            )
        else:
            evaluated.append(
                GapEvaluated(
                    id=gid,
                    title=title,
                    priority=priority,
                    source=source,
                    related_to=related_to,
                    status="UNIQUE",
                    matched_task_id=None,
                    reason="Sem duplicata detectada no registo oficial (elegível para promoção futura).",
                )
            )

    evaluated.sort(key=lambda g: (0 if g.status == "UNIQUE" else 1, PRIORITY_RANK[g.priority], g.id))
    return tuple(evaluated)


def _compute_downstream_impact(
    reopened_ids: list[str],
    all_ids: list[str],
    deps: dict[str, tuple[str, ...]],
) -> dict[str, tuple[str, ...]]:
    dependents: dict[str, list[str]] = {n: [] for n in all_ids}
    for node in all_ids:
        for dep in deps[node]:
            dependents[dep].append(node)

    impacted: dict[str, set[str]] = {n: set() for n in all_ids}
    for rid in reopened_ids:
        seen: set[str] = set()
        queue: deque[str] = deque(dependents[rid])
        while queue:
            cur = queue.popleft()
            if cur in seen:
                continue
            seen.add(cur)
            impacted[cur].add(rid)
            queue.extend(dependents[cur])
    return {n: tuple(sorted(impacted[n])) for n in all_ids}


def _compute_unlock_counts(
    all_ids: list[str],
    deps: dict[str, tuple[str, ...]],
    states: dict[str, str],
) -> dict[str, tuple[int, int]]:
    """Return (direct_unlock_count, transitive_unlock_count) excluding CONCLUIDA dependents."""
    dependents: dict[str, list[str]] = {n: [] for n in all_ids}
    for node in all_ids:
        for dep in deps[node]:
            dependents[dep].append(node)

    result: dict[str, tuple[int, int]] = {}
    for node in all_ids:
        direct = sum(1 for child in dependents[node] if states[child] != "CONCLUIDA")
        visited: set[str] = set()
        queue: deque[str] = deque(dependents[node])
        while queue:
            cur = queue.popleft()
            if cur in visited:
                continue
            visited.add(cur)
            queue.extend(dependents[cur])
        transitive = sum(1 for desc in visited if states[desc] != "CONCLUIDA")
        result[node] = (direct, transitive)
    return result


def _parse_strategic_profile(
    raw_profile: Any,
    priority: str,
    tid: str,
) -> tuple[int, int, int, bool]:
    if raw_profile is None:
        defaults = DEFAULT_STRATEGIC_BY_PRIORITY[priority]
        return (defaults["operational_impact"], defaults["risk"], defaults["effort"], True)
    if not isinstance(raw_profile, dict):
        raise ManifestError(f"{tid}: 'strategic_profile' deve ser um objecto JSON.")
    parsed: dict[str, int] = {}
    for field in ("operational_impact", "risk", "effort"):
        val = raw_profile.get(field)
        if isinstance(val, bool) or not isinstance(val, int) or not (1 <= val <= 5):
            raise ManifestError(f"{tid}.strategic_profile.{field}: esperado inteiro entre 1 e 5.")
        parsed[field] = val
    return (parsed["operational_impact"], parsed["risk"], parsed["effort"], False)


def _compute_strategic_breakdown(
    *,
    operational_impact: int,
    risk: int,
    effort: int,
    is_defaulted: bool,
    unlocked_direct: int,
    unlocked_transitive: int,
    parallel_peers: tuple[str, ...],
    parallel_safe: bool,
) -> StrategicBreakdown:
    impact_pts = round((operational_impact / 5.0) * STRATEGIC_WEIGHTS["operational_impact"], 2)
    risk_pts = round((risk / 5.0) * STRATEGIC_WEIGHTS["risk"], 2)
    unlock_ratio = min(unlocked_transitive, MAX_UNLOCK_SATURATION) / float(MAX_UNLOCK_SATURATION)
    unlock_pts = round(unlock_ratio * STRATEGIC_WEIGHTS["unlocks"], 2)
    effort_roi_pts = round(((6 - effort) / 5.0) * STRATEGIC_WEIGHTS["effort_roi"], 2)
    parallel_pts = STRATEGIC_WEIGHTS["parallelism"] if parallel_safe else 0.0
    total = round(impact_pts + risk_pts + unlock_pts + effort_roi_pts + parallel_pts, 2)
    return StrategicBreakdown(
        operational_impact=operational_impact,
        risk=risk,
        effort=effort,
        unlocked_direct=unlocked_direct,
        unlocked_transitive=unlocked_transitive,
        parallel_peers=parallel_peers,
        parallel_safe=parallel_safe,
        impact_pts=impact_pts,
        risk_pts=risk_pts,
        unlock_pts=unlock_pts,
        effort_roi_pts=effort_roi_pts,
        parallel_pts=parallel_pts,
        total_score=total,
        is_defaulted=is_defaulted,
    )


def _strategic_sort_key(task: TaskComputed) -> tuple[Any, ...]:
    return (
        -task.strategic.total_score,
        -task.strategic.unlocked_transitive,
        PRIORITY_RANK[task.priority],
        -task.strategic.operational_impact,
        task.strategic.effort,
        task.id,
    )


def validate_and_build_plan(manifest: dict[str, Any], source_path: str) -> ExecutionPlan:
    """Validate schema, invariants, DAG acyclicity, and compute derived execution plan."""
    schema_version = _require_non_empty_str(manifest, "schema_version", "manifest")
    reference_date = _require_non_empty_str(manifest, "reference_date", "manifest")
    raw_tasks = manifest.get("tasks")
    if not isinstance(raw_tasks, list) or not raw_tasks:
        raise ManifestError("'tasks' deve ser uma lista não vazia.")

    # First pass: validate scalar fields, IDs, aliases, and weighted criteria
    prelim: dict[str, dict[str, Any]] = {}
    seen_aliases: set[str] = set()
    ordered_ids: list[str] = []

    for idx, item in enumerate(raw_tasks):
        if not isinstance(item, dict):
            raise ManifestError(f"tasks[{idx}] deve ser objecto.")
        tid = _require_non_empty_str(item, "id", f"tasks[{idx}]")
        if tid in prelim:
            raise ManifestError(f"ID de tarefa duplicado detectado: '{tid}'.")
        alias_raw = item.get("alias")
        alias: str | None = None
        if alias_raw is not None:
            if not isinstance(alias_raw, str) or not alias_raw.strip():
                raise ManifestError(f"{tid}: 'alias' deve ser string não vazia quando fornecido.")
            alias = alias_raw.strip()
            if alias in seen_aliases:
                raise ManifestError(f"{tid}: alias duplicado '{alias}'.")
            seen_aliases.add(alias)

        title = _require_non_empty_str(item, "title", tid)
        priority = _require_non_empty_str(item, "priority", tid)
        if priority not in VALID_PRIORITIES_SET:
            raise ManifestError(f"{tid}: prioridade inválida '{priority}'.")
        owner = _require_non_empty_str(item, "owner", tid)
        if owner not in VALID_OWNERS_SET:
            raise ManifestError(f"{tid}: responsável inválido '{owner}'.")
        state = _require_non_empty_str(item, "state", tid)
        if state not in VALID_STATES_SET:
            raise ManifestError(f"{tid}: estado inválido '{state}'.")
        operational_required = item.get("operational_required")
        if not isinstance(operational_required, bool):
            raise ManifestError(f"{tid}: 'operational_required' deve ser booleano.")
        approved_raw = item.get("approved_for_autopilot", False)
        if not isinstance(approved_raw, bool):
            raise ManifestError(f"{tid}: 'approved_for_autopilot' deve ser booleano.")

        deps_raw = item.get("depends_on", [])
        if not isinstance(deps_raw, list) or not all(isinstance(d, str) and d.strip() for d in deps_raw):
            raise ManifestError(f"{tid}: 'depends_on' deve ser lista de IDs string.")
        if len(set(deps_raw)) != len(deps_raw):
            raise ManifestError(f"{tid}: 'depends_on' contém duplicatas.")
        if tid in deps_raw:
            raise ManifestError(f"{tid}: auto-dependência circular detectada ({tid} -> {tid}).")

        blockers_raw = item.get("human_blockers", [])
        if not isinstance(blockers_raw, list) or not all(
            isinstance(b, str) and b.strip() for b in blockers_raw
        ):
            raise ManifestError(f"{tid}: 'human_blockers' deve ser lista de strings não vazias.")

        completion_criterion = _require_non_empty_str(item, "completion_criterion", tid)
        next_step = _require_non_empty_str(item, "next_step", tid)
        regression_note_raw = item.get("regression_note")
        regression_note: str | None = None
        if regression_note_raw is not None:
            if not isinstance(regression_note_raw, str) or not regression_note_raw.strip():
                raise ManifestError(f"{tid}: 'regression_note' deve ser string não vazia.")
            regression_note = regression_note_raw.strip()

        execution_domain_raw = item.get("execution_domain")
        if execution_domain_raw is None:
            execution_domain = tid.lower()
        else:
            if not isinstance(execution_domain_raw, str) or not execution_domain_raw.strip():
                raise ManifestError(f"{tid}: 'execution_domain' deve ser string não vazia.")
            execution_domain = execution_domain_raw.strip().lower()

        strat_impact, strat_risk, strat_effort, strat_defaulted = _parse_strategic_profile(
            item.get("strategic_profile"), priority, tid
        )

        raw_slices = item.get("local_work_slices", [])
        if raw_slices is None:
            raw_slices = []
        if not isinstance(raw_slices, list):
            raise ManifestError(f"{tid}: 'local_work_slices' deve ser uma lista.")

        impl_pct = _compute_weighted_pct(item.get("implementation_criteria"), tid, "implementation_criteria")
        val_pct = _compute_weighted_pct(item.get("validation_criteria"), tid, "validation_criteria")

        prelim[tid] = {
            "id": tid,
            "alias": alias,
            "title": title,
            "priority": priority,
            "owner": owner,
            "state": state,
            "operational_required": operational_required,
            "depends_on": tuple(d.strip() for d in deps_raw),
            "human_blockers": tuple(b.strip() for b in blockers_raw),
            "implementation_pct": impl_pct,
            "validation_pct": val_pct,
            "completion_criterion": completion_criterion,
            "next_step": next_step,
            "regression_note": regression_note,
            "execution_domain": execution_domain,
            "strat_impact": strat_impact,
            "strat_risk": strat_risk,
            "strat_effort": strat_effort,
            "strat_defaulted": strat_defaulted,
            "raw_slices": raw_slices,
            "approved_for_autopilot": approved_raw,
        }
        ordered_ids.append(tid)

    # Second pass: check dependency existence and DAG acyclicity
    deps_map: dict[str, tuple[str, ...]] = {}
    states_map: dict[str, str] = {}
    for tid, data in prelim.items():
        for dep in data["depends_on"]:
            if dep not in prelim:
                raise ManifestError(f"{tid}: dependência inexistente '{dep}'.")
        deps_map[tid] = data["depends_on"]
        states_map[tid] = data["state"]

    sorted_ids = sorted(ordered_ids)
    topo_order = _topological_sort(sorted_ids, deps_map)

    reopened_ids = sorted(tid for tid, data in prelim.items() if data["state"] == "REABERTA")
    downstream_impact = _compute_downstream_impact(reopened_ids, sorted_ids, deps_map)
    unlock_counts = _compute_unlock_counts(sorted_ids, deps_map, states_map)

    # Preliminary eligibility pass (to compute true parallel peers among eligible tasks)
    eligibility_prelim: dict[str, tuple[bool, bool, tuple[str, ...], str, tuple[str, ...]]] = {}
    for tid in sorted_ids:
        d = prelim[tid]
        state = d["state"]
        impl_pct = d["implementation_pct"]
        val_pct = d["validation_pct"]
        human_blockers = d["human_blockers"]
        unmet_deps = tuple(dep for dep in d["depends_on"] if prelim[dep]["state"] not in SATISFIED_DEP_STATES)
        impacted_by = downstream_impact[tid]

        if human_blockers or state == "BLOQUEADA_HUMANO" or unmet_deps or impacted_by:
            op_readiness = "BLOQUEADA"
        elif d["operational_required"]:
            if state in {"VALIDADA_REAL", "CONCLUIDA"} and impl_pct == 100 and val_pct == 100:
                op_readiness = "PRONTA"
            else:
                op_readiness = "PARCIAL"
        else:
            op_readiness = "PRONTA" if (impl_pct == 100 and val_pct == 100) else "PARCIAL"

        # Strict anti-inflation state invariants
        if state == "CONCLUIDA":
            if impl_pct < 100 or val_pct < 100:
                raise ManifestError(
                    f"{tid}: não pode estar CONCLUIDA com implementação={impl_pct}% ou validação={val_pct}%."
                )
            if unmet_deps:
                raise ManifestError(
                    f"{tid}: não pode estar CONCLUIDA com dependências por concluir: {list(unmet_deps)}."
                )
            if human_blockers:
                raise ManifestError(
                    f"{tid}: não pode estar CONCLUIDA enquanto existir bloqueio humano."
                )
            if d["operational_required"] and op_readiness != "PRONTA":
                raise ManifestError(
                    f"{tid}: não pode estar CONCLUIDA sem prontidão operacional PRONTA."
                )

        if state == "VALIDADA_REAL" and (human_blockers or unmet_deps):
            raise ManifestError(
                f"{tid}: não pode estar VALIDADA_REAL com bloqueios humanos ou dependências por concluir."
            )

        if state == "REABERTA" and not d["regression_note"]:
            raise ManifestError(f"{tid}: estado REABERTA exige 'regression_note' descrevendo a regressão.")

        blocked_reasons: list[str] = []
        if unmet_deps:
            blocked_reasons.append(f"Dependências não concluídas: {', '.join(unmet_deps)}")
        if human_blockers:
            blocked_reasons.append(f"Bloqueio humano: {'; '.join(human_blockers)}")
        if state == "BLOQUEADA_HUMANO" and not human_blockers:
            blocked_reasons.append("Marcada como BLOQUEADA_HUMANO (detalhar acção necessária)")
        if impacted_by:
            blocked_reasons.append(f"Impactada por regressão reaberta: {', '.join(impacted_by)}")

        is_blocked = bool(blocked_reasons)
        is_eligible = (
            not is_blocked
            and state not in {"CONCLUIDA", "REABERTA"}
            and d["owner"] != "humano"
        )
        eligibility_prelim[tid] = (is_eligible, is_blocked, tuple(blocked_reasons), op_readiness, unmet_deps)

    eligible_set = [tid for tid in sorted_ids if eligibility_prelim[tid][0]]

    # Validate local_work_slices across all tasks (globally unique IDs, acyclic depends_on_local)
    raw_slice_map: dict[str, dict[str, Any]] = {}
    slice_deps_map: dict[str, tuple[str, ...]] = {}
    slice_status_map: dict[str, str] = {}
    for tid in sorted_ids:
        d = prelim[tid]
        for idx, rs in enumerate(d["raw_slices"]):
            if not isinstance(rs, dict):
                raise ManifestError(f"{tid}.local_work_slices[{idx}] deve ser um objecto.")
            sid = _require_non_empty_str(rs, "id", f"{tid}.local_work_slices[{idx}]")
            if sid in prelim or sid in seen_aliases or sid in raw_slice_map:
                raise ManifestError(f"ID de fatia local duplicado ou colide com tarefa/alias: '{sid}'.")
            stitle = _require_non_empty_str(rs, "title", f"local_slice.{sid}")
            sstatus = _require_non_empty_str(rs, "status", f"local_slice.{sid}")
            if sstatus not in VALID_SLICE_STATUSES_SET:
                raise ManifestError(f"local_slice.{sid}: status inválido '{sstatus}'.")
            sdomain_raw = rs.get("execution_domain")
            sdomain = (
                sdomain_raw.strip().lower()
                if isinstance(sdomain_raw, str) and sdomain_raw.strip()
                else d["execution_domain"]
            )
            sdeps_raw = rs.get("depends_on_local", [])
            if not isinstance(sdeps_raw, list) or not all(isinstance(x, str) and x.strip() for x in sdeps_raw):
                raise ManifestError(f"local_slice.{sid}: 'depends_on_local' deve ser lista de IDs.")
            if len(set(sdeps_raw)) != len(sdeps_raw):
                raise ManifestError(f"local_slice.{sid}: 'depends_on_local' contém duplicatas.")
            if sid in sdeps_raw:
                raise ManifestError(f"local_slice.{sid}: auto-dependência circular detectada.")
            s_imp = rs.get("operational_impact", d["strat_impact"])
            s_rsk = rs.get("risk", d["strat_risk"])
            s_eff = rs.get("effort", d["strat_effort"])
            for fn, fv in (("operational_impact", s_imp), ("risk", s_rsk), ("effort", s_eff)):
                if isinstance(fv, bool) or not isinstance(fv, int) or not (1 <= fv <= 5):
                    raise ManifestError(f"local_slice.{sid}.{fn}: esperado inteiro entre 1 e 5.")
            s_acc = _require_non_empty_str(rs, "acceptance_criterion", f"local_slice.{sid}")
            s_next = _require_non_empty_str(rs, "next_step", f"local_slice.{sid}")
            s_blk_raw = rs.get("external_blocker")
            s_blk: str | None = None
            if s_blk_raw is not None:
                if not isinstance(s_blk_raw, str) or not s_blk_raw.strip():
                    raise ManifestError(f"local_slice.{sid}: 'external_blocker' deve ser string não vazia.")
                s_blk = s_blk_raw.strip()
            if sstatus == "BLOCKED_EXTERNAL" and not s_blk:
                raise ManifestError(f"local_slice.{sid}: BLOCKED_EXTERNAL exige 'external_blocker'.")

            s_approved_raw = rs.get("approved_for_autopilot", False)
            if not isinstance(s_approved_raw, bool):
                raise ManifestError(f"local_slice.{sid}: 'approved_for_autopilot' deve ser booleano.")

            raw_slice_map[sid] = {
                "id": sid,
                "parent_task_id": tid,
                "parent_priority": d["priority"],
                "title": stitle,
                "execution_domain": sdomain,
                "status": sstatus,
                "depends_on_local": tuple(x.strip() for x in sdeps_raw),
                "operational_impact": s_imp,
                "risk": s_rsk,
                "effort": s_eff,
                "acceptance_criterion": s_acc,
                "next_step": s_next,
                "external_blocker": s_blk,
                "approved_for_autopilot": s_approved_raw,
            }
            slice_deps_map[sid] = tuple(x.strip() for x in sdeps_raw)
            slice_status_map[sid] = sstatus

    for sid, sdeps in slice_deps_map.items():
        for sd in sdeps:
            if sd not in raw_slice_map:
                raise ManifestError(f"local_slice.{sid}: dependência local inexistente '{sd}'.")
    if slice_deps_map:
        _topological_sort(sorted(slice_deps_map.keys()), slice_deps_map)

    computed_slices_by_task: dict[str, list[LocalSliceComputed]] = {tid: [] for tid in sorted_ids}
    all_computed_slices: list[LocalSliceComputed] = []
    # Preliminary actionable slice set for parallel peer bonus across independent local slices
    prelim_actionable_slices = [
        sid
        for sid, sd in raw_slice_map.items()
        if sd["status"] == "OPEN"
        and all(slice_status_map[dep] == "DONE" for dep in sd["depends_on_local"])
    ]
    for sid in sorted(raw_slice_map):
        sd = raw_slice_map[sid]
        unmet_local = tuple(dep for dep in sd["depends_on_local"] if slice_status_map[dep] != "DONE")
        is_actionable = sd["status"] == "OPEN" and not unmet_local
        parent_u_direct, parent_u_trans = unlock_counts[sd["parent_task_id"]]
        peer_domains_distinct = any(
            raw_slice_map[other]["execution_domain"] != sd["execution_domain"]
            for other in prelim_actionable_slices
            if other != sid
        ) or any(
            prelim[etid]["execution_domain"] != sd["execution_domain"]
            for etid in eligible_set
        )
        sb = _compute_strategic_breakdown(
            operational_impact=sd["operational_impact"],
            risk=sd["risk"],
            effort=sd["effort"],
            is_defaulted=False,
            unlocked_direct=parent_u_direct,
            unlocked_transitive=parent_u_trans,
            parallel_peers=(),
            parallel_safe=(is_actionable and peer_domains_distinct),
        )
        sc = LocalSliceComputed(
            id=sd["id"],
            parent_task_id=sd["parent_task_id"],
            parent_priority=sd["parent_priority"],
            title=sd["title"],
            execution_domain=sd["execution_domain"],
            status=sd["status"],
            depends_on_local=sd["depends_on_local"],
            unmet_local_deps=unmet_local,
            operational_impact=sd["operational_impact"],
            risk=sd["risk"],
            effort=sd["effort"],
            acceptance_criterion=sd["acceptance_criterion"],
            next_step=sd["next_step"],
            external_blocker=sd["external_blocker"],
            is_actionable=is_actionable,
            strategic_score=sb.total_score,
            approved_for_autopilot=sd["approved_for_autopilot"],
        )
        computed_slices_by_task[sd["parent_task_id"]].append(sc)
        all_computed_slices.append(sc)

    actionable_slices = tuple(
        sorted(
            (s for s in all_computed_slices if s.is_actionable),
            key=lambda s: (-s.strategic_score, PRIORITY_RANK[s.parent_priority], s.effort, s.id),
        )
    )

    # Third pass: compute strategic breakdown strictly separated from eligibility
    computed_map: dict[str, TaskComputed] = {}
    for tid in sorted_ids:
        d = prelim[tid]
        is_eligible, is_blocked, blocked_reasons, op_readiness, unmet_deps = eligibility_prelim[tid]
        u_direct, u_trans = unlock_counts[tid]
        if is_eligible:
            peers = tuple(
                other
                for other in eligible_set
                if other != tid and prelim[other]["execution_domain"] != d["execution_domain"]
            )
            parallel_safe = bool(peers)
        else:
            peers = ()
            parallel_safe = False

        strategic = _compute_strategic_breakdown(
            operational_impact=d["strat_impact"],
            risk=d["strat_risk"],
            effort=d["strat_effort"],
            is_defaulted=d["strat_defaulted"],
            unlocked_direct=u_direct,
            unlocked_transitive=u_trans,
            parallel_peers=peers,
            parallel_safe=parallel_safe,
        )

        computed_map[tid] = TaskComputed(
            id=tid,
            alias=d["alias"],
            title=d["title"],
            priority=d["priority"],
            owner=d["owner"],
            state=d["state"],
            operational_required=d["operational_required"],
            depends_on=d["depends_on"],
            human_blockers=d["human_blockers"],
            implementation_pct=d["implementation_pct"],
            validation_pct=d["validation_pct"],
            operational_readiness=op_readiness,
            unmet_deps=unmet_deps,
            completion_criterion=d["completion_criterion"],
            next_step=d["next_step"],
            regression_note=d["regression_note"],
            impacted_by_reopened=downstream_impact[tid],
            is_eligible=is_eligible,
            is_blocked=is_blocked,
            blocked_reasons=blocked_reasons,
            execution_domain=d["execution_domain"],
            strategic=strategic,
            local_slices=tuple(computed_slices_by_task[tid]),
            approved_for_autopilot=d["approved_for_autopilot"],
        )

    tasks_sorted = tuple(
        sorted(computed_map.values(), key=lambda t: (PRIORITY_RANK[t.priority], t.id))
    )
    ranked_eligible = tuple(
        sorted((t for t in tasks_sorted if t.is_eligible), key=_strategic_sort_key)
    )
    eligible_ids = tuple(t.id for t in tasks_sorted if t.is_eligible)
    ranked_eligible_ids = tuple(t.id for t in ranked_eligible)

    # Combined candidate selection: whole eligible tasks AND actionable local slices
    combined_candidates: list[tuple[tuple[Any, ...], str, str]] = []
    for t in ranked_eligible:
        combined_candidates.append(
            (
                (-t.strategic.total_score, -t.strategic.unlocked_transitive, PRIORITY_RANK[t.priority], 0, t.id),
                "task",
                t.id,
            )
        )
    for s in actionable_slices:
        parent_t = computed_map[s.parent_task_id]
        combined_candidates.append(
            (
                (-s.strategic_score, -parent_t.strategic.unlocked_transitive, PRIORITY_RANK[s.parent_priority], 1, s.id),
                "local_slice",
                s.id,
            )
        )
    combined_candidates.sort(key=lambda row: row[0])
    if combined_candidates:
        selected_next_kind, selected_next_id = combined_candidates[0][1], combined_candidates[0][2]
    else:
        selected_next_kind, selected_next_id = None, None

    blocked_ids = tuple(t.id for t in tasks_sorted if t.is_blocked)
    parallel_ids = tuple(t.id for t in ranked_eligible if t.strategic.parallel_safe)

    state_counts: dict[str, int] = {s: 0 for s in VALID_STATES}
    for t in tasks_sorted:
        state_counts[t.state] += 1

    gaps = _evaluate_gaps(manifest.get("candidate_gaps"), computed_map)

    return ExecutionPlan(
        schema_version=schema_version,
        reference_date=reference_date,
        source_path=source_path,
        tasks=tasks_sorted,
        topo_order=topo_order,
        eligible_ids=eligible_ids,
        ranked_eligible_ids=ranked_eligible_ids,
        selected_next_id=selected_next_id,
        selected_next_kind=selected_next_kind,
        actionable_slices=actionable_slices,
        local_slices_total=len(all_computed_slices),
        local_slices_done=sum(1 for s in all_computed_slices if s.status == "DONE"),
        blocked_ids=blocked_ids,
        parallel_ids=parallel_ids,
        reopened_ids=tuple(reopened_ids),
        gaps=gaps,
        state_counts=state_counts,
    )


def build_selection_report(plan: ExecutionPlan) -> dict[str, Any]:
    """Build explicit strategic selection report separating operational blocking from local phase actionability."""
    task_by_id = {t.id: t for t in plan.tasks}
    slice_by_id = {s.id: s for t in plan.tasks for s in t.local_slices}

    def _task_entry(t: TaskComputed) -> dict[str, Any]:
        return {
            "kind": "task",
            "id": t.id,
            "parent_task_id": t.id,
            "title": t.title,
            "priority": t.priority,
            "state": t.state,
            "execution_domain": t.execution_domain,
            "strategic_score": t.strategic.total_score,
            "factors": {
                "operational_impact": t.strategic.operational_impact,
                "risk": t.strategic.risk,
                "effort": t.strategic.effort,
                "unlocked_direct": t.strategic.unlocked_direct,
                "unlocked_transitive": t.strategic.unlocked_transitive,
                "parallel_safe": t.strategic.parallel_safe,
                "parallel_peers": list(t.strategic.parallel_peers),
                "impact_pts": t.strategic.impact_pts,
                "risk_pts": t.strategic.risk_pts,
                "unlock_pts": t.strategic.unlock_pts,
                "effort_roi_pts": t.strategic.effort_roi_pts,
                "parallel_pts": t.strategic.parallel_pts,
            },
            "approved_for_autopilot": t.approved_for_autopilot,
            "next_step": t.next_step,
        }

    def _slice_entry(s: LocalSliceComputed) -> dict[str, Any]:
        parent = task_by_id[s.parent_task_id]
        return {
            "kind": "local_slice",
            "id": s.id,
            "parent_task_id": s.parent_task_id,
            "title": s.title,
            "priority": s.parent_priority,
            "state": f"SLICE_{s.status}",
            "parent_state": parent.state,
            "execution_domain": s.execution_domain,
            "strategic_score": s.strategic_score,
            "factors": {
                "operational_impact": s.operational_impact,
                "risk": s.risk,
                "effort": s.effort,
                "unlocked_direct": parent.strategic.unlocked_direct,
                "unlocked_transitive": parent.strategic.unlocked_transitive,
            },
            "approved_for_autopilot": s.approved_for_autopilot,
            "acceptance_criterion": s.acceptance_criterion,
            "next_step": s.next_step,
        }

    combined: list[dict[str, Any]] = [_task_entry(task_by_id[tid]) for tid in plan.ranked_eligible_ids]
    combined += [_slice_entry(s) for s in plan.actionable_slices]
    combined.sort(
        key=lambda e: (
            -float(e["strategic_score"]),
            -int(e["factors"]["unlocked_transitive"]),
            PRIORITY_RANK[e["priority"]],
            0 if e["kind"] == "task" else 1,
            e["id"],
        )
    )

    selected_entry = combined[0] if combined else None
    rejected_eligible: list[dict[str, Any]] = []
    for alt in combined[1:]:
        delta = round(float(selected_entry["strategic_score"]) - float(alt["strategic_score"]), 2) if selected_entry else 0.0
        item = dict(alt)
        item["score_delta_vs_selected"] = delta
        item["rejection_reason"] = (
            f"Acionável, mas pontuação estratégica inferior ({alt['strategic_score']:.2f} vs "
            f"{selected_entry['strategic_score']:.2f}; Δ={delta:.2f}) face a `{selected_entry['id']}`."
            if selected_entry
            else "Sem item seleccionado."
        )
        rejected_eligible.append(item)

    blocked_summary = [
        {
            "id": t.id,
            "priority": t.priority,
            "state": t.state,
            "strategic_score_if_unblocked": t.strategic.total_score,
            "has_open_local_slices": any(s.is_actionable for s in t.local_slices),
            "blocked_reasons": list(t.blocked_reasons),
        }
        for t in (task_by_id[bid] for bid in plan.blocked_ids)
    ]

    autopilot_candidates = [e for e in combined if e["approved_for_autopilot"]]
    autopilot_next = autopilot_candidates[0] if autopilot_candidates else None

    return {
        "schema_version": plan.schema_version,
        "reference_date": plan.reference_date,
        "execution_mode": "SESSION_ACTIVE_ONLY_NO_DAEMON",
        "weights": dict(STRATEGIC_WEIGHTS),
        "blocked_operational_count": len(plan.blocked_ids),
        "actionable_local_slices_count": len(plan.actionable_slices),
        "state_counts": dict(plan.state_counts),
        "selected": selected_entry,
        "autopilot_next": autopilot_next,
        "autopilot_approved_count": len(autopilot_candidates),
        "ranked_eligible": combined,
        "rejected_eligible": rejected_eligible,
        "blocked": blocked_summary,
    }


def render_execution_index(plan: ExecutionPlan) -> str:
    """Render deterministic Markdown execution index from validated plan."""
    task_by_id = {t.id: t for t in plan.tasks}
    lines: list[str] = [
        "# SINSE 2.0 — Índice Operacional de Execução",
        "",
        "<!-- GENERATED FILE — DO NOT EDIT MANUALLY -->",
        f"<!-- SOURCE: {plan.source_path} | SCHEMA: {plan.schema_version} | DATE: {plan.reference_date} -->",
        "",
        f"> **Ficheiro gerado automaticamente** por `python3 scripts/build_execution_index.py` a partir da fonte oficial `{plan.source_path}`.",
        "> **Regra:** Nunca editar este índice manualmente. Actualizar critérios, estados ou dependências no manifesto JSON da fonte oficial e regenerar.",
        "> **Protocolo de sessão:** Ver `docs/AGENT_EXECUTION_PROTOCOL.md`.",
        "",
        "---",
        "",
        "## Resumo de Estado",
        "",
        f"- **Total de tarefas:** {len(plan.tasks)}",
        f"- **Tarefas elegíveis integrais (prontas de ponta a ponta):** {len(plan.eligible_ids)}",
        f"- **Fatias locais acionáveis (`local_work_slices` OPEN sem bloqueio local):** {len(plan.actionable_slices)} (total declaradas: {plan.local_slices_total}, concluídas: {plan.local_slices_done})",
        f"- **Tarefas bloqueadas operacionalmente (não podem ir a `CONCLUIDA`/`VALIDADA_REAL`):** {len(plan.blocked_ids)} *(inclui `BLOQUEADA_HUMANO` + tarefas `IMPLEMENTADA`/`VALIDADA_LOCALMENTE` com dependências/validações externas pendentes)*",
        f"- **Reabertas por regressão (`REABERTA`):** {len(plan.reopened_ids)}",
        f"- **Concluídas (`CONCLUIDA`):** {plan.state_counts['CONCLUIDA']}",
        f"- **Validadas em ambiente real (`VALIDADA_REAL`):** {plan.state_counts['VALIDADA_REAL']}",
        "",
        "| Estado | Contagem |",
        "| :--- | :---: |",
    ]
    for state in VALID_STATES:
        lines.append(f"| `{state}` | {plan.state_counts[state]} |")

    lines += [
        "",
        "---",
        "",
        "## Selecção Estratégica Automática (Elegibilidade ≠ Prioridade Estratégica)",
        "",
        "> **Nota operacional:** A selecção automática abaixo aplica-se apenas quando um agente está activo em sessão. **Não** existe daemon nem agendamento persistente em segundo plano neste repositório.",
        "> **Separação fase vs tarefa inteira:** Uma tarefa bloqueada operacionalmente (ex.: à espera de PG16) **continua bloqueada** para `CONCLUIDA`/`VALIDADA_REAL`, mas as suas `local_work_slices` independentes permanecem acionáveis pelo selector.",
        "> **Fórmula determinística (máx. 100 pts):** `impacto operacional (30)` + `risco (20)` + `desbloqueios DAG transitivos, saturação 6 (25)` + `ROI de esforço (15)` + `paralelismo seguro sem conflito de domínio (10)`.",
        "",
    ]
    sel_report = build_selection_report(plan)
    sel = sel_report["selected"]
    ap_next = sel_report["autopilot_next"]
    if ap_next is None:
        lines.append("- **Fila Piloto Automático (`approved_for_autopilot: true`):** nenhum item acionável aprovado.")
    else:
        lines.append(
            f"- **Fila Piloto Automático (`approved_for_autopilot: true`):** `{ap_next['id']}` (`{ap_next['kind']}`, score **`{ap_next['strategic_score']:.2f}`**) — {ap_next['title']}"
        )
    if sel is None:
        lines.append("- **Próximo item seleccionado:** nenhum (sem tarefas integrais elegíveis nem fatias locais acionáveis).")
    else:
        lines += [
            f"- **Próximo item seleccionado:** `{sel['id']}` (`{sel['kind']}`, `{sel['priority']}`, score **`{sel['strategic_score']:.2f}`**) — {sel['title']}",
            f"- **Próximo passo:** {sel['next_step']}",
            "",
            "| Ordem | ID | Tipo | Tarefa Mãe | Prio | Domínio | Score | Estado |",
            "| :---: | :--- | :---: | :--- | :---: | :--- | :---: | :--- |",
        ]
        for rank_idx, entry in enumerate(sel_report["ranked_eligible"], start=1):
            lines.append(
                f"| {rank_idx} | `{entry['id']}` | `{entry['kind']}` | `{entry['parent_task_id']}` | "
                f"`{entry['priority']}` | `{entry['execution_domain']}` | "
                f"**{entry['strategic_score']:.2f}** | `{entry['state']}` |"
            )

    lines += [
        "",
        "---",
        "",
        "## Fatias Locais Independentes (`local_work_slices`)",
        "",
    ]
    all_slices = [s for t in plan.tasks for s in t.local_slices]
    if not all_slices:
        lines.append("- Nenhuma fatia local declarada.")
    else:
        lines += [
            "| Slice ID | Tarefa | Domínio | Estado | Acionável? | Score | Critério de Aceitação / Bloqueio |",
            "| :--- | :--- | :--- | :--- | :---: | :---: | :--- |",
        ]
        for s in sorted(all_slices, key=lambda x: (0 if x.is_actionable else 1, -x.strategic_score, x.id)):
            note = s.external_blocker if s.status == "BLOCKED_EXTERNAL" and s.external_blocker else s.acceptance_criterion
            lines.append(
                f"| `{s.id}` | `{s.parent_task_id}` | `{s.execution_domain}` | `{s.status}` | "
                f"{'SIM' if s.is_actionable else 'NÃO'} | `{s.strategic_score:.2f}` | {note.replace('|', '/')} |"
            )

    lines += [
        "",
        "---",
        "",
        "## Próximas Tarefas Elegíveis (Ordem Estratégica)",
        "",
    ]
    if not plan.ranked_eligible_ids:
        lines.append("- Nenhuma tarefa elegível sem bloqueios neste momento.")
    else:
        for tid in plan.ranked_eligible_ids:
            t = task_by_id[tid]
            alias_txt = f" (`{t.alias}`)" if t.alias else ""
            lines += [
                f"### {t.id}{alias_txt} — {t.title}",
                f"- **Prioridade:** `{t.priority}` | **Score Estratégico:** `{t.strategic.total_score:.2f}` | **Domínio:** `{t.execution_domain}` | **Responsável:** `{t.owner}` | **Estado:** `{t.state}`",
                f"- **Indicadores:** Implementação `{t.implementation_pct}%` · Validação `{t.validation_pct}%` · Prontidão `{t.operational_readiness}`",
                f"- **Desbloqueios DAG:** {t.strategic.unlocked_direct} directos / {t.strategic.unlocked_transitive} transitivos",
                f"- **Dependências:** {', '.join(f'`{d}`' for d in t.depends_on) if t.depends_on else 'nenhuma'}",
                f"- **Critério de conclusão:** {t.completion_criterion}",
                f"- **Próximo passo:** {t.next_step}",
                "",
            ]

    lines += [
        "---",
        "",
        "## Trabalho Paralelo Independente",
        "",
    ]
    if len(plan.parallel_ids) <= 1:
        lines.append("- Sem múltiplas tarefas elegíveis em domínios distintos para paralelizar neste ciclo.")
    else:
        lines.append(
            "Estas tarefas elegíveis não possuem dependências entre si nem partilham `execution_domain` — podem avançar em paralelo:"
        )
        lines.append("")
        for tid in plan.parallel_ids:
            t = task_by_id[tid]
            lines.append(
                f"- `{t.id}` (`{t.priority}`, domínio `{t.execution_domain}`, score `{t.strategic.total_score:.2f}`) — {t.title}"
            )
    lines.append("")

    lines += [
        "---",
        "",
        "## Regressões e Tarefas Reabertas (`REABERTA`)",
        "",
    ]
    if not plan.reopened_ids:
        lines.append("- Nenhuma tarefa em estado `REABERTA`.")
    else:
        for rid in plan.reopened_ids:
            t = task_by_id[rid]
            lines.append(f"- `{t.id}` — {t.title}: {t.regression_note}")
        impacted = [t for t in plan.tasks if t.impacted_by_reopened]
        if impacted:
            lines.append("")
            lines.append("**Dependentes impactadas:**")
            for t in impacted:
                lines.append(
                    f"- `{t.id}` ← reaberta(s): {', '.join(f'`{r}`' for r in t.impacted_by_reopened)}"
                )
    lines.append("")

    lines += [
        "---",
        "",
        "## Tarefas Bloqueadas (Dependência, Humano ou Regressão)",
        "",
        "| ID | Prioridade | Dono | Estado | Impl. | Val. | Prontidão | Causa do Bloqueio | Próximo Passo |",
        "| :--- | :---: | :---: | :--- | :---: | :---: | :---: | :--- | :--- |",
    ]
    if not plan.blocked_ids:
        lines.append("| — | — | — | — | — | — | — | Nenhum bloqueio activo | — |")
    else:
        for tid in plan.blocked_ids:
            t = task_by_id[tid]
            reason = " · ".join(t.blocked_reasons).replace("|", "/")
            next_step = t.next_step.replace("|", "/")
            lines.append(
                f"| `{t.id}` | `{t.priority}` | `{t.owner}` | `{t.state}` | "
                f"`{t.implementation_pct}%` | `{t.validation_pct}%` | `{t.operational_readiness}` | "
                f"{reason} | {next_step} |"
            )

    lines += [
        "",
        "---",
        "",
        "## Tabela Completa de Tópicos (Ordem por Prioridade e ID)",
        "",
        "| ID | Alias | Título | Prio | Dono | Estado | Impl. | Val. | Prontidão | Dependências |",
        "| :--- | :--- | :--- | :---: | :---: | :--- | :---: | :---: | :---: | :--- |",
    ]
    for t in plan.tasks:
        alias = f"`{t.alias}`" if t.alias else "—"
        deps_txt = ", ".join(f"`{d}`" for d in t.depends_on) if t.depends_on else "—"
        lines.append(
            f"| `{t.id}` | {alias} | {t.title} | `{t.priority}` | `{t.owner}` | `{t.state}` | "
            f"`{t.implementation_pct}%` | `{t.validation_pct}%` | `{t.operational_readiness}` | {deps_txt} |"
        )

    lines += [
        "",
        "---",
        "",
        "## Lacunas Candidatas e Deduplicação",
        "",
    ]
    if not plan.gaps:
        lines.append("- Nenhuma lacuna candidata registada.")
    else:
        lines += [
            "| ID | Prioridade | Classificação | Correspondência | Origem | Título e Justificação |",
            "| :--- | :---: | :---: | :---: | :--- | :--- |",
        ]
        for g in plan.gaps:
            match_txt = f"`{g.matched_task_id}`" if g.matched_task_id else "—"
            lines.append(
                f"| `{g.id}` | `{g.priority}` | `{g.status}` | {match_txt} | `{g.source}` | {g.title} — {g.reason} |"
            )

    lines += [
        "",
        "---",
        "",
        "## Ordem Topológica (DAG Acíclico Verificado)",
        "",
        "```text",
        " -> ".join(plan.topo_order),
        "```",
        "",
    ]
    return "\n".join(lines)


def _canonical_source_label(register_path: Path) -> str:
    resolved = register_path.resolve()
    repo_root = Path(__file__).resolve().parents[1]
    try:
        return resolved.relative_to(repo_root).as_posix()
    except ValueError:
        return register_path.name


def build_index(register_path: Path, index_path: Path, check_only: bool) -> int:
    if not register_path.exists():
        print(f"ERROR: ficheiro oficial não encontrado: {register_path}", file=sys.stderr)
        return 1
    try:
        manifest = extract_manifest_from_markdown(register_path.read_text(encoding="utf-8"))
        plan = validate_and_build_plan(manifest, _canonical_source_label(register_path))
    except ManifestError as exc:
        print(f"ERROR: manifesto inválido em {register_path}: {exc}", file=sys.stderr)
        return 1

    rendered = render_execution_index(plan)
    if check_only:
        if not index_path.exists():
            print(
                f"ERROR: {index_path} não existe. Execute: python3 scripts/build_execution_index.py",
                file=sys.stderr,
            )
            return 1
        current = index_path.read_text(encoding="utf-8")
        if current != rendered:
            print(
                f"ERROR: {index_path} está dessincronizado face a {register_path}. "
                "Regenere com: python3 scripts/build_execution_index.py",
                file=sys.stderr,
            )
            return 1
        print(
            f"OK: {index_path} sincronizado ({len(plan.tasks)} tarefas, "
            f"{len(plan.eligible_ids)} elegíveis, {len(plan.blocked_ids)} bloqueadas, "
            f"{len(plan.reopened_ids)} reabertas, 0 ciclos)."
        )
        return 0

    index_path.parent.mkdir(parents=True, exist_ok=True)
    index_path.write_text(rendered, encoding="utf-8")
    print(
        f"GENERATED: {index_path} ({len(plan.tasks)} tarefas, "
        f"{len(plan.eligible_ids)} elegíveis, {len(plan.blocked_ids)} bloqueadas, "
        f"{len(plan.reopened_ids)} reabertas, {len(plan.gaps)} lacunas candidatas)."
    )
    return 0


def select_next(register_path: Path, output_format: str) -> int:
    if not register_path.exists():
        print(f"ERROR: ficheiro oficial não encontrado: {register_path}", file=sys.stderr)
        return 1
    try:
        manifest = extract_manifest_from_markdown(register_path.read_text(encoding="utf-8"))
        plan = validate_and_build_plan(manifest, _canonical_source_label(register_path))
    except ManifestError as exc:
        print(f"ERROR: manifesto inválido em {register_path}: {exc}", file=sys.stderr)
        return 1

    report = build_selection_report(plan)
    if output_format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    sel = report["selected"]
    if sel is None:
        print("SELECTED: NONE (sem tarefas elegíveis nem fatias locais acionáveis)")
    else:
        f = sel["factors"]
        print(
            f"SELECTED: {sel['id']} (kind={sel['kind']}, parent={sel['parent_task_id']}, "
            f"{sel['priority']}, score={sel['strategic_score']:.2f}, "
            f"impact={f['operational_impact']}/5, risk={f['risk']}/5, effort={f['effort']}/5, "
            f"unlocks={f['unlocked_direct']}/{f['unlocked_transitive']})"
        )
        print(f"NEXT_STEP: {sel['next_step']}")
    for alt in report["rejected_eligible"]:
        print(f"REJECTED_ACTIONABLE: {alt['id']} ({alt['rejection_reason']})")
    print(
        f"BLOCKED_OPERATIONAL_COUNT: {report['blocked_operational_count']} "
        f"(ACTIONABLE_LOCAL_SLICES: {report['actionable_local_slices_count']})"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida o manifesto JSON de docs/TECHNOLOGY_DEBT_REGISTER.md e gera docs/EXECUTION_INDEX.md."
    )
    parser.add_argument("--register", type=Path, default=DEFAULT_REGISTER)
    parser.add_argument("--output", type=Path, default=DEFAULT_INDEX)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Não escreve ficheiros; falha (exit 1) se o índice divergir ou o manifesto for inválido.",
    )
    parser.add_argument(
        "--select-next",
        action="store_true",
        help="Selecciona deterministicamente a próxima tarefa elegível com base na pontuação estratégica.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Formato de saída para --select-next.",
    )
    args = parser.parse_args(argv)
    if args.select_next:
        return select_next(args.register, args.format)
    return build_index(args.register, args.output, args.check)


if __name__ == "__main__":
    raise SystemExit(main())
