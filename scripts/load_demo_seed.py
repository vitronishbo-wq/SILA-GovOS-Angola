#!/usr/bin/env python3
"""Idempotent loader & validator for fixtures/seed_angola_demo.json (demo environment only).

Safety rules:
- Default mode is --mode dry-run (read-only local contract validation).
- --mode api requires explicit --confirm-demo and --api-url.
- Refuses to execute in production (APP_ENV=production or ENV=production) without explicit --allow-production-demo.
- Never prints secrets, passwords, or session cookies.
- Uses Python stdlib only (no extra dependencies).
"""
from __future__ import annotations

import argparse
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.domain import (  # noqa: E402
    ALLOWED_ENTITY_TYPES,
    CORRELATION_RULE_VERSION,
    assert_no_pii_attributes,
    correlate_metadata,
    validate_metadata_payload,
)

DEFAULT_FIXTURE = ROOT / "fixtures" / "seed_angola_demo.json"
REQUIRED_RECORD_KEYS = ("recordKey", "entityType", "entityRef", "provenance", "sourceRef")
API_PAYLOAD_KEYS = (
    "recordKey",
    "entityType",
    "entityRef",
    "provenance",
    "sourceRef",
    "windowStart",
    "windowEnd",
    "tags",
    "attributes",
)


def load_and_validate_fixture(fixture_path: Path) -> list[dict[str, Any]]:
    raw = json.loads(fixture_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not raw.get("meta", {}).get("synthetic"):
        raise ValueError("Fixture deve declarar meta.synthetic = true.")
    records = raw.get("records")
    if not isinstance(records, list) or len(records) != 8:
        raise ValueError("Fixture de demonstração deve conter exactamente 8 registos sintéticos.")

    counts: dict[str, int] = {t: 0 for t in sorted(ALLOWED_ENTITY_TYPES)}
    for idx, rec in enumerate(records, 1):
        if not isinstance(rec, dict):
            raise ValueError(f"Registo #{idx} inválido.")
        for req in REQUIRED_RECORD_KEYS:
            val = rec.get(req)
            if not isinstance(val, str) or len(val.strip()) < 2:
                raise ValueError(f"Registo #{idx}: campo obrigatório inválido '{req}'.")
        norm_type, sanitized_attrs = validate_metadata_payload(rec["entityType"], rec.get("attributes") or {})
        assert_no_pii_attributes(sanitized_attrs)
        counts[norm_type] = counts.get(norm_type, 0) + 1
        revision = rec.get("demoRevision")
        if revision is not None:
            if not isinstance(revision, dict):
                raise ValueError(f"Registo #{idx}: demoRevision deve ser objecto.")
            validate_metadata_payload(norm_type, revision.get("attributes") or {})
            assert_no_pii_attributes(revision.get("attributes") or {})

    if any(count != 2 for count in counts.values()):
        raise ValueError(f"Distribuição desequilibrada por entityType: {counts} (esperado 2 de cada).")
    return records


def run_dry_run(records: list[dict[str, Any]]) -> dict[str, Any]:
    simulated: list[dict[str, Any]] = []
    for idx, rec in enumerate(records, 1):
        item = {k: rec.get(k) for k in API_PAYLOAD_KEYS}
        item["id"] = f"dry-run-{idx:02d}"
        item["archived"] = bool(rec.get("demoArchiveAfterCreate", False))
        simulated.append(item)

    summary = {}
    for entity_type in sorted(ALLOWED_ENTITY_TYPES):
        res = correlate_metadata(
            simulated,
            {"entityType": entity_type, "ruleVersion": CORRELATION_RULE_VERSION, "maxResults": 25},
        )
        summary[entity_type] = {
            "evaluated_records": res["evaluated_records"],
            "total_matches": res["total_matches"],
            "rule_ids": sorted({m["rule_id"] for m in res["matches"]}),
        }
    return summary


class DemoApiClient:
    def __init__(self, base_url: str) -> None:
        self._base = base_url.rstrip("/")
        self._cookies = http.cookiejar.CookieJar()
        self._opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self._cookies))

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        url = f"{self._base}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={
                "Content-Type": "application/json",
                "X-Requested-With": "SINSE-Client",
                "Origin": self._base,
            },
        )
        try:
            with self._opener.open(req, timeout=15) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = {"error": f"HTTP {exc.code}"}
            return exc.code, parsed


def ensure_demo_safety(mode: str, confirm_demo: bool, allow_prod: bool, api_url: str | None) -> None:
    if mode != "api":
        return
    env_name = (os.environ.get("APP_ENV") or os.environ.get("ENV") or "").strip().lower()
    if env_name == "production" and not allow_prod:
        raise RuntimeError(
            "Recusado: APP_ENV/ENV=production. Use --allow-production-demo apenas com autorização explícita."
        )
    if not confirm_demo:
        raise RuntimeError("Recusado: modo api exige --confirm-demo explícito.")
    if not api_url or not api_url.strip():
        raise RuntimeError("Recusado: modo api exige --api-url.")
    if not (api_url.startswith("http://") or api_url.startswith("https://")):
        raise RuntimeError("Recusado: --api-url deve começar por http:// ou https://.")


def run_api_seed(records: list[dict[str, Any]], api_url: str) -> dict[str, int]:
    identifier = (os.environ.get("DEMO_IDENTIFIER") or "").strip()
    password = os.environ.get("DEMO_PASSWORD") or ""
    if not identifier or not password:
        raise RuntimeError("Defina DEMO_IDENTIFIER e DEMO_PASSWORD no ambiente (sem hardcode).")

    client = DemoApiClient(api_url)
    status, data = client.request("POST", "/api/auth/identify", {"identifier": identifier})
    if status != 200 or not data.get("accepted"):
        raise RuntimeError(f"Identificação falhou (HTTP {status}).")

    status, _ = client.request("POST", "/api/auth/login", {"identifier": identifier, "password": password})
    if status != 200:
        raise RuntimeError(f"Autenticação falhou (HTTP {status}).")

    counts = {"created": 0, "revised": 0, "archived": 0, "skipped": 0}
    try:
        status, existing_env = client.request("GET", "/api/metadata?includeArchived=true&limit=100")
        if status != 200:
            raise RuntimeError(f"Falha ao listar metadados existentes (HTTP {status}).")
        existing_rows: list[dict[str, Any]] = existing_env.get("data") or []
        by_key_and_source = {(r["recordKey"], r["sourceRef"]): r for r in existing_rows}

        for rec in records:
            lookup = (rec["recordKey"], rec["sourceRef"])
            revision = rec.get("demoRevision")
            rev_lookup = (rec["recordKey"], revision["sourceRef"]) if isinstance(revision, dict) else None

            current = by_key_and_source.get(lookup) or (by_key_and_source.get(rev_lookup) if rev_lookup else None)
            if current is None:
                payload = {k: rec.get(k) for k in API_PAYLOAD_KEYS}
                st, created_env = client.request("POST", "/api/metadata", payload)
                if st != 201:
                    raise RuntimeError(
                        f"Falha ao criar {rec['recordKey']} ({rec['sourceRef']}): HTTP {st} {created_env.get('error', '')}"
                    )
                current = created_env["data"]
                counts["created"] += 1
            else:
                counts["skipped"] += 1

            if isinstance(revision, dict) and current.get("version") == 1 and not current.get("archived"):
                st, updated_env = client.request("PATCH", f"/api/metadata/{current['id']}", revision)
                if st != 200:
                    raise RuntimeError(
                        f"Falha ao versionar {rec['recordKey']}: HTTP {st} {updated_env.get('error', '')}"
                    )
                current = updated_env["data"]
                counts["revised"] += 1

            if rec.get("demoArchiveAfterCreate") and not current.get("archived"):
                st, _ = client.request("DELETE", f"/api/metadata/{current['id']}")
                if st != 200:
                    raise RuntimeError(f"Falha ao arquivar {rec['recordKey']}: HTTP {st}")
                counts["archived"] += 1
    finally:
        client.request("POST", "/api/auth/logout")
    return counts


def main() -> int:
    parser = argparse.ArgumentParser(description="Validador e carregador idempotente do dataset de demonstração SINSE.")
    parser.add_argument("--fixture", type=Path, default=DEFAULT_FIXTURE)
    parser.add_argument("--mode", choices=("dry-run", "api"), default="dry-run")
    parser.add_argument("--api-url", default="")
    parser.add_argument("--confirm-demo", action="store_true")
    parser.add_argument("--allow-production-demo", action="store_true")
    args = parser.parse_args()

    try:
        ensure_demo_safety(args.mode, args.confirm_demo, args.allow_production_demo, args.api_url)
        records = load_and_validate_fixture(args.fixture)
        if args.mode == "dry-run":
            summary = run_dry_run(records)
            print(json.dumps({"mode": "dry-run", "recordsValidated": len(records), "correlationPreview": summary}, indent=2))
            return 0
        counts = run_api_seed(records, args.api_url)
        print(json.dumps({"mode": "api", "counts": counts}, indent=2))
        return 0
    except Exception as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
