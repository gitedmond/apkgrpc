"""Emit canonical JSON catalogs and gwifi-compatible rpc_contract.json files."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from apkgrpc.models import ApkCatalog


def build_rpc_contract(catalog: ApkCatalog) -> dict[str, Any]:
    """Build an rpc_contract.json document compatible with gwifi/schema_diff.py."""
    services_dict: dict[str, list[str]] = {
        svc.full_name: [m.name for m in svc.methods] for svc in catalog.services
    }
    required_terms = sorted(
        {m.name for svc in catalog.services for m in svc.methods}
    )
    return {
        "contract_version": 1,
        "baseline_app_version": catalog.app.version_name or "",
        "package_name": catalog.app.package_name or "",
        "host": catalog.hosts[0] if catalog.hosts else "",
        "hosts": catalog.hosts,
        "oauth_scopes": catalog.oauth_scopes,
        "services": services_dict,
        "required_terms": required_terms,
    }


def emit_catalog(catalog: ApkCatalog, out_path: str | Path) -> Path:
    """Write the complete ApkCatalog JSON snapshot."""
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(catalog.to_dict(), indent=2), encoding="utf-8")
    return p


def emit_contract(catalog: ApkCatalog, out_path: str | Path) -> Path:
    """Write a compact rpc_contract.json snapshot."""
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(build_rpc_contract(catalog), indent=2), encoding="utf-8")
    return p
