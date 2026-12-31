"""End-to-end Android APK/APKM/DEX scanning orchestrator."""

from __future__ import annotations

import fnmatch
import json
import time
from pathlib import Path

from apkgrpc.archive import load_apk_sources
from apkgrpc.dex import DexIndex
from apkgrpc.grpc_discovery import discover_grpc_services
from apkgrpc.models import ApkCatalog
from apkgrpc.naming import assign_names
from apkgrpc.protobuf_lite import decode_all_messages_and_enums
from apkgrpc.r8_anchors import detect_anchors


def filter_services(catalog: ApkCatalog, pattern: str | None) -> ApkCatalog:
    """Return a shallow-filtered ApkCatalog keeping only services matching glob pattern."""
    if not pattern:
        return catalog
    pats = [p.strip() for p in pattern.split(",") if p.strip()]
    matched_svcs = [
        s for s in catalog.services
        if any(fnmatch.fnmatch(s.full_name, p) or fnmatch.fnmatch(s.short_name, p) for p in pats)
    ]
    roots: set[str] = set()
    for s in matched_svcs:
        for m in s.methods:
            if m.request_class:
                roots.add(m.request_class)
            if m.response_class:
                roots.add(m.response_class)

    # Transitive closure of messages/enums
    msgs = {}
    enums = {}
    stack = list(roots)
    visited: set[str] = set()
    while stack:
        c = stack.pop()
        if c in visited:
            continue
        visited.add(c)
        msg = catalog.messages.get(c)
        if not msg:
            continue
        msgs[c] = msg
        for pf in msg.fields:
            if pf.submessage_class and pf.submessage_class not in visited:
                stack.append(pf.submessage_class)
            if pf.map_value_class and pf.map_value_class not in visited:
                stack.append(pf.map_value_class)
            if pf.enum_class and pf.enum_class in catalog.enums:
                enums[pf.enum_class] = catalog.enums[pf.enum_class]

    return ApkCatalog(
        schema_version=catalog.schema_version,
        app=catalog.app,
        anchors=catalog.anchors,
        services=matched_svcs,
        messages=msgs,
        enums=enums,
        hosts=catalog.hosts,
        oauth_scopes=catalog.oauth_scopes,
    )


def scan_target(
    path: str | Path,
    *,
    service_filter: str | None = None,
    decode_all_messages: bool = False,
) -> ApkCatalog:
    """Scan an .apk, .apkm, .xapk, .aab, .zip, or .dex file into an ApkCatalog."""
    t0 = time.perf_counter()
    sources = load_apk_sources(path)
    index = DexIndex(sources.dex_files)
    anchors = detect_anchors(index)
    services, hosts, scopes = discover_grpc_services(index, anchors)

    if service_filter:
        pats = [p.strip() for p in service_filter.split(",") if p.strip()]
        services = [
            s for s in services
            if any(fnmatch.fnmatch(s.full_name, p) or fnmatch.fnmatch(s.short_name, p) for p in pats)
        ]

    if decode_all_messages:
        only_classes = None
    else:
        only_classes = set()
        for svc in services:
            for m in svc.methods:
                if m.request_class:
                    only_classes.add(m.request_class)
                if m.response_class:
                    only_classes.add(m.response_class)

    messages, enums = decode_all_messages_and_enums(index, anchors, only_classes=only_classes)
    sources.metadata.scan_seconds = round(time.perf_counter() - t0, 3)

    catalog = ApkCatalog(
        schema_version=1,
        app=sources.metadata,
        anchors=anchors.to_summary(),
        services=services,
        messages=messages,
        enums=enums,
        hosts=hosts,
        oauth_scopes=scopes,
    )
    assign_names(catalog)
    return catalog


def load_catalog_or_scan(target: str | Path, *, service_filter: str | None = None) -> ApkCatalog:
    """Load a saved catalog.json directly, or scan an Android binary target."""
    p = Path(target)
    if p.suffix.lower() == ".json":
        doc = json.loads(p.read_text(encoding="utf-8"))
        cat = ApkCatalog.from_dict(doc)
        return filter_services(cat, service_filter)
    return scan_target(p, service_filter=service_filter)
