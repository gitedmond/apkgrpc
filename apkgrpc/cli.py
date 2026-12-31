"""Command-line interface for apkgrpc."""

from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from pathlib import Path

from apkgrpc import __version__
from apkgrpc.codegen import (
    emit_catalog,
    emit_contract,
    emit_protos,
    emit_python_client,
    emit_typescript,
)
from apkgrpc.diff import diff_catalogs, format_diff
from apkgrpc.models import ApkCatalog, ProtoMessage
from apkgrpc.scanner import load_catalog_or_scan


def _format_message_block(msg: ProtoMessage, catalog: ApkCatalog, title: str) -> str:
    lines = [
        f"### {title}: `{msg.name}` (`{msg.obfuscated_class}`, syntax={msg.syntax})",
    ]
    if not msg.fields:
        lines.append("  (empty message)")
        return "\n".join(lines)
    for pf in msg.fields:
        extra = ""
        if pf.proto_type in ("message", "group") and pf.submessage_class:
            sub = catalog.messages.get(pf.submessage_class)
            extra = f" -> {sub.name if sub else pf.submessage_class}"
        elif pf.proto_type == "enum" and pf.enum_class:
            en = catalog.enums.get(pf.enum_class)
            extra = f" -> enum {en.name if en else pf.enum_class} ({len(en.values) if en else 0} values)"
        elif pf.proto_type == "map":
            extra = f" <{pf.map_key_type}, {pf.map_value_type}>"
        label = f"{pf.label} " if pf.label else ""
        packed = " [packed]" if pf.packed else ""
        oneof = f" [oneof_{pf.oneof_index}]" if pf.oneof_index is not None else ""
        lines.append(f"  #{pf.number}: {label}{pf.proto_type}{packed}{oneof} {pf.name}{extra}")
    return "\n".join(lines)


def _cmd_scan(args: argparse.Namespace) -> int:
    catalog = load_catalog_or_scan(args.target, service_filter=args.service)
    if args.output:
        out_path = emit_catalog(catalog, args.output)
        print(f"Wrote catalog: {out_path}")
    if args.contract:
        c_path = emit_contract(catalog, args.contract)
        print(f"Wrote contract: {c_path}")
    total_rpcs = sum(len(s.methods) for s in catalog.services)
    print(
        f"Scanned {catalog.app.archive_name} ({catalog.app.dex_count} DEX, "
        f"{catalog.app.scan_seconds:.2f}s) | "
        f"obfuscated={catalog.anchors.get('obfuscated')} | "
        f"{len(catalog.services)} services, {total_rpcs} RPCs, "
        f"{len(catalog.messages)} messages, {len(catalog.enums)} enums"
    )
    if catalog.hosts:
        print(f"Hosts ({len(catalog.hosts)}): {', '.join(catalog.hosts[:5])}")
    if catalog.oauth_scopes:
        print(f"OAuth scopes ({len(catalog.oauth_scopes)}): {', '.join(catalog.oauth_scopes[:3])}")
    return 0


def _cmd_services(args: argparse.Namespace) -> int:
    catalog = load_catalog_or_scan(args.target, service_filter=args.filter)
    if args.json:
        print(json.dumps([s.to_dict() for s in catalog.services], indent=2))
        return 0
    for svc in catalog.services:
        print(f"{svc.full_name} ({len(svc.methods)} RPCs)")
        for m in svc.methods:
            req = m.request_name or m.request_class or "?"
            resp = m.response_name or m.response_class or "?"
            print(f"  - {m.name} [{m.method_type}] ({req}) -> ({resp})")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    catalog = load_catalog_or_scan(args.target)
    query = args.query.strip()
    q_low = query.lower()

    # 1. Match RPC full_name or method short name
    matched_rpcs = [
        m for s in catalog.services for m in s.methods
        if m.full_name == query or m.name.lower() == q_low or fnmatch.fnmatch(m.full_name.lower(), f"*{q_low}*")
    ]
    if matched_rpcs and any(m.full_name == query or m.name.lower() == q_low for m in matched_rpcs):
        exact = [m for m in matched_rpcs if m.full_name == query or m.name.lower() == q_low]
        for m in exact:
            print(f"RPC: {m.full_name} [{m.method_type}]")
            print(f"Defined in: {m.defining_class}->{m.defining_method}")
            if m.request_class and m.request_class in catalog.messages:
                print(_format_message_block(catalog.messages[m.request_class], catalog, "Request"))
            elif m.request_class:
                print(f"Request class (not decoded): {m.request_class}")
            if m.response_class and m.response_class in catalog.messages:
                print(_format_message_block(catalog.messages[m.response_class], catalog, "Response"))
            elif m.response_class:
                print(f"Response class (not decoded): {m.response_class}")
            print()
        return 0

    # 2. Match message class name or obfuscated short name (e.g., "bcbx")
    for cls_desc, msg in catalog.messages.items():
        short = cls_desc.rsplit("/", 1)[-1].rstrip(";")
        if query == cls_desc or query == msg.name or query == short:
            print(_format_message_block(msg, catalog, "Message"))
            return 0

    # 3. Match enum class name or obfuscated short name
    for cls_desc, pe in catalog.enums.items():
        short = cls_desc.rsplit("/", 1)[-1].rstrip(";")
        if query == cls_desc or query == pe.name or query == short:
            print(f"Enum: {pe.name} (`{pe.obfuscated_class}`, source={pe.source})")
            for v in pe.values:
                print(f"  {v.name} = {v.number}")
            return 0

    # 4. Partial RPC match
    if matched_rpcs:
        for m in matched_rpcs[:20]:
            print(f"  - {m.full_name} [{m.method_type}]")
        return 0

    print(f"No matching RPC, message, or enum found for '{query}'.", file=sys.stderr)
    return 1


def _cmd_proto(args: argparse.Namespace) -> int:
    catalog = load_catalog_or_scan(args.target, service_filter=args.service)
    written = emit_protos(catalog, args.output)
    print(f"Emitted {len(written)} .proto file(s) to {Path(args.output)}")
    for p in written:
        print(f"  - {p}")
    return 0


def _cmd_codegen(args: argparse.Namespace) -> int:
    catalog = load_catalog_or_scan(args.target, service_filter=args.service)
    out_dir = Path(args.output)
    langs = ["proto", "python", "ts", "json"] if args.lang == "all" else [args.lang]
    for lang in langs:
        if lang == "proto":
            files = emit_protos(catalog, out_dir / "protos")
            print(f"Emitted {len(files)} .proto file(s) -> {out_dir / 'protos'}")
        elif lang == "python":
            files = emit_python_client(catalog, out_dir / "python")
            print(f"Emitted {len(files)} Python file(s) -> {out_dir / 'python'}")
        elif lang == "ts":
            files = emit_typescript(catalog, out_dir / "ts")
            print(f"Emitted {len(files)} TypeScript file(s) -> {out_dir / 'ts'}")
        elif lang == "json":
            c1 = emit_catalog(catalog, out_dir / "catalog.json")
            c2 = emit_contract(catalog, out_dir / "rpc_contract.json")
            print(f"Emitted JSON catalog & contract -> {c1}, {c2}")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    old_cat = load_catalog_or_scan(args.old, service_filter=args.service)
    new_cat = load_catalog_or_scan(args.new, service_filter=args.service)
    report = diff_catalogs(old_cat, new_cat)
    rendered, code = format_diff(report, fmt=args.format, fail_on_breaking=args.fail_on_breaking)
    print(rendered, end="")
    return code


def _cmd_mcp(_args: argparse.Namespace) -> int:
    from apkgrpc.mcp_server import run_stdio_server

    run_stdio_server()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apkgrpc",
        description="Pure-Python Android APK/APKM gRPC & Protobuf Lite reverse-engineering toolkit.",
    )
    parser.add_argument("--version", action="version", version=f"apkgrpc {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan an APK/APKM/DEX and optionally emit JSON catalog/contract")
    p_scan.add_argument("target", help="Path to .apk, .apkm, .xapk, .aab, .dex, or catalog.json")
    p_scan.add_argument("-o", "--output", help="Write full ApkCatalog JSON to this path")
    p_scan.add_argument("--contract", help="Write gwifi-compatible rpc_contract.json to this path")
    p_scan.add_argument("--service", help="Glob filter for service names (comma-separated)")
    p_scan.set_defaults(func=_cmd_scan)

    p_svc = sub.add_parser("services", help="List discovered gRPC services and RPC methods")
    p_svc.add_argument("target", help="Path to .apk, .apkm, .xapk, .aab, .dex, or catalog.json")
    p_svc.add_argument("--filter", help="Glob filter for service names")
    p_svc.add_argument("--json", action="store_true", help="Output JSON")
    p_svc.set_defaults(func=_cmd_services)

    p_ins = sub.add_parser("inspect", help="Inspect a specific RPC, message, or enum")
    p_ins.add_argument("target", help="Path to .apk, .apkm, .xapk, .aab, .dex, or catalog.json")
    p_ins.add_argument("query", help="Full RPC name, method name, message name, or obfuscated class")
    p_ins.set_defaults(func=_cmd_inspect)

    p_proto = sub.add_parser("proto", help="Emit protoc-compilable .proto files")
    p_proto.add_argument("target", help="Path to .apk, .apkm, .xapk, .aab, .dex, or catalog.json")
    p_proto.add_argument("-o", "--output", required=True, help="Output directory for .proto files")
    p_proto.add_argument("--service", help="Glob filter for service names")
    p_proto.set_defaults(func=_cmd_proto)

    p_cg = sub.add_parser("codegen", help="Emit client stubs and schemas (proto, python, ts, json, all)")
    p_cg.add_argument("target", help="Path to .apk, .apkm, .xapk, .aab, .dex, or catalog.json")
    p_cg.add_argument("--lang", choices=["proto", "python", "ts", "json", "all"], default="all")
    p_cg.add_argument("-o", "--output", required=True, help="Output directory")
    p_cg.add_argument("--service", help="Glob filter for service names")
    p_cg.set_defaults(func=_cmd_codegen)

    p_diff = sub.add_parser("diff", help="R8-invariant semantic diff between two APKs or catalogs")
    p_diff.add_argument("old", help="Old .apk/.apkm/.dex or catalog.json")
    p_diff.add_argument("new", help="New .apk/.apkm/.dex or catalog.json")
    p_diff.add_argument("--service", help="Glob filter for service names")
    p_diff.add_argument("--format", choices=["md", "json"], default="md")
    p_diff.add_argument("--fail-on-breaking", action="store_true", help="Exit 2 on breaking changes")
    p_diff.set_defaults(func=_cmd_diff)

    p_mcp = sub.add_parser("mcp", help="Run the read-only stdio MCP server (apkgrpc-mcp)")
    p_mcp.set_defaults(func=_cmd_mcp)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
