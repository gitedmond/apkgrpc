"""Emit protoc-compilable .proto files grouped by Protobuf package."""

from __future__ import annotations

import re
from pathlib import Path

from apkgrpc.models import ApkCatalog, GrpcService, ProtoEnum, ProtoField, ProtoMessage
from apkgrpc.naming import collect_closure, descriptor_to_java_name, sanitize_ident

_NON_FILE_RE = re.compile(r"[^A-Za-z0-9._\-]+")


def _field_type_str(
    pf: ProtoField,
    msg_names: dict[str, str],
    enum_names: dict[str, str],
) -> str:
    if pf.proto_type == "map":
        kt = pf.map_key_type or "string"
        if kt not in (
            "int32", "int64", "uint32", "uint64", "sint32", "sint64",
            "fixed32", "fixed64", "sfixed32", "sfixed64", "bool", "string",
        ):
            kt = "string"
        vt = pf.map_value_type or "bytes"
        if vt == "message":
            vt = msg_names.get(pf.map_value_class or "", "bytes")
        elif vt == "enum":
            vt = enum_names.get(pf.map_value_class or "", "int32")
        elif vt == "group":
            vt = "bytes"
        return f"map<{kt}, {vt}>"
    if pf.proto_type in ("message", "group"):
        if pf.submessage_class and pf.submessage_class in msg_names:
            return msg_names[pf.submessage_class]
        return "bytes"
    if pf.proto_type == "enum":
        if pf.enum_class and pf.enum_class in enum_names:
            return enum_names[pf.enum_class]
        return "int32"
    return pf.proto_type


def _render_enum(pe: ProtoEnum, used_enum_val_names: set[str]) -> list[str]:
    lines = [
        f"// source: {descriptor_to_java_name(pe.obfuscated_class)} ({pe.source})",
        f"enum {pe.name} {{",
    ]
    vals = list(pe.values)
    # Proto3 requires the first enum entry to have numeric value 0
    if not any(v.number == 0 for v in vals):
        zero_name = sanitize_ident(f"{pe.name.upper()}_UNSPECIFIED", "UNSPECIFIED")
        i = 2
        while zero_name in used_enum_val_names:
            zero_name = f"{pe.name.upper()}_UNSPECIFIED_{i}"
            i += 1
        used_enum_val_names.add(zero_name)
        lines.append(f"  {zero_name} = 0;")
    else:
        # Move zero value first for proto3 validity
        vals.sort(key=lambda v: (0 if v.number == 0 else 1, v.number, v.name))

    seen_numbers: set[int] = set()
    has_alias = len({v.number for v in vals}) != len(vals)
    if has_alias:
        lines.append("  option allow_alias = true;")

    for v in vals:
        vname = sanitize_ident(v.name, f"VAL_{abs(v.number)}").upper()
        if vname in used_enum_val_names:
            vname = sanitize_ident(f"{pe.name.upper()}_{vname}", f"VAL_{abs(v.number)}")
        idx = 2
        base_vname = vname
        while vname in used_enum_val_names:
            vname = f"{base_vname}_{idx}"
            idx += 1
        used_enum_val_names.add(vname)
        if v.number in seen_numbers and not has_alias:
            continue
        seen_numbers.add(v.number)
        lines.append(f"  {vname} = {v.number};")
    lines.append("}")
    return lines


def _render_message(
    msg: ProtoMessage,
    msg_names: dict[str, str],
    enum_names: dict[str, str],
) -> list[str]:
    lines = [
        f"// obfuscated: {descriptor_to_java_name(msg.obfuscated_class)} (original syntax: {msg.syntax})",
        f"message {msg.name} {{",
    ]

    # Group oneof fields by oneof_index
    oneof_fields: dict[int, list[ProtoField]] = {}
    regular_fields: list[ProtoField] = []
    for pf in msg.fields:
        if pf.oneof_index is not None:
            oneof_fields.setdefault(pf.oneof_index, []).append(pf)
        else:
            regular_fields.append(pf)

    for pf in regular_fields:
        ftype = _field_type_str(pf, msg_names, enum_names)
        if pf.proto_type == "map":
            lines.append(f"  {ftype} {pf.name} = {pf.number};")
        else:
            prefix = ""
            if pf.label == "repeated":
                prefix = "repeated "
            elif pf.label == "optional":
                prefix = "optional "
            packed_opt = ""
            if pf.label == "repeated" and pf.packed and ftype not in ("string", "bytes") and pf.proto_type not in ("message", "group"):
                packed_opt = " [packed = true]"
            comment = ""
            if pf.proto_type in ("message", "group") and ftype == "bytes" and pf.submessage_class:
                comment = f"  // unresolved msg: {descriptor_to_java_name(pf.submessage_class)}"
            elif pf.proto_type == "enum" and ftype == "int32" and pf.enum_class:
                comment = f"  // enum: {descriptor_to_java_name(pf.enum_class)}"
            lines.append(f"  {prefix}{ftype} {pf.name} = {pf.number}{packed_opt};{comment}")

    for oi in sorted(oneof_fields.keys()):
        lines.append(f"  oneof oneof_{oi} {{")
        for pf in sorted(oneof_fields[oi], key=lambda f: f.number):
            ftype = _field_type_str(pf, msg_names, enum_names)
            lines.append(f"    {ftype} {pf.name} = {pf.number};")
        lines.append("  }")

    lines.append("}")
    return lines


def render_package_proto(
    package: str,
    services: list[GrpcService],
    catalog: ApkCatalog,
) -> str:
    """Render a self-contained, protoc-compilable proto3 file for a single Protobuf package."""
    roots: set[str] = set()
    for svc in services:
        for m in svc.methods:
            if m.request_class:
                roots.add(m.request_class)
            if m.response_class:
                roots.add(m.response_class)

    msgs, enums = collect_closure(catalog, roots)
    msg_names = {m.obfuscated_class: m.name for m in msgs}
    enum_names = {e.obfuscated_class: e.name for e in enums}

    # Stub empty messages for RPC request/response classes not decoded
    stub_msgs: list[tuple[str, str]] = []
    for svc in services:
        for m in svc.methods:
            if m.request_class and m.request_class not in msg_names:
                name = m.request_name or sanitize_ident(f"{m.name}Request", "Request")
                msg_names[m.request_class] = name
                stub_msgs.append((m.request_class, name))
            if m.response_class and m.response_class not in msg_names:
                name = m.response_name or sanitize_ident(f"{m.name}Response", "Response")
                msg_names[m.response_class] = name
                stub_msgs.append((m.response_class, name))

    need_empty = any(
        not (m.request_class and m.request_class in msg_names)
        or not (m.response_class and m.response_class in msg_names)
        for svc in services
        for m in svc.methods
    )

    lines: list[str] = [
        f"// Generated by apkgrpc v0.1.0 from {catalog.app.archive_name}",
        "// Unofficial reverse-engineered schema derived from DEX bytecode.",
        'syntax = "proto3";',
        "",
    ]
    if package:
        lines.append(f"package {package};")
        lines.append("")
    if catalog.hosts:
        lines.append(f"// Candidate hosts: {', '.join(catalog.hosts[:5])}")
    if catalog.oauth_scopes:
        lines.append(f"// Candidate OAuth scopes: {', '.join(catalog.oauth_scopes[:3])}")
    if catalog.hosts or catalog.oauth_scopes:
        lines.append("")

    if need_empty:
        lines.extend(["message ApkGrpcUnknownPayload {}", ""])

    for svc in services:
        lines.append(f"service {svc.short_name} {{")
        for m in svc.methods:
            req_t = msg_names.get(m.request_class or "", "ApkGrpcUnknownPayload")
            resp_t = msg_names.get(m.response_class or "", "ApkGrpcUnknownPayload")
            req_stream = "stream " if m.method_type in ("CLIENT_STREAMING", "BIDI_STREAMING") else ""
            resp_stream = "stream " if m.method_type in ("SERVER_STREAMING", "BIDI_STREAMING") else ""
            lines.append(f"  rpc {m.name}({req_stream}{req_t}) returns ({resp_stream}{resp_t});")
        lines.append("}")
        lines.append("")

    used_enum_vals: set[str] = set()
    for pe in enums:
        lines.extend(_render_enum(pe, used_enum_vals))
        lines.append("")

    for msg in msgs:
        lines.extend(_render_message(msg, msg_names, enum_names))
        lines.append("")

    seen_stubs: set[str] = set()
    for cls_desc, sname in stub_msgs:
        if sname in seen_stubs:
            continue
        seen_stubs.add(sname)
        lines.extend([
            f"// stub (schema not decoded): {descriptor_to_java_name(cls_desc)}",
            f"message {sname} {{}}",
            "",
        ])

    return "\n".join(lines).rstrip() + "\n"


def emit_protos(catalog: ApkCatalog, out_dir: str | Path) -> list[Path]:
    """Write one .proto file per Protobuf package into out_dir and return written paths."""
    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    by_pkg: dict[str, list[GrpcService]] = {}
    for svc in catalog.services:
        by_pkg.setdefault(svc.package or "default", []).append(svc)

    written: list[Path] = []
    for pkg, svcs in sorted(by_pkg.items()):
        fname = _NON_FILE_RE.sub("_", pkg) + ".proto"
        out_path = target_dir / fname
        out_path.write_text(render_package_proto(pkg, svcs, catalog), encoding="utf-8")
        written.append(out_path)
    return written
