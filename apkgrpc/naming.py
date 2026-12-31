"""Deterministic RPC-anchored de-obfuscation naming for Protobuf messages, enums, and fields."""

from __future__ import annotations

import re

from apkgrpc.models import ApkCatalog, ProtoEnum, ProtoMessage

_OBF_NAME_RE = re.compile(r"^[a-z]{1,4}$")
_CAMEL_TO_SNAKE_RE1 = re.compile(r"(.)([A-Z][a-z]+)")
_CAMEL_TO_SNAKE_RE2 = re.compile(r"([a-z0-9])([A-Z])")
_NON_IDENT_RE = re.compile(r"[^A-Za-z0-9_]+")

_PROTO_KEYWORDS = frozenset({
    "syntax", "import", "weak", "public", "package", "option", "repeated", "optional",
    "required", "message", "enum", "service", "rpc", "returns", "stream", "oneof", "map",
    "reserved", "extensions", "extend", "to", "max", "true", "false", "double", "float",
    "int32", "int64", "uint32", "uint64", "sint32", "sint64", "fixed32", "fixed64",
    "sfixed32", "sfixed64", "bool", "string", "bytes", "default",
})


def descriptor_to_java_name(desc: str) -> str:
    """Convert 'Ldefpackage/bcbx;' to 'defpackage.bcbx'."""
    if desc.startswith("L") and desc.endswith(";"):
        return desc[1:-1].replace("/", ".")
    return desc


def descriptor_short_name(desc: str) -> str:
    """Convert 'Ldefpackage/bcbx;' or 'Lcom/foo/Bar$Baz;' to 'bcbx' or 'Baz'."""
    raw = descriptor_to_java_name(desc)
    raw = raw.rsplit(".", 1)[-1]
    raw = raw.rsplit("$", 1)[-1]
    return raw or "Msg"


def sanitize_ident(name: str, fallback: str = "item") -> str:
    cleaned = _NON_IDENT_RE.sub("_", name).strip("_")
    if not cleaned:
        cleaned = fallback
    if cleaned[0].isdigit():
        cleaned = f"f_{cleaned}"
    if cleaned.lower() in _PROTO_KEYWORDS:
        cleaned = f"{cleaned}_"
    return cleaned


def to_snake_case(name: str) -> str:
    s1 = _CAMEL_TO_SNAKE_RE1.sub(r"\1_\2", name)
    s2 = _CAMEL_TO_SNAKE_RE2.sub(r"\1_\2", s1)
    return sanitize_ident(s2.lower(), "field")


def _is_obfuscated_short(short: str) -> bool:
    return bool(_OBF_NAME_RE.match(short))


def _is_obfuscated_field(name: str) -> bool:
    if not name:
        return True
    stripped = name.rstrip("_")
    if len(stripped) <= 2 and stripped.isalpha() and stripped.islower():
        return True
    return False


def _unique_name(desired: str, used: set[str], fallback_suffix: str) -> str:
    base = sanitize_ident(desired, "Type")
    if base[0].islower():
        base = base[0].upper() + base[1:]
    if base not in used:
        used.add(base)
        return base
    cand = f"{base}_{sanitize_ident(fallback_suffix, 'x')}"
    if cand not in used:
        used.add(cand)
        return cand
    i = 2
    while f"{cand}_{i}" in used:
        i += 1
    final = f"{cand}_{i}"
    used.add(final)
    return final


def assign_names(catalog: ApkCatalog) -> None:
    """Assign deterministic, human-readable names to messages, enums, and fields in place."""
    used_msg_names: set[str] = set()
    assigned_msgs: dict[str, str] = {}

    # 1. Anchor top-level request/response names directly from gRPC RPC names
    # Count how many methods share each (short_method_name, role)
    req_uses: dict[str, list[str]] = {}
    resp_uses: dict[str, list[str]] = {}
    for svc in catalog.services:
        for m in svc.methods:
            if m.request_class:
                req_uses.setdefault(m.request_class, []).append(f"{m.name}Request")
            if m.response_class:
                resp_uses.setdefault(m.response_class, []).append(f"{m.name}Response")

    for svc in catalog.services:
        for m in svc.methods:
            if m.request_class and m.request_class not in assigned_msgs:
                short = descriptor_short_name(m.request_class)
                if _is_obfuscated_short(short) or m.request_class in catalog.messages:
                    desired = (
                        f"{m.name}Request"
                        if len(set(req_uses.get(m.request_class, []))) == 1
                        else f"{svc.short_name}{m.name}Request"
                    )
                    assigned_msgs[m.request_class] = _unique_name(desired, used_msg_names, short)
                else:
                    assigned_msgs[m.request_class] = _unique_name(short, used_msg_names, svc.short_name)

            if m.response_class and m.response_class not in assigned_msgs:
                short = descriptor_short_name(m.response_class)
                if _is_obfuscated_short(short) or m.response_class in catalog.messages:
                    desired = (
                        f"{m.name}Response"
                        if len(set(resp_uses.get(m.response_class, []))) == 1
                        else f"{svc.short_name}{m.name}Response"
                    )
                    assigned_msgs[m.response_class] = _unique_name(desired, used_msg_names, short)
                else:
                    assigned_msgs[m.response_class] = _unique_name(short, used_msg_names, svc.short_name)

    # 2. Name all remaining messages
    for cls_desc in sorted(catalog.messages.keys()):
        if cls_desc not in assigned_msgs:
            short = descriptor_short_name(cls_desc)
            if _is_obfuscated_short(short):
                desired = f"Msg_{short}"
            else:
                desired = short
            assigned_msgs[cls_desc] = _unique_name(desired, used_msg_names, short)

    for cls_desc, msg in catalog.messages.items():
        msg.name = assigned_msgs[cls_desc]
        used_field_names: set[str] = set()
        for pf in msg.fields:
            if not _is_obfuscated_field(pf.obfuscated_field_name):
                raw_name = pf.obfuscated_field_name.rstrip("_")
                cand = to_snake_case(raw_name)
            else:
                cand = f"field_{pf.number}"
            if cand in used_field_names:
                cand = f"{cand}_{pf.number}"
            used_field_names.add(cand)
            pf.name = cand

    # 3. Name all enums
    used_enum_names: set[str] = set()
    for cls_desc in sorted(catalog.enums.keys()):
        pe: ProtoEnum = catalog.enums[cls_desc]
        short = descriptor_short_name(cls_desc)
        desired = f"Enum_{short}" if _is_obfuscated_short(short) else short
        pe.name = _unique_name(desired, used_enum_names, short)

    # 4. Populate convenience request_name / response_name on GrpcMethod
    for svc in catalog.services:
        for m in svc.methods:
            if m.request_class:
                m.request_name = assigned_msgs.get(m.request_class, descriptor_short_name(m.request_class))
            if m.response_class:
                m.response_name = assigned_msgs.get(m.response_class, descriptor_short_name(m.response_class))


def collect_closure(
    catalog: ApkCatalog,
    root_message_classes: set[str],
) -> tuple[list[ProtoMessage], list[ProtoEnum]]:
    """Return sorted transitive closure of (messages, enums) reachable from root_message_classes."""
    seen_msgs: set[str] = set()
    seen_enums: set[str] = set()
    stack = [c for c in root_message_classes if c in catalog.messages]

    while stack:
        cls_desc = stack.pop()
        if cls_desc in seen_msgs:
            continue
        seen_msgs.add(cls_desc)
        msg = catalog.messages.get(cls_desc)
        if not msg:
            continue
        for pf in msg.fields:
            if pf.submessage_class and pf.submessage_class in catalog.messages and pf.submessage_class not in seen_msgs:
                stack.append(pf.submessage_class)
            if pf.map_value_class and pf.map_value_class in catalog.messages and pf.map_value_class not in seen_msgs:
                stack.append(pf.map_value_class)
            if pf.enum_class and pf.enum_class in catalog.enums:
                seen_enums.add(pf.enum_class)

    msgs = [catalog.messages[c] for c in sorted(seen_msgs, key=lambda d: catalog.messages[d].name)]
    enums = [catalog.enums[c] for c in sorted(seen_enums, key=lambda d: catalog.enums[d].name)]
    return msgs, enums
