"""R8-invariant semantic APK-to-APK gRPC & Protobuf contract diff engine."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any

from apkgrpc.models import ApkCatalog, GrpcMethod, ProtoEnum, ProtoField, ProtoMessage

# Protobuf wire types for wire-compatibility checking
_WIRE_VARINT = frozenset({"int32", "int64", "uint32", "uint64", "sint32", "sint64", "bool", "enum"})
_WIRE_64BIT = frozenset({"fixed64", "sfixed64", "double"})
_WIRE_32BIT = frozenset({"fixed32", "sfixed32", "float"})
_WIRE_DELIM = frozenset({"string", "bytes", "message", "group", "map"})


def _wire_class(proto_type: str) -> str:
    if proto_type in _WIRE_VARINT:
        return "varint"
    if proto_type in _WIRE_64BIT:
        return "64bit"
    if proto_type in _WIRE_32BIT:
        return "32bit"
    if proto_type in _WIRE_DELIM:
        return "delim"
    return proto_type


@dataclass
class DiffChange:
    """Single structural change discovered between two APK catalogs."""

    kind: str  # e.g. rpc_removed, field_wire_changed, field_added, class_renamed
    severity: str  # "breaking" | "additive" | "info"
    target: str  # e.g. Service/Method or Service/Method.request#3
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DiffReport:
    """Aggregated R8-invariant semantic diff report."""

    old_app: str
    new_app: str
    old_version: str
    new_version: str
    changes: list[DiffChange] = field(default_factory=list)

    @property
    def breaking_changes(self) -> list[DiffChange]:
        return [c for c in self.changes if c.severity == "breaking"]

    @property
    def additive_changes(self) -> list[DiffChange]:
        return [c for c in self.changes if c.severity == "additive"]

    @property
    def info_changes(self) -> list[DiffChange]:
        return [c for c in self.changes if c.severity == "info"]

    @property
    def has_breaking(self) -> bool:
        return bool(self.breaking_changes)

    def to_dict(self) -> dict[str, Any]:
        return {
            "old_app": self.old_app,
            "new_app": self.new_app,
            "old_version": self.old_version,
            "new_version": self.new_version,
            "has_breaking": self.has_breaking,
            "breaking_count": len(self.breaking_changes),
            "additive_count": len(self.additive_changes),
            "info_count": len(self.info_changes),
            "changes": [c.to_dict() for c in self.changes],
        }


def _diff_enums(
    path: str,
    old_enum: ProtoEnum | None,
    new_enum: ProtoEnum | None,
    changes: list[DiffChange],
) -> None:
    if old_enum is None or new_enum is None:
        return
    if old_enum.obfuscated_class != new_enum.obfuscated_class:
        changes.append(
            DiffChange(
                kind="enum_renamed",
                severity="info",
                target=path,
                detail=f"{old_enum.obfuscated_class} -> {new_enum.obfuscated_class}",
            )
        )
    old_vals = {v.number: v.name for v in old_enum.values}
    new_vals = {v.number: v.name for v in new_enum.values}
    for num in sorted(set(old_vals) - set(new_vals)):
        changes.append(
            DiffChange(
                kind="enum_value_removed",
                severity="breaking",
                target=f"{path}={num}",
                detail=f"Removed enum wire value {old_vals[num]} ({num})",
            )
        )
    for num in sorted(set(new_vals) - set(old_vals)):
        changes.append(
            DiffChange(
                kind="enum_value_added",
                severity="additive",
                target=f"{path}={num}",
                detail=f"Added enum wire value {new_vals[num]} ({num})",
            )
        )


def _diff_messages(
    path: str,
    old_cat: ApkCatalog,
    new_cat: ApkCatalog,
    old_cls: str | None,
    new_cls: str | None,
    changes: list[DiffChange],
    visited_pairs: set[tuple[str, str]],
) -> None:
    if not old_cls or not new_cls:
        return
    pair = (old_cls, new_cls)
    if pair in visited_pairs:
        return
    visited_pairs.add(pair)

    old_msg: ProtoMessage | None = old_cat.messages.get(old_cls)
    new_msg: ProtoMessage | None = new_cat.messages.get(new_cls)
    if old_msg is None or new_msg is None:
        return

    if old_cls != new_cls:
        changes.append(
            DiffChange(
                kind="class_renamed",
                severity="info",
                target=path,
                detail=f"R8 class rename: {old_cls} -> {new_cls}",
            )
        )

    old_fields: dict[int, ProtoField] = {f.number: f for f in old_msg.fields}
    new_fields: dict[int, ProtoField] = {f.number: f for f in new_msg.fields}

    for num in sorted(set(old_fields) - set(new_fields)):
        f = old_fields[num]
        changes.append(
            DiffChange(
                kind="field_removed",
                severity="breaking",
                target=f"{path}#{num}",
                detail=f"Removed field #{num} ({f.label + ' ' if f.label else ''}{f.proto_type})",
            )
        )

    for num in sorted(set(new_fields) - set(old_fields)):
        f = new_fields[num]
        changes.append(
            DiffChange(
                kind="field_added",
                severity="additive",
                target=f"{path}#{num}",
                detail=f"Added field #{num} ({f.label + ' ' if f.label else ''}{f.proto_type})",
            )
        )

    for num in sorted(set(old_fields) & set(new_fields)):
        of = old_fields[num]
        nf = new_fields[num]
        ow = _wire_class(of.proto_type)
        nw = _wire_class(nf.proto_type)
        if ow != nw:
            changes.append(
                DiffChange(
                    kind="field_wire_changed",
                    severity="breaking",
                    target=f"{path}#{num}",
                    detail=f"Wire type changed: {of.proto_type} ({ow}) -> {nf.proto_type} ({nw})",
                )
            )
        elif (of.label == "repeated") != (nf.label == "repeated"):
            # Note: packed repeated vs length-delimited string/bytes/message changes semantics
            changes.append(
                DiffChange(
                    kind="field_cardinality_changed",
                    severity="breaking",
                    target=f"{path}#{num}",
                    detail=f"Cardinality changed: {of.label or 'singular'} -> {nf.label or 'singular'}",
                )
            )
        elif of.proto_type != nf.proto_type:
            changes.append(
                DiffChange(
                    kind="field_type_refined",
                    severity="info",
                    target=f"{path}#{num}",
                    detail=f"Same wire class ({ow}): {of.proto_type} -> {nf.proto_type}",
                )
            )

        if of.submessage_class and nf.submessage_class:
            _diff_messages(
                f"{path}#{num}", old_cat, new_cat, of.submessage_class, nf.submessage_class, changes, visited_pairs
            )
        if of.map_value_class and nf.map_value_class:
            _diff_messages(
                f"{path}#{num}<val>", old_cat, new_cat, of.map_value_class, nf.map_value_class, changes, visited_pairs
            )
        if of.enum_class and nf.enum_class:
            _diff_enums(
                f"{path}#{num}",
                old_cat.enums.get(of.enum_class),
                new_cat.enums.get(nf.enum_class),
                changes,
            )


def diff_catalogs(old_cat: ApkCatalog, new_cat: ApkCatalog) -> DiffReport:
    """Compare two ApkCatalogs anchored on invariant gRPC Service/Method paths & wire field numbers."""
    changes: list[DiffChange] = []

    old_svcs = {s.full_name: s for s in old_cat.services}
    new_svcs = {s.full_name: s for s in new_cat.services}

    for sname in sorted(set(old_svcs) - set(new_svcs)):
        changes.append(DiffChange("service_removed", "breaking", sname, f"Removed service {sname}"))
    for sname in sorted(set(new_svcs) - set(old_svcs)):
        changes.append(DiffChange("service_added", "additive", sname, f"Added service {sname}"))

    old_methods: dict[str, GrpcMethod] = {
        m.full_name: m for s in old_cat.services for m in s.methods
    }
    new_methods: dict[str, GrpcMethod] = {
        m.full_name: m for s in new_cat.services for m in s.methods
    }

    for fn in sorted(set(old_methods) - set(new_methods)):
        if old_methods[fn].service in new_svcs:
            changes.append(DiffChange("rpc_removed", "breaking", fn, f"Removed RPC {fn}"))
    for fn in sorted(set(new_methods) - set(old_methods)):
        if new_methods[fn].service in old_svcs:
            changes.append(DiffChange("rpc_added", "additive", fn, f"Added RPC {fn}"))

    visited_pairs: set[tuple[str, str]] = set()
    for fn in sorted(set(old_methods) & set(new_methods)):
        om = old_methods[fn]
        nm = new_methods[fn]
        if om.method_type != nm.method_type and "UNKNOWN" not in (om.method_type, nm.method_type):
            changes.append(
                DiffChange(
                    kind="rpc_type_changed",
                    severity="breaking",
                    target=fn,
                    detail=f"MethodType changed: {om.method_type} -> {nm.method_type}",
                )
            )
        _diff_messages(f"{fn}.request", old_cat, new_cat, om.request_class, nm.request_class, changes, visited_pairs)
        _diff_messages(f"{fn}.response", old_cat, new_cat, om.response_class, nm.response_class, changes, visited_pairs)

    return DiffReport(
        old_app=old_cat.app.archive_name,
        new_app=new_cat.app.archive_name,
        old_version=old_cat.app.version_name,
        new_version=new_cat.app.version_name,
        changes=changes,
    )


def render_diff_markdown(report: DiffReport) -> str:
    """Render a DiffReport as concise Markdown."""
    lines = [
        "# apkgrpc Semantic Diff Report",
        "",
        f"- **Old:** `{report.old_app}`" + (f" (`{report.old_version}`)" if report.old_version else ""),
        f"- **New:** `{report.new_app}`" + (f" (`{report.new_version}`)" if report.new_version else ""),
        f"- **Breaking changes:** {len(report.breaking_changes)}",
        f"- **Additive changes:** {len(report.additive_changes)}",
        f"- **R8 renames / info:** {len(report.info_changes)}",
        "",
    ]
    if report.breaking_changes:
        lines.append("## Breaking Changes")
        for c in report.breaking_changes:
            lines.append(f"- **`{c.kind}`** `{c.target}` — {c.detail}")
        lines.append("")
    if report.additive_changes:
        lines.append("## Additive Changes")
        for c in report.additive_changes:
            lines.append(f"- **`{c.kind}`** `{c.target}` — {c.detail}")
        lines.append("")
    if report.info_changes:
        lines.append("## Info / R8 Renames (Non-Breaking)")
        for c in report.info_changes[:30]:
            lines.append(f"- `{c.kind}` `{c.target}` — {c.detail}")
        if len(report.info_changes) > 30:
            lines.append(f"- ... and {len(report.info_changes) - 30} more")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def format_diff(report: DiffReport, *, fmt: str = "md", fail_on_breaking: bool = False) -> tuple[str, int]:
    out = json.dumps(report.to_dict(), indent=2) if fmt == "json" else render_diff_markdown(report)
    code = 2 if (fail_on_breaking and report.has_breaking) else 0
    return out, code
