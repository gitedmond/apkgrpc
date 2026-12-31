"""R8-resilient structural anchor discovery for Protobuf Java Lite and gRPC runtime classes."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from apkgrpc.dex import (
    OP_CONST_STRING,
    OP_CONST_STRING_JUMBO,
    OP_IGET_OBJECT,
    OP_INVOKE_DIRECT,
    OP_INVOKE_DIRECT_RANGE,
    OP_INVOKE_STATIC,
    OP_INVOKE_STATIC_RANGE,
    OP_MOVE_OBJECT,
    OP_MOVE_OBJECT_FROM16,
    OP_MOVE_OBJECT_16,
    OP_NEW_INSTANCE,
    OP_SPUT_OBJECT,
    DexFile,
    DexIndex,
)

_METHOD_TYPE_NAMES = frozenset({"UNARY", "CLIENT_STREAMING", "SERVER_STREAMING", "BIDI_STREAMING"})


@dataclass
class RuntimeAnchors:
    """Resolved runtime class/method descriptors (works for both plain and R8-obfuscated APKs)."""

    # gRPC
    method_type_class: str | None = None
    method_type_fields: dict[str, str] = field(default_factory=dict)  # field_name -> "UNARY" | ...
    method_descriptor_class: str | None = None
    method_descriptor_builder_class: str | None = None
    method_descriptor_full_name_helper: tuple[str, str] | None = None  # (class_desc, method_name)
    method_descriptor_factory_name: str | None = None  # e.g., newBuilder / d
    marshaller_type: str | None = None
    builder_type_field: str | None = None
    builder_name_field: str | None = None
    builder_req_field: str | None = None
    builder_resp_field: str | None = None
    builder_build_method: str | None = None
    md_type_field: str | None = None
    md_name_field: str | None = None
    md_req_field: str | None = None
    md_resp_field: str | None = None
    proto_marshaller_classes: set[str] = field(default_factory=set)

    # Protobuf Lite
    generated_message_lite_class: str | None = None
    message_lite_iface: str | None = None
    new_message_info_owner: str | None = None
    new_message_info_name: str | None = None
    raw_message_info_class: str | None = None
    map_entry_lite_class: str | None = None
    map_entry_factory_methods: set[tuple[str, str]] = field(default_factory=set)
    enum_lite_iface: str | None = None
    obfuscated: bool = False

    def to_summary(self) -> dict[str, Any]:
        return {
            "obfuscated": self.obfuscated,
            "method_type_class": self.method_type_class,
            "method_type_fields": dict(sorted(self.method_type_fields.items())),
            "method_descriptor_class": self.method_descriptor_class,
            "method_descriptor_builder_class": self.method_descriptor_builder_class,
            "method_descriptor_full_name_helper": (
                f"{self.method_descriptor_full_name_helper[0]}->{self.method_descriptor_full_name_helper[1]}"
                if self.method_descriptor_full_name_helper
                else None
            ),
            "builder_fields": {
                "type": self.builder_type_field,
                "full_name": self.builder_name_field,
                "request_marshaller": self.builder_req_field,
                "response_marshaller": self.builder_resp_field,
            },
            "generated_message_lite_class": self.generated_message_lite_class,
            "message_lite_iface": self.message_lite_iface,
            "new_message_info": (
                f"{self.new_message_info_owner}->{self.new_message_info_name}"
                if self.new_message_info_owner and self.new_message_info_name
                else None
            ),
            "raw_message_info_class": self.raw_message_info_class,
            "map_entry_lite_class": self.map_entry_lite_class,
            "proto_marshaller_classes": sorted(self.proto_marshaller_classes),
        }


def _find_method_type_enum(index: DexIndex) -> tuple[str | None, dict[str, str]]:
    """Locate io.grpc.MethodDescriptor$MethodType (or R8-renamed equivalent) via <clinit> literals."""
    for desc, (dex, cdef) in index.classes.items():
        # Fast filter: must have >= 4 static fields of its own type
        self_static = [f for f in cdef.static_fields if f.type_desc == desc]
        if len(self_static) < 4 or len(self_static) > 8:
            continue
        clinit = next((m for m in cdef.direct_methods if m.name == "<clinit>" and m.code_off), None)
        if clinit is None:
            continue
        # Check whether the DEX even contains "UNARY" and "BIDI_STREAMING"
        # Scan <clinit> linearly tracking string -> instance -> sput-object
        str_regs: dict[int, str] = {}
        inst_label: dict[int, str] = {}
        mapping: dict[str, str] = {}
        for insn in dex.iter_method_insns(clinit.code_off):
            op = insn.opcode
            if op in (OP_CONST_STRING, OP_CONST_STRING_JUMBO):
                s = dex.get_string(insn.ref)
                if s in _METHOD_TYPE_NAMES:
                    str_regs[insn.a] = s
                else:
                    str_regs.pop(insn.a, None)
            elif op == OP_NEW_INSTANCE:
                inst_label.pop(insn.a, None)
            elif op in (OP_INVOKE_DIRECT, OP_INVOKE_DIRECT_RANGE):
                m = dex.get_method(insn.ref)
                if (m.class_desc == desc or m.class_desc == "Ljava/lang/Enum;") and m.name == "<init>" and len(insn.regs) >= 2:
                    label = str_regs.get(insn.regs[1])
                    if label:
                        inst_label[insn.regs[0]] = label
            elif op in (OP_MOVE_OBJECT, OP_MOVE_OBJECT_FROM16, OP_MOVE_OBJECT_16):
                if insn.b in inst_label:
                    inst_label[insn.a] = inst_label[insn.b]
                else:
                    inst_label.pop(insn.a, None)
            elif op == OP_SPUT_OBJECT:
                f = dex.get_field(insn.ref)
                if f.class_desc == desc and f.type_desc == desc:
                    label = inst_label.get(insn.a)
                    if label:
                        mapping[f.name] = label
        if _METHOD_TYPE_NAMES.issubset(mapping.values()):
            return desc, mapping
    return None, {}


def _find_method_descriptor_and_builder(
    index: DexIndex, anchors: RuntimeAnchors
) -> None:
    """Locate MethodDescriptor, MethodDescriptor$Builder, helper methods, and marshaller field roles."""
    mt = anchors.method_type_class
    if not mt:
        return

    md_candidates: list[tuple[str, DexFile, Any, str, str, list[str]]] = []
    for desc, (dex, cdef) in index.classes.items():
        fields = cdef.instance_fields
        mt_fields = [f for f in fields if f.type_desc == mt]
        str_fields = [f for f in fields if f.type_desc == "Ljava/lang/String;"]
        if not mt_fields or not str_fields:
            continue
        type_counts = Counter(f.type_desc for f in fields)
        marsh_types = [
            t for t, cnt in type_counts.items()
            if cnt == 2 and t.startswith("L") and t not in ("Ljava/lang/String;", mt, "Ljava/lang/Object;")
        ]
        if not marsh_types:
            continue
        m_type = marsh_types[0]
        m_fields = [f.name for f in fields if f.type_desc == m_type]
        md_candidates.append((desc, dex, cdef, m_type, mt_fields[0].name, m_fields))

    # Distinguish MethodDescriptor from MethodDescriptor$Builder:
    # MethodDescriptor has generateFullMethodName(String, String) -> String static helper
    # AND/OR Builder has a method returning MethodDescriptor.
    md_entry = None
    for cand in md_candidates:
        desc, _dex, cdef, _m_type, _mt_f, _m_f = cand
        has_gen_full = any(
            m.return_type == "Ljava/lang/String;"
            and m.param_types == ("Ljava/lang/String;", "Ljava/lang/String;")
            for m in cdef.direct_methods
        )
        if has_gen_full:
            md_entry = cand
            break
    if md_entry is None and md_candidates:
        # Fallback: pick candidate referenced by another candidate's return type
        cand_descs = {c[0] for c in md_candidates}
        for cand in md_candidates:
            for m in cand[2].all_methods:
                if m.return_type in cand_descs and m.return_type != cand[0]:
                    md_entry = next(c for c in md_candidates if c[0] == m.return_type)
                    break
            if md_entry:
                break
    if md_entry is None:
        return

    md_desc, md_dex, md_cdef, marsh_type, md_mt_field, md_marsh_fields = md_entry
    anchors.method_descriptor_class = md_desc
    anchors.marshaller_type = marsh_type
    anchors.md_type_field = md_mt_field

    # Identify generateFullMethodName(String, String) -> String
    for m in md_cdef.direct_methods:
        if (
            m.return_type == "Ljava/lang/String;"
            and m.param_types == ("Ljava/lang/String;", "Ljava/lang/String;")
        ):
            anchors.method_descriptor_full_name_helper = (md_desc, m.name)
            break

    # Identify MethodDescriptor.<init>(MethodType, String, Marshaller, Marshaller, ...) to order req vs resp
    md_name_fields = [f.name for f in md_cdef.instance_fields if f.type_desc == "Ljava/lang/String;"]
    if md_name_fields:
        anchors.md_name_field = md_name_fields[0]
    for m in md_cdef.direct_methods:
        if m.name == "<init>" and m.code_off and m.param_types.count(marsh_type) >= 2:
            # Map parameter register index to param position
            # registers_size - ins_size gives first parameter register (after 'this')
            import struct

            regs_sz, ins_sz = struct.unpack_from("<HH", md_dex.data, m.code_off)
            p_base = regs_sz - ins_sz + 1  # skip 'this'
            marsh_param_regs = [
                p_base + idx for idx, pt in enumerate(m.param_types) if pt == marsh_type
            ]
            req_reg, resp_reg = marsh_param_regs[0], marsh_param_regs[1]
            str_param_regs = [
                p_base + idx for idx, pt in enumerate(m.param_types) if pt == "Ljava/lang/String;"
            ]
            reg_origin: dict[int, int] = {r: r for r in marsh_param_regs + str_param_regs}
            for insn in md_dex.iter_method_insns(m.code_off):
                op = insn.opcode
                if op in (OP_MOVE_OBJECT, OP_MOVE_OBJECT_FROM16, OP_MOVE_OBJECT_16):
                    if insn.b in reg_origin:
                        reg_origin[insn.a] = reg_origin[insn.b]
                elif op == 0x5B:  # iput-object
                    f = md_dex.get_field(insn.ref)
                    if f.class_desc == md_desc:
                        orig = reg_origin.get(insn.a)
                        if orig == req_reg and anchors.md_req_field is None:
                            anchors.md_req_field = f.name
                        elif orig == resp_reg and anchors.md_resp_field is None:
                            anchors.md_resp_field = f.name
                        elif orig in str_param_regs and anchors.md_name_field is None:
                            anchors.md_name_field = f.name
            break
    if not anchors.md_req_field and len(md_marsh_fields) >= 2:
        anchors.md_req_field, anchors.md_resp_field = md_marsh_fields[0], md_marsh_fields[1]

    # Locate MethodDescriptor$Builder: check exact-typed candidates first, then ANY class
    # with a factory method on MethodDescriptor or a no-arg method returning MethodDescriptor
    # (R8 frequently widens Builder's fields to Ljava/lang/Object;!).
    builder_entry = None
    for cand in md_candidates:
        if cand[0] == md_desc:
            continue
        if any(m.return_type == md_desc for m in cand[2].virtual_methods):
            builder_entry = cand
            break
    if builder_entry is None:
        # Prefer the class returned by a static no-arg factory method on MethodDescriptor (e.g. Lbxsz;->d()Lbxsv;)
        factory_types = [
            m.return_type
            for m in md_cdef.direct_methods
            if not m.param_types and m.return_type.startswith("L") and m.return_type != md_desc
        ]
        for ft_desc in factory_types:
            f_entry = index.get_class(ft_desc)
            if not f_entry:
                continue
            f_dex, f_cdef = f_entry
            if any(m.return_type == md_desc and not m.param_types for m in f_cdef.virtual_methods):
                m_f = [f.name for f in f_cdef.instance_fields if f.type_desc == marsh_type]
                mt_f = [f.name for f in f_cdef.instance_fields if f.type_desc == mt]
                builder_entry = (ft_desc, f_dex, f_cdef, marsh_type, mt_f[0] if mt_f else None, m_f)
                break
    if builder_entry is None:
        for desc, (dex, cdef) in index.classes.items():
            if desc == md_desc:
                continue
            if any(m.return_type == md_desc and not m.param_types for m in cdef.virtual_methods):
                mt_f = [f.name for f in cdef.instance_fields if f.type_desc == mt]
                m_f = [f.name for f in cdef.instance_fields if f.type_desc == marsh_type]
                builder_entry = (desc, dex, cdef, marsh_type, mt_f[0] if mt_f else None, m_f)
                break

    if builder_entry is not None:
        b_desc, b_dex, b_cdef, _bm_t, b_mt_f, b_marsh_fields = builder_entry
        anchors.method_descriptor_builder_class = b_desc
        anchors.builder_type_field = b_mt_f
        b_str_fields = [f.name for f in b_cdef.instance_fields if f.type_desc == "Ljava/lang/String;"]
        if b_str_fields:
            anchors.builder_name_field = b_str_fields[0]

        # Find factory method on MethodDescriptor returning Builder
        for m in md_cdef.direct_methods:
            if m.return_type == b_desc and not m.param_types:
                anchors.method_descriptor_factory_name = m.name
                break

        # Inspect Builder.build() -> MethodDescriptor to map req vs resp fields accurately
        build_m = next(
            (m for m in b_cdef.virtual_methods if m.return_type == md_desc and not m.param_types and m.code_off),
            None,
        )
        if build_m is not None:
            anchors.builder_build_method = build_m.name
            reg_field: dict[int, str] = {}
            for insn in b_dex.iter_method_insns(build_m.code_off):
                op = insn.opcode
                if op == OP_IGET_OBJECT:
                    f = b_dex.get_field(insn.ref)
                    if f.class_desc == b_desc:
                        reg_field[insn.a] = f.name
                elif op in (OP_MOVE_OBJECT, OP_MOVE_OBJECT_FROM16, OP_MOVE_OBJECT_16):
                    if insn.b in reg_field:
                        reg_field[insn.a] = reg_field[insn.b]
                elif op in (OP_INVOKE_DIRECT, OP_INVOKE_DIRECT_RANGE):
                    m = b_dex.get_method(insn.ref)
                    if m.class_desc == md_desc and m.name == "<init>":
                        marsh_args = [
                            reg_field.get(insn.regs[idx + 1])
                            for idx, pt in enumerate(m.param_types)
                            if pt == marsh_type and idx + 1 < len(insn.regs)
                        ]
                        if len(marsh_args) >= 2:
                            if marsh_args[0]:
                                anchors.builder_req_field = marsh_args[0]
                            if marsh_args[1]:
                                anchors.builder_resp_field = marsh_args[1]
                        mt_args = [
                            reg_field.get(insn.regs[idx + 1])
                            for idx, pt in enumerate(m.param_types)
                            if pt == mt and idx + 1 < len(insn.regs)
                        ]
                        if mt_args and mt_args[0]:
                            anchors.builder_type_field = mt_args[0]
                        str_args = [
                            reg_field.get(insn.regs[idx + 1])
                            for idx, pt in enumerate(m.param_types)
                            if pt == "Ljava/lang/String;" and idx + 1 < len(insn.regs)
                        ]
                        if str_args and str_args[0]:
                            anchors.builder_name_field = str_args[0]
                        break
        if not anchors.builder_req_field and len(b_marsh_fields) >= 2:
            anchors.builder_req_field, anchors.builder_resp_field = b_marsh_fields[0], b_marsh_fields[1]


def _find_protobuf_anchors(index: DexIndex, anchors: RuntimeAnchors) -> None:
    """Locate GeneratedMessageLite, MessageLite, newMessageInfo, RawMessageInfo, and MapEntryLite."""
    # Direct check for un-obfuscated Protobuf Java Lite
    unobf_gml = "Lcom/google/protobuf/GeneratedMessageLite;"
    if unobf_gml in index.classes:
        dex, cdef = index.classes[unobf_gml]
        for m in cdef.direct_methods + cdef.virtual_methods:
            if (
                m.name == "newMessageInfo"
                and len(m.param_types) == 3
                and m.param_types[1] == "Ljava/lang/String;"
                and m.param_types[2] == "[Ljava/lang/Object;"
            ):
                anchors.generated_message_lite_class = unobf_gml
                anchors.message_lite_iface = m.param_types[0]
                anchors.new_message_info_owner = unobf_gml
                anchors.new_message_info_name = m.name
                break

    if anchors.generated_message_lite_class is None:
        # R8-obfuscated detection: find class with the highest number of subclasses that defines
        # a method (L<MsgIface>;Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/Object;
        best_score = 0
        best: tuple[str, str, str] | None = None
        for desc, (_dex, cdef) in index.classes.items():
            sub_count = len(index.subclasses.get(desc, ()))
            if sub_count < 1:
                continue
            for m in cdef.direct_methods + cdef.virtual_methods:
                if (
                    m.return_type == "Ljava/lang/Object;"
                    and len(m.param_types) == 3
                    and m.param_types[1] == "Ljava/lang/String;"
                    and m.param_types[2] == "[Ljava/lang/Object;"
                    and m.param_types[0].startswith("L")
                    and m.param_types[0] != "Ljava/lang/Object;"
                ):
                    if sub_count > best_score:
                        best_score = sub_count
                        best = (desc, m.name, m.param_types[0])
        if best is not None:
            owner, name, msg_iface = best
            anchors.generated_message_lite_class = owner
            anchors.message_lite_iface = msg_iface
            anchors.new_message_info_owner = owner
            anchors.new_message_info_name = name

    # Locate RawMessageInfo class instantiated by newMessageInfo (or matching <init>(MsgIface, String, Object[]))
    msg_iface = anchors.message_lite_iface
    gml = anchors.generated_message_lite_class
    if gml and gml in index.classes:
        dex, cdef = index.classes[gml]
        nmi = next(
            (m for m in cdef.all_methods if m.name == anchors.new_message_info_name and m.code_off),
            None,
        )
        if nmi:
            for insn in dex.iter_method_insns(nmi.code_off):
                if insn.opcode == OP_NEW_INSTANCE:
                    anchors.raw_message_info_class = dex.get_type(insn.ref)
                    break

    if anchors.raw_message_info_class is None and msg_iface:
        for desc, (_dex, cdef) in index.classes.items():
            for m in cdef.direct_methods:
                if (
                    m.name == "<init>"
                    and m.param_types == (msg_iface, "Ljava/lang/String;", "[Ljava/lang/Object;")
                ):
                    anchors.raw_message_info_class = desc
                    break
            if anchors.raw_message_info_class:
                break

    # Identify MapEntryLite factory methods: (WireFieldType, Object, WireFieldType, Object) -> Self
    for desc, (_dex, cdef) in index.classes.items():
        for m in cdef.direct_methods:
            if (
                len(m.param_types) == 4
                and m.param_types[0] == m.param_types[2]
                and m.param_types[0].startswith("L")
                and m.param_types[0] not in ("Ljava/lang/Object;", "Ljava/lang/String;")
                and m.param_types[1] == "Ljava/lang/Object;"
                and m.param_types[3] == "Ljava/lang/Object;"
                and m.return_type == desc
            ):
                anchors.map_entry_lite_class = desc
                anchors.map_entry_factory_methods.add((desc, m.name))
                break

    # Identify ProtoLiteUtils marshaller implementation(s) implementing Marshaller with <init>(MsgLite)
    if anchors.marshaller_type:
        m_type = anchors.marshaller_type
        impls = set(index.implementors.get(m_type, ()))
        impls.update(index.subclasses.get(m_type, ()))
        for cand_desc in impls:
            entry = index.get_class(cand_desc)
            if not entry:
                continue
            _dex, cdef = entry
            for m in cdef.direct_methods:
                if m.name == "<init>" and len(m.param_types) == 1:
                    pt = m.param_types[0]
                    if pt in (anchors.message_lite_iface, anchors.generated_message_lite_class):
                        anchors.proto_marshaller_classes.add(cand_desc)
                        break
                    # Check if pt is a subclass/implementor of message_lite
                    pt_entry = index.get_class(pt)
                    if pt_entry and pt_entry[1].superclass_desc == anchors.generated_message_lite_class:
                        anchors.proto_marshaller_classes.add(cand_desc)
                        break
        # Fallback: also catch any class with <init>(MessageLite) used as marshaller even if R8 merged iface
        if not anchors.proto_marshaller_classes and anchors.message_lite_iface:
            for desc, (_dex, cdef) in index.classes.items():
                if any(
                    m.name == "<init>" and m.param_types == (anchors.message_lite_iface,)
                    for m in cdef.direct_methods
                ):
                    anchors.proto_marshaller_classes.add(desc)


def detect_anchors(index: DexIndex) -> RuntimeAnchors:
    """Detect all gRPC and Protobuf Lite runtime anchors across the loaded DEX index."""
    anchors = RuntimeAnchors()
    _find_protobuf_anchors(index, anchors)
    mt_class, mt_fields = _find_method_type_enum(index)
    anchors.method_type_class = mt_class
    anchors.method_type_fields = mt_fields
    _find_method_descriptor_and_builder(index, anchors)
    # Re-run marshaller check now that anchors.marshaller_type is populated
    if anchors.marshaller_type and not anchors.proto_marshaller_classes:
        _find_protobuf_anchors(index, anchors)

    gml = anchors.generated_message_lite_class or ""
    md = anchors.method_descriptor_class or ""
    anchors.obfuscated = bool(
        (gml and "com/google/protobuf/" not in gml) or (md and "io/grpc/" not in md)
    )
    return anchors
