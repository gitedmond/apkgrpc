"""Exact Protobuf Java Lite RawMessageInfo UTF-16 varint decoder & <clinit> enum reconstructor."""

from __future__ import annotations

import re
from typing import Any

from apkgrpc.dex import (
    OP_APUT_OBJECT,
    OP_CONST,
    OP_CONST_4,
    OP_CONST_16,
    OP_CONST_CLASS,
    OP_CONST_HIGH16,
    OP_CONST_STRING,
    OP_CONST_STRING_JUMBO,
    OP_FILLED_NEW_ARRAY,
    OP_FILLED_NEW_ARRAY_RANGE,
    OP_INVOKE_DIRECT,
    OP_INVOKE_DIRECT_RANGE,
    OP_INVOKE_STATIC,
    OP_INVOKE_STATIC_RANGE,
    OP_INVOKE_VIRTUAL,
    OP_INVOKE_VIRTUAL_RANGE,
    OP_MOVE,
    OP_MOVE_16,
    OP_MOVE_FROM16,
    OP_MOVE_OBJECT,
    OP_MOVE_OBJECT_16,
    OP_MOVE_OBJECT_FROM16,
    OP_MOVE_RESULT,
    OP_MOVE_RESULT_OBJECT,
    OP_NEW_ARRAY,
    OP_NEW_INSTANCE,
    OP_SGET,
    OP_SGET_OBJECT,
    OP_SPUT_OBJECT,
    ClassDef,
    DexFile,
    DexIndex,
)
from apkgrpc.models import ProtoEnum, ProtoEnumValue, ProtoField, ProtoMessage, ProtoOneof
from apkgrpc.r8_anchors import RuntimeAnchors

# Exact FieldType IDs (0..50) matching com.google.protobuf.FieldType (verified against btyd.java)
FIELD_TYPE_SCALARS: dict[int, str] = {
    0: "double",
    1: "float",
    2: "int64",
    3: "uint64",
    4: "int32",
    5: "fixed64",
    6: "fixed32",
    7: "bool",
    8: "string",
    9: "message",
    10: "bytes",
    11: "uint32",
    12: "enum",
    13: "sfixed32",
    14: "sfixed64",
    15: "sint32",
    16: "sint64",
    17: "group",
}

PACKED_FIELD_TYPES: dict[int, str] = {
    35: "double",
    36: "float",
    37: "int64",
    38: "uint64",
    39: "int32",
    40: "fixed64",
    41: "fixed32",
    42: "bool",
    43: "uint32",
    44: "enum",
    45: "sfixed32",
    46: "sfixed64",
    47: "sint32",
    48: "sint64",
}

# FieldType modifier bit flags in RawMessageInfo (com.google.protobuf.MessageSchema)
_FLAG_REQUIRED = 0x100
_FLAG_ENFORCE_UTF8 = 0x200
_FLAG_CHECK_INITIALIZED = 0x400
_FLAG_LEGACY_ENUM_IS_CLOSED = 0x800
_FLAG_HAS_HAS_BIT = 0x1000

_INVOKE_OPS = frozenset({
    OP_INVOKE_DIRECT,
    OP_INVOKE_DIRECT_RANGE,
    OP_INVOKE_STATIC,
    OP_INVOKE_STATIC_RANGE,
    OP_INVOKE_VIRTUAL,
    OP_INVOKE_VIRTUAL_RANGE,
})

_OBJ_REF_RE = re.compile(r"^L([^;]+);$")

# Standard Protobuf WireFormat.FieldType enum names (for MapEntryLite decoding)
_WIRE_TO_PROTO_TYPE: dict[str, str] = {
    "DOUBLE": "double",
    "FLOAT": "float",
    "INT64": "int64",
    "UINT64": "uint64",
    "INT32": "int32",
    "FIXED64": "fixed64",
    "FIXED32": "fixed32",
    "BOOL": "bool",
    "STRING": "string",
    "GROUP": "group",
    "MESSAGE": "message",
    "BYTES": "bytes",
    "UINT32": "uint32",
    "ENUM": "enum",
    "SFIXED32": "sfixed32",
    "SFIXED64": "sfixed64",
    "SINT32": "sint32",
    "SINT64": "sint64",
}


def read_u16_varint(units: list[int], pos: int) -> tuple[int, int]:
    """Decode a Protobuf Lite RawMessageInfo 13-bit-chunk UTF-16 varint."""
    if pos >= len(units):
        raise IndexError("Unexpected end of RawMessageInfo string")
    c = units[pos]
    pos += 1
    if c < 0xD800:
        return c, pos
    value = c & 0x1FFF
    shift = 13
    while True:
        if pos >= len(units):
            raise IndexError("Truncated RawMessageInfo multi-unit varint")
        c = units[pos]
        pos += 1
        if c < 0xD800:
            return value | (c << shift), pos
        value |= (c & 0x1FFF) << shift
        shift += 13


def encode_u16_varint(value: int) -> list[int]:
    """Encode a non-negative int into RawMessageInfo UTF-16 code units (used by tests)."""
    if value < 0:
        raise ValueError("Negative value not supported")
    if value < 0xD800:
        return [value]
    units: list[int] = []
    while value >= 0xD800:
        units.append(0xD800 | (value & 0x1FFF))
        value >>= 13
    units.append(value)
    return units


def _resolve_field_type_info(ft_id: int) -> tuple[str, str, bool]:
    """Return (proto_type, label, packed) for RawMessageInfo FieldType id 0..68."""
    if 0 <= ft_id <= 17:
        return FIELD_TYPE_SCALARS[ft_id], "", False
    if 18 <= ft_id <= 34:
        return FIELD_TYPE_SCALARS[ft_id - 18], "repeated", False
    if 35 <= ft_id <= 48:
        return PACKED_FIELD_TYPES[ft_id], "repeated", True
    if ft_id == 49:
        return "group", "repeated", False
    if ft_id == 50:
        return "map", "", False
    if 51 <= ft_id <= 68:
        return FIELD_TYPE_SCALARS[ft_id - 51], "", False
    return "bytes", "", False


def _extract_new_message_info_call(
    dex: DexFile, code_off: int, target_method_ids: set[int]
) -> tuple[list[int], list[tuple[str, Any]]] | None:
    """Extract (raw_info_u16_units, objects_array) from a dynamicMethod code_item.

    Preserves branch-entry register snapshots across conditional if-chains/gotos so
    dead switch arms in R8-compiled dynamicMethod() cannot overwrite live array indices.
    """
    regs_str_idx: dict[int, int] = {}
    regs_int: dict[int, int] = {}
    regs_obj: dict[int, tuple[str, Any]] = {}
    regs_arr: dict[int, list[tuple[str, Any]]] = {}
    last_move_target: list[tuple[str, Any]] | None = None
    branch_snapshots: dict[int, tuple[dict[int, int], dict[int, int], dict[int, tuple[str, Any]], dict[int, list[tuple[str, Any]]]]] = {}
    after_uncond_branch = False

    for insn in dex.iter_method_insns(code_off):
        if insn.offset in branch_snapshots and after_uncond_branch:
            s_str, s_int, s_obj, s_arr = branch_snapshots[insn.offset]
            regs_str_idx = dict(s_str)
            regs_int = dict(s_int)
            regs_obj = dict(s_obj)
            regs_arr = {k: list(v) for k, v in s_arr.items()}
            after_uncond_branch = False
        elif insn.offset in branch_snapshots:
            # Prefer live branch snapshot for registers clobbered in short fallthrough dead arms
            s_str, s_int, s_obj, s_arr = branch_snapshots[insn.offset]
            if not regs_arr and s_arr:
                regs_arr = {k: list(v) for k, v in s_arr.items()}

        op = insn.opcode
        if 0x32 <= op <= 0x3D:  # conditional branch if-*
            if insn.b > insn.offset and insn.b not in branch_snapshots:
                branch_snapshots[insn.b] = (
                    dict(regs_str_idx),
                    dict(regs_int),
                    dict(regs_obj),
                    {k: list(v) for k, v in regs_arr.items()},
                )
            continue
        if op in (0x28, 0x29, 0x2A):  # unconditional goto
            if insn.b > insn.offset and insn.b not in branch_snapshots:
                branch_snapshots[insn.b] = (
                    dict(regs_str_idx),
                    dict(regs_int),
                    dict(regs_obj),
                    {k: list(v) for k, v in regs_arr.items()},
                )
            after_uncond_branch = True
            continue
        if op in (0x0E, 0x0F, 0x10, 0x11, 0x27):  # return* / throw
            after_uncond_branch = True
            continue

        if op in (OP_CONST_STRING, OP_CONST_STRING_JUMBO):
            regs_str_idx[insn.a] = insn.ref
            regs_obj[insn.a] = ("str", dex.get_string(insn.ref))
            regs_arr.pop(insn.a, None)
        elif op == OP_CONST_CLASS:
            regs_obj[insn.a] = ("class", dex.get_type(insn.ref))
            regs_arr.pop(insn.a, None)
        elif op in (OP_CONST_4, OP_CONST_16, OP_CONST, OP_CONST_HIGH16):
            regs_int[insn.a] = insn.b
            if insn.b == 0:
                regs_obj[insn.a] = ("null", None)
                regs_arr.pop(insn.a, None)
        elif op == OP_SGET_OBJECT:
            f = dex.get_field(insn.ref)
            regs_obj[insn.a] = ("sget", (f.class_desc, f.name, f.type_desc))
            regs_arr.pop(insn.a, None)
        elif op == OP_SGET:
            regs_obj.pop(insn.a, None)
            regs_arr.pop(insn.a, None)
        elif op == OP_NEW_ARRAY:
            sz = regs_int.get(insn.b)
            if sz is not None and 0 <= sz <= 4096:
                regs_arr[insn.a] = [("unknown", None)] * sz
            else:
                regs_arr[insn.a] = []
        elif op == OP_APUT_OBJECT:
            arr = regs_arr.get(insn.b)
            idx = regs_int.get(insn.c)
            if arr is not None and idx is not None and 0 <= idx < len(arr):
                arr[idx] = regs_obj.get(insn.a, ("unknown", None))
        elif op in (OP_FILLED_NEW_ARRAY, OP_FILLED_NEW_ARRAY_RANGE):
            last_move_target = [regs_obj.get(r, ("unknown", None)) for r in insn.regs]
        elif op == OP_MOVE_RESULT_OBJECT:
            if last_move_target is not None:
                regs_arr[insn.a] = last_move_target
                last_move_target = None
        elif op in (OP_MOVE, OP_MOVE_FROM16, OP_MOVE_16):
            if insn.b in regs_int:
                regs_int[insn.a] = regs_int[insn.b]
            else:
                regs_int.pop(insn.a, None)
        elif op in (OP_MOVE_OBJECT, OP_MOVE_OBJECT_FROM16, OP_MOVE_OBJECT_16):
            if insn.b in regs_str_idx:
                regs_str_idx[insn.a] = regs_str_idx[insn.b]
            else:
                regs_str_idx.pop(insn.a, None)
            if insn.b in regs_obj:
                regs_obj[insn.a] = regs_obj[insn.b]
            else:
                regs_obj.pop(insn.a, None)
            if insn.b in regs_arr:
                regs_arr[insn.a] = regs_arr[insn.b]
            else:
                regs_arr.pop(insn.a, None)
        elif op in _INVOKE_OPS:
            last_move_target = None
            if insn.ref in target_method_ids:
                # Identify (info_str_reg, objects_arr_reg) for either:
                #   static newMessageInfo(defaultInst, info, objects)  -> 3 args: regs[0, 1, 2]
                #   RawMessageInfo.<init>(this, defaultInst, info, objects) -> 4 args: regs[0, 1, 2, 3]
                if len(insn.regs) == 3:
                    info_reg, arr_reg = insn.regs[1], insn.regs[2]
                elif len(insn.regs) == 4:
                    info_reg, arr_reg = insn.regs[2], insn.regs[3]
                else:
                    continue
                str_idx = regs_str_idx.get(info_reg)
                if str_idx is None:
                    continue
                units = dex.get_string_u16(str_idx)
                objects = regs_arr.get(arr_reg, [])
                return units, objects
    return None


def _decode_raw_message_info(
    class_desc: str,
    dex_name: str,
    instance_fields: dict[str, str],
    units: list[int],
    objects: list[tuple[str, Any]],
) -> ProtoMessage | None:
    """Decode RawMessageInfo UTF-16 char stream + Object[] into a ProtoMessage."""
    if not units:
        return None
    try:
        pos = 0
        flags, pos = read_u16_varint(units, pos)
        if (flags & 1) != 0:
            syntax = "proto2"
        elif (flags & 4) == 4:
            syntax = "editions"
        else:
            syntax = "proto3"

        field_count, pos = read_u16_varint(units, pos)
        if field_count == 0:
            return ProtoMessage(
                obfuscated_class=class_desc,
                syntax=syntax,
                is_empty=True,
                dex_name=dex_name,
            )

        oneof_count, pos = read_u16_varint(units, pos)
        has_bits_count, pos = read_u16_varint(units, pos)
        _min_field_num, pos = read_u16_varint(units, pos)
        _max_field_num, pos = read_u16_varint(units, pos)
        _num_entries, pos = read_u16_varint(units, pos)
        _map_field_count, pos = read_u16_varint(units, pos)
        _repeated_field_count, pos = read_u16_varint(units, pos)
        _check_initialized, pos = read_u16_varint(units, pos)

        obj_idx = 0

        def next_obj() -> tuple[str, Any]:
            nonlocal obj_idx
            if obj_idx < len(objects):
                val = objects[obj_idx]
                obj_idx += 1
                return val
            return ("unknown", None)

        oneofs: list[ProtoOneof] = []
        for oi in range(oneof_count):
            val_kind, val_v = next_obj()
            case_kind, case_v = next_obj()
            val_name = str(val_v) if val_kind == "str" else f"oneof_{oi}_val"
            case_name = str(case_v) if case_kind == "str" else f"oneof_{oi}_case"
            oneofs.append(
                ProtoOneof(
                    index=oi,
                    name=f"oneof_{oi}",
                    value_field=val_name,
                    case_field=case_name,
                )
            )

        # Skip hasBits field names
        for _ in range(has_bits_count):
            next_obj()

        is_proto2 = syntax == "proto2"
        is_proto3 = syntax == "proto3"
        is_editions = syntax == "editions"

        fields: list[ProtoField] = []
        for _ in range(field_count):
            if pos >= len(units):
                break
            field_number, pos = read_u16_varint(units, pos)
            raw_type, pos = read_u16_varint(units, pos)
            ft = raw_type & 0xFF
            proto_type, label, packed = _resolve_field_type_info(ft)
            submessage_class: str | None = None
            enum_ref: str | None = None
            map_holder_ref: tuple[str, str, str] | None = None
            oneof_index: int | None = None
            obf_field_name = ""

            if ft >= 51:
                # Oneof field
                oneof_index, pos = read_u16_varint(units, pos)
                base_ft = ft - 51
                if base_ft in (9, 17):  # MESSAGE / GROUP
                    k, v = next_obj()
                    if k == "class":
                        submessage_class = str(v)
                elif base_ft == 12:  # ENUM
                    if is_proto2 or (raw_type & _FLAG_LEGACY_ENUM_IS_CLOSED) or (
                        is_editions and (raw_type & _FLAG_LEGACY_ENUM_IS_CLOSED)
                    ):
                        k, v = next_obj()
                        if k == "sget" and isinstance(v, tuple):
                            enum_ref = v[0]
                        elif k == "class":
                            enum_ref = str(v)
            else:
                # Regular field: pop java field name first
                fn_kind, fn_val = next_obj()
                if fn_kind == "str":
                    obf_field_name = str(fn_val)
                java_type = instance_fields.get(obf_field_name, "")

                if ft in (9, 17):  # Singular MESSAGE / GROUP
                    if java_type.startswith("L") and java_type.endswith(";"):
                        submessage_class = java_type
                elif ft in (27, 49):  # MESSAGE_LIST / GROUP_LIST
                    k, v = next_obj()
                    if k == "class":
                        submessage_class = str(v)
                elif ft == 50:  # MAP
                    k, v = next_obj()
                    if k == "sget" and isinstance(v, tuple):
                        map_holder_ref = v
                elif ft in (12, 30, 44):  # ENUM / ENUM_LIST / ENUM_LIST_PACKED
                    if is_proto2 or (raw_type & _FLAG_LEGACY_ENUM_IS_CLOSED):
                        k, v = next_obj()
                        if k == "sget" and isinstance(v, tuple):
                            enum_ref = v[0]
                        elif k == "class":
                            enum_ref = str(v)

                # In Protobuf MessageSchema, singular fields consume a hasBitsIndex varint
                # if proto2, or if proto3/editions with HAS_HAS_BIT (0x1000).
                if ft <= 17:
                    if is_proto2:
                        # Proto2 non-oneof singular fields always carry a presenceBitFieldMask slot
                        if pos < len(units):
                            _has_bits_idx, pos = read_u16_varint(units, pos)
                    elif raw_type & _FLAG_HAS_HAS_BIT:
                        if pos < len(units):
                            _has_bits_idx, pos = read_u16_varint(units, pos)

                # Label determination
                if 18 <= ft <= 49:
                    label = "repeated"
                elif ft == 50:
                    label = ""
                elif is_proto2:
                    label = "required" if (raw_type & _FLAG_REQUIRED) else "optional"
                elif is_proto3 and ft <= 17 and (raw_type & _FLAG_HAS_HAS_BIT) and ft != 9:
                    label = "optional"
                else:
                    label = ""

            # Carry map holder temporarily inside submessage_class marker? Better: resolve in caller
            pf = ProtoField(
                number=field_number,
                name=f"field_{field_number}",
                proto_type=proto_type,
                field_type_id=ft,
                label=label,
                packed=packed,
                submessage_class=submessage_class,
                enum_class=enum_ref,
                oneof_index=oneof_index,
                obfuscated_field_name=obf_field_name,
            )
            if map_holder_ref is not None:
                pf.map_key_type = "string"
                pf.map_value_type = "bytes"
                pf.map_value_class = f"__MAP_HOLDER__:{map_holder_ref[0]}::{map_holder_ref[1]}"
            fields.append(pf)

        fields.sort(key=lambda f: f.number)
        return ProtoMessage(
            obfuscated_class=class_desc,
            syntax=syntax,
            fields=fields,
            oneofs=oneofs,
            is_empty=False,
            dex_name=dex_name,
        )
    except Exception:
        return None


def _build_wire_type_map(index: DexIndex) -> dict[tuple[str, str], str]:
    """Scan any WireFormat$FieldType-like enum <clinit> to map (class_desc, field_name) -> proto scalar."""
    result: dict[tuple[str, str], str] = {}
    target_names = frozenset(_WIRE_TO_PROTO_TYPE.keys())
    for desc, (dex, cdef) in index.classes.items():
        self_statics = [f for f in cdef.static_fields if f.type_desc == desc]
        if len(self_statics) < 16 or len(self_statics) > 24:
            continue
        clinit = next((m for m in cdef.direct_methods if m.name == "<clinit>" and m.code_off), None)
        if clinit is None:
            continue
        str_regs: dict[int, str] = {}
        inst_label: dict[int, str] = {}
        found: dict[tuple[str, str], str] = {}
        for insn in dex.iter_method_insns(clinit.code_off):
            op = insn.opcode
            if op in (OP_CONST_STRING, OP_CONST_STRING_JUMBO):
                s = dex.get_string(insn.ref)
                if s in target_names:
                    str_regs[insn.a] = _WIRE_TO_PROTO_TYPE[s]
                else:
                    str_regs.pop(insn.a, None)
            elif op == OP_NEW_INSTANCE:
                inst_label.pop(insn.a, None)
            elif op in (OP_INVOKE_DIRECT, OP_INVOKE_DIRECT_RANGE):
                m = dex.get_method(insn.ref)
                if m.class_desc == desc and m.name == "<init>" and len(insn.regs) >= 2:
                    pt = str_regs.get(insn.regs[1])
                    if pt:
                        inst_label[insn.regs[0]] = pt
            elif op in (OP_MOVE_OBJECT, OP_MOVE_OBJECT_FROM16, OP_MOVE_OBJECT_16):
                if insn.b in inst_label:
                    inst_label[insn.a] = inst_label[insn.b]
            elif op == OP_SPUT_OBJECT:
                f = dex.get_field(insn.ref)
                if f.class_desc == desc and f.type_desc == desc:
                    pt = inst_label.get(insn.a)
                    if pt:
                        found[(desc, f.name)] = pt
        if len(found) >= 16:
            result.update(found)
    return result


def _resolve_map_holder(
    index: DexIndex,
    holder_class: str,
    holder_field: str,
    anchors: RuntimeAnchors,
    wire_types: dict[tuple[str, str], str],
    cache: dict[tuple[str, str], tuple[str, str, str | None]],
) -> tuple[str, str, str | None]:
    """Inspect a MapEntryLite default-entry holder <clinit> to recover (key_type, val_type, val_msg_class)."""
    key = (holder_class, holder_field)
    if key in cache:
        return cache[key]
    default = ("string", "bytes", None)
    entry = index.get_class(holder_class)
    if not entry:
        cache[key] = default
        return default
    dex, cdef = entry
    clinit = next((m for m in cdef.direct_methods if m.name == "<clinit>" and m.code_off), None)
    if clinit is None:
        cache[key] = default
        return default

    regs_sget: dict[int, tuple[str, str]] = {}
    regs_val_cls: dict[int, str] = {}
    regs_entry: dict[int, tuple[str, str, str | None]] = {}
    last_entry: tuple[str, str, str | None] | None = None

    for insn in dex.iter_method_insns(clinit.code_off):
        op = insn.opcode
        if op == OP_SGET_OBJECT:
            f = dex.get_field(insn.ref)
            regs_sget[insn.a] = (f.class_desc, f.name)
            regs_val_cls[insn.a] = f.class_desc
        elif op in (OP_MOVE_OBJECT, OP_MOVE_OBJECT_FROM16, OP_MOVE_OBJECT_16):
            if insn.b in regs_sget:
                regs_sget[insn.a] = regs_sget[insn.b]
            if insn.b in regs_val_cls:
                regs_val_cls[insn.a] = regs_val_cls[insn.b]
            if insn.b in regs_entry:
                regs_entry[insn.a] = regs_entry[insn.b]
        elif op in (OP_INVOKE_STATIC, OP_INVOKE_STATIC_RANGE, OP_INVOKE_DIRECT, OP_INVOKE_DIRECT_RANGE):
            m = dex.get_method(insn.ref)
            if (
                len(m.param_types) == 4
                and m.param_types[0] == m.param_types[2]
                and m.param_types[1] == "Ljava/lang/Object;"
                and m.param_types[3] == "Ljava/lang/Object;"
            ) or (m.class_desc, m.name) in anchors.map_entry_factory_methods:
                offset = 1 if op in (OP_INVOKE_DIRECT, OP_INVOKE_DIRECT_RANGE) else 0
                if len(insn.regs) >= offset + 4:
                    kt = wire_types.get(regs_sget.get(insn.regs[offset], ("", "")), "string")
                    vt = wire_types.get(regs_sget.get(insn.regs[offset + 2], ("", "")), "bytes")
                    v_cls: str | None = None
                    if vt == "message":
                        vc = regs_val_cls.get(insn.regs[offset + 3])
                        if vc and vc in index.classes:
                            v_cls = vc
                    if kt in ("message", "group", "bytes", "float", "double", "enum"):
                        kt = "string"
                    last_entry = (kt, vt, v_cls)
        elif op == OP_MOVE_RESULT_OBJECT and last_entry is not None:
            regs_entry[insn.a] = last_entry
            last_entry = None
        elif op == OP_SPUT_OBJECT:
            f = dex.get_field(insn.ref)
            if f.class_desc == holder_class and f.name == holder_field:
                resolved = regs_entry.get(insn.a, last_entry or default)
                cache[key] = resolved
                return resolved

    cache[key] = default
    return default


def reconstruct_enum(dex: DexFile, cdef: ClassDef) -> ProtoEnum | None:
    """Reconstruct a Protobuf enum's named constants and wire numbers from <clinit> bytecode."""
    clinit = next((m for m in cdef.direct_methods if m.name == "<clinit>" and m.code_off), None)
    if clinit is None:
        return None
    desc = cdef.class_desc
    has_3arg_init = any(
        m.name == "<init>" and m.param_types == ("Ljava/lang/String;", "I", "I")
        for m in cdef.direct_methods
    )
    has_2arg_init = any(
        m.name == "<init>" and m.param_types == ("Ljava/lang/String;", "I")
        for m in cdef.direct_methods
    )
    if not has_3arg_init and not has_2arg_init:
        return None

    str_regs: dict[int, str] = {}
    int_regs: dict[int, int] = {}
    seen: dict[str, int] = {}
    inst_val: dict[int, tuple[str, int]] = {}

    for insn in dex.iter_method_insns(clinit.code_off):
        op = insn.opcode
        if op in (OP_CONST_STRING, OP_CONST_STRING_JUMBO):
            str_regs[insn.a] = dex.get_string(insn.ref)
        elif op in (OP_CONST_4, OP_CONST_16, OP_CONST, OP_CONST_HIGH16):
            int_regs[insn.a] = insn.b
        elif op in (OP_MOVE, OP_MOVE_FROM16, OP_MOVE_16):
            if insn.b in int_regs:
                int_regs[insn.a] = int_regs[insn.b]
            else:
                int_regs.pop(insn.a, None)
        elif op in (OP_MOVE_OBJECT, OP_MOVE_OBJECT_FROM16, OP_MOVE_OBJECT_16):
            if insn.b in str_regs:
                str_regs[insn.a] = str_regs[insn.b]
            if insn.b in inst_val:
                inst_val[insn.a] = inst_val[insn.b]
        elif op == OP_NEW_INSTANCE:
            inst_val.pop(insn.a, None)
        elif op in (OP_INVOKE_DIRECT, OP_INVOKE_DIRECT_RANGE):
            m = dex.get_method(insn.ref)
            if m.class_desc == desc and m.name == "<init>":
                if m.param_types == ("Ljava/lang/String;", "I", "I") and len(insn.regs) >= 4:
                    name = str_regs.get(insn.regs[1])
                    wire_num = int_regs.get(insn.regs[3])
                    if name is not None and wire_num is not None:
                        seen[name] = wire_num
                        inst_val[insn.regs[0]] = (name, wire_num)
                elif m.param_types == ("Ljava/lang/String;", "I") and len(insn.regs) >= 3 and not has_3arg_init:
                    name = str_regs.get(insn.regs[1])
                    ordinal = int_regs.get(insn.regs[2])
                    if name is not None and ordinal is not None:
                        seen[name] = ordinal
                        inst_val[insn.regs[0]] = (name, ordinal)

    if not seen:
        return None
    # Preserve wire-number ascending order (UNSPECIFIED=0 first)
    values = [ProtoEnumValue(name=n, number=v) for n, v in sorted(seen.items(), key=lambda kv: (kv[1], kv[0]))]
    return ProtoEnum(
        obfuscated_class=desc,
        values=values,
        source="clinit_3arg" if has_3arg_init else "clinit_2arg",
        dex_name=dex.name,
    )


def _resolve_enum_verifier_to_enum(
    index: DexIndex, verifier_class: str, cache: dict[str, str | None]
) -> str | None:
    """Follow an Internal$EnumVerifier class to its backing Protobuf enum class."""
    if verifier_class in cache:
        return cache[verifier_class]
    entry = index.get_class(verifier_class)
    if not entry:
        cache[verifier_class] = None
        return None
    dex, cdef = entry
    # If the verifier itself IS an enum class
    if any(m.name == "<init>" and m.param_types == ("Ljava/lang/String;", "I", "I") for m in cdef.direct_methods):
        cache[verifier_class] = verifier_class
        return verifier_class
    # Look for static method call returning an enum class (e.g., EnumClass.forNumber(int))
    for m in cdef.virtual_methods:
        if m.param_types == ("I",) and m.return_type == "Z" and m.code_off:
            for insn in dex.iter_method_insns(m.code_off):
                if insn.opcode in (OP_INVOKE_STATIC, OP_INVOKE_STATIC_RANGE):
                    target = dex.get_method(insn.ref)
                    if target.param_types == ("I",) and target.return_type.startswith("L"):
                        t_entry = index.get_class(target.return_type)
                        if t_entry and any(
                            tm.name == "<init>" and tm.param_types == ("Ljava/lang/String;", "I", "I")
                            for tm in t_entry[1].direct_methods
                        ):
                            cache[verifier_class] = target.return_type
                            return target.return_type
    cache[verifier_class] = None
    return None


def decode_all_messages_and_enums(
    index: DexIndex,
    anchors: RuntimeAnchors,
    *,
    only_classes: set[str] | None = None,
) -> tuple[dict[str, ProtoMessage], dict[str, ProtoEnum]]:
    """Decode Protobuf Lite messages (and lazily expand transitive submessages/enums)."""
    messages: dict[str, ProtoMessage] = {}
    enums: dict[str, ProtoEnum] = {}
    if not anchors.new_message_info_owner and not anchors.raw_message_info_class:
        return messages, enums

    # Pre-compute target method_ids per DEX for fast lookup.
    # Note: Javac/R8 emits invoke-static on the *subclass* descriptor (e.g. Lbcbx;->newMessageInfo),
    # not always the superclass descriptor (Lbtyp;->newMessageInfo), so match by name + signature.
    dex_target_mids: dict[str, set[int]] = {}
    msg_iface = anchors.message_lite_iface
    for dex in index.dex_files:
        mids: set[int] = set()
        if anchors.new_message_info_name:
            for mid in dex.find_method_ids_by_sig(
                name=anchors.new_message_info_name,
                return_type="Ljava/lang/Object;",
                param_count=3,
            ):
                m_info = dex.get_method(mid)
                if (
                    m_info.param_types[1] == "Ljava/lang/String;"
                    and m_info.param_types[2] == "[Ljava/lang/Object;"
                    and (msg_iface is None or m_info.param_types[0] == msg_iface)
                ):
                    mids.add(mid)
        if anchors.raw_message_info_class:
            mids.update(
                dex.find_method_ids_by_sig(
                    class_desc=anchors.raw_message_info_class,
                    name="<init>",
                    param_count=3,
                )
            )
        dex_target_mids[dex.name] = mids

    # Choose candidate message classes
    gml = anchors.generated_message_lite_class
    if only_classes is not None:
        queue = list(only_classes)
    elif gml:
        queue = list(index.subclasses.get(gml, ()))
    else:
        queue = list(index.classes.keys())

    visited: set[str] = set()
    verifier_cache: dict[str, str | None] = {}
    map_cache: dict[tuple[str, str], tuple[str, str, str | None]] = {}
    wire_types: dict[tuple[str, str], str] | None = None

    while queue:
        cls_desc = queue.pop()
        if cls_desc in visited or not cls_desc.startswith("L"):
            continue
        visited.add(cls_desc)
        entry = index.get_class(cls_desc)
        if not entry:
            continue
        dex, cdef = entry
        mids = dex_target_mids.get(dex.name)
        if not mids:
            continue

        # Search virtual methods (dynamicMethod) first, then direct methods
        extracted = None
        for m in cdef.virtual_methods + cdef.direct_methods:
            if not m.code_off:
                continue
            if len(m.param_types) == 3 and m.return_type == "Ljava/lang/Object;":
                extracted = _extract_new_message_info_call(dex, m.code_off, mids)
                if extracted is not None:
                    break
        if extracted is None:
            # Check remaining methods (rare helper/inlined cases)
            for m in cdef.virtual_methods + cdef.direct_methods:
                if not m.code_off:
                    continue
                if dex.raw_code_contains_ref_u16(m.code_off, _INVOKE_OPS, mids):
                    extracted = _extract_new_message_info_call(dex, m.code_off, mids)
                    if extracted is not None:
                        break
        if extracted is None:
            continue

        units, objects = extracted
        msg = _decode_raw_message_info(cls_desc, dex.name, cdef.instance_field_types, units, objects)
        if msg is None:
            continue

        # Resolve map holders, enum verifiers, and enqueue referenced submessages/enums
        for pf in msg.fields:
            if pf.proto_type == "map" and pf.map_value_class and pf.map_value_class.startswith("__MAP_HOLDER__:"):
                if wire_types is None:
                    wire_types = _build_wire_type_map(index)
                _, rest = pf.map_value_class.split(":", 1)
                h_cls, h_fld = rest.split("::", 1)
                kt, vt, v_cls = _resolve_map_holder(index, h_cls, h_fld, anchors, wire_types, map_cache)
                pf.map_key_type = kt
                pf.map_value_type = vt
                pf.map_value_class = v_cls
                if v_cls and v_cls not in visited:
                    queue.append(v_cls)
            if pf.submessage_class and pf.submessage_class not in visited:
                queue.append(pf.submessage_class)
            if pf.enum_class:
                resolved_enum = _resolve_enum_verifier_to_enum(index, pf.enum_class, verifier_cache)
                pf.enum_class = resolved_enum
                if resolved_enum and resolved_enum not in enums:
                    e_entry = index.get_class(resolved_enum)
                    if e_entry:
                        pe = reconstruct_enum(e_entry[0], e_entry[1])
                        if pe:
                            enums[resolved_enum] = pe

        messages[cls_desc] = msg

    return messages, enums
