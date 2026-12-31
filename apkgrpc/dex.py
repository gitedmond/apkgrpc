"""Pure-Python Dalvik (.dex) binary parser with surrogate-preserving MUTF-8 decoding."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Iterator

# Dalvik instruction width in 16-bit code units for opcodes 0x00..0xFF.
# Values match the official Android Dalvik bytecode format specification.
_OPCODE_WIDTHS: tuple[int, ...] = (
    # 0x00..0x0F
    1, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 1, 1, 1, 1, 1,
    # 0x10..0x1F
    1, 1, 1, 2, 3, 2, 2, 3, 5, 2, 2, 3, 2, 1, 1, 2,
    # 0x20..0x2F
    2, 1, 2, 2, 3, 3, 3, 1, 1, 2, 3, 3, 3, 2, 2, 2,
    # 0x30..0x3F
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1,
    # 0x40..0x4F
    1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    # 0x50..0x5F
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    # 0x60..0x6F
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3,
    # 0x70..0x7F
    3, 3, 3, 1, 3, 3, 3, 3, 3, 1, 1, 1, 1, 1, 1, 1,
    # 0x80..0x8F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    # 0x90..0x9F
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    # 0xA0..0xAF
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    # 0xB0..0xBF
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    # 0xC0..0xCF
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    # 0xD0..0xDF
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    # 0xE0..0xEF
    2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    # 0xF0..0xFF
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 4, 3, 3, 2, 2,
)

# Common Dalvik opcodes
OP_NOP = 0x00
OP_MOVE = 0x01
OP_MOVE_FROM16 = 0x02
OP_MOVE_16 = 0x03
OP_MOVE_OBJECT = 0x07
OP_MOVE_OBJECT_FROM16 = 0x08
OP_MOVE_OBJECT_16 = 0x09
OP_MOVE_RESULT = 0x0A
OP_MOVE_RESULT_OBJECT = 0x0C
OP_CONST_4 = 0x12
OP_CONST_16 = 0x13
OP_CONST = 0x14
OP_CONST_HIGH16 = 0x15
OP_CONST_WIDE_16 = 0x16
OP_CONST_WIDE_32 = 0x17
OP_CONST_STRING = 0x1A
OP_CONST_STRING_JUMBO = 0x1B
OP_CONST_CLASS = 0x1C
OP_NEW_INSTANCE = 0x22
OP_NEW_ARRAY = 0x23
OP_FILLED_NEW_ARRAY = 0x24
OP_FILLED_NEW_ARRAY_RANGE = 0x25
OP_APUT_OBJECT = 0x4D
OP_APUT_BOOLEAN = 0x4E
OP_APUT_BYTE = 0x4F
OP_APUT_CHAR = 0x50
OP_APUT_SHORT = 0x51
OP_IGET_OBJECT = 0x54
OP_IPUT_OBJECT = 0x5B
OP_SGET = 0x60
OP_SGET_OBJECT = 0x62
OP_SPUT_OBJECT = 0x69
OP_INVOKE_VIRTUAL = 0x6E
OP_INVOKE_SUPER = 0x6F
OP_INVOKE_DIRECT = 0x70
OP_INVOKE_STATIC = 0x71
OP_INVOKE_INTERFACE = 0x72
OP_INVOKE_VIRTUAL_RANGE = 0x74
OP_INVOKE_SUPER_RANGE = 0x75
OP_INVOKE_DIRECT_RANGE = 0x76
OP_INVOKE_STATIC_RANGE = 0x77
OP_INVOKE_INTERFACE_RANGE = 0x78
OP_RETURN_VOID = 0x0E
OP_RETURN = 0x0F
OP_RETURN_OBJECT = 0x11

_NO_INDEX = 0xFFFFFFFF


def read_uleb128(data: bytes | memoryview, offset: int) -> tuple[int, int]:
    """Decode an unsigned LEB128 integer from data[offset:]."""
    result = 0
    shift = 0
    while True:
        b = data[offset]
        offset += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, offset
        shift += 7


def _sign_extend(value: int, bits: int) -> int:
    sign_bit = 1 << (bits - 1)
    return (value & (sign_bit - 1)) - (value & sign_bit)


def decode_mutf8_u16(data: bytes | memoryview, offset: int) -> list[int]:
    """Decode Dalvik Modified UTF-8 directly into raw UTF-16 code units (0x0000..0xFFFF).

    Preserves unpaired surrogate code units (>= 0xD800) used by Protobuf Java Lite
    RawMessageInfo strings without mangling them through standard UTF-8 codecs.
    """
    utf16_len, pos = read_uleb128(data, offset)
    units: list[int] = []
    n = len(data)
    while pos < n:
        a = data[pos]
        if a == 0:
            break
        pos += 1
        if a < 0x80:
            units.append(a)
        elif (a & 0xE0) == 0xC0:
            if pos >= n:
                break
            b = data[pos]
            pos += 1
            units.append(((a & 0x1F) << 6) | (b & 0x3F))
        elif (a & 0xF0) == 0xE0:
            if pos + 1 >= n:
                break
            b = data[pos]
            c = data[pos + 1]
            pos += 2
            units.append(((a & 0x0F) << 12) | ((b & 0x3F) << 6) | (c & 0x3F))
        else:
            # Defensive fallback for malformed 4-byte sequence
            units.append(a)
    if utf16_len and len(units) > utf16_len:
        return units[:utf16_len]
    return units


def decode_mutf8_str(data: bytes | memoryview, offset: int) -> str:
    """Decode a Dalvik MUTF-8 string to a Python str, preserving surrogates via surrogatepass."""
    _utf16_len, pos = read_uleb128(data, offset)
    end = pos
    n = len(data)
    while end < n and data[end] != 0:
        end += 1
    raw = bytes(data[pos:end])
    if raw.isascii():
        return raw.decode("ascii")
    units = decode_mutf8_u16(data, offset)
    return "".join(chr(u) for u in units)


@dataclass(slots=True)
class Insn:
    """Decoded single Dalvik instruction."""

    offset: int
    opcode: int
    width: int
    a: int = 0
    b: int = 0
    c: int = 0
    regs: tuple[int, ...] = ()
    ref: int = 0


def iter_dalvik_insns(raw: bytes | memoryview, insns_off: int, insns_size: int) -> Iterator[Insn]:
    """Linearly decode Dalvik instructions from a code_item's insns array.

    Correctly skips packed-switch (0x0100), sparse-switch (0x0200), and
    fill-array-data (0x0300) pseudo-instruction payloads.
    """
    if insns_size <= 0:
        return
    u16 = memoryview(raw)[insns_off : insns_off + insns_size * 2].cast("H")
    i = 0
    while i < insns_size:
        unit0 = u16[i]
        op = unit0 & 0xFF
        if op == 0x00 and unit0 != 0:
            # Pseudo-instruction payload
            if unit0 == 0x0100 and i + 2 <= insns_size:
                size = u16[i + 1]
                i += size * 2 + 4
            elif unit0 == 0x0200 and i + 2 <= insns_size:
                size = u16[i + 1]
                i += size * 4 + 2
            elif unit0 == 0x0300 and i + 4 <= insns_size:
                elem_width = u16[i + 1]
                size = u16[i + 2] | (u16[i + 3] << 16)
                i += (size * elem_width + 1) // 2 + 4
            else:
                i += 1
            continue

        width = _OPCODE_WIDTHS[op]
        if i + width > insns_size:
            break

        aa = (unit0 >> 8) & 0xFF
        if width == 1:
            if op in (OP_MOVE, OP_MOVE_OBJECT):
                yield Insn(i, op, 1, a=aa & 0x0F, b=(aa >> 4) & 0x0F)
            elif op == OP_CONST_4:
                yield Insn(i, op, 1, a=aa & 0x0F, b=_sign_extend((aa >> 4) & 0x0F, 4))
            elif op == 0x28:  # goto 10t
                yield Insn(i, op, 1, b=i + _sign_extend(aa, 8))
            else:
                yield Insn(i, op, 1, a=aa)
        elif width == 2:
            unit1 = u16[i + 1]
            if op in (OP_CONST_STRING, OP_CONST_CLASS, OP_NEW_INSTANCE, OP_SGET, OP_SGET_OBJECT, OP_SPUT_OBJECT):
                yield Insn(i, op, 2, a=aa, ref=unit1)
            elif op in (OP_NEW_ARRAY, OP_IGET_OBJECT, OP_IPUT_OBJECT):
                yield Insn(i, op, 2, a=aa & 0x0F, b=(aa >> 4) & 0x0F, ref=unit1)
            elif op == OP_CONST_16:
                yield Insn(i, op, 2, a=aa, b=_sign_extend(unit1, 16))
            elif op == OP_CONST_HIGH16:
                yield Insn(i, op, 2, a=aa, b=_sign_extend(unit1 << 16, 32))
            elif op == OP_CONST_WIDE_16:
                yield Insn(i, op, 2, a=aa, b=_sign_extend(unit1, 16))
            elif op in (OP_MOVE_FROM16, OP_MOVE_OBJECT_FROM16):
                yield Insn(i, op, 2, a=aa, b=unit1)
            elif op == 0x29 or (0x32 <= op <= 0x3D):  # goto/16, if-*
                yield Insn(i, op, 2, a=aa, b=i + _sign_extend(unit1, 16))
            elif op in (OP_APUT_OBJECT, OP_APUT_BOOLEAN, OP_APUT_BYTE, OP_APUT_CHAR, OP_APUT_SHORT):
                yield Insn(i, op, 2, a=aa, b=unit1 & 0xFF, c=(unit1 >> 8) & 0xFF)
            else:
                yield Insn(i, op, 2, a=aa, b=unit1 & 0xFF, c=(unit1 >> 8) & 0xFF, ref=unit1)
        elif width == 3:
            unit1 = u16[i + 1]
            unit2 = u16[i + 2]
            if op == OP_CONST_STRING_JUMBO:
                yield Insn(i, op, 3, a=aa, ref=unit1 | (unit2 << 16))
            elif op in (OP_CONST, OP_CONST_WIDE_32):
                yield Insn(i, op, 3, a=aa, b=_sign_extend(unit1 | (unit2 << 16), 32))
            elif op == 0x2A:  # goto/32
                yield Insn(i, op, 3, b=i + _sign_extend(unit1 | (unit2 << 16), 32))
            elif op in (OP_MOVE_16, OP_MOVE_OBJECT_16):
                yield Insn(i, op, 3, a=unit1, b=unit2)
            elif op in (
                OP_INVOKE_VIRTUAL,
                OP_INVOKE_SUPER,
                OP_INVOKE_DIRECT,
                OP_INVOKE_STATIC,
                OP_INVOKE_INTERFACE,
                OP_FILLED_NEW_ARRAY,
            ):
                count = (aa >> 4) & 0x0F
                g = aa & 0x0F
                c = unit2 & 0x0F
                d = (unit2 >> 4) & 0x0F
                e = (unit2 >> 8) & 0x0F
                f = (unit2 >> 12) & 0x0F
                regs = (c, d, e, f, g)[:count]
                yield Insn(i, op, 3, a=count, ref=unit1, regs=regs)
            elif op in (
                OP_INVOKE_VIRTUAL_RANGE,
                OP_INVOKE_SUPER_RANGE,
                OP_INVOKE_DIRECT_RANGE,
                OP_INVOKE_STATIC_RANGE,
                OP_INVOKE_INTERFACE_RANGE,
                OP_FILLED_NEW_ARRAY_RANGE,
            ):
                regs = tuple(range(unit2, unit2 + aa))
                yield Insn(i, op, 3, a=aa, ref=unit1, regs=regs)
            else:
                yield Insn(i, op, 3, a=aa, ref=unit1 | (unit2 << 16))
        else:
            yield Insn(i, op, width, a=aa)

        i += width


@dataclass(slots=True)
class FieldInfo:
    field_idx: int
    class_desc: str
    type_desc: str
    name: str
    access_flags: int = 0


@dataclass(slots=True)
class MethodInfo:
    method_idx: int
    class_desc: str
    name: str
    return_type: str
    param_types: tuple[str, ...]
    access_flags: int = 0
    code_off: int = 0


@dataclass
class ClassDef:
    class_desc: str
    access_flags: int
    superclass_desc: str | None
    interfaces: tuple[str, ...]
    static_fields: list[FieldInfo] = field(default_factory=list)
    instance_fields: list[FieldInfo] = field(default_factory=list)
    direct_methods: list[MethodInfo] = field(default_factory=list)
    virtual_methods: list[MethodInfo] = field(default_factory=list)

    @property
    def all_methods(self) -> list[MethodInfo]:
        return self.direct_methods + self.virtual_methods

    @property
    def instance_field_types(self) -> dict[str, str]:
        return {f.name: f.type_desc for f in self.instance_fields}

    @property
    def static_field_types(self) -> dict[str, str]:
        return {f.name: f.type_desc for f in self.static_fields}


class DexFile:
    """Fast, pure-Python Dalvik DEX file reader with lazy string & bytecode decoding."""

    def __init__(self, name: str, data: bytes) -> None:
        self.name = name
        self.data = data
        self._mv = memoryview(data)

        if len(data) < 112 or not data.startswith(b"dex\n"):
            raise ValueError(f"Invalid DEX header in {name}")

        (
            self.string_ids_size,
            self.string_ids_off,
            self.type_ids_size,
            self.type_ids_off,
            self.proto_ids_size,
            self.proto_ids_off,
            self.field_ids_size,
            self.field_ids_off,
            self.method_ids_size,
            self.method_ids_off,
            self.class_defs_size,
            self.class_defs_off,
        ) = struct.unpack_from("<IIIIIIIIIIII", data, 56)

        self._string_cache: dict[int, str] = {}
        self._string_u16_cache: dict[int, list[int]] = {}
        self._string_offsets: list[int] = list(
            struct.unpack_from(f"<{self.string_ids_size}I", data, self.string_ids_off)
        ) if self.string_ids_size else []

        type_str_idxs = (
            struct.unpack_from(f"<{self.type_ids_size}I", data, self.type_ids_off)
            if self.type_ids_size
            else ()
        )
        self.types: list[str] = [self.get_string(idx) for idx in type_str_idxs]

        # Pre-parse proto_ids lazily into tuples (return_type_desc, param_type_descs)
        self._protos: list[tuple[str, tuple[str, ...]]] = []
        for i in range(self.proto_ids_size):
            _shorty_idx, ret_idx, params_off = struct.unpack_from(
                "<III", data, self.proto_ids_off + i * 12
            )
            ret_desc = self.types[ret_idx]
            if params_off == 0:
                params: tuple[str, ...] = ()
            else:
                p_size = struct.unpack_from("<I", data, params_off)[0]
                p_idxs = struct.unpack_from(f"<{p_size}H", data, params_off + 4)
                params = tuple(self.types[pi] for pi in p_idxs)
            self._protos.append((ret_desc, params))

        # Index field_ids and method_ids as raw tuples for speed
        self._field_raw: list[tuple[int, int, int]] = []
        if self.field_ids_size:
            unpacked = struct.iter_unpack(
                "<HHI", self._mv[self.field_ids_off : self.field_ids_off + self.field_ids_size * 8]
            )
            self._field_raw = list(unpacked)

        self._method_raw: list[tuple[int, int, int]] = []
        if self.method_ids_size:
            unpacked = struct.iter_unpack(
                "<HHI", self._mv[self.method_ids_off : self.method_ids_off + self.method_ids_size * 8]
            )
            self._method_raw = list(unpacked)

        self._field_cache: dict[int, FieldInfo] = {}
        self._method_cache: dict[int, MethodInfo] = {}
        self._classes: dict[str, ClassDef] | None = None

    def get_string(self, idx: int) -> str:
        cached = self._string_cache.get(idx)
        if cached is not None:
            return cached
        if idx < 0 or idx >= self.string_ids_size:
            return ""
        s = decode_mutf8_str(self._mv, self._string_offsets[idx])
        self._string_cache[idx] = s
        return s

    def get_string_u16(self, idx: int) -> list[int]:
        cached = self._string_u16_cache.get(idx)
        if cached is not None:
            return cached
        if idx < 0 or idx >= self.string_ids_size:
            return []
        units = decode_mutf8_u16(self._mv, self._string_offsets[idx])
        self._string_u16_cache[idx] = units
        return units

    def get_type(self, idx: int) -> str:
        if 0 <= idx < len(self.types):
            return self.types[idx]
        return ""

    def get_field(self, idx: int) -> FieldInfo:
        cached = self._field_cache.get(idx)
        if cached is not None:
            return cached
        c_idx, t_idx, n_idx = self._field_raw[idx]
        info = FieldInfo(
            field_idx=idx,
            class_desc=self.types[c_idx],
            type_desc=self.types[t_idx],
            name=self.get_string(n_idx),
        )
        self._field_cache[idx] = info
        return info

    def get_method(self, idx: int) -> MethodInfo:
        cached = self._method_cache.get(idx)
        if cached is not None:
            return cached
        c_idx, p_idx, n_idx = self._method_raw[idx]
        ret, params = self._protos[p_idx]
        info = MethodInfo(
            method_idx=idx,
            class_desc=self.types[c_idx],
            name=self.get_string(n_idx),
            return_type=ret,
            param_types=params,
        )
        self._method_cache[idx] = info
        return info

    def get_method_signature_raw(self, idx: int) -> tuple[str, str, str, tuple[str, ...]]:
        """Return (class_desc, name, return_type, param_types) for method_idx."""
        m = self.get_method(idx)
        return m.class_desc, m.name, m.return_type, m.param_types

    def find_method_ids_by_sig(
        self,
        *,
        name: str | None = None,
        return_type: str | None = None,
        param_count: int | None = None,
        class_desc: str | None = None,
    ) -> list[int]:
        """Fast scan over method_ids table without disassembling any bytecode."""
        matches: list[int] = []
        types = self.types
        protos = self._protos
        for idx, (c_idx, p_idx, n_idx) in enumerate(self._method_raw):
            if class_desc is not None and types[c_idx] != class_desc:
                continue
            ret, params = protos[p_idx]
            if return_type is not None and ret != return_type:
                continue
            if param_count is not None and len(params) != param_count:
                continue
            if name is not None and self.get_string(n_idx) != name:
                continue
            matches.append(idx)
        return matches

    def find_string_ids_matching(self, predicate) -> list[int]:
        """Return string indices where predicate(string) is truthy."""
        out: list[int] = []
        for idx in range(self.string_ids_size):
            s = self.get_string(idx)
            if predicate(s):
                out.append(idx)
        return out

    def get_classes(self) -> dict[str, ClassDef]:
        if self._classes is not None:
            return self._classes
        classes: dict[str, ClassDef] = {}
        mv = self._mv
        types = self.types
        for i in range(self.class_defs_size):
            (
                class_idx,
                access_flags,
                superclass_idx,
                interfaces_off,
                _source_file_idx,
                _annotations_off,
                class_data_off,
                _static_values_off,
            ) = struct.unpack_from("<IIIIIIII", mv, self.class_defs_off + i * 32)
            class_desc = types[class_idx]
            super_desc = None if superclass_idx == _NO_INDEX else types[superclass_idx]
            ifaces: tuple[str, ...] = ()
            if interfaces_off != 0:
                if_size = struct.unpack_from("<I", mv, interfaces_off)[0]
                if_idxs = struct.unpack_from(f"<{if_size}H", mv, interfaces_off + 4)
                ifaces = tuple(types[j] for j in if_idxs)

            cdef = ClassDef(
                class_desc=class_desc,
                access_flags=access_flags,
                superclass_desc=super_desc,
                interfaces=ifaces,
            )
            if class_data_off != 0:
                pos = class_data_off
                sf_sz, pos = read_uleb128(mv, pos)
                if_sz, pos = read_uleb128(mv, pos)
                dm_sz, pos = read_uleb128(mv, pos)
                vm_sz, pos = read_uleb128(mv, pos)

                f_idx = 0
                for _ in range(sf_sz):
                    diff, pos = read_uleb128(mv, pos)
                    flags, pos = read_uleb128(mv, pos)
                    f_idx += diff
                    base = self.get_field(f_idx)
                    cdef.static_fields.append(
                        FieldInfo(f_idx, base.class_desc, base.type_desc, base.name, flags)
                    )

                f_idx = 0
                for _ in range(if_sz):
                    diff, pos = read_uleb128(mv, pos)
                    flags, pos = read_uleb128(mv, pos)
                    f_idx += diff
                    base = self.get_field(f_idx)
                    cdef.instance_fields.append(
                        FieldInfo(f_idx, base.class_desc, base.type_desc, base.name, flags)
                    )

                m_idx = 0
                for _ in range(dm_sz):
                    diff, pos = read_uleb128(mv, pos)
                    flags, pos = read_uleb128(mv, pos)
                    code_off, pos = read_uleb128(mv, pos)
                    m_idx += diff
                    base = self.get_method(m_idx)
                    cdef.direct_methods.append(
                        MethodInfo(
                            m_idx, base.class_desc, base.name, base.return_type, base.param_types, flags, code_off
                        )
                    )

                m_idx = 0
                for _ in range(vm_sz):
                    diff, pos = read_uleb128(mv, pos)
                    flags, pos = read_uleb128(mv, pos)
                    code_off, pos = read_uleb128(mv, pos)
                    m_idx += diff
                    base = self.get_method(m_idx)
                    cdef.virtual_methods.append(
                        MethodInfo(
                            m_idx, base.class_desc, base.name, base.return_type, base.param_types, flags, code_off
                        )
                    )

            classes[class_desc] = cdef

        self._classes = classes
        return classes

    def iter_method_insns(self, code_off: int) -> Iterator[Insn]:
        """Decode bytecode instructions for a method given its code_off."""
        if code_off == 0:
            return
        insns_size = struct.unpack_from("<I", self._mv, code_off + 12)[0]
        yield from iter_dalvik_insns(self._mv, code_off + 16, insns_size)

    def raw_code_contains_ref_u16(self, code_off: int, opcode_set: frozenset[int], target_refs: set[int]) -> bool:
        """Ultra-fast pre-filter checking whether a code_item contains an invoke/sget/const referencing target_refs."""
        if code_off == 0 or not target_refs:
            return False
        insns_size = struct.unpack_from("<I", self._mv, code_off + 12)[0]
        if insns_size <= 0:
            return False
        u16 = self._mv[code_off + 16 : code_off + 16 + insns_size * 2].cast("H")
        i = 0
        while i < insns_size:
            unit0 = u16[i]
            op = unit0 & 0xFF
            if op == 0x00 and unit0 != 0:
                if unit0 == 0x0100 and i + 2 <= insns_size:
                    i += u16[i + 1] * 2 + 4
                elif unit0 == 0x0200 and i + 2 <= insns_size:
                    i += u16[i + 1] * 4 + 2
                elif unit0 == 0x0300 and i + 4 <= insns_size:
                    ew = u16[i + 1]
                    sz = u16[i + 2] | (u16[i + 3] << 16)
                    i += (sz * ew + 1) // 2 + 4
                else:
                    i += 1
                continue
            if op in opcode_set and i + 1 < insns_size and u16[i + 1] in target_refs:
                return True
            i += _OPCODE_WIDTHS[op]
        return False

    def iter_code_invoke_refs(self, code_off: int) -> Iterator[int]:
        """Yield all method_idx values referenced by invoke-* instructions in a code_item."""
        if code_off == 0:
            return
        insns_size = struct.unpack_from("<I", self._mv, code_off + 12)[0]
        if insns_size <= 0:
            return
        u16 = self._mv[code_off + 16 : code_off + 16 + insns_size * 2].cast("H")
        i = 0
        while i < insns_size:
            unit0 = u16[i]
            op = unit0 & 0xFF
            if op == 0x00 and unit0 != 0:
                if unit0 == 0x0100 and i + 2 <= insns_size:
                    i += u16[i + 1] * 2 + 4
                elif unit0 == 0x0200 and i + 2 <= insns_size:
                    i += u16[i + 1] * 4 + 2
                elif unit0 == 0x0300 and i + 4 <= insns_size:
                    ew = u16[i + 1]
                    sz = u16[i + 2] | (u16[i + 3] << 16)
                    i += (sz * ew + 1) // 2 + 4
                else:
                    i += 1
                continue
            if (0x6E <= op <= 0x72) or (0x74 <= op <= 0x78):
                if i + 1 < insns_size:
                    yield u16[i + 1]
            i += _OPCODE_WIDTHS[op]


class DexIndex:
    """Unified multi-DEX index across all classes*.dex files in an APK/APKM."""

    def __init__(self, dex_entries: list[tuple[str, bytes]]) -> None:
        self.dex_files: list[DexFile] = [DexFile(name, data) for name, data in dex_entries]
        self.classes: dict[str, tuple[DexFile, ClassDef]] = {}
        self.subclasses: dict[str, list[str]] = {}
        self.implementors: dict[str, list[str]] = {}

        for dex in self.dex_files:
            for desc, cdef in dex.get_classes().items():
                if desc not in self.classes:
                    self.classes[desc] = (dex, cdef)
                    if cdef.superclass_desc:
                        self.subclasses.setdefault(cdef.superclass_desc, []).append(desc)
                    for iface in cdef.interfaces:
                        self.implementors.setdefault(iface, []).append(desc)

    def get_class(self, desc: str) -> tuple[DexFile, ClassDef] | None:
        return self.classes.get(desc)
