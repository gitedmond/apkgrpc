"""Pure-Python Dalvik DEX 035 binary builder for offline, legally clean unit tests."""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass, field

from apkgrpc.protobuf_lite import encode_u16_varint


def _uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def encode_mutf8_units(units: list[int]) -> bytes:
    """Encode raw UTF-16 code units (including unpaired surrogates >= 0xD800) to Dalvik MUTF-8."""
    out = bytearray(_uleb128(len(units)))
    for u in units:
        if u == 0:
            out.extend((0xC0, 0x80))
        elif u < 0x80:
            out.append(u)
        elif u < 0x800:
            out.append(0xC0 | (u >> 6))
            out.append(0x80 | (u & 0x3F))
        else:
            out.append(0xE0 | (u >> 12))
            out.append(0x80 | ((u >> 6) & 0x3F))
            out.append(0x80 | (u & 0x3F))
    out.append(0)
    return bytes(out)


def encode_mutf8_str(s: str) -> bytes:
    return encode_mutf8_units([ord(c) for c in s])


def build_raw_message_info(
    *,
    proto2: bool = False,
    field_specs: list[tuple[int, int, int | None]],
    oneof_count: int = 0,
    has_bits_count: int = 0,
    map_count: int = 0,
    repeated_count: int = 0,
) -> list[int]:
    """Encode a RawMessageInfo UTF-16 unit stream matching MessageSchema layout."""
    flags = 1 if proto2 else 0
    units: list[int] = []
    units.extend(encode_u16_varint(flags))
    units.extend(encode_u16_varint(len(field_specs)))
    if not field_specs:
        return units
    fnums = [fs[0] for fs in field_specs]
    units.extend(encode_u16_varint(oneof_count))
    units.extend(encode_u16_varint(has_bits_count))
    units.extend(encode_u16_varint(min(fnums)))
    units.extend(encode_u16_varint(max(fnums)))
    units.extend(encode_u16_varint(len(field_specs)))
    units.extend(encode_u16_varint(map_count))
    units.extend(encode_u16_varint(repeated_count))
    units.extend(encode_u16_varint(0))  # checkInitialized
    for fnum, raw_type, extra in field_specs:
        units.extend(encode_u16_varint(fnum))
        units.extend(encode_u16_varint(raw_type))
        if extra is not None:
            units.extend(encode_u16_varint(extra))
    return units


# --- Tiny Dalvik instruction encoders (16-bit code unit lists) ---

def op_const_4(reg: int, val: int) -> list[int]:
    return [0x12 | (((val & 0x0F) << 4) | (reg & 0x0F)) << 8]


def op_const_16(reg: int, val: int) -> list[int]:
    return [0x13 | (reg << 8), val & 0xFFFF]


def op_const_string(reg: int, str_idx: int) -> list[int]:
    return [0x1A | (reg << 8), str_idx]


def op_const_class(reg: int, type_idx: int) -> list[int]:
    return [0x1C | (reg << 8), type_idx]


def op_new_instance(reg: int, type_idx: int) -> list[int]:
    return [0x22 | (reg << 8), type_idx]


def op_new_array(arr_reg: int, len_reg: int, type_idx: int) -> list[int]:
    return [0x23 | (((len_reg << 4) | arr_reg) << 8), type_idx]


def op_aput_object(val_reg: int, arr_reg: int, idx_reg: int) -> list[int]:
    return [0x4D | (val_reg << 8), arr_reg | (idx_reg << 8)]


def op_iget_object(dst_reg: int, obj_reg: int, field_idx: int) -> list[int]:
    return [0x54 | (((obj_reg << 4) | dst_reg) << 8), field_idx]


def op_iput_object(src_reg: int, obj_reg: int, field_idx: int) -> list[int]:
    return [0x5B | (((obj_reg << 4) | src_reg) << 8), field_idx]


def op_sget_object(dst_reg: int, field_idx: int) -> list[int]:
    return [0x62 | (dst_reg << 8), field_idx]


def op_sput_object(src_reg: int, field_idx: int) -> list[int]:
    return [0x69 | (src_reg << 8), field_idx]


def op_move_result_object(dst_reg: int) -> list[int]:
    return [0x0C | (dst_reg << 8)]


def op_return_object(reg: int) -> list[int]:
    return [0x11 | (reg << 8)]


def op_return_void() -> list[int]:
    return [0x0E]


def _op_invoke(opcode: int, method_idx: int, regs: list[int]) -> list[int]:
    n = len(regs)
    padded = regs + [0] * (5 - n)
    w0 = opcode | (((n << 4) | padded[4]) << 8)
    w2 = padded[0] | (padded[1] << 4) | (padded[2] << 8) | (padded[3] << 12)
    return [w0, method_idx, w2]


def op_invoke_direct(method_idx: int, regs: list[int]) -> list[int]:
    return _op_invoke(0x70, method_idx, regs)


def op_invoke_static(method_idx: int, regs: list[int]) -> list[int]:
    return _op_invoke(0x71, method_idx, regs)


def op_invoke_virtual(method_idx: int, regs: list[int]) -> list[int]:
    return _op_invoke(0x6E, method_idx, regs)


@dataclass
class _MethodSpec:
    name: str
    ret_type: str
    params: tuple[str, ...]
    access_flags: int = 0x0001
    is_direct: bool = False
    regs_size: int = 8
    ins_size: int = 0
    outs_size: int = 4
    code_builder: object | None = None


@dataclass
class _FieldSpec:
    name: str
    type_desc: str
    access_flags: int = 0x0001
    is_static: bool = False


@dataclass
class _ClassSpec:
    class_desc: str
    superclass: str = "Ljava/lang/Object;"
    interfaces: tuple[str, ...] = ()
    access_flags: int = 0x0001
    fields: list[_FieldSpec] = field(default_factory=list)
    methods: list[_MethodSpec] = field(default_factory=list)


class DexBuilder:
    """Minimal DEX 035 assembler."""

    def __init__(self) -> None:
        self._strings: list[tuple[int, ...]] = []
        self._str_map: dict[tuple[int, ...], int] = {}
        self._types: set[str] = set()
        self._protos: set[tuple[str, tuple[str, ...]]] = set()
        self._fields: set[tuple[str, str, str]] = set()
        self._methods: set[tuple[str, str, str, tuple[str, ...]]] = set()
        self._classes: list[_ClassSpec] = []

    def add_str(self, s: str) -> int:
        key = tuple(ord(c) for c in s)
        return self.add_u16_str(list(key))

    def add_u16_str(self, units: list[int]) -> int:
        key = tuple(units)
        if key not in self._str_map:
            self._str_map[key] = len(self._strings)
            self._strings.append(key)
        return self._str_map[key]

    def add_type(self, desc: str) -> None:
        self._types.add(desc)
        self.add_str(desc)

    def add_proto(self, ret: str, params: tuple[str, ...]) -> None:
        self.add_type(ret)
        for p in params:
            self.add_type(p)
        shorty = self._shorty(ret) + "".join(self._shorty(p) for p in params)
        self.add_str(shorty)
        self._protos.add((ret, params))

    def _shorty(self, desc: str) -> str:
        if desc.startswith(("L", "[")):
            return "L"
        return desc

    def add_field(self, cls: str, name: str, t_desc: str) -> None:
        self.add_type(cls)
        self.add_type(t_desc)
        self.add_str(name)
        self._fields.add((cls, name, t_desc))

    def add_method(self, cls: str, name: str, ret: str, params: tuple[str, ...]) -> None:
        self.add_type(cls)
        self.add_str(name)
        self.add_proto(ret, params)
        self._methods.add((cls, name, ret, params))

    def add_class(self, spec: _ClassSpec) -> None:
        self.add_type(spec.class_desc)
        self.add_type(spec.superclass)
        for i in spec.interfaces:
            self.add_type(i)
        for f in spec.fields:
            self.add_field(spec.class_desc, f.name, f.type_desc)
        for m in spec.methods:
            self.add_method(spec.class_desc, m.name, m.ret_type, m.params)
        self._classes.append(spec)

    def build(self) -> bytes:
        # Sort strings lexicographically by code unit (DEX requirement)
        str_list = sorted(self._strings)
        s_idx = {k: i for i, k in enumerate(str_list)}

        def si(s: str) -> int:
            return s_idx[tuple(ord(c) for c in s)]

        def sui(units: list[int]) -> int:
            return s_idx[tuple(units)]

        type_list = sorted(self._types)
        t_idx = {t: i for i, t in enumerate(type_list)}

        proto_list = sorted(self._protos, key=lambda p: (t_idx[p[0]], [t_idx[x] for x in p[1]]))
        p_idx = {p: i for i, p in enumerate(proto_list)}

        field_list = sorted(self._fields, key=lambda f: (t_idx[f[0]], si(f[1]), t_idx[f[2]]))
        f_idx = {f: i for i, f in enumerate(field_list)}

        method_list = sorted(
            self._methods, key=lambda m: (t_idx[m[0]], si(m[1]), p_idx[(m[2], m[3])])
        )
        m_idx = {m: i for i, m in enumerate(method_list)}

        ctx = {
            "s": si,
            "su": sui,
            "t": lambda d: t_idx[d],
            "f": lambda c, n, td: f_idx[(c, n, td)],
            "m": lambda c, n, r, ps: m_idx[(c, n, r, ps)],
        }

        # Header + fixed ID tables layout
        header_size = 112
        string_ids_off = header_size
        type_ids_off = string_ids_off + len(str_list) * 4
        proto_ids_off = type_ids_off + len(type_list) * 4
        field_ids_off = proto_ids_off + len(proto_list) * 12
        method_ids_off = field_ids_off + len(field_list) * 8
        class_defs_off = method_ids_off + len(method_list) * 8
        data_off = class_defs_off + len(self._classes) * 32

        data = bytearray()

        def align4() -> None:
            while (data_off + len(data)) % 4 != 0:
                data.append(0)

        # 1. String data items
        str_offsets: list[int] = []
        for units in str_list:
            str_offsets.append(data_off + len(data))
            data.extend(encode_mutf8_units(list(units)))

        # 2. Type lists for protos and interfaces
        proto_param_offs: dict[tuple[str, tuple[str, ...]], int] = {}
        for p in proto_list:
            if p[1]:
                align4()
                proto_param_offs[p] = data_off + len(data)
                data.extend(struct.pack("<I", len(p[1])))
                for pt in p[1]:
                    data.extend(struct.pack("<H", t_idx[pt]))
                if len(p[1]) % 2 == 1:
                    data.extend(b"\x00\x00")
            else:
                proto_param_offs[p] = 0

        iface_offs: dict[str, int] = {}
        for c in self._classes:
            if c.interfaces:
                align4()
                iface_offs[c.class_desc] = data_off + len(data)
                data.extend(struct.pack("<I", len(c.interfaces)))
                for it in c.interfaces:
                    data.extend(struct.pack("<H", t_idx[it]))
                if len(c.interfaces) % 2 == 1:
                    data.extend(b"\x00\x00")
            else:
                iface_offs[c.class_desc] = 0

        # 3. Code items + class_data_items
        class_data_offs: dict[str, int] = {}
        for c in self._classes:
            code_offs: dict[tuple[str, tuple[str, ...]], int] = {}
            for m in c.methods:
                if m.code_builder is None:
                    code_offs[(m.name, m.params)] = 0
                    continue
                insns: list[int] = m.code_builder(ctx)
                align4()
                code_offs[(m.name, m.params)] = data_off + len(data)
                data.extend(
                    struct.pack(
                        "<HHHHII",
                        m.regs_size,
                        m.ins_size,
                        m.outs_size,
                        0,  # tries_size
                        0,  # debug_info_off
                        len(insns),
                    )
                )
                for u in insns:
                    data.extend(struct.pack("<H", u & 0xFFFF))

            sf = sorted([f for f in c.fields if f.is_static], key=lambda f: f_idx[(c.class_desc, f.name, f.type_desc)])
            inf = sorted([f for f in c.fields if not f.is_static], key=lambda f: f_idx[(c.class_desc, f.name, f.type_desc)])
            dm = sorted([m for m in c.methods if m.is_direct], key=lambda m: m_idx[(c.class_desc, m.name, m.ret_type, m.params)])
            vm = sorted([m for m in c.methods if not m.is_direct], key=lambda m: m_idx[(c.class_desc, m.name, m.ret_type, m.params)])

            class_data_offs[c.class_desc] = data_off + len(data)
            data.extend(_uleb128(len(sf)))
            data.extend(_uleb128(len(inf)))
            data.extend(_uleb128(len(dm)))
            data.extend(_uleb128(len(vm)))

            prev = 0
            for f in sf:
                idx = f_idx[(c.class_desc, f.name, f.type_desc)]
                data.extend(_uleb128(idx - prev))
                data.extend(_uleb128(f.access_flags))
                prev = idx

            prev = 0
            for f in inf:
                idx = f_idx[(c.class_desc, f.name, f.type_desc)]
                data.extend(_uleb128(idx - prev))
                data.extend(_uleb128(f.access_flags))
                prev = idx

            prev = 0
            for m in dm:
                idx = m_idx[(c.class_desc, m.name, m.ret_type, m.params)]
                data.extend(_uleb128(idx - prev))
                data.extend(_uleb128(m.access_flags))
                data.extend(_uleb128(code_offs[(m.name, m.params)]))
                prev = idx

            prev = 0
            for m in vm:
                idx = m_idx[(c.class_desc, m.name, m.ret_type, m.params)]
                data.extend(_uleb128(idx - prev))
                data.extend(_uleb128(m.access_flags))
                data.extend(_uleb128(code_offs[(m.name, m.params)]))
                prev = idx

        # Assemble fixed sections
        out = bytearray(data_off)
        pos = string_ids_off
        for off in str_offsets:
            struct.pack_into("<I", out, pos, off)
            pos += 4
        for td in type_list:
            struct.pack_into("<I", out, pos, si(td))
            pos += 4
        for p in proto_list:
            shorty = self._shorty(p[0]) + "".join(self._shorty(x) for x in p[1])
            struct.pack_into("<III", out, pos, si(shorty), t_idx[p[0]], proto_param_offs[p])
            pos += 12
        for c, n, td in field_list:
            struct.pack_into("<HHI", out, pos, t_idx[c], t_idx[td], si(n))
            pos += 8
        for c, n, r, ps in method_list:
            struct.pack_into("<HHI", out, pos, t_idx[c], p_idx[(r, ps)], si(n))
            pos += 8
        for c in self._classes:
            struct.pack_into(
                "<IIIIIIII",
                out,
                pos,
                t_idx[c.class_desc],
                c.access_flags,
                t_idx[c.superclass],
                iface_offs[c.class_desc],
                0xFFFFFFFF,
                0,
                class_data_offs[c.class_desc],
                0,
            )
            pos += 32

        out.extend(data)
        file_size = len(out)

        # Write header (magic, placeholder checksum/sig, file_size, header_size, endian_tag, ..., section table)
        out[0:8] = b"dex\n035\x00"
        struct.pack_into(
            "<IIIIIIIIIIIIIIIIIIII",
            out,
            32,
            file_size,
            header_size,
            0x12345678,
            0, 0, 0,  # link, map
            len(str_list), string_ids_off,
            len(type_list), type_ids_off,
            len(proto_list), proto_ids_off,
            len(field_list), field_ids_off,
            len(method_list), method_ids_off,
            len(self._classes), class_defs_off,
            len(data), data_off,
        )
        # SHA-1 signature over [32:]
        out[12:32] = hashlib.sha1(bytes(out[32:])).digest()
        # Adler32 checksum over [12:]
        struct.pack_into("<I", out, 8, zlib.adler32(bytes(out[12:])) & 0xFFFFFFFF)
        return bytes(out)


def build_r8_sample_dex(
    *,
    req_cls: str = "Ldefpackage/aaa;",
    resp_cls: str = "Ldefpackage/bbb;",
    sub_cls: str = "Ldefpackage/ccc;",
    enum_cls: str = "Ldefpackage/eee;",
    extra_req_field: tuple[int, int] | None = None,
    drop_req_field_2: bool = False,
    stream_second_rpc: bool = True,
) -> bytes:
    """Build a realistic R8-obfuscated DEX containing Protobuf Lite + gRPC MethodDescriptors."""
    b = DexBuilder()

    gml = "Ldefpackage/gml;"
    msg_iface = "Ldefpackage/mli;"
    raw_info = "Ldefpackage/rmi;"
    mt_cls = "Ldefpackage/mty;"
    md_cls = "Ldefpackage/mds;"
    builder_cls = "Ldefpackage/mdb;"
    marsh_iface = "Ldefpackage/msh;"
    proto_marsh = "Ldefpackage/pmh;"
    verifier_cls = "Ldefpackage/evf;"
    stub_cls = "Ldefpackage/stb;"

    # Strings for host & OAuth scope
    b.add_str("example-pa.googleapis.com:443")
    b.add_str("oauth2:https://www.googleapis.com/auth/example.control")

    # Protobuf Lite runtime: MessageLite, RawMessageInfo, GeneratedMessageLite
    b.add_class(_ClassSpec(msg_iface, access_flags=0x0601))
    b.add_class(
        _ClassSpec(
            raw_info,
            methods=[
                _MethodSpec(
                    "<init>", "V", (msg_iface, "Ljava/lang/String;", "[Ljava/lang/Object;"),
                    is_direct=True, regs_size=4, ins_size=4,
                    code_builder=lambda c: op_return_void(),
                )
            ],
        )
    )
    b.add_class(
        _ClassSpec(
            gml,
            methods=[
                _MethodSpec(
                    "a", "Ljava/lang/Object;", (msg_iface, "Ljava/lang/String;", "[Ljava/lang/Object;"),
                    access_flags=0x0009, is_direct=True, regs_size=5, ins_size=3,
                    code_builder=lambda c: (
                        op_new_instance(3, c["t"](raw_info))
                        + op_invoke_direct(
                            c["m"](raw_info, "<init>", "V", (msg_iface, "Ljava/lang/String;", "[Ljava/lang/Object;")),
                            [3, 0, 1, 2],
                        )
                        + op_return_object(3)
                    ),
                )
            ],
        )
    )

    # Protobuf 3-arg enum with <clinit>
    b.add_str("PREF_UNSPECIFIED")
    b.add_str("WIFI_LABS")
    b.add_str("WIFI_AFC_SETTINGS")
    b.add_class(
        _ClassSpec(
            enum_cls,
            fields=[
                _FieldSpec("a", enum_cls, access_flags=0x0019, is_static=True),
                _FieldSpec("b", enum_cls, access_flags=0x0019, is_static=True),
                _FieldSpec("c", enum_cls, access_flags=0x0019, is_static=True),
            ],
            methods=[
                _MethodSpec(
                    "<init>", "V", ("Ljava/lang/String;", "I", "I"),
                    is_direct=True, regs_size=4, ins_size=4,
                    code_builder=lambda c: op_return_void(),
                ),
                _MethodSpec(
                    "forNumber", enum_cls, ("I",),
                    access_flags=0x0009, is_direct=True, regs_size=2, ins_size=1,
                    code_builder=lambda c: op_sget_object(0, c["f"](enum_cls, "a", enum_cls)) + op_return_object(0),
                ),
                _MethodSpec(
                    "<clinit>", "V", (),
                    access_flags=0x10008, is_direct=True, regs_size=5,
                    code_builder=lambda c: (
                        op_new_instance(0, c["t"](enum_cls))
                        + op_const_string(1, c["s"]("PREF_UNSPECIFIED"))
                        + op_const_4(2, 0) + op_const_4(3, 0)
                        + op_invoke_direct(c["m"](enum_cls, "<init>", "V", ("Ljava/lang/String;", "I", "I")), [0, 1, 2, 3])
                        + op_sput_object(0, c["f"](enum_cls, "a", enum_cls))
                        + op_new_instance(0, c["t"](enum_cls))
                        + op_const_string(1, c["s"]("WIFI_LABS"))
                        + op_const_4(2, 1) + op_const_16(3, 84)
                        + op_invoke_direct(c["m"](enum_cls, "<init>", "V", ("Ljava/lang/String;", "I", "I")), [0, 1, 2, 3])
                        + op_sput_object(0, c["f"](enum_cls, "b", enum_cls))
                        + op_new_instance(0, c["t"](enum_cls))
                        + op_const_string(1, c["s"]("WIFI_AFC_SETTINGS"))
                        + op_const_4(2, 2) + op_const_16(3, 142)
                        + op_invoke_direct(c["m"](enum_cls, "<init>", "V", ("Ljava/lang/String;", "I", "I")), [0, 1, 2, 3])
                        + op_sput_object(0, c["f"](enum_cls, "c", enum_cls))
                        + op_return_void()
                    ),
                ),
            ],
        )
    )

    # EnumVerifier linking to enum_cls.forNumber(int)
    b.add_class(
        _ClassSpec(
            verifier_cls,
            fields=[_FieldSpec("a", verifier_cls, access_flags=0x0019, is_static=True)],
            methods=[
                _MethodSpec(
                    "a", "Z", ("I",),
                    regs_size=2, ins_size=2,
                    code_builder=lambda c: (
                        op_invoke_static(c["m"](enum_cls, "forNumber", enum_cls, ("I",)), [1])
                        + op_const_4(0, 1)
                        + [0x0F | (0 << 8)]
                    ),
                )
            ],
        )
    )

    # Submessage: field #1 bool, field #2 string (with unpaired surrogate varint test via high field #40000!)
    sub_info = build_raw_message_info(
        proto2=False,
        field_specs=[(1, 7, None), (40000, 8, None)],
    )
    b.add_u16_str(sub_info)
    b.add_str("b")
    b.add_str("c")
    b.add_class(
        _ClassSpec(
            sub_cls,
            superclass=gml,
            interfaces=(msg_iface,),
            fields=[
                _FieldSpec("a", sub_cls, access_flags=0x0019, is_static=True),
                _FieldSpec("b", "Z"),
                _FieldSpec("c", "Ljava/lang/String;"),
            ],
            methods=[
                _MethodSpec(
                    "dyn", "Ljava/lang/Object;", ("I", "Ljava/lang/Object;", "Ljava/lang/Object;"),
                    regs_size=8, ins_size=4,
                    code_builder=lambda c: (
                        op_sget_object(0, c["f"](sub_cls, "a", sub_cls))
                        + op_const_string(1, c["su"](sub_info))
                        + op_const_4(3, 2)
                        + op_new_array(2, 3, c["t"]("[Ljava/lang/Object;"))
                        + op_const_string(4, c["s"]("b"))
                        + op_const_4(5, 0)
                        + op_aput_object(4, 2, 5)
                        + op_const_string(4, c["s"]("c"))
                        + op_const_4(5, 1)
                        + op_aput_object(4, 2, 5)
                        + op_invoke_static(
                            c["m"](gml, "a", "Ljava/lang/Object;", (msg_iface, "Ljava/lang/String;", "[Ljava/lang/Object;")),
                            [0, 1, 2],
                        )
                        + op_move_result_object(0)
                        + op_return_object(0)
                    ),
                )
            ],
        )
    )

    # Request message:
    #   #1 string (field_1 / "c")
    #   #2 repeated packed int32 (39) (optional drop for diff test)
    #   #3 message -> sub_cls ("e")
    #   #4 repeated message -> sub_cls ("f", const-class sub_cls)
    #   #5 enum (12 | 0x800 closed enum -> verifier_cls)
    #   plus optional extra field for diff testing
    req_specs: list[tuple[int, int, int | None]] = [(1, 8, None)]
    req_obj_ops: list[tuple[str, str]] = [("s", "c")]
    if not drop_req_field_2:
        req_specs.append((2, 39, None))
        req_obj_ops.append(("s", "d"))
    req_specs.extend([
        (3, 9, None),
        (4, 27, None),
        (5, 12 | 0x800, None),
    ])
    req_obj_ops.extend([
        ("s", "e"),
        ("s", "f"),
        ("cls", sub_cls),
        ("s", "g"),
        ("ev", verifier_cls),
    ])
    if extra_req_field is not None:
        req_specs.append((extra_req_field[0], extra_req_field[1], None))
        req_obj_ops.append(("s", "h"))

    req_info = build_raw_message_info(proto2=False, field_specs=req_specs, repeated_count=2)
    b.add_u16_str(req_info)
    for kind, val in req_obj_ops:
        if kind == "s":
            b.add_str(val)

    def _build_req_dyn(c):
        code = (
            op_sget_object(0, c["f"](req_cls, "a", req_cls))
            + op_const_string(1, c["su"](req_info))
            + op_const_16(3, len(req_obj_ops))
            + op_new_array(2, 3, c["t"]("[Ljava/lang/Object;"))
        )
        for idx, (kind, val) in enumerate(req_obj_ops):
            code += op_const_16(5, idx)
            if kind == "s":
                code += op_const_string(4, c["s"](val))
            elif kind == "cls":
                code += op_const_class(4, c["t"](val))
            elif kind == "ev":
                code += op_sget_object(4, c["f"](val, "a", val))
            code += op_aput_object(4, 2, 5)
        code += op_invoke_static(
            c["m"](gml, "a", "Ljava/lang/Object;", (msg_iface, "Ljava/lang/String;", "[Ljava/lang/Object;")),
            [0, 1, 2],
        )
        code += op_move_result_object(0) + op_return_object(0)
        return code

    b.add_class(
        _ClassSpec(
            req_cls,
            superclass=gml,
            interfaces=(msg_iface,),
            fields=[
                _FieldSpec("a", req_cls, access_flags=0x0019, is_static=True),
                _FieldSpec("c", "Ljava/lang/String;"),
                _FieldSpec("d", "Ljava/util/List;"),
                _FieldSpec("e", sub_cls),
                _FieldSpec("f", "Ljava/util/List;"),
                _FieldSpec("g", "I"),
                _FieldSpec("h", "Z"),
            ],
            methods=[
                _MethodSpec(
                    "dyn", "Ljava/lang/Object;", ("I", "Ljava/lang/Object;", "Ljava/lang/Object;"),
                    regs_size=10, ins_size=4, code_builder=_build_req_dyn,
                )
            ],
        )
    )

    # Response message with a oneof:
    #   #1 oneof bool (51 + 7 = 58)
    #   #2 oneof string (51 + 8 = 59)
    #   #3 oneof message -> sub_cls (51 + 9 = 60)
    resp_info = build_raw_message_info(
        proto2=False,
        field_specs=[(1, 58, 0), (2, 59, 0), (3, 60, 0)],
        oneof_count=1,
    )
    b.add_u16_str(resp_info)
    b.add_str("val")
    b.add_str("case")
    b.add_class(
        _ClassSpec(
            resp_cls,
            superclass=gml,
            interfaces=(msg_iface,),
            fields=[
                _FieldSpec("a", resp_cls, access_flags=0x0019, is_static=True),
                _FieldSpec("val", "Ljava/lang/Object;"),
                _FieldSpec("case", "I"),
            ],
            methods=[
                _MethodSpec(
                    "dyn", "Ljava/lang/Object;", ("I", "Ljava/lang/Object;", "Ljava/lang/Object;"),
                    regs_size=8, ins_size=4,
                    code_builder=lambda c: (
                        op_sget_object(0, c["f"](resp_cls, "a", resp_cls))
                        + op_const_string(1, c["su"](resp_info))
                        + op_const_4(3, 3)
                        + op_new_array(2, 3, c["t"]("[Ljava/lang/Object;"))
                        + op_const_string(4, c["s"]("val")) + op_const_4(5, 0) + op_aput_object(4, 2, 5)
                        + op_const_string(4, c["s"]("case")) + op_const_4(5, 1) + op_aput_object(4, 2, 5)
                        + op_const_class(4, c["t"](sub_cls)) + op_const_4(5, 2) + op_aput_object(4, 2, 5)
                        + op_invoke_static(
                            c["m"](gml, "a", "Ljava/lang/Object;", (msg_iface, "Ljava/lang/String;", "[Ljava/lang/Object;")),
                            [0, 1, 2],
                        )
                        + op_move_result_object(0) + op_return_object(0)
                    ),
                )
            ],
        )
    )

    # gRPC runtime: MethodType, Marshaller, ProtoLiteMarshaller, MethodDescriptor, Builder
    for mt_name in ("UNARY", "CLIENT_STREAMING", "SERVER_STREAMING", "BIDI_STREAMING"):
        b.add_str(mt_name)
    b.add_class(
        _ClassSpec(
            mt_cls,
            fields=[
                _FieldSpec("a", mt_cls, access_flags=0x0019, is_static=True),
                _FieldSpec("b", mt_cls, access_flags=0x0019, is_static=True),
                _FieldSpec("c", mt_cls, access_flags=0x0019, is_static=True),
                _FieldSpec("d", mt_cls, access_flags=0x0019, is_static=True),
            ],
            methods=[
                _MethodSpec(
                    "<init>", "V", ("Ljava/lang/String;", "I"),
                    is_direct=True, regs_size=3, ins_size=3,
                    code_builder=lambda c: op_return_void(),
                ),
                _MethodSpec(
                    "<clinit>", "V", (),
                    access_flags=0x10008, is_direct=True, regs_size=4,
                    code_builder=lambda c: (
                        op_new_instance(0, c["t"](mt_cls)) + op_const_string(1, c["s"]("UNARY")) + op_const_4(2, 0)
                        + op_invoke_direct(c["m"](mt_cls, "<init>", "V", ("Ljava/lang/String;", "I")), [0, 1, 2])
                        + op_sput_object(0, c["f"](mt_cls, "a", mt_cls))
                        + op_new_instance(0, c["t"](mt_cls)) + op_const_string(1, c["s"]("CLIENT_STREAMING")) + op_const_4(2, 1)
                        + op_invoke_direct(c["m"](mt_cls, "<init>", "V", ("Ljava/lang/String;", "I")), [0, 1, 2])
                        + op_sput_object(0, c["f"](mt_cls, "b", mt_cls))
                        + op_new_instance(0, c["t"](mt_cls)) + op_const_string(1, c["s"]("SERVER_STREAMING")) + op_const_4(2, 2)
                        + op_invoke_direct(c["m"](mt_cls, "<init>", "V", ("Ljava/lang/String;", "I")), [0, 1, 2])
                        + op_sput_object(0, c["f"](mt_cls, "c", mt_cls))
                        + op_new_instance(0, c["t"](mt_cls)) + op_const_string(1, c["s"]("BIDI_STREAMING")) + op_const_4(2, 3)
                        + op_invoke_direct(c["m"](mt_cls, "<init>", "V", ("Ljava/lang/String;", "I")), [0, 1, 2])
                        + op_sput_object(0, c["f"](mt_cls, "d", mt_cls))
                        + op_return_void()
                    ),
                ),
            ],
        )
    )

    b.add_class(_ClassSpec(marsh_iface, access_flags=0x0601))
    b.add_class(
        _ClassSpec(
            proto_marsh,
            interfaces=(marsh_iface,),
            methods=[
                _MethodSpec(
                    "<init>", "V", (msg_iface,),
                    is_direct=True, regs_size=2, ins_size=2,
                    code_builder=lambda c: op_return_void(),
                )
            ],
        )
    )
    b.add_class(
        _ClassSpec(
            md_cls,
            fields=[
                _FieldSpec("a", mt_cls),
                _FieldSpec("b", "Ljava/lang/String;"),
                _FieldSpec("c", marsh_iface),
                _FieldSpec("d", marsh_iface),
            ],
            methods=[
                _MethodSpec(
                    "<init>", "V", (mt_cls, "Ljava/lang/String;", marsh_iface, marsh_iface),
                    is_direct=True, regs_size=5, ins_size=5,
                    code_builder=lambda c: (
                        op_iput_object(1, 0, c["f"](md_cls, "a", mt_cls))
                        + op_iput_object(2, 0, c["f"](md_cls, "b", "Ljava/lang/String;"))
                        + op_iput_object(3, 0, c["f"](md_cls, "c", marsh_iface))
                        + op_iput_object(4, 0, c["f"](md_cls, "d", marsh_iface))
                        + op_return_void()
                    ),
                ),
                _MethodSpec(
                    "c", "Ljava/lang/String;", ("Ljava/lang/String;", "Ljava/lang/String;"),
                    access_flags=0x0009, is_direct=True, regs_size=2, ins_size=2,
                    code_builder=lambda c: op_return_object(0),
                ),
                _MethodSpec(
                    "d", builder_cls, (),
                    access_flags=0x0009, is_direct=True, regs_size=1,
                    code_builder=lambda c: op_new_instance(0, c["t"](builder_cls)) + op_return_object(0),
                ),
            ],
        )
    )
    b.add_class(
        _ClassSpec(
            builder_cls,
            fields=[
                _FieldSpec("b", marsh_iface),
                _FieldSpec("c", marsh_iface),
                _FieldSpec("d", mt_cls),
                _FieldSpec("e", "Ljava/lang/String;"),
            ],
            methods=[
                _MethodSpec(
                    "a", md_cls, (),
                    regs_size=6, ins_size=1,
                    code_builder=lambda c: (
                        op_new_instance(0, c["t"](md_cls))
                        + op_iget_object(1, 5, c["f"](builder_cls, "d", mt_cls))
                        + op_iget_object(2, 5, c["f"](builder_cls, "e", "Ljava/lang/String;"))
                        + op_iget_object(3, 5, c["f"](builder_cls, "b", marsh_iface))
                        + op_iget_object(4, 5, c["f"](builder_cls, "c", marsh_iface))
                        + op_invoke_direct(
                            c["m"](md_cls, "<init>", "V", (mt_cls, "Ljava/lang/String;", marsh_iface, marsh_iface)),
                            [0, 1, 2, 3, 4],
                        )
                        + op_return_object(0)
                    ),
                )
            ],
        )
    )

    # Stub building 2 RPCs:
    #   1. google.example.v1.WidgetService/GetWidget (UNARY)
    #   2. google.example.v1.WidgetService/WatchWidgets (SERVER_STREAMING or UNARY)
    b.add_str("google.example.v1.WidgetService")
    b.add_str("GetWidget")
    b.add_str("WatchWidgets")
    second_mt_field = "c" if stream_second_rpc else "a"
    b.add_class(
        _ClassSpec(
            stub_cls,
            methods=[
                _MethodSpec(
                    "getWidgetMethod", md_cls, (),
                    access_flags=0x0009, is_direct=True, regs_size=8,
                    code_builder=lambda c: (
                        op_invoke_static(c["m"](md_cls, "d", builder_cls, ()), [])
                        + op_move_result_object(0)
                        + op_sget_object(1, c["f"](mt_cls, "a", mt_cls))
                        + op_iput_object(1, 0, c["f"](builder_cls, "d", mt_cls))
                        + op_const_string(2, c["s"]("google.example.v1.WidgetService"))
                        + op_const_string(3, c["s"]("GetWidget"))
                        + op_invoke_static(
                            c["m"](md_cls, "c", "Ljava/lang/String;", ("Ljava/lang/String;", "Ljava/lang/String;")),
                            [2, 3],
                        )
                        + op_move_result_object(4)
                        + op_iput_object(4, 0, c["f"](builder_cls, "e", "Ljava/lang/String;"))
                        + op_sget_object(5, c["f"](req_cls, "a", req_cls))
                        + op_new_instance(6, c["t"](proto_marsh))
                        + op_invoke_direct(c["m"](proto_marsh, "<init>", "V", (msg_iface,)), [6, 5])
                        + op_iput_object(6, 0, c["f"](builder_cls, "b", marsh_iface))
                        + op_sget_object(5, c["f"](resp_cls, "a", resp_cls))
                        + op_new_instance(7, c["t"](proto_marsh))
                        + op_invoke_direct(c["m"](proto_marsh, "<init>", "V", (msg_iface,)), [7, 5])
                        + op_iput_object(7, 0, c["f"](builder_cls, "c", marsh_iface))
                        + op_invoke_virtual(c["m"](builder_cls, "a", md_cls, ()), [0])
                        + op_move_result_object(0)
                        + op_return_object(0)
                    ),
                ),
                _MethodSpec(
                    "watchWidgetsMethod", md_cls, (),
                    access_flags=0x0009, is_direct=True, regs_size=8,
                    code_builder=lambda c: (
                        op_invoke_static(c["m"](md_cls, "d", builder_cls, ()), [])
                        + op_move_result_object(0)
                        + op_sget_object(1, c["f"](mt_cls, second_mt_field, mt_cls))
                        + op_iput_object(1, 0, c["f"](builder_cls, "d", mt_cls))
                        + op_const_string(2, c["s"]("google.example.v1.WidgetService"))
                        + op_const_string(3, c["s"]("WatchWidgets"))
                        + op_invoke_static(
                            c["m"](md_cls, "c", "Ljava/lang/String;", ("Ljava/lang/String;", "Ljava/lang/String;")),
                            [2, 3],
                        )
                        + op_move_result_object(4)
                        + op_iput_object(4, 0, c["f"](builder_cls, "e", "Ljava/lang/String;"))
                        + op_sget_object(5, c["f"](req_cls, "a", req_cls))
                        + op_new_instance(6, c["t"](proto_marsh))
                        + op_invoke_direct(c["m"](proto_marsh, "<init>", "V", (msg_iface,)), [6, 5])
                        + op_iput_object(6, 0, c["f"](builder_cls, "b", marsh_iface))
                        + op_sget_object(5, c["f"](resp_cls, "a", resp_cls))
                        + op_new_instance(7, c["t"](proto_marsh))
                        + op_invoke_direct(c["m"](proto_marsh, "<init>", "V", (msg_iface,)), [7, 5])
                        + op_iput_object(7, 0, c["f"](builder_cls, "c", marsh_iface))
                        + op_invoke_virtual(c["m"](builder_cls, "a", md_cls, ()), [0])
                        + op_move_result_object(0)
                        + op_return_object(0)
                    ),
                ),
            ],
        )
    )

    b.add_type("[Ljava/lang/Object;")
    b.add_type("Ljava/lang/Object;")
    b.add_type("Ljava/lang/String;")
    b.add_type("Ljava/util/List;")
    b.add_type("I")
    b.add_type("Z")
    b.add_type("V")
    return b.build()
