"""gRPC MethodDescriptor RPC discovery, host extraction, and OAuth2 scope discovery."""

from __future__ import annotations

import re
from dataclasses import dataclass

from apkgrpc.dex import (
    OP_CONST_STRING,
    OP_CONST_STRING_JUMBO,
    OP_INVOKE_DIRECT,
    OP_INVOKE_DIRECT_RANGE,
    OP_INVOKE_STATIC,
    OP_INVOKE_STATIC_RANGE,
    OP_INVOKE_VIRTUAL,
    OP_INVOKE_VIRTUAL_RANGE,
    OP_IPUT_OBJECT,
    OP_MOVE_OBJECT,
    OP_MOVE_OBJECT_16,
    OP_MOVE_OBJECT_FROM16,
    OP_MOVE_RESULT_OBJECT,
    OP_NEW_INSTANCE,
    OP_SGET_OBJECT,
    DexFile,
    DexIndex,
)
from apkgrpc.models import GrpcMethod, GrpcService
from apkgrpc.r8_anchors import RuntimeAnchors

_FULL_METHOD_RE = re.compile(r"^([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+\.[A-Z][A-Za-z0-9_]*)/([A-Z][A-Za-z0-9_]*)$")
_OAUTH_SCOPE_RE = re.compile(r"(?:oauth2:)?(https://www\.googleapis\.com/auth/[A-Za-z0-9._\-/]+)")
_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]*\.googleapis\.com(?::\d{2,5})?$", re.IGNORECASE)
_GRPC_HOST_PORT_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]*\.[a-z]{2,12}:443$", re.IGNORECASE)

_CANDIDATE_OPCODES = frozenset({
    OP_INVOKE_STATIC,
    OP_INVOKE_STATIC_RANGE,
    OP_INVOKE_DIRECT,
    OP_INVOKE_DIRECT_RANGE,
    OP_INVOKE_VIRTUAL,
    OP_INVOKE_VIRTUAL_RANGE,
    OP_NEW_INSTANCE,
})


@dataclass
class _BuilderState:
    full_name: str | None = None
    method_type: str = "UNKNOWN"
    request_class: str | None = None
    response_class: str | None = None
    marshallers_seen: list[str] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.marshallers_seen is None:
            self.marshallers_seen = []


def _split_full_method(full_name: str) -> tuple[str, str] | None:
    if "/" not in full_name:
        return None
    svc, method = full_name.split("/", 1)
    if not svc or not method or "." not in svc:
        return None
    if not _FULL_METHOD_RE.match(full_name):
        return None
    return svc, method


def _is_likely_proto_msg(index: DexIndex, anchors: RuntimeAnchors, desc: str) -> bool:
    if not desc or not desc.startswith("L") or desc in ("Ljava/lang/Object;", "Ljava/lang/String;"):
        return False
    entry = index.get_class(desc)
    if not entry:
        return False
    gml = anchors.generated_message_lite_class
    if gml and entry[1].superclass_desc == gml:
        return True
    return False


def _scan_method_for_rpcs(
    dex: DexFile,
    index: DexIndex,
    anchors: RuntimeAnchors,
    defining_class: str,
    defining_method: str,
    code_off: int,
) -> list[GrpcMethod]:
    """Track registers inside a single method to extract all built gRPC MethodDescriptors."""
    str_regs: dict[int, str] = {}
    mt_regs: dict[int, str] = {}
    # msg_default_regs maps reg -> message class descriptor (e.g. from sget-object LReq;->a)
    msg_regs: dict[int, str] = {}
    # marshaller_regs maps reg -> message class descriptor wrapped in ProtoLiteUtils marshaller
    marsh_regs: dict[int, str] = {}
    # builder_regs maps reg -> _BuilderState
    builders: dict[int, _BuilderState] = {}

    last_ret_str: str | None = None
    last_ret_builder: _BuilderState | None = None
    last_ret_marsh: str | None = None
    last_ret_md: GrpcMethod | None = None

    found: list[GrpcMethod] = []

    b_cls = anchors.method_descriptor_builder_class
    md_cls = anchors.method_descriptor_class
    mt_cls = anchors.method_type_class
    gen_helper = anchors.method_descriptor_full_name_helper
    marsh_type = anchors.marshaller_type
    proto_marsh_classes = anchors.proto_marshaller_classes

    def finalize_builder(bs: _BuilderState) -> GrpcMethod | None:
        if not bs.full_name:
            return None
        parts = _split_full_method(bs.full_name)
        if not parts:
            return None
        svc, m_name = parts
        req = bs.request_class
        resp = bs.response_class
        if not req and len(bs.marshallers_seen) >= 1:
            req = bs.marshallers_seen[0]
        if not resp and len(bs.marshallers_seen) >= 2:
            resp = bs.marshallers_seen[1]
        return GrpcMethod(
            service=svc,
            name=m_name,
            full_name=bs.full_name,
            method_type=bs.method_type,
            request_class=req,
            response_class=resp,
            defining_class=defining_class,
            defining_method=defining_method,
        )

    for insn in dex.iter_method_insns(code_off):
        op = insn.opcode
        if op in (OP_CONST_STRING, OP_CONST_STRING_JUMBO):
            s = dex.get_string(insn.ref)
            str_regs[insn.a] = s
            # Handle inline fullMethodName constants directly ("pkg.Service/Method")
            if _FULL_METHOD_RE.match(s):
                # Keep available in str_regs for builder setter
                pass
            mt_regs.pop(insn.a, None)
            marsh_regs.pop(insn.a, None)
            msg_regs.pop(insn.a, None)
            builders.pop(insn.a, None)
        elif op == OP_SGET_OBJECT:
            f = dex.get_field(insn.ref)
            if mt_cls and f.class_desc == mt_cls:
                label = anchors.method_type_fields.get(f.name)
                if label:
                    mt_regs[insn.a] = label
            elif f.class_desc == f.type_desc and _is_likely_proto_msg(index, anchors, f.class_desc):
                msg_regs[insn.a] = f.class_desc
            else:
                # Could be a field holding another class's default instance
                if _is_likely_proto_msg(index, anchors, f.type_desc):
                    msg_regs[insn.a] = f.type_desc
                else:
                    msg_regs.pop(insn.a, None)
            str_regs.pop(insn.a, None)
            builders.pop(insn.a, None)
            marsh_regs.pop(insn.a, None)
        elif op == OP_NEW_INSTANCE:
            t_desc = dex.get_type(insn.ref)
            str_regs.pop(insn.a, None)
            mt_regs.pop(insn.a, None)
            msg_regs.pop(insn.a, None)
            marsh_regs.pop(insn.a, None)
            if b_cls and t_desc == b_cls:
                builders[insn.a] = _BuilderState()
            else:
                builders.pop(insn.a, None)
        elif op in (OP_MOVE_OBJECT, OP_MOVE_OBJECT_FROM16, OP_MOVE_OBJECT_16):
            for mapping in (str_regs, mt_regs, msg_regs, marsh_regs, builders):
                if insn.b in mapping:
                    mapping[insn.a] = mapping[insn.b]  # type: ignore[assignment]
                else:
                    mapping.pop(insn.a, None)
        elif op == OP_IPUT_OBJECT:
            f = dex.get_field(insn.ref)
            if b_cls and f.class_desc == b_cls:
                bs = builders.get(insn.b)
                if bs is not None:
                    if f.name == anchors.builder_name_field and insn.a in str_regs:
                        bs.full_name = str_regs[insn.a]
                    elif f.name == anchors.builder_type_field and insn.a in mt_regs:
                        bs.method_type = mt_regs[insn.a]
                    elif f.name == anchors.builder_req_field and insn.a in marsh_regs:
                        bs.request_class = marsh_regs[insn.a]
                    elif f.name == anchors.builder_resp_field and insn.a in marsh_regs:
                        bs.response_class = marsh_regs[insn.a]
                    elif f.type_desc == marsh_type and insn.a in marsh_regs:
                        bs.marshallers_seen.append(marsh_regs[insn.a])
        elif op == OP_MOVE_RESULT_OBJECT:
            if last_ret_str is not None:
                str_regs[insn.a] = last_ret_str
                last_ret_str = None
            elif last_ret_builder is not None:
                builders[insn.a] = last_ret_builder
                last_ret_builder = None
            elif last_ret_marsh is not None:
                marsh_regs[insn.a] = last_ret_marsh
                last_ret_marsh = None
            elif last_ret_md is not None:
                found.append(last_ret_md)
                last_ret_md = None
        elif op in (
            OP_INVOKE_STATIC,
            OP_INVOKE_STATIC_RANGE,
            OP_INVOKE_DIRECT,
            OP_INVOKE_DIRECT_RANGE,
            OP_INVOKE_VIRTUAL,
            OP_INVOKE_VIRTUAL_RANGE,
        ):
            last_ret_str = None
            last_ret_builder = None
            last_ret_marsh = None
            last_ret_md = None
            m = dex.get_method(insn.ref)

            # 1. MethodDescriptor.generateFullMethodName(service, method) -> String
            if (
                (gen_helper and (m.class_desc, m.name) == gen_helper)
                or (
                    m.class_desc == md_cls
                    and m.return_type == "Ljava/lang/String;"
                    and m.param_types == ("Ljava/lang/String;", "Ljava/lang/String;")
                )
            ) and len(insn.regs) >= 2:
                s1 = str_regs.get(insn.regs[0])
                s2 = str_regs.get(insn.regs[1])
                if s1 and s2:
                    last_ret_str = f"{s1}/{s2}"
                continue

            # 2. MethodDescriptor.newBuilder() -> Builder
            if b_cls and m.class_desc == md_cls and m.return_type == b_cls and not m.param_types:
                last_ret_builder = _BuilderState()
                continue

            # 3. ProtoLiteUtils.marshaller(Msg) -> Marshaller (static) or new MarshallerImpl(Msg) (direct)
            if op in (OP_INVOKE_DIRECT, OP_INVOKE_DIRECT_RANGE) and m.name == "<init>":
                if (
                    m.class_desc in proto_marsh_classes
                    or (
                        len(m.param_types) == 1
                        and (m.param_types[0] == anchors.message_lite_iface or _is_likely_proto_msg(index, anchors, m.param_types[0]))
                    )
                ) and len(insn.regs) >= 2:
                    msg_cls = msg_regs.get(insn.regs[1])
                    if msg_cls:
                        marsh_regs[insn.regs[0]] = msg_cls
                        continue

                # Direct MethodDescriptor.<init>(type, fullName, reqMarsh, respMarsh, ...)
                if md_cls and m.class_desc == md_cls and marsh_type:
                    mt_val = "UNKNOWN"
                    fn_val: str | None = None
                    m_args: list[str | None] = []
                    for idx, pt in enumerate(m.param_types):
                        if idx + 1 >= len(insn.regs):
                            break
                        r = insn.regs[idx + 1]
                        if pt == mt_cls and r in mt_regs:
                            mt_val = mt_regs[r]
                        elif pt == "Ljava/lang/String;" and r in str_regs:
                            fn_val = str_regs[r]
                        elif pt == marsh_type:
                            m_args.append(marsh_regs.get(r))
                    if fn_val and _split_full_method(fn_val):
                        svc, mn = _split_full_method(fn_val)  # type: ignore[misc]
                        found.append(
                            GrpcMethod(
                                service=svc,
                                name=mn,
                                full_name=fn_val,
                                method_type=mt_val,
                                request_class=m_args[0] if len(m_args) >= 1 else None,
                                response_class=m_args[1] if len(m_args) >= 2 else None,
                                defining_class=defining_class,
                                defining_method=defining_method,
                            )
                        )
                    continue

            if (
                op in (OP_INVOKE_STATIC, OP_INVOKE_STATIC_RANGE)
                and marsh_type
                and m.return_type == marsh_type
                and len(m.param_types) == 1
                and len(insn.regs) >= 1
            ):
                msg_cls = msg_regs.get(insn.regs[0])
                if msg_cls:
                    last_ret_marsh = msg_cls
                continue

            # 4. Un-obfuscated fluent builder setters: setType / setFullMethodName / setRequestMarshaller / setResponseMarshaller
            if b_cls and m.class_desc == b_cls and op in (OP_INVOKE_VIRTUAL, OP_INVOKE_VIRTUAL_RANGE) and insn.regs:
                bs = builders.get(insn.regs[0])
                if bs is not None:
                    if m.return_type == md_cls and not m.param_types:
                        built = finalize_builder(bs)
                        if built is not None:
                            last_ret_md = built
                        continue
                    if m.return_type == b_cls:
                        if m.name == "setFullMethodName" and len(insn.regs) >= 2 and insn.regs[1] in str_regs:
                            bs.full_name = str_regs[insn.regs[1]]
                        elif m.name == "setType" and len(insn.regs) >= 2 and insn.regs[1] in mt_regs:
                            bs.method_type = mt_regs[insn.regs[1]]
                        elif m.name == "setRequestMarshaller" and len(insn.regs) >= 2 and insn.regs[1] in marsh_regs:
                            bs.request_class = marsh_regs[insn.regs[1]]
                        elif m.name == "setResponseMarshaller" and len(insn.regs) >= 2 and insn.regs[1] in marsh_regs:
                            bs.response_class = marsh_regs[insn.regs[1]]
                        last_ret_builder = bs
                        continue

    return found


def discover_hosts_and_scopes(index: DexIndex) -> tuple[list[str], list[str]]:
    """Extract candidate gRPC endpoint hosts and OAuth2 scopes from DEX string pools."""
    hosts: set[str] = set()
    scopes: set[str] = set()
    noise_prefixes = ("www.", "play.", "support.", "policies.", "accounts.", "ssl.", "fonts.")
    for dex in index.dex_files:
        for i in range(dex.string_ids_size):
            s = dex.get_string(i)
            if not s or len(s) > 180 or " " in s or "\n" in s:
                continue
            if "googleapis.com/auth/" in s:
                m = _OAUTH_SCOPE_RE.search(s)
                if m:
                    scopes.add(m.group(1))
            elif _HOST_RE.match(s):
                low = s.lower()
                if not low.startswith(noise_prefixes):
                    hosts.add(s)
            elif _GRPC_HOST_PORT_RE.match(s):
                hosts.add(s)
    return sorted(hosts), sorted(scopes)


def _method_completeness_score(m: GrpcMethod) -> tuple[int, int, int]:
    return (
        int(bool(m.request_class)) + int(bool(m.response_class)),
        int(m.method_type != "UNKNOWN"),
        len(m.defining_class),
    )


def discover_grpc_services(
    index: DexIndex, anchors: RuntimeAnchors
) -> tuple[list[GrpcService], list[str], list[str]]:
    """Discover all gRPC services, RPC methods, hosts, and OAuth2 scopes across all DEX files."""
    by_full_name: dict[str, GrpcMethod] = {}

    if anchors.method_descriptor_class:
        md_cls = anchors.method_descriptor_class
        b_cls = anchors.method_descriptor_builder_class
        for dex in index.dex_files:
            target_mids: set[int] = set()
            target_mids.update(dex.find_method_ids_by_sig(class_desc=md_cls))
            if b_cls:
                target_mids.update(dex.find_method_ids_by_sig(class_desc=b_cls))
            if not target_mids:
                continue

            for cdef in dex.get_classes().values():
                for m in cdef.all_methods:
                    if not m.code_off:
                        continue
                    if not dex.raw_code_contains_ref_u16(m.code_off, _CANDIDATE_OPCODES, target_mids):
                        continue
                    rpcs = _scan_method_for_rpcs(dex, index, anchors, cdef.class_desc, m.name, m.code_off)
                    for rpc in rpcs:
                        prev = by_full_name.get(rpc.full_name)
                        if prev is None or _method_completeness_score(rpc) > _method_completeness_score(prev):
                            by_full_name[rpc.full_name] = rpc

    # Also collect any literal "pkg.Service/Method" strings missed by builder tracking
    for dex in index.dex_files:
        for i in range(dex.string_ids_size):
            s = dex.get_string(i)
            if "/" not in s or len(s) > 160 or " " in s or ":" in s:
                continue
            parts = _split_full_method(s)
            if parts and s not in by_full_name:
                svc, mn = parts
                by_full_name[s] = GrpcMethod(service=svc, name=mn, full_name=s, method_type="UNKNOWN")

    # Group into sorted GrpcService objects
    svc_map: dict[str, list[GrpcMethod]] = {}
    for rpc in by_full_name.values():
        svc_map.setdefault(rpc.service, []).append(rpc)

    services: list[GrpcService] = []
    for svc_full in sorted(svc_map.keys()):
        if "." in svc_full:
            pkg, short = svc_full.rsplit(".", 1)
        else:
            pkg, short = "", svc_full
        methods = sorted(svc_map[svc_full], key=lambda m: m.name)
        services.append(GrpcService(full_name=svc_full, package=pkg, short_name=short, methods=methods))

    hosts, scopes = discover_hosts_and_scopes(index)
    return services, hosts, scopes
