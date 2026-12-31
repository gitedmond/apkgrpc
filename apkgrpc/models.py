"""Canonical JSON-serializable data models for apkgrpc intermediate representation."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class AppMetadata:
    """Provenance and manifest metadata for an analyzed Android artifact."""

    archive_name: str
    sha256: str
    package_name: str = ""
    version_name: str = ""
    version_code: int = 0
    dex_count: int = 0
    scan_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AppMetadata:
        return cls(
            archive_name=str(data.get("archive_name", "")),
            sha256=str(data.get("sha256", "")),
            package_name=str(data.get("package_name", "")),
            version_name=str(data.get("version_name", "")),
            version_code=int(data.get("version_code", 0) or 0),
            dex_count=int(data.get("dex_count", 0) or 0),
            scan_seconds=float(data.get("scan_seconds", 0.0) or 0.0),
        )


@dataclass
class ProtoEnumValue:
    """Single named constant in a reconstructed Protobuf enum."""

    name: str
    number: int

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "number": self.number}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProtoEnumValue:
        return cls(name=str(data["name"]), number=int(data["number"]))


@dataclass
class ProtoEnum:
    """Reconstructed Protobuf enum class from Dalvik <clinit> bytecode."""

    obfuscated_class: str
    name: str = ""
    values: list[ProtoEnumValue] = field(default_factory=list)
    source: str = "clinit"
    dex_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "obfuscated_class": self.obfuscated_class,
            "name": self.name,
            "values": [v.to_dict() for v in self.values],
            "source": self.source,
            "dex_name": self.dex_name,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProtoEnum:
        return cls(
            obfuscated_class=str(data["obfuscated_class"]),
            name=str(data.get("name", "")),
            values=[ProtoEnumValue.from_dict(v) for v in data.get("values", [])],
            source=str(data.get("source", "clinit")),
            dex_name=str(data.get("dex_name", "")),
        )


@dataclass
class ProtoOneof:
    """Oneof declaration reconstructed from RawMessageInfo header objects."""

    index: int
    name: str = ""
    value_field: str = ""
    case_field: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProtoOneof:
        return cls(
            index=int(data["index"]),
            name=str(data.get("name", "")),
            value_field=str(data.get("value_field", "")),
            case_field=str(data.get("case_field", "")),
        )


@dataclass
class ProtoField:
    """Single field inside a reconstructed Protobuf message."""

    number: int
    name: str
    proto_type: str
    field_type_id: int
    label: str = ""  # "", "optional", "required", "repeated"
    packed: bool = False
    submessage_class: str | None = None
    enum_class: str | None = None
    map_key_type: str | None = None
    map_value_type: str | None = None
    map_value_class: str | None = None
    oneof_index: int | None = None
    obfuscated_field_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProtoField:
        return cls(
            number=int(data["number"]),
            name=str(data.get("name", f"field_{data['number']}")),
            proto_type=str(data.get("proto_type", "bytes")),
            field_type_id=int(data.get("field_type_id", 10)),
            label=str(data.get("label", "")),
            packed=bool(data.get("packed", False)),
            submessage_class=data.get("submessage_class"),
            enum_class=data.get("enum_class"),
            map_key_type=data.get("map_key_type"),
            map_value_type=data.get("map_value_type"),
            map_value_class=data.get("map_value_class"),
            oneof_index=data.get("oneof_index"),
            obfuscated_field_name=str(data.get("obfuscated_field_name", "")),
        )


@dataclass
class ProtoMessage:
    """Reconstructed Protobuf Lite message definition."""

    obfuscated_class: str
    name: str = ""
    syntax: str = "proto3"
    fields: list[ProtoField] = field(default_factory=list)
    oneofs: list[ProtoOneof] = field(default_factory=list)
    is_empty: bool = False
    dex_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "obfuscated_class": self.obfuscated_class,
            "name": self.name,
            "syntax": self.syntax,
            "fields": [f.to_dict() for f in self.fields],
            "oneofs": [o.to_dict() for o in self.oneofs],
            "is_empty": self.is_empty,
            "dex_name": self.dex_name,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProtoMessage:
        return cls(
            obfuscated_class=str(data["obfuscated_class"]),
            name=str(data.get("name", "")),
            syntax=str(data.get("syntax", "proto3")),
            fields=[ProtoField.from_dict(f) for f in data.get("fields", [])],
            oneofs=[ProtoOneof.from_dict(o) for o in data.get("oneofs", [])],
            is_empty=bool(data.get("is_empty", False)),
            dex_name=str(data.get("dex_name", "")),
        )


@dataclass
class GrpcMethod:
    """Single discovered gRPC RPC bound to request/response Protobuf classes."""

    service: str
    name: str
    full_name: str
    method_type: str = "UNKNOWN"
    request_class: str | None = None
    response_class: str | None = None
    request_name: str = ""
    response_name: str = ""
    defining_class: str = ""
    defining_method: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> GrpcMethod:
        return cls(
            service=str(data["service"]),
            name=str(data["name"]),
            full_name=str(data["full_name"]),
            method_type=str(data.get("method_type", "UNKNOWN")),
            request_class=data.get("request_class"),
            response_class=data.get("response_class"),
            request_name=str(data.get("request_name", "")),
            response_name=str(data.get("response_name", "")),
            defining_class=str(data.get("defining_class", "")),
            defining_method=str(data.get("defining_method", "")),
        )


@dataclass
class GrpcService:
    """Logical gRPC service grouping all discovered RPC methods."""

    full_name: str
    package: str
    short_name: str
    methods: list[GrpcMethod] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "full_name": self.full_name,
            "package": self.package,
            "short_name": self.short_name,
            "methods": [m.to_dict() for m in self.methods],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> GrpcService:
        return cls(
            full_name=str(data["full_name"]),
            package=str(data.get("package", "")),
            short_name=str(data.get("short_name", "")),
            methods=[GrpcMethod.from_dict(m) for m in data.get("methods", [])],
        )


@dataclass
class ApkCatalog:
    """Complete extracted gRPC & Protobuf schema catalog for an Android app."""

    schema_version: int = 1
    app: AppMetadata = field(default_factory=lambda: AppMetadata(archive_name="", sha256=""))
    anchors: dict[str, Any] = field(default_factory=dict)
    services: list[GrpcService] = field(default_factory=list)
    messages: dict[str, ProtoMessage] = field(default_factory=dict)
    enums: dict[str, ProtoEnum] = field(default_factory=dict)
    hosts: list[str] = field(default_factory=list)
    oauth_scopes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "app": self.app.to_dict(),
            "anchors": self.anchors,
            "services": [s.to_dict() for s in self.services],
            "messages": {k: v.to_dict() for k, v in sorted(self.messages.items())},
            "enums": {k: v.to_dict() for k, v in sorted(self.enums.items())},
            "hosts": self.hosts,
            "oauth_scopes": self.oauth_scopes,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ApkCatalog:
        return cls(
            schema_version=int(data.get("schema_version", 1)),
            app=AppMetadata.from_dict(data.get("app", {})),
            anchors=dict(data.get("anchors", {})),
            services=[GrpcService.from_dict(s) for s in data.get("services", [])],
            messages={k: ProtoMessage.from_dict(v) for k, v in (data.get("messages") or {}).items()},
            enums={k: ProtoEnum.from_dict(v) for k, v in (data.get("enums") or {}).items()},
            hosts=list(data.get("hosts") or []),
            oauth_scopes=list(data.get("oauth_scopes") or []),
        )

    def find_method(self, full_name: str) -> GrpcMethod | None:
        for svc in self.services:
            for m in svc.methods:
                if m.full_name == full_name:
                    return m
        return None
