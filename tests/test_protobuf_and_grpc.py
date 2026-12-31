"""End-to-end tests for R8 anchor discovery, RawMessageInfo decoding, and gRPC discovery."""

from __future__ import annotations

from pathlib import Path

from apkgrpc.scanner import scan_target
from tests.synthetic_dex import build_r8_sample_dex


def test_r8_scan_recovers_rpcs_messages_oneofs_enums_hosts_scopes(tmp_path: Path) -> None:
    dex_path = tmp_path / "classes.dex"
    dex_path.write_bytes(build_r8_sample_dex())

    cat = scan_target(dex_path)
    assert cat.anchors["obfuscated"] is True
    assert cat.hosts == ["example-pa.googleapis.com:443"]
    assert cat.oauth_scopes == ["https://www.googleapis.com/auth/example.control"]

    assert len(cat.services) == 1
    svc = cat.services[0]
    assert svc.full_name == "google.example.v1.WidgetService"
    methods = {m.name: m for m in svc.methods}
    assert set(methods) == {"GetWidget", "WatchWidgets"}
    assert methods["GetWidget"].method_type == "UNARY"
    assert methods["WatchWidgets"].method_type == "SERVER_STREAMING"

    req = cat.messages[methods["GetWidget"].request_class]
    fmap = {f.number: f for f in req.fields}
    assert fmap[1].proto_type == "string"
    assert fmap[2].proto_type == "int32"
    assert fmap[2].label == "repeated"
    assert fmap[2].packed is True
    assert fmap[3].proto_type == "message"
    assert fmap[3].submessage_class == "Ldefpackage/ccc;"
    assert fmap[4].proto_type == "message"
    assert fmap[4].label == "repeated"
    assert fmap[4].submessage_class == "Ldefpackage/ccc;"
    assert fmap[5].proto_type == "enum"
    assert fmap[5].enum_class == "Ldefpackage/eee;"

    # Verify unpaired surrogate varint (>0xD800) decoded field #40000 cleanly
    sub = cat.messages["Ldefpackage/ccc;"]
    sub_map = {f.number: f for f in sub.fields}
    assert sub_map[1].proto_type == "bool"
    assert sub_map[40000].proto_type == "string"

    # Verify oneof response fields
    resp = cat.messages[methods["GetWidget"].response_class]
    rmap = {f.number: f for f in resp.fields}
    assert rmap[1].oneof_index == 0 and rmap[1].proto_type == "bool"
    assert rmap[2].oneof_index == 0 and rmap[2].proto_type == "string"
    assert rmap[3].oneof_index == 0 and rmap[3].submessage_class == "Ldefpackage/ccc;"

    # Verify <clinit> 3-arg enum wire values
    pe = cat.enums["Ldefpackage/eee;"]
    assert [(v.name, v.number) for v in pe.values] == [
        ("PREF_UNSPECIFIED", 0),
        ("WIFI_LABS", 84),
        ("WIFI_AFC_SETTINGS", 142),
    ]
