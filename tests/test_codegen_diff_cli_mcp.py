"""Tests for all four codegen targets, semantic R8-invariant diff, CLI, and MCP server."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

from apkgrpc.cli import main as cli_main
from apkgrpc.codegen import (
    emit_catalog,
    emit_contract,
    emit_protos,
    emit_python_client,
    emit_typescript,
)
from apkgrpc.diff import diff_catalogs, format_diff
from apkgrpc.mcp_server import handle_rpc_message
from apkgrpc.scanner import scan_target
from tests.synthetic_dex import build_r8_sample_dex


def test_all_four_codegen_targets_and_python_wire_roundtrip(tmp_path: Path) -> None:
    dex_path = tmp_path / "classes.dex"
    dex_path.write_bytes(build_r8_sample_dex())
    cat = scan_target(dex_path)

    # 1. .proto
    protos = emit_protos(cat, tmp_path / "protos")
    assert len(protos) == 1
    ptxt = protos[0].read_text(encoding="utf-8")
    assert 'syntax = "proto3";' in ptxt
    assert "package google.example.v1;" in ptxt
    assert "service WidgetService {" in ptxt
    assert "rpc WatchWidgets(" in ptxt
    assert "returns (stream " in ptxt
    assert "oneof oneof_0 {" in ptxt
    assert "WIFI_LABS = 84;" in ptxt

    # 2. Python client + wire codec roundtrip
    py_dir = tmp_path / "py_client"
    py_files = emit_python_client(cat, py_dir)
    assert {p.name for p in py_files} == {"__init__.py", "wire.py", "models.py", "client.py"}

    sys.path.insert(0, str(tmp_path))
    try:
        pkg = importlib.import_module("py_client")
        req_cls = getattr(pkg.models, cat.services[0].methods[0].request_name)
        sub_cls = getattr(pkg.models, cat.messages["Ldefpackage/ccc;"].name)
        req_obj = req_cls(
            field_1="hello-gwifi",
            field_2=[1, 2, 300],
            field_3=sub_cls(field_1=True, field_40000="surrogate-ok"),
            field_5=84,
        )
        encoded = req_obj.encode()
        decoded = req_cls.decode(encoded)
        assert decoded.field_1 == "hello-gwifi"
        assert decoded.field_2 == [1, 2, 300]
        assert decoded.field_3.field_1 is True
        assert decoded.field_3.field_40000 == "surrogate-ok"
        assert decoded.field_5 == 84

        client = pkg.client.WidgetServiceClient(dry_run=True)
        preview = client.get_widget(req_obj)
        assert preview["dry_run"] is True
        assert preview["path"] == "/google.example.v1.WidgetService/GetWidget"
        assert preview["payload_bytes"] == len(encoded)
    finally:
        sys.path.remove(str(tmp_path))
        for k in list(sys.modules):
            if k == "py_client" or k.startswith("py_client."):
                del sys.modules[k]

    # 3. TypeScript
    ts_files = emit_typescript(cat, tmp_path / "ts")
    assert {p.name for p in ts_files} == {"types.ts", "services.ts"}
    assert "export enum Enum_eee" in (tmp_path / "ts" / "types.ts").read_text(encoding="utf-8")
    assert "google.example.v1.WidgetService" in (tmp_path / "ts" / "services.ts").read_text(encoding="utf-8")

    # 4. JSON catalog + gwifi-compatible rpc_contract.json
    cat_path = emit_catalog(cat, tmp_path / "catalog.json")
    contract_path = emit_contract(cat, tmp_path / "rpc_contract.json")
    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    assert contract["contract_version"] == 1
    assert contract["services"] == {"google.example.v1.WidgetService": ["GetWidget", "WatchWidgets"]}
    assert json.loads(cat_path.read_text(encoding="utf-8"))["schema_version"] == 1


def test_diff_is_r8_rename_invariant_and_detects_breaking(tmp_path: Path) -> None:
    old_dex = tmp_path / "old.dex"
    renamed_dex = tmp_path / "renamed.dex"
    broken_dex = tmp_path / "broken.dex"

    old_dex.write_bytes(build_r8_sample_dex())
    # Pure R8 class rename + additive field #6 -> ZERO breaking changes!
    renamed_dex.write_bytes(
        build_r8_sample_dex(
            req_cls="Ldefpackage/xxx;",
            resp_cls="Ldefpackage/yyy;",
            sub_cls="Ldefpackage/zzz;",
            enum_cls="Ldefpackage/qqq;",
            extra_req_field=(6, 7),
        )
    )
    # Remove field #2 + change streaming method to UNARY -> BREAKING!
    broken_dex.write_bytes(
        build_r8_sample_dex(drop_req_field_2=True, stream_second_rpc=False)
    )

    old_cat = scan_target(old_dex)
    renamed_cat = scan_target(renamed_dex)
    broken_cat = scan_target(broken_dex)

    r_ok = diff_catalogs(old_cat, renamed_cat)
    assert r_ok.has_breaking is False
    assert any(c.kind == "field_added" for c in r_ok.additive_changes)
    assert any(c.kind == "class_renamed" for c in r_ok.info_changes)
    _md, code_ok = format_diff(r_ok, fmt="md", fail_on_breaking=True)
    assert code_ok == 0

    r_bad = diff_catalogs(old_cat, broken_cat)
    assert r_bad.has_breaking is True
    kinds = {c.kind for c in r_bad.breaking_changes}
    assert "field_removed" in kinds
    assert "rpc_type_changed" in kinds
    _md2, code_bad = format_diff(r_bad, fmt="json", fail_on_breaking=True)
    assert code_bad == 2


def test_cli_and_mcp_server(tmp_path: Path, capsys) -> None:
    dex_path = tmp_path / "classes.dex"
    dex_path.write_bytes(build_r8_sample_dex())
    cat_out = tmp_path / "cat.json"

    assert cli_main(["scan", str(dex_path), "-o", str(cat_out)]) == 0
    assert cat_out.exists()
    assert cli_main(["services", str(cat_out)]) == 0
    assert cli_main(["inspect", str(cat_out), "google.example.v1.WidgetService/GetWidget"]) == 0
    assert "field_1" in capsys.readouterr().out

    # MCP JSON-RPC lifecycle
    init = handle_rpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init["result"]["serverInfo"]["name"] == "apkgrpc-mcp"
    listed = handle_rpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tool_names = {t["name"] for t in listed["result"]["tools"]}
    assert {"apkgrpc_scan", "apkgrpc_list_services", "apkgrpc_inspect", "apkgrpc_emit_proto", "apkgrpc_diff"} <= tool_names
    called = handle_rpc_message({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "apkgrpc_list_services", "arguments": {"target": str(cat_out)}},
    })
    payload = json.loads(called["result"]["content"][0]["text"])
    assert payload["services"][0]["full_name"] == "google.example.v1.WidgetService"
