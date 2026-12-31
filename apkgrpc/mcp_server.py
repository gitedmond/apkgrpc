"""Zero-dependency stdio JSON-RPC 2.0 MCP server (`apkgrpc-mcp`) for AI agents."""

from __future__ import annotations

import json
import sys
from typing import Any

from apkgrpc import __version__
from apkgrpc.codegen.proto_emitter import render_package_proto
from apkgrpc.diff import diff_catalogs
from apkgrpc.scanner import load_catalog_or_scan

_TOOLS: list[dict[str, Any]] = [
    {
        "name": "apkgrpc_scan",
        "description": "Scan an Android .apk/.apkm/.xapk/.dex and return summary metadata, R8 anchors, hosts, and OAuth scopes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Path to .apk, .apkm, .dex, or catalog.json"},
                "service_filter": {"type": "string", "description": "Optional glob filter for service names"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "apkgrpc_list_services",
        "description": "List discovered gRPC services and RPC methods in an Android app or saved catalog.json.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "service_filter": {"type": "string"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "apkgrpc_inspect",
        "description": "Inspect a specific RPC (Service/Method), message, or enum schema including exact field numbers and types.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "query": {"type": "string", "description": "RPC full name, method name, message name, or obfuscated class"},
            },
            "required": ["target", "query"],
        },
    },
    {
        "name": "apkgrpc_emit_proto",
        "description": "Generate protoc-compilable .proto source text for matching gRPC services.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "service_filter": {"type": "string"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "apkgrpc_diff",
        "description": "Run an R8-invariant semantic diff between two APKs or saved catalog.json snapshots.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "old": {"type": "string"},
                "new": {"type": "string"},
                "service_filter": {"type": "string"},
            },
            "required": ["old", "new"],
        },
    },
]


def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "apkgrpc_scan":
        cat = load_catalog_or_scan(args["target"], service_filter=args.get("service_filter"))
        return {
            "app": cat.app.to_dict(),
            "anchors": cat.anchors,
            "service_count": len(cat.services),
            "rpc_count": sum(len(s.methods) for s in cat.services),
            "message_count": len(cat.messages),
            "enum_count": len(cat.enums),
            "hosts": cat.hosts,
            "oauth_scopes": cat.oauth_scopes,
        }

    if name == "apkgrpc_list_services":
        cat = load_catalog_or_scan(args["target"], service_filter=args.get("service_filter"))
        return {"services": [s.to_dict() for s in cat.services]}

    if name == "apkgrpc_inspect":
        cat = load_catalog_or_scan(args["target"])
        q = str(args["query"])
        m = cat.find_method(q)
        if m is not None:
            return {
                "rpc": m.to_dict(),
                "request": cat.messages[m.request_class].to_dict() if m.request_class in cat.messages else None,
                "response": cat.messages[m.response_class].to_dict() if m.response_class in cat.messages else None,
            }
        for desc, msg in cat.messages.items():
            short = desc.rsplit("/", 1)[-1].rstrip(";")
            if q in (desc, msg.name, short):
                return {"message": msg.to_dict()}
        for desc, pe in cat.enums.items():
            short = desc.rsplit("/", 1)[-1].rstrip(";")
            if q in (desc, pe.name, short):
                return {"enum": pe.to_dict()}
        return {"error": f"No match for '{q}'"}

    if name == "apkgrpc_emit_proto":
        cat = load_catalog_or_scan(args["target"], service_filter=args.get("service_filter"))
        by_pkg: dict[str, list[Any]] = {}
        for s in cat.services:
            by_pkg.setdefault(s.package or "default", []).append(s)
        return {
            "protos": {pkg: render_package_proto(pkg, svcs, cat) for pkg, svcs in sorted(by_pkg.items())}
        }

    if name == "apkgrpc_diff":
        old_cat = load_catalog_or_scan(args["old"], service_filter=args.get("service_filter"))
        new_cat = load_catalog_or_scan(args["new"], service_filter=args.get("service_filter"))
        return diff_catalogs(old_cat, new_cat).to_dict()

    raise ValueError(f"Unknown tool: {name}")


def handle_rpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP request and return its response (or None for notifications)."""
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "notifications/initialized" or msg_id is None:
        return None

    try:
        if method == "initialize":
            result = {
                "protocolVersion": params.get("protocolVersion", "2024-11-05"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "apkgrpc-mcp", "version": __version__},
            }
        elif method == "tools/list":
            result = {"tools": _TOOLS}
        elif method == "tools/call":
            t_name = str(params.get("name", ""))
            t_args = dict(params.get("arguments") or {})
            payload = _call_tool(t_name, t_args)
            is_err = "error" in payload and len(payload) == 1
            result = {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                "isError": is_err,
            }
        elif method == "ping":
            result = {}
        else:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}
    except Exception as exc:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32000, "message": str(exc)},
        }


def run_stdio_server() -> None:
    """Serve newline-delimited JSON-RPC 2.0 MCP requests over stdin/stdout."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


def main() -> int:
    run_stdio_server()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
