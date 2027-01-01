# apkgrpc

[![CI](https://github.com/gitedmond/apkgrpc/actions/workflows/ci.yml/badge.svg)](https://github.com/gitedmond/apkgrpc/actions/workflows/ci.yml)
[![License: MITNC-1.0](https://img.shields.io/badge/license-MITNC--1.0-blue)](LICENSE)

**Pure-Python Android APK/APKM gRPC & Protobuf Lite reverse-engineering, codegen, R8-invariant semantic diff, and MCP toolkit.**

> Built as the generalized standalone sister project to [`gwifi`](https://github.com/gitedmond/google-wifi-api) and [`terraform-provider-gwifi`](https://github.com/gitedmond/terraform-provider-gwifi). Zero Java, zero JADX, zero third-party runtime dependencies — pure Python `>=3.10` stdlib.

---

## Why `apkgrpc`?

Traditional Android gRPC reverse-engineering workflows rely on JADX decompilation (minutes of runtime, gigabytes of RAM, skipped oversized methods on `JadxOverflowException`) and brittle regex scrapers that break under R8 obfuscation and corrupt unpaired UTF-16 surrogates in Protobuf Lite descriptors.

`apkgrpc` reads Dalvik `.dex` bytecode directly:

1. **Zero Java / JADX Crashes:** Scans multi-DEX `.apkm` / `.xapk` / `.apk` / `.aab` / `.dex` artifacts linearly in pure Python in **seconds**.
2. **Bit-Exact `RawMessageInfo` UTF-16 Varints:** Decodes Dalvik Modified UTF-8 (MUTF-8) straight into raw 16-bit UTF-16 code units (`0x0000..0xFFFF`), preserving unpaired surrogates (`>= 0xD800`) used by Protobuf Java Lite's 13-bit varints.
3. **100% R8-Obfuscation Resilient:** Locates `GeneratedMessageLite`, `RawMessageInfo`, `MethodType`, `MethodDescriptor`, `MethodDescriptor$Builder` (even when R8 widens builder fields to `java.lang.Object`!), and `ProtoLiteUtils` marshallers structurally with zero hardcoded obfuscated names.
4. **Branch-Safe `dynamicMethod` & `<clinit>` Decoding:** Restores register snapshots across conditional branches in R8-compiled `dynamicMethod()` switch chains and reconstructs exact 3-arg Protobuf enum wire numbers from `<clinit>` bytecode.
5. **R8-Invariant Semantic Diffing:** Across app updates, R8 renames every message class (`bcbx` → `cdkp`). `apkgrpc diff` anchors on invariant gRPC `Service/Method` paths and wire field numbers to report real breaking vs. additive changes with zero obfuscation noise.

---

## Real-World Benchmark

Read-only local scan of **Google Home `4.42.29.2`** (`85 MB`, `8` R8-obfuscated DEX files, zero Java):

| Metric | Result |
| --- | --- |
| Wall-clock scan time | **`2.91 s`** (`2.81 s` engine) |
| Runtime anchors detected | `Lbtyp;`, `Lbtzy;`, `Lbuai;`, `Lbxsx;`, `Lbxsz;`, `Lbxsv;`, `Lbylg;` |
| gRPC services discovered | **`58`** |
| gRPC RPCs discovered | **`398`** |
| Protobuf Lite messages decoded | **`1,887`** |
| Candidate gRPC hosts / OAuth2 scopes | **`35`** hosts / **`17`** scopes |
| Ground-truth accuracy | Exact match on `GetUserPreferences` (`Lbcbx;` 5/5 fields incl. `Lbawf;`, `Lbcem;`, `Lbclh;`), `Lbclm;` (`oneof`), `Lbcla;` (`343/343` enum values) |

*Note: Proprietary APK/APKM/DEX binaries are never included in this repository. All automated tests synthesize tiny valid DEX `035` binaries in Python.*

---

## Architecture

```mermaid
flowchart LR
    A[".apk / .apkm / .xapk / .aab / .dex"] --> B["archive.py\nStreaming Unpacker & AXML Parser"]
    B --> C["dex.py\nPure-Python Dalvik & MUTF-8 Parser"]
    C --> D["r8_anchors.py\nStructural Protobuf & gRPC Detector"]
    D --> E["protobuf_lite.py\nRawMessageInfo + Enum + Map Decoder"]
    D --> F["grpc_discovery.py\nMethodDescriptor + Hosts + OAuth Scopes"]
    E --> G["naming.py\nRPC-Anchored De-obfuscation IR"]
    F --> G
    G --> H[".proto Files\n(protoc-ready)"]
    G --> I["Python Client\n+ Pure-Python Wire Codec"]
    G --> J["TypeScript\nInterfaces & Descriptors"]
    G --> K["JSON Catalog &\nrpc_contract.json"]
    G --> L["diff.py\nR8-Invariant Semantic Diff"]
    G --> M["mcp_server.py\nZero-Dep Stdio MCP Server"]
```

---

## Installation

From source (local editable install):

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"   # Windows: .venv\Scripts\pip install -e ".[dev]"
```

*(PyPI package `apkgrpc` `v0.1.0` — local build only until published.)*

---

## CLI Usage

```bash
# Scan an APK / APKM / XAPK / AAB / DEX and save JSON catalog + contract
apkgrpc scan app.apkm -o catalog.json --contract rpc_contract.json

# Filter to specific services (comma-separated globs)
apkgrpc scan app.apkm --service "google.wirelessaccess.*,google.internal.home.foyer.v1.UsersService" -o wifi.json

# List discovered services and RPC methods
apkgrpc services app.apkm --filter "google.wirelessaccess.*"

# Inspect a specific RPC, message, or obfuscated class name
apkgrpc inspect app.apkm google.internal.home.foyer.v1.UsersService/GetUserPreferences
apkgrpc inspect app.apkm bcbx
apkgrpc inspect app.apkm bcla

# Emit protoc-compilable .proto files
apkgrpc proto app.apkm -o ./out/protos --service "google.internal.home.foyer.v1.UsersService"

# Emit all four codegen targets (proto, python, ts, json)
apkgrpc codegen app.apkm --lang all -o ./out --service "google.internal.home.foyer.v1.UsersService"

# R8-invariant semantic diff (exit code 2 on breaking changes — CI friendly)
apkgrpc diff old.apkm new.apkm --format md --fail-on-breaking
apkgrpc diff old_catalog.json new_catalog.json --format json

# Run the zero-dependency stdio MCP server
apkgrpc-mcp
```

---

## Generated Codegen Targets

1. **`.proto` (`apkgrpc/codegen/proto_emitter.py`)**: Self-contained, `protoc`-compilable `proto3` files per package with transitive closure of messages, enums (zero-value safe), `oneof`s, `map<K, V>`, and streaming annotations.
2. **Python Client (`apkgrpc/codegen/python_emitter.py`)**: Standalone package (`wire.py`, `models.py`, `client.py`, `__init__.py`) with typed dataclasses, `.encode()` / `.decode()`, and `dry_run=True` request preview by default (optional live `grpcio` channel support).
3. **TypeScript (`apkgrpc/codegen/ts_emitter.py`)**: `types.ts` (interfaces & enums) and `services.ts` (`GRPC_SERVICES` descriptor map with hosts & OAuth2 scopes).
4. **JSON Contracts (`apkgrpc/codegen/contract_emitter.py`)**: Full `catalog.json` IR snapshot and compact `rpc_contract.json` compatible with `gwifi`'s `schema_diff.py`.

---

## MCP Server (`apkgrpc-mcp`)

Expose read-only Android gRPC reverse-engineering tools directly to AI coding agents over stdio JSON-RPC 2.0:

- `apkgrpc_scan` — Metadata, R8 anchors, counts, hosts, and OAuth2 scopes
- `apkgrpc_list_services` — Discovered gRPC services and RPCs
- `apkgrpc_inspect` — Exact field numbers, types, `oneof`s, and enum constants for any RPC/message/enum
- `apkgrpc_emit_proto` — Synthesized `.proto` definitions
- `apkgrpc_diff` — R8-invariant semantic diff between two APKs or `catalog.json` snapshots

Example MCP client config:

```json
{
  "mcpServers": {
    "apkgrpc": {
      "command": "apkgrpc-mcp"
    }
  }
}
```

---

## Development & Tests

```bash
pytest -v
```

All tests run 100% offline using programmatically generated Dalvik DEX `035` binaries (`tests/synthetic_dex.py`), covering MUTF-8 unpaired surrogates, `RawMessageInfo` varints, R8-obfuscated anchor detection, `<clinit>` 3-arg enums, all four codegen targets, Python wire round-trip, R8-invariant diffing, CLI commands, and MCP JSON-RPC lifecycle.

---

## License

`MIT + NO CLAUDE License (MITNC-1.0)` — see [LICENSE](LICENSE).
