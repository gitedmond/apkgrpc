# apkgrpc

**Pure-Python Android APK/APKM gRPC & Protobuf Lite reverse-engineering, codegen, semantic diff, and MCP toolkit.**

- Zero Java / JADX required — parses Dalvik `.dex` bytecode directly in pure Python stdlib (`>=3.10`).
- Zero third-party runtime dependencies.
- Preserves unpaired UTF-16 surrogates (`>= 0xD800`) inside Protobuf Java Lite `RawMessageInfo` strings via raw Dalvik MUTF-8 decoding.
- Resilient to R8/ProGuard obfuscation (including widened `Ljava/lang/Object;` `MethodDescriptor$Builder` fields and inlined `java.lang.Enum.<init>` calls).
- Emits all four targets:
  1. `protoc`-compilable `.proto` files
  2. Standalone Python client stubs + pure-Python Protobuf wire codec (with `dry_run=True`)
  3. TypeScript interfaces, enums & gRPC service descriptors
  4. Canonical JSON catalogs & `rpc_contract.json` snapshots
- R8-invariant semantic diff (`apkgrpc diff old.apkm new.apkm --fail-on-breaking`) anchored on gRPC `Service/Method` paths and wire field numbers.
- Built-in zero-dependency stdio MCP server (`apkgrpc-mcp`) for AI coding agents.

## Quickstart

```bash
pip install apkgrpc

# Scan an APK / APKM / XAPK / AAB / DEX
apkgrpc scan app.apkm -o catalog.json --contract rpc_contract.json

# List discovered services and RPCs
apkgrpc services app.apkm --filter "google.*"

# Inspect a specific RPC, message, or obfuscated class
apkgrpc inspect app.apkm google.internal.home.foyer.v1.UsersService/GetUserPreferences

# Emit .proto files, Python client, TypeScript, and JSON
apkgrpc codegen app.apkm --lang all -o ./out

# R8-invariant APK-to-APK semantic diff (exit code 2 on breaking changes)
apkgrpc diff old.apkm new.apkm --format md --fail-on-breaking

# Start the stdio MCP server
apkgrpc-mcp
```

## License

`MIT + NO CLAUDE License (MITNC-1.0)` — see `LICENSE`.
