"""Streaming unpacker for .apk, .apkm, .xapk, .aab, .zip, and raw .dex files + AXML parser."""

from __future__ import annotations

import hashlib
import io
import json
import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from apkgrpc.models import AppMetadata

_DEX_SORT_RE = re.compile(r"^classes(\d*)\.dex$", re.IGNORECASE)

# Android binary XML chunk types
_RES_XML_TYPE = 0x0003
_RES_STRING_POOL_TYPE = 0x0001
_RES_XML_START_ELEMENT_TYPE = 0x0102
_ATTR_TYPE_STRING = 0x03
_ATTR_TYPE_INT_DEC = 0x10
_ATTR_TYPE_INT_HEX = 0x11
_UTF8_FLAG = 1 << 8


@dataclass
class ApkSources:
    """In-memory DEX payloads and manifest metadata extracted from an Android artifact."""

    metadata: AppMetadata
    dex_files: list[tuple[str, bytes]] = field(default_factory=list)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _dex_sort_key(name: str) -> tuple[int, str]:
    base = Path(name).name
    m = _DEX_SORT_RE.match(base)
    if not m:
        return (10_000, base)
    return (1 if m.group(1) == "" else int(m.group(1)), base)


def _read_utf8_len(data: bytes, offset: int) -> tuple[int, int]:
    val = data[offset]
    offset += 1
    if val & 0x80:
        val = ((val & 0x7F) << 8) | data[offset]
        offset += 1
    return val, offset


def _read_utf16_len(data: bytes, offset: int) -> tuple[int, int]:
    val = struct.unpack_from("<H", data, offset)[0]
    offset += 2
    if val & 0x8000:
        lo = struct.unpack_from("<H", data, offset)[0]
        offset += 2
        val = ((val & 0x7FFF) << 16) | lo
    return val, offset


def _parse_axml_string_pool(data: bytes, offset: int, chunk_size: int) -> list[str]:
    if chunk_size < 28 or offset + 28 > len(data):
        return []
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, offset + 8
    )
    is_utf8 = bool(flags & _UTF8_FLAG)
    offsets_base = offset + 28
    strings_base = offset + strings_start
    result: list[str] = []
    for i in range(string_count):
        if offsets_base + (i + 1) * 4 > len(data):
            break
        s_off = struct.unpack_from("<I", data, offsets_base + i * 4)[0]
        pos = strings_base + s_off
        if pos >= len(data):
            result.append("")
            continue
        if is_utf8:
            _u16_len, pos = _read_utf8_len(data, pos)
            byte_len, pos = _read_utf8_len(data, pos)
            raw = data[pos : pos + byte_len]
            result.append(raw.decode("utf-8", errors="replace"))
        else:
            u16_len, pos = _read_utf16_len(data, pos)
            raw = data[pos : pos + u16_len * 2]
            result.append(raw.decode("utf-16-le", errors="replace"))
    return result


def parse_axml_manifest(data: bytes) -> dict[str, str | int]:
    """Extract package, versionName, and versionCode from binary AndroidManifest.xml."""
    out: dict[str, str | int] = {}
    if len(data) < 8:
        return out
    chunk_type, header_size, file_size = struct.unpack_from("<HHI", data, 0)
    if chunk_type != _RES_XML_TYPE:
        # Plain text XML fallback (rare, e.g., test fixtures)
        try:
            text = data.decode("utf-8", errors="ignore")
        except Exception:
            return out
        for attr, key in (
            ("package", "package_name"),
            ("android:versionName", "version_name"),
            ("android:versionCode", "version_code"),
        ):
            m = re.search(rf'{re.escape(attr)}\s*=\s*"([^"]+)"', text)
            if m:
                out[key] = int(m.group(1)) if key == "version_code" and m.group(1).isdigit() else m.group(1)
        return out

    limit = min(file_size, len(data))
    pos = header_size
    strings: list[str] = []

    while pos + 8 <= limit:
        c_type, c_header_size, c_size = struct.unpack_from("<HHI", data, pos)
        if c_size < 8 or pos + c_size > limit:
            break
        if c_type == _RES_STRING_POOL_TYPE and not strings:
            strings = _parse_axml_string_pool(data, pos, c_size)
        elif c_type == _RES_XML_START_ELEMENT_TYPE and c_size >= 36:
            name_idx = struct.unpack_from("<i", data, pos + 20)[0]
            elem_name = strings[name_idx] if 0 <= name_idx < len(strings) else ""
            if elem_name == "manifest":
                attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, pos + 24)
                attr_base = pos + 16 + attr_start
                stride = attr_size if attr_size >= 20 else 20
                for i in range(attr_count):
                    a_off = attr_base + i * stride
                    if a_off + 20 > pos + c_size:
                        break
                    _ns_idx, a_name_idx, raw_val_idx, _val_size, _res0, val_type, val_data = (
                        struct.unpack_from("<iiiHBBI", data, a_off)
                    )
                    a_name = strings[a_name_idx] if 0 <= a_name_idx < len(strings) else ""
                    if a_name == "package":
                        if 0 <= raw_val_idx < len(strings):
                            out["package_name"] = strings[raw_val_idx]
                        elif val_type == _ATTR_TYPE_STRING and 0 <= val_data < len(strings):
                            out["package_name"] = strings[val_data]
                    elif a_name == "versionName":
                        if 0 <= raw_val_idx < len(strings):
                            out["version_name"] = strings[raw_val_idx]
                        elif val_type == _ATTR_TYPE_STRING and 0 <= val_data < len(strings):
                            out["version_name"] = strings[val_data]
                    elif a_name == "versionCode":
                        if val_type in (_ATTR_TYPE_INT_DEC, _ATTR_TYPE_INT_HEX):
                            out["version_code"] = int(val_data)
                        elif 0 <= raw_val_idx < len(strings) and strings[raw_val_idx].isdigit():
                            out["version_code"] = int(strings[raw_val_idx])
                break
        pos += c_size
    return out


def _read_apk_zip(zf: zipfile.ZipFile) -> tuple[list[tuple[str, bytes]], dict[str, str | int]]:
    dex_names = sorted(
        (n for n in zf.namelist() if n.lower().endswith(".dex") and "/" not in n),
        key=_dex_sort_key,
    )
    if not dex_names:
        # Handle AAB layout (base/dex/classes*.dex)
        dex_names = sorted(
            (n for n in zf.namelist() if n.lower().endswith(".dex")),
            key=_dex_sort_key,
        )
    dex_files = [(Path(n).name, zf.read(n)) for n in dex_names]

    manifest_info: dict[str, str | int] = {}
    for cand in ("AndroidManifest.xml", "base/manifest/AndroidManifest.xml"):
        if cand in zf.namelist():
            manifest_info = parse_axml_manifest(zf.read(cand))
            break
    return dex_files, manifest_info


def _apply_bundle_json_metadata(zf: zipfile.ZipFile, info: dict[str, str | int]) -> dict[str, str | int]:
    merged = dict(info)
    for cand in ("info.json", "manifest.json"):
        if cand not in zf.namelist():
            continue
        try:
            doc = json.loads(zf.read(cand).decode("utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        if not merged.get("package_name"):
            pkg = doc.get("pname") or doc.get("package_name") or doc.get("packageName")
            if pkg:
                merged["package_name"] = str(pkg)
        if not merged.get("version_name"):
            vn = doc.get("release_version") or doc.get("version_name") or doc.get("versionName")
            if vn:
                merged["version_name"] = str(vn)
        if not merged.get("version_code"):
            vc = doc.get("versioncode") or doc.get("version_code") or doc.get("versionCode")
            if vc and str(vc).isdigit():
                merged["version_code"] = int(vc)
    return merged


def load_apk_sources(path: str | Path) -> ApkSources:
    """Load DEX byte buffers and metadata from .dex, .apk, .apkm, .xapk, .aab, or .zip."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Input file not found: {p}")

    sha256 = _sha256_file(p)
    suffix = p.suffix.lower()

    if suffix == ".dex":
        raw = p.read_bytes()
        meta = AppMetadata(archive_name=p.name, sha256=sha256, dex_count=1)
        return ApkSources(metadata=meta, dex_files=[(p.name, raw)])

    if not zipfile.is_zipfile(p):
        raise ValueError(f"Unsupported or corrupt archive (not a ZIP/DEX): {p}")

    with zipfile.ZipFile(p, "r") as zf:
        dex_files, manifest_info = _read_apk_zip(zf)

        if not dex_files:
            # Nested bundle (.apkm / .xapk): look for base.apk first, then any .apk with .dex
            inner_apks = [n for n in zf.namelist() if n.lower().endswith(".apk")]
            inner_apks.sort(key=lambda n: (0 if Path(n).name.lower() == "base.apk" else 1, n))
            for inner_name in inner_apks:
                inner_bytes = zf.read(inner_name)
                try:
                    with zipfile.ZipFile(io.BytesIO(inner_bytes), "r") as inner_zf:
                        inner_dex, inner_manifest = _read_apk_zip(inner_zf)
                        if inner_dex:
                            dex_files = inner_dex
                            manifest_info = inner_manifest
                            break
                except zipfile.BadZipFile:
                    continue
            manifest_info = _apply_bundle_json_metadata(zf, manifest_info)

    if not dex_files:
        raise ValueError(f"No classes*.dex files found inside: {p}")

    meta = AppMetadata(
        archive_name=p.name,
        sha256=sha256,
        package_name=str(manifest_info.get("package_name") or ""),
        version_name=str(manifest_info.get("version_name") or ""),
        version_code=int(manifest_info.get("version_code") or 0),
        dex_count=len(dex_files),
    )
    return ApkSources(metadata=meta, dex_files=dex_files)
