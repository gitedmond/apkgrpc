"""Tests for .apk/.apkm/.dex archive loading and binary AXML manifest parsing."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from apkgrpc.archive import load_apk_sources
from tests.synthetic_dex import build_r8_sample_dex


def test_load_apkm_nested_base_apk_and_info_json(tmp_path: Path) -> None:
    dex_bytes = build_r8_sample_dex()
    apkm_path = tmp_path / "sample.apkm"
    with zipfile.ZipFile(apkm_path, "w") as outer:
        import io

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as inner:
            inner.writestr("classes.dex", dex_bytes)
            inner.writestr("classes2.dex", dex_bytes)
        outer.writestr("base.apk", buf.getvalue())
        outer.writestr(
            "info.json",
            json.dumps({
                "pname": "com.example.demo",
                "release_version": "1.2.3",
                "versioncode": "42",
            }),
        )

    sources = load_apk_sources(apkm_path)
    assert sources.metadata.dex_count == 2
    assert sources.metadata.package_name == "com.example.demo"
    assert sources.metadata.version_name == "1.2.3"
    assert sources.metadata.version_code == 42
    assert [name for name, _ in sources.dex_files] == ["classes.dex", "classes2.dex"]
    assert len(sources.metadata.sha256) == 64
