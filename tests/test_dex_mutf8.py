"""Tests for MUTF-8 surrogate-preserving decoding and RawMessageInfo UTF-16 varints."""

from __future__ import annotations

from apkgrpc.dex import decode_mutf8_u16
from apkgrpc.protobuf_lite import encode_u16_varint, read_u16_varint
from tests.synthetic_dex import encode_mutf8_units


def test_mutf8_preserves_unpaired_surrogates_and_null() -> None:
    units = [0, 0x0041, 0x0208, 0xD800, 0xDC05, 0xDFFF, 0xFFFF, 40000]
    raw = encode_mutf8_units(units)
    decoded = decode_mutf8_u16(raw, 0)
    assert decoded == units


def test_u16_varint_roundtrip_large_field_numbers() -> None:
    for val in (0, 1, 15, 512, 0xD7FF, 0xD800, 40000, 65535, 536870911):
        encoded = encode_u16_varint(val)
        decoded, pos = read_u16_varint(encoded, 0)
        assert decoded == val
        assert pos == len(encoded)
