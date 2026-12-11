#!/usr/bin/env python3
"""Zero-dependency magic-byte detector for proprietary game audio containers.

Reads ONLY the first 64 KB of each file so multi-gigabyte soundbanks inspect in milliseconds.
MIT Licensed - https://github.com/PeakProductivity/game-audio-signatures
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys
from pathlib import Path
from typing import Any

READ_LIMIT = 65536

FSB5_CODECS: dict[int, str] = {
    0: "None",
    1: "PCM8",
    2: "PCM16",
    3: "PCM24",
    4: "PCM32",
    5: "PCMFLOAT",
    6: "GCADPCM",
    7: "IMAADPCM",
    8: "VAG",
    9: "HEVAG",
    10: "XMA",
    11: "MPEG",
    12: "CELT",
    13: "AT9",
    14: "XWMA",
    15: "Vorbis",
    16: "FADPCM",
    17: "Opus",
}

WWISE_STRICT_TAGS: dict[int, str] = {
    0xFFFF: "Wwise Vorbis",
    0xAAC0: "Wwise AAC",
    0x3039: "Wwise Opus (NX)",
    0x3040: "Wwise Opus",
    0x3041: "Wwise Opus (WW)",
    0x8311: "Wwise PTADPCM",
}

STANDARD_WAV_TAGS: dict[int, str] = {
    0x0001: "PCM",
    0x0002: "MS ADPCM",
    0x0003: "IEEE Float",
    0x0006: "A-Law",
    0x0007: "mu-Law",
    0x0011: "IMA ADPCM",
    0x0055: "MP3",
    0xFFFE: "WAVE_FORMAT_EXTENSIBLE",
}

# Bytes 4..16 of standard Microsoft KSDATAFORMAT_SUBTYPE_* GUIDs:
# {XXXXXXXX-0000-0010-8000-00AA00389B71}
MS_EXTENSIBLE_GUID_TAIL = bytes.fromhex("00001000800000AA00389B71")


def load_signatures_db() -> dict[str, Any]:
    """Load signatures.json from the installed package or repository root."""
    pkg_path = Path(__file__).resolve().parent / "signatures.json"
    db_path = pkg_path if pkg_path.is_file() else Path(__file__).resolve().parent.parent / "signatures.json"
    with db_path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


_SIGNATURES_DB = load_signatures_db()
SIGNATURES_BY_ID: dict[str, dict[str, Any]] = {
    entry["id"]: entry for entry in _SIGNATURES_DB["signatures"]
}


def _hex_preview(data: bytes, length: int = 16) -> str:
    return " ".join(f"{b:02X}" for b in data[:length])


def _format_cli(template: str | None, filename: str) -> str | None:
    if not template:
        return None
    target = filename or "input.bin"
    stem = Path(target).stem or "output"
    return template.replace("{file}", target).replace("{stem}", stem)


def _build_match(
    sig_id: str,
    data: bytes,
    filename: str = "",
    *,
    details: dict[str, Any] | None = None,
    confidence: str = "high",
    note_override: str | None = None,
) -> dict[str, Any]:
    meta = SIGNATURES_BY_ID[sig_id]
    return {
        "file": filename or None,
        "id": sig_id,
        "name": meta["name"],
        "engine": meta["engine"],
        "category": meta["category"],
        "is_audio": meta["is_audio"],
        "confidence": confidence,
        "vgmstream_supported": meta["vgmstream_supported"],
        "recommended_tool": meta["recommended_tool"],
        "suggested_inspect_cmd": _format_cli(meta.get("cli_inspect_template"), filename),
        "suggested_extract_cmd": _format_cli(meta.get("cli_extract_template"), filename),
        "notes": note_override or meta["notes"],
        "details": details or {},
        "first_bytes_hex": _hex_preview(data),
    }


def _parse_riff_wave(data: bytes, filename: str) -> dict[str, Any]:
    """Disambiguate Audiokinetic Wwise .wem from standard RIFF/WAVE."""
    is_big_endian = data[:4] == b"RIFX"
    endian = ">" if is_big_endian else "<"
    offset = 12
    fmt_data: bytes | None = None
    has_akd = False
    chunks_seen: list[str] = []

    while offset + 8 <= len(data):
        chunk_id = data[offset : offset + 4]
        chunk_size = struct.unpack(f"{endian}I", data[offset + 4 : offset + 8])[0]
        payload_start = offset + 8
        payload_end = min(len(data), payload_start + chunk_size)

        try:
            chunks_seen.append(chunk_id.decode("ascii"))
        except UnicodeDecodeError:
            chunks_seen.append(chunk_id.hex())

        if chunk_id == b"fmt " and fmt_data is None:
            fmt_data = data[payload_start:payload_end]
        elif chunk_id == b"akd ":
            has_akd = True

        # Guard against malformed/huge chunk sizes that could stall or overflow.
        next_offset = payload_start + chunk_size + (chunk_size & 1)
        if next_offset <= offset or next_offset > len(data):
            break
        offset = next_offset

    details: dict[str, Any] = {
        "container": "RIFX/WAVE" if is_big_endian else "RIFF/WAVE",
        "endianness": "big" if is_big_endian else "little",
    }

    if fmt_data is None or len(fmt_data) < 2:
        if is_big_endian or filename.lower().endswith(".wem") or has_akd:
            return _build_match("wwise_wem", data, filename, details=details, confidence="medium")
        return _build_match("standard_wav", data, filename, details=details, confidence="medium")

    fmt_tag = struct.unpack(f"{endian}H", fmt_data[0:2])[0]
    details["format_tag"] = f"0x{fmt_tag:04X}"
    details["fmt_chunk_bytes"] = len(fmt_data)

    if len(fmt_data) >= 16:
        channels, sample_rate, _, _, bits_per_sample = struct.unpack(
            f"{endian}HIIHH", fmt_data[2:16]
        )
        details["channels"] = channels
        details["sample_rate"] = sample_rate
        if bits_per_sample:
            details["bits_per_sample"] = bits_per_sample

    if has_akd:
        details["wwise_akd_chunk"] = True

    if fmt_tag in WWISE_STRICT_TAGS:
        details["codec"] = WWISE_STRICT_TAGS[fmt_tag]
        return _build_match("wwise_wem", data, filename, details=details)

    if fmt_tag == 0xFFFE:
        is_ms_extensible = (
            not is_big_endian
            and len(fmt_data) >= 40
            and fmt_data[28:40] == MS_EXTENSIBLE_GUID_TAIL
        )
        if not is_ms_extensible or has_akd or filename.lower().endswith(".wem"):
            details["codec"] = "Wwise PCM / ADPCM (0xFFFE)"
            return _build_match("wwise_wem", data, filename, details=details)
        subformat_id = struct.unpack("<I", fmt_data[24:28])[0]
        details["codec"] = (
            f"WAVE_FORMAT_EXTENSIBLE ({STANDARD_WAV_TAGS.get(subformat_id, f'0x{subformat_id:04X}')})"
        )
        return _build_match("standard_wav", data, filename, details=details)

    if (is_big_endian or has_akd) and filename.lower().endswith(".wem"):
        details["codec"] = f"Wwise {STANDARD_WAV_TAGS.get(fmt_tag, f'0x{fmt_tag:04X}')}"
        return _build_match("wwise_wem", data, filename, details=details)

    if fmt_tag == 0x0002 and (has_akd or filename.lower().endswith(".wem")):
        details["codec"] = "Wwise ADPCM (0x0002)"
        return _build_match("wwise_wem", data, filename, details=details)

    details["codec"] = STANDARD_WAV_TAGS.get(fmt_tag, f"Format 0x{fmt_tag:04X}")
    return _build_match("standard_wav", data, filename, details=details)


def _check_cri_adx(data: bytes, filename: str) -> dict[str, Any] | None:
    """Validate CRIWARE ADX magic (0x8000) plus '(c)CRI' copyright marker."""
    if len(data) < 24 or data[0:2] != b"\x80\x00":
        return None
    header_offset = struct.unpack(">H", data[2:4])[0]
    copyright_pos = header_offset - 2
    if copyright_pos < 18 or copyright_pos + 6 > len(data):
        return None
    if data[copyright_pos : copyright_pos + 6] != b"(c)CRI":
        return None

    details: dict[str, Any] = {
        "encoding_type": data[4],
        "channels": data[7],
        "sample_rate": struct.unpack(">I", data[8:12])[0],
        "total_samples": struct.unpack(">I", data[12:16])[0],
        "version": data[18],
        "copyright_offset": copyright_pos,
    }
    return _build_match("criware_adx", data, filename, details=details)


def _check_mp3_sync(data: bytes) -> dict[str, Any] | None:
    """Validate raw MPEG Audio Layer I/II/III frame sync without matching 0xFF padding."""
    if len(data) < 4:
        return None
    b0, b1, b2 = data[0], data[1], data[2]
    if b0 != 0xFF or (b1 & 0xE0) != 0xE0:
        return None
    version_bits = (b1 >> 3) & 0x03
    layer_bits = (b1 >> 1) & 0x03
    bitrate_idx = (b2 >> 4) & 0x0F
    samplerate_idx = (b2 >> 2) & 0x03
    # Reject reserved MPEG version (01), reserved layer (00 -> also excludes ADTS AAC),
    # invalid bitrate (1111), and invalid sample rate (11).
    if version_bits == 0x01 or layer_bits == 0x00 or bitrate_idx == 0x0F or samplerate_idx == 0x03:
        return None
    version_map = {0: "MPEG 2.5", 2: "MPEG 2", 3: "MPEG 1"}
    layer_map = {1: "Layer III (MP3)", 2: "Layer II", 3: "Layer I"}
    return {
        "framing": "raw_mpeg_sync",
        "mpeg_version": version_map.get(version_bits, "MPEG"),
        "mpeg_layer": layer_map.get(layer_bits, "Unknown"),
    }


def _nintendo_bom(data: bytes) -> dict[str, Any]:
    if len(data) >= 6:
        bom = data[4:6]
        if bom == b"\xfe\xff":
            return {"endianness": "big"}
        if bom == b"\xff\xfe":
            return {"endianness": "little"}
    return {}


def detect_bytes(data: bytes | bytearray | memoryview, filename: str = "") -> dict[str, Any]:
    """Inspect up to the first 64 KB of a byte buffer and identify its game-audio container."""
    raw = memoryview(data).cast("B")[:READ_LIMIT].tobytes()
    if len(raw) < 2:
        return {
            "file": filename or None,
            "id": "unknown",
            "name": "Unknown / Empty File",
            "engine": "Unknown",
            "category": "unknown",
            "is_audio": None,
            "confidence": "none",
            "vgmstream_supported": False,
            "recommended_tool": None,
            "suggested_inspect_cmd": None,
            "suggested_extract_cmd": None,
            "notes": "Buffer is too short (<2 bytes) to identify a magic-byte signature.",
            "details": {},
            "first_bytes_hex": _hex_preview(raw),
        }

    head4 = raw[:4]

    # 1. FMOD Sound Banks
    if head4 == b"FSB5":
        details: dict[str, Any] = {}
        if len(raw) >= 28:
            version, num_samples, _, _, _, mode = struct.unpack("<6I", raw[4:28])
            details = {
                "fsb_version": version,
                "subsongs": num_samples,
                "codec": FSB5_CODECS.get(mode, f"Unknown ({mode})"),
            }
        return _build_match("fmod_fsb5", raw, filename, details=details)

    if head4 == b"FSB4":
        details = {"subsongs": struct.unpack("<I", raw[4:8])[0]} if len(raw) >= 8 else {}
        return _build_match("fmod_fsb4", raw, filename, details=details)

    if head4 == b"FSB3":
        details = {"subsongs": struct.unpack("<I", raw[4:8])[0]} if len(raw) >= 8 else {}
        return _build_match("fmod_fsb3", raw, filename, details=details)

    if head4 == b"RIFF" and len(raw) >= 12 and raw[8:12] == b"FEV ":
        details = {"container": "RIFF/FEV", "endianness": "little"}
        fsb_idx = raw.find(b"FSB5", 12)
        if fsb_idx != -1 and fsb_idx + 28 <= len(raw):
            version, num_samples, _, _, _, mode = struct.unpack("<6I", raw[fsb_idx + 4 : fsb_idx + 28])
            if 1 <= num_samples <= 50000 and version <= 2:
                details["embedded_fsb5"] = True
                details["subsongs"] = num_samples
                details["codec"] = FSB5_CODECS.get(mode, f"Unknown ({mode})")
        return _build_match("fmod_bank", raw, filename, details=details)

    # 2. Audiokinetic Wwise Banks & Packages
    if head4 == b"BKHD":
        details = {}
        le = True
        if len(raw) >= 12:
            size_le = struct.unpack("<I", raw[4:8])[0]
            size_be = struct.unpack(">I", raw[4:8])[0]
            if size_le > 0xFFFF and size_be <= 0xFFFF:
                le = False
                details = {"endianness": "big", "bank_version": struct.unpack(">I", raw[8:12])[0]}
            else:
                details = {
                    "endianness": "little",
                    "bank_version": struct.unpack("<I", raw[8:12])[0],
                }
        endian = "<" if le else ">"
        pos = 0
        chunks: list[str] = []
        for _ in range(64):
            if pos + 8 > len(raw):
                break
            tag_bytes = raw[pos : pos + 4]
            if not all(0x20 <= b <= 0x7E for b in tag_bytes):
                break
            tag = tag_bytes.decode("ascii")
            chunk_size = struct.unpack(f"{endian}I", raw[pos + 4 : pos + 8])[0]
            chunks.append(tag)
            if tag == "DIDX" and chunk_size >= 12:
                details["has_didx"] = True
                count = chunk_size // 12
                if 1 <= count <= 50000:
                    details["subsongs"] = count
            elif tag == "HIRC":
                details["has_hirc"] = True
                if chunk_size >= 4 and pos + 12 <= len(raw):
                    hirc_count = struct.unpack(f"{endian}I", raw[pos + 8 : pos + 12])[0]
                    if hirc_count <= 1000000:
                        details["hirc_objects"] = hirc_count
            if chunk_size > 0x7FFFFFFF:
                break
            nxt = pos + 8 + chunk_size
            if nxt <= pos or nxt > len(raw):
                break
            pos = nxt
        if chunks:
            details["chunks"] = chunks
        return _build_match("wwise_bnk", raw, filename, details=details)

    if head4 == b"AKPK":
        details = {}
        if len(raw) >= 12:
            endian_flag = struct.unpack("<I", raw[8:12])[0]
            details["endianness"] = "big" if endian_flag == 1 else "little"
        return _build_match("wwise_pck", raw, filename, details=details)

    # 3. RIFF / RIFX WAVE -> Wwise WEM vs Standard WAV
    if head4 in (b"RIFF", b"RIFX") and len(raw) >= 12 and raw[8:12] == b"WAVE":
        return _parse_riff_wave(raw, filename)

    # 4. Nintendo Ware & EPD Formats
    if head4 == b"FSTM":
        return _build_match("nintendo_bfstm", raw, filename, details=_nintendo_bom(raw))
    if head4 == b"CSTM":
        return _build_match("nintendo_bcstm", raw, filename, details=_nintendo_bom(raw))
    if head4 == b"RSTM":
        return _build_match("nintendo_brstm", raw, filename, details=_nintendo_bom(raw))
    if head4 == b"FWAV":
        return _build_match("nintendo_bfwav", raw, filename, details=_nintendo_bom(raw))
    if head4 == b"BWAV":
        return _build_match("nintendo_bwav", raw, filename, details=_nintendo_bom(raw))
    if head4 == b"NUS3" and len(raw) >= 12:
        sub = raw[8:12]
        if sub == b"AUDI":
            details = {"endianness": "little"}
            if len(raw) >= 24 and raw[12:16] == b"INDX":
                cnt = struct.unpack("<I", raw[20:24])[0]
                if 1 <= cnt <= 50000:
                    details["subsongs"] = cnt
            return _build_match("nintendo_nus3audio", raw, filename, details=details)
        if sub == b"BANK":
            return _build_match("nintendo_nus3bank", raw, filename, details={"endianness": "little"})

    # 5. CRIWARE
    if head4 == b"HCA\x00":
        details = {"masked_header": False}
        if len(raw) >= 6:
            details["version"] = f"{raw[4]}.{raw[5]}"
        return _build_match("criware_hca", raw, filename, details=details)

    if head4 == b"\xc8\xc3\xc1\x00":
        details = {"masked_header": True}
        if len(raw) >= 6:
            details["version"] = f"{raw[4]}.{raw[5]}"
        return _build_match(
            "criware_hca",
            raw,
            filename,
            details=details,
            note_override=(
                "Masked/encrypted CRIWARE HCA header (C8 C3 C1 00). Decoding requires a matching "
                "CRI key (vgmstream-cli auto-detects many titles or reads a .hcakey sidecar)."
            ),
        )

    if head4 == b"AFS2":
        details = {}
        if len(raw) >= 12:
            details["subsongs"] = struct.unpack("<I", raw[8:12])[0]
        return _build_match("criware_awb", raw, filename, details=details)

    if head4 == b"@UTF":
        details = {}
        if len(raw) >= 8:
            details["table_size"] = struct.unpack(">I", raw[4:8])[0]
        return _build_match("criware_acb", raw, filename, details=details)

    adx_match = _check_cri_adx(raw, filename)
    if adx_match is not None:
        return adx_match

    # 6. Microsoft XACT
    if head4 in (b"WBND", b"DNBW"):
        is_be = head4 == b"DNBW"
        details = {"endianness": "big" if is_be else "little"}
        if len(raw) >= 8:
            details["xwb_version"] = struct.unpack(">I" if is_be else "<I", raw[4:8])[0]
        return _build_match("xact_xwb", raw, filename, details=details)

    if head4 in (b"SDBK", b"KBDS"):
        details = {"endianness": "big" if head4 == b"KBDS" else "little"}
        return _build_match("xact_xsb", raw, filename, details=details)

    # 7. Valve Source VPK vs Sony PS2 VPK Disambiguation
    if head4 == b"\x34\x12\xaa\x55":
        details = {}
        if len(raw) >= 12:
            vpk_ver, tree_size = struct.unpack("<II", raw[4:12])
            details = {"vpk_version": vpk_ver, "tree_size_bytes": tree_size}
        return _build_match("valve_vpk", raw, filename, details=details)

    if head4 == b"VPK ":
        return _build_match("sony_ps2_vpk", raw, filename, details={"container": "Sony PS2 VPK"})

    # 8. Standard Containers
    if head4 == b"OggS":
        details = {}
        probe = raw[:128]
        if b"OpusHead" in probe:
            details["codec"] = "Opus"
        elif b"\x01vorbis" in probe:
            details["codec"] = "Vorbis"
        elif b"\x7fFLAC" in probe:
            details["codec"] = "FLAC"
        return _build_match("standard_ogg", raw, filename, details=details)

    if head4 == b"fLaC":
        return _build_match("standard_flac", raw, filename)

    if raw[:3] == b"ID3":
        details = {"framing": "id3v2"}
        if len(raw) >= 5:
            details["id3_version"] = f"2.{raw[3]}.{raw[4]}"
        return _build_match("standard_mp3", raw, filename, details=details)

    mp3_sync = _check_mp3_sync(raw)
    if mp3_sync is not None:
        return _build_match("standard_mp3", raw, filename, details=mp3_sync, confidence="medium")

    ext_hint = ""
    if filename:
        ext = Path(filename).suffix.lower()
        if ext in {".wem", ".fsb", ".bank", ".bnk", ".hca", ".awb", ".adx", ".vpk", ".xwb", ".nus3audio", ".nus3bank"}:
            ext_hint = (
                f" Extension '{ext}' did not match its expected header - the file may be "
                "encrypted, compressed, headerless raw audio (requires a .txth sidecar), "
                "or a non-audio archive."
            )

    return {
        "file": filename or None,
        "id": "unknown",
        "name": "Unknown / Unrecognized Format",
        "engine": "Unknown",
        "category": "unknown",
        "is_audio": None,
        "confidence": "none",
        "vgmstream_supported": False,
        "recommended_tool": "vgmstream-cli -m (probe)",
        "suggested_inspect_cmd": _format_cli('vgmstream-cli -m "{file}"', filename),
        "suggested_extract_cmd": None,
        "notes": f"No known game-audio or standard-audio magic bytes matched.{ext_hint}",
        "details": {},
        "first_bytes_hex": _hex_preview(raw),
    }


def detect_file(path: str | os.PathLike[str], read_limit: int = READ_LIMIT) -> dict[str, Any]:
    """Read ONLY the first `read_limit` bytes (default 64 KB) of a file and detect its format."""
    file_path = Path(path)
    file_size = file_path.stat().st_size
    with file_path.open("rb") as fh:
        data = fh.read(read_limit)
    result = detect_bytes(data, filename=str(file_path))
    result["file_size"] = file_size
    result["bytes_inspected"] = len(data)
    return result


def scan_path(
    target: str | os.PathLike[str],
    *,
    recursive: bool = True,
    read_limit: int = READ_LIMIT,
) -> list[dict[str, Any]]:
    """Detect a single file or every file in a directory."""
    p = Path(target)
    if p.is_file():
        return [detect_file(p, read_limit=read_limit)]
    if p.is_dir():
        iterator = sorted(p.rglob("*") if recursive else p.glob("*"))
        return [detect_file(item, read_limit=read_limit) for item in iterator if item.is_file()]
    raise FileNotFoundError(f"Path not found: {target}")


def _details_summary(details: dict[str, Any]) -> str:
    if not details:
        return "-"
    parts = [f"{k}={v}" for k, v in details.items()]
    return ", ".join(parts)


def format_markdown(results: list[dict[str, Any]]) -> str:
    """Format detection results as a GitHub-flavored Markdown table."""
    lines = [
        "| File | Container | Engine | Audio? | Details | Suggested Command |",
        "| :--- | :--- | :--- | :---: | :--- | :--- |",
    ]
    for res in results:
        file_label = res.get("file") or "<buffer>"
        is_audio = res.get("is_audio")
        audio_col = "Yes" if is_audio is True else ("No" if is_audio is False else "?")
        cmd = res.get("suggested_inspect_cmd") or "-"
        details_str = _details_summary(res.get("details") or {})
        lines.append(
            f"| `{file_label}` | {res['name']} | {res['engine']} | {audio_col} | "
            f"{details_str} | `{cmd}` |"
        )
    return "\n".join(lines)


def format_text(results: list[dict[str, Any]]) -> str:
    """Format detection results for terminal output."""
    blocks: list[str] = []
    for res in results:
        file_label = res.get("file") or "<buffer>"
        audio_label = (
            "yes"
            if res["is_audio"] is True
            else ("NO (not audio)" if res["is_audio"] is False else "unknown")
        )
        lines = [
            f"File:       {file_label}",
            f"Container:  {res['name']} [{res['id']}]",
            f"Engine:     {res['engine']}",
            f"Audio:      {audio_label}",
            f"Magic Hex:  {res['first_bytes_hex']}",
        ]
        if res.get("details"):
            lines.append(f"Details:    {_details_summary(res['details'])}")
        if res.get("recommended_tool"):
            lines.append(f"Tool:       {res['recommended_tool']}")
        if res.get("suggested_inspect_cmd"):
            lines.append(f"Inspect:    {res['suggested_inspect_cmd']}")
        if res.get("suggested_extract_cmd"):
            lines.append(f"Extract:    {res['suggested_extract_cmd']}")
        lines.append(f"Notes:      {res['notes']}")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Zero-dependency magic-byte detector for proprietary game audio containers "
            "(reads only the first 64 KB per file)."
        )
    )
    parser.add_argument("paths", nargs="+", help="One or more files or directories to inspect.")
    parser.add_argument("--json", action="store_true", help="Output JSON array.")
    parser.add_argument("--markdown", action="store_true", help="Output Markdown table.")
    parser.add_argument(
        "--no-recursive",
        action="store_true",
        help="Do not recurse into subdirectories when given a directory.",
    )
    args = parser.parse_args(argv)

    results: list[dict[str, Any]] = []
    for raw_path in args.paths:
        try:
            results.extend(scan_path(raw_path, recursive=not args.no_recursive))
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    if args.json:
        print(json.dumps(results, indent=2))
    elif args.markdown:
        print(format_markdown(results))
    else:
        print(format_text(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
