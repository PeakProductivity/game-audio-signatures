#!/usr/bin/env python3
"""Synthetic magic-byte unit tests for PeakProductivity/game-audio-signatures (Python)."""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "python"))

import game_audio_signatures as gas  # noqa: E402


def make_riff_wave(
    fmt_tag: int,
    *,
    big_endian: bool = False,
    fmt_extra: bytes = b"",
    pre_chunks: list[tuple[bytes, bytes]] | None = None,
    post_chunks: list[tuple[bytes, bytes]] | None = None,
    channels: int = 2,
    sample_rate: int = 48000,
    bits_per_sample: int = 16,
) -> bytes:
    endian = ">" if big_endian else "<"
    magic = b"RIFX" if big_endian else b"RIFF"
    fmt_payload = (
        struct.pack(
            f"{endian}HHIIHH",
            fmt_tag,
            channels,
            sample_rate,
            sample_rate * channels * (bits_per_sample // 8),
            channels * (bits_per_sample // 8),
            bits_per_sample,
        )
        + fmt_extra
    )

    chunks = bytearray(b"WAVE")
    for cid, payload in (pre_chunks or []):
        chunks += cid + struct.pack(f"{endian}I", len(payload)) + payload
        if len(payload) & 1:
            chunks += b"\x00"

    chunks += b"fmt " + struct.pack(f"{endian}I", len(fmt_payload)) + fmt_payload
    if len(fmt_payload) & 1:
        chunks += b"\x00"

    for cid, payload in (post_chunks or []):
        chunks += cid + struct.pack(f"{endian}I", len(payload)) + payload
        if len(payload) & 1:
            chunks += b"\x00"

    chunks += b"data" + struct.pack(f"{endian}I", 4) + b"\x00\x00\x00\x00"
    return magic + struct.pack(f"{endian}I", len(chunks)) + bytes(chunks)


def make_adx(
    *,
    copyright_str: bytes = b"(c)CRI",
    header_offset: int = 0x001C,
    channels: int = 2,
    sample_rate: int = 44100,
) -> bytes:
    total_len = header_offset + 4
    buf = bytearray(total_len)
    buf[0:2] = b"\x80\x00"
    struct.pack_into(">H", buf, 2, header_offset)
    buf[4] = 3  # standard ADX encoding
    buf[5] = 18  # block size
    buf[6] = 4  # sample bitdepth
    buf[7] = channels
    struct.pack_into(">I", buf, 8, sample_rate)
    struct.pack_into(">I", buf, 12, 441000)
    struct.pack_into(">H", buf, 16, 500)
    buf[18] = 4  # ADX version 4
    buf[19] = 0
    cpos = header_offset - 2
    buf[cpos : cpos + len(copyright_str)] = copyright_str
    return bytes(buf)


class TestGameAudioSignatures(unittest.TestCase):
    def test_signatures_json_schema_and_parity(self) -> None:
        db = gas.load_signatures_db()
        self.assertEqual(db["read_limit_bytes"], 65536)
        ids = [entry["id"] for entry in db["signatures"]]
        self.assertEqual(len(ids), len(set(ids)), "Duplicate signature IDs found")
        self.assertGreaterEqual(len(ids), 22)
        for entry in db["signatures"]:
            for key in ("id", "name", "engine", "category", "is_audio", "magic_hex", "notes"):
                self.assertIn(key, entry)
        pkg_db = ROOT / "game_audio_signatures" / "signatures.json"
        self.assertTrue(pkg_db.is_file(), "Missing packaged game_audio_signatures/signatures.json")
        self.assertEqual(
            (ROOT / "signatures.json").read_bytes(),
            pkg_db.read_bytes(),
            "Packaged signatures.json drifted from repository root signatures.json",
        )
        self.assertEqual(
            (ROOT / "python" / "game_audio_signatures.py").read_bytes(),
            (ROOT / "game_audio_signatures" / "__init__.py").read_bytes(),
            "Packaged __init__.py drifted from python/game_audio_signatures.py",
        )

    def test_detect_bytes_enforces_64kb_cap_parity_with_detect_file(self) -> None:
        # RIFF/FEV header followed by padding so an embedded FSB5 starts exactly at byte 65536 (beyond READ_LIMIT)
        riff_fev = b"RIFF" + struct.pack("<I", 70000) + b"FEV " + (b"\x00" * (gas.READ_LIMIT - 12))
        embedded_fsb5 = b"FSB5" + struct.pack("<IIIIII", 1, 2, 0x40, 0, 0x1000, 15) + (b"\x00" * 32)
        payload = riff_fev + embedded_fsb5
        buf_res = gas.detect_bytes(memoryview(payload), "large.bank")
        self.assertNotIn("embedded_fsb5", buf_res.get("details") or {})
        typed_res = gas.detect_bytes(memoryview(payload).cast("I"), "large.bank")
        self.assertNotIn("embedded_fsb5", typed_res.get("details") or {})
        self.assertEqual(typed_res["details"], buf_res["details"])
        with tempfile.NamedTemporaryFile(suffix=".bank", delete=False) as tf:
            tf.write(payload)
            tmp_path = tf.name
        try:
            file_res = gas.detect_file(tmp_path)
            self.assertEqual(buf_res["details"], file_res["details"])
        finally:
            Path(tmp_path).unlink(missing_ok=True)

    def test_fmod_fsb5_fsb4_fsb3(self) -> None:
        fsb5 = b"FSB5" + struct.pack("<6I", 1, 14, 128, 64, 4096, 15)
        r5 = gas.detect_bytes(fsb5, "music.fsb")
        self.assertEqual(r5["id"], "fmod_fsb5")
        self.assertTrue(r5["is_audio"])
        self.assertEqual(r5["details"]["subsongs"], 14)
        self.assertEqual(r5["details"]["codec"], "Vorbis")

        r4 = gas.detect_bytes(b"FSB4" + struct.pack("<I", 5), "legacy4.fsb")
        self.assertEqual(r4["id"], "fmod_fsb4")
        self.assertEqual(r4["details"]["subsongs"], 5)

        r3 = gas.detect_bytes(b"FSB3" + struct.pack("<I", 3), "legacy3.fsb")
        self.assertEqual(r3["id"], "fmod_fsb3")
        self.assertEqual(r3["details"]["subsongs"], 3)

        fmod_bank = (
            b"RIFF"
            + struct.pack("<I", 96)
            + b"FEV "
            + b"\x00" * 20
            + b"FSB5"
            + struct.pack("<6I", 1, 9, 8, 0, 32, 16)
        )
        rbank = gas.detect_bytes(fmod_bank, "Master.bank")
        self.assertEqual(rbank["id"], "fmod_bank")
        self.assertTrue(rbank["details"]["embedded_fsb5"])
        self.assertEqual(rbank["details"]["subsongs"], 9)

    def test_wwise_bnk_and_pck(self) -> None:
        bnk = b"BKHD" + struct.pack("<II", 24, 140) + b"\x00" * 16
        rbnk = gas.detect_bytes(bnk, "Init.bnk")
        self.assertEqual(rbnk["id"], "wwise_bnk")
        self.assertEqual(rbnk["details"]["bank_version"], 140)
        self.assertEqual(rbnk["details"]["endianness"], "little")

        bnk_be = b"BKHD" + struct.pack(">II", 24, 88) + b"\x00" * 16
        rbnk_be = gas.detect_bytes(bnk_be, "PS3.bnk")
        self.assertEqual(rbnk_be["id"], "wwise_bnk")
        self.assertEqual(rbnk_be["details"]["endianness"], "big")
        self.assertEqual(rbnk_be["details"]["bank_version"], 88)

        pck = b"AKPK" + struct.pack("<II", 64, 0) + b"\x00" * 16
        rpck = gas.detect_bytes(pck, "Streamed.pck")
        self.assertEqual(rpck["id"], "wwise_pck")
        self.assertEqual(rpck["details"]["endianness"], "little")

    def test_wwise_wem_all_codec_tags_and_big_endian(self) -> None:
        for tag, expected_codec in (
            (0xFFFF, "Wwise Vorbis"),
            (0xAAC0, "Wwise AAC"),
            (0x3039, "Wwise Opus (NX)"),
            (0x3040, "Wwise Opus"),
            (0x3041, "Wwise Opus (WW)"),
        ):
            buf = make_riff_wave(tag, pre_chunks=[(b"JUNK", b"\x00" * 12)])
            res = gas.detect_bytes(buf, f"track_{tag:04x}.wem")
            self.assertEqual(res["id"], "wwise_wem", f"Failed for tag 0x{tag:04X}")
            self.assertEqual(res["details"]["codec"], expected_codec)
            self.assertTrue(res["is_audio"])

        # Wwise shortened 24-byte 0xFFFE PCM/ADPCM (cbSize=6, no 16-byte MS GUID)
        wwise_fffe = make_riff_wave(0xFFFE, fmt_extra=struct.pack("<HHI", 6, 0, 3))
        r_fffe = gas.detect_bytes(wwise_fffe, "sfx.wem")
        self.assertEqual(r_fffe["id"], "wwise_wem")
        self.assertEqual(r_fffe["details"]["format_tag"], "0xFFFE")

        # Big-endian RIFX Wwise Vorbis
        rifx_wem = make_riff_wave(0xFFFF, big_endian=True)
        r_be = gas.detect_bytes(rifx_wem, "console.wem")
        self.assertEqual(r_be["id"], "wwise_wem")
        self.assertEqual(r_be["details"]["endianness"], "big")

    def test_standard_wav_not_misclassified_as_wwise_wem(self) -> None:
        pcm_wav = make_riff_wave(0x0001)
        r_pcm = gas.detect_bytes(pcm_wav, "dialogue.wav")
        self.assertEqual(r_pcm["id"], "standard_wav")
        self.assertEqual(r_pcm["details"]["codec"], "PCM")

        float_wav = make_riff_wave(0x0003, bits_per_sample=32)
        r_flt = gas.detect_bytes(float_wav, "master.wav")
        self.assertEqual(r_flt["id"], "standard_wav")
        self.assertEqual(r_flt["details"]["codec"], "IEEE Float")

        # Standard 40-byte Microsoft WAVE_FORMAT_EXTENSIBLE (PCM GUID)
        ms_ext_extra = (
            struct.pack("<HHI", 22, 24, 3)
            + struct.pack("<I", 0x00000001)
            + gas.MS_EXTENSIBLE_GUID_TAIL
        )
        ms_ext_wav = make_riff_wave(0xFFFE, fmt_extra=ms_ext_extra, bits_per_sample=24)
        r_ext = gas.detect_bytes(ms_ext_wav, "surround.wav")
        self.assertEqual(r_ext["id"], "standard_wav")
        self.assertIn("WAVE_FORMAT_EXTENSIBLE", r_ext["details"]["codec"])

    def test_nintendo_formats(self) -> None:
        cases = [
            (b"FSTM\xfe\xff\x00\x00", "bgm.bfstm", "nintendo_bfstm", "big"),
            (b"FSTM\xff\xfe\x00\x00", "switch.bfstm", "nintendo_bfstm", "little"),
            (b"CSTM\xff\xfe\x00\x00", "3ds.bcstm", "nintendo_bcstm", "little"),
            (b"RSTM\xfe\xff\x00\x00", "wii.brstm", "nintendo_brstm", "big"),
            (b"FWAV\xfe\xff\x00\x00", "se.bfwav", "nintendo_bfwav", "big"),
            (b"BWAV\xff\xfe\x00\x00", "totk.bwav", "nintendo_bwav", "little"),
        ]
        for payload, fname, expected_id, endian in cases:
            res = gas.detect_bytes(payload, fname)
            self.assertEqual(res["id"], expected_id)
            self.assertEqual(res["details"]["endianness"], endian)
            self.assertTrue(res["is_audio"])

        nus_audio = b"NUS3\x00\x00\x00\x00AUDIINDX" + struct.pack("<II", 4, 12)
        r_nusa = gas.detect_bytes(nus_audio, "bgm.nus3audio")
        self.assertEqual(r_nusa["id"], "nintendo_nus3audio")
        self.assertEqual(r_nusa["details"]["subsongs"], 12)

        nus_bank = b"NUS3\x00\x00\x00\x00BANK\x00\x00\x00\x00"
        self.assertEqual(gas.detect_bytes(nus_bank, "sfx.nus3bank")["id"], "nintendo_nus3bank")

    def test_criware_hca_awb_acb_adx(self) -> None:
        hca_plain = b"HCA\x00\x02\x00\x00\x60"
        r_plain = gas.detect_bytes(hca_plain, "bgm.hca")
        self.assertEqual(r_plain["id"], "criware_hca")
        self.assertFalse(r_plain["details"]["masked_header"])
        self.assertEqual(r_plain["details"]["version"], "2.0")

        hca_masked = b"\xc8\xc3\xc1\x00\x02\x00\x00\x60"
        r_masked = gas.detect_bytes(hca_masked, "encrypted.hca")
        self.assertEqual(r_masked["id"], "criware_hca")
        self.assertTrue(r_masked["details"]["masked_header"])

        awb = b"AFS2" + struct.pack("<II", 0x00020402, 42)
        r_awb = gas.detect_bytes(awb, "voice.awb")
        self.assertEqual(r_awb["id"], "criware_awb")
        self.assertEqual(r_awb["details"]["subsongs"], 42)

        acb = b"@UTF" + struct.pack(">I", 1024) + b"\x00" * 16
        r_acb = gas.detect_bytes(acb, "voice.acb")
        self.assertEqual(r_acb["id"], "criware_acb")
        self.assertEqual(r_acb["details"]["table_size"], 1024)

        adx_valid = make_adx()
        r_adx = gas.detect_bytes(adx_valid, "title.adx")
        self.assertEqual(r_adx["id"], "criware_adx")
        self.assertEqual(r_adx["details"]["sample_rate"], 44100)
        self.assertEqual(r_adx["details"]["channels"], 2)

        # False-positive guard: 80 00 without valid (c)CRI signature
        adx_fake = make_adx(copyright_str=b"NOPE!!")
        r_fake = gas.detect_bytes(adx_fake, "random.bin")
        self.assertEqual(r_fake["id"], "unknown")

    def test_microsoft_xact_xwb_xsb(self) -> None:
        xwb_le = b"WBND" + struct.pack("<I", 46)
        r_le = gas.detect_bytes(xwb_le, "Wave Bank.xwb")
        self.assertEqual(r_le["id"], "xact_xwb")
        self.assertEqual(r_le["details"]["endianness"], "little")
        self.assertEqual(r_le["details"]["xwb_version"], 46)

        xwb_be = b"DNBW" + struct.pack(">I", 45)
        r_be = gas.detect_bytes(xwb_be, "X360.xwb")
        self.assertEqual(r_be["id"], "xact_xwb")
        self.assertEqual(r_be["details"]["endianness"], "big")

        xsb = b"SDBK" + b"\x00" * 12
        r_xsb = gas.detect_bytes(xsb, "Sound Bank.xsb")
        self.assertEqual(r_xsb["id"], "xact_xsb")
        self.assertFalse(r_xsb["is_audio"])

    def test_valve_source_vpk_vs_sony_ps2_vpk_disambiguation(self) -> None:
        valve = b"\x34\x12\xaa\x55" + struct.pack("<II", 2, 16384)
        r_valve = gas.detect_bytes(valve, "pak01_dir.vpk")
        self.assertEqual(r_valve["id"], "valve_vpk")
        self.assertFalse(r_valve["is_audio"])
        self.assertFalse(r_valve["vgmstream_supported"])
        self.assertIn("VPKEdit", r_valve["recommended_tool"])
        self.assertIn("GCFScape", r_valve["recommended_tool"])
        self.assertEqual(r_valve["details"]["vpk_version"], 2)

        sony = b"VPK " + b"\x00" * 16
        r_sony = gas.detect_bytes(sony, "godofwar.vpk")
        self.assertEqual(r_sony["id"], "sony_ps2_vpk")
        self.assertTrue(r_sony["is_audio"])
        self.assertTrue(r_sony["vgmstream_supported"])

    def test_standard_ogg_flac_mp3_and_false_positives(self) -> None:
        ogg_opus = b"OggS" + b"\x00" * 24 + b"OpusHead" + b"\x00" * 12
        r_opus = gas.detect_bytes(ogg_opus, "voice.opus")
        self.assertEqual(r_opus["id"], "standard_ogg")
        self.assertEqual(r_opus["details"]["codec"], "Opus")

        ogg_vorbis = b"OggS" + b"\x00" * 24 + b"\x01vorbis" + b"\x00" * 12
        r_vorb = gas.detect_bytes(ogg_vorbis, "theme.ogg")
        self.assertEqual(r_vorb["id"], "standard_ogg")
        self.assertEqual(r_vorb["details"]["codec"], "Vorbis")

        r_flac = gas.detect_bytes(b"fLaC\x00\x00\x00\x22", "ost.flac")
        self.assertEqual(r_flac["id"], "standard_flac")

        r_id3 = gas.detect_bytes(b"ID3\x03\x00\x00\x00\x00\x00\x20", "track.mp3")
        self.assertEqual(r_id3["id"], "standard_mp3")
        self.assertEqual(r_id3["details"]["id3_version"], "2.3.0")

        r_sync = gas.detect_bytes(b"\xff\xfb\x90\x00" + b"\x00" * 16, "raw.mp3")
        self.assertEqual(r_sync["id"], "standard_mp3")
        self.assertEqual(r_sync["details"]["framing"], "raw_mpeg_sync")

        # Must NOT match 0xFF padding or empty buffer
        self.assertEqual(gas.detect_bytes(b"\xff\xff\xff\xff", "pad.bin")["id"], "unknown")
        self.assertEqual(gas.detect_bytes(b"", "empty.bin")["id"], "unknown")

    def test_64kb_read_limit_and_cli_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            big_fsb = tmp_path / "huge_bank.fsb"
            big_fsb.write_bytes(b"FSB5" + struct.pack("<6I", 1, 8, 64, 0, 131000, 16) + b"\x00" * 131044)
            vpk_file = tmp_path / "pak01_dir.vpk"
            vpk_file.write_bytes(b"\x34\x12\xaa\x55" + struct.pack("<II", 2, 1024))

            single = gas.detect_file(big_fsb)
            self.assertEqual(single["id"], "fmod_fsb5")
            self.assertEqual(single["bytes_inspected"], 65536)
            self.assertEqual(single["file_size"], 131072)
            self.assertEqual(single["details"]["codec"], "FADPCM")

            cli_json = subprocess.run(
                [sys.executable, str(ROOT / "python" / "game_audio_signatures.py"), str(tmp_path), "--json"],
                check=True,
                capture_output=True,
                text=True,
            )
            parsed = json.loads(cli_json.stdout)
            self.assertEqual(len(parsed), 2)
            ids = {item["id"] for item in parsed}
            self.assertEqual(ids, {"fmod_fsb5", "valve_vpk"})

            cli_md = subprocess.run(
                [sys.executable, str(ROOT / "python" / "game_audio_signatures.py"), str(tmp_path), "--markdown"],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("| File | Container | Engine |", cli_md.stdout)
            self.assertIn("Valve Source VPK Archive (NOT Audio)", cli_md.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
