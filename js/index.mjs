#!/usr/bin/env node
/**
 * Zero-dependency ESM magic-byte detector for proprietary game audio containers.
 * Works natively in both modern browsers (detectBuffer / detectHex) and Node.js CLI
 * (reads ONLY the first 64 KB of each file).
 *
 * MIT Licensed - https://github.com/PeakProductivity/game-audio-signatures
 */

import {
  DEFAULT_SNIFF_BYTES,
  FSB5_FREQS,
  FSB5_MODES,
  KNOWN_GAME_AUDIO_EXTS,
  MAX_SNIFF_BYTES,
  NINTENDO_CODECS,
  WWISE_WAVE_CODECS,
  isGameAudioExtension,
  sniffBuffer,
  sniffFile,
} from '../src/sniffer.js';

export {
  DEFAULT_SNIFF_BYTES,
  FSB5_FREQS,
  FSB5_MODES,
  KNOWN_GAME_AUDIO_EXTS,
  MAX_SNIFF_BYTES,
  NINTENDO_CODECS,
  WWISE_WAVE_CODECS,
  isGameAudioExtension,
  sniffBuffer,
  sniffFile,
};

export const READ_LIMIT = 65536;

export const FSB5_CODECS = Object.freeze({
  0: 'None',
  1: 'PCM8',
  2: 'PCM16',
  3: 'PCM24',
  4: 'PCM32',
  5: 'PCMFLOAT',
  6: 'GCADPCM',
  7: 'IMAADPCM',
  8: 'VAG',
  9: 'HEVAG',
  10: 'XMA',
  11: 'MPEG',
  12: 'CELT',
  13: 'AT9',
  14: 'XWMA',
  15: 'Vorbis',
  16: 'FADPCM',
  17: 'Opus',
});

export const WWISE_STRICT_TAGS = Object.freeze({
  0xffff: 'Wwise Vorbis',
  0xaac0: 'Wwise AAC',
  0x3039: 'Wwise Opus (NX)',
  0x3040: 'Wwise Opus',
  0x3041: 'Wwise Opus (WW)',
  0x8311: 'Wwise PTADPCM',
});

export const STANDARD_WAV_TAGS = Object.freeze({
  0x0001: 'PCM',
  0x0002: 'MS ADPCM',
  0x0003: 'IEEE Float',
  0x0006: 'A-Law',
  0x0007: 'mu-Law',
  0x0011: 'IMA ADPCM',
  0x0055: 'MP3',
  0xfffe: 'WAVE_FORMAT_EXTENSIBLE',
});

const MS_EXTENSIBLE_GUID_TAIL = new Uint8Array([
  0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
]);

export const SIGNATURES = [
  {
    "id": "fmod_fsb5",
    "name": "FMOD Sound Bank v5 (FSB5)",
    "engine": "FMOD Studio / Ex",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".fsb",
      ".bank"
    ],
    "magic_hex": [
      "46 53 42 35"
    ],
    "magic_ascii": "FSB5",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -S 0 -o \"?f_?s_?n.wav\" \"{file}\"",
    "notes": "Multi-track FMOD 5 soundbank (commonly Vorbis, FADPCM, Opus, IMA ADPCM, or AT9). Stock FFmpeg often fails on FSB5 Vorbis/FADPCM; use vgmstream-cli -S 0 to extract all subsongs."
  },
  {
    "id": "fmod_fsb4",
    "name": "FMOD Sound Bank v4 (FSB4)",
    "engine": "FMOD Ex",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".fsb"
    ],
    "magic_hex": [
      "46 53 42 34"
    ],
    "magic_ascii": "FSB4",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -S 0 -o \"?f_?s_?n.wav\" \"{file}\"",
    "notes": "Legacy FMOD 4 multi-track soundbank (MP3, IMA ADPCM, XMA, GCADPCM, PCM). Encrypted FSB4 banks require a game-specific .fsbkey sidecar."
  },
  {
    "id": "fmod_fsb3",
    "name": "FMOD Sound Bank v3 (FSB3)",
    "engine": "FMOD 3 / Ex",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".fsb"
    ],
    "magic_hex": [
      "46 53 42 33"
    ],
    "magic_ascii": "FSB3",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -S 0 -o \"?f_?s_?n.wav\" \"{file}\"",
    "notes": "Legacy FMOD 3 multi-track soundbank commonly found in mid-2000s PC and console releases."
  },
  {
    "id": "fmod_bank",
    "name": "FMOD Studio Bank (RIFF / FEV)",
    "engine": "FMOD Studio",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".bank"
    ],
    "magic_hex": [
      "52 49 46 46"
    ],
    "magic_ascii": "RIFF....FEV ",
    "offset": 0,
    "detection_mode": "riff_fev",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -S 0 -o \"?f_?s_?n.wav\" \"{file}\"",
    "notes": "FMOD Studio RIFF/FEV bank container (Unity, Unreal, Godot). Audio banks embed an FSB5 payload inside RIFF chunks; strings/master banks may hold event metadata only."
  },
  {
    "id": "wwise_bnk",
    "name": "Audiokinetic Wwise SoundBank (BKHD)",
    "engine": "Audiokinetic Wwise",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".bnk"
    ],
    "magic_hex": [
      "42 4B 48 44"
    ],
    "magic_ascii": "BKHD",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -S 0 -o \"?f_?s_?n.wav\" \"{file}\"",
    "notes": "Wwise SoundBank containing embedded WEM streams (DIDX/DATA) and/or event metadata (HIRC). Metadata-only banks have 0 embedded audio streams and reference external .wem or .pck files."
  },
  {
    "id": "wwise_pck",
    "name": "Audiokinetic Wwise File Package (AKPK)",
    "engine": "Audiokinetic Wwise",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".pck"
    ],
    "magic_hex": [
      "41 4B 50 4B"
    ],
    "magic_ascii": "AKPK",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -S 0 -o \"?f_?s_?n.wav\" \"{file}\"",
    "notes": "Wwise File Package bundling multiple .bnk and .wem assets in a single archive. Supported directly by vgmstream-cli (-S 0) or unpackable with quickbms/wwiser."
  },
  {
    "id": "wwise_wem",
    "name": "Audiokinetic Wwise Encoded Media (WEM)",
    "engine": "Audiokinetic Wwise",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".wem"
    ],
    "magic_hex": [
      "52 49 46 46",
      "52 49 46 58"
    ],
    "magic_ascii": "RIFF/RIFX....WAVE + Wwise fmt tag",
    "offset": 0,
    "detection_mode": "riff_wave_wwise",
    "wwise_format_tags": {
      "0xFFFF": "Wwise Vorbis",
      "0xAAC0": "Wwise AAC",
      "0x3039": "Wwise Opus (NX)",
      "0x3040": "Wwise Opus",
      "0x3041": "Wwise Opus (WW)",
      "0x8311": "Wwise PTADPCM",
      "0xFFFE": "Wwise PCM / ADPCM (Extensible)"
    },
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -o \"{stem}.wav\" \"{file}\"",
    "notes": "Uses a RIFF (LE) or RIFX (BE) WAVE container with Wwise-specific fmt tags (0xFFFF Vorbis, 0xAAC0 AAC, 0x3039/0x3040/0x3041 Opus, or shortened 0xFFFE PCM/ADPCM). Standard WAV players and stock FFmpeg reject Wwise Vorbis/Opus."
  },
  {
    "id": "nintendo_bfstm",
    "name": "Nintendo Binary Cafe Stream (BFSTM)",
    "engine": "Nintendo Ware (Wii U / Switch)",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".bfstm"
    ],
    "magic_hex": [
      "46 53 54 4D"
    ],
    "magic_ascii": "FSTM",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -o \"{stem}.wav\" \"{file}\"",
    "notes": "Nintendo Wii U (BE) and Switch (LE) looping audio stream, typically DSP-ADPCM or IMA-ADPCM with embedded sample-accurate loop points."
  },
  {
    "id": "nintendo_bcstm",
    "name": "Nintendo Binary CTR Stream (BCSTM)",
    "engine": "Nintendo Ware (3DS)",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".bcstm"
    ],
    "magic_hex": [
      "43 53 54 4D"
    ],
    "magic_ascii": "CSTM",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -o \"{stem}.wav\" \"{file}\"",
    "notes": "Nintendo 3DS looping audio stream (typically little-endian DSP-ADPCM or IMA-ADPCM)."
  },
  {
    "id": "nintendo_brstm",
    "name": "Nintendo Binary Revolution Stream (BRSTM)",
    "engine": "Nintendo Ware (Wii)",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".brstm"
    ],
    "magic_hex": [
      "52 53 54 4D"
    ],
    "magic_ascii": "RSTM",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -o \"{stem}.wav\" \"{file}\"",
    "notes": "Nintendo Wii big-endian looping audio stream (DSP-ADPCM or PCM16), widely used across first-party and third-party Wii soundtracks."
  },
  {
    "id": "nintendo_bfwav",
    "name": "Nintendo Binary Cafe Wave (BFWAV)",
    "engine": "Nintendo Ware (Wii U / Switch)",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".bfwav"
    ],
    "magic_hex": [
      "46 57 41 56"
    ],
    "magic_ascii": "FWAV",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -o \"{stem}.wav\" \"{file}\"",
    "notes": "Nintendo Wii U / Switch short sound-effect wave container (often extracted from .bfsar archives)."
  },
  {
    "id": "nintendo_bwav",
    "name": "Nintendo Binary Wave (BWAV)",
    "engine": "Nintendo EPD (Switch)",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".bwav"
    ],
    "magic_hex": [
      "42 57 41 56"
    ],
    "magic_ascii": "BWAV",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -o \"{stem}.wav\" \"{file}\"",
    "notes": "Modern Nintendo Switch wave container (DSP-ADPCM or PCM) used in newer EPD titles such as Animal Crossing: New Horizons and Tears of the Kingdom."
  },
  {
    "id": "nintendo_nus3audio",
    "name": "Nintendo / Bandai Namco NUS3AUDIO Container",
    "engine": "Nintendo / Bandai Namco",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".nus3audio"
    ],
    "magic_hex": [
      "4E 55 53 33"
    ],
    "magic_ascii": "NUS3....AUDI",
    "offset": 0,
    "detection_mode": "nus3_container",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -S 0 -o \"?f_?s_?n.wav\" \"{file}\"",
    "notes": "Bandai Namco / Nintendo Switch audio bank container (Super Smash Bros. Ultimate, Tekken) wrapping Opus (LOpus) or IDSP streams."
  },
  {
    "id": "nintendo_nus3bank",
    "name": "Nintendo / Bandai Namco NUS3BANK Sound Bank",
    "engine": "Nintendo / Bandai Namco",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".nus3bank"
    ],
    "magic_hex": [
      "4E 55 53 33"
    ],
    "magic_ascii": "NUS3....BANK",
    "offset": 0,
    "detection_mode": "nus3_container",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -S 0 -o \"?f_?s_?n.wav\" \"{file}\"",
    "notes": "Bandai Namco / Nintendo Wii U and 3DS sound bank container (Super Smash Bros. for Wii U/3DS, Pokken) holding IDSP, BNSF, or DSP-ADPCM streams."
  },
  {
    "id": "criware_hca",
    "name": "CRIWARE High Compression Audio (HCA)",
    "engine": "CRIWARE ADX2",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".hca"
    ],
    "magic_hex": [
      "48 43 41 00",
      "C8 C3 C1 00"
    ],
    "magic_ascii": "HCA\\0 (or masked C8 C3 C1 00)",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -o \"{stem}.wav\" \"{file}\"",
    "notes": "CRIWARE ADX2 perceptual audio codec. Masked header (C8 C3 C1 00) indicates XOR header obfuscation / stream encryption; vgmstream-cli handles many known game keys automatically or via a .hcakey sidecar."
  },
  {
    "id": "criware_awb",
    "name": "CRIWARE Atom Wave Bank (AFS2 / AWB)",
    "engine": "CRIWARE ADX2",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".awb"
    ],
    "magic_hex": [
      "41 46 53 32"
    ],
    "magic_ascii": "AFS2",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -S 0 -o \"?f_?s_?n.wav\" \"{file}\"",
    "notes": "Multi-track CRIWARE ADX2 wave bank holding HCA or ADX streams. Keeping the matching .acb cue sheet in the same folder lets vgmstream-cli resolve track names and encryption keys."
  },
  {
    "id": "criware_acb",
    "name": "CRIWARE Atom Cue Sheet (@UTF / ACB)",
    "engine": "CRIWARE ADX2",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".acb"
    ],
    "magic_hex": [
      "40 55 54 46"
    ],
    "magic_ascii": "@UTF",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -S 0 -o \"?f_?s_?n.wav\" \"{file}\"",
    "notes": "CRIWARE @UTF table container. For .acb cue sheets, audio may be embedded inside an internal AwbFile column or stored in a companion .awb file with the same base name."
  },
  {
    "id": "criware_adx",
    "name": "CRIWARE ADX Stream",
    "engine": "CRIWARE ADX",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".adx"
    ],
    "magic_hex": [
      "80 00"
    ],
    "magic_ascii": "80 00 + (c)CRI at copyright offset",
    "offset": 0,
    "detection_mode": "cri_adx",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -o \"{stem}.wav\" \"{file}\"",
    "notes": "Validated by 0x8000 magic plus '(c)CRI' at (u16be(0x02) - 2) to eliminate false positives on generic binaries. Supports seamless looping."
  },
  {
    "id": "xact_xwb",
    "name": "Microsoft XACT Wave Bank (XWB)",
    "engine": "Microsoft XACT / DirectSound",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".xwb"
    ],
    "magic_hex": [
      "57 42 4E 44",
      "44 4E 42 57"
    ],
    "magic_ascii": "WBND (LE) / DNBW (BE)",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -S 0 -o \"?f_?s_?n.wav\" \"{file}\"",
    "notes": "Multi-track XACT Wave Bank (WBND on PC/Xbox, DNBW on Xbox 360) containing PCM, XMA, MS-ADPCM, or XWMA streams. Pair with a matching .xsb for track names."
  },
  {
    "id": "xact_xsb",
    "name": "Microsoft XACT Sound Bank (XSB)",
    "engine": "Microsoft XACT / DirectSound",
    "category": "game_audio",
    "is_audio": false,
    "extensions": [
      ".xsb"
    ],
    "magic_hex": [
      "53 44 42 4B",
      "4B 42 44 53"
    ],
    "magic_ascii": "SDBK (LE) / KBDS (BE)",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": false,
    "recommended_tool": "vgmstream-cli (with companion .xwb)",
    "cli_inspect_template": "vgmstream-cli -m \"{stem}.xwb\"",
    "cli_extract_template": "vgmstream-cli -S 0 -o \"?f_?s_?n.wav\" \"{stem}.xwb\"",
    "notes": "XACT cue/sound metadata bank (not raw audio data itself). Keep alongside its companion .xwb wave bank and pass the .xwb file to vgmstream-cli."
  },
  {
    "id": "valve_vpk",
    "name": "Valve Source VPK Archive (NOT Audio)",
    "engine": "Valve Source / Source 2 (Archive)",
    "category": "archive_not_audio",
    "is_audio": false,
    "extensions": [
      ".vpk"
    ],
    "magic_hex": [
      "34 12 AA 55"
    ],
    "magic_ascii": "0x55AA1234 (LE)",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": false,
    "recommended_tool": "VPKEdit / GCFScape",
    "cli_inspect_template": "vpkeditcli --list \"{file}\"",
    "cli_extract_template": "vpkeditcli --extract \"{file}\" -o extracted/",
    "notes": "NOT an audio container! This is a Valve Source/Source 2 filesystem package (Half-Life 2, Portal, CS:GO/CS2, TF2, Left 4 Dead, Titanfall). Unpack with VPKEdit or GCFScape first, then convert any extracted audio files inside."
  },
  {
    "id": "sony_ps2_vpk",
    "name": "Sony PS2 VPK Audio Stream",
    "engine": "Sony PlayStation 2 (SCEE VPK)",
    "category": "game_audio",
    "is_audio": true,
    "extensions": [
      ".vpk"
    ],
    "magic_hex": [
      "56 50 4B 20"
    ],
    "magic_ascii": "VPK ",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": true,
    "recommended_tool": "vgmstream-cli",
    "cli_inspect_template": "vgmstream-cli -m \"{file}\"",
    "cli_extract_template": "vgmstream-cli -o \"{stem}.wav\" \"{file}\"",
    "notes": "Sony PlayStation 2 interleaved PS-ADPCM (SPU2) audio stream - distinct from Valve Source .vpk archives (34 12 AA 55). Decodable directly with vgmstream-cli."
  },
  {
    "id": "standard_wav",
    "name": "Standard RIFF/WAVE Audio",
    "engine": "Standard Container",
    "category": "standard_audio",
    "is_audio": true,
    "extensions": [
      ".wav"
    ],
    "magic_hex": [
      "52 49 46 46"
    ],
    "magic_ascii": "RIFF....WAVE",
    "offset": 0,
    "detection_mode": "riff_wave_standard",
    "vgmstream_supported": true,
    "recommended_tool": "FFmpeg / standard audio players",
    "cli_inspect_template": "ffprobe -hide_banner \"{file}\"",
    "cli_extract_template": "ffmpeg -i \"{file}\" \"{stem}.flac\"",
    "notes": "Standard PCM, IEEE Float, or Microsoft WAVE_FORMAT_EXTENSIBLE WAV audio (not a proprietary Wwise .wem tag). Playable natively by OS players and FFmpeg."
  },
  {
    "id": "standard_ogg",
    "name": "Standard Ogg Container (OggS)",
    "engine": "Xiph.Org Standard Container",
    "category": "standard_audio",
    "is_audio": true,
    "extensions": [
      ".ogg",
      ".opus",
      ".oga"
    ],
    "magic_hex": [
      "4F 67 67 53"
    ],
    "magic_ascii": "OggS",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": true,
    "recommended_tool": "FFmpeg / standard audio players",
    "cli_inspect_template": "ffprobe -hide_banner \"{file}\"",
    "cli_extract_template": "ffmpeg -i \"{file}\" \"{stem}.wav\"",
    "notes": "Standard Xiph Ogg bitstream (Vorbis, Opus, or Ogg FLAC). Playable natively without game-audio decoders."
  },
  {
    "id": "standard_flac",
    "name": "Standard FLAC Audio (fLaC)",
    "engine": "Xiph.Org Standard Container",
    "category": "standard_audio",
    "is_audio": true,
    "extensions": [
      ".flac"
    ],
    "magic_hex": [
      "66 4C 61 43"
    ],
    "magic_ascii": "fLaC",
    "offset": 0,
    "detection_mode": "magic",
    "vgmstream_supported": true,
    "recommended_tool": "FFmpeg / standard audio players",
    "cli_inspect_template": "ffprobe -hide_banner \"{file}\"",
    "cli_extract_template": "ffmpeg -i \"{file}\" \"{stem}.wav\"",
    "notes": "Standard lossless FLAC audio stream."
  },
  {
    "id": "standard_mp3",
    "name": "Standard MPEG Audio / MP3 (ID3 or Frame Sync)",
    "engine": "ISO/IEC MPEG Standard",
    "category": "standard_audio",
    "is_audio": true,
    "extensions": [
      ".mp3"
    ],
    "magic_hex": [
      "49 44 33",
      "FF FB"
    ],
    "magic_ascii": "ID3 / MPEG sync",
    "offset": 0,
    "detection_mode": "mp3_id3_or_sync",
    "vgmstream_supported": true,
    "recommended_tool": "FFmpeg / standard audio players",
    "cli_inspect_template": "ffprobe -hide_banner \"{file}\"",
    "cli_extract_template": "ffmpeg -i \"{file}\" \"{stem}.wav\"",
    "notes": "Standard MP3 audio with an ID3v2 tag header (49 44 33) or valid raw MPEG audio frame sync."
  }
];

const SIGNATURES_BY_ID = new Map(SIGNATURES.map((entry) => [entry.id, entry]));

function toUint8Array(input) {
  if (input instanceof Uint8Array) return input;
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  throw new TypeError('Expected Uint8Array, ArrayBuffer, or TypedArray');
}

function hexPreview(bytes, length = 16) {
  const limit = Math.min(bytes.length, length);
  const parts = [];
  for (let i = 0; i < limit; i += 1) {
    parts.push(bytes[i].toString(16).toUpperCase().padStart(2, '0'));
  }
  return parts.join(' ');
}

function asciiAt(bytes, offset, length) {
  if (offset + length > bytes.length) return '';
  let out = '';
  for (let i = 0; i < length; i += 1) {
    out += String.fromCharCode(bytes[offset + i]);
  }
  return out;
}

function readU16(bytes, offset, bigEndian = false) {
  if (bigEndian) return ((bytes[offset] << 8) | bytes[offset + 1]) >>> 0;
  return (bytes[offset] | (bytes[offset + 1] << 8)) >>> 0;
}

function readU32(bytes, offset, bigEndian = false) {
  if (bigEndian) {
    return (
      ((bytes[offset] << 24) |
        (bytes[offset + 1] << 16) |
        (bytes[offset + 2] << 8) |
        bytes[offset + 3]) >>>
      0
    );
  }
  return (
    (bytes[offset] |
      (bytes[offset + 1] << 8) |
      (bytes[offset + 2] << 16) |
      (bytes[offset + 3] << 24)) >>>
    0
  );
}

function bytesEqual(bytes, offset, expected) {
  if (offset + expected.length > bytes.length) return false;
  for (let i = 0; i < expected.length; i += 1) {
    if (bytes[offset + i] !== expected[i]) return false;
  }
  return true;
}

function containsSequence(bytes, maxLen, seq) {
  const limit = Math.min(bytes.length, maxLen) - seq.length;
  for (let i = 0; i <= limit; i += 1) {
    let matched = true;
    for (let j = 0; j < seq.length; j += 1) {
      if (bytes[i + j] !== seq[j]) {
        matched = false;
        break;
      }
    }
    if (matched) return true;
  }
  return false;
}

function getFileStem(filename) {
  if (!filename) return 'output';
  const base = filename.split(/[/\\]/).pop() || 'output';
  const dot = base.lastIndexOf('.');
  return dot > 0 ? base.slice(0, dot) : base;
}

function getFileExt(filename) {
  if (!filename) return '';
  const base = filename.split(/[/\\]/).pop() || '';
  const dot = base.lastIndexOf('.');
  return dot > 0 ? base.slice(dot).toLowerCase() : '';
}

function formatCli(template, filename) {
  if (!template) return null;
  const target = filename || 'input.bin';
  const stem = getFileStem(target);
  return template.replaceAll('{file}', target).replaceAll('{stem}', stem);
}

function buildMatch(sigId, bytes, filename = '', options = {}) {
  const meta = SIGNATURES_BY_ID.get(sigId);
  return {
    file: filename || null,
    id: sigId,
    name: meta.name,
    engine: meta.engine,
    category: meta.category,
    is_audio: meta.is_audio,
    confidence: options.confidence || 'high',
    vgmstream_supported: meta.vgmstream_supported,
    recommended_tool: meta.recommended_tool,
    suggested_inspect_cmd: formatCli(meta.cli_inspect_template, filename),
    suggested_extract_cmd: formatCli(meta.cli_extract_template, filename),
    notes: options.noteOverride || meta.notes,
    details: options.details || {},
    first_bytes_hex: hexPreview(bytes),
  };
}

function nintendoBom(bytes) {
  if (bytes.length >= 6) {
    if (bytes[4] === 0xfe && bytes[5] === 0xff) return { endianness: 'big' };
    if (bytes[4] === 0xff && bytes[5] === 0xfe) return { endianness: 'little' };
  }
  return {};
}

function parseRiffWave(bytes, filename) {
  const isBigEndian = asciiAt(bytes, 0, 4) === 'RIFX';
  let offset = 12;
  let fmtData = null;
  let hasAkd = false;

  while (offset + 8 <= bytes.length) {
    const chunkId = asciiAt(bytes, offset, 4);
    const chunkSize = readU32(bytes, offset + 4, isBigEndian);
    const payloadStart = offset + 8;
    const payloadEnd = Math.min(bytes.length, payloadStart + chunkSize);

    if (chunkId === 'fmt ' && fmtData === null) {
      fmtData = bytes.subarray(payloadStart, payloadEnd);
    } else if (chunkId === 'akd ') {
      hasAkd = true;
    }

    const nextOffset = payloadStart + chunkSize + (chunkSize & 1);
    if (nextOffset <= offset || nextOffset > bytes.length) break;
    offset = nextOffset;
  }

  const details = {
    container: isBigEndian ? 'RIFX/WAVE' : 'RIFF/WAVE',
    endianness: isBigEndian ? 'big' : 'little',
  };

  if (!fmtData || fmtData.length < 2) {
    if (isBigEndian || filename.toLowerCase().endsWith('.wem') || hasAkd) {
      return buildMatch('wwise_wem', bytes, filename, { details, confidence: 'medium' });
    }
    return buildMatch('standard_wav', bytes, filename, { details, confidence: 'medium' });
  }

  const fmtTag = readU16(fmtData, 0, isBigEndian);
  details.format_tag = `0x${fmtTag.toString(16).toUpperCase().padStart(4, '0')}`;
  details.fmt_chunk_bytes = fmtData.length;

  if (fmtData.length >= 16) {
    details.channels = readU16(fmtData, 2, isBigEndian);
    details.sample_rate = readU32(fmtData, 4, isBigEndian);
    const bps = readU16(fmtData, 14, isBigEndian);
    if (bps) details.bits_per_sample = bps;
  }

  if (hasAkd) details.wwise_akd_chunk = true;

  if (WWISE_STRICT_TAGS[fmtTag]) {
    details.codec = WWISE_STRICT_TAGS[fmtTag];
    return buildMatch('wwise_wem', bytes, filename, { details });
  }

  if (fmtTag === 0xfffe) {
    const isMsExtensible =
      !isBigEndian && fmtData.length >= 40 && bytesEqual(fmtData, 28, MS_EXTENSIBLE_GUID_TAIL);
    if (!isMsExtensible || hasAkd || filename.toLowerCase().endsWith('.wem')) {
      details.codec = 'Wwise PCM / ADPCM (0xFFFE)';
      return buildMatch('wwise_wem', bytes, filename, { details });
    }
    const subformatId = readU32(fmtData, 24, false);
    const subLabel =
      STANDARD_WAV_TAGS[subformatId] ||
      `0x${subformatId.toString(16).toUpperCase().padStart(4, '0')}`;
    details.codec = `WAVE_FORMAT_EXTENSIBLE (${subLabel})`;
    return buildMatch('standard_wav', bytes, filename, { details });
  }

  if ((isBigEndian || hasAkd) && filename.toLowerCase().endsWith('.wem')) {
    const label =
      STANDARD_WAV_TAGS[fmtTag] || `0x${fmtTag.toString(16).toUpperCase().padStart(4, '0')}`;
    details.codec = `Wwise ${label}`;
    return buildMatch('wwise_wem', bytes, filename, { details });
  }

  if (fmtTag === 0x0002 && (hasAkd || filename.toLowerCase().endsWith('.wem'))) {
    details.codec = 'Wwise ADPCM (0x0002)';
    return buildMatch('wwise_wem', bytes, filename, { details });
  }

  details.codec =
    STANDARD_WAV_TAGS[fmtTag] ||
    `Format 0x${fmtTag.toString(16).toUpperCase().padStart(4, '0')}`;
  return buildMatch('standard_wav', bytes, filename, { details });
}

function checkCriAdx(bytes, filename) {
  if (bytes.length < 24 || bytes[0] !== 0x80 || bytes[1] !== 0x00) return null;
  const headerOffset = readU16(bytes, 2, true);
  const copyrightPos = headerOffset - 2;
  if (copyrightPos < 18 || copyrightPos + 6 > bytes.length) return null;
  if (asciiAt(bytes, copyrightPos, 6) !== '(c)CRI') return null;

  return buildMatch('criware_adx', bytes, filename, {
    details: {
      encoding_type: bytes[4],
      channels: bytes[7],
      sample_rate: readU32(bytes, 8, true),
      total_samples: readU32(bytes, 12, true),
      version: bytes[18],
      copyright_offset: copyrightPos,
    },
  });
}

function checkMp3Sync(bytes) {
  if (bytes.length < 4) return null;
  const b0 = bytes[0];
  const b1 = bytes[1];
  const b2 = bytes[2];
  if (b0 !== 0xff || (b1 & 0xe0) !== 0xe0) return null;
  const versionBits = (b1 >> 3) & 0x03;
  const layerBits = (b1 >> 1) & 0x03;
  const bitrateIdx = (b2 >> 4) & 0x0f;
  const samplerateIdx = (b2 >> 2) & 0x03;
  if (versionBits === 0x01 || layerBits === 0x00 || bitrateIdx === 0x0f || samplerateIdx === 0x03) {
    return null;
  }
  const versionMap = { 0: 'MPEG 2.5', 2: 'MPEG 2', 3: 'MPEG 1' };
  const layerMap = { 1: 'Layer III (MP3)', 2: 'Layer II', 3: 'Layer I' };
  return {
    framing: 'raw_mpeg_sync',
    mpeg_version: versionMap[versionBits] || 'MPEG',
    mpeg_layer: layerMap[layerBits] || 'Unknown',
  };
}

/**
 * Detect a game-audio (or standard-audio) container from a Uint8Array or ArrayBuffer.
 * Safe in both browsers and Node.js.
 */
export function detectBuffer(input, filename = '') {
  const bytes = toUint8Array(input);
  if (bytes.length < 2) {
    return {
      file: filename || null,
      id: 'unknown',
      name: 'Unknown / Empty File',
      engine: 'Unknown',
      category: 'unknown',
      is_audio: null,
      confidence: 'none',
      vgmstream_supported: false,
      recommended_tool: null,
      suggested_inspect_cmd: null,
      suggested_extract_cmd: null,
      notes: 'Buffer is too short (<2 bytes) to identify a magic-byte signature.',
      details: {},
      first_bytes_hex: hexPreview(bytes),
    };
  }

  const head4 = asciiAt(bytes, 0, 4);

  // 1. FMOD Sound Banks
  if (head4 === 'FSB5') {
    const details = {};
    if (bytes.length >= 28) {
      details.fsb_version = readU32(bytes, 4, false);
      details.subsongs = readU32(bytes, 8, false);
      const mode = readU32(bytes, 24, false);
      details.codec = FSB5_CODECS[mode] || `Unknown (${mode})`;
    }
    const sniffed = sniffBuffer(bytes, filename);
    if (sniffed.recognized) {
      if (sniffed.sampleRate) details.sample_rate = sniffed.sampleRate;
      if (sniffed.channels) details.channels = sniffed.channels;
      if (sniffed.sampleNames.length > 0) details.sample_names = sniffed.sampleNames;
    }
    return buildMatch('fmod_fsb5', bytes, filename, { details });
  }
  if (head4 === 'FSB4') {
    const details = bytes.length >= 8 ? { subsongs: readU32(bytes, 4, false) } : {};
    return buildMatch('fmod_fsb4', bytes, filename, { details });
  }
  if (head4 === 'FSB3') {
    const details = bytes.length >= 8 ? { subsongs: readU32(bytes, 4, false) } : {};
    return buildMatch('fmod_fsb3', bytes, filename, { details });
  }

  // 1b. FMOD Studio .bank (RIFF FEV container)
  if (head4 === 'RIFF' && bytes.length >= 12 && asciiAt(bytes, 8, 4) === 'FEV ') {
    const details = { container: 'RIFF/FEV', endianness: 'little' };
    const sniffed = sniffBuffer(bytes, filename);
    if (sniffed.recognized && sniffed.streamCount !== null) {
      details.embedded_fsb5 = true;
      details.subsongs = sniffed.streamCount;
      if (sniffed.codec) details.codec = sniffed.codec;
      if (sniffed.sampleRate) details.sample_rate = sniffed.sampleRate;
      if (sniffed.channels) details.channels = sniffed.channels;
      if (sniffed.sampleNames.length > 0) details.sample_names = sniffed.sampleNames;
    }
    return buildMatch('fmod_bank', bytes, filename, { details });
  }

  // 2. Audiokinetic Wwise
  if (head4 === 'BKHD') {
    const details = {};
    if (bytes.length >= 12) {
      const sizeLe = readU32(bytes, 4, false);
      const sizeBe = readU32(bytes, 4, true);
      if (sizeLe > 0xffff && sizeBe <= 0xffff) {
        details.endianness = 'big';
        details.bank_version = readU32(bytes, 8, true);
      } else {
        details.endianness = 'little';
        details.bank_version = readU32(bytes, 8, false);
      }
    }
    const sniffed = sniffBuffer(bytes, filename);
    if (sniffed.recognized) {
      if (sniffed.streamCount !== null) details.subsongs = sniffed.streamCount;
      if (sniffed.meta.hasDidx) details.has_didx = true;
      if (sniffed.meta.hasHirc) details.has_hirc = true;
      if (sniffed.meta.hircObjectCount !== undefined) {
        details.hirc_objects = sniffed.meta.hircObjectCount;
      }
      if (sniffed.meta.chunks && sniffed.meta.chunks.length > 0) {
        details.chunks = sniffed.meta.chunks;
      }
    }
    return buildMatch('wwise_bnk', bytes, filename, { details });
  }
  if (head4 === 'AKPK') {
    const details = {};
    if (bytes.length >= 12) {
      details.endianness = readU32(bytes, 8, false) === 1 ? 'big' : 'little';
    }
    return buildMatch('wwise_pck', bytes, filename, { details });
  }

  // 3. RIFF / RIFX WAVE -> Wwise WEM vs Standard WAV
  if ((head4 === 'RIFF' || head4 === 'RIFX') && bytes.length >= 12 && asciiAt(bytes, 8, 4) === 'WAVE') {
    return parseRiffWave(bytes, filename);
  }

  // 4. Nintendo
  if (head4 === 'FSTM' || head4 === 'CSTM' || head4 === 'RSTM' || head4 === 'FWAV' || head4 === 'BWAV') {
    const idMap = {
      FSTM: 'nintendo_bfstm',
      CSTM: 'nintendo_bcstm',
      RSTM: 'nintendo_brstm',
      FWAV: 'nintendo_bfwav',
      BWAV: 'nintendo_bwav',
    };
    const details = nintendoBom(bytes);
    const sniffed = sniffBuffer(bytes, filename);
    if (sniffed.recognized) {
      if (sniffed.codec) details.codec = sniffed.codec;
      if (sniffed.sampleRate) details.sample_rate = sniffed.sampleRate;
      if (sniffed.channels) details.channels = sniffed.channels;
      if (sniffed.hasLoop) details.has_loop = true;
    }
    return buildMatch(idMap[head4], bytes, filename, { details });
  }
  if (head4 === 'NUS3' && bytes.length >= 12) {
    const sub = asciiAt(bytes, 8, 4);
    if (sub === 'AUDI' || sub === 'BANK') {
      const details = { endianness: 'little' };
      const sniffed = sniffBuffer(bytes, filename);
      if (sniffed.recognized && sniffed.streamCount !== null) {
        details.subsongs = sniffed.streamCount;
      }
      return buildMatch(sub === 'AUDI' ? 'nintendo_nus3audio' : 'nintendo_nus3bank', bytes, filename, {
        details,
      });
    }
  }

  // 5. CRIWARE
  if (bytes.length >= 4 && bytes[0] === 0x48 && bytes[1] === 0x43 && bytes[2] === 0x41 && bytes[3] === 0x00) {
    const details = { masked_header: false };
    if (bytes.length >= 6) details.version = `${bytes[4]}.${bytes[5]}`;
    const sniffed = sniffBuffer(bytes, filename);
    if (sniffed.recognized) {
      if (sniffed.channels) details.channels = sniffed.channels;
      if (sniffed.sampleRate) details.sample_rate = sniffed.sampleRate;
      if (sniffed.hasLoop) details.has_loop = true;
      if (sniffed.encrypted) details.encrypted = true;
    }
    return buildMatch('criware_hca', bytes, filename, { details });
  }
  if (bytes.length >= 4 && bytes[0] === 0xc8 && bytes[1] === 0xc3 && bytes[2] === 0xc1 && bytes[3] === 0x00) {
    const details = { masked_header: true };
    if (bytes.length >= 6) details.version = `${bytes[4]}.${bytes[5]}`;
    const sniffed = sniffBuffer(bytes, filename);
    if (sniffed.recognized) {
      if (sniffed.channels) details.channels = sniffed.channels;
      if (sniffed.sampleRate) details.sample_rate = sniffed.sampleRate;
      if (sniffed.hasLoop) details.has_loop = true;
      if (sniffed.encrypted) details.encrypted = true;
    }
    return buildMatch('criware_hca', bytes, filename, {
      details,
      noteOverride:
        'Masked/encrypted CRIWARE HCA header (C8 C3 C1 00). Decoding requires a matching CRI key (vgmstream-cli auto-detects many titles or reads a .hcakey sidecar).',
    });
  }
  if (head4 === 'AFS2') {
    const details = bytes.length >= 12 ? { subsongs: readU32(bytes, 8, false) } : {};
    return buildMatch('criware_awb', bytes, filename, { details });
  }
  if (head4 === '@UTF') {
    const details = bytes.length >= 8 ? { table_size: readU32(bytes, 4, true) } : {};
    return buildMatch('criware_acb', bytes, filename, { details });
  }
  const adxMatch = checkCriAdx(bytes, filename);
  if (adxMatch) return adxMatch;

  // 6. Microsoft XACT
  if (head4 === 'WBND' || head4 === 'DNBW') {
    const isBe = head4 === 'DNBW';
    const details = { endianness: isBe ? 'big' : 'little' };
    if (bytes.length >= 8) details.xwb_version = readU32(bytes, 4, isBe);
    const sniffed = sniffBuffer(bytes, filename);
    if (sniffed.recognized && sniffed.streamCount !== null) {
      details.subsongs = sniffed.streamCount;
    }
    return buildMatch('xact_xwb', bytes, filename, { details });
  }
  if (head4 === 'SDBK' || head4 === 'KBDS') {
    return buildMatch('xact_xsb', bytes, filename, {
      details: { endianness: head4 === 'KBDS' ? 'big' : 'little' },
    });
  }

  // 7. Valve Source VPK vs Sony PS2 VPK Disambiguation
  if (bytes.length >= 4 && bytes[0] === 0x34 && bytes[1] === 0x12 && bytes[2] === 0xaa && bytes[3] === 0x55) {
    const details = {};
    if (bytes.length >= 12) {
      details.vpk_version = readU32(bytes, 4, false);
      details.tree_size_bytes = readU32(bytes, 8, false);
    }
    return buildMatch('valve_vpk', bytes, filename, { details });
  }
  if (head4 === 'VPK ') {
    return buildMatch('sony_ps2_vpk', bytes, filename, { details: { container: 'Sony PS2 VPK' } });
  }

  // 8. Standard Containers
  if (head4 === 'OggS') {
    const details = {};
    if (containsSequence(bytes, 128, [0x4f, 0x70, 0x75, 0x73, 0x48, 0x65, 0x61, 0x64])) {
      details.codec = 'Opus';
    } else if (containsSequence(bytes, 128, [0x01, 0x76, 0x6f, 0x72, 0x62, 0x69, 0x73])) {
      details.codec = 'Vorbis';
    } else if (containsSequence(bytes, 128, [0x7f, 0x46, 0x4c, 0x41, 0x43])) {
      details.codec = 'FLAC';
    }
    return buildMatch('standard_ogg', bytes, filename, { details });
  }
  if (head4 === 'fLaC') {
    return buildMatch('standard_flac', bytes, filename);
  }
  if (bytes.length >= 3 && bytes[0] === 0x49 && bytes[1] === 0x44 && bytes[2] === 0x33) {
    const details = { framing: 'id3v2' };
    if (bytes.length >= 5) details.id3_version = `2.${bytes[3]}.${bytes[4]}`;
    return buildMatch('standard_mp3', bytes, filename, { details });
  }
  const mp3Sync = checkMp3Sync(bytes);
  if (mp3Sync) {
    return buildMatch('standard_mp3', bytes, filename, { details: mp3Sync, confidence: 'medium' });
  }

  const ext = getFileExt(filename);
  const extHint = ['.wem', '.fsb', '.bank', '.bnk', '.hca', '.awb', '.adx', '.vpk', '.xwb', '.nus3audio', '.nus3bank'].includes(ext)
    ? ` Extension '${ext}' did not match its expected header - the file may be encrypted, compressed, headerless raw audio (requires a .txth sidecar), or a non-audio archive.`
    : '';

  return {
    file: filename || null,
    id: 'unknown',
    name: 'Unknown / Unrecognized Format',
    engine: 'Unknown',
    category: 'unknown',
    is_audio: null,
    confidence: 'none',
    vgmstream_supported: false,
    recommended_tool: 'vgmstream-cli -m (probe)',
    suggested_inspect_cmd: formatCli('vgmstream-cli -m "{file}"', filename),
    suggested_extract_cmd: null,
    notes: `No known game-audio or standard-audio magic bytes matched.${extHint}`,
    details: {},
    first_bytes_hex: hexPreview(bytes),
  };
}

/**
 * Convenience helper to inspect a hex string such as "46 53 42 35".
 */
export function detectHex(hexString, filename = '') {
  const clean = hexString.replace(/[^0-9a-fA-F]/g, '');
  if (clean.length % 2 !== 0) {
    throw new RangeError('Hex string must contain an even number of hex characters');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return detectBuffer(out, filename);
}

/**
 * Node.js helper: read ONLY the first `readLimit` bytes (default 64 KB) of a file.
 */
export async function detectFile(filePath, readLimit = READ_LIMIT) {
  const fs = await import('node:fs/promises');
  const stat = await fs.stat(filePath);
  const toRead = Math.min(stat.size, readLimit);
  const buf = new Uint8Array(toRead);
  const fh = await fs.open(filePath, 'r');
  try {
    const { bytesRead } = await fh.read(buf, 0, toRead, 0);
    const result = detectBuffer(buf.subarray(0, bytesRead), String(filePath));
    result.file_size = stat.size;
    result.bytes_inspected = bytesRead;
    return result;
  } finally {
    await fh.close();
  }
}

/**
 * Node.js helper: inspect a single file or recursively scan a directory.
 */
export async function scanPath(targetPath, options = {}) {
  const { recursive = true, readLimit = READ_LIMIT } = options;
  const fs = await import('node:fs/promises');
  const path = await import('node:path');
  const stat = await fs.stat(targetPath);

  if (stat.isFile()) {
    return [await detectFile(targetPath, readLimit)];
  }
  if (!stat.isDirectory()) {
    throw new Error(`Unsupported path type: ${targetPath}`);
  }

  const collected = [];
  async function walk(dir) {
    const entries = await fs.readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isFile()) {
        collected.push(await detectFile(full, readLimit));
      } else if (entry.isDirectory() && recursive) {
        await walk(full);
      }
    }
  }
  await walk(targetPath);
  return collected;
}

function detailsSummary(details) {
  const entries = Object.entries(details || {});
  if (entries.length === 0) return '-';
  return entries
    .map(([k, v]) => `${k}=${Array.isArray(v) ? v.join('|') : v}`)
    .join(', ');
}

export function formatMarkdown(results) {
  const lines = [
    '| File | Container | Engine | Audio? | Details | Suggested Command |',
    '| :--- | :--- | :--- | :---: | :--- | :--- |',
  ];
  for (const res of results) {
    const fileLabel = res.file || '<buffer>';
    const audioCol = res.is_audio === true ? 'Yes' : res.is_audio === false ? 'No' : '?';
    const cmd = res.suggested_inspect_cmd || '-';
    lines.push(
      `| \`${fileLabel}\` | ${res.name} | ${res.engine} | ${audioCol} | ${detailsSummary(res.details)} | \`${cmd}\` |`,
    );
  }
  return lines.join('\n');
}

export function formatText(results) {
  return results
    .map((res) => {
      const audioLabel =
        res.is_audio === true ? 'yes' : res.is_audio === false ? 'NO (not audio)' : 'unknown';
      const lines = [
        `File:       ${res.file || '<buffer>'}`,
        `Container:  ${res.name} [${res.id}]`,
        `Engine:     ${res.engine}`,
        `Audio:      ${audioLabel}`,
        `Magic Hex:  ${res.first_bytes_hex}`,
      ];
      if (res.details && Object.keys(res.details).length > 0) {
        lines.push(`Details:    ${detailsSummary(res.details)}`);
      }
      if (res.recommended_tool) lines.push(`Tool:       ${res.recommended_tool}`);
      if (res.suggested_inspect_cmd) lines.push(`Inspect:    ${res.suggested_inspect_cmd}`);
      if (res.suggested_extract_cmd) lines.push(`Extract:    ${res.suggested_extract_cmd}`);
      lines.push(`Notes:      ${res.notes}`);
      return lines.join('\n');
    })
    .join('\n\n');
}

async function runCli(argv) {
  const flags = { json: false, markdown: false, recursive: true, help: false };
  const targets = [];

  for (const arg of argv) {
    if (arg === '--json') flags.json = true;
    else if (arg === '--markdown') flags.markdown = true;
    else if (arg === '--no-recursive') flags.recursive = false;
    else if (arg === '-h' || arg === '--help') flags.help = true;
    else targets.push(arg);
  }

  if (flags.help || targets.length === 0) {
    console.log(
      'Usage: node js/index.mjs <file_or_dir> [...] [--json] [--markdown] [--no-recursive]',
    );
    process.exit(flags.help ? 0 : 1);
  }

  const results = [];
  for (const target of targets) {
    try {
      const scanned = await scanPath(target, { recursive: flags.recursive });
      results.push(...scanned);
    } catch (err) {
      console.error(`Error: ${err.message}`);
      process.exit(2);
    }
  }

  if (flags.json) console.log(JSON.stringify(results, null, 2));
  else if (flags.markdown) console.log(formatMarkdown(results));
  else console.log(formatText(results));
}

const isNode =
  typeof process !== 'undefined' &&
  Boolean(process.versions?.node) &&
  Array.isArray(process.argv) &&
  Boolean(process.argv[1]);

if (isNode) {
  const { pathToFileURL } = await import('node:url');
  const { resolve } = await import('node:path');
  if (import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
    await runCli(process.argv.slice(2));
  }
}
