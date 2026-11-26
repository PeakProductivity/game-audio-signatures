# game-audio-signatures

Zero-dependency magic-byte signature database and CLI/library (Python 3 stdlib + browser/Node ESM) for identifying proprietary game audio containers — reading **only the first 64 KB** of each file so 2 GB soundbanks inspect in milliseconds.

- **Zero dependencies** (Python 3.8+ standard library; pure ESM JavaScript usable in Node.js 18+ and browsers)
- **Disambiguates tricky look-alikes**:
  - **Wwise `.wem`** (`RIFF`/`RIFX` WAVE with Wwise format tags `0xFFFF`, `0xAAC0`, `0x3039`/`0x3040`/`0x3041`, shortened `0xFFFE`) vs. **standard `.wav`**
  - **Valve Source `.vpk`** archive (`34 12 AA 55` — **NOT audio**, needs `VPKEdit`/`GCFScape`) vs. **Sony PS2 `.vpk`** audio stream (`56 50 4B 20`)
  - **CRIWARE `.adx`** (`80 00` validated against the `(c)CRI` copyright offset to avoid false positives)
  - **CRIWARE `.hca`** plain (`48 43 41 00`) vs. masked/encrypted (`C8 C3 C1 00`)
- **Actionable output**: prints container, engine, parsed header details (subsong count, FSB5 codec, Wwise fmt tag, endianness), notes, and exact `vgmstream-cli` (or `VPKEdit`) commands.

---

## Quick CLI Usage

### Python (Zero Dependencies, Python 3.8+)

```bash
# Inspect a single file or recursively scan a game audio directory
python python/game_audio_signatures.py ./soundbanks/

# Machine-readable JSON (pipe to jq)
python python/game_audio_signatures.py ./music.fsb ./pak01_dir.vpk --json

# GitHub-flavored Markdown table (for modding issues / Discord / wikis)
python python/game_audio_signatures.py ./soundbanks/ --markdown
```

### Node.js (Zero Dependencies, Node 18+ ESM)

```bash
# Inspect a file or directory
node js/index.mjs ./soundbanks/

# JSON or Markdown output
node js/index.mjs ./music.fsb --json
node js/index.mjs ./soundbanks/ --markdown
```

### Programmatic API (Python & Browser/Node ESM)

```python
from python.game_audio_signatures import detect_file, detect_bytes

info = detect_file("bgm_bank.fsb")
print(info["name"], info["details"], info["suggested_extract_cmd"])
```

```js
import { detectBuffer } from './js/index.mjs';

// Works directly in browsers on File.slice(0, 65536).arrayBuffer()
const head = new Uint8Array(await file.slice(0, 65536).arrayBuffer());
const info = detectBuffer(head, file.name);
console.log(info.id, info.is_audio, info.suggested_inspect_cmd);
```

---

## Game Audio Magic-Byte Reference Table

Authoritative machine-readable definitions live in [`signatures.json`](./signatures.json).

| Container | Engine / Ecosystem | Typical Ext | Magic Bytes (Hex) | ASCII / Structure | Audio? | Recommended Local Tool |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| **FMOD Sound Bank v5** | FMOD Studio / Ex | `.fsb`, `.bank` | `46 53 42 35` | `FSB5` | Yes | `vgmstream-cli -S 0` |
| **FMOD Sound Bank v4** | FMOD Ex | `.fsb` | `46 53 42 34` | `FSB4` | Yes | `vgmstream-cli -S 0` |
| **FMOD Sound Bank v3** | FMOD 3 / Ex | `.fsb` | `46 53 42 33` | `FSB3` | Yes | `vgmstream-cli -S 0` |
| **Wwise SoundBank** | Audiokinetic Wwise | `.bnk` | `42 4B 48 44` | `BKHD` | Yes* | `vgmstream-cli -S 0` |
| **Wwise File Package** | Audiokinetic Wwise | `.pck` | `41 4B 50 4B` | `AKPK` | Yes | `vgmstream-cli -S 0` |
| **Wwise Encoded Media** | Audiokinetic Wwise | `.wem` | `52 49 46 46` / `52 49 46 58` | `RIFF`/`RIFX` `WAVE` + `fmt ` tag `0xFFFF` (Vorbis), `0xAAC0` (AAC), `0x3039`/`0x3040`/`0x3041` (Opus), or Wwise `0xFFFE` | Yes | `vgmstream-cli` |
| **Nintendo Cafe Stream** | Nintendo (Wii U / Switch) | `.bfstm` | `46 53 54 4D` | `FSTM` (`FE FF` BE / `FF FE` LE) | Yes | `vgmstream-cli` |
| **Nintendo CTR Stream** | Nintendo (3DS) | `.bcstm` | `43 53 54 4D` | `CSTM` | Yes | `vgmstream-cli` |
| **Nintendo Revolution Stream** | Nintendo (Wii) | `.brstm` | `52 53 54 4D` | `RSTM` | Yes | `vgmstream-cli` |
| **Nintendo Cafe Wave** | Nintendo (Wii U / Switch) | `.bfwav` | `46 57 41 56` | `FWAV` | Yes | `vgmstream-cli` |
| **Nintendo Binary Wave** | Nintendo EPD (Switch) | `.bwav` | `42 57 41 56` | `BWAV` | Yes | `vgmstream-cli` |
| **CRIWARE HCA** | CRIWARE ADX2 | `.hca` | `48 43 41 00` or `C8 C3 C1 00` | `HCA\0` (plain) or masked (`0x80` XOR) | Yes | `vgmstream-cli` |
| **CRIWARE Wave Bank** | CRIWARE ADX2 | `.awb` | `41 46 53 32` | `AFS2` | Yes | `vgmstream-cli -S 0` |
| **CRIWARE Cue Sheet** | CRIWARE ADX2 | `.acb` | `40 55 54 46` | `@UTF` | Yes* | `vgmstream-cli -S 0` |
| **CRIWARE ADX** | CRIWARE ADX | `.adx` | `80 00` (+ `(c)CRI`) | `80 00` + `(c)CRI` at `u16be(0x02) - 2` | Yes | `vgmstream-cli` |
| **XACT Wave Bank** | Microsoft XACT | `.xwb` | `57 42 4E 44` / `44 4E 42 57` | `WBND` (LE) / `DNBW` (BE) | Yes | `vgmstream-cli -S 0` |
| **XACT Sound Bank** | Microsoft XACT | `.xsb` | `53 44 42 4B` | `SDBK` (metadata; pair with `.xwb`) | No | Pair with `.xwb` |
| **Valve Source VPK** | Valve Source / Source 2 | `.vpk` | `34 12 AA 55` | `0x55AA1234` LE (**Archive, NOT audio!**) | **No** | **`VPKEdit`** / **`GCFScape`** |
| **Sony PS2 VPK** | PlayStation 2 (SCEE) | `.vpk` | `56 50 4B 20` | `VPK ` (interleaved PS-ADPCM) | Yes | `vgmstream-cli` |
| **Standard WAV** | Standard RIFF | `.wav` | `52 49 46 46` | `RIFF....WAVE` (PCM `0x0001`, Float `0x0003`, MS `0xFFFE`) | Yes | FFmpeg / OS player |
| **Standard Ogg** | Xiph.Org | `.ogg`, `.opus` | `4F 67 67 53` | `OggS` (Vorbis / Opus / FLAC) | Yes | FFmpeg / OS player |
| **Standard FLAC** | Xiph.Org | `.flac` | `66 4C 61 43` | `fLaC` | Yes | FFmpeg / OS player |
| **Standard MP3** | ISO/IEC MPEG | `.mp3` | `49 44 33` / `FF FB` | `ID3` or valid raw MPEG sync | Yes | FFmpeg / OS player |

*\*Some `.bnk` and `.acb` files store only event/cue metadata and reference companion `.wem` or `.awb` files.*

---

## Local Decoding Recipes

Once you know the container magic bytes, decode locally with open-source tooling:

### 1. Inspect metadata, codec, subsongs, and loop points (`vgmstream-cli -m`)

```bash
vgmstream-cli -m path/to/soundbank.fsb
```

### 2. Decode a single stream (`.wem`, `.bfstm`, `.bcstm`, `.brstm`, `.hca`, `.adx`, Sony `.vpk`)

```bash
vgmstream-cli -o decoded.wav path/to/track.wem
```

### 3. Extract every subsong from a multi-track bank (`.fsb`, `.bnk`, `.pck`, `.awb`, `.xwb`)

```bash
# -S 0 extracts all subsongs; ?f=filename, ?s=subsong index, ?n=internal stream name
vgmstream-cli -S 0 -o "?f_?s_?n.wav" path/to/music_bank.fsb
```

### 4. Interactive auditioning & playlists (`foobar2000 + foo_input_vgmstream`)

For browsing hundreds of game files with loop playback and subsong titles intact, install **foobar2000** with the official **`foo_input_vgmstream`** component (available via the vgmstream releases page).

### 5. Unpacking Valve Source `.vpk` archives (`34 12 AA 55`)

If `game-audio-signatures` flags your `.vpk` as **`valve_vpk` (`34 12 AA 55`)**, do not pass it to `vgmstream-cli` — it is a Source Engine filesystem package, not a Sony PS2 audio stream. Extract its contents first with **[VPKEdit](https://github.com/craftablescience/VPKEdit)** (cross-platform CLI & GUI) or **GCFScape**, then inspect the extracted files under `sound/`.

---

## Quick Browser Inspection & Decoding

*Maintained by the team behind [Apps66](https://apps66.com).*

If you want to inspect headers, subsong counts, and loop points without installing `vgmstream-cli` locally, we host a web interface at **[apps66.com/game-audio-converter#inspect](https://apps66.com/game-audio-converter#inspect)**:

- **Header & Loop-Point Inspector:** Runs **server-side** `vgmstream-cli -m` with **no signup, zero quota deduction, and immediate temporary file cleanup** (returns copyable Markdown/JSON metadata).
- **Audio Conversion:** **Server-side** decoding to WAV/MP3/OGG/FLAC (with automatic multi-track ZIP extraction) is **free up to 50 MB per file and 3 jobs per 24 hours**. Larger soundbanks (up to 500 MB chunked uploads) and unlimited jobs are available via Apps66 Pro (**$4.99 one-time 7-day pass** or **$9/mo**).

---

## Running the Unit Tests

Both test suites generate synthetic binary headers in memory and temp files, covering every format in `signatures.json` plus `WEM` vs. `WAV`, Valve vs. Sony `VPK`, CRI `ADX` false-positive guards, and the 64 KB read cap:

```bash
python tests/test_signatures.py
node tests/test_signatures.mjs
```

## License

[MIT](./LICENSE) © 2026 PeakProductivity
