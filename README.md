# game-audio-signatures

Zero-dependency 64 KB binary header parser, magic-byte signature database, and CLI/library (universal Browser/Node ESM + Python 3 stdlib) for identifying and inspecting proprietary game audio containers. Reads **only the first 64 KB** of each file so 2 GB soundbanks inspect in milliseconds.

- **Zero runtime dependencies**: Pure ESM JavaScript (`src/sniffer.js`, `js/index.mjs`, `bin/game-audio-inspect.mjs`) for browsers and Node.js 18+, plus Python 3.8+ standard library (`python/game_audio_signatures.py`).
- **Deep 64 KB header parsing (`src/sniffer.js`)**:
  - **FMOD `FSB5` & `.bank` (`RIFF`/`FEV `)**: v0 (64-byte) and v1 (60-byte) headers, sample count, full codec table (Vorbis, FADPCM, Opus, IMA/GC ADPCM, AT9, XMA, PCM), sample rate, 1/2/6/8-channel bitfield decoding, embedded sample names, and embedded `FSB5` scanning inside FMOD Studio `.bank` files.
  - **Audiokinetic Wwise `.bnk` & `.wem`**: `BKHD` (LE/BE) bank version, `DIDX` embedded WEM count, `HIRC` object count, and `RIFF`/`RIFX` WAVE disambiguation (`0xFFFF` Vorbis, `0x3039`/`0x3040`/`0x3041` Opus, `0xAAC0` AAC, `0x8311` PTADPCM, shortened `0xFFFE`) vs standard `.wav`.
  - **CRIWARE `AFS2`/`.awb`, `HCA`, `ADX`**: AFS2 structural validation and subsong counts; plain (`48 43 41 00`) and masked (`C8 C3 C1 00`) HCA `fmt`/`loop`/`ciph` encryption detection; ADX `(c)CRI` copyright offset guard.
  - **Nintendo**: `BFSTM` (`FSTM`), `BCSTM` (`CSTM`), `BRSTM` (`RSTM`), `BWAV` (codec, sample rate, channels, loop flag, BOM endianness), `BFWAV`, plus `NUS3AUDIO` (with `INDX` track count) and `NUS3BANK`.
  - **Microsoft XACT & VPK disambiguation**: `XWB` (`WBND` LE / `DNBW` BE) entry counts, and **Valve Source `.vpk`** (`34 12 AA 55`, archive - NOT audio) vs **Sony PS2 `.vpk`** (`56 50 4B 20`, PS-ADPCM audio).

---

## Magic-Byte & Header Layout Reference

Machine-readable definitions live in [`signatures.json`](./signatures.json) (25 container signatures).

| Magic / ASCII | Hex Bytes | Container & Engine | Header Layout / Parsed Fields (First 64 KB) | Audio? | Local Tool |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `FSB5` | `46 53 42 35` | **FMOD Sound Bank v5** (`.fsb`, `.bank`) | `u32le` version (v0=64B, v1=60B), sample count, codec mode (`+0x18`), 64-bit sample bitfield (freq/channels), name table | Yes | `vgmstream-cli -S 0` |
| `RIFF....FEV ` | `52 49 46 46` | **FMOD Studio Bank** (`.bank`) | RIFF/FEV container; audio banks embed an `FSB5` chunk inside RIFF payloads (strings/master banks may hold metadata only) | Yes* | `vgmstream-cli -S 0` |
| `FSB4` / `FSB3` | `46 53 42 34` / `33` | **FMOD Sound Bank v4/v3** (`.fsb`) | `u32le` sample count at `+0x04` | Yes | `vgmstream-cli -S 0` |
| `BKHD` | `42 4B 48 44` | **Wwise SoundBank** (`.bnk`) | `BKHD` bank version + chunk walker for `DIDX` (embedded WEM count = `size / 12`) and `HIRC` (event object count) | Yes* | `vgmstream-cli -S 0` |
| `AKPK` | `41 4B 50 4B` | **Wwise File Package** (`.pck`) | Endianness flag at `+0x08`; bundles multiple `.bnk`/`.wem` assets | Yes | `vgmstream-cli -S 0` |
| `RIFF`/`RIFX` `WAVE` | `52 49 46 46` / `58` | **Wwise Encoded Media** (`.wem`) | `fmt ` tag `0xFFFF` (Vorbis), `0x3039`/`0x3040`/`0x3041` (Opus), `0xAAC0` (AAC), `0x8311` (PTADPCM), or shortened `0xFFFE` | Yes | `vgmstream-cli` |
| `AFS2` | `41 46 53 32` | **CRIWARE Atom Wave Bank** (`.awb`) | Version (`+0x04`), offset/ID widths (`+0x05`/`+0x06`, 2 or 4), `u32le` subsong count (`+0x08`) | Yes | `vgmstream-cli -S 0` |
| `HCA\0` / masked | `48 43 41 00` / `C8 C3 C1 00` | **CRIWARE HCA** (`.hca`) | Mask-stripped (`& 0x7F`) chunks: `fmt\0` (channels, 24-bit rate), `loop`, `ciph` (`56` = key-encrypted) | Yes | `vgmstream-cli` |
| `80 00` + `(c)CRI` | `80 00` | **CRIWARE ADX** (`.adx`) | Validates `(c)CRI` at `u16be(0x02) - 2`; channels (`+0x07`), `u32be` sample rate (`+0x08`) | Yes | `vgmstream-cli` |
| `@UTF` | `40 55 54 46` | **CRIWARE Cue Sheet** (`.acb`) | `u32be` table size (`+0x04`); references embedded or companion `.awb` | Yes* | `vgmstream-cli -S 0` |
| `FSTM` | `46 53 54 4D` | **Nintendo Cafe Stream** (`.bfstm`) | BOM (`FF FE` LE Switch / `FE FF` BE Wii U); `INFO` block (`+0x18`) -> codec, loop flag, channels, sample rate | Yes | `vgmstream-cli` |
| `CSTM` | `43 53 54 4D` | **Nintendo 3DS Stream** (`.bcstm`) | BOM endianness; `INFO` block (`+0x18`) -> codec, loop flag, channels, sample rate | Yes | `vgmstream-cli` |
| `RSTM` | `52 53 54 4D` | **Nintendo Wii Stream** (`.brstm`) | BOM endianness; `HEAD` block (`+0x10`) -> codec, loop flag, channels, `u16` sample rate | Yes | `vgmstream-cli` |
| `BWAV` / `FWAV` | `42 57 41 56` / `46 57 41 56` | **Nintendo Binary/Cafe Wave** (`.bwav`, `.bfwav`) | BOM endianness; `BWAV` channel count (`+0x0E`), channel codec (`0`=PCM16, `1`=DSP-ADPCM), rate, loop points | Yes | `vgmstream-cli` |
| `NUS3` (`AUDI`/`BANK`) | `4E 55 53 33` | **Nintendo / Bandai Namco** (`.nus3audio`, `.nus3bank`) | Sub-tag at `+0x08` (`AUDI` vs `BANK`); `NUS3AUDIO` `INDX` chunk holds `u32le` track count | Yes | `vgmstream-cli -S 0` |
| `WBND` / `DNBW` | `57 42 4E 44` / `44 4E 42 57` | **Microsoft XACT Wave Bank** (`.xwb`) | LE (`WBND`) / BE (`DNBW`), version (`+0x04`), `BANKDATA` segment offset -> `dwEntryCount` | Yes | `vgmstream-cli -S 0` |
| `SDBK` / `KBDS` | `53 44 42 4B` / `4B 42 44 53` | **Microsoft XACT Sound Bank** (`.xsb`) | Cue/metadata bank only; pair with matching `.xwb` | No | Pair with `.xwb` |
| `34 12 AA 55` | `34 12 AA 55` | **Valve Source VPK** (`.vpk`) | `0x55AA1234` LE filesystem archive (**NOT audio**); version (`+0x04`), tree size (`+0x08`) | **No** | **`VPKEdit`** / `GCFScape` |
| `VPK ` | `56 50 4B 20` | **Sony PS2 VPK** (`.vpk`) | Interleaved SPU2 PS-ADPCM audio stream (distinct from Valve `.vpk`) | Yes | `vgmstream-cli` |
| Standard audio | `RIFF`, `OggS`, `fLaC`, `ID3` | **WAV, Ogg/Opus, FLAC, MP3** | Standard consumer containers (including 40-byte MS `WAVE_FORMAT_EXTENSIBLE`) | Yes | FFmpeg / OS player |

*\*Some `.bank`, `.bnk`, and `.acb` files store only event/cue metadata and reference external audio banks or streams.*

---

## Usage

### Browser (Zero-Upload 64 KB Slice)

```js
import { sniffBuffer, sniffFile } from './src/sniffer.js';
import { detectBuffer } from './js/index.mjs';

// Option A: Read only the first 64 KB from a browser <input type="file">
const header = await sniffFile(file); // slices File.slice(0, 65536) locally
console.log(header.engine, header.codec, header.streamCount, header.sampleNames);

// Option B: Manual 64 KB ArrayBuffer slice + full signature metadata
const slice = await file.slice(0, 65536).arrayBuffer();
const info = detectBuffer(new Uint8Array(slice), file.name);
console.log(info.id, info.is_audio, info.details, info.suggested_extract_cmd);
```

### Node.js CLI (Zero Dependencies, Node 18+)

`bin/game-audio-inspect.mjs` opens each file with `fs.open()` + `fh.read()` capped at 64 KB (`65536` bytes), so multi-gigabyte archives never load into memory:

```bash
# Human summary for a file or recursive directory scan
node bin/game-audio-inspect.mjs ./soundbanks/

# Machine-readable JSON (combines signature metadata + parsed binary header fields)
node bin/game-audio-inspect.mjs ./Master.bank ./pak01_dir.vpk --json

# GitHub-flavored Markdown table for issues, wikis, or Discord
node bin/game-audio-inspect.mjs ./soundbanks/ --markdown
```

If installed globally or linked via npm, `game-audio-inspect` and `game-audio-signatures` are both exposed in `package.json` `"bin"`.

### Python CLI (Zero Dependencies, Python 3.8+)

```bash
python python/game_audio_signatures.py ./soundbanks/
python python/game_audio_signatures.py ./music.fsb ./pak01_dir.vpk --json
python python/game_audio_signatures.py ./soundbanks/ --markdown
```

---

## Live Browser Inspector & Full Audio Extractor

*Maintained by the team behind [Apps66](https://apps66.com).*

If you want to inspect headers or extract audio without installing `vgmstream-cli` locally, use our live web tools:

- **[Unity FSB5 / FMOD `.bank` Extractor](https://apps66.com/unity-fsb-audio-extractor)** - Inspect and extract Unity `.fsb` and FMOD Studio `.bank` soundbanks.
- **[Wwise `.wem` & `.bnk` Converter](https://apps66.com/wwise-wem-bnk-converter)** - Inspect `BKHD`/`DIDX`/`HIRC` banks and decode Wwise Vorbis/Opus/ADPCM `.wem` streams.
- **[Nintendo Switch `.bfstm` & `.nus3audio` Converter](https://apps66.com/switch-bfstm-converter)** - Inspect and decode Switch/Wii U/3DS/Wii streams (`BFSTM`, `BCSTM`, `BRSTM`, `BWAV`, `NUS3AUDIO`, `NUS3BANK`).
- **[CRIWARE `.hca` & `.awb` Converter](https://apps66.com/criware-hca-converter)** - Inspect `AFS2`/`.awb` wave banks, `HCA` encryption headers, and `ADX` streams.
- **[Full 23-Format Game Audio Hub](https://apps66.com/game-audio-converter)** - Unified inspector and converter covering all 23 supported game audio formats.

**How it works (execution model and limits):**

- **Zero-upload browser header X-Ray:** Dropping any file slices only the first 64 KB locally in your browser (0 bytes uploaded) using this exact header parser to display container type, codec, stream count, sample rate, channel layout, loop flags, and embedded sample names.
- **Server-side decoding (`vgmstream-cli` + FFmpeg):** Full track decoding and ZIP extraction run server-side with automatic temporary file cleanup.
- **Free without login:** Instant browser header X-Ray, 15-second Track #1 audio preview, and **3 full conversions per 24 hours** up to **50 MB** per file.
- **Large banks & batch ZIP:** **7-Day Pass ($4.99 one-time)** or **Pro ($9/mo with 7-day trial)** unlocks chunked uploads up to **500 MB** and batch ZIP extraction up to **64 tracks per bank**.

---

## Local Decoding Recipes

```bash
# 1. Inspect metadata, codec, subsongs, and loop points locally
vgmstream-cli -m path/to/soundbank.fsb

# 2. Decode a single stream (.wem, .bfstm, .bcstm, .brstm, .hca, .adx, Sony .vpk)
vgmstream-cli -o decoded.wav path/to/track.wem

# 3. Extract every subsong from a multi-track bank (.fsb, .bank, .bnk, .pck, .awb, .xwb)
vgmstream-cli -S 0 -o "?f_?s_?n.wav" path/to/music_bank.fsb

# 4. Unpack a Valve Source .vpk archive (34 12 AA 55) before inspecting audio inside
vpkeditcli --extract pak01_dir.vpk -o extracted/
```

For interactive playback with loop points and subsong titles intact, pair **foobar2000** with the official **`foo_input_vgmstream`** component.

---

## Running Tests

Both test suites build synthetic binary headers in memory and verify the 64 KB slice cap:

```bash
npm test
python tests/test_signatures.py
```

## License

[MIT](./LICENSE) (c) 2026 PeakProductivity
