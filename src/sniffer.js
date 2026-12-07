/**
 * Zero-dependency universal binary header parser for proprietary game audio containers.
 * Parses Uint8Array / ArrayBuffer slices (first 64 KB) directly in browsers or Node.js.
 *
 * MIT Licensed - https://github.com/PeakProductivity/game-audio-signatures
 */

export const DEFAULT_SNIFF_BYTES = 65536; // 64 KB default slice (0 bytes uploaded in browser)
export const MAX_SNIFF_BYTES = 524288; // 512 KB optional upper bound for deep .bank scans

const MAX_SANE_STREAMS = 50000;
const MAX_SAMPLE_NAMES = 5;

export const FSB5_MODES = Object.freeze({
  1: 'PCM8',
  2: 'PCM16',
  3: 'PCM24',
  4: 'PCM32',
  5: 'PCM Float',
  6: 'GC ADPCM',
  7: 'IMA ADPCM',
  8: 'PlayStation VAG',
  9: 'HEVAG',
  10: 'Xbox XMA',
  11: 'MPEG / MP3',
  12: 'CELT',
  13: 'ATRAC9',
  14: 'xWMA',
  15: 'FMOD Vorbis',
  16: 'FMOD FADPCM',
  17: 'Opus',
});

export const FSB5_FREQS = Object.freeze({
  1: 8000,
  2: 11000,
  3: 11025,
  4: 16000,
  5: 22050,
  6: 24000,
  7: 32000,
  8: 44100,
  9: 48000,
  10: 96000,
});

export const WWISE_WAVE_CODECS = Object.freeze({
  0xffff: 'Wwise Vorbis',
  0x3041: 'Wwise Opus (WW)',
  0x3040: 'Wwise Opus',
  0x3039: 'Wwise Opus (NX)',
  0x8311: 'Wwise PTADPCM',
  0x0002: 'Wwise ADPCM',
  0x0069: 'Wwise ADPCM',
  0x0011: 'Wwise IMA ADPCM',
  0xaac0: 'Wwise AAC',
  0x0166: 'Wwise XMA2',
  0xfffe: 'Wwise PCM / ADPCM',
  0x0001: 'PCM',
});

export const NINTENDO_CODECS = Object.freeze({
  0: 'PCM8',
  1: 'PCM16',
  2: 'Nintendo DSP-ADPCM',
  3: 'IMA-ADPCM',
});

const BWAV_CODECS = Object.freeze({
  0: 'PCM16',
  1: 'Nintendo DSP-ADPCM',
});

const MS_EXTENSIBLE_GUID_TAIL = new Uint8Array([
  0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
]);

export const KNOWN_GAME_AUDIO_EXTS = Object.freeze({
  fsb: true,
  bank: true,
  wem: true,
  bnk: true,
  pck: true,
  bfstm: true,
  bcstm: true,
  brstm: true,
  bfwav: true,
  bwav: true,
  nus3audio: true,
  nus3bank: true,
  ktss: true,
  lopus: true,
  hca: true,
  adx: true,
  awb: true,
  acb: true,
  xwb: true,
  xsb: true,
  xma: true,
  xma2: true,
  vag: true,
  at9: true,
  at3: true,
  xvag: true,
  idsp: true,
  sngw: true,
  msf: true,
  dsp: true,
  vpk: true,
});

function toUint8Array(input) {
  if (!input) return null;
  if (input instanceof Uint8Array) return input;
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  return null;
}

function asciiAt(bytes, offset, len) {
  if (offset < 0 || offset + len > bytes.length) return '';
  let out = '';
  for (let i = 0; i < len; i += 1) {
    out += String.fromCharCode(bytes[offset + i]);
  }
  return out;
}

function isPrintableAscii4(bytes, offset) {
  if (offset < 0 || offset + 4 > bytes.length) return false;
  for (let i = 0; i < 4; i += 1) {
    const c = bytes[offset + i];
    if (c < 0x20 || c > 0x7e) return false;
  }
  return true;
}

function bytesEqual(bytes, offset, expected) {
  if (offset < 0 || offset + expected.length > bytes.length) return false;
  for (let i = 0; i < expected.length; i += 1) {
    if (bytes[offset + i] !== expected[i]) return false;
  }
  return true;
}

function readCString(bytes, start, limit) {
  if (start < 0 || start >= limit || limit > bytes.length) return '';
  let end = start;
  const cap = Math.min(limit, start + 96);
  while (end < cap && bytes[end] !== 0) {
    end += 1;
  }
  if (end <= start) return '';
  let raw = '';
  for (let i = start; i < end; i += 1) {
    const code = bytes[i];
    if (code < 0x20 || code > 0x7e) {
      return '';
    }
    raw += String.fromCharCode(code);
  }
  return raw.trim();
}

function getExt(filename) {
  const name = String(filename || '');
  const base = name.split(/[/\\]/).pop() || '';
  const dot = base.lastIndexOf('.');
  return dot >= 0 ? base.slice(dot + 1).toLowerCase() : '';
}

function baseResult(filename, fileSize) {
  return {
    recognized: false,
    filename: String(filename || ''),
    extension: getExt(filename),
    fileSize: Number(fileSize) || 0,
    engine: null,
    format: null,
    codec: null,
    endianness: null,
    streamCount: null,
    sampleRate: null,
    channels: null,
    hasLoop: false,
    sampleNames: [],
    encrypted: false,
    isValveVpk: false,
    unsupportedReason: null,
    meta: {},
  };
}

function parseFsb5At(bytes, view, baseOffset, result, isEmbeddedBank) {
  if (baseOffset + 28 > bytes.length) return null;
  if (asciiAt(bytes, baseOffset, 4) !== 'FSB5') return null;

  const version = view.getUint32(baseOffset + 4, true);
  const hdrSize = version === 0 ? 64 : 60;
  if (version > 2) return null;

  const numSamples = view.getUint32(baseOffset + 8, true);
  const sampleHeaderSize = view.getUint32(baseOffset + 12, true);
  const nameTableSize = view.getUint32(baseOffset + 16, true);
  const mode = view.getUint32(baseOffset + 24, true);

  if (numSamples < 1 || numSamples > MAX_SANE_STREAMS) {
    return null;
  }

  result.recognized = true;
  result.engine = 'FMOD';
  result.format = isEmbeddedBank ? 'FMOD Studio Bank (Embedded FSB5)' : 'FMOD FSB5 Sound Bank';
  result.codec = FSB5_MODES[mode] || `FMOD Mode #${mode}`;
  result.endianness = 'little';
  result.streamCount = numSamples;
  result.meta.fsbVersion = version;
  if (isEmbeddedBank) {
    result.meta.embeddedFsbOffset = baseOffset;
  }

  // First sample header at baseOffset + hdrSize (64-bit little-endian bitfield)
  const firstSampleOff = baseOffset + hdrSize;
  if (sampleHeaderSize >= 8 && firstSampleOff + 8 <= bytes.length) {
    const lo = view.getUint32(firstSampleOff, true);
    const freqIdx = (lo >>> 1) & 0x0f;
    const chBits = (lo >>> 5) & 0x03;
    const chMap = [1, 2, 6, 8];
    if (FSB5_FREQS[freqIdx]) {
      result.sampleRate = FSB5_FREQS[freqIdx];
    }
    result.channels = chMap[chBits] || 1;
  }

  // Extract sample names when the name table falls within the inspected slice
  if (nameTableSize > 0 && baseOffset + hdrSize <= bytes.length) {
    const nameTableOff = baseOffset + hdrSize + sampleHeaderSize;
    const nameTableEnd = Math.min(bytes.length, nameTableOff + nameTableSize);
    const offsetTableBytes = numSamples * 4;
    if (nameTableOff + 4 <= nameTableEnd && offsetTableBytes <= nameTableSize) {
      const names = [];
      const maxCheck = Math.min(numSamples, 12);
      for (let i = 0; i < maxCheck && names.length < MAX_SAMPLE_NAMES; i += 1) {
        const entryPos = nameTableOff + i * 4;
        if (entryPos + 4 > nameTableEnd) break;
        const relOff = view.getUint32(entryPos, true);
        if (relOff < offsetTableBytes || relOff >= nameTableSize) continue;
        const strPos = nameTableOff + relOff;
        if (strPos >= nameTableEnd) continue;
        const name = readCString(bytes, strPos, nameTableEnd);
        if (name && !names.includes(name)) {
          names.push(name);
        }
      }
      result.sampleNames = names;
    }
  }

  return result;
}

function parseWwiseBank(bytes, view, result) {
  if (bytes.length < 8 || asciiAt(bytes, 0, 4) !== 'BKHD') return null;

  const sizeLe = view.getUint32(4, true);
  const sizeBe = view.getUint32(4, false);
  const le = !(sizeLe > 0xffff && sizeBe <= 0xffff);

  result.recognized = true;
  result.engine = 'Wwise';
  result.format = 'Wwise SoundBank (.BNK)';
  result.endianness = le ? 'little' : 'big';

  if (bytes.length >= 12) {
    result.meta.bankVersion = view.getUint32(8, le);
  }

  const chunks = [];
  let pos = 0;
  let chunksScanned = 0;
  while (pos + 8 <= bytes.length && chunksScanned < 64) {
    if (!isPrintableAscii4(bytes, pos)) break;
    const tag = asciiAt(bytes, pos, 4);
    const chunkSize = view.getUint32(pos + 4, le);
    chunks.push(tag);

    if (tag === 'DIDX' && chunkSize >= 12) {
      result.meta.hasDidx = true;
      const count = Math.floor(chunkSize / 12);
      if (count >= 1 && count <= MAX_SANE_STREAMS) {
        result.streamCount = count;
      }
    } else if (tag === 'HIRC') {
      result.meta.hasHirc = true;
      if (chunkSize >= 4 && pos + 12 <= bytes.length) {
        const hircCount = view.getUint32(pos + 8, le);
        if (hircCount <= 1000000) {
          result.meta.hircObjectCount = hircCount;
        }
      }
    }

    if (chunkSize > 0x7fffffff) break;
    const next = pos + 8 + chunkSize;
    if (next <= pos || next > bytes.length) break;
    pos = next;
    chunksScanned += 1;
  }

  if (chunks.length > 0) {
    result.meta.chunks = chunks;
  }

  return result;
}

function parseRiffContainer(bytes, view, result) {
  if (bytes.length < 12) return null;
  const rootTag = asciiAt(bytes, 0, 4);
  if (rootTag !== 'RIFF' && rootTag !== 'RIFX') return null;
  const le = rootTag === 'RIFF';
  const formType = asciiAt(bytes, 8, 4);

  // FMOD Studio .bank (RIFF FEV container optionally embedding FSB5)
  if (le && formType === 'FEV ') {
    const maxSearch = Math.min(bytes.length - 28, MAX_SNIFF_BYTES);
    for (let off = 12; off <= maxSearch; off += 1) {
      if (
        bytes[off] === 0x46 &&
        bytes[off + 1] === 0x53 &&
        bytes[off + 2] === 0x42 &&
        bytes[off + 3] === 0x35
      ) {
        const parsed = parseFsb5At(bytes, view, off, result, true);
        if (parsed) return parsed;
      }
    }
    result.recognized = true;
    result.engine = 'FMOD';
    result.format = 'FMOD Studio Bank (.BANK)';
    result.endianness = 'little';
    return result;
  }

  // Wwise .wem (RIFF/RIFX WAVE)
  if (formType === 'WAVE') {
    let pos = 12;
    let chunksScanned = 0;
    let fmtInfo = null;
    let hasAkd = false;

    while (pos + 8 <= bytes.length && chunksScanned < 32) {
      const tag = asciiAt(bytes, pos, 4);
      const chunkSize = view.getUint32(pos + 4, le);
      if (tag === 'fmt ' && chunkSize >= 16 && pos + 8 + 16 <= bytes.length && !fmtInfo) {
        const audioFmt = view.getUint16(pos + 8, le);
        const channels = view.getUint16(pos + 10, le);
        const sampleRate = view.getUint32(pos + 12, le);
        const payloadEnd = Math.min(bytes.length, pos + 8 + chunkSize);
        const fmtPayloadLen = payloadEnd - (pos + 8);
        const isMsExtensible =
          audioFmt === 0xfffe &&
          le &&
          fmtPayloadLen >= 40 &&
          bytesEqual(bytes, pos + 8 + 28, MS_EXTENSIBLE_GUID_TAIL);
        fmtInfo = { audioFmt, channels, sampleRate, isMsExtensible };
      } else if (tag === 'akd ') {
        hasAkd = true;
      }

      if (chunkSize > 0x7fffffff) break;
      const padded = chunkSize + (chunkSize & 1);
      const next = pos + 8 + padded;
      if (next <= pos || next > bytes.length) break;
      pos = next;
      chunksScanned += 1;
    }

    if (fmtInfo) {
      const { audioFmt, channels, sampleRate, isMsExtensible } = fmtInfo;
      const isStrictWwiseTag =
        audioFmt === 0xffff ||
        audioFmt === 0x3041 ||
        audioFmt === 0x3040 ||
        audioFmt === 0x3039 ||
        audioFmt === 0x8311 ||
        audioFmt === 0xaac0 ||
        audioFmt === 0x0166 ||
        audioFmt === 0x0069;
      const isWwiseExtensible = audioFmt === 0xfffe && (!isMsExtensible || hasAkd || result.extension === 'wem');
      const isWwiseByContext = result.extension === 'wem' || hasAkd || !le;

      if (isStrictWwiseTag || isWwiseExtensible || isWwiseByContext) {
        result.recognized = true;
        result.engine = 'Wwise';
        result.format = le ? 'Wwise Encoded Media (.WEM)' : 'Wwise Encoded Media (.WEM BE)';
        result.codec =
          WWISE_WAVE_CODECS[audioFmt] || `Wwise Codec 0x${audioFmt.toString(16).toUpperCase().padStart(4, '0')}`;
        result.endianness = le ? 'little' : 'big';
        result.streamCount = 1;
        result.meta.formatTag = `0x${audioFmt.toString(16).toUpperCase().padStart(4, '0')}`;
        if (hasAkd) result.meta.hasAkd = true;
        if (channels >= 1 && channels <= 16) result.channels = channels;
        if (sampleRate >= 4000 && sampleRate <= 384000) result.sampleRate = sampleRate;
        return result;
      }
    }
  }

  return null;
}

function parseAfs2(bytes, view, result) {
  if (bytes.length < 12 || asciiAt(bytes, 0, 4) !== 'AFS2') return null;
  const offsetSize = bytes[5];
  const idSize = bytes[6];
  const fileCount = view.getUint32(8, true);
  if ((offsetSize !== 2 && offsetSize !== 4) || (idSize !== 2 && idSize !== 4)) return null;
  if (fileCount < 1 || fileCount > MAX_SANE_STREAMS) return null;

  result.recognized = true;
  result.engine = 'CRIWARE';
  result.format = 'CRIWARE AFS2 Wave Bank (.AWB)';
  result.endianness = 'little';
  result.streamCount = fileCount;
  result.meta.afs2Version = bytes[4];
  return result;
}

function parseHca(bytes, view, result) {
  if (bytes.length < 8) return null;
  const m0 = bytes[0] & 0x7f;
  const m1 = bytes[1] & 0x7f;
  const m2 = bytes[2] & 0x7f;
  const m3 = bytes[3] & 0x7f;
  if (m0 !== 0x48 || m1 !== 0x43 || m2 !== 0x41 || m3 !== 0x00) return null;

  const headerSize = view.getUint16(6, false);
  if (headerSize < 16 || headerSize > 65535) return null;

  result.recognized = true;
  result.engine = 'CRIWARE';
  result.format = 'CRIWARE HCA Audio';
  result.codec = 'CRI HCA';
  result.endianness = 'big';
  result.streamCount = 1;
  result.meta.version = `${bytes[4]}.${bytes[5]}`;
  result.meta.maskedHeader = (bytes[0] & 0x80) !== 0;

  const limit = Math.min(bytes.length, headerSize);
  let pos = 8;
  let guard = 0;
  while (pos + 4 <= limit && guard < 20) {
    const c0 = bytes[pos] & 0x7f;
    const c1 = bytes[pos + 1] & 0x7f;
    const c2 = bytes[pos + 2] & 0x7f;
    const c3 = bytes[pos + 3] & 0x7f;
    const tag = String.fromCharCode(c0, c1, c2, c3);

    if (tag === 'fmt\0' && pos + 16 <= limit) {
      const channels = bytes[pos + 4];
      const sampleRate = (bytes[pos + 5] << 16) | (bytes[pos + 6] << 8) | bytes[pos + 7];
      if (channels >= 1 && channels <= 16) result.channels = channels;
      if (sampleRate >= 4000 && sampleRate <= 384000) result.sampleRate = sampleRate;
      pos += 16;
    } else if (tag === 'comp' && pos + 16 <= limit) {
      pos += 16;
    } else if (tag === 'dec\0' && pos + 12 <= limit) {
      pos += 12;
    } else if (tag === 'vbr\0' && pos + 8 <= limit) {
      pos += 8;
    } else if (tag === 'ath\0' && pos + 6 <= limit) {
      pos += 6;
    } else if (tag === 'loop' && pos + 16 <= limit) {
      result.hasLoop = true;
      pos += 16;
    } else if (tag === 'ciph' && pos + 6 <= limit) {
      const ciphType = view.getUint16(pos + 4, false);
      result.meta.cipherType = ciphType;
      if (ciphType === 56) {
        result.encrypted = true;
        result.unsupportedReason = 'encrypted_hca';
      }
      pos += 6;
    } else if (tag === 'rva\0' && pos + 8 <= limit) {
      pos += 8;
    } else if (tag === 'comm' && pos + 5 <= limit) {
      const commLen = bytes[pos + 4];
      pos += 5 + commLen;
    } else {
      break;
    }
    guard += 1;
  }

  return result;
}

function parseNintendoStream(bytes, view, result) {
  if (bytes.length < 6) return null;
  const magic = asciiAt(bytes, 0, 4);
  if (magic !== 'FSTM' && magic !== 'CSTM' && magic !== 'RSTM' && magic !== 'FWAV' && magic !== 'BWAV') {
    return null;
  }

  const bomHi = bytes[4];
  const bomLo = bytes[5];
  let le = false;
  if (bomHi === 0xff && bomLo === 0xfe) {
    le = true;
  } else if (bomHi === 0xfe && bomLo === 0xff) {
    le = false;
  } else {
    return null;
  }

  result.recognized = true;
  result.engine = 'Nintendo';
  result.endianness = le ? 'little' : 'big';
  result.streamCount = 1;

  if (magic === 'FSTM') result.format = 'Nintendo Cafe Stream (.BFSTM)';
  else if (magic === 'CSTM') result.format = 'Nintendo 3DS Stream (.BCSTM)';
  else if (magic === 'RSTM') result.format = 'Nintendo Wii Stream (.BRSTM)';
  else if (magic === 'FWAV') result.format = 'Nintendo Cafe Wave (.BFWAV)';
  else result.format = 'Nintendo Binary Wave (.BWAV)';

  if ((magic === 'FSTM' || magic === 'CSTM') && bytes.length >= 0x28) {
    const infoOff = view.getUint32(0x18, le);
    if (infoOff >= 0x20 && infoOff + 32 <= bytes.length && asciiAt(bytes, infoOff, 4) === 'INFO') {
      const siOff = infoOff + 0x20;
      if (siOff + 16 <= bytes.length) {
        const codecId = bytes[siOff];
        const loopFlag = bytes[siOff + 1];
        const channels = bytes[siOff + 2];
        const sampleRate = view.getUint32(siOff + 4, le);
        if (NINTENDO_CODECS[codecId]) result.codec = NINTENDO_CODECS[codecId];
        if (loopFlag === 1) result.hasLoop = true;
        if (channels >= 1 && channels <= 16) result.channels = channels;
        if (sampleRate >= 4000 && sampleRate <= 192000) result.sampleRate = sampleRate;
      }
    }
  } else if (magic === 'RSTM' && bytes.length >= 0x38) {
    const headOff = view.getUint32(0x10, le);
    if (headOff >= 0x20 && headOff + 0x30 <= bytes.length && asciiAt(bytes, headOff, 4) === 'HEAD') {
      const dataOff = headOff + 0x20;
      if (dataOff + 12 <= bytes.length) {
        const rCodec = bytes[dataOff];
        const rLoop = bytes[dataOff + 1];
        const rCh = bytes[dataOff + 2];
        const rSr = view.getUint16(dataOff + 4, le);
        if (NINTENDO_CODECS[rCodec]) result.codec = NINTENDO_CODECS[rCodec];
        if (rLoop === 1) result.hasLoop = true;
        if (rCh >= 1 && rCh <= 16) result.channels = rCh;
        if (rSr >= 4000 && rSr <= 96000) result.sampleRate = rSr;
      }
    }
  } else if (magic === 'BWAV' && bytes.length >= 0x10) {
    const channels = view.getUint16(0x0e, le);
    if (channels >= 1 && channels <= 16) result.channels = channels;
    // First channel info entry starts at 0x10 (0x4C bytes per channel)
    if (bytes.length >= 0x44) {
      const codecId = view.getUint16(0x10, le);
      const sampleRate = view.getUint32(0x14, le);
      const loopEnd = view.getUint32(0x3c, le);
      const loopStart = view.getUint32(0x40, le);
      if (BWAV_CODECS[codecId]) result.codec = BWAV_CODECS[codecId];
      if (sampleRate >= 4000 && sampleRate <= 192000) result.sampleRate = sampleRate;
      if (loopStart !== 0xffffffff && loopEnd > 0 && loopEnd >= loopStart) {
        result.hasLoop = true;
      }
    }
  }

  return result;
}

function parseXwb(bytes, view, result) {
  if (bytes.length < 8) return null;
  const magic = asciiAt(bytes, 0, 4);
  if (magic !== 'WBND' && magic !== 'DNBW') return null;

  const le = magic === 'WBND';
  const version = view.getUint32(4, le);

  result.recognized = true;
  result.engine = 'XACT';
  result.format = 'Microsoft XACT Wave Bank (.XWB)';
  result.endianness = le ? 'little' : 'big';
  result.meta.xwbVersion = version;

  if (bytes.length >= 16) {
    const bankDataOff = version >= 42 ? view.getUint32(12, le) : view.getUint32(8, le);
    if (bankDataOff >= 16 && bankDataOff + 16 <= bytes.length) {
      const entryCount = view.getUint32(bankDataOff + 4, le);
      if (entryCount >= 1 && entryCount <= MAX_SANE_STREAMS) {
        result.streamCount = entryCount;
      }
    }
  }

  return result;
}

function parseAdx(bytes, view, result) {
  if (bytes.length < 20 || bytes[0] !== 0x80 || bytes[1] !== 0x00) return null;
  const copyrightOff = view.getUint16(2, false);
  if (copyrightOff < 18 || copyrightOff + 4 > bytes.length) return null;
  if (asciiAt(bytes, copyrightOff - 2, 6) !== '(c)CRI') return null;

  result.recognized = true;
  result.engine = 'CRIWARE';
  result.format = 'CRIWARE ADX Stream (.ADX)';
  result.codec = 'CRI ADX ADPCM';
  result.endianness = 'big';
  result.streamCount = 1;
  const channels = bytes[7];
  const sampleRate = view.getUint32(8, false);
  if (channels >= 1 && channels <= 8) result.channels = channels;
  if (sampleRate >= 4000 && sampleRate <= 192000) result.sampleRate = sampleRate;
  return result;
}

/**
 * Inspect a binary header slice (Uint8Array, ArrayBuffer, or TypedArray).
 * Reads at most the supplied buffer (typically the first 64 KB of a file).
 */
export function sniffBuffer(input, filename = '', fileSize = null) {
  const bytes = toUint8Array(input);
  const resolvedSize = fileSize !== null && fileSize !== undefined ? fileSize : bytes ? bytes.length : 0;
  const result = baseResult(filename, resolvedSize);
  if (!bytes || bytes.length < 4) {
    return result;
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  // Valve Source directory VPK archive (0x55AA1234 little-endian - NOT audio)
  if (bytes[0] === 0x34 && bytes[1] === 0x12 && bytes[2] === 0xaa && bytes[3] === 0x55) {
    result.recognized = true;
    result.engine = 'Valve Source';
    result.endianness = 'little';
    result.isValveVpk = true;
    result.unsupportedReason = 'valve_source_vpk';
    result.format = 'Valve Source VPK Directory Archive';
    if (bytes.length >= 12) {
      result.meta.vpkVersion = view.getUint32(4, true);
      result.meta.treeSizeBytes = view.getUint32(8, true);
    }
    return result;
  }

  const magic = asciiAt(bytes, 0, 4);

  if (magic === 'VPK ') {
    result.recognized = true;
    result.engine = 'Sony PS2';
    result.format = 'Sony PS2 VPK Audio Stream';
    result.codec = 'PS-ADPCM (SPU2)';
    result.streamCount = 1;
    return result;
  }

  if (magic === 'FSB5') {
    const fsb5 = parseFsb5At(bytes, view, 0, result, false);
    if (fsb5) return fsb5;
  }

  if ((magic === 'FSB4' || magic === 'FSB3') && bytes.length >= 8) {
    const count = view.getUint32(4, true);
    if (count >= 1 && count <= MAX_SANE_STREAMS) {
      result.recognized = true;
      result.engine = 'FMOD';
      result.format = magic === 'FSB4' ? 'FMOD FSB4 Sound Bank' : 'FMOD FSB3 Sound Bank';
      result.endianness = 'little';
      result.streamCount = count;
      return result;
    }
  }

  if (magic === 'BKHD') {
    const bnk = parseWwiseBank(bytes, view, result);
    if (bnk) return bnk;
  }

  if (magic === 'AKPK') {
    result.recognized = true;
    result.engine = 'Wwise';
    result.format = 'Wwise File Package (.PCK)';
    if (bytes.length >= 12) {
      result.endianness = view.getUint32(8, true) === 1 ? 'big' : 'little';
    }
    return result;
  }

  if (magic === 'RIFF' || magic === 'RIFX') {
    const riff = parseRiffContainer(bytes, view, result);
    if (riff) return riff;
  }

  if (magic === 'AFS2') {
    const afs2 = parseAfs2(bytes, view, result);
    if (afs2) return afs2;
  }

  if (magic === '@UTF') {
    result.recognized = true;
    result.engine = 'CRIWARE';
    result.format = 'CRIWARE Atom Cue Sheet (.ACB)';
    result.endianness = 'big';
    if (bytes.length >= 8) {
      result.meta.tableSize = view.getUint32(4, false);
    }
    return result;
  }

  if (magic === 'FSTM' || magic === 'CSTM' || magic === 'RSTM' || magic === 'FWAV' || magic === 'BWAV') {
    const nin = parseNintendoStream(bytes, view, result);
    if (nin) return nin;
  }

  if (magic === 'WBND' || magic === 'DNBW') {
    const xwb = parseXwb(bytes, view, result);
    if (xwb) return xwb;
  }

  if (magic === 'NUS3' && bytes.length >= 12) {
    const nusSub = asciiAt(bytes, 8, 4);
    if (nusSub === 'AUDI' || nusSub === 'BANK') {
      result.recognized = true;
      result.engine = 'Nintendo';
      result.endianness = 'little';
      result.format = nusSub === 'AUDI' ? 'Nintendo NUS3AUDIO Container' : 'Nintendo NUS3BANK Sound Bank';
      if (nusSub === 'AUDI' && bytes.length >= 24 && asciiAt(bytes, 12, 4) === 'INDX') {
        const trackCount = view.getUint32(20, true);
        if (trackCount >= 1 && trackCount <= MAX_SANE_STREAMS) {
          result.streamCount = trackCount;
        }
      }
      return result;
    }
  }

  const hca = parseHca(bytes, view, result);
  if (hca) return hca;

  const adx = parseAdx(bytes, view, result);
  if (adx) return adx;

  return result;
}

/**
 * Browser File/Blob helper: slices only the first `maxBytes` (default 64 KB) locally.
 */
export async function sniffFile(file, maxBytes = DEFAULT_SNIFF_BYTES) {
  if (!file || typeof file.slice !== 'function') {
    return baseResult(file && file.name, file && file.size);
  }

  const sliceLen = Math.min(Number(file.size) || 0, Math.max(4, Number(maxBytes) || DEFAULT_SNIFF_BYTES));
  if (sliceLen < 4) {
    return baseResult(file.name, file.size);
  }

  try {
    const blob = file.slice(0, sliceLen);
    let buf;
    if (typeof blob.arrayBuffer === 'function') {
      buf = await blob.arrayBuffer();
    } else {
      buf = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = () => reject(new Error('read_failed'));
        reader.readAsArrayBuffer(blob);
      });
    }
    return sniffBuffer(buf, file.name, file.size);
  } catch {
    return baseResult(file.name, file.size);
  }
}

export function isGameAudioExtension(filenameOrExt) {
  const s = String(filenameOrExt || '').toLowerCase().trim();
  const ext = s.includes('.') ? getExt(s) : s;
  return Boolean(KNOWN_GAME_AUDIO_EXTS[ext]);
}
