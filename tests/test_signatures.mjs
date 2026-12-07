#!/usr/bin/env node
/**
 * Synthetic magic-byte unit tests for PeakProductivity/game-audio-signatures (Node ESM).
 */

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  READ_LIMIT,
  SIGNATURES,
  detectBuffer,
  detectFile,
  detectHex,
  formatMarkdown,
} from '../js/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function writeU16(view, offset, value, be = false) {
  view.setUint16(offset, value, !be);
}

function writeU32(view, offset, value, be = false) {
  view.setUint32(offset, value, !be);
}

function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const a of arrays) {
    out.set(a, pos);
    pos += a.length;
  }
  return out;
}

function ascii(str) {
  return Uint8Array.from(str, (c) => c.charCodeAt(0));
}

function makeRiffWave(fmtTag, opts = {}) {
  const {
    bigEndian = false,
    fmtExtra = new Uint8Array(0),
    preChunks = [],
    channels = 2,
    sampleRate = 48000,
    bitsPerSample = 16,
  } = opts;

  const fmtHead = new Uint8Array(16);
  const fv = new DataView(fmtHead.buffer);
  writeU16(fv, 0, fmtTag, bigEndian);
  writeU16(fv, 2, channels, bigEndian);
  writeU32(fv, 4, sampleRate, bigEndian);
  writeU32(fv, 8, sampleRate * channels * (bitsPerSample / 8), bigEndian);
  writeU16(fv, 12, channels * (bitsPerSample / 8), bigEndian);
  writeU16(fv, 14, bitsPerSample, bigEndian);
  const fmtPayload = concatBytes(fmtHead, fmtExtra);

  function buildChunk(id, payload) {
    const sizeBuf = new Uint8Array(4);
    writeU32(new DataView(sizeBuf.buffer), 0, payload.length, bigEndian);
    const pad = payload.length & 1 ? new Uint8Array([0]) : new Uint8Array(0);
    return concatBytes(ascii(id), sizeBuf, payload, pad);
  }

  const parts = [ascii('WAVE')];
  for (const [cid, payload] of preChunks) {
    parts.push(buildChunk(cid, payload));
  }
  parts.push(buildChunk('fmt ', fmtPayload));
  parts.push(buildChunk('data', new Uint8Array(4)));

  const body = concatBytes(...parts);
  const bodyLen = new Uint8Array(4);
  writeU32(new DataView(bodyLen.buffer), 0, body.length, bigEndian);
  return concatBytes(ascii(bigEndian ? 'RIFX' : 'RIFF'), bodyLen, body);
}

function makeAdx({ copyrightStr = '(c)CRI', headerOffset = 0x001c, channels = 2, sampleRate = 44100 } = {}) {
  const buf = new Uint8Array(headerOffset + 4);
  const view = new DataView(buf.buffer);
  buf[0] = 0x80;
  buf[1] = 0x00;
  writeU16(view, 2, headerOffset, true);
  buf[4] = 3;
  buf[5] = 18;
  buf[6] = 4;
  buf[7] = channels;
  writeU32(view, 8, sampleRate, true);
  writeU32(view, 12, 441000, true);
  writeU16(view, 16, 500, true);
  buf[18] = 4;
  buf.set(ascii(copyrightStr), headerOffset - 2);
  return buf;
}

test('signatures.json parity with embedded JS metadata', () => {
  const jsonDb = JSON.parse(fs.readFileSync(path.join(ROOT, 'signatures.json'), 'utf8'));
  assert.equal(jsonDb.read_limit_bytes, READ_LIMIT);
  assert.equal(SIGNATURES.length, jsonDb.signatures.length);
  const jsonIds = jsonDb.signatures.map((s) => s.id);
  const jsIds = SIGNATURES.map((s) => s.id);
  assert.deepEqual(jsIds, jsonIds);
});

test('FMOD FSB5, FSB4, FSB3 detection', () => {
  const fsb5Head = new Uint8Array(28);
  fsb5Head.set(ascii('FSB5'), 0);
  const v = new DataView(fsb5Head.buffer);
  writeU32(v, 4, 1);
  writeU32(v, 8, 12);
  writeU32(v, 24, 15);
  const r5 = detectBuffer(fsb5Head, 'ost.fsb');
  assert.equal(r5.id, 'fmod_fsb5');
  assert.equal(r5.is_audio, true);
  assert.equal(r5.details.subsongs, 12);
  assert.equal(r5.details.codec, 'Vorbis');

  const r4 = detectHex('46 53 42 34 05 00 00 00', 'old4.fsb');
  assert.equal(r4.id, 'fmod_fsb4');
  assert.equal(r4.details.subsongs, 5);

  const r3 = detectHex('46 53 42 33 02 00 00 00', 'old3.fsb');
  assert.equal(r3.id, 'fmod_fsb3');
  assert.equal(r3.details.subsongs, 2);

  // FMOD Studio .bank (RIFF FEV + embedded FSB5)
  const bank = new Uint8Array(128);
  bank.set(ascii('RIFF'), 0);
  const bv = new DataView(bank.buffer);
  writeU32(bv, 4, 120);
  bank.set(ascii('FEV '), 8);
  bank.set(ascii('FSB5'), 32);
  writeU32(bv, 36, 1);
  writeU32(bv, 40, 9);
  writeU32(bv, 56, 16); // FADPCM
  const rBank = detectBuffer(bank, 'Master.bank');
  assert.equal(rBank.id, 'fmod_bank');
  assert.equal(rBank.details.embedded_fsb5, true);
  assert.equal(rBank.details.subsongs, 9);
});

test('Audiokinetic Wwise BNK and PCK detection', () => {
  const bnk = new Uint8Array(16);
  bnk.set(ascii('BKHD'), 0);
  const bv = new DataView(bnk.buffer);
  writeU32(bv, 4, 24);
  writeU32(bv, 8, 145);
  const rBnk = detectBuffer(bnk, 'Voice.bnk');
  assert.equal(rBnk.id, 'wwise_bnk');
  assert.equal(rBnk.details.bank_version, 145);
  assert.equal(rBnk.details.endianness, 'little');

  const pck = new Uint8Array(16);
  pck.set(ascii('AKPK'), 0);
  const rPck = detectBuffer(pck, 'English.pck');
  assert.equal(rPck.id, 'wwise_pck');
  assert.equal(rPck.is_audio, true);
});

test('Wwise WEM codec tags (Vorbis, AAC, Opus, shortened 0xFFFE, RIFX) vs standard WAV', () => {
  const tags = [
    [0xffff, 'Wwise Vorbis'],
    [0xaac0, 'Wwise AAC'],
    [0x3039, 'Wwise Opus (NX)'],
    [0x3040, 'Wwise Opus'],
    [0x3041, 'Wwise Opus (WW)'],
  ];
  for (const [tag, expectedCodec] of tags) {
    const buf = makeRiffWave(tag, { preChunks: [['JUNK', new Uint8Array(8)]] });
    const res = detectBuffer(buf, `stream_${tag.toString(16)}.wem`);
    assert.equal(res.id, 'wwise_wem');
    assert.equal(res.details.codec, expectedCodec);
  }

  // Wwise shortened 24-byte 0xFFFE (cbSize = 6)
  const extraWwise = new Uint8Array(8);
  const ev = new DataView(extraWwise.buffer);
  writeU16(ev, 0, 6);
  writeU16(ev, 2, 0);
  writeU32(ev, 4, 3);
  const rWwiseFffe = detectBuffer(makeRiffWave(0xfffe, { fmtExtra: extraWwise }), 'sfx.wem');
  assert.equal(rWwiseFffe.id, 'wwise_wem');
  assert.equal(rWwiseFffe.details.format_tag, '0xFFFE');

  // Big-endian RIFX WEM
  const rRifx = detectBuffer(makeRiffWave(0xffff, { bigEndian: true }), 'console.wem');
  assert.equal(rRifx.id, 'wwise_wem');
  assert.equal(rRifx.details.endianness, 'big');

  // Standard PCM WAV
  const rPcm = detectBuffer(makeRiffWave(0x0001), 'standard.wav');
  assert.equal(rPcm.id, 'standard_wav');
  assert.equal(rPcm.details.codec, 'PCM');

  // Standard 40-byte MS WAVE_FORMAT_EXTENSIBLE WAV
  const msExtra = new Uint8Array(24);
  const mv = new DataView(msExtra.buffer);
  writeU16(mv, 0, 22);
  writeU16(mv, 2, 24);
  writeU32(mv, 4, 3);
  writeU32(mv, 8, 1); // PCM subtype
  msExtra.set([0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71], 12);
  const rMsExt = detectBuffer(makeRiffWave(0xfffe, { fmtExtra: msExtra, bitsPerSample: 24 }), 'ext.wav');
  assert.equal(rMsExt.id, 'standard_wav');
  assert.match(rMsExt.details.codec, /WAVE_FORMAT_EXTENSIBLE/);
});

test('Nintendo BFSTM, BCSTM, BRSTM, BFWAV, BWAV detection', () => {
  const cases = [
    ['46 53 54 4D FE FF 00 00', 'bgm.bfstm', 'nintendo_bfstm', 'big'],
    ['43 53 54 4D FF FE 00 00', '3ds.bcstm', 'nintendo_bcstm', 'little'],
    ['52 53 54 4D FE FF 00 00', 'wii.brstm', 'nintendo_brstm', 'big'],
    ['46 57 41 56 FE FF 00 00', 'sfx.bfwav', 'nintendo_bfwav', 'big'],
    ['42 57 41 56 FF FE 00 00', 'totk.bwav', 'nintendo_bwav', 'little'],
  ];
  for (const [hex, fname, expectedId, endian] of cases) {
    const res = detectHex(hex, fname);
    assert.equal(res.id, expectedId);
    assert.equal(res.details.endianness, endian);
    assert.equal(res.is_audio, true);
  }

  const nusAudio = concatBytes(ascii('NUS3'), new Uint8Array(4), ascii('AUDI'), ascii('INDX'), new Uint8Array([4, 0, 0, 0, 12, 0, 0, 0]));
  const rNusA = detectBuffer(nusAudio, 'bgm.nus3audio');
  assert.equal(rNusA.id, 'nintendo_nus3audio');
  assert.equal(rNusA.details.subsongs, 12);

  const nusBank = concatBytes(ascii('NUS3'), new Uint8Array(4), ascii('BANK'), new Uint8Array(4));
  assert.equal(detectBuffer(nusBank, 'sfx.nus3bank').id, 'nintendo_nus3bank');
});

test('CRIWARE HCA (plain + masked), AWB, ACB, and ADX (+ false-positive guard)', () => {
  const rPlain = detectHex('48 43 41 00 02 00 00 60', 'bgm.hca');
  assert.equal(rPlain.id, 'criware_hca');
  assert.equal(rPlain.details.masked_header, false);

  const rMasked = detectHex('C8 C3 C1 00 02 00 00 60', 'enc.hca');
  assert.equal(rMasked.id, 'criware_hca');
  assert.equal(rMasked.details.masked_header, true);

  const rAwb = detectHex('41 46 53 32 02 04 02 00 10 00 00 00', 'bank.awb');
  assert.equal(rAwb.id, 'criware_awb');
  assert.equal(rAwb.details.subsongs, 16);

  const rAcb = detectHex('40 55 54 46 00 00 08 00', 'cues.acb');
  assert.equal(rAcb.id, 'criware_acb');
  assert.equal(rAcb.details.table_size, 2048);

  const rAdx = detectBuffer(makeAdx(), 'loop.adx');
  assert.equal(rAdx.id, 'criware_adx');
  assert.equal(rAdx.details.sample_rate, 44100);

  const rFakeAdx = detectBuffer(makeAdx({ copyrightStr: 'BADSIG' }), 'not_adx.bin');
  assert.equal(rFakeAdx.id, 'unknown');
});

test('Microsoft XACT XWB (LE + BE) and XSB detection', () => {
  const rLe = detectHex('57 42 4E 44 2E 00 00 00', 'Wave Bank.xwb');
  assert.equal(rLe.id, 'xact_xwb');
  assert.equal(rLe.details.endianness, 'little');
  assert.equal(rLe.details.xwb_version, 46);

  const rBe = detectHex('44 4E 42 57 00 00 00 2D', 'X360.xwb');
  assert.equal(rBe.id, 'xact_xwb');
  assert.equal(rBe.details.endianness, 'big');

  const rXsb = detectHex('53 44 42 4B 00 00 00 00', 'Sound Bank.xsb');
  assert.equal(rXsb.id, 'xact_xsb');
  assert.equal(rXsb.is_audio, false);
});

test('Valve Source VPK vs Sony PS2 VPK disambiguation', () => {
  const rValve = detectHex('34 12 AA 55 02 00 00 00 00 40 00 00', 'pak01_dir.vpk');
  assert.equal(rValve.id, 'valve_vpk');
  assert.equal(rValve.is_audio, false);
  assert.equal(rValve.vgmstream_supported, false);
  assert.match(rValve.recommended_tool, /VPKEdit/);
  assert.match(rValve.recommended_tool, /GCFScape/);
  assert.equal(rValve.details.vpk_version, 2);

  const rSony = detectHex('56 50 4B 20 00 00 00 00', 'ps2_stream.vpk');
  assert.equal(rSony.id, 'sony_ps2_vpk');
  assert.equal(rSony.is_audio, true);
  assert.equal(rSony.vgmstream_supported, true);
});

test('Standard Ogg, FLAC, MP3 (ID3 + sync), and unknown edge cases', () => {
  const oggOpus = concatBytes(ascii('OggS'), new Uint8Array(24), ascii('OpusHead'));
  const rOgg = detectBuffer(oggOpus, 'voice.opus');
  assert.equal(rOgg.id, 'standard_ogg');
  assert.equal(rOgg.details.codec, 'Opus');

  assert.equal(detectHex('66 4C 61 43 00 00 00 22', 'song.flac').id, 'standard_flac');
  assert.equal(detectHex('49 44 33 04 00 00 00 00', 'song.mp3').id, 'standard_mp3');
  assert.equal(detectHex('FF FB 90 00 00 00 00 00', 'raw.mp3').id, 'standard_mp3');
  assert.equal(detectHex('FF FF FF FF', 'padding.bin').id, 'unknown');
  assert.equal(detectBuffer(new Uint8Array(0), 'empty.bin').id, 'unknown');
});

test('64 KB read limit and Node CLI --json / --markdown output', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gas-node-test-'));
  try {
    const bigFsb = path.join(tmpDir, 'huge.fsb');
    const bigBuf = new Uint8Array(131072);
    bigBuf.set(ascii('FSB5'), 0);
    const bv = new DataView(bigBuf.buffer);
    writeU32(bv, 4, 1);
    writeU32(bv, 8, 6);
    writeU32(bv, 24, 16); // FADPCM
    fs.writeFileSync(bigFsb, bigBuf);

    const valveVpk = path.join(tmpDir, 'pak01_dir.vpk');
    fs.writeFileSync(valveVpk, new Uint8Array([0x34, 0x12, 0xaa, 0x55, 2, 0, 0, 0, 0, 4, 0, 0]));

    const single = await detectFile(bigFsb);
    assert.equal(single.id, 'fmod_fsb5');
    assert.equal(single.bytes_inspected, 65536);
    assert.equal(single.file_size, 131072);
    assert.equal(single.details.codec, 'FADPCM');

    const jsonOut = execFileSync(
      process.execPath,
      [path.join(ROOT, 'js', 'index.mjs'), tmpDir, '--json'],
      { encoding: 'utf8' },
    );
    const parsed = JSON.parse(jsonOut);
    assert.equal(parsed.length, 2);
    assert.deepEqual(
      parsed.map((x) => x.id).sort(),
      ['fmod_fsb5', 'valve_vpk'],
    );

    const mdOut = execFileSync(
      process.execPath,
      [path.join(ROOT, 'js', 'index.mjs'), tmpDir, '--markdown'],
      { encoding: 'utf8' },
    );
    assert.match(mdOut, /\| File \| Container \| Engine \|/);
    assert.match(mdOut, /Valve Source VPK Archive \(NOT Audio\)/);

    const textOut = execFileSync(
      process.execPath,
      [path.join(ROOT, 'js', 'index.mjs'), bigFsb],
      { encoding: 'utf8' },
    );
    assert.match(textOut, /vgmstream-cli -m/);

    // Verify ArrayBuffer input (as returned by browser File.slice().arrayBuffer())
    const abRes = detectBuffer(bigBuf.buffer.slice(0, 64), 'browser.fsb');
    assert.equal(abRes.id, 'fmod_fsb5');
    assert.equal(abRes.details.codec, 'FADPCM');
    assert.match(formatMarkdown([abRes]), /FMOD Sound Bank v5/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
