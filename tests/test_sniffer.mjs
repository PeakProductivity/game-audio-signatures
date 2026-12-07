#!/usr/bin/env node
/**
 * Comprehensive binary header sniffer & CLI unit tests for PeakProductivity/game-audio-signatures v2.0.0.
 */

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  DEFAULT_SNIFF_BYTES,
  isGameAudioExtension,
  sniffBuffer,
  sniffFile,
} from '../src/sniffer.js';
import { inspectFile } from '../bin/game-audio-inspect.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function writeAscii(buf, offset, str) {
  for (let i = 0; i < str.length; i += 1) {
    buf[offset + i] = str.charCodeAt(i);
  }
}

test('FSB5 v1 multi-track header with sample names, Vorbis codec, and 48 kHz stereo', () => {
  const numSamples = 48;
  const sampleHeaderSize = numSamples * 8;
  const names = ['boss_roar_01', 'sfx_sword_hit', 'bgm_phase2'];
  const offsetTableSize = numSamples * 4;
  const stringBytes = [];
  const nameOffsets = [];
  for (const n of names) {
    nameOffsets.push(offsetTableSize + stringBytes.length);
    for (let i = 0; i < n.length; i += 1) stringBytes.push(n.charCodeAt(i));
    stringBytes.push(0);
  }
  const nameTableSize = offsetTableSize + stringBytes.length;
  const totalSize = 60 + sampleHeaderSize + nameTableSize + 64;
  const ab = new ArrayBuffer(totalSize);
  const bytes = new Uint8Array(ab);
  const view = new DataView(ab);

  writeAscii(bytes, 0, 'FSB5');
  view.setUint32(4, 1, true); // version 1 (60-byte header)
  view.setUint32(8, numSamples, true);
  view.setUint32(12, sampleHeaderSize, true);
  view.setUint32(16, nameTableSize, true);
  view.setUint32(20, 64, true); // dataSize
  view.setUint32(24, 15, true); // mode 15 = FMOD Vorbis

  // First sample header: freqIdx=9 (48000 Hz -> bits 1..4), stereo=1 (bits 5..6)
  const sampleLo = (9 << 1) | (1 << 5);
  view.setUint32(60, sampleLo, true);

  const ntOff = 60 + sampleHeaderSize;
  for (let i = 0; i < names.length; i += 1) {
    view.setUint32(ntOff + i * 4, nameOffsets[i], true);
  }
  for (let i = 0; i < stringBytes.length; i += 1) {
    bytes[ntOff + offsetTableSize + i] = stringBytes[i];
  }

  const res = sniffBuffer(ab, 'SFX_Boss.fsb', 142 * 1024 * 1024);
  assert.equal(res.recognized, true);
  assert.equal(res.engine, 'FMOD');
  assert.equal(res.codec, 'FMOD Vorbis');
  assert.equal(res.streamCount, 48);
  assert.equal(res.sampleRate, 48000);
  assert.equal(res.channels, 2);
  assert.equal(res.meta.fsbVersion, 1);
  assert.deepEqual(res.sampleNames, ['boss_roar_01', 'sfx_sword_hit', 'bgm_phase2']);
});

test('FSB5 v0 (64-byte header) and 6-channel (5.1) bitfield decoding', () => {
  const ab = new ArrayBuffer(128);
  const bytes = new Uint8Array(ab);
  const view = new DataView(ab);
  writeAscii(bytes, 0, 'FSB5');
  view.setUint32(4, 0, true); // version 0 -> 64-byte header
  view.setUint32(8, 4, true);
  view.setUint32(12, 32, true);
  view.setUint32(16, 0, true);
  view.setUint32(20, 32, true);
  view.setUint32(24, 15, true); // Vorbis
  const sampleLo = (9 << 1) | (2 << 5); // 48000 Hz, 6ch (5.1)
  view.setUint32(64, sampleLo, true);

  const res = sniffBuffer(ab, 'v0_surround.fsb', 80 * 1024 * 1024);
  assert.equal(res.recognized, true);
  assert.equal(res.meta.fsbVersion, 0);
  assert.equal(res.sampleRate, 48000);
  assert.equal(res.channels, 6);
});

test('FMOD Studio .bank (RIFF FEV with embedded FSB5 and metadata-only .bank)', () => {
  const ab = new ArrayBuffer(256);
  const bytes = new Uint8Array(ab);
  const view = new DataView(ab);
  writeAscii(bytes, 0, 'RIFF');
  view.setUint32(4, 248, true);
  writeAscii(bytes, 8, 'FEV ');
  writeAscii(bytes, 64, 'FSB5');
  view.setUint32(68, 1, true);
  view.setUint32(72, 16, true); // 16 tracks
  view.setUint32(76, 8, true);
  view.setUint32(80, 0, true);
  view.setUint32(84, 32, true);
  view.setUint32(88, 16, true); // FADPCM

  const res = sniffBuffer(ab, 'Master.bank', 90 * 1024 * 1024);
  assert.equal(res.recognized, true);
  assert.equal(res.engine, 'FMOD');
  assert.equal(res.format, 'FMOD Studio Bank (Embedded FSB5)');
  assert.equal(res.codec, 'FMOD FADPCM');
  assert.equal(res.streamCount, 16);
  assert.equal(res.meta.embeddedFsbOffset, 64);

  // Metadata-only Master.strings.bank without embedded FSB5
  const stringsBank = new Uint8Array(64);
  writeAscii(stringsBank, 0, 'RIFF');
  new DataView(stringsBank.buffer).setUint32(4, 56, true);
  writeAscii(stringsBank, 8, 'FEV ');
  const resMeta = sniffBuffer(stringsBank, 'Master.strings.bank', 64);
  assert.equal(resMeta.recognized, true);
  assert.equal(resMeta.engine, 'FMOD');
  assert.equal(resMeta.format, 'FMOD Studio Bank (.BANK)');
  assert.equal(resMeta.streamCount, null);
});

test('Wwise SoundBank (.bnk) BKHD + DIDX + HIRC chunk parsing (LE and BE)', () => {
  const ab = new ArrayBuffer(512);
  const bytes = new Uint8Array(ab);
  const view = new DataView(ab);
  // BKHD at 0 (payload 24 bytes -> next at 32)
  writeAscii(bytes, 0, 'BKHD');
  view.setUint32(4, 24, true);
  view.setUint32(8, 145, true); // bank version 145
  // DIDX at 32 (payload 10 * 12 = 120 bytes -> next at 160)
  writeAscii(bytes, 32, 'DIDX');
  view.setUint32(36, 10 * 12, true);
  // HIRC at 160 (payload 32 bytes, 42 objects)
  writeAscii(bytes, 160, 'HIRC');
  view.setUint32(164, 32, true);
  view.setUint32(168, 42, true);

  const res = sniffBuffer(ab, 'VO_Combat.bnk', 85 * 1024 * 1024);
  assert.equal(res.recognized, true);
  assert.equal(res.engine, 'Wwise');
  assert.equal(res.endianness, 'little');
  assert.equal(res.streamCount, 10);
  assert.equal(res.meta.bankVersion, 145);
  assert.equal(res.meta.hasDidx, true);
  assert.equal(res.meta.hasHirc, true);
  assert.equal(res.meta.hircObjectCount, 42);
  assert.deepEqual(res.meta.chunks, ['BKHD', 'DIDX', 'HIRC']);

  // Big-endian Wwise BNK (PS3 / Xbox 360)
  const beBuf = new ArrayBuffer(64);
  const beBytes = new Uint8Array(beBuf);
  const beView = new DataView(beBuf);
  writeAscii(beBytes, 0, 'BKHD');
  beView.setUint32(4, 24, false);
  beView.setUint32(8, 88, false);
  writeAscii(beBytes, 32, 'HIRC');
  beView.setUint32(36, 16, false);
  beView.setUint32(40, 7, false);

  const resBe = sniffBuffer(beBuf, 'PS3_Events.bnk', 4096);
  assert.equal(resBe.recognized, true);
  assert.equal(resBe.endianness, 'big');
  assert.equal(resBe.meta.bankVersion, 88);
  assert.equal(resBe.meta.hasHirc, true);
  assert.equal(resBe.meta.hircObjectCount, 7);
});

test('Wwise WEM RIFF (LE) and RIFX (BE) Vorbis / Opus decoding vs standard WAV', () => {
  const ab = new ArrayBuffer(64);
  const bytes = new Uint8Array(ab);
  const view = new DataView(ab);
  writeAscii(bytes, 0, 'RIFF');
  view.setUint32(4, 56, true);
  writeAscii(bytes, 8, 'WAVE');
  writeAscii(bytes, 12, 'fmt ');
  view.setUint32(16, 24, true);
  view.setUint16(20, 0xffff, true);
  view.setUint16(22, 2, true);
  view.setUint32(24, 48000, true);

  const res = sniffBuffer(ab, '123456789.wem', 14 * 1024 * 1024);
  assert.equal(res.recognized, true);
  assert.equal(res.engine, 'Wwise');
  assert.equal(res.codec, 'Wwise Vorbis');
  assert.equal(res.endianness, 'little');
  assert.equal(res.sampleRate, 48000);
  assert.equal(res.channels, 2);
  assert.equal(res.streamCount, 1);

  // Big-endian RIFX WEM
  const beAb = new ArrayBuffer(64);
  const beBytes = new Uint8Array(beAb);
  const beView = new DataView(beAb);
  writeAscii(beBytes, 0, 'RIFX');
  beView.setUint32(4, 56, false);
  writeAscii(beBytes, 8, 'WAVE');
  writeAscii(beBytes, 12, 'fmt ');
  beView.setUint32(16, 24, false);
  beView.setUint16(20, 0xffff, false);
  beView.setUint16(22, 2, false);
  beView.setUint32(24, 48000, false);

  const resBe = sniffBuffer(beAb, 'x360_theme.wem', 12 * 1024 * 1024);
  assert.equal(resBe.recognized, true);
  assert.equal(resBe.engine, 'Wwise');
  assert.equal(resBe.endianness, 'big');
  assert.equal(resBe.codec, 'Wwise Vorbis');
  assert.equal(resBe.sampleRate, 48000);
  assert.equal(resBe.channels, 2);

  // Standard PCM .wav must NOT be misclassified as proprietary Wwise WEM
  const wavAb = new ArrayBuffer(64);
  const wavBytes = new Uint8Array(wavAb);
  const wavView = new DataView(wavAb);
  writeAscii(wavBytes, 0, 'RIFF');
  wavView.setUint32(4, 56, true);
  writeAscii(wavBytes, 8, 'WAVE');
  writeAscii(wavBytes, 12, 'fmt ');
  wavView.setUint32(16, 16, true);
  wavView.setUint16(20, 0x0001, true);
  wavView.setUint16(22, 2, true);
  wavView.setUint32(24, 44100, true);
  assert.equal(sniffBuffer(wavAb, 'standard.wav', 64).recognized, false);
});

test('CRIWARE AFS2 (.awb) subsong count and structural validation guard', () => {
  const ab = new ArrayBuffer(32);
  const bytes = new Uint8Array(ab);
  const view = new DataView(ab);
  writeAscii(bytes, 0, 'AFS2');
  bytes[4] = 2; // version
  bytes[5] = 4; // offsetSize
  bytes[6] = 2; // idSize
  view.setUint32(8, 24, true);

  const res = sniffBuffer(ab, 'bgm_main.awb', 110 * 1024 * 1024);
  assert.equal(res.recognized, true);
  assert.equal(res.engine, 'CRIWARE');
  assert.equal(res.streamCount, 24);
  assert.equal(res.meta.afs2Version, 2);

  // Invalid offsetSize=0 rejected
  const bad = new ArrayBuffer(32);
  writeAscii(new Uint8Array(bad), 0, 'AFS2');
  new DataView(bad).setUint32(8, 24, true);
  assert.equal(sniffBuffer(bad, 'fake.awb', 32).recognized, false);
});

test('CRIWARE HCA plain + loop vs masked encrypted (ciph=56)', () => {
  const plainAb = new ArrayBuffer(64);
  const plainBytes = new Uint8Array(plainAb);
  const plainView = new DataView(plainAb);
  writeAscii(plainBytes, 0, 'HCA\0');
  plainBytes[4] = 2;
  plainBytes[5] = 0;
  plainView.setUint16(6, 48, false);
  writeAscii(plainBytes, 8, 'fmt\0');
  plainBytes[12] = 2;
  plainBytes[13] = 0;
  plainBytes[14] = 0xac;
  plainBytes[15] = 0x44; // 44100 Hz
  writeAscii(plainBytes, 24, 'loop');

  const rPlain = sniffBuffer(plainAb, 'town.hca', 8 * 1024 * 1024);
  assert.equal(rPlain.recognized, true);
  assert.equal(rPlain.engine, 'CRIWARE');
  assert.equal(rPlain.sampleRate, 44100);
  assert.equal(rPlain.channels, 2);
  assert.equal(rPlain.hasLoop, true);
  assert.equal(rPlain.encrypted, false);
  assert.equal(rPlain.meta.maskedHeader, false);

  const encAb = new ArrayBuffer(64);
  const encBytes = new Uint8Array(encAb);
  const encView = new DataView(encAb);
  encBytes[0] = 0x48 | 0x80;
  encBytes[1] = 0x43 | 0x80;
  encBytes[2] = 0x41 | 0x80;
  encBytes[3] = 0x00;
  encView.setUint16(6, 48, false);
  writeAscii(encBytes, 8, 'fmt\0');
  encBytes[12] = 2;
  encBytes[13] = 0;
  encBytes[14] = 0xbb;
  encBytes[15] = 0x80; // 48000 Hz
  writeAscii(encBytes, 24, 'ciph');
  encView.setUint16(28, 56, false);

  const rEnc = sniffBuffer(encAb, 'secret.hca', 65 * 1024 * 1024);
  assert.equal(rEnc.recognized, true);
  assert.equal(rEnc.engine, 'CRIWARE');
  assert.equal(rEnc.sampleRate, 48000);
  assert.equal(rEnc.channels, 2);
  assert.equal(rEnc.encrypted, true);
  assert.equal(rEnc.meta.maskedHeader, true);
  assert.equal(rEnc.unsupportedReason, 'encrypted_hca');
});

test('CRIWARE ADX valid header and false-positive guard', () => {
  const ab = new ArrayBuffer(36);
  const bytes = new Uint8Array(ab);
  const view = new DataView(ab);
  bytes[0] = 0x80;
  bytes[1] = 0x00;
  view.setUint16(2, 0x001c, false);
  bytes[7] = 2; // stereo
  view.setUint32(8, 44100, false);
  writeAscii(bytes, 0x001c - 2, '(c)CRI');

  const res = sniffBuffer(ab, 'title.adx', 4 * 1024 * 1024);
  assert.equal(res.recognized, true);
  assert.equal(res.engine, 'CRIWARE');
  assert.equal(res.codec, 'CRI ADX ADPCM');
  assert.equal(res.sampleRate, 44100);
  assert.equal(res.channels, 2);

  // Corrupt copyright tag must reject
  writeAscii(bytes, 0x001c - 2, 'NOPE!!');
  assert.equal(sniffBuffer(ab, 'not_adx.bin', 36).recognized, false);
});

test('Nintendo BFSTM, BCSTM, BRSTM, BWAV, NUS3AUDIO, and NUS3BANK headers', () => {
  // BFSTM (LE)
  const bfstmAb = new ArrayBuffer(128);
  const bfstmBytes = new Uint8Array(bfstmAb);
  const bfstmView = new DataView(bfstmAb);
  writeAscii(bfstmBytes, 0, 'FSTM');
  bfstmBytes[4] = 0xff;
  bfstmBytes[5] = 0xfe;
  bfstmView.setUint32(0x18, 0x40, true);
  writeAscii(bfstmBytes, 0x40, 'INFO');
  bfstmBytes[0x60] = 2; // DSP-ADPCM
  bfstmBytes[0x61] = 1; // loop
  bfstmBytes[0x62] = 2; // stereo
  bfstmView.setUint32(0x64, 48000, true);

  const rBfstm = sniffBuffer(bfstmAb, 'switch_boss.bfstm', 72 * 1024 * 1024);
  assert.equal(rBfstm.recognized, true);
  assert.equal(rBfstm.engine, 'Nintendo');
  assert.equal(rBfstm.endianness, 'little');
  assert.equal(rBfstm.codec, 'Nintendo DSP-ADPCM');
  assert.equal(rBfstm.hasLoop, true);
  assert.equal(rBfstm.sampleRate, 48000);
  assert.equal(rBfstm.channels, 2);

  // BCSTM (LE)
  const bcstmAb = new ArrayBuffer(128);
  const bcstmBytes = new Uint8Array(bcstmAb);
  const bcstmView = new DataView(bcstmAb);
  writeAscii(bcstmBytes, 0, 'CSTM');
  bcstmBytes[4] = 0xff;
  bcstmBytes[5] = 0xfe;
  bcstmView.setUint32(0x18, 0x40, true);
  writeAscii(bcstmBytes, 0x40, 'INFO');
  bcstmBytes[0x60] = 3; // IMA-ADPCM
  bcstmBytes[0x61] = 0;
  bcstmBytes[0x62] = 2;
  bcstmView.setUint32(0x64, 32000, true);

  const rBcstm = sniffBuffer(bcstmAb, '3ds_field.bcstm', 6 * 1024 * 1024);
  assert.equal(rBcstm.recognized, true);
  assert.equal(rBcstm.codec, 'IMA-ADPCM');
  assert.equal(rBcstm.sampleRate, 32000);
  assert.equal(rBcstm.hasLoop, false);

  // BRSTM (BE)
  const brstmAb = new ArrayBuffer(128);
  const brstmBytes = new Uint8Array(brstmAb);
  const brstmView = new DataView(brstmAb);
  writeAscii(brstmBytes, 0, 'RSTM');
  brstmBytes[4] = 0xfe;
  brstmBytes[5] = 0xff;
  brstmView.setUint32(0x10, 0x40, false);
  writeAscii(brstmBytes, 0x40, 'HEAD');
  brstmBytes[0x60] = 2; // DSP-ADPCM
  brstmBytes[0x61] = 1; // loop
  brstmBytes[0x62] = 2;
  brstmView.setUint16(0x64, 32000, false);

  const rBrstm = sniffBuffer(brstmAb, 'wii_galaxy.brstm', 9 * 1024 * 1024);
  assert.equal(rBrstm.recognized, true);
  assert.equal(rBrstm.endianness, 'big');
  assert.equal(rBrstm.codec, 'Nintendo DSP-ADPCM');
  assert.equal(rBrstm.sampleRate, 32000);
  assert.equal(rBrstm.hasLoop, true);

  // BWAV (LE Switch EPD)
  const bwavAb = new ArrayBuffer(0x60);
  const bwavBytes = new Uint8Array(bwavAb);
  const bwavView = new DataView(bwavAb);
  writeAscii(bwavBytes, 0, 'BWAV');
  bwavBytes[4] = 0xff;
  bwavBytes[5] = 0xfe;
  bwavView.setUint16(0x06, 1, true);
  bwavView.setUint16(0x0e, 2, true); // stereo
  bwavView.setUint16(0x10, 1, true); // DSP-ADPCM
  bwavView.setUint32(0x14, 48000, true); // 48 kHz
  bwavView.setUint32(0x3c, 96000, true); // loopEnd
  bwavView.setUint32(0x40, 12000, true); // loopStart

  const rBwav = sniffBuffer(bwavAb, 'totk_shrine.bwav', 2 * 1024 * 1024);
  assert.equal(rBwav.recognized, true);
  assert.equal(rBwav.engine, 'Nintendo');
  assert.equal(rBwav.codec, 'Nintendo DSP-ADPCM');
  assert.equal(rBwav.channels, 2);
  assert.equal(rBwav.sampleRate, 48000);
  assert.equal(rBwav.hasLoop, true);

  // NUS3AUDIO with INDX track count
  const nusAudio = new ArrayBuffer(32);
  const nusABytes = new Uint8Array(nusAudio);
  const nusAView = new DataView(nusAudio);
  writeAscii(nusABytes, 0, 'NUS3');
  writeAscii(nusABytes, 8, 'AUDI');
  writeAscii(nusABytes, 12, 'INDX');
  nusAView.setUint32(16, 4, true);
  nusAView.setUint32(20, 14, true);

  const rNusA = sniffBuffer(nusAudio, 'bgm_stage.nus3audio', 4 * 1024 * 1024);
  assert.equal(rNusA.recognized, true);
  assert.equal(rNusA.engine, 'Nintendo');
  assert.equal(rNusA.format, 'Nintendo NUS3AUDIO Container');
  assert.equal(rNusA.streamCount, 14);

  // NUS3BANK
  const nusBank = new ArrayBuffer(32);
  const nusBBytes = new Uint8Array(nusBank);
  writeAscii(nusBBytes, 0, 'NUS3');
  writeAscii(nusBBytes, 8, 'BANK');
  const rNusB = sniffBuffer(nusBank, 'snd_bgm.nus3bank', 64 * 1024 * 1024);
  assert.equal(rNusB.recognized, true);
  assert.equal(rNusB.engine, 'Nintendo');
  assert.equal(rNusB.format, 'Nintendo NUS3BANK Sound Bank');
});

test('Microsoft XACT Wave Bank (.xwb) LE and BE entry counts', () => {
  const ab = new ArrayBuffer(128);
  const bytes = new Uint8Array(ab);
  const view = new DataView(ab);
  writeAscii(bytes, 0, 'WBND');
  view.setUint32(4, 46, true); // version
  view.setUint32(8, 44, true); // headerVersion
  view.setUint32(12, 64, true); // BANKDATA offset
  view.setUint32(68, 19, true); // dwEntryCount

  const res = sniffBuffer(ab, 'Wave Bank.xwb', 60 * 1024 * 1024);
  assert.equal(res.recognized, true);
  assert.equal(res.engine, 'XACT');
  assert.equal(res.endianness, 'little');
  assert.equal(res.streamCount, 19);
  assert.equal(res.meta.xwbVersion, 46);

  const beAb = new ArrayBuffer(128);
  const beBytes = new Uint8Array(beAb);
  const beView = new DataView(beAb);
  writeAscii(beBytes, 0, 'DNBW');
  beView.setUint32(4, 45, false);
  beView.setUint32(8, 43, false);
  beView.setUint32(12, 64, false);
  beView.setUint32(68, 8, false);

  const resBe = sniffBuffer(beAb, 'X360.xwb', 20 * 1024 * 1024);
  assert.equal(resBe.recognized, true);
  assert.equal(resBe.endianness, 'big');
  assert.equal(resBe.streamCount, 8);
});

test('Valve Source VPK vs Sony PS2 VPK disambiguation', () => {
  const valveAb = new ArrayBuffer(16);
  const valveBytes = new Uint8Array(valveAb);
  const valveView = new DataView(valveAb);
  valveBytes[0] = 0x34;
  valveBytes[1] = 0x12;
  valveBytes[2] = 0xaa;
  valveBytes[3] = 0x55;
  valveView.setUint32(4, 2, true);
  valveView.setUint32(8, 4096, true);

  const res = sniffBuffer(valveAb, 'pak01_dir.vpk', 80 * 1024 * 1024);
  assert.equal(res.recognized, true);
  assert.equal(res.isValveVpk, true);
  assert.equal(res.unsupportedReason, 'valve_source_vpk');
  assert.equal(res.meta.vpkVersion, 2);

  const sonyBytes = new Uint8Array(16);
  writeAscii(sonyBytes, 0, 'VPK ');
  const resSony = sniffBuffer(sonyBytes, 'ps2_track.vpk', 5 * 1024 * 1024);
  assert.equal(resSony.recognized, true);
  assert.equal(resSony.isValveVpk, false);
  assert.equal(resSony.engine, 'Sony PS2');
});

test('Truncated buffers, Uint8Array non-zero byteOffset slices, and browser sniffFile helper', async () => {
  assert.equal(sniffBuffer(new ArrayBuffer(0), 'empty.fsb', 0).recognized, false);
  assert.equal(sniffBuffer(new ArrayBuffer(3), 'tiny.fsb', 3).recognized, false);

  const corrupt = new ArrayBuffer(64);
  writeAscii(new Uint8Array(corrupt), 0, 'FSB5');
  new DataView(corrupt).setUint32(8, 0xffffffff, true);
  assert.equal(sniffBuffer(corrupt, 'corrupt.fsb', 64).recognized, false);

  // Non-zero byteOffset Uint8Array subarray
  const padded = new Uint8Array(128);
  const view = new DataView(padded.buffer, 16, 64);
  writeAscii(padded, 16, 'FSB5');
  view.setUint32(4, 1, true);
  view.setUint32(8, 7, true);
  view.setUint32(24, 17, true); // Opus
  const sub = padded.subarray(16, 80);
  const subRes = sniffBuffer(sub, 'sliced.fsb');
  assert.equal(subRes.recognized, true);
  assert.equal(subRes.codec, 'Opus');
  assert.equal(subRes.streamCount, 7);

  // Browser File/Blob-like object with slice() capped to 64 KB
  const big = new Uint8Array(DEFAULT_SNIFF_BYTES + 4096);
  writeAscii(big, 0, 'AFS2');
  big[4] = 2;
  big[5] = 4;
  big[6] = 2;
  new DataView(big.buffer).setUint32(8, 12, true);
  let requestedSliceEnd = 0;
  const fakeFile = {
    name: 'huge.awb',
    size: big.length,
    slice(start, end) {
      requestedSliceEnd = end;
      return {
        async arrayBuffer() {
          return big.buffer.slice(start, end);
        },
      };
    },
  };
  const fileRes = await sniffFile(fakeFile);
  assert.equal(requestedSliceEnd, DEFAULT_SNIFF_BYTES);
  assert.equal(fileRes.recognized, true);
  assert.equal(fileRes.streamCount, 12);
  assert.equal(isGameAudioExtension('master.bank'), true);
  assert.equal(isGameAudioExtension('readme.txt'), false);
});

test('bin/game-audio-inspect.mjs reads only 64 KB via fs.open + read and formats JSON/human/markdown', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gas-cli-v2-'));
  try {
    const bigFsb = path.join(tmpDir, 'boss_music.fsb');
    const buf = new Uint8Array(150000); // > 64 KB
    const v = new DataView(buf.buffer);
    writeAscii(buf, 0, 'FSB5');
    v.setUint32(4, 1, true);
    v.setUint32(8, 3, true);
    v.setUint32(12, 24, true); // sampleHeaderSize
    v.setUint32(16, 0, true);
    v.setUint32(20, 100000, true);
    v.setUint32(24, 15, true); // Vorbis
    v.setUint32(60, (9 << 1) | (1 << 5), true); // 48 kHz stereo
    fs.writeFileSync(bigFsb, buf);

    const inspected = await inspectFile(bigFsb);
    assert.equal(inspected.bytes_inspected, 65536);
    assert.equal(inspected.file_size, 150000);
    assert.equal(inspected.header.codec, 'FMOD Vorbis');
    assert.equal(inspected.header.sampleRate, 48000);
    assert.equal(inspected.header.channels, 2);

    const cliBin = path.join(ROOT, 'bin', 'game-audio-inspect.mjs');

    const jsonOut = execFileSync(process.execPath, [cliBin, bigFsb, '--json'], { encoding: 'utf8' });
    const parsed = JSON.parse(jsonOut);
    assert.equal(parsed.length, 1);
    assert.equal(parsed[0].bytes_inspected, 65536);
    assert.equal(parsed[0].header.streamCount, 3);

    const humanOut = execFileSync(process.execPath, [cliBin, bigFsb], { encoding: 'utf8' });
    assert.match(humanOut, /FMOD Sound Bank v5/);
    assert.match(humanOut, /rate=48000 Hz/);
    assert.match(humanOut, /65536 bytes/);

    const mdOut = execFileSync(process.execPath, [cliBin, bigFsb, '--markdown'], { encoding: 'utf8' });
    assert.match(mdOut, /\| File \| Container \| Engine \|/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
