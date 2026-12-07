#!/usr/bin/env node
/**
 * Zero-dependency CLI for inspecting game audio headers by reading ONLY the first 64 KB
 * of each file via fs.open() + read().
 *
 * Usage:
 *   game-audio-inspect <file_or_dir> [...] [--json] [--markdown] [--no-recursive] [--bytes 65536]
 *
 * MIT Licensed - https://github.com/PeakProductivity/game-audio-signatures
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import { READ_LIMIT, detectBuffer, formatMarkdown } from '../js/index.mjs';
import { MAX_SNIFF_BYTES, sniffBuffer } from '../src/sniffer.js';

function formatBytes(num) {
  const n = Number(num) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

/**
 * Open a file and read ONLY the first `readLimit` bytes (default 64 KB).
 */
export async function inspectFile(filePath, readLimit = READ_LIMIT) {
  const stat = await fs.stat(filePath);
  const cappedLimit = Math.max(64, Math.min(Number(readLimit) || READ_LIMIT, MAX_SNIFF_BYTES));
  const toRead = Math.min(stat.size, cappedLimit);
  const buf = new Uint8Array(toRead);

  const fh = await fs.open(filePath, 'r');
  let bytesRead = 0;
  try {
    if (toRead > 0) {
      const readRes = await fh.read(buf, 0, toRead, 0);
      bytesRead = readRes.bytesRead;
    }
  } finally {
    await fh.close();
  }

  const slice = buf.subarray(0, bytesRead);
  const sig = detectBuffer(slice, String(filePath));
  const header = sniffBuffer(slice, String(filePath), stat.size);

  return {
    ...sig,
    file_size: stat.size,
    bytes_inspected: bytesRead,
    header: {
      recognized: header.recognized,
      engine: header.engine,
      format: header.format,
      codec: header.codec,
      endianness: header.endianness,
      streamCount: header.streamCount,
      sampleRate: header.sampleRate,
      channels: header.channels,
      hasLoop: header.hasLoop,
      sampleNames: header.sampleNames,
      encrypted: header.encrypted,
      isValveVpk: header.isValveVpk,
      unsupportedReason: header.unsupportedReason,
      meta: header.meta,
    },
  };
}

export async function inspectPath(targetPath, options = {}) {
  const { recursive = true, readLimit = READ_LIMIT } = options;
  const stat = await fs.stat(targetPath);

  if (stat.isFile()) {
    return [await inspectFile(targetPath, readLimit)];
  }
  if (!stat.isDirectory()) {
    throw new Error(`Unsupported path type: ${targetPath}`);
  }

  const results = [];
  async function walk(dir) {
    const entries = await fs.readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isFile()) {
        results.push(await inspectFile(full, readLimit));
      } else if (entry.isDirectory() && recursive) {
        await walk(full);
      }
    }
  }
  await walk(targetPath);
  return results;
}

export function formatHumanSummary(results) {
  return results
    .map((res) => {
      const h = res.header || {};
      const audioLabel =
        res.is_audio === true ? 'yes' : res.is_audio === false ? 'NO (not audio)' : 'unknown';
      const lines = [
        `File:       ${res.file || '<buffer>'}`,
        `Size:       ${formatBytes(res.file_size)} (read ${formatBytes(res.bytes_inspected)} / ${res.bytes_inspected} bytes)`,
        `Container:  ${res.name} [${res.id}]`,
        `Engine:     ${res.engine}`,
        `Audio:      ${audioLabel}`,
        `Magic Hex:  ${res.first_bytes_hex}`,
      ];

      const specParts = [];
      if (h.codec || res.details?.codec) specParts.push(`codec=${h.codec || res.details.codec}`);
      if (h.streamCount !== null && h.streamCount !== undefined) {
        specParts.push(`streams=${h.streamCount}`);
      } else if (res.details?.subsongs !== undefined) {
        specParts.push(`streams=${res.details.subsongs}`);
      }
      if (h.sampleRate) specParts.push(`rate=${h.sampleRate} Hz`);
      if (h.channels) specParts.push(`channels=${h.channels}`);
      if (h.endianness || res.details?.endianness) {
        specParts.push(`endian=${h.endianness || res.details.endianness}`);
      }
      if (h.hasLoop) specParts.push('loop=yes');
      if (specParts.length > 0) {
        lines.push(`Header:     ${specParts.join(', ')}`);
      }

      if (Array.isArray(h.sampleNames) && h.sampleNames.length > 0) {
        lines.push(`Samples:    ${h.sampleNames.join(', ')}`);
      }
      if (h.meta && Array.isArray(h.meta.chunks) && h.meta.chunks.length > 0) {
        lines.push(`Chunks:     ${h.meta.chunks.join(', ')}`);
      }
      if (h.encrypted) {
        lines.push('Warning:    Encrypted stream detected (requires matching game decryption key).');
      }
      if (h.isValveVpk) {
        lines.push('Warning:    Valve Source VPK archive (not audio). Unpack with VPKEdit/GCFScape first.');
      }
      if (res.recommended_tool) lines.push(`Tool:       ${res.recommended_tool}`);
      if (res.suggested_inspect_cmd) lines.push(`Inspect:    ${res.suggested_inspect_cmd}`);
      if (res.suggested_extract_cmd) lines.push(`Extract:    ${res.suggested_extract_cmd}`);
      lines.push(`Notes:      ${res.notes}`);
      return lines.join('\n');
    })
    .join('\n\n');
}

function printUsage() {
  console.log(
    [
      'game-audio-inspect - Inspect game audio binary headers (reads only the first 64 KB)',
      '',
      'Usage:',
      '  game-audio-inspect <file_or_dir> [...] [options]',
      '',
      'Options:',
      '  --json            Output machine-readable JSON array',
      '  --markdown        Output GitHub-flavored Markdown table',
      '  --no-recursive    Do not recurse into subdirectories',
      '  --bytes <N>       Override header slice limit in bytes (default: 65536, max: 524288)',
      '  -h, --help        Show this help message',
    ].join('\n'),
  );
}

export async function runCli(argv) {
  const flags = { json: false, markdown: false, recursive: true, readLimit: READ_LIMIT, help: false };
  const targets = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--json') flags.json = true;
    else if (arg === '--markdown') flags.markdown = true;
    else if (arg === '--no-recursive') flags.recursive = false;
    else if (arg === '--bytes') {
      const next = Number(argv[i + 1]);
      if (!Number.isFinite(next) || next < 64) {
        console.error('Error: --bytes expects an integer >= 64');
        return 1;
      }
      flags.readLimit = Math.floor(next);
      i += 1;
    } else if (arg === '-h' || arg === '--help') flags.help = true;
    else targets.push(arg);
  }

  if (flags.help || targets.length === 0) {
    printUsage();
    return flags.help ? 0 : 1;
  }

  const results = [];
  for (const target of targets) {
    try {
      const scanned = await inspectPath(target, {
        recursive: flags.recursive,
        readLimit: flags.readLimit,
      });
      results.push(...scanned);
    } catch (err) {
      console.error(`Error: ${err.message}`);
      return 2;
    }
  }

  if (flags.json) {
    console.log(JSON.stringify(results, null, 2));
  } else if (flags.markdown) {
    console.log(formatMarkdown(results));
  } else {
    console.log(formatHumanSummary(results));
  }
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const exitCode = await runCli(process.argv.slice(2));
  process.exit(exitCode);
}
