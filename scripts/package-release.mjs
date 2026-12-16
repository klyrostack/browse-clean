import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DIST_DIR = path.join(ROOT, 'dist');

export const RUNTIME_FILES = [
  'manifest.json',
  'managed_schema.json',
  'background.js',
  'engine.js',
  'main_world.js',
  'cleaner.css',
  'options.html',
  'options.css',
  'options.js',
  'popup.html',
  'popup.css',
  'popup.js',
  'LICENSE',
  '_locales/en/messages.json',
  'icons/icon16.png',
  'icons/icon32.png',
  'icons/icon48.png',
  'icons/icon128.png'
];

// Deterministic DOS timestamp (2026-01-01 00:00:00) for reproducible builds
const FIXED_DOS_TIME = 0x0000;
const FIXED_DOS_DATE = ((2026 - 1980) << 9) | (1 << 5) | 1;

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function buildDeterministicZip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name.replace(/\\/g, '/'), 'utf8');
    const rawBuf = entry.data;
    const deflated = zlib.deflateRawSync(rawBuf, { level: 9 });
    const useDeflate = deflated.length < rawBuf.length;
    const method = useDeflate ? 8 : 0;
    const compBuf = useDeflate ? deflated : rawBuf;
    const crc = crc32(rawBuf);

    // Local file header (30 bytes + filename)
    const localHdr = Buffer.alloc(30);
    localHdr.writeUInt32LE(0x04034b50, 0);
    localHdr.writeUInt16LE(20, 4); // version needed
    localHdr.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    localHdr.writeUInt16LE(method, 8);
    localHdr.writeUInt16LE(FIXED_DOS_TIME, 10);
    localHdr.writeUInt16LE(FIXED_DOS_DATE, 12);
    localHdr.writeUInt32LE(crc, 14);
    localHdr.writeUInt32LE(compBuf.length, 18);
    localHdr.writeUInt32LE(rawBuf.length, 22);
    localHdr.writeUInt16LE(nameBuf.length, 26);
    localHdr.writeUInt16LE(0, 28);

    localParts.push(localHdr, nameBuf, compBuf);

    // Central directory header (46 bytes + filename)
    const cdHdr = Buffer.alloc(46);
    cdHdr.writeUInt32LE(0x02014b50, 0);
    cdHdr.writeUInt16LE(0x0314, 4); // UNIX + v2.0
    cdHdr.writeUInt16LE(20, 6);
    cdHdr.writeUInt16LE(0x0800, 8);
    cdHdr.writeUInt16LE(method, 10);
    cdHdr.writeUInt16LE(FIXED_DOS_TIME, 12);
    cdHdr.writeUInt16LE(FIXED_DOS_DATE, 14);
    cdHdr.writeUInt32LE(crc, 16);
    cdHdr.writeUInt32LE(compBuf.length, 20);
    cdHdr.writeUInt32LE(rawBuf.length, 24);
    cdHdr.writeUInt16LE(nameBuf.length, 28);
    cdHdr.writeUInt16LE(0, 30);
    cdHdr.writeUInt16LE(0, 32);
    cdHdr.writeUInt16LE(0, 34);
    cdHdr.writeUInt16LE(0, 36);
    cdHdr.writeUInt32LE((0o100644 << 16) >>> 0, 38); // regular file rw-r--r--
    cdHdr.writeUInt32LE(offset, 42);

    centralParts.push(cdHdr, nameBuf);
    offset += localHdr.length + nameBuf.length + compBuf.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

export function collectRuntimeEntries(manifestOverrides = null) {
  return RUNTIME_FILES.slice()
    .sort()
    .map((rel) => {
      const abs = path.join(ROOT, rel);
      if (!fs.existsSync(abs)) {
        throw new Error(`Missing runtime release asset: ${rel}`);
      }
      if (rel === 'manifest.json' && manifestOverrides) {
        const parsed = JSON.parse(fs.readFileSync(abs, 'utf8'));
        const merged = Object.assign({}, parsed, manifestOverrides);
        return {
          name: rel,
          data: Buffer.from(JSON.stringify(merged, null, 2) + '\n', 'utf8')
        };
      }
      return {
        name: rel,
        data: fs.readFileSync(abs)
      };
    });
}

const isCliRun = path.resolve(process.argv[1] || '') === fileURLToPath(import.meta.url);
if (isCliRun) {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8'));
  const zipEntries = collectRuntimeEntries();

  const zipBuffer = buildDeterministicZip(zipEntries);
  const sha256 = crypto.createHash('sha256').update(zipBuffer).digest('hex');

  fs.mkdirSync(DIST_DIR, { recursive: true });
  const zipFilename = `browseclean-v${manifest.version}.zip`;
  const zipPath = path.join(DIST_DIR, zipFilename);
  const shaPath = path.join(DIST_DIR, `browseclean-v${manifest.version}.sha256`);

  fs.writeFileSync(zipPath, zipBuffer);
  fs.writeFileSync(shaPath, `${sha256}  ${zipFilename}\n`, 'utf8');

  console.log(`Built ${path.relative(ROOT, zipPath)} (${zipEntries.length} files, ${zipBuffer.length} bytes, sha256=${sha256})`);
}
