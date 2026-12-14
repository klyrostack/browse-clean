import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { buildDeterministicZip, collectRuntimeEntries } from './package-release.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DEFAULT_DIST_DIR = path.join(ROOT, 'dist');
const DEFAULT_UPDATE_BASE = 'https://extensions.browseclean.internal/enterprise';

function encodeVarint(value) {
  const bytes = [];
  let v = value >>> 0;
  while (v >= 0x80) {
    bytes.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  bytes.push(v);
  return Buffer.from(bytes);
}

function encodeLengthDelimitedField(fieldNumber, payload) {
  const tag = encodeVarint((fieldNumber << 3) | 2);
  const len = encodeVarint(payload.length);
  return Buffer.concat([tag, len, payload]);
}

export function deriveCrxIdAndExtensionId(spkiDer) {
  const crxId = crypto.createHash('sha256').update(spkiDer).digest().subarray(0, 16);
  let extensionId = '';
  for (let i = 0; i < crxId.length; i++) {
    const byte = crxId[i];
    extensionId += String.fromCharCode(97 + ((byte >> 4) & 0x0f));
    extensionId += String.fromCharCode(97 + (byte & 0x0f));
  }
  return { crxId, extensionId };
}

export function buildCrx3Package(zipBuffer, privateKey, publicKey) {
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const { crxId, extensionId } = deriveCrxIdAndExtensionId(spkiDer);

  // SignedData message: field 1 (crx_id)
  const signedHeaderData = encodeLengthDelimitedField(1, crxId);

  // Chromium CRX3 signature input: "CRX3 SignedData\x00" + uint32LE(signedHeaderData.length) + signedHeaderData + zipBuffer
  const prefix = Buffer.from('CRX3 SignedData\x00', 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32LE(signedHeaderData.length, 0);
  const toSign = Buffer.concat([prefix, lenBuf, signedHeaderData, zipBuffer]);

  const signature = crypto.sign('sha256', toSign, privateKey);

  // AsymmetricKeyProof: field 1 public_key, field 2 signature
  const keyProof = Buffer.concat([
    encodeLengthDelimitedField(1, spkiDer),
    encodeLengthDelimitedField(2, signature)
  ]);

  // CrxFileHeader: field 2 sha256_with_rsa, field 10000 signed_header_data
  const crxFileHeader = Buffer.concat([
    encodeLengthDelimitedField(2, keyProof),
    encodeLengthDelimitedField(10000, signedHeaderData)
  ]);

  const magic = Buffer.from('Cr24', 'ascii');
  const versionBuf = Buffer.alloc(4);
  versionBuf.writeUInt32LE(3, 0);
  const headerSizeBuf = Buffer.alloc(4);
  headerSizeBuf.writeUInt32LE(crxFileHeader.length, 0);

  return {
    crxBuffer: Buffer.concat([magic, versionBuf, headerSizeBuf, crxFileHeader, zipBuffer]),
    extensionId,
    spkiBase64: spkiDer.toString('base64')
  };
}

export function escapeXml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function buildUpdateManifestXml({ extensionId, version, minimumChromeVersion, codebaseUrl, crxSha256 }) {
  return [
    "<?xml version='1.0' encoding='UTF-8'?>",
    "<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>",
    `  <app appid='${escapeXml(extensionId)}'>`,
    `    <updatecheck codebase='${escapeXml(codebaseUrl)}' version='${escapeXml(version)}' prodversionmin='${escapeXml(minimumChromeVersion || '109')}' hash_sha256='${escapeXml(crxSha256)}' />`,
    '  </app>',
    '</gupdate>',
    ''
  ].join('\n');
}

export function packageEnterpriseArtifacts(options = {}) {
  const outDir = options.outDir || DEFAULT_DIST_DIR;
  const updateBaseUrl = (options.updateBaseUrl || process.env.BROWSECLEAN_UPDATE_BASE || DEFAULT_UPDATE_BASE).replace(/\/+$/, '');
  const updateManifestUrl = options.updateManifestUrl || `${updateBaseUrl}/update_manifest.xml`;

  let privateKey;
  let publicKey;
  let keySource = 'ephemeral-ci';

  const pemPath = options.keyPemPath || process.env.BROWSECLEAN_CRX_KEY_PEM;
  if (pemPath) {
    const pem = fs.readFileSync(path.resolve(ROOT, pemPath), 'utf8');
    privateKey = crypto.createPrivateKey(pem);
    publicKey = crypto.createPublicKey(privateKey);
    keySource = pemPath;
  } else {
    const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    privateKey = kp.privateKey;
    publicKey = kp.publicKey;
  }

  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const spkiBase64 = spkiDer.toString('base64');
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8'));

  const entries = collectRuntimeEntries({
    key: spkiBase64,
    update_url: updateManifestUrl
  });
  const enterpriseZip = buildDeterministicZip(entries);
  const { crxBuffer, extensionId } = buildCrx3Package(enterpriseZip, privateKey, publicKey);

  const crxFilename = `browseclean-enterprise-v${manifest.version}.crx`;
  const crxSha256 = crypto.createHash('sha256').update(crxBuffer).digest('hex');
  const codebaseUrl = `${updateBaseUrl}/${crxFilename}`;

  const updateXml = buildUpdateManifestXml({
    extensionId,
    version: manifest.version,
    minimumChromeVersion: manifest.minimum_chrome_version || '109',
    codebaseUrl,
    crxSha256
  });

  const meta = {
    extensionId,
    version: manifest.version,
    minimumChromeVersion: manifest.minimum_chrome_version || '109',
    crxFile: crxFilename,
    crxSha256,
    updateUrl: updateManifestUrl,
    codebaseUrl,
    keySource,
    manifestKey: spkiBase64
  };

  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, crxFilename), crxBuffer);
  fs.writeFileSync(path.join(outDir, `${crxFilename}.sha256`), `${crxSha256}  ${crxFilename}\n`, 'utf8');
  fs.writeFileSync(path.join(outDir, 'update_manifest.xml'), updateXml, 'utf8');
  fs.writeFileSync(path.join(outDir, 'browseclean-enterprise-meta.json'), JSON.stringify(meta, null, 2) + '\n', 'utf8');

  return meta;
}

const isCliRun = path.resolve(process.argv[1] || '') === fileURLToPath(import.meta.url);
if (isCliRun) {
  const args = process.argv.slice(2);
  const opts = {};
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--key' && args[i + 1]) opts.keyPemPath = args[++i];
    else if (args[i] === '--update-base' && args[i + 1]) opts.updateBaseUrl = args[++i];
    else if (args[i] === '--out-dir' && args[i + 1]) opts.outDir = path.resolve(args[++i]);
  }
  const meta = packageEnterpriseArtifacts(opts);
  console.log(
    `Built dist/${meta.crxFile} (CRX3, extId=${meta.extensionId}, sha256=${meta.crxSha256}) + dist/update_manifest.xml`
  );
}
