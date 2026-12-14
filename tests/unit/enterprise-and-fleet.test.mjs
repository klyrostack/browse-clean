import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import crypto, { webcrypto } from 'node:crypto';
import { REPO_ROOT } from '../helpers/chrome-mock.mjs';
import {
  buildCrx3Package,
  buildUpdateManifestXml,
  deriveCrxIdAndExtensionId,
  packageEnterpriseArtifacts
} from '../../scripts/package-enterprise.mjs';
import { canonicalizeJson, createFleetConsoleServer } from '../../fleet-console/server.mjs';

function readVarint(buf, offset) {
  let result = 0;
  let shift = 0;
  let pos = offset;
  while (pos < buf.length) {
    const b = buf[pos++];
    result |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) break;
    shift += 7;
  }
  return { value: result >>> 0, nextOffset: pos };
}

test('Enterprise packager generates valid signed CRX3, deterministic Extension ID, and update_manifest.xml', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bc-crx3-test-'));
  try {
    const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pemPath = path.join(tmpDir, 'test-enterprise.pem');
    fs.writeFileSync(pemPath, kp.privateKey.export({ type: 'pkcs8', format: 'pem' }), 'utf8');

    const spkiDer = kp.publicKey.export({ type: 'spki', format: 'der' });
    const expected = deriveCrxIdAndExtensionId(spkiDer);
    assert.match(expected.extensionId, /^[a-p]{32}$/);

    const meta = packageEnterpriseArtifacts({
      outDir: tmpDir,
      keyPemPath: pemPath,
      updateBaseUrl: 'https://intranet.corp/extensions'
    });

    assert.equal(meta.extensionId, expected.extensionId);
    assert.equal(meta.version, '1.2.0');
    assert.equal(meta.minimumChromeVersion, '109');

    const crxBytes = fs.readFileSync(path.join(tmpDir, meta.crxFile));
    assert.equal(crxBytes.subarray(0, 4).toString('ascii'), 'Cr24');
    assert.equal(crxBytes.readUInt32LE(4), 3);
    const hdrSize = crxBytes.readUInt32LE(8);
    const hdrBuf = crxBytes.subarray(12, 12 + hdrSize);
    const zipBuf = crxBytes.subarray(12 + hdrSize);
    assert.equal(zipBuf.subarray(0, 4).readUInt32LE(0), 0x04034b50, 'Embedded payload must start with ZIP PK header');

    // Parse CrxFileHeader protobuf fields: field 2 (AsymmetricKeyProof), field 10000 (signed_header_data)
    let pos = 0;
    let proofPubKey = null;
    let proofSig = null;
    let signedHeaderData = null;

    while (pos < hdrBuf.length) {
      const tagRes = readVarint(hdrBuf, pos);
      pos = tagRes.nextOffset;
      const fieldNum = tagRes.value >>> 3;
      const lenRes = readVarint(hdrBuf, pos);
      pos = lenRes.nextOffset;
      const fieldData = hdrBuf.subarray(pos, pos + lenRes.value);
      pos += lenRes.value;

      if (fieldNum === 2) {
        let subPos = 0;
        while (subPos < fieldData.length) {
          const subTag = readVarint(fieldData, subPos);
          subPos = subTag.nextOffset;
          const subNum = subTag.value >>> 3;
          const subLen = readVarint(fieldData, subPos);
          subPos = subLen.nextOffset;
          const val = fieldData.subarray(subPos, subPos + subLen.value);
          subPos += subLen.value;
          if (subNum === 1) proofPubKey = val;
          if (subNum === 2) proofSig = val;
        }
      } else if (fieldNum === 10000) {
        signedHeaderData = fieldData;
      }
    }

    assert.ok(proofPubKey && proofSig && signedHeaderData, 'CRX3 header must contain proof and signed_header_data');
    assert.equal(Buffer.compare(proofPubKey, spkiDer), 0);

    // Cryptographically verify CRX3 RSA-SHA256 proof against ("CRX3 SignedData\x00" + len + signedHeaderData + zipBuf)
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32LE(signedHeaderData.length, 0);
    const verifyInput = Buffer.concat([Buffer.from('CRX3 SignedData\x00', 'ascii'), lenBuf, signedHeaderData, zipBuf]);
    const sigOk = crypto.verify('sha256', verifyInput, kp.publicKey, proofSig);
    assert.equal(sigOk, true, 'CRX3 RSA-SHA256 signature must verify');

    const xml = fs.readFileSync(path.join(tmpDir, 'update_manifest.xml'), 'utf8');
    assert.match(xml, new RegExp(`appid='${meta.extensionId}'`));
    assert.match(xml, new RegExp(`hash_sha256='${meta.crxSha256}'`));
    assert.match(xml, /prodversionmin='109'/);

    // Direct helper sanity check
    const rawCrx = buildCrx3Package(zipBuf, kp.privateKey, kp.publicKey);
    assert.equal(rawCrx.extensionId, meta.extensionId);
    const sampleXml = buildUpdateManifestXml({
      extensionId: meta.extensionId,
      version: '1.2.0',
      minimumChromeVersion: '109',
      codebaseUrl: 'https://intranet.corp/app.crx',
      crxSha256: 'abc'
    });
    assert.ok(sampleXml.includes('<gupdate'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Options UI exports valid macOS .mobileconfig plist, Linux 3rdparty JSON, and update_manifest.xml', async () => {
  const optionsCode = fs.readFileSync(path.join(REPO_ROOT, 'options.js'), 'utf8');
  const optionsHtml = fs.readFileSync(path.join(REPO_ROOT, 'options.html'), 'utf8');

  const elements = new Map();
  function makeEl(id, tag = 'div') {
    return {
      id,
      tagName: tag.toUpperCase(),
      value: '',
      checked: false,
      disabled: false,
      hidden: id === 'pamPassphraseModal' || id === 'pamModalError',
      style: {},
      className: '',
      textContent: '',
      download: '',
      href: '',
      classList: { add: () => {}, remove: () => {}, contains: () => false },
      children: [],
      listeners: {},
      addEventListener(t, fn) {
        if (!this.listeners[t]) this.listeners[t] = [];
        this.listeners[t].push(fn);
      },
      removeEventListener() {},
      dispatchEvent(ev) { (this.listeners[ev.type] || []).forEach((fn) => fn(ev)); },
      click() { this.dispatchEvent({ type: 'click', target: this }); },
      remove() {},
      focus() {},
      appendChild(c) { this.children.push(c); return c; },
      replaceChildren(...nodes) { this.children = [...nodes]; }
    };
  }

  let m;
  const idRe = /id="([^"]+)"/g;
  while ((m = idRe.exec(optionsHtml)) !== null) {
    elements.set(m[1], makeEl(m[1]));
  }

  const downloads = [];
  const fakeAnchor = makeEl('dl', 'a');
  fakeAnchor.click = () => {
    downloads.push({ filename: fakeAnchor.download, blobUrl: fakeAnchor.href });
  };

  const blobPayloads = new Map();
  let blobSeq = 0;

  const sandbox = {
    window: null,
    document: {
      hidden: false,
      body: makeEl('body', 'body'),
      listeners: {},
      getElementById: (id) => elements.get(id) || null,
      querySelectorAll: () => [],
      querySelector: () => null,
      createElement: (tag) => (tag === 'a' ? fakeAnchor : makeEl('', tag)),
      createTextNode: (t) => ({ nodeType: 3, textContent: t }),
      addEventListener(t, fn) {
        if (!this.listeners[t]) this.listeners[t] = [];
        this.listeners[t].push(fn);
      },
      removeEventListener() {},
      dispatchEvent(ev) { (this.listeners[ev.type] || []).forEach((fn) => fn(ev)); }
    },
    location: { hostname: 'ext.local', origin: 'chrome-extension://ext.local', reload: () => {} },
    Blob: function (parts) {
      this._text = parts.join('');
    },
    URL: {
      createObjectURL: (blob) => {
        const u = `blob:test/${++blobSeq}`;
        blobPayloads.set(u, blob._text);
        return u;
      },
      revokeObjectURL: () => {}
    },
    chrome: {
      runtime: {
        lastError: null,
        getManifest: () => ({ version: '1.2.0', minimum_chrome_version: '109' }),
        sendMessage: (msg, cb) => {
          if (!cb) return;
          if (msg.action === 'getEffectiveSettings') {
            cb({
              settings: {
                dlpCustomPatterns: ['SECRET&<TAG>'],
                blockedNavigationDomains: ['shadow-ai.example']
              },
              managedKeys: [],
              lockedKeys: []
            });
          } else if (msg.action === 'getEnterpriseDiagnostics') {
            cb({
              extensionId: 'abcdefghijklmnopabcdefghijklmnop',
              isManaged: false,
              lockedKeys: [],
              totalSchemaKeys: 42,
              policyHash: 'abc123',
              webRtcPolicy: 'default_public_interface_only',
              schemaKeys: ['blockWebRtcLeak', 'dlpCustomPatterns', 'blockedNavigationDomains', 'siemBatchSize']
            });
          } else {
            cb({ ok: true, verification: { valid: true, chainLength: 0 }, stats: {}, recent: [], rules: [], activeRuleCount: 0 });
          }
        }
      },
      storage: { local: { get: (_k, cb) => cb({}), set: (_o, cb) => { if (cb) cb(); } } },
      tabs: { query: (_q, cb) => cb([]), sendMessage: (_id, _m, cb) => { if (cb) cb({}); } }
    },
    navigator: {},
    crypto: webcrypto,
    TextEncoder,
    TextDecoder,
    confirm: () => true,
    alert: () => {},
    setTimeout,
    clearTimeout,
    setInterval: () => 1,
    clearInterval: () => {},
    console
  };
  sandbox.window = sandbox;

  vm.runInNewContext(optionsCode, sandbox);
  sandbox.document.dispatchEvent({ type: 'DOMContentLoaded' });
  await new Promise((r) => setTimeout(r, 40));

  elements.get('downloadMacMobileconfigBtn').click();
  elements.get('downloadLinuxPolicyJsonBtn').click();
  elements.get('downloadUpdateXmlBtn').click();
  await new Promise((r) => setTimeout(r, 40));

  assert.equal(downloads.length, 3);

  const macXml = blobPayloads.get(downloads[0].blobUrl);
  assert.equal(downloads[0].filename, 'browseclean-macos-policy-abcdefghijklmnopabcdefghijklmnop.mobileconfig');
  assert.ok(macXml.includes('<!DOCTYPE plist'));
  assert.ok(macXml.includes('<string>com.google.Chrome.extensions.abcdefghijklmnopabcdefghijklmnop</string>'));
  assert.ok(macXml.includes('<string>SECRET&amp;&lt;TAG&gt;</string>'), 'XML special characters must be escaped cleanly');

  const linuxJson = JSON.parse(blobPayloads.get(downloads[1].blobUrl));
  assert.equal(downloads[1].filename, 'browseclean-linux-managed-policy-abcdefghijklmnopabcdefghijklmnop.json');
  assert.equal(linuxJson['3rdparty'].extensions.abcdefghijklmnopabcdefghijklmnop.blockWebRtcLeak, true);
  assert.deepEqual(linuxJson['3rdparty'].extensions.abcdefghijklmnopabcdefghijklmnop.dlpCustomPatterns, ['SECRET&<TAG>']);

  const updateXml = blobPayloads.get(downloads[2].blobUrl);
  assert.equal(downloads[2].filename, 'update_manifest.xml');
  assert.ok(updateXml.includes("appid='abcdefghijklmnopabcdefghijklmnop'"));
  assert.ok(updateXml.includes("version='1.2.0'"));
  assert.ok(updateXml.includes("prodversionmin='109'"));
});

test('Central Fleet Console ingests posture NDJSON, enforces token auth, and publishes ECDSA-signed policies', async () => {
  const consoleApp = createFleetConsoleServer({ authToken: 'super-secret-fleet-token' });
  const addr = await consoleApp.listen(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // Unauthenticated ingest rejected
    const unauth = await fetch(`${baseUrl}/api/v1/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-ndjson' },
      body: '{}'
    });
    assert.equal(unauth.status, 401);

    // Authenticated NDJSON batch ingest with posture heartbeat + drift alert
    const ndjson = [
      JSON.stringify({
        '@timestamp': '2026-12-14T16:30:00.000Z',
        host: { name: 'macbook-sec-01' },
        posture: {
          extensionId: 'ext-aaa',
          extensionVersion: '1.2.0',
          status: 'healthy',
          policyHash: '1111222233334444',
          dnrRuleCount: 15,
          expectedDnrRuleCount: 15,
          webRtcSocketPolicy: 'default_public_interface_only',
          pamLockStatus: { enabled: true },
          auditChainIntegrity: { valid: true, chainLength: 4 },
          driftsDetected: [],
          driftsHealed: []
        }
      }),
      JSON.stringify({
        '@timestamp': '2026-12-14T16:31:00.000Z',
        host: { name: 'linux-dev-02' },
        posture: {
          extensionId: 'ext-bbb',
          extensionVersion: '1.2.0',
          status: 'drift_detected',
          policyHash: '9999888877776666',
          dnrRuleCount: 2,
          expectedDnrRuleCount: 15,
          webRtcSocketPolicy: 'default',
          pamLockStatus: { enabled: false },
          auditChainIntegrity: { valid: true, chainLength: 1 },
          driftsDetected: [{ type: 'dnr_rule_drift', details: 'Missing 13 rules' }],
          driftsHealed: []
        }
      })
    ].join('\n');

    const ingestRes = await fetch(`${baseUrl}/api/v1/ingest`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-ndjson',
        Authorization: 'Bearer super-secret-fleet-token'
      },
      body: ndjson
    });
    assert.equal(ingestRes.status, 202);
    const ingestJson = await ingestRes.json();
    assert.equal(ingestJson.accepted, 2);
    assert.equal(ingestJson.endpointsTracked, 2);

    // Summary reflects aggregated counts and drift alert
    const summaryRes = await fetch(`${baseUrl}/api/v1/fleet/summary`);
    const summary = await summaryRes.json();
    assert.equal(summary.counts.totalEndpoints, 2);
    assert.equal(summary.counts.healthy, 1);
    assert.equal(summary.counts.drifted, 1);
    assert.equal(summary.recentAlerts.length, 1);
    assert.match(summary.recentAlerts[0].message, /dnr_rule_drift/);

    // Publish and cryptographically verify ECDSA P-256 signed policy
    const pubRes = await fetch(`${baseUrl}/api/v1/policy`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer super-secret-fleet-token'
      },
      body: JSON.stringify({
        note: 'Enforce strict Shadow-AI block',
        policy: { blockedNavigationDomains: ['unapproved-ai.example'], uploadPasteDlp: true }
      })
    });
    assert.equal(pubRes.status, 200);
    const signed = await pubRes.json();
    assert.equal(signed.attestation.algorithm, 'ECDSA-P256-SHA256');

    const { attestation, ...unsigned } = signed;
    const pubKey = await webcrypto.subtle.importKey(
      'jwk',
      attestation.publicKeyJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const sigValid = await webcrypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      pubKey,
      Buffer.from(attestation.signature, 'base64'),
      new TextEncoder().encode(canonicalizeJson(unsigned))
    );
    assert.equal(sigValid, true, 'Published fleet policy signature must verify offline');

    // Dashboard serves HTML & strict CSP
    const uiRes = await fetch(`${baseUrl}/`);
    assert.equal(uiRes.status, 200);
    assert.match(uiRes.headers.get('content-security-policy') || '', /object-src 'none'/);
    assert.ok((await uiRes.text()).includes('BrowseClean Central Fleet Console'));
  } finally {
    await consoleApp.close();
  }
});
