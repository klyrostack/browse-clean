import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { createBackgroundHarness } from '../helpers/chrome-mock.mjs';

test('DNR domain normalization sanitizes URLs, wildcards, ports, and rejects invalid inputs', async () => {
  const { sandbox } = await createBackgroundHarness();
  const { normalizeDnrDomain, normalizeDomainList } = sandbox;

  assert.equal(normalizeDnrDomain('https://*.Tracker.Example.COM:8443/path?a=1.'), 'tracker.example.com');
  assert.equal(normalizeDnrDomain('CHATGPT.COM/chat'), 'chatgpt.com');
  assert.equal(normalizeDnrDomain('not a domain!'), '');
  assert.equal(normalizeDnrDomain(''), '');

  const normalized = Array.from(normalizeDomainList(['https://a.com', 'a.com', 'b.com', 'bad host', 'c.com'], 2));
  assert.deepEqual(normalized, ['a.com', 'b.com']);
});

test('DNR rule compiler builds built-in, custom script/nav blocks, dynamic CSP, and cross-site header rules', async () => {
  const { sandbox, getDynamicRules } = await createBackgroundHarness();
  const { syncDeclarativeSupplyChainRules, computeExpectedDnrRuleIds } = sandbox;

  const settings = {
    declarativeSupplyChain: true,
    dynamicCspHardening: true,
    cspMode: 'strict',
    stripCrossSiteHeaders: true,
    referrerSanitizeMode: 'cross_origin_strip',
    whitelistedDomains: ['intranet.corp'],
    blockedScriptDomains: ['evil-tracker.net'],
    blockedNavigationDomains: ['shadow-ai.example'],
    cspExemptDomains: ['legacy-sso.corp']
  };

  syncDeclarativeSupplyChainRules(settings, settings.whitelistedDomains, false);
  await new Promise((r) => setTimeout(r, 40));

  const rules = getDynamicRules();
  const ids = rules.map((r) => r.id).sort((a, b) => a - b);
  const expectedIds = Array.from(computeExpectedDnrRuleIds(settings)).sort((a, b) => a - b);
  assert.deepEqual(ids, expectedIds);

  const cspRule = rules.find((r) => r.id === 2100);
  assert.ok(cspRule, 'Dynamic CSP rule #2100 must be compiled');
  assert.equal(cspRule.action.type, 'modifyHeaders');
  assert.match(cspRule.action.responseHeaders[0].value, /require-trusted-types-for 'script'/);
  assert.ok(cspRule.condition.excludedRequestDomains.includes('legacy-sso.corp'));

  const customScript = rules.find((r) => r.id === 3000);
  assert.equal(customScript.condition.urlFilter, '||evil-tracker.net^');

  const customNav = rules.find((r) => r.id === 4000);
  assert.equal(customNav.condition.urlFilter, '||shadow-ai.example^');
  assert.ok(customNav.condition.resourceTypes.includes('main_frame'));

  const headerReqRule = rules.find((r) => r.id === 2201);
  assert.equal(headerReqRule.condition.domainType, 'thirdParty');
  assert.ok(headerReqRule.action.requestHeaders.some((h) => h.header === 'Referer'));
});

test('Audit hash chain detects tampering and broken links while verifying intact logs', async () => {
  const { sendMessage, localStore, sandbox } = await createBackgroundHarness();

  await sendMessage({
    action: 'recordAuditLog',
    entry: { domain: 'app.example', category: 'formDlp', action: 'paste_secret_blocked', details: 'OpenAI API Key' }
  });
  await sendMessage({
    action: 'recordAuditLog',
    entry: { domain: 'mail.example', category: 'phishing', action: 'punycode_blocked', details: 'xn--pple-43d.com' }
  });

  assert.equal(localStore.auditLog.length, 2);
  const intact = await sandbox.verifyAuditLogChain(localStore.auditLog);
  assert.equal(intact.valid, true);
  assert.equal(intact.chainLength, 2);

  // Tamper entry details in newest block
  const tamperedContentLog = structuredClone(localStore.auditLog);
  tamperedContentLog[0].details = 'Modified by attacker';
  const tamperedCheck = await sandbox.verifyAuditLogChain(tamperedContentLog);
  assert.equal(tamperedCheck.valid, false);
  assert.match(tamperedCheck.reason, /Tampered content/i);

  // Break prevHash link on newest block
  const brokenLinkLog = structuredClone(localStore.auditLog);
  brokenLinkLog[0].prevHash = 'deadbeef';
  const brokenCheck = await sandbox.verifyAuditLogChain(brokenLinkLog);
  assert.equal(brokenCheck.valid, false);
  assert.match(brokenCheck.reason, /Broken chain link/i);
});

test('ECDSA P-256 keys stay non-extractable in IndexedDB, migrate legacy keys, and verify exported packages', async () => {
  const legacyKp = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const legacyStorage = {
    attestationKeypair: {
      keyId: 'legacy-key-id',
      createdAt: '2026-01-01T00:00:00.000Z',
      publicKeyJwk: await webcrypto.subtle.exportKey('jwk', legacyKp.publicKey),
      privateKeyJwk: await webcrypto.subtle.exportKey('jwk', legacyKp.privateKey)
    }
  };

  const harness = await createBackgroundHarness({ initialLocal: legacyStorage });
  const pkgRes = await harness.sendMessage({ action: 'generateCompliancePackage' });

  assert.ok(pkgRes.package?.attestation?.signature, 'Compliance export must include signature');
  assert.equal(harness.localStore.attestationKeypair, undefined, 'Legacy privateKeyJwk storage entry must be deleted');
  assert.equal(harness.localStore.attestationPublicMeta?.privateKeyJwk, undefined);

  const idbRecord = harness.idbMock._databases.get('browseclean_crypto')?.stores.get('keys')?.get('attestationKeypair');
  assert.ok(idbRecord?.privateKey, 'Private CryptoKey must reside in IndexedDB');
  assert.equal(idbRecord.privateKey.extractable, false, 'Private key must be non-extractable');

  // Verify ECDSA signature directly using exported publicKeyJwk
  const { attestation, ...unsigned } = pkgRes.package;
  const canonical = harness.sandbox.canonicalizeJson(unsigned);
  const pubKey = await webcrypto.subtle.importKey(
    'jwk',
    attestation.publicKeyJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify']
  );
  const sigBytes = Buffer.from(attestation.signature, 'base64');
  const verified = await webcrypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    pubKey,
    sigBytes,
    new TextEncoder().encode(canonical)
  );
  assert.equal(verified, true);

  // Rotate keypair produces a fresh keyId and remains non-extractable
  const rotated = await harness.sendMessage({ action: 'rotateAttestationKeypair' });
  assert.equal(rotated.rotated, true);
  assert.notEqual(rotated.keyId, 'legacy-key-id');

  // Reset wipes IndexedDB key record
  await harness.sendMessage({ action: 'resetCryptoKeystore' });
  const afterReset = harness.idbMock._databases.get('browseclean_crypto')?.stores.get('keys')?.get('attestationKeypair');
  assert.equal(afterReset, undefined);
});

test('SIEM formatters (ECS, CEF, RFC5424), HTTPS enforcement, and persistent siemPendingQueue flush', async () => {
  let rejectRequests = true;
  const harness = await createBackgroundHarness({
    initialLocal: {
      settings: {
        siemForwarding: true,
        siemEndpoint: 'https://siem.example.corp/events',
        siemBatchSize: 1
      }
    },
    fetchHandler: async () => (rejectRequests ? { ok: false, status: 503, statusText: 'Unavailable' } : { ok: true, status: 200, statusText: 'OK' })
  });

  // Format serializers
  const sampleEntry = {
    id: 'evt-1',
    sequence: 7,
    timestamp: '2026-12-13T10:00:00.000Z',
    domain: 'evil|host.example',
    category: 'formDlp',
    action: 'paste_secret_blocked',
    details: 'Detected = token [v1]',
    prevHash: 'aaaa',
    entryHash: 'bbbb'
  };

  const ecs = harness.sandbox.formatAsEcs(sampleEntry);
  assert.equal(ecs.event.module, 'endpoint_shield');
  assert.equal(ecs.service.name, 'browseclean');
  assert.equal(ecs.event.risk_score, 90);
  assert.equal(ecs.url.domain, 'evil|host.example');

  const cef = harness.sandbox.formatAsCef(sampleEntry);
  assert.match(cef, /^CEF:0\|BrowseClean\|EndpointShield\|/);
  assert.ok(cef.includes('Detected \\= token [v1]'));

  const rfc = harness.sandbox.formatAsRfc5424(sampleEntry);
  assert.match(rfc, /^<83>1 2026-12-13T10:00:00\.000Z endpoint\.browser BrowseClean shield SEC-FORMDLP/);
  assert.ok(rfc.includes('Detected = token [v1]'));

  // HTTPS validation
  const badHttp = await harness.sendMessage({ action: 'testSiemConnection', endpoint: 'http://siem.example.corp/events' });
  assert.equal(badHttp.success, false);
  assert.match(badHttp.error, /https/i);

  assert.equal(harness.sandbox.validateSiemEndpoint('http://localhost:8088/events').valid, true);
  assert.equal(harness.sandbox.validateSiemEndpoint('http://127.0.0.1:8088/events').valid, true);

  // Queue persists on 503 failure, then drains when retry alarm fires after recovery
  await harness.sendMessage({
    action: 'recordAuditLog',
    entry: { domain: 'ai.example', category: 'formDlp', action: 'upload_blocked', details: 'PEM key' }
  });
  await new Promise((r) => setTimeout(r, 60));

  assert.ok(Array.isArray(harness.localStore.siemPendingQueue) && harness.localStore.siemPendingQueue.length > 0);
  assert.ok(harness.alarmsCreated.some((a) => a.name === 'browseclean_siem_retry'));

  rejectRequests = false;
  await harness.triggerAlarm('browseclean_siem_retry');
  assert.equal((harness.localStore.siemPendingQueue || []).length, 0);
});

test('Posture heartbeat detects and auto-heals DNR, WebRTC, and managed override drift', async () => {
  const harness = await createBackgroundHarness({
    initialManaged: {
      blockWebRtcLeak: true,
      webRtcPolicyMode: 'default_public_interface_only',
      declarativeSupplyChain: true,
      autoHealDrift: true,
      forcedLockedSettings: ['blockWebRtcLeak', 'declarativeSupplyChain']
    },
    initialLocal: {
      settings: {
        blockWebRtcLeak: false, // managed override drift!
        declarativeSupplyChain: true,
        autoHealDrift: true
      }
    }
  });

  // Simulate runtime drift AFTER extension boot completed
  harness.setDynamicRules([]);
  harness.setWebRtcPolicy('default');

  const res = await harness.sendMessage({ action: 'runPostureHeartbeatNow', triggerSiem: false });
  assert.ok(res.report, 'Posture heartbeat must return report');
  assert.equal(res.report.status, 'healed');
  assert.ok(res.report.driftsHealed.includes('dnr_rule_drift'));
  assert.ok(res.report.driftsHealed.includes('webrtc_socket_drift'));
  assert.ok(res.report.driftsHealed.includes('managed_policy_override_drift'));
  assert.equal(harness.getWebRtcPolicy(), 'default_public_interface_only');
  assert.ok(harness.getDynamicRules().length >= 10);
});
