import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createBackgroundHarness } from '../helpers/chrome-mock.mjs';
import { canonicalizeJson, createFleetConsoleServer } from '../../fleet-console/server.mjs';

test('Signed Fleet Policy Sync pulls from Fleet Console, verifies ECDSA P-256 + pinned JWK, applies settings & DNR, and redacts URL in support bundle', async () => {
  const consoleApp = createFleetConsoleServer({ authToken: 'fleet-test-secret' });
  const addr = await consoleApp.listen(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // 1. Fetch root public key from /api/v1/policy/public-key
    const pkRes = await fetch(`${baseUrl}/api/v1/policy/public-key`);
    assert.equal(pkRes.status, 200);
    const pkInfo = await pkRes.json();
    assert.equal(pkInfo.algorithm, 'ECDSA-P256-SHA256');
    assert.equal(pkInfo.publicKeyJwk.kty, 'EC');
    assert.equal(pkInfo.publicKeyJwk.crv, 'P-256');

    // 2. Publish an updated enterprise baseline policy on the Fleet Console
    const pubRes = await fetch(`${baseUrl}/api/v1/policy`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer fleet-test-secret'
      },
      body: JSON.stringify({
        note: 'Hardened Shadow-AI + Strict CSP',
        policy: {
          blockedNavigationDomains: ['shadow-llm.untrusted.example'],
          blockedScriptDomains: ['tracker.bad-sdk.example'],
          cspMode: 'strict',
          webRtcPolicyMode: 'disable_non_proxied_udp',
          dlpCustomPatterns: ['FLEET-SECRET-[0-9]{4}'],
          // Verify dangerous bootstrap/secret keys cannot be injected remotely
          siemAuthHeader: 'Bearer OVERWRITE_ATTEMPT',
          fleetPolicySync: false
        }
      })
    });
    assert.equal(pubRes.status, 200);
    const published = await pubRes.json();
    assert.equal(published.revision, 2);

    // 3. Connect background service worker harness to live HTTP Fleet Console
    const harness = await createBackgroundHarness({
      fetchHandler: (url, init) => fetch(url, init)
    });

    const syncRes = await harness.sendMessage({
      action: 'syncFleetPolicyNow',
      url: `${baseUrl}/api/v1/policy?token=sensitive-query-param`,
      pinnedJwk: JSON.stringify(pkInfo.publicKeyJwk),
      persistConfig: true
    });

    assert.equal(syncRes.success, true);
    assert.equal(syncRes.status, 'verified');
    assert.equal(syncRes.snapshot.keyId, pkInfo.keyId);
    assert.equal(syncRes.snapshot.revision, 2);
    assert.equal(syncRes.snapshot.policy.cspMode, 'strict');
    assert.equal(syncRes.snapshot.policy.siemAuthHeader, undefined, 'siemAuthHeader must be stripped by sanitizer');
    assert.equal(syncRes.snapshot.policy.fleetPolicySync, undefined, 'fleetPolicySync bootstrap toggle must not be remote-overwritable');

    // 4. Effective settings reflect verified fleet policy while local remains preserved underneath
    const effRes = await harness.sendMessage({ action: 'getEffectiveSettings' });
    assert.equal(effRes.settings.cspMode, 'strict');
    assert.equal(effRes.settings.webRtcPolicyMode, 'disable_non_proxied_udp');
    assert.ok(effRes.settings.blockedNavigationDomains.includes('shadow-llm.untrusted.example'));
    assert.ok(effRes.fleetKeys.includes('cspMode'));
    assert.ok(effRes.lockedKeys.includes('cspMode'));

    // 5. Dynamic DNR rules reflect the fleet-pushed domains + alarm scheduled
    await new Promise((r) => setTimeout(r, 80));
    const dnrRules = harness.getDynamicRules();
    assert.ok(
      dnrRules.some((r) => r.condition?.urlFilter === '||shadow-llm.untrusted.example^'),
      'Synced Shadow-AI blocklist must compile into active DNR rules'
    );
    assert.ok(
      dnrRules.some((r) => r.condition?.urlFilter === '||tracker.bad-sdk.example^'),
      'Synced script blocklist must compile into active DNR rules'
    );
    assert.ok(
      harness.alarmsCreated.some((a) => a.name === 'browseclean_fleet_policy_sync'),
      'chrome.alarms must schedule browseclean_fleet_policy_sync after sync config persisted'
    );

    // 6. Diagnostics & Sanitized Support Bundle preserve status while stripping fleetPolicyUrl path/query
    const diag = await harness.sendMessage({ action: 'getFleetSyncDiagnostics' });
    assert.equal(diag.enabled, true);
    assert.equal(diag.hasPinnedKey, true);
    assert.equal(diag.state.lastStatus, 'verified');

    const bundleRes = await harness.sendMessage({ action: 'generateSanitizedSupportBundle' });
    const rawBundle = JSON.stringify(bundleRes.bundle);
    assert.ok(!rawBundle.includes('sensitive-query-param'), 'fleetPolicyUrl query string must be redacted in support bundle');
    assert.equal(bundleRes.bundle.policy.settings.fleetPolicyUrl, `${baseUrl}/[REDACTED_PATH]`);
    assert.equal(bundleRes.bundle.fleetPolicySync.state.lastStatus, 'verified');
  } finally {
    await consoleApp.close();
  }
});

test('Signed Fleet Policy Sync fails closed on tampered payloads, untrusted keys, rollback timestamps, and non-HTTPS URLs', async () => {
  const consoleApp = createFleetConsoleServer();
  const addr = await consoleApp.listen(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const pkRes = await fetch(`${baseUrl}/api/v1/policy/public-key`);
    const pkInfo = await pkRes.json();
    const validRes = await fetch(`${baseUrl}/api/v1/policy`);
    const validSnapshot = await validRes.json();

    // Generate an unrelated rogue ECDSA P-256 keypair to simulate MITM / untrusted pin
    const rogueKp = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const rogueJwk = rogueKp.publicKey.export({ format: 'jwk' });

    // A. Reject tampered policy content while keeping prior verified settings untouched
    let servedPayload = structuredClone(validSnapshot);
    const harness = await createBackgroundHarness({
      fetchHandler: async () => ({
        ok: true,
        status: 200,
        json: async () => structuredClone(servedPayload)
      })
    });

    const okFirst = await harness.sendMessage({
      action: 'syncFleetPolicyNow',
      url: 'https://fleet.corp.internal/api/v1/policy',
      pinnedJwk: JSON.stringify(pkInfo.publicKeyJwk),
      persistConfig: true
    });
    assert.equal(okFirst.success, true);

    // Tamper policy after signing
    servedPayload = structuredClone(validSnapshot);
    servedPayload.policy.blockWebRtcLeak = false;
    const tamperedRes = await harness.sendMessage({
      action: 'syncFleetPolicyNow',
      url: 'https://fleet.corp.internal/api/v1/policy',
      pinnedJwk: JSON.stringify(pkInfo.publicKeyJwk)
    });
    assert.equal(tamperedRes.success, false);
    assert.equal(tamperedRes.status, 'rejected');
    assert.match(tamperedRes.error, /integrity mismatch/i);

    // Tamper policy + hash (invalid ECDSA signature)
    servedPayload = structuredClone(validSnapshot);
    servedPayload.policy.blockWebRtcLeak = false;
    servedPayload.policyHash = crypto.createHash('sha256').update(canonicalizeJson(servedPayload.policy)).digest('hex');
    const badSigRes = await harness.sendMessage({
      action: 'syncFleetPolicyNow',
      url: 'https://fleet.corp.internal/api/v1/policy',
      pinnedJwk: JSON.stringify(pkInfo.publicKeyJwk)
    });
    assert.equal(badSigRes.success, false);
    assert.equal(badSigRes.status, 'rejected');
    assert.match(badSigRes.error, /signature verification FAILED/i);

    // Ensure previous verified policy stayed protected
    const effAfterAttack = await harness.sendMessage({ action: 'getEffectiveSettings' });
    assert.equal(effAfterAttack.settings.blockWebRtcLeak, true);

    // B. Reject untrusted signer when pinned JWK differs from payload signer
    servedPayload = structuredClone(validSnapshot);
    const wrongPinRes = await harness.sendMessage({
      action: 'syncFleetPolicyNow',
      url: 'https://fleet.corp.internal/api/v1/policy',
      pinnedJwk: JSON.stringify(rogueJwk)
    });
    assert.equal(wrongPinRes.success, false);
    assert.equal(wrongPinRes.status, 'rejected');
    assert.match(wrongPinRes.error, /does not match pinned/i);

    // C. Reject downgrade replay with older timestamp properly signed by trusted key
    const staleDate = new Date(Date.parse(validSnapshot.signedAt) - 600_000).toISOString();
    servedPayload = consoleApp.signPolicySnapshot({ blockWebRtcLeak: true }, 'Old policy');
    servedPayload.signedAt = staleDate;
    const rollbackRes = await harness.sendMessage({
      action: 'syncFleetPolicyNow',
      url: 'https://fleet.corp.internal/api/v1/policy',
      pinnedJwk: JSON.stringify(pkInfo.publicKeyJwk)
    });
    assert.equal(rollbackRes.success, false);
    assert.equal(rollbackRes.status, 'rejected');
    assert.match(rollbackRes.error, /Rollback rejected/i);

    // D. Reject insecure non-HTTPS remote URL
    const insecureUrlRes = await harness.sendMessage({
      action: 'syncFleetPolicyNow',
      url: 'http://fleet.evil.example/api/v1/policy',
      pinnedJwk: JSON.stringify(pkInfo.publicKeyJwk)
    });
    assert.equal(insecureUrlRes.success, false);
    assert.equal(insecureUrlRes.status, 'error');
    assert.match(insecureUrlRes.error, /HTTPS is required/i);
  } finally {
    await consoleApp.close();
  }
});
