import test from 'node:test';
import assert from 'node:assert/strict';
import { createBackgroundHarness } from '../helpers/chrome-mock.mjs';
import { createFleetConsoleServer } from '../../fleet-console/server.mjs';

test('Zero-Trust Endpoint Lockdown enforces maximum isolation, resists non-GPO release when GPO-locked, and filters audit feed', async () => {
  const harness = await createBackgroundHarness({
    initialLocal: {
      settings: {
        dlpEnforcementMode: 'audit',
        cspMode: 'standard',
        referrerSanitizeMode: 'cross_origin_strip',
        webRtcPolicyMode: 'default_public_interface_only',
        uploadPasteDlp: false
      }
    }
  });

  // 1. Engage manual SOC Lockdown
  const lockRes = await harness.sendMessage({
    action: 'setEndpointLockdown',
    active: true,
    reason: 'Containment drill triggered by SOC'
  });
  assert.equal(lockRes.success, true);
  assert.equal(lockRes.lockdown.active, true);
  assert.equal(harness.getWebRtcPolicy(), 'disable_non_proxied_udp');

  // 2. Verify effective settings & locked keys reflect full Lockdown overlay
  const eff = await harness.sendMessage({ action: 'getEffectiveSettings' });
  assert.equal(eff.settings.strictLockdownMode, true);
  assert.equal(eff.settings.webRtcPolicyMode, 'disable_non_proxied_udp');
  assert.equal(eff.settings.cspMode, 'strict');
  assert.equal(eff.settings.referrerSanitizeMode, 'strict_all_strip');
  assert.equal(eff.settings.dlpEnforcementMode, 'block');
  assert.equal(eff.settings.uploadPasteDlp, true);
  assert.ok(eff.lockedKeys.includes('cspMode'));
  assert.ok(eff.lockedKeys.includes('whitelistedDomains'));

  // 3. DNR rules include strict Trusted Types CSP
  await new Promise((r) => setTimeout(r, 80));
  const cspRule = harness.getDynamicRules().find((r) => r.id === 2100);
  assert.ok(cspRule, 'Expected dynamic CSP rule 2100');
  assert.match(cspRule.action.responseHeaders[0].value, /require-trusted-types-for/);

  // 4. Filterable audit feed + support bundle reflect lockdown event and state
  const feedRes = await harness.sendMessage({ action: 'getAuditFeed', category: 'lockdown', limit: 10 });
  assert.equal(feedRes.filteredCount, 1);
  assert.equal(feedRes.events[0].action, 'lockdown_engaged');

  const bundleRes = await harness.sendMessage({ action: 'generateSanitizedSupportBundle' });
  assert.equal(bundleRes.bundle.lockdown.active, true);

  // 5. Release lockdown succeeds cleanly when not managed-enforced
  const releaseRes = await harness.sendMessage({
    action: 'setEndpointLockdown',
    active: false,
    reason: 'Drill cleared'
  });
  assert.equal(releaseRes.success, true);
  assert.equal(releaseRes.lockdown.active, false);

  // 6. Managed GPO strictLockdownMode: true blocks local lockdown release
  harness.managedStore.strictLockdownMode = true;
  const blockedRelease = await harness.sendMessage({
    action: 'setEndpointLockdown',
    active: false
  });
  assert.equal(blockedRelease.success, false);
  assert.match(blockedRelease.error, /Enterprise GPO\/MDM/);
});

test('Auto-Quarantine Lockdown engages automatically on audit integrity breach and streams risk telemetry to Fleet Console', async () => {
  const consoleApp = createFleetConsoleServer({ authToken: 'lockdown-fleet-token' });
  const addr = await consoleApp.listen(0, '127.0.0.1');
  const ingestUrl = `http://127.0.0.1:${addr.port}/api/v1/ingest`;

  try {
    const harness = await createBackgroundHarness({
      fetchHandler: (url, init) => fetch(url, init),
      initialLocal: {
        settings: {
          autoLockdownOnCriticalThreat: true,
          postureMonitoring: true,
          siemForwarding: true,
          streamPostureToSiem: true,
          siemEndpoint: ingestUrl,
          siemAuthHeader: 'Bearer lockdown-fleet-token',
          siemFormat: 'ecs_json',
          cspMode: 'standard',
          webRtcPolicyMode: 'default_public_interface_only'
        },
        // Deliberately tampered audit entry hash to trigger integrity breach
        auditLog: [
          {
            sequence: 0,
            id: 'tampered_1',
            timestamp: '2026-12-19T00:00:00.000Z',
            domain: 'evil.example',
            category: 'formDlp',
            action: 'tamper_test',
            details: 'tampered block',
            prevHash: '0'.repeat(64),
            entryHash: 'f'.repeat(64)
          }
        ]
      }
    });

    const hb = await harness.sendMessage({ action: 'runPostureHeartbeatNow', triggerSiem: true });
    assert.equal(hb.report.auditChainIntegrity.valid, false);
    assert.equal(hb.report.lockdownActive, true);
    assert.ok(hb.report.riskScore >= 45, 'Tampered chain posture risk score must escalate');
    assert.equal(hb.report.webRtcSocketPolicy, 'disable_non_proxied_udp');
    assert.equal(harness.getWebRtcPolicy(), 'disable_non_proxied_udp');

    // Verify Fleet Console summary reflects lockedDown endpoint count and elevated riskScore
    const summaryRes = await fetch(`http://127.0.0.1:${addr.port}/api/v1/fleet/summary`);
    const summary = await summaryRes.json();
    assert.equal(summary.counts.lockedDown, 1);
    assert.equal(summary.counts.tamperedAuditChains, 1);
    assert.equal(summary.endpoints[0].lockdownActive, true);
    assert.ok(summary.endpoints[0].riskScore >= 45);
  } finally {
    await consoleApp.close();
  }
});
