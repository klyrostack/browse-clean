import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { REPO_ROOT, createBackgroundHarness } from '../helpers/chrome-mock.mjs';

test('Sanitized Support Bundle strips secrets, browsing audit trail, and custom patterns while retaining diagnostics', async () => {
  const harness = await createBackgroundHarness({
    initialLocal: {
      settings: {
        siemForwarding: true,
        siemEndpoint: 'https://siem.corp.internal:8443/collector/ingest?token=secret-qs',
        siemAuthHeader: 'Bearer TOP_SECRET_SIEM_TOKEN_999',
        dlpCustomPatterns: ['CONFIDENTIAL-PROJECT-[0-9]{4}'],
        whitelistedDomains: ['secret-intranet.corp'],
        blockedScriptDomains: ['tracker.bad.example'],
        blockedNavigationDomains: ['unapproved-ai.example'],
        cspExemptDomains: ['legacy.corp'],
        customSelectors: [{ domain: 'internal.app', selector: '.banner' }],
        webAuthnAdminLock: true
      },
      pamPassphraseHash: '0123456789abcdef',
      pamPassphraseSalt: 'fedcba9876543210',
      webAuthnCredential: {
        id: 'hw-cred-01',
        rawIdHex: 'abcd',
        publicKeySpkiB64: 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE'
      }
    }
  });

  // Record a sensitive browsing intervention that must NEVER leak into the support bundle
  await harness.sendMessage({
    action: 'recordAuditLog',
    entry: {
      domain: 'private-payroll.corp.internal',
      category: 'formDlp',
      action: 'paste_secret_blocked',
      details: 'Detected sensitive token during upload on confidential path'
    }
  });

  const res = await harness.sendMessage({ action: 'generateSanitizedSupportBundle' });
  assert.ok(res && res.bundle, 'Expected bundle payload');

  const rawJson = JSON.stringify(res.bundle);
  assert.ok(!rawJson.includes('TOP_SECRET_SIEM_TOKEN_999'), 'siemAuthHeader must be redacted');
  assert.ok(!rawJson.includes('secret-qs'), 'siemEndpoint query params must be stripped');
  assert.ok(!rawJson.includes('private-payroll.corp.internal'), 'auditTrail domains must never appear in support bundle');
  assert.ok(!rawJson.includes('CONFIDENTIAL-PROJECT-'), 'Custom regex sources must be redacted');
  assert.ok(!rawJson.includes('0123456789abcdef'), 'pamPassphraseHash must be excluded');
  assert.ok(!rawJson.includes('MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE'), 'webAuthnCredential key material must be excluded');

  assert.equal(res.bundle.extension.version, '1.1.0'); // comes from chrome.runtime.getManifest mock
  assert.equal(res.bundle.policy.settings.siemAuthHeader, '[REDACTED]');
  assert.equal(res.bundle.policy.settings.siemEndpoint, 'https://siem.corp.internal:8443/[REDACTED_PATH]');
  assert.equal(res.bundle.policy.settings.whitelistedDomainsCount, 1);
  assert.equal(res.bundle.policy.settings.customSelectorsCount, 1);
  assert.ok(res.bundle.policy.policyHash.length === 64);
  assert.ok(res.bundle.declarativeNetRequest.activeRuleIds.length >= 10);
  assert.equal(res.bundle.auditChainSummary.totalBlocks, 1);
  assert.equal(res.bundle.auditChainSummary.valid, true);
  assert.equal(res.bundle.pam.credentialEnrolled, true);
  assert.equal(res.bundle.pam.passphraseConfigured, true);
  assert.ok(res.bundle.redactionsApplied.includes('siemAuthHeader'));
  assert.ok(res.bundle.redactionsApplied.includes('auditTrail'));
});

test('Compliance docs, _locales/en/messages.json, and accessibility attributes are complete', () => {
  for (const rel of ['PRIVACY.md', 'PERMISSIONS.md', 'SECURITY.md', 'EULA.md', '_locales/en/messages.json']) {
    const full = path.join(REPO_ROOT, rel);
    assert.ok(fs.existsSync(full), `Missing ${rel}`);
    assert.ok(fs.readFileSync(full, 'utf8').trim().length > 50, `${rel} must be non-empty`);
  }

  const manifest = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'manifest.json'), 'utf8'));
  assert.equal(manifest.default_locale, 'en');
  assert.equal(manifest.name, '__MSG_extName__');

  const messages = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, '_locales/en/messages.json'), 'utf8'));
  assert.ok(messages.extName.message.includes('BrowseClean'));

  const optionsHtml = fs.readFileSync(path.join(REPO_ROOT, 'options.html'), 'utf8');
  assert.ok(optionsHtml.includes('role="tablist"'));
  assert.ok(optionsHtml.includes('role="tabpanel"'));
  assert.ok(optionsHtml.includes('id="exportSupportBundleBtn"'));

  const popupHtml = fs.readFileSync(path.join(REPO_ROOT, 'popup.html'), 'utf8');
  assert.ok(popupHtml.includes('aria-label="Open BrowseClean Settings"'));
  assert.ok(popupHtml.includes('aria-label="Upload and Paste DLP Guard"'));
});
