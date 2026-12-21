import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { REPO_ROOT } from '../helpers/chrome-mock.mjs';
import { createFleetConsoleServer } from '../../fleet-console/server.mjs';

test('background.js scrubs secrets from webpage tab getEffectiveSettings callers and registers onStartup recovery', async () => {
  const code = fs.readFileSync(path.join(REPO_ROOT, 'background.js'), 'utf8');
  const messageListeners = [];
  const startupListeners = [];
  const alarmsCreated = [];

  const localStore = {
    settings: {
      siemEndpoint: 'https://siem.corp.internal/hec',
      siemAuthHeader: 'Splunk TOP_SECRET_TOKEN_123',
      fleetPolicyUrl: 'https://fleet.corp.internal/api/v1/policy',
      fleetPolicyPublicKeyJwk: '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
      postureMonitoring: true
    }
  };

  const sandbox = {
    chrome: {
      runtime: {
        id: 'browseclean-prod-test',
        lastError: null,
        getManifest: () => ({ version: '1.2.0', minimum_chrome_version: '109' }),
        onInstalled: { addListener: () => {} },
        onStartup: { addListener: (fn) => startupListeners.push(fn) },
        onMessage: { addListener: (fn) => messageListeners.push(fn) }
      },
      action: { setBadgeBackgroundColor: () => {} },
      commands: { onCommand: { addListener: () => {} } },
      storage: {
        local: {
          get: (_k, cb) => cb(structuredClone(localStore)),
          set: (obj, cb) => {
            Object.assign(localStore, structuredClone(obj));
            if (cb) cb();
          }
        },
        managed: { get: (_k, cb) => cb({}) },
        onChanged: { addListener: () => {} }
      },
      alarms: {
        create: (name, opts) => alarmsCreated.push({ name, opts }),
        clear: (_n, cb) => { if (cb) cb(true); },
        onAlarm: { addListener: () => {} }
      },
      tabs: { query: (_q, cb) => cb([]), sendMessage: () => Promise.resolve({}) },
      privacy: {
        network: {
          webRTCIPHandlingPolicy: {
            get: (_o, cb) => cb({ value: 'default_public_interface_only' }),
            set: (_o, cb) => { if (cb) cb(); }
          }
        }
      },
      declarativeNetRequest: {
        getDynamicRules: (cb) => cb([]),
        updateDynamicRules: (_o, cb) => { if (cb) cb(); }
      }
    },
    crypto: globalThis.crypto,
    TextEncoder,
    TextDecoder,
    URL,
    Blob,
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    atob: (b) => Buffer.from(b, 'base64').toString('binary'),
    fetch: async () => ({ ok: true, status: 200 }),
    setTimeout,
    clearTimeout,
    setInterval: () => 1,
    clearInterval: () => {},
    console
  };

  vm.runInNewContext(code, sandbox);
  await new Promise((r) => setTimeout(r, 30));

  assert.equal(startupListeners.length, 1, 'Expected chrome.runtime.onStartup listener');
  alarmsCreated.length = 0;
  startupListeners[0]();
  await new Promise((r) => setTimeout(r, 30));
  assert.ok(alarmsCreated.some((a) => a.name === 'browseclean_posture_heartbeat'), 'onStartup must re-schedule alarms');

  const askEffective = (sender) => new Promise((resolve) => {
    for (const fn of messageListeners) {
      fn({ action: 'getEffectiveSettings' }, sender, resolve);
    }
  });

  // Untrusted tab content script must NEVER receive SIEM/fleet secret strings
  const tabResp = await askEffective({ tab: { id: 7, url: 'https://untrusted.example' } });
  assert.equal(tabResp.settings.siemAuthHeader, undefined);
  assert.equal(tabResp.settings.fleetPolicyPublicKeyJwk, undefined);

  // Trusted extension page (no sender.tab) receives configuration for Options UI
  const extResp = await askEffective({});
  assert.equal(extResp.settings.siemAuthHeader, 'Splunk TOP_SECRET_TOKEN_123');
});

test('Fleet Console exposes hardened headers and health metadata, and release documentation is production-ready', async () => {
  const consoleApp = createFleetConsoleServer();
  const addr = await consoleApp.listen(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.ok, true);
    assert.equal(health.version, '1.2.0');
    assert.equal(typeof health.lockedDownEndpoints, 'number');

    const htmlRes = await fetch(`${baseUrl}/`);
    assert.equal(htmlRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(htmlRes.headers.get('referrer-policy'), 'no-referrer');
    assert.match(htmlRes.headers.get('content-security-policy') || '', /frame-ancestors 'none'/);
  } finally {
    await consoleApp.close();
  }

  for (const rel of ['README.md', 'PERMISSIONS.md', 'SECURITY.md', 'CHANGELOG.md']) {
    const txt = fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8');
    assert.ok(txt.includes('1.2.0'), `${rel} must reference current v1.2.0 release`);
  }
  const permsTxt = fs.readFileSync(path.join(REPO_ROOT, 'PERMISSIONS.md'), 'utf8');
  assert.ok(permsTxt.includes('51 enterprise'), 'PERMISSIONS.md must reflect all 51 schema keys');
});
