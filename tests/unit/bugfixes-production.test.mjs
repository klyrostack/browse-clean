import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { REPO_ROOT } from '../helpers/chrome-mock.mjs';
import { createFleetConsoleServer } from '../../fleet-console/server.mjs';

function createEngineHarnessForTest(opts = {}) {
  const code = fs.readFileSync(path.join(REPO_ROOT, 'engine.js'), 'utf8');
  const hostname = opts.hostname || 'app.example.com';
  const sentMessages = [];
  const docListeners = {};
  const runtimeListeners = [];
  const byId = new Map();
  const selectorTargets = opts.selectorTargets || {};
  const eradicatedLog = [];
  const localStorageState = opts.localStorageState || { settings: structuredClone(opts.localSettings || {}) };

  function makeElement(tag = 'div', selectorKey = '') {
    const classSet = new Set();
    const el = {
      tagName: tag.toUpperCase(),
      id: '',
      className: '',
      textContent: '',
      href: '',
      style: { setProperty: () => {}, getPropertyValue: () => '', cssText: '' },
      classList: {
        contains: (c) => classSet.has(c),
        add: (c) => classSet.add(c),
        remove: (c) => classSet.delete(c)
      },
      dataset: {},
      children: [],
      listeners: {},
      parentElement: null,
      appendChild(child) {
        child.parentElement = proxy;
        this.children.push(child);
        if (child && child.id) byId.set(child.id, child);
        return child;
      },
      remove() {
        if (this.id) byId.delete(this.id);
        eradicatedLog.push(selectorKey || this.id || this.tagName);
      },
      addEventListener(t, fn) {
        if (!this.listeners[t]) this.listeners[t] = [];
        this.listeners[t].push(fn);
      },
      getAttribute: (name) => (name === 'href' ? el.href : null),
      hasAttribute: (name) => name === 'download' && Boolean(el.downloadAttr),
      setAttribute: (name, val) => {
        if (name === 'href') el.href = val;
      },
      matches: () => false,
      querySelectorAll: (sel) => selectorTargets[sel] || [],
      querySelector: (sel) => (selectorTargets[sel] && selectorTargets[sel][0]) || null,
      getBoundingClientRect: () => ({ top: 10, bottom: 50, left: 10, right: 200, width: 190, height: 40 }),
      closest: (sel) => {
        if (sel && sel.includes('a[href]') && el.tagName === 'A') return proxy;
        return null;
      }
    };
    const proxy = new Proxy(el, {
      set(target, prop, val) {
        target[prop] = val;
        if (prop === 'id' && val) byId.set(val, proxy);
        return true;
      }
    });
    return proxy;
  }

  const rootEl = makeElement('html');
  const bodyEl = makeElement('body');
  const headEl = makeElement('head');

  const doc = {
    readyState: 'complete',
    documentElement: rootEl,
    body: bodyEl,
    head: headEl,
    cookie: '',
    createElement: (tag) => makeElement(tag),
    getElementById: (id) => byId.get(id) || null,
    querySelector: (sel) => (selectorTargets[sel] && selectorTargets[sel][0]) || null,
    querySelectorAll: (sel) => selectorTargets[sel] || [],
    getElementsByTagName: () => [],
    addEventListener(type, fn) {
      if (!docListeners[type]) docListeners[type] = [];
      docListeners[type].push(fn);
    },
    removeEventListener(type, fn) {
      if (!docListeners[type]) return;
      docListeners[type] = docListeners[type].filter((f) => f !== fn);
    },
    dispatchEvent(ev) {
      for (const fn of docListeners[ev.type] || []) {
        fn(ev);
      }
    }
  };

  class NoopObserver {
    observe() {}
    disconnect() {}
  }

  const sandbox = {
    window: null,
    self: null,
    document: doc,
    Document: { prototype: { querySelector: () => null, querySelectorAll: () => [] } },
    EventTarget: { prototype: { addEventListener: () => {} } },
    Element: { prototype: { remove: () => {}, setAttribute: () => {} } },
    HTMLElement: { prototype: {} },
    CSSStyleDeclaration: { prototype: {} },
    Node: { prototype: {}, ELEMENT_NODE: 1 },
    URL,
    NodeFilter: { SHOW_TEXT: 4, SHOW_ELEMENT: 1 },
    CSS: { escape: (s) => String(s) },
    location: {
      hostname,
      href: `https://${hostname}/`,
      origin: `https://${hostname}`
    },
    history: { length: 1, back: () => {}, replaceState: () => {} },
    MutationObserver: NoopObserver,
    CustomEvent: function (type, init) {
      return { type, detail: init && init.detail };
    },
    performance: { now: () => 5 },
    getComputedStyle: () => ({ display: 'block', visibility: 'visible', position: 'static', filter: 'none', overflow: 'visible' }),
    requestAnimationFrame: (cb) => setTimeout(cb, 0),
    sessionStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    chrome: {
      runtime: {
        lastError: null,
        onMessage: { addListener: (fn) => runtimeListeners.push(fn) },
        sendMessage: (msg, cb) => {
          sentMessages.push(msg);
          if (msg.action === 'getEffectiveSettings') {
            if (cb) cb({ settings: opts.settings || {} });
          } else if (cb) {
            cb({ ok: true });
          }
        }
      },
      storage: {
        local: {
          get: (_k, cb) => cb(structuredClone(localStorageState)),
          set: (obj, cb) => {
            Object.assign(localStorageState, structuredClone(obj));
            if (cb) cb();
          }
        }
      }
    },
    setTimeout,
    clearTimeout,
    setInterval: () => 1,
    clearInterval: () => {},
    console
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.addEventListener = () => {};
  sandbox.dispatchEvent = () => {};

  vm.runInNewContext(code, sandbox);

  return {
    doc,
    makeElement,
    runtimeListeners,
    sentMessages,
    eradicatedLog,
    localStorageState,
    byId
  };
}

test('engine.js keeps built-in risky extensions active alongside custom riskyDownloadExtensions', async () => {
  const harness = createEngineHarnessForTest({
    hostname: 'downloads.untrusted.example',
    settings: {
      blockRiskyDownloads: true,
      riskyDownloadExtensions: ['apk', '.JAR'],
      whitelistedDomains: []
    }
  });
  await new Promise((r) => setTimeout(r, 30));

  for (const ext of ['exe', 'apk', 'jar']) {
    const link = harness.makeElement('a');
    link.href = `https://cdn.untrusted.example/payload.${ext}`;
    let prevented = false;
    harness.doc.dispatchEvent({
      type: 'click',
      target: link,
      preventDefault: () => { prevented = true; },
      stopPropagation: () => {},
      stopImmediatePropagation: () => {}
    });
    assert.equal(prevented, true, `Expected .${ext} download click to be blocked`);
  }

  const dlAlerts = harness.sentMessages.filter((m) => m.action === 'recordAuditLog' && m.entry?.category === 'riskyDownload');
  assert.equal(dlAlerts.length, 3);
});

test('engine.js sweepCustomSelectors matches exact and subdomain hosts only, never substring false-positives', async () => {
  const makeBanner = (id) => {
    const banner = {
      id,
      tagName: 'DIV',
      eradicated: false,
      style: {
        setProperty: (prop, val) => {
          if (prop === 'display' && val === 'none') banner.eradicated = true;
        }
      },
      setAttribute: () => {},
      dataset: {},
      matches: () => false,
      getBoundingClientRect: () => ({ top: 0, bottom: 10, left: 0, right: 10, width: 10, height: 10 }),
      remove() { banner.eradicated = true; }
    };
    return banner;
  };

  // Should match subdomain
  const subBanner = makeBanner('sub-banner');
  createEngineHarnessForTest({
    hostname: 'app.foo.com',
    settings: {
      customSelectors: [{ domain: 'foo.com', selector: '#promo-banner' }],
      whitelistedDomains: []
    },
    selectorTargets: { '#promo-banner': [subBanner] }
  });
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(subBanner.eradicated, true, 'Subdomain app.foo.com must match rule domain foo.com');

  // Must NOT match substring domain notfoo.com
  const unrelatedBanner = makeBanner('unrelated-banner');
  createEngineHarnessForTest({
    hostname: 'notfoo.com',
    settings: {
      customSelectors: [{ domain: 'foo.com', selector: '#promo-banner' }],
      whitelistedDomains: []
    },
    selectorTargets: { '#promo-banner': [unrelatedBanner] }
  });
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(unrelatedBanner.eradicated, false, 'Unrelated domain notfoo.com must not substring-match foo.com');
});

test('engine.js Zapper deduplicates selectors and preserves managed/fleet policy without clobbering settings', async () => {
  const zapTarget = {
    tagName: 'DIV',
    id: 'ad-overlay',
    className: '',
    dataset: {},
    classList: { contains: () => false, add: () => {}, remove: () => {} },
    style: { setProperty: () => {} },
    setAttribute: () => {},
    matches: () => false,
    closest: () => null,
    getBoundingClientRect: () => ({ top: 0, bottom: 20, left: 0, right: 20, width: 20, height: 20 }),
    parentElement: null,
    remove() {}
  };

  const harness = createEngineHarnessForTest({
    hostname: 'news.example.com',
    settings: {
      blockCookies: true,
      customSelectors: [{ domain: 'news.example.com', selector: '#ad-overlay' }]
    },
    localSettings: {
      blockCookies: false,
      customSelectors: [{ domain: 'news.example.com', selector: '#ad-overlay' }]
    }
  });
  await new Promise((r) => setTimeout(r, 30));

  for (const fn of harness.runtimeListeners) {
    fn({ action: 'startZapper' }, {}, () => {});
  }

  harness.doc.dispatchEvent({
    type: 'click',
    target: zapTarget,
    preventDefault: () => {},
    stopPropagation: () => {}
  });
  await new Promise((r) => setTimeout(r, 20));

  // Local settings must remain untouched for blockCookies and must not contain duplicate #ad-overlay rule
  assert.equal(harness.localStorageState.settings.blockCookies, false);
  assert.equal(harness.localStorageState.settings.customSelectors.length, 1);
  assert.deepEqual(harness.localStorageState.settings.customSelectors[0], {
    domain: 'news.example.com',
    selector: '#ad-overlay'
  });
});

test('options.js buildEnterprisePolicyPayload safely defaults opt-in flags to false and sanitizes JSON imports', async () => {
  const code = fs.readFileSync(path.join(REPO_ROOT, 'options.js'), 'utf8');
  const elements = new Map();
  let lastDownloadPayload = null;
  let capturedReader = null;
  let alertMsg = '';

  const makeDomNode = (id = '') => {
    const node = {
      id,
      value: '',
      checked: false,
      disabled: false,
      hidden: false,
      textContent: '',
      title: '',
      className: '',
      dataset: {},
      style: {},
      files: [],
      listeners: {},
      classList: { add: () => {}, remove: () => {}, contains: () => false },
      addEventListener(type, fn) {
        if (!this.listeners[type]) this.listeners[type] = [];
        this.listeners[type].push(fn);
      },
      appendChild: () => {},
      replaceChildren: () => {},
      querySelector: () => null,
      closest: () => null,
      setAttribute(k, v) {
        if (k === 'href' && typeof v === 'string' && v.startsWith('data:')) {
          lastDownloadPayload = v;
        }
      },
      click() {},
      remove() {}
    };
    if (id) elements.set(id, node);
    return node;
  };

  for (const id of [
    'downloadGoogleAdminJsonBtn', 'importBtn', 'importFileInput', 'exportBtn', 'resetBtn',
    'addWhitelistBtn', 'whitelistInput', 'whitelistUl', 'addRuleBtn', 'ruleDomainInput',
    'ruleSelectorInput', 'rulesUl', 'opt-strict-lockdown', 'opt-webauthn-pam', 'opt-siem-forwarding'
  ]) {
    makeDomNode(id);
  }

  let storedLocalSettings = {};
  const sandbox = {
    window: { PublicKeyCredential: null },
    document: {
      addEventListener: (_t, fn) => { sandbox._domReady = fn; },
      removeEventListener: () => {},
      getElementById: (id) => elements.get(id) || makeDomNode(id),
      querySelector: () => null,
      querySelectorAll: () => [],
      createElement: () => makeDomNode(),
      createTextNode: (t) => ({ textContent: t }),
      body: makeDomNode('body')
    },
    location: { hostname: 'ext.local', origin: 'chrome-extension://ext.local', reload: () => {} },
    URL: { createObjectURL: (b) => { lastDownloadPayload = b; return 'blob:test'; }, revokeObjectURL: () => {} },
    Blob: class FakeBlob { constructor(parts) { this.text = parts.join(''); } },
    FileReader: class FakeFileReader {
      constructor() { capturedReader = this; }
      readAsText(file) { this.onload({ target: { result: file.content } }); }
    },
    chrome: {
      runtime: {
        lastError: null,
        sendMessage: (msg, cb) => {
          if (!cb) return;
          if (msg.action === 'getEffectiveSettings') {
            cb({
              settings: { blockCookies: true, cspMode: 'standard' },
              lockedKeys: ['blockWebRtcLeak'],
              isManaged: true,
              managedSettings: { blockWebRtcLeak: true }
            });
          } else if (msg.action === 'getEnterpriseDiagnostics') {
            cb({
              extensionId: 'ext-id',
              lockedKeys: ['blockWebRtcLeak'],
              managedKeys: ['blockWebRtcLeak'],
              totalSchemaKeys: 49,
              schemaKeys: ['blockCookies', 'strictLockdownMode', 'webAuthnAdminLock', 'siemForwarding', 'fleetPolicySync', 'blockRiskyDownloads', 'autoLockdownOnCriticalThreat']
            });
          } else {
            cb({ ok: true });
          }
        }
      },
      storage: {
        local: {
          get: (_k, cb) => cb({}),
          set: (obj, cb) => {
            if (obj.settings) storedLocalSettings = structuredClone(obj.settings);
            if (cb) cb();
          },
          clear: (cb) => { if (cb) cb(); }
        }
      },
      tabs: { query: (_q, cb) => cb([]), sendMessage: (_id, _m, cb) => { if (cb) cb({}); } }
    },
    confirm: () => true,
    alert: (m) => { alertMsg = m; },
    setTimeout,
    clearTimeout,
    console
  };

  vm.runInNewContext(code, sandbox);
  sandbox._domReady();
  await new Promise((r) => setTimeout(r, 25));

  // Verify Google Admin JSON export defaults dangerous opt-in flags to false
  const adminBtn = elements.get('downloadGoogleAdminJsonBtn');
  for (const fn of adminBtn.listeners.click || []) fn();
  await new Promise((r) => setTimeout(r, 25));

  assert.ok(lastDownloadPayload && lastDownloadPayload.text, 'Expected JSON download blob');
  const exportedPolicy = JSON.parse(lastDownloadPayload.text);
  assert.equal(exportedPolicy.blockCookies, true);
  assert.equal(exportedPolicy.strictLockdownMode, false);
  assert.equal(exportedPolicy.autoLockdownOnCriticalThreat, false);
  assert.equal(exportedPolicy.webAuthnAdminLock, false);
  assert.equal(exportedPolicy.siemForwarding, false);
  assert.equal(exportedPolicy.fleetPolicySync, false);
  assert.equal(exportedPolicy.blockRiskyDownloads, false);

  // Verify JSON import strips __proto__/unknown keys, enforces valid enums, and respects lockedKeys
  const fileInput = elements.get('importFileInput');
  fileInput.files = [{
    content: JSON.stringify({
      __proto__: { polluted: true },
      unknownEvilKey: 123,
      blockWebRtcLeak: false, // locked key -> ignored
      blockCookies: false,
      cspMode: 'invalid_mode', // invalid enum -> ignored
      siemBatchSize: 25
    })
  }];
  for (const fn of fileInput.listeners.change || []) fn({ target: fileInput });
  await new Promise((r) => setTimeout(r, 30));

  assert.ok(capturedReader);
  assert.equal(storedLocalSettings.unknownEvilKey, undefined);
  assert.equal(Object.prototype.polluted, undefined);
  assert.equal(storedLocalSettings.blockCookies, false);
  assert.equal(storedLocalSettings.siemBatchSize, 25);
  assert.equal(storedLocalSettings.cspMode, 'standard');
  assert.ok(alertMsg.includes('enterprise-locked'), 'Should report skipped managed locked keys');
});

test('background.js serializes clearAuditLog on auditWriteQueue so concurrent writes do not resurrect entries', async () => {
  const code = fs.readFileSync(path.join(REPO_ROOT, 'background.js'), 'utf8');
  const messageListeners = [];
  const localStore = {
    settings: { auditLogging: true },
    auditLog: [],
    auditRootHash: '0'.repeat(64)
  };

  const sandbox = {
    chrome: {
      runtime: {
        id: 'browseclean-queue-test',
        lastError: null,
        getManifest: () => ({ version: '1.2.0', minimum_chrome_version: '109' }),
        onInstalled: { addListener: () => {} },
        onStartup: { addListener: () => {} },
        onMessage: { addListener: (fn) => messageListeners.push(fn) }
      },
      action: { setBadgeBackgroundColor: () => {} },
      commands: { onCommand: { addListener: () => {} } },
      storage: {
        local: {
          get: (_k, cb) => cb(structuredClone(localStore)),
          set: (obj, cb) => {
            setTimeout(() => {
              Object.assign(localStore, structuredClone(obj));
              if (cb) cb();
            }, 5);
          }
        },
        managed: { get: (_k, cb) => cb({}) },
        onChanged: { addListener: () => {} }
      },
      alarms: { create: () => {}, clear: () => {}, onAlarm: { addListener: () => {} } },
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
  await new Promise((r) => setTimeout(r, 20));

  const dispatch = (msg) => new Promise((resolve) => {
    for (const fn of messageListeners) {
      fn(msg, {}, resolve);
    }
  });

  // Fire an append followed immediately by clearAuditLog without awaiting append first
  const p1 = dispatch({ action: 'recordAuditLog', entry: { domain: 'a.example', category: 'general', action: 'test', details: '1' } });
  const p2 = dispatch({ action: 'clearAuditLog' });
  await Promise.all([p1, p2]);

  assert.equal(localStore.auditLog.length, 0, 'clearAuditLog must wait behind in-flight recordAuditLog and leave ledger empty');
});

test('fleet-console/server.mjs persists ECDSA P-256 signing key and policy state across restarts', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bc-fleet-key-'));
  const dataFile = path.join(tmpDir, 'fleet-state.json');

  try {
    const server1 = createFleetConsoleServer({ authToken: 'fleet-secret', dataFile });
    const addr1 = await server1.listen(0, '127.0.0.1');
    const pk1 = await (await fetch(`http://127.0.0.1:${addr1.port}/api/v1/policy/public-key`)).json();

    const pubRes = await fetch(`http://127.0.0.1:${addr1.port}/api/v1/policy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer fleet-secret' },
      body: JSON.stringify({ note: 'Persistent rev', policy: { cspMode: 'strict' } })
    });
    assert.equal(pubRes.status, 200);
    await server1.close();

    const server2 = createFleetConsoleServer({ authToken: 'fleet-secret', dataFile });
    const addr2 = await server2.listen(0, '127.0.0.1');
    try {
      const pk2 = await (await fetch(`http://127.0.0.1:${addr2.port}/api/v1/policy/public-key`)).json();
      const policy2 = await (await fetch(`http://127.0.0.1:${addr2.port}/api/v1/policy`)).json();
      assert.equal(pk2.keyId, pk1.keyId, 'keyId must persist across restarts');
      assert.equal(pk2.spkiFingerprint, pk1.spkiFingerprint, 'spkiFingerprint must persist across restarts');
      assert.deepEqual(pk2.publicKeyJwk, pk1.publicKeyJwk);
      assert.equal(policy2.revision, 2);
      assert.equal(policy2.attestation.keyId, pk1.keyId);
    } finally {
      await server2.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
