import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { REPO_ROOT, createBackgroundHarness } from '../helpers/chrome-mock.mjs';

test('background.js compiles Anti-Fingerprinting DNR rule #2501, honors whitelist, and enables in Lockdown', async () => {
  const harness = await createBackgroundHarness({
    initialLocal: {
      settings: {
        antiFingerprintShield: true,
        whitelistedDomains: ['trusted.corp']
      }
    }
  });

  await new Promise((r) => setTimeout(r, 80));
  const rules = harness.getDynamicRules();
  const rule2501 = rules.find((r) => r.id === 2501);
  assert.ok(rule2501, 'Expected Anti-Fingerprinting DNR rule #2501');
  assert.equal(rule2501.action.type, 'block');
  assert.equal(rule2501.condition.domainType, 'thirdParty');
  assert.deepEqual(rule2501.condition.resourceTypes, ['ping', 'csp_report']);
  assert.ok(rule2501.condition.excludedInitiatorDomains.includes('trusted.corp'));
  assert.ok(rule2501.condition.excludedRequestDomains.includes('trusted.corp'));

  const diag = await harness.sendMessage({ action: 'getDeclarativeNetworkDiagnostics' });
  assert.equal(diag.fingerprintShieldRuleCount, 1);
  assert.equal(diag.antiFingerprintShieldEnabled, true);

  // Zero-Trust Lockdown must force antiFingerprintShield on and install rule #2501
  const lockHarness = await createBackgroundHarness({
    initialLocal: { settings: { antiFingerprintShield: false } }
  });
  await lockHarness.sendMessage({
    action: 'setEndpointLockdown',
    active: true,
    reason: 'Fingerprint hardening lockdown test'
  });
  await new Promise((r) => setTimeout(r, 80));

  const eff = await lockHarness.sendMessage({ action: 'getEffectiveSettings' });
  assert.equal(eff.settings.antiFingerprintShield, true);
  assert.ok(lockHarness.getDynamicRules().some((r) => r.id === 2501));
});

test('main_world.js normalizes hardware entropy, masks WebGL strings, perturbs Canvas readback, and honors whitelist', () => {
  const code = fs.readFileSync(path.join(REPO_ROOT, 'main_world.js'), 'utf8');
  const windowListeners = {};
  const dispatchedEvents = [];

  class FakeNavigator {}
  Object.defineProperty(FakeNavigator.prototype, 'hardwareConcurrency', {
    configurable: true,
    get: () => 16
  });
  Object.defineProperty(FakeNavigator.prototype, 'deviceMemory', {
    configurable: true,
    get: () => 32
  });
  const navObj = new FakeNavigator();
  navObj.sendBeacon = () => true;

  class FakeWebGL {
    getParameter(param) {
      if (param === 0x9245) return 'Real Vendor LLC';
      if (param === 0x9246) return 'NVIDIA RTX 4090 Real Hardware';
      return 'OK';
    }
  }

  class FakeCtx2d {
    constructor(canvas) {
      this.canvas = canvas;
    }
    getImageData() {
      return { data: new Uint8ClampedArray([100, 150, 200, 255]) };
    }
    drawImage() {}
    putImageData(img) {
      this.canvas._pixel0 = img.data[0];
    }
  }

  class FakeCanvas {
    constructor() {
      this.width = 64;
      this.height = 64;
      this._pixel0 = 100;
      this._ctx = new FakeCtx2d(this);
    }
    getContext(kind) {
      return kind === '2d' ? this._ctx : null;
    }
    toDataURL() {
      return `data:image/png;base64,px0=${this._pixel0}`;
    }
  }

  const sandbox = {
    window: null,
    self: null,
    document: {
      documentElement: {},
      createElement: (tag) => (tag === 'canvas' ? new FakeCanvas() : {})
    },
    Document: { prototype: { querySelector: () => null, querySelectorAll: () => [] } },
    Navigator: FakeNavigator,
    navigator: navObj,
    WebGLRenderingContext: FakeWebGL,
    CanvasRenderingContext2D: FakeCtx2d,
    HTMLCanvasElement: FakeCanvas,
    Uint8ClampedArray,
    Object,
    Array,
    Map,
    Set,
    URL,
    URLSearchParams,
    Promise,
    TypeError,
    Error,
    Proxy,
    CustomEvent: function (type, opts) { return { type, detail: opts && opts.detail }; },
    HTMLIFrameElement: { prototype: {} },
    sessionStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    console,
    location: { hostname: 'tracker.fingerprinter.example', href: 'https://tracker.fingerprinter.example/' },
    addEventListener: (t, fn) => {
      if (!windowListeners[t]) windowListeners[t] = [];
      windowListeners[t].push(fn);
    },
    dispatchEvent: (ev) => dispatchedEvents.push(ev)
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;

  vm.runInNewContext(code, sandbox);

  // Sync config enabling antiFingerprintShield
  for (const fn of windowListeners.__bc_config_sync || []) {
    fn({ detail: JSON.stringify({ active: true, antiFingerprintShield: true, whitelistedDomains: [] }) });
  }

  assert.equal(navObj.hardwareConcurrency, 4, 'hardwareConcurrency > 4 should clamp to 4');
  assert.equal(navObj.deviceMemory, 4, 'deviceMemory > 4 should clamp to 4');

  const gl = new FakeWebGL();
  assert.equal(gl.getParameter(0x9245), 'Google Inc.');
  assert.equal(gl.getParameter(0x9246), 'ANGLE (Generic Enterprise GPU)');

  const canvas = new FakeCanvas();
  const imgData = canvas.getContext('2d').getImageData(0, 0, 1, 1);
  assert.notEqual(imgData.data[0], 100, 'Canvas getImageData should perturb LSB pixel entropy');
  assert.notEqual(canvas.toDataURL(), 'data:image/png;base64,px0=100', 'toDataURL clone should carry deterministic seed perturbation');

  const fpEvents = dispatchedEvents.filter((e) => e.type === '__bc_fingerprint_event');
  assert.equal(fpEvents.length, 3, 'Expected one throttled event per surface (navigator, webgl, canvas)');

  // Whitelisting host immediately restores exact original hardware/WebGL/Canvas outputs
  for (const fn of windowListeners.__bc_config_sync || []) {
    fn({ detail: JSON.stringify({ active: true, antiFingerprintShield: true, whitelistedDomains: ['fingerprinter.example'] }) });
  }
  assert.equal(navObj.hardwareConcurrency, 16);
  assert.equal(navObj.deviceMemory, 32);
  assert.equal(gl.getParameter(0x9246), 'NVIDIA RTX 4090 Real Hardware');
  assert.equal(canvas.toDataURL(), 'data:image/png;base64,px0=100');
});

test('engine.js relays antiFingerprintShield config and logs __bc_fingerprint_event alerts', async () => {
  const code = fs.readFileSync(path.join(REPO_ROOT, 'engine.js'), 'utf8');
  const sentMessages = [];
  const winListeners = {};
  const dispatchedWinEvents = [];

  const doc = {
    readyState: 'complete',
    documentElement: {
      style: { setProperty: () => {} },
      classList: { contains: () => false, add: () => {}, remove: () => {} },
      appendChild: () => {}
    },
    body: {
      style: { setProperty: () => {} },
      classList: { contains: () => false, add: () => {}, remove: () => {} },
      appendChild: () => {}
    },
    head: null,
    createElement: () => ({ style: { cssText: '', setProperty: () => {} }, classList: { add: () => {}, remove: () => {}, contains: () => false }, appendChild: () => {}, remove: () => {} }),
    getElementById: () => null,
    querySelector: () => null,
    querySelectorAll: () => [],
    getElementsByTagName: () => [],
    addEventListener: () => {},
    removeEventListener: () => {}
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
    location: { hostname: 'fp.example', href: 'https://fp.example/', origin: 'https://fp.example' },
    history: { length: 1, back: () => {}, replaceState: () => {} },
    MutationObserver: NoopObserver,
    CustomEvent: function (type, init) { return { type, detail: init && init.detail }; },
    performance: { now: () => 5 },
    getComputedStyle: () => ({ display: 'block', visibility: 'visible', position: 'static', filter: 'none', overflow: 'visible' }),
    requestAnimationFrame: (cb) => setTimeout(cb, 0),
    sessionStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    chrome: {
      runtime: {
        lastError: null,
        onMessage: { addListener: () => {} },
        sendMessage: (msg, cb) => {
          sentMessages.push(msg);
          if (msg.action === 'getEffectiveSettings') {
            cb({ settings: { antiFingerprintShield: true, whitelistedDomains: [] } });
          } else if (cb) {
            cb({ ok: true });
          }
        }
      },
      storage: { local: { get: (_k, cb) => cb({ settings: {} }), set: (_o, cb) => cb && cb() } }
    },
    addEventListener: (t, fn) => {
      if (!winListeners[t]) winListeners[t] = [];
      winListeners[t].push(fn);
    },
    dispatchEvent: (ev) => dispatchedWinEvents.push(ev),
    setTimeout,
    clearTimeout,
    setInterval: () => 1,
    clearInterval: () => {},
    console
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;

  vm.runInNewContext(code, sandbox);
  await new Promise((r) => setTimeout(r, 30));

  const syncEvents = dispatchedWinEvents.filter((ev) => ev.type === '__bc_config_sync');
  const syncEv = syncEvents[syncEvents.length - 1];
  assert.ok(syncEv);
  assert.equal(JSON.parse(syncEv.detail).antiFingerprintShield, true);

  for (const fn of winListeners.__bc_fingerprint_event || []) {
    fn({ detail: JSON.stringify({ surface: 'canvas', action: 'canvas_readback_hardened', details: 'Perturbed Canvas 2D hash' }) });
  }

  assert.ok(
    sentMessages.some((m) => m.action === 'recordAuditLog' && m.entry?.category === 'fingerprintShield' && m.entry?.action === 'canvas_readback_hardened')
  );
});
