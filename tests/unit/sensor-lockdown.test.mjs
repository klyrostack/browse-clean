import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { REPO_ROOT, createBackgroundHarness } from '../helpers/chrome-mock.mjs';

test('background.js compiles Permissions-Policy DNR rule #2601 with conferencing & whitelist exclusions and enables in Lockdown', async () => {
  const harness = await createBackgroundHarness({
    initialLocal: {
      settings: {
        sensorLockdownShield: true,
        whitelistedDomains: ['corp.internal'],
        cspExemptDomains: ['kiosk-scanner.local']
      }
    }
  });

  await new Promise((r) => setTimeout(r, 80));
  const rules = harness.getDynamicRules();
  const rule2601 = rules.find((r) => r.id === 2601);
  assert.ok(rule2601, 'Expected Permissions-Policy DNR rule #2601');
  assert.equal(rule2601.action.type, 'modifyHeaders');
  assert.equal(rule2601.action.responseHeaders[0].header, 'Permissions-Policy');
  assert.equal(rule2601.action.responseHeaders[0].operation, 'append');
  assert.match(rule2601.action.responseHeaders[0].value, /geolocation=\(\).*usb=\(\).*bluetooth=\(\)/);
  assert.ok(rule2601.condition.excludedRequestDomains.includes('meet.google.com'));
  assert.ok(rule2601.condition.excludedRequestDomains.includes('corp.internal'));
  assert.ok(rule2601.condition.excludedRequestDomains.includes('kiosk-scanner.local'));

  const diag = await harness.sendMessage({ action: 'getDeclarativeNetworkDiagnostics' });
  assert.equal(diag.sensorLockdownRuleCount, 1);
  assert.equal(diag.sensorLockdownEnabled, true);

  // Zero-Trust Lockdown must force sensorLockdownShield on and install rule #2601
  const lockHarness = await createBackgroundHarness({
    initialLocal: { settings: { sensorLockdownShield: false } }
  });
  await lockHarness.sendMessage({
    action: 'setEndpointLockdown',
    active: true,
    reason: 'Sensor hardware lockdown test'
  });
  await new Promise((r) => setTimeout(r, 80));

  const eff = await lockHarness.sendMessage({ action: 'getEffectiveSettings' });
  assert.equal(eff.settings.sensorLockdownShield, true);
  assert.ok(lockHarness.getDynamicRules().some((r) => r.id === 2601));
});

function createMainWorldSensorSandbox(hostname) {
  const code = fs.readFileSync(path.join(REPO_ROOT, 'main_world.js'), 'utf8');
  const windowListeners = {};
  const dispatchedEvents = [];
  const rawCalls = [];

  const navObj = {
    sendBeacon: () => true,
    geolocation: {
      getCurrentPosition: (okCb) => {
        rawCalls.push('geolocation');
        if (okCb) okCb({ coords: { latitude: 37.77, longitude: -122.41 } });
      },
      watchPosition: () => {
        rawCalls.push('watchPosition');
        return 42;
      }
    },
    mediaDevices: {
      getUserMedia: async () => {
        rawCalls.push('getUserMedia');
        return { stream: 'ok' };
      },
      getDisplayMedia: async () => {
        rawCalls.push('getDisplayMedia');
        return { display: 'ok' };
      }
    },
    usb: { requestDevice: async () => { rawCalls.push('usb'); return { id: 'usb1' }; } },
    bluetooth: { requestDevice: async () => { rawCalls.push('bluetooth'); return { id: 'bt1' }; } },
    serial: { requestPort: async () => { rawCalls.push('serial'); return { id: 'ser1' }; } },
    hid: { requestDevice: async () => { rawCalls.push('hid'); return { id: 'hid1' }; } }
  };

  const sandbox = {
    window: null,
    self: null,
    document: { documentElement: {} },
    Document: { prototype: { querySelector: () => null, querySelectorAll: () => [] } },
    navigator: navObj,
    Object,
    Array,
    Map,
    Set,
    URL,
    URLSearchParams,
    Promise,
    TypeError,
    Error,
    DOMException: class MockDOMException extends Error {
      constructor(message, name) {
        super(message);
        this.name = name;
      }
    },
    Proxy,
    CustomEvent: function (type, opts) { return { type, detail: opts && opts.detail }; },
    HTMLIFrameElement: { prototype: {} },
    sessionStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    console,
    location: { hostname, href: `https://${hostname}/` },
    addEventListener: (t, fn) => {
      if (!windowListeners[t]) windowListeners[t] = [];
      windowListeners[t].push(fn);
    },
    dispatchEvent: (ev) => dispatchedEvents.push(ev)
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;

  vm.runInNewContext(code, sandbox);
  return { navObj, windowListeners, dispatchedEvents, rawCalls };
}

test('main_world.js blocks Geolocation, Media, WebUSB/BT/Serial/HID on untrusted sites and honors conferencing + whitelist', async () => {
  // 1. Untrusted site with sensorLockdownShield enabled
  const untrusted = createMainWorldSensorSandbox('untrusted-probe.example');
  for (const fn of untrusted.windowListeners.__bc_config_sync || []) {
    fn({ detail: JSON.stringify({ active: true, sensorLockdownShield: true, whitelistedDomains: [] }) });
  }

  let geoError = null;
  untrusted.navObj.geolocation.getCurrentPosition(
    () => assert.fail('Geolocation success callback must not fire under sensor lockdown'),
    (err) => { geoError = err; }
  );
  assert.equal(geoError && geoError.code, 1);

  await assert.rejects(() => untrusted.navObj.mediaDevices.getUserMedia({ video: true }), /NotAllowedError|Sensor Lockdown/);
  await assert.rejects(() => untrusted.navObj.mediaDevices.getDisplayMedia({ video: true }), /NotAllowedError|Sensor Lockdown/);
  await assert.rejects(() => untrusted.navObj.usb.requestDevice({}), /WebUSB/);
  await assert.rejects(() => untrusted.navObj.bluetooth.requestDevice({}), /WebBluetooth/);
  await assert.rejects(() => untrusted.navObj.serial.requestPort({}), /WebSerial/);
  await assert.rejects(() => untrusted.navObj.hid.requestDevice({}), /WebHID/);
  assert.equal(untrusted.rawCalls.length, 0, 'Underlying browser hardware APIs must never be invoked when blocked');

  const sensorEvents = untrusted.dispatchedEvents.filter((e) => e.type === '__bc_sensor_shield_event');
  assert.equal(sensorEvents.length, 7);

  // Whitelisting immediately restores hardware APIs
  for (const fn of untrusted.windowListeners.__bc_config_sync || []) {
    fn({ detail: JSON.stringify({ active: true, sensorLockdownShield: true, whitelistedDomains: ['untrusted-probe.example'] }) });
  }
  const allowedUsb = await untrusted.navObj.usb.requestDevice({});
  assert.equal(allowedUsb.id, 'usb1');

  // 2. Approved conferencing host exempts camera/mic while still blocking WebUSB
  const conf = createMainWorldSensorSandbox('meet.google.com');
  for (const fn of conf.windowListeners.__bc_config_sync || []) {
    fn({ detail: JSON.stringify({ active: true, sensorLockdownShield: true, whitelistedDomains: [] }) });
  }
  const mediaRes = await conf.navObj.mediaDevices.getUserMedia({ audio: true, video: true });
  assert.equal(mediaRes.stream, 'ok');
  await assert.rejects(() => conf.navObj.usb.requestDevice({}), /WebUSB/);
});

test('engine.js relays sensorLockdownShield config and logs __bc_sensor_shield_event alerts', async () => {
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
    location: { hostname: 'sensor.example', href: 'https://sensor.example/', origin: 'https://sensor.example' },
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
            cb({ settings: { sensorLockdownShield: true, whitelistedDomains: [] } });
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
  assert.equal(JSON.parse(syncEvents[syncEvents.length - 1].detail).sensorLockdownShield, true);

  for (const fn of winListeners.__bc_sensor_shield_event || []) {
    fn({ detail: JSON.stringify({ action: 'webusb_blocked', details: 'Blocked WebUSB device enumeration on sensor.example' }) });
  }

  assert.ok(
    sentMessages.some((m) => m.action === 'recordAuditLog' && m.entry?.category === 'sensorShield' && m.entry?.action === 'webusb_blocked')
  );
});
