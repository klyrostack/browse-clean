import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { REPO_ROOT, createBackgroundHarness } from '../helpers/chrome-mock.mjs';

test('background.js compiles Anti-Clickjacking DNR rule #2401, honors exclusions, and enables it under Lockdown', async () => {
  const harness = await createBackgroundHarness({
    initialLocal: {
      settings: {
        antiClickjacking: true,
        linkSafetyShield: true,
        cspExemptDomains: ['legacy-sso.internal'],
        whitelistedDomains: ['intranet.corp']
      }
    }
  });

  await new Promise((r) => setTimeout(r, 80));
  const rules = harness.getDynamicRules();
  const rule2401 = rules.find((r) => r.id === 2401);
  assert.ok(rule2401, 'Expected Anti-Clickjacking DNR rule #2401 when antiClickjacking is true');
  assert.equal(rule2401.action.type, 'modifyHeaders');
  assert.equal(rule2401.action.responseHeaders[0].header, 'Content-Security-Policy');
  assert.equal(rule2401.action.responseHeaders[0].operation, 'append');
  assert.equal(rule2401.action.responseHeaders[0].value, "frame-ancestors 'self'");
  assert.ok(rule2401.condition.excludedInitiatorDomains.includes('intranet.corp'));
  assert.ok(rule2401.condition.excludedRequestDomains.includes('legacy-sso.internal'));

  const diag = await harness.sendMessage({ action: 'getDeclarativeNetworkDiagnostics' });
  assert.equal(diag.clickjackingShieldRuleCount, 1);
  assert.equal(diag.antiClickjackingEnabled, true);

  // Verify Lockdown forces antiClickjacking + linkSafetyShield even if previously disabled
  const lockdownHarness = await createBackgroundHarness({
    initialLocal: {
      settings: {
        antiClickjacking: false,
        linkSafetyShield: false
      }
    }
  });
  await lockdownHarness.sendMessage({
    action: 'setEndpointLockdown',
    active: true,
    reason: 'Clickjacking shield lockdown verification'
  });
  await new Promise((r) => setTimeout(r, 80));

  const eff = await lockdownHarness.sendMessage({ action: 'getEffectiveSettings' });
  assert.equal(eff.settings.antiClickjacking, true);
  assert.equal(eff.settings.linkSafetyShield, true);
  assert.ok(lockdownHarness.getDynamicRules().some((r) => r.id === 2401));
});

test('engine.js hardens target=_blank rel attributes and blocks dangerous URI or Punycode link clicks', async () => {
  const code = fs.readFileSync(path.join(REPO_ROOT, 'engine.js'), 'utf8');
  const hostname = 'app.enterprise.example';
  const sentMessages = [];
  const docListeners = {};
  const winListeners = {};

  function makeAnchor({ href = '', target = '', rel = '' } = {}) {
    const attrs = { href, target, rel };
    const anchor = {
      tagName: 'A',
      href,
      target,
      rel,
      dataset: {},
      style: { setProperty: () => {}, cssText: '' },
      classList: { contains: () => false, add: () => {}, remove: () => {} },
      getAttribute: (name) => (Object.prototype.hasOwnProperty.call(attrs, name) ? attrs[name] : null),
      setAttribute: (name, val) => {
        attrs[name] = val;
        if (name === 'rel') anchor.rel = val;
        if (name === 'href') anchor.href = val;
        if (name === 'target') anchor.target = val;
      },
      hasAttribute: (name) => Boolean(attrs[name]),
      matches: () => false,
      closest: (sel) => (sel && sel.includes('a[href]') ? anchor : null)
    };
    return anchor;
  }

  const extBlank = makeAnchor({ href: 'https://partner.external.org/report', target: '_blank', rel: '' });
  const sameOriginBlank = makeAnchor({ href: 'https://app.enterprise.example/docs', target: '_blank', rel: '' });
  const anchors = [extBlank, sameOriginBlank];

  const doc = {
    readyState: 'complete',
    referrer: 'https://external-attacker.example/launch',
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
    createElement: () => ({
      style: { cssText: '', setProperty: () => {} },
      classList: { add: () => {}, remove: () => {}, contains: () => false },
      appendChild: () => {},
      remove: () => {}
    }),
    getElementById: () => null,
    querySelector: () => null,
    querySelectorAll: (sel) => (sel === 'a[target="_blank"][href]' ? anchors : []),
    getElementsByTagName: () => [],
    addEventListener(type, fn) {
      if (!docListeners[type]) docListeners[type] = [];
      docListeners[type].push(fn);
    },
    removeEventListener() {},
    dispatchEvent(ev) {
      for (const fn of docListeners[ev.type] || []) fn(ev);
    }
  };

  class NoopObserver {
    observe() {}
    disconnect() {}
  }

  const sandbox = {
    window: null,
    self: null,
    opener: { location: 'https://external-attacker.example/' },
    document: doc,
    Document: { prototype: { querySelector: () => null, querySelectorAll: () => [] } },
    EventTarget: { prototype: { addEventListener: () => {} } },
    Element: {
      prototype: {
        remove: () => {},
        setAttribute(k, v) { this.setAttribute(k, v); }
      }
    },
    HTMLElement: { prototype: {} },
    CSSStyleDeclaration: { prototype: {} },
    Node: { prototype: {}, ELEMENT_NODE: 1 },
    URL,
    NodeFilter: { SHOW_TEXT: 4, SHOW_ELEMENT: 1 },
    CSS: { escape: (s) => String(s) },
    location: { hostname, href: `https://${hostname}/dashboard`, origin: `https://${hostname}` },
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
            cb({ settings: { linkSafetyShield: true, blockPhishingSpoofs: true, whitelistedDomains: [] } });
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
    dispatchEvent: () => {},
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

  // Cross-origin opener nullified & target=_blank hardened
  assert.equal(sandbox.opener, null, 'Cross-origin window.opener should be nullified');
  assert.ok(extBlank.rel.includes('noopener') && extBlank.rel.includes('noreferrer'));
  assert.equal(sameOriginBlank.rel, '', 'Same-origin target=_blank should remain unmodified');

  // Block dangerous data:text/html link click
  const badDataLink = makeAnchor({ href: '  data:text/html,<script>alert(1)</script>' });
  let dataPrevented = false;
  doc.dispatchEvent({
    type: 'click',
    target: badDataLink,
    preventDefault: () => { dataPrevented = true; },
    stopImmediatePropagation: () => {}
  });
  assert.equal(dataPrevented, true, 'data:text/html link click must be blocked');

  // Block deceptive Punycode link click before navigation
  const punyLink = makeAnchor({ href: 'https://xn--googl-fsa.com/auth' });
  let punyPrevented = false;
  doc.dispatchEvent({
    type: 'click',
    target: punyLink,
    preventDefault: () => { punyPrevented = true; },
    stopImmediatePropagation: () => {}
  });
  assert.equal(punyPrevented, true, 'Punycode phishing link click must be blocked');

  // Allow safe HTTPS navigation
  const safeLink = makeAnchor({ href: 'https://docs.python.org/3/' });
  let safePrevented = false;
  doc.dispatchEvent({
    type: 'click',
    target: safeLink,
    preventDefault: () => { safePrevented = true; },
    stopImmediatePropagation: () => {}
  });
  assert.equal(safePrevented, false, 'Benign HTTPS link must remain clickable');

  // MAIN-world popup URI block event is forwarded to audit log
  for (const fn of winListeners.__bc_link_shield_event || []) {
    fn({ detail: JSON.stringify({ action: 'window_open_dangerous_uri', details: 'Blocked data:text/html popup' }) });
  }

  const auditEntries = sentMessages.filter((m) => m.action === 'recordAuditLog').map((m) => m.entry);
  assert.ok(auditEntries.some((e) => e.category === 'linkShield' && e.action === 'dangerous_uri_blocked'));
  assert.ok(auditEntries.some((e) => e.category === 'phishing' && e.action === 'deceptive_link_blocked'));
  assert.ok(auditEntries.some((e) => e.category === 'linkShield' && e.action === 'window_open_dangerous_uri'));
});

test('main_world.js hardens cross-origin window.open with noopener/noreferrer and blocks unsafe popup URIs', () => {
  const code = fs.readFileSync(path.join(REPO_ROOT, 'main_world.js'), 'utf8');
  const openCalls = [];
  const dispatchedEvents = [];
  const windowListeners = {};

  const sandbox = {
    window: null,
    self: null,
    document: { documentElement: {} },
    Document: { prototype: { querySelector: () => null, querySelectorAll: () => [] } },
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
    navigator: { sendBeacon: () => true },
    HTMLIFrameElement: { prototype: {} },
    sessionStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    console,
    location: { hostname: 'portal.example.com', href: 'https://portal.example.com/home' },
    open: (url, target, features) => {
      openCalls.push({ url, target, features });
      return { closed: false };
    },
    addEventListener: (t, fn) => {
      if (!windowListeners[t]) windowListeners[t] = [];
      windowListeners[t].push(fn);
    },
    dispatchEvent: (ev) => dispatchedEvents.push(ev)
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;

  vm.runInNewContext(code, sandbox);

  const blockedPopup = sandbox.window.open('data:text/html,<script>evil()</script>', '_blank');
  assert.equal(blockedPopup, null, 'data:text/html window.open must be blocked');
  assert.equal(openCalls.length, 0);
  assert.ok(dispatchedEvents.some((ev) => ev.type === '__bc_link_shield_event'));

  const blockedVbs = sandbox.window.open('vbscript:msgbox(1)', '_blank');
  assert.equal(blockedVbs, null, 'vbscript: window.open must be blocked');

  const safePopup = sandbox.window.open('https://thirdparty.example.net/oauth', '_blank', 'width=500,height=600');
  assert.ok(safePopup);
  assert.equal(openCalls.length, 1);
  assert.match(openCalls[0].features, /\bnoopener\b/);
  assert.match(openCalls[0].features, /\bnoreferrer\b/);
});
