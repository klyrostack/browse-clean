import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { REPO_ROOT } from '../helpers/chrome-mock.mjs';

async function createEngineHarness(opts = {}) {
  const code = fs.readFileSync(path.join(REPO_ROOT, 'engine.js'), 'utf8');
  const hostname = opts.hostname || 'chat.untrusted-ai.example';
  const sentMessages = [];
  const windowEvents = [];
  const docListeners = {};
  const byId = new Map();

  const effectiveSettings = Object.assign(
    {
      uploadPasteDlp: true,
      dlpEnforcementMode: 'block',
      dlpCustomPatterns: [],
      whitelistedDomains: [],
      blockPhishingSpoofs: true,
      blockSessionSpies: true,
      antiTamperDlp: true,
      blockWebRtcLeak: true,
      blockCookieWalls: false,
      blockChatWidgets: false,
      blockSurveys: false,
      blockNotifications: false,
      blockNewsletters: false,
      unblurPaywalls: false,
      bypassAntiAdblock: false,
      bypassLoginWalls: false,
      breakScrollLocks: false,
      enableCopy: false,
      stripUrlTrackers: false,
      reclaimViewport: false,
      blockClipboardDlp: false,
      protectFormInputs: false,
      customSelectors: []
    },
    opts.settings || {}
  );

  function makeElement(tag = 'div') {
    const el = {
      tagName: tag.toUpperCase(),
      id: '',
      className: '',
      textContent: '',
      innerHTML: '',
      style: { setProperty: () => {}, getPropertyValue: () => '', cssText: '' },
      classList: { contains: () => false, add: () => {}, remove: () => {} },
      dataset: {},
      children: [],
      listeners: {},
      set idProp(v) { this.id = v; },
      appendChild(child) {
        this.children.push(child);
        if (child && child.id) byId.set(child.id, child);
        return child;
      },
      removeChild(child) {
        this.children = this.children.filter((c) => c !== child);
      },
      remove() {
        if (this.id) byId.delete(this.id);
      },
      addEventListener(t, fn) {
        if (!this.listeners[t]) this.listeners[t] = [];
        this.listeners[t].push(fn);
      },
      getAttribute: () => null,
      setAttribute: () => {},
      matches: () => false,
      querySelectorAll: () => [],
      querySelector: () => null,
      getBoundingClientRect: () => ({ top: 0, bottom: 0, left: 0, right: 0, width: 0, height: 0 }),
      closest: () => null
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
    querySelector: () => null,
    querySelectorAll: () => [],
    getElementsByTagName: () => [],
    addEventListener(type, fn) {
      if (!docListeners[type]) docListeners[type] = [];
      docListeners[type].push(fn);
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
        onMessage: { addListener: () => {} },
        sendMessage: (msg, cb) => {
          sentMessages.push(msg);
          if (msg.action === 'getEffectiveSettings') {
            if (cb) cb({ settings: effectiveSettings });
          } else if (cb) {
            cb({ ok: true });
          }
        }
      },
      storage: {
        local: {
          get: (_k, cb) => cb({ settings: effectiveSettings })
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
  sandbox.dispatchEvent = (ev) => windowEvents.push(ev);

  vm.runInNewContext(code, sandbox);
  await new Promise((r) => setTimeout(r, 40));

  function simulatePaste(text) {
    let defaultPrevented = false;
    let propagationStopped = false;
    const ev = {
      type: 'paste',
      clipboardData: {
        getData: (mime) => (mime === 'text/plain' ? text : ''),
        files: []
      },
      preventDefault: () => { defaultPrevented = true; },
      stopImmediatePropagation: () => { propagationStopped = true; }
    };
    doc.dispatchEvent(ev);
    return { defaultPrevented, propagationStopped };
  }

  function simulateFormSubmit(fields) {
    let defaultPrevented = false;
    const formTarget = {
      querySelectorAll: (sel) => {
        if (sel === 'input[type="file"]') return [];
        return fields;
      }
    };
    const ev = {
      type: 'submit',
      target: formTarget,
      preventDefault: () => { defaultPrevented = true; },
      stopImmediatePropagation: () => {}
    };
    doc.dispatchEvent(ev);
    return { defaultPrevented };
  }

  return {
    sandbox,
    sentMessages,
    windowEvents,
    byId,
    simulatePaste,
    simulateFormSubmit,
    getDlpAuditEvents: () => sentMessages.filter((m) => m.action === 'recordAuditLog' && m.entry?.category === 'formDlp').map((m) => m.entry),
    getAllAuditEvents: () => sentMessages.filter((m) => m.action === 'recordAuditLog').map((m) => m.entry)
  };
}

test('Engine Upload/Paste DLP blocks OpenAI, AWS, GitHub, PEM keys, Luhn PCI cards, and custom regexes', async () => {
  const harness = await createEngineHarness({
    settings: {
      dlpCustomPatterns: ['CORP-SECRET-[0-9]{6}', '/INTERNAL_[A-Z]{4}_KEY/']
    }
  });

  const sensitiveSamples = [
    ['OpenAI', 'prompt with ' + ['sk', 'proj', 'abcdefghijklmnopqrstuvwxyz123456'].join('-')],
    ['AWS', 'aws_access_key_id = ' + 'AKIA' + 'IOSFODNN7EXAMPLE'],
    ['GitHub', 'token=' + ['ghp', '1234567890abcdefghij1234567890abcdef'].join('_')],
    ['PEM', '-----BEGIN ' + 'RSA PRIVATE KEY-----\nMIIEowIBAAK'],
    ['LuhnCard', 'card=4111-1111-1111-1111'],
    ['CustomRaw', 'leaked CORP-SECRET-987654 here'],
    ['CustomSlash', 'payload INTERNAL_PROD_KEY exposed']
  ];

  for (const [name, payload] of sensitiveSamples) {
    const res = harness.simulatePaste(payload);
    assert.equal(res.defaultPrevented, true, `Expected ${name} secret paste to be prevented`);
    assert.equal(res.propagationStopped, true, `Expected ${name} secret paste propagation to stop`);
  }

  const events = harness.getDlpAuditEvents();
  assert.equal(events.length, sensitiveSamples.length);
  assert.ok(events.every((e) => e.action === 'paste_secret_blocked'));

  // Benign payload should pass cleanly (4111-1111-1111-1112 fails Luhn!)
  const benign = harness.simulatePaste('Just a normal sprint note and 4111-1111-1111-1112 non-Luhn test digits.');
  assert.equal(benign.defaultPrevented, false);
});

test('Engine DLP audit mode logs without blocking, and form submit inspection catches secrets', async () => {
  const auditHarness = await createEngineHarness({
    settings: { dlpEnforcementMode: 'audit' }
  });
  const pasteAudit = auditHarness.simulatePaste('secret ' + ['sk', 'proj', 'abcdefghijklmnopqrstuvwxyz123456'].join('-'));
  assert.equal(pasteAudit.defaultPrevented, false, 'Audit mode must not block paste');
  assert.equal(auditHarness.getDlpAuditEvents()[0].action, 'paste_secret_audited');

  const blockHarness = await createEngineHarness({ settings: { dlpEnforcementMode: 'block' } });
  const formRes = blockHarness.simulateFormSubmit([
    { name: 'prompt', value: 'Bearer ' + ['sk', 'live', '1234567890abcdefghijklmnopqr'].join('_') }
  ]);
  assert.equal(formRes.defaultPrevented, true, 'Form post with Stripe live secret must be blocked');
  assert.equal(blockHarness.getDlpAuditEvents()[0].action, 'form_post_secret_blocked');
});

test('Engine phishing detector blocks Punycode IDN, mixed-script homoglyphs, and brand lookalikes but allows legit domain', async () => {
  const puny = await createEngineHarness({ hostname: 'xn--pple-43d.com' });
  assert.ok(puny.byId.get('browseclean-phishing-barrier'), 'Punycode domain must trigger phishing barrier');
  assert.ok(puny.getAllAuditEvents().some((e) => e.action === 'phishing_spoof_blocked'));

  const homoglyph = await createEngineHarness({ hostname: 'payp\u0430l-login.example' });
  assert.ok(homoglyph.byId.get('browseclean-phishing-barrier'), 'Mixed Latin/Cyrillic homoglyph must trigger phishing barrier');

  const legit = await createEngineHarness({ hostname: 'login.microsoft.com' });
  assert.equal(legit.byId.get('browseclean-phishing-barrier'), undefined, 'Legitimate microsoft.com subdomain must not trigger barrier');
});
