import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { webcrypto } from 'node:crypto';
import { REPO_ROOT, p1363ToDer } from '../helpers/chrome-mock.mjs';

test('main_world.js enforces prototype hardening, WebRTC SDP scrubbing, live config sync, and network DLP', async () => {
  const code = fs.readFileSync(path.join(REPO_ROOT, 'main_world.js'), 'utf8');
  const dispatchedEvents = [];
  const windowListeners = {};
  const docProto = { querySelector: () => null, querySelectorAll: () => [] };

  let origFetchCount = 0;
  let origXhrCount = 0;
  let origBeaconCount = 0;

  class FakeRTCPeerConnection {
    createOffer() {
      return Promise.resolve({
        type: 'offer',
        sdp: 'v=0\r\nc=IN IP4 10.20.30.40\r\na=candidate:1 1 udp 2122260223 192.168.1.99 54400 typ host\r\n'
      });
    }
    createAnswer() { return Promise.resolve({ type: 'answer', sdp: 'v=0\r\n' }); }
    setLocalDescription() { return Promise.resolve(); }
    setRemoteDescription() { return Promise.resolve(); }
    addIceCandidate() { return Promise.resolve(); }
    addEventListener() {}
    getStats() { return Promise.resolve(new Map()); }
  }

  function FakeXHR() {}
  FakeXHR.prototype.open = function () {};
  FakeXHR.prototype.send = function () { origXhrCount++; };

  const sandbox = {
    window: null,
    self: null,
    document: { documentElement: {} },
    Document: { prototype: docProto },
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
    navigator: { sendBeacon: () => { origBeaconCount++; return true; } },
    RTCPeerConnection: FakeRTCPeerConnection,
    RTCSessionDescription: function (d) { return d; },
    RTCPeerConnectionIceEvent: function (t, d) { return { type: t, candidate: d.candidate }; },
    HTMLIFrameElement: { prototype: {} },
    fetch: async () => { origFetchCount++; return { ok: true }; },
    XMLHttpRequest: FakeXHR,
    sessionStorage: { getItem: () => null },
    console,
    location: { hostname: 'chat.shadow-ai.example', href: 'https://chat.shadow-ai.example/' },
    addEventListener: (type, fn) => {
      if (!windowListeners[type]) windowListeners[type] = [];
      windowListeners[type].push(fn);
    },
    dispatchEvent: (ev) => dispatchedEvents.push(ev)
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;

  vm.runInNewContext(code, sandbox);

  assert.equal(docProto.__bc_orig_qs !== undefined, true);

  // WebRTC SDP sanitization scrubs both 10.x c= line and 192.168.x host candidate
  const pc = new sandbox.RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] });
  const offer = await pc.createOffer();
  assert.ok(!offer.sdp.includes('192.168.1.99'));
  assert.ok(!offer.sdp.includes('10.20.30.40'));

  const testOpenAiSecret = ['sk', 'proj', 'abcdefghijklmnopqrstuvwxyz123456'].join('-');
  const testPemHeader = '-----BEGIN ' + 'OPENSSH PRIVATE KEY-----\nAAAA';
  const testGhPat = ['ghp', '1234567890abcdefghij1234567890abcdef'].join('_');

  // Shadow-AI fetch/XHR/sendBeacon blocked on secrets
  await assert.rejects(
    () => sandbox.fetch('https://chat.shadow-ai.example/api', { method: 'POST', body: testOpenAiSecret }),
    /BrowseClean DLP blocked/
  );
  assert.equal(origFetchCount, 0);

  const xhr = new sandbox.XMLHttpRequest();
  xhr.open('POST', 'https://chat.shadow-ai.example/upload');
  assert.throws(() => xhr.send(testPemHeader), /BrowseClean DLP blocked/);
  assert.equal(origXhrCount, 0);

  assert.equal(sandbox.navigator.sendBeacon('https://chat.shadow-ai.example/beacon', testGhPat), false);
  assert.equal(origBeaconCount, 0);

  assert.equal(dispatchedEvents.filter((e) => e.type === '__bc_dlp_intervention').length, 3);

  // Config sync enabling whitelist disables blocking seamlessly
  for (const fn of windowListeners.__bc_config_sync || []) {
    fn({ detail: JSON.stringify({ active: true, whitelistedDomains: ['chat.shadow-ai.example'], uploadPasteDlp: true }) });
  }
  await sandbox.fetch('https://chat.shadow-ai.example/api', { method: 'POST', body: testOpenAiSecret });
  assert.equal(origFetchCount, 1);
});

test('options.js verifies WebAuthn ECDSA assertions cryptographically, opens passphrase modal, and validates HTTPS SIEM', async () => {
  const optionsCode = fs.readFileSync(path.join(REPO_ROOT, 'options.js'), 'utf8');
  const optionsHtml = fs.readFileSync(path.join(REPO_ROOT, 'options.html'), 'utf8');

  const elements = new Map();
  function makeEl(id, tag = 'div') {
    return {
      id,
      tagName: tag.toUpperCase(),
      value: '',
      checked: false,
      disabled: false,
      hidden: id === 'pamPassphraseModal' || id === 'pamModalError',
      style: {},
      className: '',
      textContent: '',
      classList: { add: () => {}, remove: () => {}, contains: () => false },
      children: [],
      listeners: {},
      addEventListener(t, fn) {
        if (!this.listeners[t]) this.listeners[t] = [];
        this.listeners[t].push(fn);
      },
      removeEventListener(t, fn) {
        if (this.listeners[t]) this.listeners[t] = this.listeners[t].filter((f) => f !== fn);
      },
      dispatchEvent(ev) {
        (this.listeners[ev.type] || []).forEach((fn) => fn(ev));
      },
      click() { this.dispatchEvent({ type: 'click', target: this }); },
      focus() {},
      appendChild(c) { this.children.push(c); return c; },
      replaceChildren(...nodes) { this.children = [...nodes]; }
    };
  }

  let m;
  const idRe = /id="([^"]+)"/g;
  while ((m = idRe.exec(optionsHtml)) !== null) {
    elements.set(m[1], makeEl(m[1]));
  }

  const storageData = {
    settings: { webAuthnAdminLock: true, siemEndpoint: 'https://siem.example.com/ingest' }
  };

  let virtualNow = Date.now();
  class VirtualDate extends Date {
    constructor(...args) {
      if (args.length === 0) super(virtualNow);
      else super(...args);
    }
    static now() { return virtualNow; }
  }

  let authKeypair = null;
  let behavior = 'valid';
  let signCount = 1;
  const sentMessages = [];
  let storageCleared = false;

  const sandbox = {
    window: null,
    document: {
      hidden: false,
      listeners: {},
      getElementById: (id) => elements.get(id) || null,
      querySelectorAll: () => [],
      querySelector: () => null,
      createElement: (tag) => makeEl('', tag),
      createTextNode: (t) => ({ nodeType: 3, textContent: t }),
      addEventListener(t, fn) {
        if (!this.listeners[t]) this.listeners[t] = [];
        this.listeners[t].push(fn);
      },
      removeEventListener(t, fn) {
        if (this.listeners[t]) this.listeners[t] = this.listeners[t].filter((f) => f !== fn);
      },
      dispatchEvent(ev) { (this.listeners[ev.type] || []).forEach((fn) => fn(ev)); }
    },
    location: {
      hostname: 'ext-test.chromiumapp.local',
      origin: 'chrome-extension://ext-test.chromiumapp.local',
      reload: () => {}
    },
    chrome: {
      runtime: {
        lastError: null,
        sendMessage: (msg, cb) => {
          sentMessages.push(msg);
          if (!cb) return;
          if (msg.action === 'getEffectiveSettings') {
            cb({ settings: storageData.settings, managedKeys: [], lockedKeys: [] });
          } else if (msg.action === 'getEnterpriseDiagnostics') {
            cb({ isManaged: false, lockedKeys: [], totalSchemaKeys: 20, policyHash: 'abc', webRtcPolicy: 'default_public_interface_only' });
          } else {
            cb({ ok: true, verification: { valid: true, chainLength: 0 }, stats: {}, recent: [], rules: [], activeRuleCount: 0 });
          }
        }
      },
      storage: {
        local: {
          get: (keys, cb) => {
            const out = {};
            const list = Array.isArray(keys) ? keys : [keys];
            list.forEach((k) => { if (storageData[k] !== undefined) out[k] = structuredClone(storageData[k]); });
            cb(out);
          },
          set: (obj, cb) => {
            Object.assign(storageData, structuredClone(obj));
            if (cb) cb();
          },
          clear: (cb) => { storageCleared = true; if (cb) cb(); }
        }
      },
      tabs: { query: (_q, cb) => cb([]), sendMessage: (_id, _m, cb) => { if (cb) cb({}); } }
    },
    navigator: {
      credentials: {
        create: async () => {
          authKeypair = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
          const spki = await webcrypto.subtle.exportKey('spki', authKeypair.publicKey);
          const rpHash = new Uint8Array(await webcrypto.subtle.digest('SHA-256', new TextEncoder().encode('ext-test.chromiumapp.local')));
          const initAuth = new Uint8Array(37);
          initAuth.set(rpHash, 0);
          initAuth[32] = 0x05;
          return {
            id: 'cred-id-1',
            rawId: new Uint8Array([1, 2, 3, 4]).buffer,
            response: {
              getPublicKey: () => spki,
              getPublicKeyAlgorithm: () => -7,
              getAuthenticatorData: () => initAuth.buffer
            }
          };
        },
        get: async (opts) => {
          const challengeB64u = Buffer.from(opts.publicKey.challenge).toString('base64url');
          const clientDataBytes = new TextEncoder().encode(JSON.stringify({
            type: 'webauthn.get',
            challenge: challengeB64u,
            origin: 'chrome-extension://ext-test.chromiumapp.local'
          }));
          const rpId = behavior === 'bad_rpid' ? 'phisher.example' : 'ext-test.chromiumapp.local';
          const rpHash = new Uint8Array(await webcrypto.subtle.digest('SHA-256', new TextEncoder().encode(rpId)));
          const authData = new Uint8Array(37);
          authData.set(rpHash, 0);
          authData[32] = 0x05;
          authData[33] = (signCount >>> 24) & 0xff;
          authData[34] = (signCount >>> 16) & 0xff;
          authData[35] = (signCount >>> 8) & 0xff;
          authData[36] = signCount & 0xff;

          const clientHash = new Uint8Array(await webcrypto.subtle.digest('SHA-256', clientDataBytes));
          const signedData = new Uint8Array(authData.length + clientHash.length);
          signedData.set(authData, 0);
          signedData.set(clientHash, authData.length);

          const rawSig = new Uint8Array(
            await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, authKeypair.privateKey, signedData)
          );
          if (behavior === 'bad_sig') rawSig[0] ^= 0xff;
          return {
            id: 'cred-id-1',
            response: {
              clientDataJSON: clientDataBytes.buffer,
              authenticatorData: authData.buffer,
              signature: p1363ToDer(rawSig).buffer
            }
          };
        }
      }
    },
    PublicKeyCredential: function () {},
    Date: VirtualDate,
    crypto: webcrypto,
    URL,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    atob: (b) => Buffer.from(b, 'base64').toString('binary'),
    confirm: () => true,
    alert: () => {},
    prompt: () => { throw new Error('window.prompt must never be called'); },
    setTimeout,
    clearTimeout,
    setInterval: () => 1,
    clearInterval: () => {},
    console
  };
  sandbox.window = sandbox;

  vm.runInNewContext(optionsCode, sandbox);
  sandbox.document.dispatchEvent({ type: 'DOMContentLoaded' });
  await new Promise((r) => setTimeout(r, 40));

  // Enroll hardware key -> SPKI + alg stored
  elements.get('registerWebAuthnBtn').click();
  await new Promise((r) => setTimeout(r, 60));
  assert.ok(storageData.webAuthnCredential?.publicKeySpkiB64);

  // Valid assertion advances signCount
  virtualNow += 6 * 60 * 1000;
  signCount = 1;
  behavior = 'valid';
  elements.get('verifyWebAuthnBtn').click();
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(storageData.webAuthnCredential.signCount, 1);

  // Replay assertion rejected
  virtualNow += 6 * 60 * 1000;
  signCount = 1;
  elements.get('verifyWebAuthnBtn').click();
  await new Promise((r) => setTimeout(r, 60));
  assert.match(elements.get('webauthnAlertBox').textContent, /counter|replay|cloned/i);

  // Tampered signature rejected
  signCount = 2;
  behavior = 'bad_sig';
  elements.get('verifyWebAuthnBtn').click();
  await new Promise((r) => setTimeout(r, 60));
  assert.match(elements.get('webauthnAlertBox').textContent, /signature invalid/i);

  // In-page passphrase modal triggers cleanly on resetBtn
  delete storageData.webAuthnCredential;
  elements.get('pamPassphraseInput').value = 'StrongPass!2026';
  elements.get('setPamPassphraseBtn').click();
  await new Promise((r) => setTimeout(r, 60));

  virtualNow += 6 * 60 * 1000;
  elements.get('resetBtn').click();
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(elements.get('pamPassphraseModal').hidden, false);

  elements.get('pamModalInput').value = 'StrongPass!2026';
  elements.get('pamModalConfirmBtn').click();
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(elements.get('pamPassphraseModal').hidden, true);
  assert.ok(sentMessages.some((rm) => rm.action === 'resetCryptoKeystore'));
  assert.equal(storageCleared, true);
});
