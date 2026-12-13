import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { webcrypto } from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

export function p1363ToDer(sigBytes) {
  const rRaw = sigBytes.slice(0, 32);
  const sRaw = sigBytes.slice(32, 64);
  const encodeInt = (bytes) => {
    let i = 0;
    while (i < bytes.length - 1 && bytes[i] === 0) i++;
    let trimmed = bytes.slice(i);
    if (trimmed[0] & 0x80) {
      const prefixed = new Uint8Array(trimmed.length + 1);
      prefixed[0] = 0x00;
      prefixed.set(trimmed, 1);
      trimmed = prefixed;
    }
    const out = new Uint8Array(2 + trimmed.length);
    out[0] = 0x02;
    out[1] = trimmed.length;
    out.set(trimmed, 2);
    return out;
  };
  const rDer = encodeInt(rRaw);
  const sDer = encodeInt(sRaw);
  const out = new Uint8Array(2 + rDer.length + sDer.length);
  out[0] = 0x30;
  out[1] = rDer.length + sDer.length;
  out.set(rDer, 2);
  out.set(sDer, 2 + rDer.length);
  return out;
}

export function createIndexedDbMock() {
  const databases = new Map();

  function makeReq(executor) {
    const req = { result: undefined, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
    queueMicrotask(() => {
      try {
        executor(req);
      } catch (err) {
        req.error = err;
        if (typeof req.onerror === 'function') req.onerror({ target: req });
      }
    });
    return req;
  }

  return {
    _databases: databases,
    open(name, version) {
      return makeReq((req) => {
        let dbEntry = databases.get(name);
        const isUpgrade = !dbEntry || (version && dbEntry.version < version);
        if (!dbEntry) {
          dbEntry = { version: version || 1, stores: new Map() };
          databases.set(name, dbEntry);
        } else if (version) {
          dbEntry.version = version;
        }

        const db = {
          objectStoreNames: {
            contains: (s) => dbEntry.stores.has(s)
          },
          createObjectStore: (s) => {
            if (!dbEntry.stores.has(s)) dbEntry.stores.set(s, new Map());
            return {};
          },
          transaction: (storeName) => {
            const tx = { oncomplete: null, onerror: null, error: null };
            const store = {
              get: (key) => makeReq((r) => {
                const map = dbEntry.stores.get(storeName) || new Map();
                r.result = map.has(key) ? map.get(key) : undefined;
                if (typeof r.onsuccess === 'function') r.onsuccess({ target: r });
              }),
              put: (val, key) => makeReq((r) => {
                if (!dbEntry.stores.has(storeName)) dbEntry.stores.set(storeName, new Map());
                dbEntry.stores.get(storeName).set(key, val);
                r.result = key;
                if (typeof r.onsuccess === 'function') r.onsuccess({ target: r });
                queueMicrotask(() => { if (typeof tx.oncomplete === 'function') tx.oncomplete(); });
              }),
              delete: (key) => makeReq((r) => {
                const map = dbEntry.stores.get(storeName);
                if (map) map.delete(key);
                if (typeof r.onsuccess === 'function') r.onsuccess({ target: r });
                queueMicrotask(() => { if (typeof tx.oncomplete === 'function') tx.oncomplete(); });
              }),
              clear: () => makeReq((r) => {
                const map = dbEntry.stores.get(storeName);
                if (map) map.clear();
                if (typeof r.onsuccess === 'function') r.onsuccess({ target: r });
                queueMicrotask(() => { if (typeof tx.oncomplete === 'function') tx.oncomplete(); });
              })
            };
            tx.objectStore = () => store;
            return tx;
          },
          close: () => {}
        };
        req.result = db;
        if (isUpgrade && typeof req.onupgradeneeded === 'function') {
          req.onupgradeneeded({ target: req });
        }
        if (typeof req.onsuccess === 'function') {
          req.onsuccess({ target: req });
        }
      });
    },
    deleteDatabase(name) {
      return makeReq((req) => {
        databases.delete(name);
        if (typeof req.onsuccess === 'function') req.onsuccess({ target: req });
      });
    }
  };
}

export async function createBackgroundHarness(options = {}) {
  const code = fs.readFileSync(path.join(REPO_ROOT, 'background.js'), 'utf8');
  const localStore = structuredClone(options.initialLocal || {});
  const managedStore = structuredClone(options.initialManaged || {});
  let dynamicRules = structuredClone(options.initialDnrRules || []);
  let currentWebRtcPolicy = options.initialWebRtcPolicy || 'default_public_interface_only';
  const listeners = { onMessage: [], onAlarm: [], onChanged: [] };
  const alarmsCreated = [];
  const fetchCalls = [];
  let fetchHandler = options.fetchHandler || (async () => ({ ok: true, status: 200, statusText: 'OK' }));

  const idbMock = createIndexedDbMock();

  const chromeMock = {
    runtime: {
      id: 'browseclean-test-ext-id',
      lastError: null,
      getManifest: () => ({ version: '1.1.0' }),
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: (fn) => listeners.onMessage.push(fn) }
    },
    commands: { onCommand: { addListener: () => {} } },
    storage: {
      local: {
        get: (keys, cb) => {
          const out = {};
          if (typeof keys === 'string') {
            if (localStore[keys] !== undefined) out[keys] = structuredClone(localStore[keys]);
          } else if (Array.isArray(keys)) {
            keys.forEach((k) => {
              if (localStore[k] !== undefined) out[k] = structuredClone(localStore[k]);
            });
          } else {
            Object.keys(localStore).forEach((k) => {
              out[k] = structuredClone(localStore[k]);
            });
          }
          if (cb) cb(out);
        },
        set: (obj, cb) => {
          const changes = {};
          for (const [k, v] of Object.entries(obj)) {
            changes[k] = { oldValue: localStore[k], newValue: v };
            localStore[k] = structuredClone(v);
          }
          listeners.onChanged.forEach((fn) => fn(changes, 'local'));
          if (cb) cb();
        },
        remove: (keys, cb) => {
          const list = Array.isArray(keys) ? keys : [keys];
          list.forEach((k) => delete localStore[k]);
          if (cb) cb();
        }
      },
      managed: {
        get: (_keys, cb) => cb(structuredClone(managedStore))
      },
      onChanged: { addListener: (fn) => listeners.onChanged.push(fn) }
    },
    alarms: {
      create: (name, opts) => alarmsCreated.push({ name, opts }),
      clear: (_name, cb) => { if (cb) cb(true); },
      onAlarm: { addListener: (fn) => listeners.onAlarm.push(fn) }
    },
    tabs: { query: (_q, cb) => cb([]), sendMessage: (_id, _m, cb) => { if (cb) cb({}); } },
    privacy: {
      network: {
        webRTCIPHandlingPolicy: {
          set: ({ value }, cb) => {
            currentWebRtcPolicy = value;
            if (cb) cb();
          },
          get: (_opts, cb) => cb({ value: currentWebRtcPolicy })
        }
      }
    },
    declarativeNetRequest: {
      getDynamicRules: (cb) => {
        const res = structuredClone(dynamicRules);
        if (typeof cb === 'function') {
          cb(res);
          return undefined;
        }
        return Promise.resolve(res);
      },
      updateDynamicRules: (opts, cb) => {
        const { removeRuleIds = [], addRules = [] } = opts || {};
        const removeSet = new Set(removeRuleIds);
        dynamicRules = dynamicRules.filter((r) => !removeSet.has(r.id)).concat(structuredClone(addRules));
        if (typeof cb === 'function') {
          cb();
          return undefined;
        }
        return Promise.resolve();
      }
    }
  };

  const sandbox = {
    chrome: chromeMock,
    indexedDB: idbMock,
    crypto: webcrypto,
    TextEncoder,
    TextDecoder,
    URL,
    Blob,
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    atob: (b) => Buffer.from(b, 'base64').toString('binary'),
    setTimeout,
    clearTimeout,
    setInterval: () => 1,
    clearInterval: () => {},
    console,
    fetch: async (url, init) => {
      fetchCalls.push({ url, init });
      return fetchHandler(url, init);
    }
  };

  vm.runInNewContext(code, sandbox);
  await new Promise((r) => setTimeout(r, 40));

  return {
    sandbox,
    localStore,
    managedStore,
    idbMock,
    alarmsCreated,
    fetchCalls,
    getDynamicRules: () => structuredClone(dynamicRules),
    setDynamicRules: (rules) => { dynamicRules = structuredClone(rules); },
    getWebRtcPolicy: () => currentWebRtcPolicy,
    setWebRtcPolicy: (val) => { currentWebRtcPolicy = val; },
    setFetchHandler: (fn) => { fetchHandler = fn; },
    sendMessage: (msg) =>
      new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`Timeout handling action=${msg?.action}`)), 3000);
        const wrappedResolve = (res) => {
          clearTimeout(timer);
          resolve(res);
        };
        let handled = false;
        for (const fn of listeners.onMessage) {
          const ret = fn(msg, {}, wrappedResolve);
          if (ret === true) handled = true;
        }
        if (!handled) {
          // Listener may respond synchronously without returning true
          setTimeout(() => {
            clearTimeout(timer);
            resolve(undefined);
          }, 50);
        }
      }),
    triggerAlarm: async (name) => {
      for (const fn of listeners.onAlarm) {
        fn({ name });
      }
      await new Promise((r) => setTimeout(r, 60));
    }
  };
}
