/**
 * BrowseClean - Background Service Worker (Manifest V3)
 * Production-grade telemetry, badge management, and state store.
 */

const DEFAULT_SETTINGS = {
  blockCookies: true,
  blockNewsletters: true,
  blockChats: true,
  restoreScroll: true,
  stopAutoplay: true,
  blockNotifications: true,
  blockSurveys: true,
  unblurContent: true,
  unlockCopy: true,
  cleanUrls: true,
  blockAntiAdblock: true,
  blockLoginWalls: true,
  reclaimViewport: true,
  blockSessionSpies: true,
  auditLogging: true,
  antiTamperDlp: true,
  blockWebRtcLeak: true,
  webRtcPolicyMode: 'default_public_interface_only',
  blockPhishingSpoofs: true,
  clipboardDlp: true,
  uploadPasteDlp: true,
  dlpEnforcementMode: 'block',
  dlpCustomPatterns: [],
  siemForwarding: false,
  siemEndpoint: '',
  siemAuthHeader: '',
  siemFormat: 'ecs_json',
  siemBatchSize: 10,
  postureMonitoring: true,
  postureHeartbeatMinutes: 15,
  autoHealDrift: true,
  streamPostureToSiem: true,
  strictLockdownMode: false,
  autoLockdownOnCriticalThreat: false,
  webAuthnAdminLock: false,
  declarativeSupplyChain: true,
  dynamicCspHardening: true,
  cspMode: 'standard',
  stripCrossSiteHeaders: true,
  referrerSanitizeMode: 'cross_origin_strip',
  antiClickjacking: false,
  linkSafetyShield: true,
  antiFingerprintShield: false,
  sensorLockdownShield: false,
  blockRiskyDownloads: false,
  riskyDownloadExtensions: [],
  fleetPolicySync: false,
  fleetPolicyUrl: '',
  fleetPolicyPublicKeyJwk: '',
  fleetPolicySyncMinutes: 15,
  blockedScriptDomains: [],
  blockedNavigationDomains: [],
  cspExemptDomains: [],
  whitelistedDomains: [],
  customSelectors: []
};

// Lifecycle: Install & Update
chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.get(['settings', 'stats'], (result) => {
    if (!result.settings) {
      chrome.storage.local.set({ settings: DEFAULT_SETTINGS });
    } else {
      // Migrate missing fields if updating
      const updated = Object.assign({}, DEFAULT_SETTINGS, result.settings);
      chrome.storage.local.set({ settings: updated });
    }
    if (!result.stats) {
      chrome.storage.local.set({
        stats: {
          totalBlocked: 0,
          sitesCleaned: 0
        }
      });
    }
  });

  if (chrome.action && chrome.action.setBadgeBackgroundColor) {
    chrome.action.setBadgeBackgroundColor({ color: '#3B82F6' });
  }
  enforceWebRtcPolicy();
  enforceDeclarativeRules();
  syncPostureAlarm();
  syncFleetPolicyAlarm();
});

// Lifecycle: Browser Startup
if (chrome.runtime && chrome.runtime.onStartup && chrome.runtime.onStartup.addListener) {
  chrome.runtime.onStartup.addListener(() => {
    enforceWebRtcPolicy();
    enforceDeclarativeRules();
    syncPostureAlarm();
    syncFleetPolicyAlarm();
    flushPersistedSiemQueue();
  });
}

// Shortcut commands listener (e.g. Alt+Z for Element Zapper)
chrome.commands.onCommand.addListener((command) => {
  if (command === 'toggle-zapper') {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs && tabs[0] && tabs[0].id) {
        chrome.tabs.sendMessage(tabs[0].id, { action: 'startZapper' }).catch(() => {});
      }
    });
  }
});

// Resolve effective settings taking Chrome Enterprise Managed Policy and signed Fleet Policy into account
const FLEET_POLICY_ALLOWED_KEYS = [
  'blockCookies', 'blockNewsletters', 'blockChats', 'restoreScroll',
  'stopAutoplay', 'blockNotifications', 'blockSurveys', 'unblurContent',
  'unlockCopy', 'cleanUrls', 'blockAntiAdblock', 'blockLoginWalls',
  'reclaimViewport', 'blockSessionSpies', 'auditLogging', 'antiTamperDlp',
  'blockWebRtcLeak', 'webRtcPolicyMode', 'blockPhishingSpoofs', 'clipboardDlp',
  'uploadPasteDlp', 'dlpEnforcementMode', 'dlpCustomPatterns',
  'siemForwarding', 'siemEndpoint', 'siemFormat', 'siemBatchSize',
  'postureMonitoring', 'postureHeartbeatMinutes', 'autoHealDrift', 'streamPostureToSiem',
  'strictLockdownMode', 'autoLockdownOnCriticalThreat',
  'webAuthnAdminLock', 'declarativeSupplyChain', 'dynamicCspHardening', 'cspMode',
  'stripCrossSiteHeaders', 'referrerSanitizeMode',
  'antiClickjacking', 'linkSafetyShield',
  'antiFingerprintShield', 'sensorLockdownShield',
  'blockRiskyDownloads', 'riskyDownloadExtensions',
  'blockedScriptDomains', 'blockedNavigationDomains', 'cspExemptDomains', 'whitelistedDomains'
];

const FLEET_POLICY_ENUMS = {
  webRtcPolicyMode: ['default_public_interface_only', 'disable_non_proxied_udp'],
  dlpEnforcementMode: ['block', 'audit'],
  siemFormat: ['ecs_json', 'cef', 'rfc5424'],
  cspMode: ['standard', 'strict'],
  referrerSanitizeMode: ['cross_origin_strip', 'strict_all_strip']
};

function sanitizeRemoteFleetPolicy(rawPolicy) {
  if (!rawPolicy || typeof rawPolicy !== 'object' || Array.isArray(rawPolicy)) {
    return {};
  }
  const clean = {};
  for (const key of FLEET_POLICY_ALLOWED_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(rawPolicy, key)) continue;
    const val = rawPolicy[key];
    const defaultVal = DEFAULT_SETTINGS[key];

    if (Array.isArray(defaultVal)) {
      if (Array.isArray(val)) {
        clean[key] = Array.from(new Set(
          val.filter((item) => typeof item === 'string').map((item) => item.trim()).filter(Boolean)
        ));
      }
    } else if (typeof defaultVal === 'boolean') {
      if (typeof val === 'boolean') {
        clean[key] = val;
      }
    } else if (typeof defaultVal === 'number') {
      const parsed = parseInt(val, 10);
      if (Number.isFinite(parsed)) {
        const max = key === 'siemBatchSize' ? 100 : 1440;
        clean[key] = Math.max(1, Math.min(max, parsed));
      }
    } else if (Object.prototype.hasOwnProperty.call(FLEET_POLICY_ENUMS, key)) {
      if (typeof val === 'string' && FLEET_POLICY_ENUMS[key].includes(val)) {
        clean[key] = val;
      }
    } else if (key === 'siemEndpoint' && typeof val === 'string') {
      if (!val.trim() || validateSecureEndpoint(val, 'SIEM Ingestion Endpoint URL').valid) {
        clean[key] = val.trim();
      }
    }
  }
  return clean;
}

const LOCKDOWN_HARDENED_POLICY = {
  blockSessionSpies: true,
  auditLogging: true,
  antiTamperDlp: true,
  blockWebRtcLeak: true,
  webRtcPolicyMode: 'disable_non_proxied_udp',
  blockPhishingSpoofs: true,
  clipboardDlp: true,
  uploadPasteDlp: true,
  dlpEnforcementMode: 'block',
  postureMonitoring: true,
  autoHealDrift: true,
  declarativeSupplyChain: true,
  dynamicCspHardening: true,
  cspMode: 'strict',
  stripCrossSiteHeaders: true,
  referrerSanitizeMode: 'strict_all_strip',
  antiClickjacking: true,
  linkSafetyShield: true,
  antiFingerprintShield: true,
  sensorLockdownShield: true,
  blockRiskyDownloads: true
};

function resolveEffectiveSettings(callback) {
  chrome.storage.local.get(['settings', 'fleetPolicySnapshot', 'autoLockdownState'], (localRes) => {
    const local = Object.assign({}, DEFAULT_SETTINGS, localRes.settings || {});
    const applyLayering = (managedSettings, isManaged) => {
      const baseWithManagedPrecheck = Object.assign({}, local, managedSettings || {});
      const fleetSyncEnabled = !!baseWithManagedPrecheck.fleetPolicySync;
      const snapshot = localRes.fleetPolicySnapshot;
      const fleetPolicy = (fleetSyncEnabled && snapshot && snapshot.policy && typeof snapshot.policy === 'object')
        ? sanitizeRemoteFleetPolicy(snapshot.policy)
        : {};
      const fleetKeys = Object.keys(fleetPolicy);

      // Precedence: Local < Verified Fleet Policy < Chrome Managed GPO/MDM
      const effective = Object.assign({}, local, fleetPolicy, managedSettings || {});

      // Union array-based domain and DLP pattern policies across local, fleet, and managed layers
      const unionArrayKeys = [
        'whitelistedDomains',
        'blockedScriptDomains',
        'blockedNavigationDomains',
        'cspExemptDomains',
        'dlpCustomPatterns',
        'riskyDownloadExtensions'
      ];
      unionArrayKeys.forEach((key) => {
        const merged = [];
        if (managedSettings && Array.isArray(managedSettings[key])) merged.push(...managedSettings[key]);
        if (Array.isArray(fleetPolicy[key])) merged.push(...fleetPolicy[key]);
        if (Array.isArray(local[key])) merged.push(...local[key]);
        if (
          (managedSettings && Array.isArray(managedSettings[key])) ||
          Array.isArray(fleetPolicy[key]) ||
          Array.isArray(local[key])
        ) {
          effective[key] = Array.from(new Set(merged));
        } else if (!Array.isArray(effective[key])) {
          effective[key] = [];
        }
      });

      const autoState = localRes.autoLockdownState || null;
      const autoActive = !!(autoState && autoState.active);
      const lockdownActive = !!(effective.strictLockdownMode || autoActive);
      let lockdownLockedKeys = [];
      if (lockdownActive) {
        Object.assign(effective, LOCKDOWN_HARDENED_POLICY, { strictLockdownMode: true });
        lockdownLockedKeys = [...Object.keys(LOCKDOWN_HARDENED_POLICY), 'whitelistedDomains'];
      }

      const managedLocked = isManaged
        ? (Array.isArray(managedSettings.forcedLockedSettings) ? managedSettings.forcedLockedSettings : Object.keys(managedSettings))
        : [];
      const lockedKeys = Array.from(new Set([...managedLocked, ...fleetKeys, ...lockdownLockedKeys]));

      const lockdownInfo = {
        active: lockdownActive,
        source: autoActive
          ? (autoState.triggerType || 'auto_quarantine')
          : (lockdownActive ? ((isManaged && managedSettings && managedSettings.strictLockdownMode) ? 'managed_policy' : 'policy_setting') : 'inactive'),
        reason: (autoState && autoState.reason) || (lockdownActive ? 'Strict Zero-Trust Lockdown active' : ''),
        triggeredAt: (autoState && autoState.triggeredAt) || null
      };

      callback(effective, lockedKeys, isManaged, managedSettings || {}, fleetKeys, lockdownInfo);
    };

    if (chrome.storage && chrome.storage.managed) {
      chrome.storage.managed.get(null, (managedSettings) => {
        if (chrome.runtime.lastError || !managedSettings || Object.keys(managedSettings).length === 0) {
          applyLayering({}, false);
          return;
        }
        applyLayering(managedSettings, true);
      });
    } else {
      applyLayering({}, false);
    }
  });
}

// WebRTC Zero-Trust Network Defense: Chromium Socket-Level IP Policy
function syncWebRtcHandlingPolicy(enabled, mode) {
  if (chrome.privacy && chrome.privacy.network && chrome.privacy.network.webRTCIPHandlingPolicy) {
    const validModes = ['default_public_interface_only', 'disable_non_proxied_udp'];
    const chosenMode = validModes.includes(mode) ? mode : 'default_public_interface_only';
    const targetValue = enabled ? chosenMode : 'default';
    chrome.privacy.network.webRTCIPHandlingPolicy.get({}, (details) => {
      if (details && details.value !== targetValue && details.levelOfControl !== 'not_controllable') {
        chrome.privacy.network.webRTCIPHandlingPolicy.set({ value: targetValue }, () => {
          if (chrome.runtime.lastError) {
            console.warn('[BrowseClean] WebRTC socket policy enforcement error:', chrome.runtime.lastError.message);
          }
        });
      }
    });
  }
}

function enforceWebRtcPolicy() {
  resolveEffectiveSettings((effective) => {
    syncWebRtcHandlingPolicy(!!effective.blockWebRtcLeak, effective.webRtcPolicyMode);
  });
}

// Declarative Supply-Chain Defense & Dynamic CSP Engine (declarativeNetRequest)
const SUPPLY_CHAIN_BLOCK_PATTERNS = [
  { id: 2001, pattern: '||hotjar.com^', label: 'Hotjar Session Harvester' },
  { id: 2002, pattern: '||fullstory.com^', label: 'FullStory DOM Recorder' },
  { id: 2003, pattern: '||logrocket.com^', label: 'LogRocket Keystroke Logger' },
  { id: 2004, pattern: '||clarity.ms^', label: 'Microsoft Clarity Tracker' },
  { id: 2005, pattern: '||mouseflow.com^', label: 'Mouseflow Replay Vector' },
  { id: 2006, pattern: '||coinhive.com^', label: 'Coinhive Cryptominer' },
  { id: 2007, pattern: '||web-stat.com^', label: 'Web-Stat Exfiltrator' },
  { id: 2008, pattern: '||clicktale.net^', label: 'ClickTale DOM Monitor' },
  { id: 2009, pattern: '||smartlook.com^', label: 'Smartlook Session Tracker' },
  { id: 2010, pattern: '||inspectlet.com^', label: 'Inspectlet Form Logger' }
];

const DNR_RULE_IDS = [2001, 2002, 2003, 2004, 2005, 2006, 2007, 2008, 2009, 2010, 2100, 2201, 2202, 2301, 2401, 2501, 2601];
const DEFAULT_RISKY_DOWNLOAD_EXTENSIONS = [
  'exe', 'msi', 'bat', 'cmd', 'ps1', 'vbs', 'hta', 'scr',
  'dmg', 'pkg', 'iso', 'sh', 'pem', 'key', 'p12', 'pfx', 'kdbx'
];

function normalizeRiskyExtensionList(list) {
  const normalized = [];
  const seen = new Set();
  for (const raw of [...DEFAULT_RISKY_DOWNLOAD_EXTENSIONS, ...(Array.isArray(list) ? list : [])]) {
    if (typeof raw !== 'string') continue;
    const clean = raw.trim().toLowerCase().replace(/^\.+/, '');
    if (clean && /^[a-z0-9]{1,10}$/.test(clean) && !seen.has(clean)) {
      seen.add(clean);
      normalized.push(clean);
      if (normalized.length >= 40) break;
    }
  }
  return normalized;
}
const HEADER_SANITIZE_RESOURCE_TYPES = [
  'main_frame', 'sub_frame', 'stylesheet', 'script', 'image',
  'font', 'object', 'xmlhttprequest', 'ping', 'media', 'websocket', 'other'
];
const TRACKING_REQUEST_HEADERS_CROSS_ORIGIN = [
  'Referer',
  'Ping-From',
  'Sec-CH-UA-Full-Version',
  'Sec-CH-UA-Full-Version-List',
  'Sec-CH-UA-Platform-Version',
  'Sec-CH-UA-Model',
  'Sec-CH-UA-Arch',
  'Sec-CH-UA-Bitness'
];
const CUSTOM_SCRIPT_RULE_BASE = 3000;
const CUSTOM_NAV_RULE_BASE = 4000;
const MAX_CUSTOM_DNR_RULES_PER_LIST = 500;

let lastDnrPolicySignature = null;
let dnrSyncQueue = Promise.resolve();

function normalizeDnrDomain(raw) {
  if (typeof raw !== 'string') return '';
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//, '')
    .replace(/^\*\./, '')
    .replace(/[/?#].*$/, '')
    .replace(/:\d+$/, '')
    .replace(/\.+$/, '');
  if (!cleaned || cleaned.length > 253) return '';
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(cleaned)) {
    return '';
  }
  return cleaned;
}

function normalizeDomainList(list, limit) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const out = [];
  for (const item of list) {
    const domain = normalizeDnrDomain(item);
    if (domain && !seen.has(domain)) {
      seen.add(domain);
      out.push(domain);
      if (limit && out.length >= limit) break;
    }
  }
  return out;
}

function syncDeclarativeSupplyChainRules(settings, whitelistedDomains, logPolicyChange) {
  if (!chrome.declarativeNetRequest || !chrome.declarativeNetRequest.updateDynamicRules) {
    return;
  }

  const whitelist = normalizeDomainList(whitelistedDomains);
  const blockedScripts = normalizeDomainList(settings.blockedScriptDomains, MAX_CUSTOM_DNR_RULES_PER_LIST);
  const blockedNavs = normalizeDomainList(settings.blockedNavigationDomains, MAX_CUSTOM_DNR_RULES_PER_LIST);
  const cspExempt = normalizeDomainList(settings.cspExemptDomains, MAX_CUSTOM_DNR_RULES_PER_LIST);
  const riskyDownloadExts = normalizeRiskyExtensionList(settings.riskyDownloadExtensions);

  const signature = JSON.stringify({
    supplyChain: !!settings.declarativeSupplyChain,
    csp: !!settings.dynamicCspHardening,
    cspMode: settings.cspMode || 'standard',
    stripCrossSiteHeaders: !!settings.stripCrossSiteHeaders,
    referrerSanitizeMode: settings.referrerSanitizeMode || 'cross_origin_strip',
    antiClickjacking: !!settings.antiClickjacking,
    antiFingerprintShield: !!settings.antiFingerprintShield,
    sensorLockdownShield: !!settings.sensorLockdownShield,
    blockRiskyDownloads: !!settings.blockRiskyDownloads,
    riskyDownloadExts: riskyDownloadExts.slice().sort(),
    whitelist: whitelist.slice().sort(),
    blockedScripts: blockedScripts.slice().sort(),
    blockedNavs: blockedNavs.slice().sort(),
    cspExempt: cspExempt.slice().sort()
  });
  const rulesChanged = lastDnrPolicySignature !== null && lastDnrPolicySignature !== signature;
  lastDnrPolicySignature = signature;

  const newRules = [];

  // 1. Built-in Supply-Chain Exfiltration & Skimmer Blocking Rules (IDs 2001-2010)
  if (settings.declarativeSupplyChain) {
    for (const item of SUPPLY_CHAIN_BLOCK_PATTERNS) {
      const condition = {
        urlFilter: item.pattern,
        resourceTypes: ['script', 'xmlhttprequest', 'sub_frame', 'ping', 'other']
      };
      if (whitelist.length > 0) {
        condition.excludedInitiatorDomains = whitelist;
      }
      newRules.push({
        id: item.id,
        priority: 1,
        action: { type: 'block' },
        condition: condition
      });
    }
  }

  // 2. Managed / Custom Blocked Script & Tracker Domains (IDs 3000-3499)
  blockedScripts.forEach((domain, idx) => {
    const condition = {
      urlFilter: `||${domain}^`,
      resourceTypes: ['script', 'xmlhttprequest', 'sub_frame', 'ping', 'other']
    };
    if (whitelist.length > 0) {
      condition.excludedInitiatorDomains = whitelist;
    }
    newRules.push({
      id: CUSTOM_SCRIPT_RULE_BASE + idx,
      priority: 2,
      action: { type: 'block' },
      condition: condition
    });
  });

  // 3. Managed / Custom Blocked Navigation Domains - Shadow-AI / Unapproved SaaS (IDs 4000-4499)
  blockedNavs.forEach((domain, idx) => {
    const condition = {
      urlFilter: `||${domain}^`,
      resourceTypes: ['main_frame', 'sub_frame', 'xmlhttprequest', 'ping', 'other']
    };
    if (whitelist.length > 0) {
      condition.excludedInitiatorDomains = whitelist;
    }
    newRules.push({
      id: CUSTOM_NAV_RULE_BASE + idx,
      priority: 3,
      action: { type: 'block' },
      condition: condition
    });
  });

  // 4. Dynamic CSP Hardening (ID 2100) with Whitelist & Custom CSP Exceptions
  if (settings.dynamicCspHardening) {
    const cspValue = settings.cspMode === 'strict'
      ? "object-src 'none'; base-uri 'self'; require-trusted-types-for 'script'"
      : "object-src 'none'; base-uri 'self'";

    const cspExclusions = Array.from(new Set([...whitelist, ...cspExempt]));
    const cspCondition = {
      urlFilter: '|http',
      resourceTypes: ['main_frame', 'sub_frame']
    };
    if (whitelist.length > 0) {
      cspCondition.excludedInitiatorDomains = whitelist;
    }
    if (cspExclusions.length > 0) {
      cspCondition.excludedRequestDomains = cspExclusions;
    }

    newRules.push({
      id: 2100,
      priority: 2,
      action: {
        type: 'modifyHeaders',
        responseHeaders: [
          {
            header: 'Content-Security-Policy',
            operation: 'append',
            value: cspValue
          }
        ]
      },
      condition: cspCondition
    });
  }

  // 5. Cross-Site Header & Referrer Sanitization (IDs 2201-2202)
  if (settings.stripCrossSiteHeaders) {
    const sanitizeMode = settings.referrerSanitizeMode === 'strict_all_strip'
      ? 'strict_all_strip'
      : 'cross_origin_strip';

    const headersToStrip = sanitizeMode === 'strict_all_strip'
      ? [...TRACKING_REQUEST_HEADERS_CROSS_ORIGIN, 'X-Client-Data']
      : TRACKING_REQUEST_HEADERS_CROSS_ORIGIN;

    const reqCondition = {
      urlFilter: '|http',
      resourceTypes: HEADER_SANITIZE_RESOURCE_TYPES
    };
    if (sanitizeMode === 'cross_origin_strip') {
      reqCondition.domainType = 'thirdParty';
    }
    if (whitelist.length > 0) {
      reqCondition.excludedInitiatorDomains = whitelist;
      reqCondition.excludedRequestDomains = whitelist;
    }

    newRules.push({
      id: 2201,
      priority: 2,
      action: {
        type: 'modifyHeaders',
        requestHeaders: headersToStrip.map(h => ({ header: h, operation: 'remove' }))
      },
      condition: reqCondition
    });

    const secondaryCondition = {
      urlFilter: '|http',
      resourceTypes: sanitizeMode === 'strict_all_strip'
        ? ['main_frame', 'sub_frame']
        : HEADER_SANITIZE_RESOURCE_TYPES
    };
    if (whitelist.length > 0) {
      secondaryCondition.excludedInitiatorDomains = whitelist;
      secondaryCondition.excludedRequestDomains = whitelist;
    }

    newRules.push({
      id: 2202,
      priority: 1,
      action: sanitizeMode === 'strict_all_strip'
        ? {
            type: 'modifyHeaders',
            responseHeaders: [
              { header: 'Accept-CH', operation: 'remove' },
              { header: 'Critical-CH', operation: 'remove' }
            ]
          }
        : {
            type: 'modifyHeaders',
            requestHeaders: [
              { header: 'X-Client-Data', operation: 'remove' }
            ]
          },
      condition: secondaryCondition
    });
  }

  // 6. Enterprise Risky Executable & Keyfile Download Guard (ID 2301)
  if (settings.blockRiskyDownloads && riskyDownloadExts.length > 0) {
    const dlCondition = {
      regexFilter: `^https?://[^?#]+\\.(${riskyDownloadExts.join('|')})([?#]|$)`,
      isUrlFilterCaseSensitive: false,
      resourceTypes: ['main_frame', 'sub_frame', 'other']
    };
    if (whitelist.length > 0) {
      dlCondition.excludedInitiatorDomains = whitelist;
      dlCondition.excludedRequestDomains = whitelist;
    }
    newRules.push({
      id: 2301,
      priority: 2,
      action: { type: 'block' },
      condition: dlCondition
    });
  }

  // 7. Anti-Clickjacking Frame Shield (ID 2401)
  if (settings.antiClickjacking) {
    const clickjackExclusions = Array.from(new Set([...whitelist, ...cspExempt]));
    const frameCondition = {
      urlFilter: '|http',
      resourceTypes: ['main_frame', 'sub_frame']
    };
    if (whitelist.length > 0) {
      frameCondition.excludedInitiatorDomains = whitelist;
    }
    if (clickjackExclusions.length > 0) {
      frameCondition.excludedRequestDomains = clickjackExclusions;
    }
    newRules.push({
      id: 2401,
      priority: 2,
      action: {
        type: 'modifyHeaders',
        responseHeaders: [
          {
            header: 'Content-Security-Policy',
            operation: 'append',
            value: "frame-ancestors 'self'"
          }
        ]
      },
      condition: frameCondition
    });
  }

  // 8. Anti-Fingerprinting Third-Party Ping & Telemetry Beacon Shield (ID 2501)
  if (settings.antiFingerprintShield) {
    const fpCondition = {
      urlFilter: '|http',
      domainType: 'thirdParty',
      resourceTypes: ['ping', 'csp_report']
    };
    if (whitelist.length > 0) {
      fpCondition.excludedInitiatorDomains = whitelist;
      fpCondition.excludedRequestDomains = whitelist;
    }
    newRules.push({
      id: 2501,
      priority: 2,
      action: { type: 'block' },
      condition: fpCondition
    });
  }

  // 9. Sensor, Peripheral & Permissions-Policy Hardware Lockdown (ID 2601)
  if (settings.sensorLockdownShield) {
    const conferencingHosts = ['meet.google.com', 'zoom.us', 'teams.microsoft.com', 'webex.com', 'slack.com', 'discord.com', 'chime.aws'];
    const sensorExclusions = Array.from(new Set([...whitelist, ...cspExempt, ...conferencingHosts]));
    const sensorCondition = {
      urlFilter: '|http',
      resourceTypes: ['main_frame', 'sub_frame'],
      excludedRequestDomains: sensorExclusions
    };
    if (whitelist.length > 0) {
      sensorCondition.excludedInitiatorDomains = whitelist;
    }
    newRules.push({
      id: 2601,
      priority: 2,
      action: {
        type: 'modifyHeaders',
        responseHeaders: [
          {
            header: 'Permissions-Policy',
            operation: 'append',
            value: 'geolocation=(), microphone=(), camera=(), usb=(), bluetooth=(), serial=(), hid=(), payment=(), display-capture=()'
          }
        ]
      },
      condition: sensorCondition
    });
  }

  dnrSyncQueue = dnrSyncQueue.then(() => new Promise((resolve) => {
    chrome.declarativeNetRequest.getDynamicRules((existingRules) => {
      const existingIds = Array.isArray(existingRules) ? existingRules.map(r => r.id) : [];
      const removeRuleIds = Array.from(new Set([...DNR_RULE_IDS, ...existingIds]));

      chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: removeRuleIds,
        addRules: newRules
      }, () => {
        if (chrome.runtime.lastError) {
          console.warn('[BrowseClean] declarativeNetRequest updateDynamicRules error:', chrome.runtime.lastError.message);
          resolve();
          return;
        }

        if (logPolicyChange && rulesChanged) {
          appendAuditLogEntry({
            domain: 'declarativeNetRequest',
            category: 'supplyChain',
            action: 'dnr_rules_synchronized',
            details: `Synced ${newRules.length} DNR rules (Scripts=${blockedScripts.length}, NavBlocks=${blockedNavs.length}, CspExempt=${cspExempt.length}, CSP=${settings.dynamicCspHardening ? (settings.cspMode || 'standard') : 'off'}, Headers=${settings.stripCrossSiteHeaders ? (settings.referrerSanitizeMode || 'cross_origin_strip') : 'off'})`
          });
        }
        resolve();
      });
    });
  })).catch(() => {});
}

function enforceDeclarativeRules() {
  resolveEffectiveSettings((effective) => {
    syncDeclarativeSupplyChainRules(effective, effective.whitelistedDomains, false);
  });
}

// Optional debug hook in unpacked/developer builds to audit matched DNR wire blocks
if (chrome.declarativeNetRequest && chrome.declarativeNetRequest.onRuleMatchedDebug) {
  chrome.declarativeNetRequest.onRuleMatchedDebug.addListener((info) => {
    const ruleId = info && info.rule ? info.rule.ruleId : null;
    if (typeof ruleId !== 'number' || ruleId < 2001 || ruleId >= 5000) return;

    let host = 'network';
    try {
      host = new URL(info.request && info.request.url ? info.request.url : '').hostname || 'network';
    } catch (e) {}

    const matched = SUPPLY_CHAIN_BLOCK_PATTERNS.find(p => p.id === ruleId);
    let action = 'wire_request_blocked';
    let details = `DNR rule #${ruleId} enforced`;
    if (ruleId === 2100) {
      action = 'csp_header_enforced';
      details = 'Dynamic CSP response header appended';
    } else if (ruleId === 2201 || ruleId === 2202) {
      action = 'cross_site_header_sanitized';
      details = ruleId === 2202
        ? `Stripped tracking / Client-Hints headers (${host})`
        : `Stripped cross-origin Referer & high-entropy headers (${host})`;
    } else if (ruleId >= CUSTOM_NAV_RULE_BASE) {
      action = 'navigation_domain_blocked';
      details = `Blocked restricted navigation/SaaS domain (${host})`;
    } else if (ruleId >= CUSTOM_SCRIPT_RULE_BASE) {
      action = 'custom_script_blocked';
      details = `Blocked managed script/tracker domain (${host})`;
    } else if (ruleId === 2301) {
      action = 'risky_download_blocked';
      details = `Blocked risky executable or key download at socket layer (${host})`;
    } else if (ruleId === 2401) {
      action = 'clickjacking_frame_shield_enforced';
      details = `Enforced CSP frame-ancestors 'self' response header (${host})`;
    } else if (ruleId === 2501) {
      action = 'ping_telemetry_blocked';
      details = `Blocked third-party ping/csp_report tracking beacon (${host})`;
    } else if (ruleId === 2601) {
      action = 'permissions_policy_enforced';
      details = `Enforced Permissions-Policy hardware/sensor lockdown header (${host})`;
    } else if (matched) {
      details = `Blocked ${matched.label} (${matched.pattern})`;
    }

    appendAuditLogEntry({
      domain: host,
      category: ruleId === 2301 ? 'riskyDownload' : 'supplyChain',
      action: action,
      details: details
    });
  });
}

function computeExpectedDnrRuleIds(settings) {
  const ids = [];
  if (settings.declarativeSupplyChain) {
    SUPPLY_CHAIN_BLOCK_PATTERNS.forEach(item => ids.push(item.id));
  }
  const blockedScripts = normalizeDomainList(settings.blockedScriptDomains, MAX_CUSTOM_DNR_RULES_PER_LIST);
  blockedScripts.forEach((_, idx) => ids.push(CUSTOM_SCRIPT_RULE_BASE + idx));
  const blockedNavs = normalizeDomainList(settings.blockedNavigationDomains, MAX_CUSTOM_DNR_RULES_PER_LIST);
  blockedNavs.forEach((_, idx) => ids.push(CUSTOM_NAV_RULE_BASE + idx));
  if (settings.dynamicCspHardening) {
    ids.push(2100);
  }
  if (settings.stripCrossSiteHeaders) {
    ids.push(2201, 2202);
  }
  if (settings.blockRiskyDownloads) {
    ids.push(2301);
  }
  if (settings.antiClickjacking) {
    ids.push(2401);
  }
  if (settings.antiFingerprintShield) {
    ids.push(2501);
  }
  if (settings.sensorLockdownShield) {
    ids.push(2601);
  }
  return ids;
}

// Initial WebRTC socket policy & declarative rules verification at worker startup
enforceWebRtcPolicy();
enforceDeclarativeRules();

function broadcastPolicyToTabs(effective, lockedKeys, isManaged) {
  const tabSafeSettings = Object.assign({}, effective);
  delete tabSafeSettings.siemAuthHeader;
  delete tabSafeSettings.fleetPolicyPublicKeyJwk;
  chrome.tabs.query({}, (tabs) => {
    tabs.forEach(tab => {
      if (tab && tab.id) {
        chrome.tabs.sendMessage(tab.id, {
          action: 'policyUpdated',
          settings: tabSafeSettings,
          lockedKeys: lockedKeys || [],
          isManaged: !!isManaged
        }).catch(() => {});
      }
    });
  });
}

// Listen for dynamic policy updates from enterprise MDM / GPO and local storage
if (chrome.storage && chrome.storage.onChanged) {
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'managed') {
      resolveEffectiveSettings((effective, lockedKeys, isManaged) => {
        syncWebRtcHandlingPolicy(!!effective.blockWebRtcLeak, effective.webRtcPolicyMode);
        syncDeclarativeSupplyChainRules(effective, effective.whitelistedDomains, true);
        syncPostureAlarm();
        syncFleetPolicyAlarm();
        broadcastPolicyToTabs(effective, lockedKeys, isManaged);
      });
    } else if (area === 'local') {
      if ((changes.attestationKeypair && !changes.attestationKeypair.newValue) ||
          (changes.attestationPublicMeta && !changes.attestationPublicMeta.newValue)) {
        attestationKeyPromise = null;
        inMemoryAttestationKeypair = null;
        idbClearKeypair();
      }
      if (changes.settings || changes.fleetPolicySnapshot || changes.autoLockdownState) {
        if (changes.settings && !changes.settings.newValue) {
          lastDnrPolicySignature = null;
        }
        resolveEffectiveSettings((effective, lockedKeys, isManaged) => {
          syncWebRtcHandlingPolicy(!!effective.blockWebRtcLeak, effective.webRtcPolicyMode);
          syncDeclarativeSupplyChainRules(effective, effective.whitelistedDomains, true);
          syncPostureAlarm();
          if (changes.settings) {
            syncFleetPolicyAlarm();
          }
          broadcastPolicyToTabs(effective, lockedKeys, isManaged);
        });
      }
    }
  });
}

// Cryptographic Hash Utility & Merkle-Chain Engine (SHA-256 via Web Crypto API)
const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

async function computeSha256(str) {
  const enc = new TextEncoder();
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(str));
  return Array.from(new Uint8Array(buf))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

function canonicalizeJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(item => (item === undefined ? 'null' : canonicalizeJson(item))).join(',') + ']';
  }
  const keys = Object.keys(value).filter(k => value[k] !== undefined).sort();
  return '{' + keys.map(k => JSON.stringify(k) + ':' + canonicalizeJson(value[k])).join(',') + '}';
}

function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToArrayBuffer(base64) {
  const binary = atob(String(base64 || '').trim());
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function parsePinnedEcdsaJwk(input) {
  let obj = input;
  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (!trimmed) return null;
    try {
      obj = JSON.parse(trimmed);
    } catch (e) {
      return null;
    }
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
  if (obj.kty !== 'EC' || obj.crv !== 'P-256' || typeof obj.x !== 'string' || typeof obj.y !== 'string' || !obj.x || !obj.y) {
    return null;
  }
  return { crv: 'P-256', kty: 'EC', x: obj.x, y: obj.y };
}

async function verifySignedFleetPolicyPayload(snapshot, pinnedPublicKeyJwkInput, existingSyncState) {
  const pinnedJwk = parsePinnedEcdsaJwk(pinnedPublicKeyJwkInput);
  if (!pinnedJwk) {
    return { valid: false, reason: 'No valid pinned ECDSA P-256 public key JWK configured.' };
  }
  if (!snapshot || typeof snapshot !== 'object' || Array.isArray(snapshot)) {
    return { valid: false, reason: 'Remote fleet policy payload is not a JSON object.' };
  }
  if (snapshot.schemaVersion !== 'browseclean-fleet-policy-v1') {
    return { valid: false, reason: `Unsupported fleet policy schemaVersion: ${snapshot.schemaVersion || 'missing'}` };
  }
  if (typeof snapshot.signedAt !== 'string' || Number.isNaN(Date.parse(snapshot.signedAt))) {
    return { valid: false, reason: 'Fleet policy payload missing valid ISO signedAt timestamp.' };
  }
  if (existingSyncState && existingSyncState.lastSignedAt) {
    const incomingMs = Date.parse(snapshot.signedAt);
    const prevMs = Date.parse(existingSyncState.lastSignedAt);
    if (Number.isFinite(prevMs) && incomingMs < prevMs) {
      return { valid: false, reason: `Rollback rejected: incoming policy (${snapshot.signedAt}) is older than applied snapshot (${existingSyncState.lastSignedAt}).` };
    }
  }
  if (!snapshot.policy || typeof snapshot.policy !== 'object' || Array.isArray(snapshot.policy)) {
    return { valid: false, reason: 'Fleet policy payload missing policy object.' };
  }

  const att = snapshot.attestation;
  if (!att || typeof att !== 'object' || att.algorithm !== 'ECDSA-P256-SHA256' || typeof att.signature !== 'string' || !att.signature) {
    return { valid: false, reason: 'Missing or unsupported ECDSA-P256-SHA256 attestation block.' };
  }

  const payloadPubJwk = parsePinnedEcdsaJwk(att.publicKeyJwk);
  if (!payloadPubJwk) {
    return { valid: false, reason: 'Attestation publicKeyJwk is missing or not valid ECDSA P-256.' };
  }

  const pinnedFp = await computeSha256(canonicalizeJson(pinnedJwk));
  const payloadFp = await computeSha256(canonicalizeJson(payloadPubJwk));
  if (pinnedFp !== payloadFp) {
    return { valid: false, reason: 'Untrusted policy signer: server public key does not match pinned ECDSA P-256 JWK.' };
  }

  const expectedPolicyHash = await computeSha256(canonicalizeJson(snapshot.policy));
  if (expectedPolicyHash !== snapshot.policyHash) {
    return { valid: false, reason: 'Policy integrity mismatch: computed SHA-256 differs from snapshot policyHash.' };
  }

  let sigBytes;
  try {
    sigBytes = base64ToArrayBuffer(att.signature);
  } catch (e) {
    return { valid: false, reason: 'Malformed Base64 ECDSA signature.' };
  }

  try {
    const cryptoKey = await crypto.subtle.importKey(
      'jwk',
      pinnedJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const unsignedPayload = Object.assign({}, snapshot);
    delete unsignedPayload.attestation;
    const encoded = new TextEncoder().encode(canonicalizeJson(unsignedPayload));
    const sigOk = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      cryptoKey,
      sigBytes,
      encoded
    );
    if (!sigOk) {
      return { valid: false, reason: 'ECDSA P-256 cryptographic signature verification FAILED.' };
    }
    return {
      valid: true,
      policyHash: expectedPolicyHash,
      keyId: att.keyId || pinnedFp.slice(0, 16),
      pinnedKeyFingerprint: pinnedFp,
      signedAt: snapshot.signedAt,
      revision: typeof snapshot.revision === 'number' ? snapshot.revision : null,
      note: String(snapshot.note || ''),
      sanitizedPolicy: sanitizeRemoteFleetPolicy(snapshot.policy)
    };
  } catch (err) {
    return { valid: false, reason: err.message || 'Cryptographic policy signature check errored.' };
  }
}

let attestationKeyPromise = null;
let inMemoryAttestationKeypair = null;

const CRYPTO_DB_NAME = 'browseclean_crypto';
const CRYPTO_STORE_NAME = 'keys';
const ATTESTATION_RECORD_KEY = 'attestationKeypair';

function openCryptoDb() {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB unavailable'));
      return;
    }
    const req = indexedDB.open(CRYPTO_DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(CRYPTO_STORE_NAME)) {
        db.createObjectStore(CRYPTO_STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error('Failed to open IndexedDB'));
  });
}

async function idbGetKeypair() {
  if (typeof indexedDB === 'undefined') return inMemoryAttestationKeypair;
  try {
    const db = await openCryptoDb();
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(CRYPTO_STORE_NAME, 'readonly');
      const req = tx.objectStore(CRYPTO_STORE_NAME).get(ATTESTATION_RECORD_KEY);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
      tx.oncomplete = () => db.close();
    });
  } catch (e) {
    return inMemoryAttestationKeypair;
  }
}

async function idbPutKeypair(record) {
  inMemoryAttestationKeypair = record;
  if (typeof indexedDB === 'undefined') return;
  try {
    const db = await openCryptoDb();
    await new Promise((resolve, reject) => {
      const tx = db.transaction(CRYPTO_STORE_NAME, 'readwrite');
      const req = tx.objectStore(CRYPTO_STORE_NAME).put(record, ATTESTATION_RECORD_KEY);
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error);
      tx.oncomplete = () => db.close();
    });
  } catch (e) {}
}

function idbClearKeypair() {
  inMemoryAttestationKeypair = null;
  if (typeof indexedDB === 'undefined') return Promise.resolve();
  return openCryptoDb()
    .then((db) => new Promise((resolve) => {
      const tx = db.transaction(CRYPTO_STORE_NAME, 'readwrite');
      tx.objectStore(CRYPTO_STORE_NAME).delete(ATTESTATION_RECORD_KEY);
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        resolve();
      };
    }))
    .catch(() => {});
}

async function persistPublicAttestationMeta(meta) {
  await new Promise((resolve) => {
    chrome.storage.local.set({
      attestationPublicMeta: {
        algorithm: meta.algorithm,
        keyId: meta.keyId,
        keyFingerprint: meta.keyFingerprint,
        createdAt: meta.createdAt,
        publicKeyJwk: meta.publicKeyJwk
      }
    }, () => {
      if (chrome.storage.local.remove) {
        chrome.storage.local.remove(['attestationKeypair'], resolve);
      } else {
        resolve();
      }
    });
  });
}

async function createAndStoreAttestationKeypair() {
  // Generate non-extractable ECDSA P-256 private key (extractable: false)
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign', 'verify']
  );
  const publicKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
  const keyFingerprint = await computeSha256(canonicalizeJson(publicKeyJwk));
  const keyId = keyFingerprint.slice(0, 16);
  const createdAt = new Date().toISOString();

  const record = {
    algorithm: 'ECDSA-P256-SHA256',
    keyId: keyId,
    keyFingerprint: keyFingerprint,
    createdAt: createdAt,
    publicKeyJwk: publicKeyJwk,
    publicKey: keyPair.publicKey,
    privateKey: keyPair.privateKey
  };

  await idbPutKeypair(record);
  await persistPublicAttestationMeta(record);
  return record;
}

function ensureAttestationKeypair(forceRotate) {
  if (!forceRotate && attestationKeyPromise) {
    return attestationKeyPromise;
  }

  const promise = (async () => {
    if (!forceRotate) {
      const idbRecord = await idbGetKeypair();
      if (idbRecord && idbRecord.privateKey && idbRecord.publicKeyJwk) {
        return idbRecord;
      }

      // Migrate any legacy JWK keypair out of chrome.storage.local into non-extractable IndexedDB storage
      const res = await new Promise((resolve) => {
        chrome.storage.local.get(['attestationKeypair'], resolve);
      });
      const legacy = res && res.attestationKeypair;
      if (legacy && legacy.publicKeyJwk && legacy.privateKeyJwk) {
        try {
          const publicKey = await crypto.subtle.importKey(
            'jwk',
            legacy.publicKeyJwk,
            { name: 'ECDSA', namedCurve: 'P-256' },
            true,
            ['verify']
          );
          const privateKey = await crypto.subtle.importKey(
            'jwk',
            legacy.privateKeyJwk,
            { name: 'ECDSA', namedCurve: 'P-256' },
            false,
            ['sign']
          );
          const keyFingerprint = legacy.keyFingerprint || (await computeSha256(canonicalizeJson(legacy.publicKeyJwk)));
          const migrated = {
            algorithm: 'ECDSA-P256-SHA256',
            keyId: legacy.keyId || keyFingerprint.slice(0, 16),
            keyFingerprint: keyFingerprint,
            createdAt: legacy.createdAt || new Date().toISOString(),
            publicKeyJwk: legacy.publicKeyJwk,
            publicKey: publicKey,
            privateKey: privateKey
          };
          await idbPutKeypair(migrated);
          await persistPublicAttestationMeta(migrated);
          return migrated;
        } catch (e) {}
      }
    }
    return createAndStoreAttestationKeypair();
  })();

  attestationKeyPromise = promise.catch((err) => {
    attestationKeyPromise = null;
    throw err;
  });
  return attestationKeyPromise;
}

async function signAttestedPayload(payloadObject, packageType) {
  const keyInfo = await ensureAttestationKeypair(false);
  const canonicalPayload = canonicalizeJson(payloadObject);
  const payloadDigestSha256 = await computeSha256(canonicalPayload);
  const encoded = new TextEncoder().encode(canonicalPayload);
  const signatureBuffer = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    keyInfo.privateKey,
    encoded
  );

  return {
    ...payloadObject,
    attestation: {
      schemaVersion: '1.0',
      packageType: packageType,
      algorithm: keyInfo.algorithm,
      keyId: keyInfo.keyId,
      keyFingerprint: keyInfo.keyFingerprint,
      signedAt: new Date().toISOString(),
      payloadDigestSha256: payloadDigestSha256,
      publicKeyJwk: keyInfo.publicKeyJwk,
      signature: arrayBufferToBase64(signatureBuffer)
    }
  };
}

async function verifyAuditLogChain(log) {
  if (!Array.isArray(log) || log.length === 0) {
    return {
      valid: true,
      chainLength: 0,
      rootHash: GENESIS_HASH,
      tamperedIndex: -1,
      reason: 'Genesis state: 0 events recorded'
    };
  }

  // log[0] is newest block, log[log.length - 1] is oldest
  const reversed = [...log].reverse();
  let expectedPrevHash = GENESIS_HASH;

  for (let i = 0; i < reversed.length; i++) {
    const item = reversed[i];
    if (!item || !item.entryHash || !item.prevHash) {
      return {
        valid: false,
        chainLength: i,
        rootHash: (item && item.entryHash) || GENESIS_HASH,
        tamperedIndex: log.length - 1 - i,
        reason: `Corrupted block at index #${i}: missing entryHash or prevHash`
      };
    }

    if (i > 0 && item.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        chainLength: i,
        rootHash: item.entryHash,
        tamperedIndex: log.length - 1 - i,
        reason: `Broken chain link at block #${item.sequence}: prevHash does not match previous block hash`
      };
    }

    const payload = `${item.sequence}|${item.timestamp}|${item.domain}|${item.category}|${item.action}|${item.details || ''}|${item.prevHash}`;
    const calculatedHash = await computeSha256(payload);

    if (calculatedHash !== item.entryHash) {
      return {
        valid: false,
        chainLength: i,
        rootHash: item.entryHash,
        tamperedIndex: log.length - 1 - i,
        reason: `Tampered content at block #${item.sequence}: cryptographic signature mismatch`
      };
    }

    expectedPrevHash = item.entryHash;
  }

  return {
    valid: true,
    chainLength: log.length,
    rootHash: log[0].entryHash || (await computeSha256(JSON.stringify(log))),
    tamperedIndex: -1,
    reason: `All ${log.length} blocks verified against sequential SHA-256 hash chain`
  };
}

// Enterprise SIEM & Syslog Ingestion Pipeline (ECS, CEF, RFC 5424)
const SIEM_CATEGORY_ALIASES = {
  'session-spy': 'sessionReplay',
  'clipboard-dlp': 'clipboardDlp',
  'webrtc-shield': 'webRtc',
  'dlp-shield': 'formDlp',
  'anti-tamper': 'antiTamper',
  'security': 'phishing',
  'supply-chain': 'supplyChain',
  'cookie-wall': 'contentFilter',
  'cookie-cmp': 'contentFilter',
  'chat': 'contentFilter',
  'survey': 'contentFilter',
  'promo': 'contentFilter',
  'newsletter-modal': 'contentFilter',
  'notification-prompt': 'contentFilter',
  'paywall-blur': 'contentFilter',
  'anti-adblock': 'contentFilter',
  'login-wall': 'contentFilter',
  'url-tracker': 'contentFilter',
  'veil': 'contentFilter',
  'backdrop': 'contentFilter',
  'element': 'contentFilter'
};

function normalizeSiemCategory(category) {
  return SIEM_CATEGORY_ALIASES[category] || category || 'general';
}

const SIEM_NAME_MAP = {
  antiTamper: 'Anti-Tamper Prototype Protection',
  formDlp: 'Form DLP Synthetic Event Shield',
  webRtc: 'WebRTC Private LAN IP Leak Shield',
  phishing: 'Phishing Homoglyph Barrier',
  clipboardDlp: 'Clipboard DLP Watermark Sanitizer',
  sessionReplay: 'Session Replay Script Neutralized',
  contentFilter: 'Content Filter Modal Removal',
  adminAuth: 'Zero-Trust WebAuthn Admin Authentication',
  supplyChain: 'Declarative Supply-Chain Shield',
  riskyDownload: 'Enterprise Risky Download Guard',
  linkShield: 'Deceptive Link & Tabnabbing Guard',
  fingerprintShield: 'Anti-Fingerprinting & Hardware Shield',
  sensorShield: 'Sensor, Peripheral & Permissions-Policy Lockdown',
  posture: 'Endpoint Posture & Policy Drift Monitor',
  policySync: 'Signed Fleet Policy Verification',
  lockdown: 'Zero-Trust Endpoint Lockdown Shield',
  general: 'Security Shield Intervention'
};

const SIEM_SEVERITY_MAP = {
  lockdown: 10,
  phishing: 9,
  formDlp: 8,
  riskyDownload: 8,
  linkShield: 8,
  fingerprintShield: 6,
  sensorShield: 7,
  antiTamper: 7,
  adminAuth: 8,
  policySync: 6,
  supplyChain: 7,
  webRtc: 6,
  posture: 5,
  clipboardDlp: 5,
  sessionReplay: 4,
  contentFilter: 2,
  general: 3
};

function formatAsEcs(entry) {
  const categoryMap = {
    lockdown: { category: ['host', 'intrusion_detection'], type: ['denied', 'change'], risk: 95, severity: 5 },
    antiTamper: { category: ['host', 'security'], type: ['tampering', 'denied'], risk: 80, severity: 4 },
    formDlp: { category: ['data', 'security'], type: ['exfiltration', 'denied'], risk: 90, severity: 5 },
    riskyDownload: { category: ['file', 'malware', 'security'], type: ['creation', 'denied'], risk: 88, severity: 4 },
    linkShield: { category: ['network', 'threat'], type: ['connection', 'denied'], risk: 85, severity: 4 },
    fingerprintShield: { category: ['network', 'privacy'], type: ['denied'], risk: 65, severity: 3 },
    sensorShield: { category: ['host', 'privacy'], type: ['denied'], risk: 75, severity: 3 },
    webRtc: { category: ['network', 'security'], type: ['connection', 'denied'], risk: 75, severity: 3 },
    phishing: { category: ['network', 'threat'], type: ['malware', 'denied'], risk: 95, severity: 5 },
    clipboardDlp: { category: ['data', 'security'], type: ['exfiltration', 'denied'], risk: 70, severity: 3 },
    sessionReplay: { category: ['data', 'security'], type: ['exfiltration', 'denied'], risk: 65, severity: 3 },
    contentFilter: { category: ['configuration'], type: ['change'], risk: 20, severity: 1 },
    adminAuth: { category: ['authentication', 'iam'], type: ['access', 'allowed'], risk: 85, severity: 4 },
    policySync: { category: ['configuration', 'iam'], type: ['change'], risk: 55, severity: 3 },
    supplyChain: { category: ['network', 'security'], type: ['protocol', 'denied'], risk: 80, severity: 4 },
    posture: { category: ['configuration', 'host'], type: ['info'], risk: 25, severity: 2 },
    general: { category: ['configuration'], type: ['info'], risk: 10, severity: 1 }
  };
  const normCat = normalizeSiemCategory(entry.category);
  const catInfo = categoryMap[normCat] || categoryMap.general;
  const manifestVer = (chrome.runtime && chrome.runtime.getManifest) ? chrome.runtime.getManifest().version : '1.2.0';

  const ecsPayload = {
    '@timestamp': entry.timestamp || new Date().toISOString(),
    ecs: { version: '8.11.0' },
    event: {
      id: entry.id || ('evt_' + Math.random().toString(36).substring(2, 10)),
      sequence: entry.sequence || 0,
      category: catInfo.category,
      type: catInfo.type,
      action: entry.action || 'intervene',
      outcome: 'success',
      dataset: 'browseclean.audit',
      module: 'endpoint_shield',
      risk_score: (entry.posture && entry.posture.driftsDetected && entry.posture.driftsDetected.length > 0) ? 75 : catInfo.risk,
      severity: (entry.posture && entry.posture.driftsDetected && entry.posture.driftsDetected.length > 0) ? 4 : catInfo.severity
    },
    service: {
      name: 'browseclean',
      version: manifestVer
    },
    host: {
      name: 'endpoint-client'
    },
    url: {
      domain: entry.domain || '',
      original: entry.domain ? `https://${entry.domain}` : ''
    },
    rule: {
      name: SIEM_NAME_MAP[normCat] || 'Endpoint Defense Rule',
      category: normCat
    },
    message: entry.details || `BrowseClean intervention: ${entry.action} on ${entry.domain}`,
    hash: {
      sha256: entry.entryHash || ''
    },
    labels: {
      prev_hash: entry.prevHash || '',
      entry_hash: entry.entryHash || '',
      extension_id: chrome.runtime.id || 'browseclean'
    }
  };

  if (entry.posture) {
    ecsPayload.posture = entry.posture;
  }

  return ecsPayload;
}

function formatBatchAsEcsNdjson(entries) {
  if (!Array.isArray(entries)) return '';
  return entries.map(e => JSON.stringify(formatAsEcs(e))).join('\n');
}

function formatAsCef(entry) {
  const version = '0';
  const vendor = 'BrowseClean';
  const product = 'EndpointShield';
  const devVersion = (chrome.runtime && chrome.runtime.getManifest) ? chrome.runtime.getManifest().version : '1.2.0';
  const classId = normalizeSiemCategory(entry.category);
  const eventName = SIEM_NAME_MAP[classId] || 'Security Intervention';
  const severity = SIEM_SEVERITY_MAP[classId] || 3;

  const escapeHeader = (str) => String(str || '').replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
  const escapeExt = (str) => String(str || '').replace(/\\/g, '\\\\').replace(/=/g, '\\=').replace(/\r?\n/g, '\\n');

  const rt = entry.timestamp ? new Date(entry.timestamp).getTime() : Date.now();
  const dhost = entry.domain ? escapeExt(entry.domain) : 'unknown';
  const act = entry.action ? escapeExt(entry.action) : 'intervene';
  const msg = entry.details ? escapeExt(entry.details) : 'Security shield intervention';
  const cn1 = typeof entry.sequence === 'number' ? entry.sequence : 0;
  const cs1 = entry.prevHash ? escapeExt(entry.prevHash) : '';
  const cs2 = entry.entryHash ? escapeExt(entry.entryHash) : '';
  const extId = entry.id ? escapeExt(entry.id) : '';

  const extension = `rt=${rt} dhost=${dhost} act=${act} cat=${classId} msg=${msg} cn1=${cn1} cn1Label=SequenceId cs1=${cs1} cs1Label=PrevHash cs2=${cs2} cs2Label=EntryHash externalId=${extId}`;

  return `CEF:${version}|${escapeHeader(vendor)}|${escapeHeader(product)}|${escapeHeader(devVersion)}|${escapeHeader(classId)}|${escapeHeader(eventName)}|${severity}|${extension}`;
}

function formatBatchAsCef(entries) {
  if (!Array.isArray(entries)) return '';
  return entries.map(formatAsCef).join('\n');
}

function formatAsRfc5424(entry) {
  const priMap = {
    lockdown: 82,      // authpriv (10) * 8 + Critical (2)
    phishing: 83,      // authpriv (10) * 8 + Error (3)
    formDlp: 83,       // authpriv (10) * 8 + Error (3)
    riskyDownload: 83, // authpriv (10) * 8 + Error (3)
    adminAuth: 83,     // authpriv (10) * 8 + Error (3)
    antiTamper: 84,    // authpriv (10) * 8 + Warning (4)
    supplyChain: 84,   // authpriv (10) * 8 + Warning (4)
    webRtc: 84,        // authpriv (10) * 8 + Warning (4)
    policySync: 85,    // authpriv (10) * 8 + Notice (5)
    posture: 85,       // authpriv (10) * 8 + Notice (5)
    clipboardDlp: 85,  // authpriv (10) * 8 + Notice (5)
    sessionReplay: 85, // authpriv (10) * 8 + Notice (5)
    contentFilter: 86  // authpriv (10) * 8 + Info (6)
  };
  const normCat = normalizeSiemCategory(entry.category);
  const pri = priMap[normCat] || 86;
  const version = '1';
  const timestamp = entry.timestamp ? new Date(entry.timestamp).toISOString() : new Date().toISOString();
  const hostname = 'endpoint.browser';
  const appName = 'BrowseClean';
  const procId = 'shield';
  const msgId = `SEC-${normCat.toUpperCase()}`;

  const escapeSd = (str) => String(str || '').replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\]/g, '\\]');

  const seq = entry.sequence || 0;
  const domain = escapeSd(entry.domain);
  const category = escapeSd(normCat);
  const action = escapeSd(entry.action);
  const prevHash = escapeSd(entry.prevHash);
  const entryHash = escapeSd(entry.entryHash);
  const eventId = escapeSd(entry.id);

  const sd = `[audit@53288 seq="${seq}" domain="${domain}" category="${category}" action="${action}" id="${eventId}" prevHash="${prevHash}" entryHash="${entryHash}"]`;
  const msg = entry.details ? ` ${entry.details}` : ` Intervention on ${domain}`;

  return `<${pri}>${version} ${timestamp} ${hostname} ${appName} ${procId} ${msgId} ${sd}${msg}`;
}

function formatBatchAsRfc5424(entries) {
  if (!Array.isArray(entries)) return '';
  return entries.map(formatAsRfc5424).join('\n');
}

// Persistent SIEM Forwarder Queue & HTTPS-Enforced HTTP Pipeline
const SIEM_RETRY_ALARM_NAME = 'browseclean_siem_retry';
const MAX_SIEM_QUEUE_SIZE = 200;
let siemFlushTimeout = null;
let siemQueueChain = Promise.resolve();
const siemStats = {
  totalDispatched: 0,
  failedDispatched: 0,
  lastDispatchTime: null,
  lastDispatchStatus: 'Idle'
};

function validateSecureEndpoint(rawUrl, label) {
  const name = label || 'SIEM Ingestion Endpoint URL';
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { valid: false, error: `${name} is empty.` };
  }
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol === 'https:') {
      return { valid: true, url: parsed.toString() };
    }
    if (parsed.protocol === 'http:' && (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1' || parsed.hostname === '[::1]')) {
      return { valid: true, url: parsed.toString() };
    }
    return { valid: false, error: `Insecure endpoint rejected (${name}): HTTPS is required (http:// is only permitted for localhost).` };
  } catch (e) {
    return { valid: false, error: `Invalid ${name} format.` };
  }
}

function validateSiemEndpoint(rawUrl) {
  return validateSecureEndpoint(rawUrl, 'SIEM Ingestion Endpoint URL');
}

function getPersistedSiemQueue() {
  return new Promise((resolve) => {
    chrome.storage.local.get(['siemPendingQueue'], (res) => {
      resolve(Array.isArray(res && res.siemPendingQueue) ? res.siemPendingQueue : []);
    });
  });
}

function setPersistedSiemQueue(queue) {
  const trimmed = Array.isArray(queue) ? queue.slice(0, MAX_SIEM_QUEUE_SIZE) : [];
  return new Promise((resolve) => {
    chrome.storage.local.set({ siemPendingQueue: trimmed }, () => {
      if (chrome.alarms && chrome.alarms.create) {
        if (trimmed.length > 0) {
          chrome.alarms.create(SIEM_RETRY_ALARM_NAME, { periodInMinutes: 1 });
        } else {
          chrome.alarms.clear(SIEM_RETRY_ALARM_NAME);
        }
      }
      resolve(trimmed);
    });
  });
}

async function dispatchSiemBatch(events, settings, options) {
  const opts = options || {};
  if (!Array.isArray(events) || events.length === 0) {
    return { ok: false, status: 0, error: 'Empty SIEM batch' };
  }

  const endpointCheck = validateSiemEndpoint(settings.siemEndpoint);
  if (!endpointCheck.valid) {
    siemStats.lastDispatchStatus = endpointCheck.error;
    return { ok: false, status: 0, error: endpointCheck.error };
  }

  const format = settings.siemFormat || 'ecs_json';
  let payloadBody = '';
  let contentType = 'application/json';

  if (format === 'cef') {
    payloadBody = formatBatchAsCef(events);
    contentType = 'text/plain';
  } else if (format === 'rfc5424') {
    payloadBody = formatBatchAsRfc5424(events);
    contentType = 'application/syslog';
  } else {
    payloadBody = formatBatchAsEcsNdjson(events);
    contentType = 'application/x-ndjson';
  }

  const headers = {
    'Content-Type': contentType,
    'X-BrowseClean-Batch-Size': String(events.length),
    'X-BrowseClean-Audit-Root': (events[0] && events[0].entryHash) ? events[0].entryHash : ''
  };

  if (settings.siemAuthHeader && settings.siemAuthHeader.trim()) {
    headers['Authorization'] = settings.siemAuthHeader.trim();
  }

  try {
    const response = await fetch(endpointCheck.url, {
      method: 'POST',
      headers: headers,
      body: payloadBody
    });

    if (response.ok) {
      siemStats.totalDispatched += events.length;
      siemStats.lastDispatchTime = new Date().toISOString();
      siemStats.lastDispatchStatus = `Success (HTTP ${response.status}) at ${new Date().toLocaleTimeString()}`;
      return { ok: true, status: response.status, error: null };
    } else {
      siemStats.failedDispatched += events.length;
      siemStats.lastDispatchStatus = `Failed (HTTP ${response.status}: ${response.statusText})`;
      if (!opts.skipRequeue) {
        const existing = await getPersistedSiemQueue();
        await setPersistedSiemQueue([...events, ...existing]);
      }
      return { ok: false, status: response.status, error: `HTTP ${response.status}: ${response.statusText}` };
    }
  } catch (err) {
    siemStats.failedDispatched += events.length;
    siemStats.lastDispatchStatus = `Network Error: ${err.message || 'Endpoint unreachable'}`;
    if (!opts.skipRequeue) {
      const existing = await getPersistedSiemQueue();
      await setPersistedSiemQueue([...events, ...existing]);
    }
    return { ok: false, status: 0, error: err.message || 'Endpoint unreachable' };
  }
}

function flushPersistedSiemQueue() {
  siemQueueChain = siemQueueChain.then(() => new Promise((resolve) => {
    resolveEffectiveSettings(async (settings) => {
      if (!settings.siemForwarding || !validateSiemEndpoint(settings.siemEndpoint).valid) {
        resolve();
        return;
      }
      const queue = await getPersistedSiemQueue();
      if (queue.length === 0) {
        resolve();
        return;
      }
      const batchSize = Math.max(1, parseInt(settings.siemBatchSize, 10) || 10);
      const batch = queue.slice(0, batchSize);
      const remainder = queue.slice(batchSize);
      await setPersistedSiemQueue(remainder);
      const res = await dispatchSiemBatch(batch, settings, { skipRequeue: true });
      if (!res.ok) {
        const current = await getPersistedSiemQueue();
        await setPersistedSiemQueue([...batch, ...current]);
      }
      resolve();
    });
  })).catch(() => {});
  return siemQueueChain;
}

// Fleet Posture Heartbeat & Policy Drift Monitor
const POSTURE_ALARM_NAME = 'browseclean_posture_heartbeat';

function syncPostureAlarm() {
  if (!chrome.alarms || !chrome.alarms.create) return;
  resolveEffectiveSettings((effective) => {
    if (!effective.postureMonitoring) {
      chrome.alarms.clear(POSTURE_ALARM_NAME);
      return;
    }
    const rawMins = parseInt(effective.postureHeartbeatMinutes, 10);
    const periodInMinutes = Math.max(1, Math.min(1440, Number.isFinite(rawMins) ? rawMins : 15));
    chrome.alarms.create(POSTURE_ALARM_NAME, { periodInMinutes });
  });
}

function getDnrRulesAsync() {
  return new Promise((resolve) => {
    if (!chrome.declarativeNetRequest || !chrome.declarativeNetRequest.getDynamicRules) {
      resolve({ supported: false, rules: [] });
      return;
    }
    chrome.declarativeNetRequest.getDynamicRules((rules) => {
      resolve({ supported: true, rules: Array.isArray(rules) ? rules : [] });
    });
  });
}

function getWebRtcSocketStateAsync() {
  return new Promise((resolve) => {
    if (!chrome.privacy || !chrome.privacy.network || !chrome.privacy.network.webRTCIPHandlingPolicy) {
      resolve({ supported: false, value: 'unsupported', levelOfControl: 'not_controllable' });
      return;
    }
    try {
      chrome.privacy.network.webRTCIPHandlingPolicy.get({}, (details) => {
        resolve({
          supported: true,
          value: (details && details.value) ? details.value : 'unknown',
          levelOfControl: (details && details.levelOfControl) ? details.levelOfControl : 'unknown'
        });
      });
    } catch (e) {
      resolve({ supported: false, value: 'error', levelOfControl: 'not_controllable' });
    }
  });
}

function runPostureHeartbeat(options) {
  const opts = options || {};
  return new Promise((resolve) => {
    resolveEffectiveSettings(async (effective, lockedKeys, isManaged, managedSettings, _fleetKeys, lockdownInfo) => {
      const timestamp = new Date().toISOString();
      const localData = await new Promise((r) => {
        chrome.storage.local.get(['settings', 'auditLog', 'webAuthnCredential', 'pamPassphraseHash', 'postureStats', 'autoLockdownState'], r);
      });

      const rawLocalSettings = localData.settings || {};
      const auditLog = localData.auditLog || [];
      const sanitizedEffective = Object.assign({}, effective);
      delete sanitizedEffective.siemAuthHeader;
      const policyHash = await computeSha256(canonicalizeJson({
        settings: sanitizedEffective,
        lockedKeys: lockedKeys || [],
        isManaged: !!isManaged
      }));

      // 1. Check DNR rules drift
      const dnrInfo = await getDnrRulesAsync();
      const expectedDnrIds = computeExpectedDnrRuleIds(effective);
      const actualDnrIds = dnrInfo.rules.map(r => r.id);
      const missingDnrIds = expectedDnrIds.filter(id => !actualDnrIds.includes(id));
      const dnrDrift = dnrInfo.supported && (missingDnrIds.length > 0 || actualDnrIds.length !== expectedDnrIds.length);

      // 2. Check WebRTC socket policy drift
      const validRtcModes = ['default_public_interface_only', 'disable_non_proxied_udp'];
      const expectedWebRtc = effective.blockWebRtcLeak
        ? (validRtcModes.includes(effective.webRtcPolicyMode) ? effective.webRtcPolicyMode : 'default_public_interface_only')
        : 'default';
      const rtcState = await getWebRtcSocketStateAsync();
      const webRtcDrift = rtcState.supported &&
        rtcState.levelOfControl !== 'not_controllable' &&
        rtcState.value !== expectedWebRtc;

      // 3. Check PAM lock status & managed policy overrides in local storage
      const managedOverrideKeys = [];
      if (isManaged && managedSettings) {
        (lockedKeys || []).forEach((k) => {
          if (k === 'forcedLockedSettings' || !Object.prototype.hasOwnProperty.call(managedSettings, k)) return;
          if (Array.isArray(managedSettings[k])) return; // array policies union intentionally
          if (Object.prototype.hasOwnProperty.call(rawLocalSettings, k) && rawLocalSettings[k] !== managedSettings[k]) {
            managedOverrideKeys.push(k);
          }
        });
      }

      const pamStatus = {
        enabled: !!effective.webAuthnAdminLock,
        credentialEnrolled: !!localData.webAuthnCredential,
        passphraseConfigured: !!localData.pamPassphraseHash,
        managedEnforced: (lockedKeys || []).includes('webAuthnAdminLock')
      };

      // 4. Verify audit chain integrity
      const auditVerification = await verifyAuditLogChain(auditLog);

      const driftsDetected = [];
      if (dnrDrift) {
        driftsDetected.push({
          type: 'dnr_rule_drift',
          details: `Expected ${expectedDnrIds.length} DNR rules, observed ${actualDnrIds.length} (missing ${missingDnrIds.length})`
        });
      }
      if (webRtcDrift) {
        driftsDetected.push({
          type: 'webrtc_socket_drift',
          details: `Expected WebRTC policy '${expectedWebRtc}', observed '${rtcState.value}'`
        });
      }
      if (managedOverrideKeys.length > 0) {
        driftsDetected.push({
          type: 'managed_policy_override_drift',
          details: `Local storage diverged from managed policy for keys: ${managedOverrideKeys.join(', ')}`
        });
      }
      if (!auditVerification.valid) {
        driftsDetected.push({
          type: 'audit_chain_integrity_compromised',
          details: auditVerification.reason || 'Hash chain verification failed'
        });
      }

      // 5. Heal repairable drift automatically when autoHealDrift is enabled
      const driftsHealed = [];
      if (driftsDetected.length > 0 && effective.autoHealDrift) {
        if (dnrDrift) {
          syncDeclarativeSupplyChainRules(effective, effective.whitelistedDomains, false);
          await dnrSyncQueue;
          driftsHealed.push('dnr_rule_drift');
        }
        if (webRtcDrift) {
          syncWebRtcHandlingPolicy(!!effective.blockWebRtcLeak, effective.webRtcPolicyMode);
          driftsHealed.push('webrtc_socket_drift');
        }
        if (managedOverrideKeys.length > 0) {
          const repairedSettings = Object.assign({}, rawLocalSettings);
          managedOverrideKeys.forEach((k) => {
            repairedSettings[k] = managedSettings[k];
          });
          await new Promise((r) => chrome.storage.local.set({ settings: repairedSettings }, r));
          driftsHealed.push('managed_policy_override_drift');
        }
      }

      let postureLockdownActive = !!(lockdownInfo && lockdownInfo.active);
      if (!auditVerification.valid && effective.autoLockdownOnCriticalThreat && !(localData.autoLockdownState && localData.autoLockdownState.active)) {
        const autoState = {
          active: true,
          triggerType: 'audit_chain_integrity_compromised',
          reason: auditVerification.reason || 'Hash chain integrity verification failed',
          triggeredAt: timestamp
        };
        await new Promise((r) => chrome.storage.local.set({ autoLockdownState: autoState }, r));
        const hardenedEffective = Object.assign({}, effective, LOCKDOWN_HARDENED_POLICY, { strictLockdownMode: true });
        syncWebRtcHandlingPolicy(true, LOCKDOWN_HARDENED_POLICY.webRtcPolicyMode);
        syncDeclarativeSupplyChainRules(hardenedEffective, hardenedEffective.whitelistedDomains, true);
        await dnrSyncQueue;
        postureLockdownActive = true;
        appendAuditLogEntry({
          domain: 'browseclean.endpoint',
          category: 'lockdown',
          action: 'auto_lockdown_engaged',
          details: `Auto-Lockdown engaged due to critical integrity breach: ${autoState.reason}`
        });
      }

      if (driftsDetected.length > 0) {
        appendAuditLogEntry({
          domain: 'browseclean.endpoint',
          category: 'posture',
          action: driftsHealed.length > 0 ? 'policy_drift_healed' : 'policy_drift_detected',
          details: `Drifts=[${driftsDetected.map(d => d.type).join(', ')}]; Healed=[${driftsHealed.join(', ') || 'none'}]`
        });
      }

      const finalDnrInfo = (driftsHealed.includes('dnr_rule_drift') || postureLockdownActive) ? await getDnrRulesAsync() : dnrInfo;
      const finalExpectedDnrCount = postureLockdownActive
        ? computeExpectedDnrRuleIds(Object.assign({}, effective, LOCKDOWN_HARDENED_POLICY, { strictLockdownMode: true })).length
        : expectedDnrIds.length;
      const finalStatus = driftsDetected.length === 0
        ? 'healthy'
        : (driftsHealed.length === driftsDetected.length ? 'healed' : 'drift_detected');

      let riskScore = 0;
      if (!auditVerification.valid) riskScore += 45;
      driftsDetected.forEach((d) => {
        if (d.type === 'audit_chain_integrity_compromised') return;
        riskScore += driftsHealed.includes(d.type) ? 10 : 25;
      });
      if (!pamStatus.enabled) riskScore += 10;
      riskScore = Math.max(0, Math.min(100, riskScore));

      const postureReport = {
        timestamp: timestamp,
        extensionId: chrome.runtime.id,
        extensionVersion: (chrome.runtime && chrome.runtime.getManifest) ? chrome.runtime.getManifest().version : '1.2.0',
        status: finalStatus,
        riskScore: riskScore,
        lockdownActive: postureLockdownActive,
        isManaged: !!isManaged,
        policyHash: policyHash,
        dnrRuleCount: finalDnrInfo.rules.length,
        expectedDnrRuleCount: finalExpectedDnrCount,
        webRtcSocketPolicy: postureLockdownActive
          ? LOCKDOWN_HARDENED_POLICY.webRtcPolicyMode
          : (driftsHealed.includes('webrtc_socket_drift') ? expectedWebRtc : rtcState.value),
        expectedWebRtcPolicy: postureLockdownActive ? LOCKDOWN_HARDENED_POLICY.webRtcPolicyMode : expectedWebRtc,
        pamLockStatus: pamStatus,
        auditChainIntegrity: {
          valid: auditVerification.valid,
          chainLength: auditVerification.chainLength,
          rootHash: auditVerification.rootHash
        },
        driftsDetected: driftsDetected,
        driftsHealed: driftsHealed
      };

      const prevStats = localData.postureStats || {
        totalHeartbeats: 0,
        totalDriftsDetected: 0,
        totalDriftsHealed: 0,
        lastHeartbeatAt: null,
        lastSiemPostureStatus: 'Not Dispatched'
      };

      const updatedStats = {
        totalHeartbeats: (prevStats.totalHeartbeats || 0) + 1,
        totalDriftsDetected: (prevStats.totalDriftsDetected || 0) + driftsDetected.length,
        totalDriftsHealed: (prevStats.totalDriftsHealed || 0) + driftsHealed.length,
        lastHeartbeatAt: timestamp,
        lastSiemPostureStatus: prevStats.lastSiemPostureStatus || 'Idle'
      };

      const shouldStreamSiem = (opts.triggerSiem !== false) &&
        effective.streamPostureToSiem &&
        effective.siemForwarding &&
        effective.siemEndpoint;

      if (shouldStreamSiem) {
        const postureDetails = `Posture=${finalStatus} policyHash=${policyHash.slice(0, 12)} dnr=${postureReport.dnrRuleCount}/${expectedDnrIds.length} webRtc=${postureReport.webRtcSocketPolicy} pam=${pamStatus.enabled} chainValid=${auditVerification.valid} drifts=${driftsDetected.length} healed=${driftsHealed.length}`;
        const postureEvent = {
          sequence: 0,
          id: 'posture_' + Date.now().toString(36),
          timestamp: timestamp,
          domain: 'browseclean.endpoint',
          category: 'posture',
          action: driftsDetected.length > 0 ? 'posture_drift_report' : 'posture_heartbeat',
          details: postureDetails,
          prevHash: auditVerification.rootHash || GENESIS_HASH,
          entryHash: await computeSha256(`posture|${timestamp}|${policyHash}|${finalStatus}`),
          posture: postureReport
        };
        const siemRes = await dispatchSiemBatch([postureEvent], effective);
        updatedStats.lastSiemPostureStatus = siemRes.ok
          ? `Success (HTTP ${siemRes.status}) at ${new Date().toLocaleTimeString()}`
          : `Failed (${siemRes.error || 'Dispatch error'})`;
      } else if (!effective.siemForwarding || !effective.siemEndpoint) {
        updatedStats.lastSiemPostureStatus = 'SIEM Not Configured';
      } else if (!effective.streamPostureToSiem) {
        updatedStats.lastSiemPostureStatus = 'SIEM Streaming Paused';
      }

      await new Promise((r) => {
        chrome.storage.local.set({
          lastPostureReport: postureReport,
          postureStats: updatedStats
        }, r);
      });

      resolve({ report: postureReport, stats: updatedStats });
    });
  });
}

const FLEET_POLICY_ALARM_NAME = 'browseclean_fleet_policy_sync';

function syncFleetPolicyAlarm() {
  if (!chrome.alarms || !chrome.alarms.create) return;
  resolveEffectiveSettings((effective) => {
    if (!effective.fleetPolicySync || !validateSecureEndpoint(effective.fleetPolicyUrl, 'Fleet Policy Endpoint URL').valid) {
      chrome.alarms.clear(FLEET_POLICY_ALARM_NAME);
      return;
    }
    const rawMins = parseInt(effective.fleetPolicySyncMinutes, 10);
    const periodInMinutes = Math.max(1, Math.min(1440, Number.isFinite(rawMins) ? rawMins : 15));
    chrome.alarms.create(FLEET_POLICY_ALARM_NAME, { periodInMinutes });
  });
}

async function pullAndApplyFleetPolicy(options) {
  const opts = options || {};
  const startTime = Date.now();
  const baseState = await new Promise((resolve) => {
    resolveEffectiveSettings((effective, _lockedKeys, _isManaged, managedSettings) => {
      chrome.storage.local.get(['fleetSyncState', 'fleetPolicySnapshot', 'settings'], (localRes) => {
        resolve({ effective, managedSettings, localRes });
      });
    });
  });

  const targetUrl = typeof opts.url === 'string' && opts.url.trim()
    ? opts.url.trim()
    : (baseState.effective.fleetPolicyUrl || '');
  const pinnedJwkRaw = opts.pinnedJwk !== undefined && String(opts.pinnedJwk).trim()
    ? opts.pinnedJwk
    : (baseState.effective.fleetPolicyPublicKeyJwk || '');

  const urlCheck = validateSecureEndpoint(targetUrl, 'Fleet Policy Endpoint URL');
  const prevSyncState = (baseState.localRes && baseState.localRes.fleetSyncState) || {};
  const nowIso = new Date().toISOString();

  const recordFailure = async (statusLabel, errorMsg) => {
    const failedState = Object.assign({}, prevSyncState, {
      lastSyncAt: nowIso,
      lastStatus: statusLabel,
      lastError: errorMsg
    });
    await new Promise((r) => chrome.storage.local.set({ fleetSyncState: failedState }, r));
    appendAuditLogEntry({
      domain: 'browseclean.fleet',
      category: 'policySync',
      action: statusLabel === 'rejected' ? 'fleet_policy_rejected' : 'fleet_policy_sync_error',
      details: `Fleet policy pull failed (${statusLabel}): ${errorMsg}`
    });
    return { success: false, status: statusLabel, error: errorMsg, state: failedState };
  };

  if (!urlCheck.valid) {
    return recordFailure('error', urlCheck.error);
  }

  if (!parsePinnedEcdsaJwk(pinnedJwkRaw)) {
    return recordFailure('rejected', 'No valid pinned ECDSA P-256 public key JWK configured.');
  }

  try {
    const response = await fetch(urlCheck.url, {
      method: 'GET',
      headers: { Accept: 'application/json' }
    });
    if (!response.ok) {
      return recordFailure('error', `HTTP ${response.status} ${response.statusText || ''}`.trim());
    }

    const snapshot = await response.json();
    const verified = await verifySignedFleetPolicyPayload(snapshot, pinnedJwkRaw, prevSyncState);
    if (!verified.valid) {
      return recordFailure('rejected', verified.reason);
    }

    const appliedKeys = Object.keys(verified.sanitizedPolicy);
    if (appliedKeys.length === 0) {
      return recordFailure('rejected', 'Verified fleet policy contained zero permitted configuration keys.');
    }

    const storedSnapshot = {
      schemaVersion: 'browseclean-fleet-policy-v1',
      revision: verified.revision,
      signedAt: verified.signedAt,
      policyHash: verified.policyHash,
      keyId: verified.keyId,
      pinnedKeyFingerprint: verified.pinnedKeyFingerprint,
      note: verified.note,
      appliedAt: nowIso,
      appliedKeys: appliedKeys,
      policy: verified.sanitizedPolicy
    };

    const nextSyncState = {
      lastSyncAt: nowIso,
      lastSignedAt: verified.signedAt,
      lastStatus: 'verified',
      lastPolicyHash: verified.policyHash,
      lastKeyId: verified.keyId,
      lastRevision: verified.revision,
      lastNote: verified.note,
      lastError: '',
      appliedKeys: appliedKeys
    };

    const toStore = {
      fleetPolicySnapshot: storedSnapshot,
      fleetSyncState: nextSyncState
    };
    if (opts.persistConfig && !(baseState.managedSettings && baseState.managedSettings.fleetPolicyUrl)) {
      const updatedLocalSettings = Object.assign({}, DEFAULT_SETTINGS, (baseState.localRes && baseState.localRes.settings) || {}, {
        fleetPolicySync: true,
        fleetPolicyUrl: urlCheck.url,
        fleetPolicyPublicKeyJwk: typeof pinnedJwkRaw === 'string' ? pinnedJwkRaw.trim() : JSON.stringify(pinnedJwkRaw)
      });
      toStore.settings = updatedLocalSettings;
    }

    await new Promise((r) => chrome.storage.local.set(toStore, r));

    await new Promise((resolve) => {
      resolveEffectiveSettings((effective, lockedKeys, isManaged) => {
        syncWebRtcHandlingPolicy(!!effective.blockWebRtcLeak, effective.webRtcPolicyMode);
        syncDeclarativeSupplyChainRules(effective, effective.whitelistedDomains, true);
        syncPostureAlarm();
        syncFleetPolicyAlarm();
        broadcastPolicyToTabs(effective, lockedKeys, isManaged);
        resolve();
      });
    });

    appendAuditLogEntry({
      domain: 'browseclean.fleet',
      category: 'policySync',
      action: 'fleet_policy_applied',
      details: `Verified ECDSA P-256 fleet policy (keyId=${verified.keyId}, hash=${verified.policyHash.slice(0, 12)}, keys=${appliedKeys.length})`
    });

    return {
      success: true,
      status: 'verified',
      latencyMs: Date.now() - startTime,
      snapshot: storedSnapshot,
      state: nextSyncState
    };
  } catch (err) {
    return recordFailure('error', err.message || 'Network or JSON parsing error while pulling signed fleet policy.');
  }
}

if (chrome.alarms && chrome.alarms.onAlarm) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === POSTURE_ALARM_NAME) {
      runPostureHeartbeat({ triggerSiem: true });
    } else if (alarm && alarm.name === SIEM_RETRY_ALARM_NAME) {
      flushPersistedSiemQueue();
    } else if (alarm && alarm.name === FLEET_POLICY_ALARM_NAME) {
      pullAndApplyFleetPolicy({ triggerReason: 'alarm' });
    }
  });
}

syncPostureAlarm();
syncFleetPolicyAlarm();
flushPersistedSiemQueue();

function queueSiemEvent(entry, settings) {
  if (!settings.siemForwarding || !validateSiemEndpoint(settings.siemEndpoint).valid) return;

  siemQueueChain = siemQueueChain.then(async () => {
    const queue = await getPersistedSiemQueue();
    queue.push(entry);
    const batchSize = Math.max(1, parseInt(settings.siemBatchSize, 10) || 10);

    if (queue.length >= batchSize) {
      const toSend = queue.slice(0, batchSize);
      const remainder = queue.slice(batchSize);
      if (siemFlushTimeout) {
        clearTimeout(siemFlushTimeout);
        siemFlushTimeout = null;
      }
      await setPersistedSiemQueue(remainder);
      const res = await dispatchSiemBatch(toSend, settings, { skipRequeue: true });
      if (!res.ok) {
        const latest = await getPersistedSiemQueue();
        await setPersistedSiemQueue([...toSend, ...latest]);
      }
    } else {
      await setPersistedSiemQueue(queue);
      if (!siemFlushTimeout) {
        siemFlushTimeout = setTimeout(() => {
          siemFlushTimeout = null;
          flushPersistedSiemQueue();
        }, 5000);
      }
    }
  }).catch(() => {});
}

let auditWriteQueue = Promise.resolve();

/**
 * Appends a tamper-evident entry to the local SHA-256 hash-chained audit ledger.
 */
function appendAuditLogEntry(entry, callback) {
  auditWriteQueue = auditWriteQueue.then(() => new Promise((resolve) => {
    resolveEffectiveSettings((settings) => {
      if (!settings.auditLogging) {
        if (callback) callback({ ignored: true });
        resolve();
        return;
      }
      chrome.storage.local.get(['auditLog'], async (res) => {
        let log = res.auditLog || [];
        const prevHash = (log.length > 0 && log[0].entryHash) ? log[0].entryHash : GENESIS_HASH;
        const sequence = (log.length > 0 && typeof log[0].sequence === 'number') ? log[0].sequence + 1 : (log.length + 1);
        const timestamp = new Date().toISOString();
        const domain = (entry && entry.domain) ? entry.domain : '';
        const category = (entry && entry.category) ? entry.category : 'general';
        const action = (entry && entry.action) ? entry.action : 'intervene';
        const details = (entry && entry.details) ? entry.details : '';

        const payload = `${sequence}|${timestamp}|${domain}|${category}|${action}|${details}|${prevHash}`;
        const entryHash = await computeSha256(payload);

        const chainedEntry = {
          sequence: sequence,
          id: (Date.now().toString(36) + Math.random().toString(36).slice(2, 6)),
          timestamp: timestamp,
          domain: domain,
          category: category,
          action: action,
          details: details,
          prevHash: prevHash,
          entryHash: entryHash
        };

        log.unshift(chainedEntry);
        if (log.length > 1000) {
          log = log.slice(0, 1000);
        }
        chrome.storage.local.set({ auditLog: log, auditRootHash: entryHash }, () => {
          if (callback) callback({ recorded: true, count: log.length, rootHash: entryHash });
          if (settings.siemForwarding) {
            queueSiemEvent(chainedEntry, settings);
          }
          resolve();
        });
      });
    });
  })).catch(() => {});
}

// Telemetry, Audit Logging & Badge Synchronization
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === 'getEffectiveSettings') {
    resolveEffectiveSettings((settings, lockedKeys, isManaged, managedSettings, fleetKeys, lockdownInfo) => {
      let exposedSettings = settings;
      let exposedManaged = managedSettings || {};
      if (sender && sender.tab) {
        exposedSettings = Object.assign({}, settings);
        delete exposedSettings.siemAuthHeader;
        delete exposedSettings.fleetPolicyPublicKeyJwk;
        exposedManaged = Object.assign({}, exposedManaged);
        delete exposedManaged.siemAuthHeader;
        delete exposedManaged.fleetPolicyPublicKeyJwk;
      }
      sendResponse({
        settings: exposedSettings,
        lockedKeys,
        isManaged,
        managedSettings: exposedManaged,
        fleetKeys: fleetKeys || [],
        lockdown: lockdownInfo || { active: false, source: 'inactive', reason: '', triggeredAt: null }
      });
    });
    return true;
  }

  if (message.action === 'getAuditFeed') {
    const rawCat = typeof message.category === 'string' ? message.category.trim() : 'all';
    const rawLimit = parseInt(message.limit, 10);
    const limit = Math.max(1, Math.min(200, Number.isFinite(rawLimit) ? rawLimit : 40));
    chrome.storage.local.get(['auditLog'], (res) => {
      const log = Array.isArray(res.auditLog) ? res.auditLog : [];
      const filtered = (!rawCat || rawCat === 'all')
        ? log
        : log.filter((entry) => {
            const normCat = normalizeSiemCategory(entry && entry.category);
            return normCat === rawCat || (entry && entry.category === rawCat);
          });
      sendResponse({
        totalCount: log.length,
        filteredCount: filtered.length,
        events: filtered.slice(0, limit).map((e) => ({
          id: e.id || '',
          sequence: e.sequence || 0,
          timestamp: e.timestamp || '',
          domain: e.domain || '',
          category: normalizeSiemCategory(e.category),
          action: e.action || '',
          details: e.details || '',
          entryHash: e.entryHash || ''
        }))
      });
    });
    return true;
  }

  if (message.action === 'setEndpointLockdown') {
    const nextActive = !!message.active;
    const reason = typeof message.reason === 'string' && message.reason.trim()
      ? message.reason.trim()
      : (nextActive ? 'Manual SOC Zero-Trust Lockdown engaged' : 'Lockdown released by authorized administrator');
    resolveEffectiveSettings((_effective, _lockedKeys, isManaged, managedSettings) => {
      if (!nextActive && isManaged && managedSettings && managedSettings.strictLockdownMode === true) {
        sendResponse({ success: false, error: 'Cannot release Lockdown while strictLockdownMode is enforced via Enterprise GPO/MDM.' });
        return;
      }
      chrome.storage.local.get(['settings'], (res) => {
        const updatedSettings = Object.assign({}, DEFAULT_SETTINGS, res.settings || {}, { strictLockdownMode: nextActive });
        const nextAutoState = nextActive
          ? { active: true, triggerType: 'manual_soc', reason, triggeredAt: new Date().toISOString() }
          : { active: false, triggerType: 'inactive', reason: '', triggeredAt: null };
        chrome.storage.local.set({ settings: updatedSettings, autoLockdownState: nextAutoState }, () => {
          appendAuditLogEntry({
            domain: 'browseclean.endpoint',
            category: 'lockdown',
            action: nextActive ? 'lockdown_engaged' : 'lockdown_released',
            details: reason
          }, () => {
            resolveEffectiveSettings((eff, lk, mg, _mgSet, _fk, lckInfo) => {
              syncWebRtcHandlingPolicy(!!eff.blockWebRtcLeak, eff.webRtcPolicyMode);
              syncDeclarativeSupplyChainRules(eff, eff.whitelistedDomains, true);
              broadcastPolicyToTabs(eff, lk, mg);
              sendResponse({ success: true, lockdown: lckInfo, settings: eff });
            });
          });
        });
      });
    });
    return true;
  }

  // Cryptographic Audit Logging (Compliance & DLP)
  if (message.action === 'recordAuditLog') {
    appendAuditLogEntry(message.entry, sendResponse);
    return true;
  }

  if (message.action === 'getAuditLog') {
    chrome.storage.local.get(['auditLog'], async (res) => {
      const log = res.auditLog || [];
      const verification = await verifyAuditLogChain(log);
      sendResponse({
        log: log,
        count: log.length,
        sha256: verification.rootHash,
        rootHash: verification.rootHash,
        verification: verification
      });
    });
    return true;
  }

  if (message.action === 'verifyAuditLog') {
    chrome.storage.local.get(['auditLog'], async (res) => {
      const log = res.auditLog || [];
      const verification = await verifyAuditLogChain(log);
      sendResponse({ verification: verification });
    });
    return true;
  }

  if (message.action === 'clearAuditLog') {
    auditWriteQueue = auditWriteQueue.then(() => new Promise((resolve) => {
      chrome.storage.local.set({ auditLog: [], auditRootHash: GENESIS_HASH }, () => {
        sendResponse({ cleared: true });
        resolve();
      });
    })).catch(() => {
      sendResponse({ cleared: false });
    });
    return true;
  }

  if (message.action === 'generateCompliancePackage') {
    chrome.storage.local.get(['auditLog', 'stats'], async (res) => {
      const log = res.auditLog || [];
      const stats = res.stats || { totalBlocked: 0, sitesCleaned: 0 };
      const verification = await verifyAuditLogChain(log);

      const compliancePackage = {
        complianceStandard: 'BrowseClean Cryptographic Audit Spec v2.1 (ECDSA P-256 + Merkle-Chain)',
        generatedAt: new Date().toISOString(),
        extensionVersion: chrome.runtime.getManifest().version,
        environment: 'Local Client-Side Sandbox (Zero Outbound Exfiltration)',
        cryptographicProof: {
          algorithm: 'SHA-256',
          signatureAlgorithm: 'ECDSA-P256-SHA256',
          architecture: 'Sequential Hash-Chained Audit Ledger + ECDSA Device Attestation',
          genesisHash: GENESIS_HASH,
          chainRootHash: verification.rootHash,
          chainIntegrityVerified: verification.valid,
          verifiedBlockCount: verification.chainLength
        },
        metrics: {
          totalLoggedInterventions: log.length,
          allTimeInterventions: stats.totalBlocked || 0
        },
        auditTrail: log
      };

      try {
        const signedPackage = await signAttestedPayload(compliancePackage, 'compliance_package');
        sendResponse({
          package: signedPackage,
          sha256: verification.rootHash,
          verification: verification,
          attestation: signedPackage.attestation
        });
      } catch (err) {
        sendResponse({ error: err.message || 'Failed to sign compliance package' });
      }
    });
    return true;
  }

  if (message.action === 'generateSignedPolicySnapshot') {
    resolveEffectiveSettings(async (settings, lockedKeys, isManaged) => {
      const sanitizedSettings = Object.assign({}, settings);
      delete sanitizedSettings.siemAuthHeader;

      const policyPayload = {
        snapshotType: 'policy_snapshot',
        complianceStandard: 'BrowseClean Policy Attestation Spec v1.0',
        generatedAt: new Date().toISOString(),
        extensionId: chrome.runtime.id,
        extensionVersion: chrome.runtime.getManifest().version,
        isManaged: !!isManaged,
        lockedKeys: lockedKeys || [],
        policyDigestSha256: await computeSha256(canonicalizeJson({ settings: sanitizedSettings, lockedKeys, isManaged })),
        settings: sanitizedSettings
      };

      try {
        const signedSnapshot = await signAttestedPayload(policyPayload, 'policy_snapshot');
        sendResponse({ snapshot: signedSnapshot, attestation: signedSnapshot.attestation });
      } catch (err) {
        sendResponse({ error: err.message || 'Failed to sign policy snapshot' });
      }
    });
    return true;
  }

  if (message.action === 'getAttestationStatus') {
    ensureAttestationKeypair(false)
      .then((keyInfo) => {
        sendResponse({
          supported: true,
          algorithm: keyInfo.algorithm,
          keyId: keyInfo.keyId,
          keyFingerprint: keyInfo.keyFingerprint,
          createdAt: keyInfo.createdAt,
          publicKeyJwk: keyInfo.publicKeyJwk
        });
      })
      .catch((err) => {
        sendResponse({ supported: false, error: err.message || 'Attestation unavailable' });
      });
    return true;
  }

  if (message.action === 'rotateAttestationKeypair') {
    ensureAttestationKeypair(true)
      .then((keyInfo) => {
        appendAuditLogEntry({
          domain: 'browseclean.internal',
          category: 'adminAuth',
          action: 'attestation_key_rotated',
          details: `Rotated ECDSA P-256 device attestation keypair (KeyID: ${keyInfo.keyId})`
        });
        sendResponse({
          rotated: true,
          algorithm: keyInfo.algorithm,
          keyId: keyInfo.keyId,
          keyFingerprint: keyInfo.keyFingerprint,
          createdAt: keyInfo.createdAt,
          publicKeyJwk: keyInfo.publicKeyJwk
        });
      })
      .catch((err) => {
        sendResponse({ rotated: false, error: err.message || 'Key rotation failed' });
      });
    return true;
  }

  if (message.action === 'resetCryptoKeystore') {
    attestationKeyPromise = null;
    idbClearKeypair().then(() => {
      if (chrome.storage.local.remove) {
        chrome.storage.local.remove(['attestationPublicMeta', 'attestationKeypair'], () => {
          sendResponse({ reset: true });
        });
      } else {
        sendResponse({ reset: true });
      }
    });
    return true;
  }

  if (message.action === 'updateCount') {
    const tabId = sender.tab ? sender.tab.id : null;
    const count = message.count || 0;

    if (tabId && count > 0) {
      chrome.action.setBadgeText({
        tabId: tabId,
        text: count > 99 ? '99+' : count.toString()
      });
      chrome.action.setBadgeBackgroundColor({
        tabId: tabId,
        color: '#3B82F6'
      });
    }

    // Atomically increment all-time stats
    chrome.storage.local.get(['stats'], (res) => {
      const stats = res.stats || { totalBlocked: 0 };
      stats.totalBlocked = (stats.totalBlocked || 0) + 1;
      chrome.storage.local.set({ stats });
    });

    sendResponse({ success: true });
    return true;
  }

  if (message.action === 'getEnterpriseDiagnostics') {
    resolveEffectiveSettings(async (settings, lockedKeys, isManaged, managedSettings) => {
      const extensionId = chrome.runtime.id;
      const schemaKeys = [
        'blockCookies', 'blockNewsletters', 'blockChats', 'restoreScroll',
        'stopAutoplay', 'blockNotifications', 'blockSurveys', 'unblurContent',
        'unlockCopy', 'cleanUrls', 'blockAntiAdblock', 'blockLoginWalls',
        'reclaimViewport', 'blockSessionSpies', 'auditLogging', 'antiTamperDlp',
        'blockWebRtcLeak', 'webRtcPolicyMode', 'blockPhishingSpoofs', 'clipboardDlp',
        'siemForwarding', 'siemEndpoint', 'siemAuthHeader', 'siemFormat', 'siemBatchSize',
        'postureMonitoring', 'postureHeartbeatMinutes', 'autoHealDrift', 'streamPostureToSiem',
        'strictLockdownMode', 'autoLockdownOnCriticalThreat',
        'webAuthnAdminLock', 'declarativeSupplyChain', 'dynamicCspHardening', 'cspMode',
        'stripCrossSiteHeaders', 'referrerSanitizeMode',
        'blockRiskyDownloads', 'riskyDownloadExtensions',
        'fleetPolicySync', 'fleetPolicyUrl', 'fleetPolicyPublicKeyJwk', 'fleetPolicySyncMinutes',
        'blockedScriptDomains', 'blockedNavigationDomains', 'cspExemptDomains',
        'uploadPasteDlp', 'dlpEnforcementMode', 'dlpCustomPatterns'
      ];
      const sanitizedForHash = Object.assign({}, settings);
      delete sanitizedForHash.siemAuthHeader;
      const policyHash = await computeSha256(canonicalizeJson({
        settings: sanitizedForHash,
        lockedKeys: lockedKeys || [],
        isManaged: !!isManaged
      }));

      let webRtcPolicy = 'unsupported';
      if (chrome.privacy && chrome.privacy.network && chrome.privacy.network.webRTCIPHandlingPolicy) {
        try {
          const details = await new Promise((resolve) => {
            chrome.privacy.network.webRTCIPHandlingPolicy.get({}, resolve);
          });
          webRtcPolicy = (details && details.value) ? details.value : 'unknown';
        } catch (e) {
          webRtcPolicy = 'error';
        }
      }

      sendResponse({
        isManaged: isManaged,
        managedSettings: managedSettings || {},
        lockedKeys: lockedKeys || [],
        policyHash: policyHash,
        totalSchemaKeys: schemaKeys.length,
        schemaKeys: schemaKeys,
        extensionId: extensionId,
        settings: settings,
        webRtcPolicy: webRtcPolicy
      });
    });
    return true;
  }

  if (message.action === 'getWebRtcSocketDiagnostics') {
    if (chrome.privacy && chrome.privacy.network && chrome.privacy.network.webRTCIPHandlingPolicy) {
      chrome.privacy.network.webRTCIPHandlingPolicy.get({}, (details) => {
        sendResponse({
          supported: true,
          value: details ? details.value : 'unknown',
          levelOfControl: details ? details.levelOfControl : 'unknown'
        });
      });
    } else {
      sendResponse({
        supported: false,
        value: 'unsupported',
        levelOfControl: 'not_controllable'
      });
    }
    return true;
  }

  // SIEM Batch Serialization for Air-Gapped Export
  if (message.action === 'formatAuditLog') {
    chrome.storage.local.get(['auditLog'], (res) => {
      const log = res.auditLog || [];
      const format = message.format || 'ecs_json';
      let formatted = '';
      let filename = '';
      let mimeType = 'text/plain';

      const ts = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);

      if (format === 'cef') {
        formatted = formatBatchAsCef(log);
        filename = `browseclean-audit-${ts}.cef`;
        mimeType = 'text/plain';
      } else if (format === 'rfc5424') {
        formatted = formatBatchAsRfc5424(log);
        filename = `browseclean-audit-rfc5424-${ts}.log`;
        mimeType = 'text/plain';
      } else {
        formatted = formatBatchAsEcsNdjson(log);
        filename = `browseclean-audit-ecs-${ts}.ndjson`;
        mimeType = 'application/x-ndjson';
      }

      sendResponse({
        content: formatted,
        filename: filename,
        mimeType: mimeType,
        count: log.length
      });
    });
    return true;
  }

  // SIEM Connection & Heartbeat Probe Test
  if (message.action === 'testSiemConnection') {
    resolveEffectiveSettings(async (settings) => {
      const endpoint = message.endpoint || settings.siemEndpoint;
      const authHeader = (typeof message.authHeader === 'string') ? message.authHeader : settings.siemAuthHeader;
      const format = message.format || settings.siemFormat || 'ecs_json';

      const endpointCheck = validateSiemEndpoint(endpoint);
      if (!endpointCheck.valid) {
        sendResponse({ success: false, error: endpointCheck.error });
        return;
      }

      const testTimestamp = new Date().toISOString();
      const testEvent = {
        sequence: 0,
        id: 'test_' + Date.now().toString(36),
        timestamp: testTimestamp,
        domain: 'browseclean.internal',
        category: 'general',
        action: 'siem_heartbeat_test',
        details: 'BrowseClean enterprise SIEM connectivity probe and cryptographic heartbeat',
        prevHash: GENESIS_HASH,
        entryHash: await computeSha256(`0|${testTimestamp}|browseclean.internal|general|siem_heartbeat_test|probe|${GENESIS_HASH}`)
      };

      let body = '';
      let ctype = 'application/json';
      if (format === 'cef') {
        body = formatAsCef(testEvent);
        ctype = 'text/plain';
      } else if (format === 'rfc5424') {
        body = formatAsRfc5424(testEvent);
        ctype = 'application/syslog';
      } else {
        body = JSON.stringify(formatAsEcs(testEvent));
        ctype = 'application/json';
      }

      const headers = {
        'Content-Type': ctype,
        'X-BrowseClean-Probe': 'Heartbeat'
      };
      if (authHeader && authHeader.trim()) {
        headers['Authorization'] = authHeader.trim();
      }

      const startTime = Date.now();
      try {
        const resp = await fetch(endpoint, {
          method: 'POST',
          headers: headers,
          body: body
        });
        const latency = Date.now() - startTime;
        sendResponse({
          success: resp.ok,
          status: resp.status,
          statusText: resp.statusText,
          latencyMs: latency,
          error: resp.ok ? null : `HTTP ${resp.status}: ${resp.statusText}`
        });
      } catch (err) {
        sendResponse({
          success: false,
          status: 0,
          latencyMs: Date.now() - startTime,
          error: err.message || 'Failed to connect to SIEM endpoint'
        });
      }
    });
    return true;
  }

  // SIEM Live Diagnostics & Buffer Status
  if (message.action === 'getSiemDiagnostics') {
    resolveEffectiveSettings(async (settings, lockedKeys, isManaged) => {
      const queue = await getPersistedSiemQueue();
      sendResponse({
        forwardingEnabled: !!settings.siemForwarding,
        endpoint: settings.siemEndpoint || '',
        format: settings.siemFormat || 'ecs_json',
        batchSize: settings.siemBatchSize || 10,
        hasAuthHeader: !!(settings.siemAuthHeader && settings.siemAuthHeader.trim()),
        bufferedEvents: queue.length,
        stats: siemStats,
        isManaged: isManaged,
        lockedKeys: lockedKeys || []
      });
    });
    return true;
  }

  // Declarative Supply-Chain Defense & Dynamic CSP Diagnostics
  if (message.action === 'getDeclarativeNetworkDiagnostics') {
    if (!chrome.declarativeNetRequest || !chrome.declarativeNetRequest.getDynamicRules) {
      sendResponse({
        supported: false,
        activeRuleCount: 0,
        rules: [],
        supplyChainBlocked: false,
        cspHardened: false,
        cspMode: 'disabled'
      });
      return true;
    }

    chrome.declarativeNetRequest.getDynamicRules((rules) => {
      resolveEffectiveSettings((settings) => {
        const list = rules || [];
        const customScriptRuleCount = list.filter(r => r.id >= CUSTOM_SCRIPT_RULE_BASE && r.id < CUSTOM_NAV_RULE_BASE).length;
        const blockedNavigationRuleCount = list.filter(r => r.id >= CUSTOM_NAV_RULE_BASE && r.id < 5000).length;
        const builtinBlockRuleCount = list.filter(r => r.id >= 2001 && r.id <= 2010).length;
        const headerSanitizeRuleCount = list.filter(r => r.id === 2201 || r.id === 2202).length;
        const downloadShieldRuleCount = list.filter(r => r.id === 2301).length;
        const clickjackingShieldRuleCount = list.filter(r => r.id === 2401).length;
        const fingerprintShieldRuleCount = list.filter(r => r.id === 2501).length;
        const sensorLockdownRuleCount = list.filter(r => r.id === 2601).length;
        const cspExemptCount = normalizeDomainList(settings.cspExemptDomains, MAX_CUSTOM_DNR_RULES_PER_LIST).length;

        sendResponse({
          supported: true,
          activeRuleCount: list.length,
          rules: list,
          builtinBlockRuleCount: builtinBlockRuleCount,
          customScriptRuleCount: customScriptRuleCount,
          blockedNavigationRuleCount: blockedNavigationRuleCount,
          headerSanitizeRuleCount: headerSanitizeRuleCount,
          downloadShieldRuleCount: downloadShieldRuleCount,
          downloadShieldEnabled: !!settings.blockRiskyDownloads,
          clickjackingShieldRuleCount: clickjackingShieldRuleCount,
          antiClickjackingEnabled: !!settings.antiClickjacking,
          fingerprintShieldRuleCount: fingerprintShieldRuleCount,
          antiFingerprintShieldEnabled: !!settings.antiFingerprintShield,
          sensorLockdownRuleCount: sensorLockdownRuleCount,
          sensorLockdownEnabled: !!settings.sensorLockdownShield,
          cspExemptCount: cspExemptCount,
          supplyChainBlocked: !!settings.declarativeSupplyChain || customScriptRuleCount > 0 || blockedNavigationRuleCount > 0,
          cspHardened: !!settings.dynamicCspHardening,
          cspMode: settings.cspMode || 'standard',
          headerSanitizationEnabled: !!settings.stripCrossSiteHeaders,
          referrerSanitizeMode: settings.referrerSanitizeMode || 'cross_origin_strip'
        });
      });
    });
    return true;
  }

  // Fleet Posture Heartbeat & Policy Drift Monitor
  if (message.action === 'getPostureDiagnostics') {
    resolveEffectiveSettings((settings, lockedKeys) => {
      chrome.storage.local.get(['lastPostureReport', 'postureStats'], (res) => {
        sendResponse({
          enabled: !!settings.postureMonitoring,
          intervalMinutes: parseInt(settings.postureHeartbeatMinutes, 10) || 15,
          autoHealDrift: !!settings.autoHealDrift,
          streamPostureToSiem: !!settings.streamPostureToSiem,
          report: res.lastPostureReport || null,
          stats: res.postureStats || {
            totalHeartbeats: 0,
            totalDriftsDetected: 0,
            totalDriftsHealed: 0,
            lastHeartbeatAt: null,
            lastSiemPostureStatus: 'Not Dispatched'
          },
          lockedKeys: lockedKeys || []
        });
      });
    });
    return true;
  }

  if (message.action === 'runPostureHeartbeatNow') {
    runPostureHeartbeat({ triggerSiem: message.triggerSiem !== false })
      .then((result) => sendResponse(result))
      .catch((err) => sendResponse({ error: err.message || 'Posture check failed' }));
    return true;
  }

  if (message.action === 'getFleetSyncDiagnostics') {
    resolveEffectiveSettings((settings, lockedKeys, isManaged) => {
      chrome.storage.local.get(['fleetSyncState', 'fleetPolicySnapshot'], (res) => {
        const pinned = parsePinnedEcdsaJwk(settings.fleetPolicyPublicKeyJwk);
        const syncState = res.fleetSyncState || {
          lastSyncAt: null,
          lastSignedAt: null,
          lastStatus: 'never_synced',
          lastPolicyHash: '',
          lastKeyId: '',
          lastRevision: null,
          lastNote: '',
          lastError: '',
          appliedKeys: []
        };
        sendResponse({
          enabled: !!settings.fleetPolicySync,
          url: settings.fleetPolicyUrl || '',
          intervalMinutes: parseInt(settings.fleetPolicySyncMinutes, 10) || 15,
          hasPinnedKey: !!pinned,
          snapshot: res.fleetPolicySnapshot || null,
          state: syncState,
          isManaged: !!isManaged,
          lockedKeys: lockedKeys || []
        });
      });
    });
    return true;
  }

  if (message.action === 'syncFleetPolicyNow') {
    pullAndApplyFleetPolicy({
      url: message.url,
      pinnedJwk: message.pinnedJwk,
      persistConfig: !!message.persistConfig,
      triggerReason: 'manual'
    })
      .then((result) => sendResponse(result))
      .catch((err) => sendResponse({ success: false, status: 'error', error: err.message || 'Fleet sync failed' }));
    return true;
  }

  if (message.action === 'generateSanitizedSupportBundle') {
    resolveEffectiveSettings((settings, lockedKeys, isManaged, _managedSettings, _fleetKeys, lockdownInfo) => {
      chrome.storage.local.get(
        ['auditLog', 'stats', 'lastPostureReport', 'postureStats', 'attestationPublicMeta', 'webAuthnCredential', 'pamPassphraseHash', 'siemPendingQueue', 'fleetSyncState'],
        async (res) => {
          try {
            const manifest = (chrome.runtime && chrome.runtime.getManifest)
              ? chrome.runtime.getManifest()
              : { version: '1.2.0', minimum_chrome_version: '109' };

            const sanitizedForHash = Object.assign({}, settings);
            delete sanitizedForHash.siemAuthHeader;
            const policyHash = await computeSha256(canonicalizeJson({
              settings: sanitizedForHash,
              lockedKeys: lockedKeys || [],
              isManaged: !!isManaged
            }));

            const redactedSettings = Object.assign({}, settings);
            redactedSettings.siemAuthHeader = redactedSettings.siemAuthHeader ? '[REDACTED]' : '';
            if (redactedSettings.siemEndpoint) {
              try {
                const parsedEndpoint = new URL(redactedSettings.siemEndpoint);
                redactedSettings.siemEndpoint = `${parsedEndpoint.origin}/[REDACTED_PATH]`;
              } catch (e) {
                redactedSettings.siemEndpoint = '[REDACTED_INVALID_URL]';
              }
            }
            if (redactedSettings.fleetPolicyUrl) {
              try {
                const parsedFleetUrl = new URL(redactedSettings.fleetPolicyUrl);
                redactedSettings.fleetPolicyUrl = `${parsedFleetUrl.origin}/[REDACTED_PATH]`;
              } catch (e) {
                redactedSettings.fleetPolicyUrl = '[REDACTED_INVALID_URL]';
              }
            }
            redactedSettings.dlpCustomPatterns = `[REDACTED: ${Array.isArray(settings.dlpCustomPatterns) ? settings.dlpCustomPatterns.length : 0} pattern(s)]`;
            redactedSettings.whitelistedDomainsCount = Array.isArray(settings.whitelistedDomains) ? settings.whitelistedDomains.length : 0;
            redactedSettings.blockedScriptDomainsCount = Array.isArray(settings.blockedScriptDomains) ? settings.blockedScriptDomains.length : 0;
            redactedSettings.blockedNavigationDomainsCount = Array.isArray(settings.blockedNavigationDomains) ? settings.blockedNavigationDomains.length : 0;
            redactedSettings.cspExemptDomainsCount = Array.isArray(settings.cspExemptDomains) ? settings.cspExemptDomains.length : 0;
            redactedSettings.customSelectorsCount = Array.isArray(settings.customSelectors) ? settings.customSelectors.length : 0;
            delete redactedSettings.whitelistedDomains;
            delete redactedSettings.blockedScriptDomains;
            delete redactedSettings.blockedNavigationDomains;
            delete redactedSettings.cspExemptDomains;
            delete redactedSettings.customSelectors;

            const dnrInfo = await getDnrRulesAsync();
            const expectedDnrIds = computeExpectedDnrRuleIds(settings);
            const rtcState = await getWebRtcSocketStateAsync();
            const auditLog = Array.isArray(res.auditLog) ? res.auditLog : [];
            const auditVerification = await verifyAuditLogChain(auditLog);
            const pendingQueue = Array.isArray(res.siemPendingQueue) ? res.siemPendingQueue : [];

            sendResponse({
              bundle: {
                bundleVersion: '1.0',
                generatedAt: new Date().toISOString(),
                extension: {
                  id: chrome.runtime.id || 'browseclean',
                  version: manifest.version || '1.2.0',
                  minimumChromeVersion: manifest.minimum_chrome_version || '109'
                },
                policy: {
                  isManaged: !!isManaged,
                  lockedKeys: lockedKeys || [],
                  policyHash: policyHash,
                  settings: redactedSettings
                },
                declarativeNetRequest: {
                  supported: !!dnrInfo.supported,
                  activeRuleCount: dnrInfo.rules.length,
                  expectedRuleCount: expectedDnrIds.length,
                  activeRuleIds: dnrInfo.rules.map((r) => r.id).sort((a, b) => a - b)
                },
                webRtc: {
                  supported: rtcState.value !== 'unsupported',
                  socketPolicy: rtcState.value,
                  levelOfControl: rtcState.levelOfControl || 'unknown'
                },
                pam: {
                  enabled: !!settings.webAuthnAdminLock,
                  credentialEnrolled: !!res.webAuthnCredential,
                  passphraseConfigured: !!res.pamPassphraseHash
                },
                siem: {
                  forwardingEnabled: !!settings.siemForwarding,
                  format: settings.siemFormat || 'ecs_json',
                  batchSize: settings.siemBatchSize || 10,
                  pendingQueueCount: pendingQueue.length,
                  stats: siemStats
                },
                posture: {
                  report: res.lastPostureReport || null,
                  stats: res.postureStats || null
                },
                fleetPolicySync: {
                  enabled: !!settings.fleetPolicySync,
                  state: res.fleetSyncState || null
                },
                lockdown: lockdownInfo || { active: false, source: 'inactive', reason: '' },
                auditChainSummary: {
                  totalBlocks: auditLog.length,
                  valid: auditVerification.valid,
                  chainLength: auditVerification.chainLength,
                  rootHash: auditVerification.rootHash,
                  reason: auditVerification.reason
                },
                attestationPublicMeta: res.attestationPublicMeta
                  ? {
                      keyId: res.attestationPublicMeta.keyId,
                      createdAt: res.attestationPublicMeta.createdAt,
                      fingerprintSha256: res.attestationPublicMeta.fingerprintSha256
                    }
                  : null,
                stats: res.stats || { totalBlocked: 0, sitesCleaned: 0 },
                redactionsApplied: [
                  'siemAuthHeader',
                  'siemEndpointPathAndQuery',
                  'fleetPolicyUrlPathAndQuery',
                  'auditTrail',
                  'dlpCustomPatterns',
                  'whitelistedDomains',
                  'blockedScriptDomains',
                  'blockedNavigationDomains',
                  'cspExemptDomains',
                  'customSelectors',
                  'pamPassphraseHash',
                  'pamPassphraseSalt',
                  'webAuthnCredential'
                ]
              }
            });
          } catch (err) {
            sendResponse({ error: err.message || 'Failed to build sanitized support bundle' });
          }
        }
      );
    });
    return true;
  }
});
