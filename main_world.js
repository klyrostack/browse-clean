/**
 * BrowseClean - Main World Security & DLP Shield
 * Executed at document_start in world: "MAIN" to bypass strict page CSP
 * without inline <script> injection.
 */
(function () {
  'use strict';

  if (window.__bc_main_world_active) return;
  window.__bc_main_world_active = true;

  const currentHostname = (window.location && window.location.hostname)
    ? window.location.hostname.toLowerCase()
    : '';

  const CONFERENCING_DOMAINS = [
    'meet.google.com',
    'zoom.us',
    'teams.microsoft.com',
    'webex.com',
    'discord.com',
    'slack.com',
    'chime.aws'
  ];

  let cachedWhitelist = false;
  try {
    cachedWhitelist = sessionStorage.getItem('__bc_whitelisted') === 'true';
  } catch (e) {}

  const state = {
    active: !cachedWhitelist,
    blockSessionSpies: true,
    antiTamperDlp: true,
    blockWebRtcLeak: true,
    uploadPasteDlp: true,
    linkSafetyShield: true,
    antiClickjacking: false,
    antiFingerprintShield: false,
    sensorLockdownShield: false,
    dlpEnforcementMode: 'block',
    dlpCustomPatterns: [],
    whitelistedDomains: []
  };

  function isHostWhitelisted() {
    if (!state.active) return true;
    if (!currentHostname || !Array.isArray(state.whitelistedDomains)) return false;
    return state.whitelistedDomains.some((d) => {
      if (typeof d !== 'string') return false;
      const clean = d.trim().toLowerCase();
      return clean && (currentHostname === clean || currentHostname.endsWith('.' + clean));
    });
  }

  function isConferencingHost() {
    return CONFERENCING_DOMAINS.some(
      (d) => currentHostname === d || currentHostname.endsWith('.' + d)
    );
  }

  // 1. Anti-Tamper Prototype Hardening
  function applyAntiTamper() {
    if (!state.active || !state.antiTamperDlp || window.__bc_tamper_shield_active) return;
    window.__bc_tamper_shield_active = true;

    try {
      Object.defineProperty(Object.prototype, '__bc_hardened', {
        value: true,
        writable: false,
        configurable: false
      });
    } catch (e) {}

    try {
      const origQS = Document.prototype.querySelector;
      const origQSA = Document.prototype.querySelectorAll;
      Object.defineProperty(Document.prototype, '__bc_orig_qs', {
        value: origQS,
        writable: false,
        configurable: false
      });
      Object.defineProperty(Document.prototype, '__bc_orig_qsa', {
        value: origQSA,
        writable: false,
        configurable: false
      });
    } catch (e) {}
  }

  // 2. Session Replay Spy Global Stubs
  function applySessionSpyStubs() {
    if (!state.active || !state.blockSessionSpies || window.__bc_spy_stubs_active) return;
    window.__bc_spy_stubs_active = true;

    const noop = () => {};
    const noopProxy = new Proxy(noop, {
      get: () => noopProxy,
      apply: () => undefined
    });
    const fallbackValues = {};
    const freezeGlobal = (name) => {
      try {
        if (Object.prototype.hasOwnProperty.call(window, name)) {
          fallbackValues[name] = window[name];
        }
        Object.defineProperty(window, name, {
          get: () => {
            if (state.active && state.blockSessionSpies && !isHostWhitelisted()) {
              return noopProxy;
            }
            return fallbackValues[name];
          },
          set: (val) => {
            if (!(state.active && state.blockSessionSpies && !isHostWhitelisted())) {
              fallbackValues[name] = val;
            }
          },
          configurable: true
        });
      } catch (e) {}
    };
    ['hj', '_hjSettings', 'FS', 'LogRocket', 'clarity', 'smartlook', '__insp', '_mfq', 'CE2'].forEach(freezeGlobal);
  }

  // 3. WebRTC & Private LAN IP Leak Virtualization
  const PRIVATE_IP_REGEX = /^(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|fe80:[0-9a-fA-F:]*|fc00:[0-9a-fA-F:]*|fd00:[0-9a-fA-F:]*|::1|::ffff:(?:10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.))/i;

  function isPrivateOrSuspicious(candidateStr) {
    if (!candidateStr || typeof candidateStr !== 'string') return false;
    if (PRIVATE_IP_REGEX.test(candidateStr)) return true;
    const parts = candidateStr.split(' ');
    for (let i = 0; i < parts.length; i++) {
      if (PRIVATE_IP_REGEX.test(parts[i])) return true;
    }
    return false;
  }

  function sanitizeSdp(sdp) {
    if (!sdp || typeof sdp !== 'string') return { sdp, modified: false };
    const lines = sdp.split(/\r\n|\n/);
    const sanitizedLines = [];
    let modified = false;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.startsWith('a=candidate:')) {
        if (isPrivateOrSuspicious(line)) {
          modified = true;
          continue;
        }
      } else if (line.startsWith('c=IN IP4 ')) {
        const ip = line.slice(9).trim();
        if (PRIVATE_IP_REGEX.test(ip)) {
          sanitizedLines.push('c=IN IP4 0.0.0.0');
          modified = true;
          continue;
        }
      }
      sanitizedLines.push(line);
    }

    return { sdp: sanitizedLines.join('\r\n'), modified };
  }

  function dispatchWebRtcIntervention(detail) {
    try {
      window.dispatchEvent(new CustomEvent('__bc_webrtc_intervention', { detail }));
    } catch (e) {}
  }

  function shouldEnforceWebRtc() {
    return state.active && state.blockWebRtcLeak && !isHostWhitelisted() && !isConferencingHost();
  }

  function installWebRtcShield() {
    if (window.__bc_webrtc_shield_active || isConferencingHost() || isHostWhitelisted()) return;
    const OrigPeerConnection = window.RTCPeerConnection || window.webkitRTCPeerConnection || window.mozRTCPeerConnection;
    if (!OrigPeerConnection) return;

    window.__bc_webrtc_shield_active = true;

    function ProxiedPeerConnection(configuration, constraints) {
      let safeConfig = configuration;
      if (shouldEnforceWebRtc() && safeConfig && Array.isArray(safeConfig.iceServers) && safeConfig.iceServers.length > 0) {
        safeConfig = Object.assign({}, configuration, { iceServers: [] });
        dispatchWebRtcIntervention('Suppressed untrusted STUN servers');
      }

      const pc = new OrigPeerConnection(safeConfig, constraints);

      const origCreateOffer = pc.createOffer;
      pc.createOffer = function () {
        return origCreateOffer.apply(this, arguments).then((desc) => {
          if (shouldEnforceWebRtc() && desc && desc.sdp) {
            const res = sanitizeSdp(desc.sdp);
            if (res.modified) {
              dispatchWebRtcIntervention('Scrubbed internal LAN IP candidates from WebRTC offer SDP');
              try {
                return new RTCSessionDescription({ type: desc.type, sdp: res.sdp });
              } catch (e) {
                desc.sdp = res.sdp;
              }
            }
          }
          return desc;
        });
      };

      const origCreateAnswer = pc.createAnswer;
      pc.createAnswer = function () {
        return origCreateAnswer.apply(this, arguments).then((desc) => {
          if (shouldEnforceWebRtc() && desc && desc.sdp) {
            const res = sanitizeSdp(desc.sdp);
            if (res.modified) {
              dispatchWebRtcIntervention('Scrubbed internal LAN IP candidates from WebRTC answer SDP');
              try {
                return new RTCSessionDescription({ type: desc.type, sdp: res.sdp });
              } catch (e) {
                desc.sdp = res.sdp;
              }
            }
          }
          return desc;
        });
      };

      const origSetLocalDescription = pc.setLocalDescription;
      pc.setLocalDescription = function (desc) {
        if (shouldEnforceWebRtc() && desc && desc.sdp) {
          const res = sanitizeSdp(desc.sdp);
          if (res.modified) {
            dispatchWebRtcIntervention('Sanitized internal LAN IP before setLocalDescription');
            try {
              arguments[0] = new RTCSessionDescription({ type: desc.type, sdp: res.sdp });
            } catch (e) {
              desc.sdp = res.sdp;
            }
          }
        }
        return origSetLocalDescription.apply(this, arguments);
      };

      const origSetRemoteDescription = pc.setRemoteDescription;
      pc.setRemoteDescription = function (desc) {
        if (shouldEnforceWebRtc() && desc && desc.sdp) {
          const res = sanitizeSdp(desc.sdp);
          if (res.modified) {
            dispatchWebRtcIntervention('Sanitized internal LAN IP before setRemoteDescription');
            try {
              arguments[0] = new RTCSessionDescription({ type: desc.type, sdp: res.sdp });
            } catch (e) {
              desc.sdp = res.sdp;
            }
          }
        }
        return origSetRemoteDescription.apply(this, arguments);
      };

      const origAddIceCandidate = pc.addIceCandidate;
      pc.addIceCandidate = function (candidate, successCallback) {
        if (shouldEnforceWebRtc() && candidate) {
          const candStr = typeof candidate === 'string' ? candidate : (candidate.candidate || '');
          if (isPrivateOrSuspicious(candStr)) {
            dispatchWebRtcIntervention('Dropped private LAN candidate in addIceCandidate');
            if (typeof successCallback === 'function') successCallback();
            return Promise.resolve();
          }
        }
        return origAddIceCandidate.apply(this, arguments);
      };

      function virtualizeSdpGetter(target, prop) {
        const origDescriptor = Object.getOwnPropertyDescriptor(OrigPeerConnection.prototype, prop);
        if (origDescriptor && origDescriptor.get) {
          Object.defineProperty(target, prop, {
            get: function () {
              const desc = origDescriptor.get.call(this);
              if (shouldEnforceWebRtc() && desc && desc.sdp) {
                const res = sanitizeSdp(desc.sdp);
                if (res.modified) {
                  try {
                    return new RTCSessionDescription({ type: desc.type, sdp: res.sdp });
                  } catch (e) {
                    desc.sdp = res.sdp;
                  }
                }
              }
              return desc;
            },
            configurable: true,
            enumerable: true
          });
        }
      }

      [
        'localDescription', 'currentLocalDescription', 'pendingLocalDescription',
        'remoteDescription', 'currentRemoteDescription', 'pendingRemoteDescription'
      ].forEach((p) => virtualizeSdpGetter(pc, p));

      let userCandidateHandler = null;
      Object.defineProperty(pc, 'onicecandidate', {
        get: () => userCandidateHandler,
        set: (fn) => {
          if (typeof fn !== 'function') {
            userCandidateHandler = null;
            return;
          }
          userCandidateHandler = function (event) {
            if (shouldEnforceWebRtc() && event && event.candidate && event.candidate.candidate) {
              if (isPrivateOrSuspicious(event.candidate.candidate)) {
                dispatchWebRtcIntervention('Neutralized private LAN ICE candidate: ' + event.candidate.candidate.slice(0, 35));
                return fn.call(this, new RTCPeerConnectionIceEvent('icecandidate', { candidate: null }));
              }
            }
            return fn.apply(this, arguments);
          };
        },
        configurable: true,
        enumerable: true
      });

      const origAddEventListener = pc.addEventListener;
      pc.addEventListener = function (type, listener, options) {
        if (type === 'icecandidate' && typeof listener === 'function') {
          const wrappedListener = function (event) {
            if (shouldEnforceWebRtc() && event && event.candidate && event.candidate.candidate) {
              if (isPrivateOrSuspicious(event.candidate.candidate)) {
                dispatchWebRtcIntervention('Neutralized private LAN ICE candidate in event listener');
                return;
              }
            }
            return listener.apply(this, arguments);
          };
          return origAddEventListener.call(this, type, wrappedListener, options);
        }
        return origAddEventListener.apply(this, arguments);
      };

      const origGetStats = pc.getStats;
      pc.getStats = function () {
        return origGetStats.apply(this, arguments).then((statsReport) => {
          try {
            if (shouldEnforceWebRtc() && statsReport && typeof statsReport.forEach === 'function') {
              const sanitized = new Map();
              statsReport.forEach((report, id) => {
                if (report && (report.type === 'local-candidate' || report.type === 'remote-candidate' || report.type === 'candidate-pair')) {
                  const cloned = Object.assign({}, report);
                  if (cloned.ip && PRIVATE_IP_REGEX.test(cloned.ip)) {
                    cloned.ip = '0.0.0.0';
                    dispatchWebRtcIntervention('Scrubbed internal LAN IP from getStats report');
                  }
                  if (cloned.address && PRIVATE_IP_REGEX.test(cloned.address)) {
                    cloned.address = '0.0.0.0';
                    dispatchWebRtcIntervention('Scrubbed internal LAN address from getStats report');
                  }
                  sanitized.set(id, cloned);
                } else {
                  sanitized.set(id, report);
                }
              });
              return sanitized;
            }
          } catch (e) {}
          return statsReport;
        });
      };

      return pc;
    }

    ProxiedPeerConnection.prototype = OrigPeerConnection.prototype;
    if (OrigPeerConnection.generateCertificate) {
      ProxiedPeerConnection.generateCertificate = OrigPeerConnection.generateCertificate.bind(OrigPeerConnection);
    }

    try {
      window.RTCPeerConnection = ProxiedPeerConnection;
      if (window.webkitRTCPeerConnection) window.webkitRTCPeerConnection = ProxiedPeerConnection;
      if (window.mozRTCPeerConnection) window.mozRTCPeerConnection = ProxiedPeerConnection;
    } catch (e) {}

    try {
      const OrigIceCandidate = window.RTCIceCandidate;
      if (OrigIceCandidate) {
        function ProxiedIceCandidate(initDict) {
          if (shouldEnforceWebRtc() && initDict && initDict.candidate && isPrivateOrSuspicious(initDict.candidate)) {
            dispatchWebRtcIntervention('Sanitized candidate in RTCIceCandidate constructor');
            initDict = Object.assign({}, initDict, { candidate: '' });
          }
          return new OrigIceCandidate(initDict);
        }
        ProxiedIceCandidate.prototype = OrigIceCandidate.prototype;
        window.RTCIceCandidate = ProxiedIceCandidate;
      }
    } catch (e) {}

    try {
      const origIframeContentWindow = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow');
      if (origIframeContentWindow && origIframeContentWindow.get) {
        Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', {
          get: function () {
            const win = origIframeContentWindow.get.call(this);
            if (win && !win.__bc_webrtc_shield_active && shouldEnforceWebRtc()) {
              try {
                win.RTCPeerConnection = ProxiedPeerConnection;
                if (win.webkitRTCPeerConnection) win.webkitRTCPeerConnection = ProxiedPeerConnection;
                if (win.mozRTCPeerConnection) win.mozRTCPeerConnection = ProxiedPeerConnection;
                win.__bc_webrtc_shield_active = true;
              } catch (e) {}
            }
            return win;
          },
          configurable: true,
          enumerable: true
        });
      }
    } catch (e) {}
  }

  // 4. Outbound Network Exfiltration DLP (fetch, XHR, sendBeacon)
  const BUILTIN_DLP_DETECTORS = [
    { label: 'AWS Access Key', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
    { label: 'GitHub Token', regex: /\bgh[pousr]_[A-Za-z0-9_]{36,}\b/ },
    { label: 'AI / API Secret Key', regex: /\bsk-(?:proj-|ant-)?[a-zA-Z0-9_-]{20,}\b/ },
    { label: 'Google API Key', regex: /\bAIza[0-9A-Za-z\-_]{35}\b/ },
    { label: 'Slack Token', regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/ },
    { label: 'Stripe Live Key', regex: /\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b/ },
    { label: 'PEM Private Key', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/ },
    { label: 'Bearer Token', regex: /\bBearer\s+[a-zA-Z0-9_\-\.]{40,}\b/ },
    { label: 'JWT Token', regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
    { label: 'Database Credentials URI', regex: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s]+:[^@\s]+@[^\s]+/i },
    { label: 'US SSN (PII)', regex: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/ }
  ];
  const CARD_CANDIDATE_REGEX = /\b(?:\d[ -]*?){13,19}\b/g;
  const HIGH_RISK_FILENAME_REGEX = /(?:^|\/)(?:\.env(?:\..+)?|id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?|credentials\.json|service-account[^/]*\.json|.*secrets.*\.(?:json|ya?ml|env|txt)|[^/]+\.(?:pem|key|p12|pfx|kdbx)|\.npmrc|\.pypirc|\.netrc)$/i;

  let cachedCustomPatternSig = '';
  let cachedCustomRegexes = [];

  function isLuhnValid(digits) {
    if (digits.length < 13 || digits.length > 19) return false;
    let sum = 0;
    let alternate = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let n = parseInt(digits[i], 10);
      if (Number.isNaN(n)) return false;
      if (alternate) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
      alternate = !alternate;
    }
    return sum % 10 === 0;
  }

  function getCompiledCustomRegexes() {
    const rawList = Array.isArray(state.dlpCustomPatterns) ? state.dlpCustomPatterns : [];
    const sig = JSON.stringify(rawList);
    if (sig === cachedCustomPatternSig) return cachedCustomRegexes;
    cachedCustomPatternSig = sig;
    cachedCustomRegexes = [];

    rawList.forEach((raw, idx) => {
      if (typeof raw !== 'string') return;
      const trimmed = raw.trim();
      if (!trimmed || trimmed.length > 512) return;
      try {
        let pattern = trimmed;
        let flags = 'i';
        const slashMatch = trimmed.match(/^\/(.+)\/([a-z]*)$/i);
        if (slashMatch) {
          pattern = slashMatch[1];
          flags = slashMatch[2].replace(/[gy]/g, '') || '';
        }
        cachedCustomRegexes.push({
          label: `Custom Policy Regex #${idx + 1}`,
          regex: new RegExp(pattern, flags)
        });
      } catch (e) {}
    });
    return cachedCustomRegexes;
  }

  function scanTextForSecrets(text) {
    if (typeof text !== 'string' || !text) return null;
    const sample = text.length > 524288 ? text.slice(0, 524288) : text;

    for (const detector of BUILTIN_DLP_DETECTORS) {
      if (detector.regex.test(sample)) return detector.label;
    }

    CARD_CANDIDATE_REGEX.lastIndex = 0;
    let match;
    while ((match = CARD_CANDIDATE_REGEX.exec(sample)) !== null) {
      const digits = match[0].replace(/\D/g, '');
      if (isLuhnValid(digits)) return 'Payment Card (PCI)';
    }

    for (const custom of getCompiledCustomRegexes()) {
      if (custom.regex.test(sample)) return custom.label;
    }
    return null;
  }

  function inspectBodySync(body) {
    if (!body) return null;
    if (typeof body === 'string') return scanTextForSecrets(body);
    if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) {
      return scanTextForSecrets(body.toString());
    }
    if (typeof FormData !== 'undefined' && body instanceof FormData) {
      for (const pair of body.entries()) {
        const val = pair[1];
        if (typeof val === 'string') {
          const hit = scanTextForSecrets(val);
          if (hit) return hit;
        } else if (val && typeof val.name === 'string' && HIGH_RISK_FILENAME_REGEX.test(val.name)) {
          return `High-Risk Credential File (${val.name})`;
        }
      }
    }
    const tagStr = Object.prototype.toString.call(body);
    if (typeof TextDecoder === 'function' && (tagStr === '[object ArrayBuffer]' || (typeof ArrayBuffer !== 'undefined' && ArrayBuffer.isView(body)))) {
      try {
        const view = tagStr === '[object ArrayBuffer]'
          ? new Uint8Array(body, 0, Math.min(body.byteLength, 524288))
          : new Uint8Array(body.buffer, body.byteOffset, Math.min(body.byteLength, 524288));
        return scanTextForSecrets(new TextDecoder('utf-8', { fatal: false }).decode(view));
      } catch (e) {}
    }
    if (typeof Blob !== 'undefined' && body instanceof Blob && typeof body.name === 'string' && HIGH_RISK_FILENAME_REGEX.test(body.name)) {
      return `High-Risk Credential File (${body.name})`;
    }
    return null;
  }

  async function inspectAsyncFetchPayload(input, init) {
    if (init && init.body !== undefined && init.body !== null) {
      if (typeof Blob !== 'undefined' && init.body instanceof Blob && init.body.size <= 5 * 1024 * 1024 && typeof init.body.slice === 'function') {
        const chunkText = await init.body.slice(0, 524288).text();
        return scanTextForSecrets(chunkText);
      }
      return null;
    }
    if (typeof Request !== 'undefined' && input instanceof Request && (!init || init.body === undefined)) {
      try {
        const cloned = input.clone();
        const bodyText = await cloned.text();
        return scanTextForSecrets(bodyText);
      } catch (e) {
        return null;
      }
    }
    return null;
  }

  function isCrossOriginOrRemoteTarget(targetUrl) {
    try {
      const resolved = new URL(targetUrl, window.location.href);
      return resolved.protocol === 'http:' || resolved.protocol === 'https:';
    } catch (e) {
      return true;
    }
  }

  function notifyDlpExfiltration(vector, matchLabel, targetUrl) {
    const blocked = state.dlpEnforcementMode !== 'audit';
    let destHost = currentHostname;
    try {
      destHost = new URL(targetUrl, window.location.href).hostname || currentHostname;
    } catch (e) {}
    try {
      window.dispatchEvent(new CustomEvent('__bc_dlp_intervention', {
        detail: JSON.stringify({
          vector,
          matchLabel,
          blocked,
          extraInfo: destHost
        })
      }));
    } catch (e) {}
    return blocked;
  }

  function installNetworkExfiltrationGuard() {
    if (window.__bc_net_dlp_active) return;
    window.__bc_net_dlp_active = true;

    if (typeof window.fetch === 'function') {
      const origFetch = window.fetch;
      window.fetch = function (input, init) {
        const callArgs = arguments;
        if (state.active && state.uploadPasteDlp && !isHostWhitelisted()) {
          const urlStr = typeof input === 'string' ? input : (input && input.url ? input.url : '');
          const body = (init && init.body !== undefined) ? init.body : null;
          if (isCrossOriginOrRemoteTarget(urlStr)) {
            if (body) {
              const matchLabel = inspectBodySync(body);
              if (matchLabel && notifyDlpExfiltration('network_fetch', matchLabel, urlStr)) {
                return Promise.reject(new TypeError(`BrowseClean DLP blocked outbound fetch containing ${matchLabel}`));
              }
            }
            const needsAsyncInspect =
              (typeof Blob !== 'undefined' && body instanceof Blob) ||
              (typeof Request !== 'undefined' && input instanceof Request && (!init || init.body === undefined) && input.body !== null);
            if (needsAsyncInspect) {
              return inspectAsyncFetchPayload(input, init).then((asyncMatch) => {
                if (asyncMatch && notifyDlpExfiltration('network_fetch', asyncMatch, urlStr)) {
                  throw new TypeError(`BrowseClean DLP blocked outbound fetch containing ${asyncMatch}`);
                }
                return origFetch.apply(window, callArgs);
              });
            }
          }
        }
        return origFetch.apply(this, arguments);
      };
    }

    if (typeof XMLHttpRequest !== 'undefined' && XMLHttpRequest.prototype) {
      const origOpen = XMLHttpRequest.prototype.open;
      const origSend = XMLHttpRequest.prototype.send;

      XMLHttpRequest.prototype.open = function (method, url) {
        this.__bc_url = typeof url === 'string' ? url : String(url || '');
        return origOpen.apply(this, arguments);
      };

      XMLHttpRequest.prototype.send = function (body) {
        if (state.active && state.uploadPasteDlp && !isHostWhitelisted() && body) {
          const urlStr = this.__bc_url || '';
          if (isCrossOriginOrRemoteTarget(urlStr)) {
            const matchLabel = inspectBodySync(body);
            if (matchLabel && notifyDlpExfiltration('network_xhr', matchLabel, urlStr)) {
              throw new Error(`BrowseClean DLP blocked outbound XHR containing ${matchLabel}`);
            }
          }
        }
        return origSend.apply(this, arguments);
      };
    }

    if (navigator && typeof navigator.sendBeacon === 'function') {
      const origBeacon = navigator.sendBeacon.bind(navigator);
      navigator.sendBeacon = function (url, data) {
        if (state.active && state.uploadPasteDlp && !isHostWhitelisted() && data) {
          const matchLabel = inspectBodySync(data);
          if (matchLabel && notifyDlpExfiltration('network_beacon', matchLabel, url)) {
            return false;
          }
        }
        return origBeacon(url, data);
      };
    }
  }

  function isDangerousPopupUri(rawUrl) {
    if (!rawUrl || typeof rawUrl !== 'string') return false;
    const normalized = rawUrl.replace(/[\u0000-\u001F\u007F\s]+/g, '').toLowerCase();
    return /^(?:data:(?:text\/html|image\/svg\+xml|application\/xhtml\+xml)|vbscript:)/.test(normalized);
  }

  function installLinkTargetGuard() {
    if (window.__bc_link_guard_active || typeof window.open !== 'function') return;
    window.__bc_link_guard_active = true;

    const origOpen = window.open;
    window.open = function (url, target, windowFeatures) {
      if (state.active && state.linkSafetyShield && !isHostWhitelisted()) {
        const urlStr = url === undefined || url === null ? '' : String(url);
        if (isDangerousPopupUri(urlStr)) {
          try {
            window.dispatchEvent(new CustomEvent('__bc_link_shield_event', {
              detail: JSON.stringify({
                action: 'window_open_dangerous_uri',
                details: `Blocked dangerous window.open URI scheme on ${currentHostname || 'page'}`
              })
            }));
          } catch (e) {}
          return null;
        }

        let isCrossOrigin = false;
        if (urlStr) {
          try {
            const parsed = new URL(urlStr, (window.location && window.location.href) || 'https://localhost/');
            if ((parsed.protocol === 'http:' || parsed.protocol === 'https:') && parsed.hostname.toLowerCase() !== currentHostname) {
              isCrossOrigin = true;
            }
          } catch (e) {}
        }

        if (isCrossOrigin) {
          const tokens = String(windowFeatures || '')
            .split(',')
            .map((t) => t.trim())
            .filter(Boolean);
          const lowerSet = new Set(tokens.map((t) => t.toLowerCase()));
          if (!lowerSet.has('noopener')) tokens.push('noopener');
          if (!lowerSet.has('noreferrer')) tokens.push('noreferrer');
          return origOpen.call(this, url, target, tokens.join(','));
        }
      }
      return origOpen.apply(this, arguments);
    };
  }

  function shouldEnforceFingerprint() {
    return state.active && state.antiFingerprintShield && !isHostWhitelisted();
  }

  function computeHostSeed(host) {
    let h = 2166136261;
    const str = String(host || 'default');
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return ((h >>> 0) % 15) + 1;
  }

  const reportedFingerprintSurfaces = new Set();
  function dispatchFingerprintEvent(surface, action, details) {
    if (reportedFingerprintSurfaces.has(surface)) return;
    reportedFingerprintSurfaces.add(surface);
    try {
      window.dispatchEvent(new CustomEvent('__bc_fingerprint_event', {
        detail: JSON.stringify({ surface, action, details })
      }));
    } catch (e) {}
  }

  function installAntiFingerprintShield() {
    if (window.__bc_fingerprint_shield_active || !shouldEnforceFingerprint()) return;
    window.__bc_fingerprint_shield_active = true;

    const hostSeed = computeHostSeed(currentHostname);

    // 1. Hardware concurrency & deviceMemory normalization
    try {
      const navProto = (typeof Navigator !== 'undefined' && Navigator.prototype) ? Navigator.prototype : null;
      const targetObj = (navProto && Object.getOwnPropertyDescriptor(navProto, 'hardwareConcurrency'))
        ? navProto
        : (typeof navigator !== 'undefined' ? navigator : null);

      if (targetObj) {
        const hcDesc = Object.getOwnPropertyDescriptor(targetObj, 'hardwareConcurrency');
        if (!hcDesc || hcDesc.configurable) {
          const origHcGet = hcDesc && hcDesc.get;
          const rawHcVal = hcDesc && 'value' in hcDesc ? hcDesc.value : undefined;
          Object.defineProperty(targetObj, 'hardwareConcurrency', {
            configurable: true,
            enumerable: true,
            get: function () {
              const realVal = origHcGet ? origHcGet.call(this) : (rawHcVal !== undefined ? rawHcVal : 4);
              if (shouldEnforceFingerprint() && typeof realVal === 'number') {
                dispatchFingerprintEvent('navigator', 'navigator_entropy_clamped', `Normalized navigator hardware entropy on ${currentHostname || 'page'}`);
                return Math.min(realVal, 4);
              }
              return realVal;
            }
          });
        }

        const dmDesc = Object.getOwnPropertyDescriptor(targetObj, 'deviceMemory');
        if (dmDesc && dmDesc.configurable) {
          const origDmGet = dmDesc.get;
          const rawDmVal = 'value' in dmDesc ? dmDesc.value : undefined;
          Object.defineProperty(targetObj, 'deviceMemory', {
            configurable: true,
            enumerable: true,
            get: function () {
              const realVal = origDmGet ? origDmGet.call(this) : rawDmVal;
              if (shouldEnforceFingerprint() && typeof realVal === 'number') {
                dispatchFingerprintEvent('navigator', 'navigator_entropy_clamped', `Normalized navigator hardware entropy on ${currentHostname || 'page'}`);
                return Math.min(realVal, 4);
              }
              return realVal;
            }
          });
        }
      }
    } catch (e) {}

    // 2. WebGL Vendor & Renderer masking
    const wrapWebGlProto = (ctor) => {
      try {
        if (!ctor || !ctor.prototype || typeof ctor.prototype.getParameter !== 'function') return;
        const origGetParam = ctor.prototype.getParameter;
        ctor.prototype.getParameter = function (param) {
          if (shouldEnforceFingerprint()) {
            if (param === 0x9245) {
              dispatchFingerprintEvent('webgl', 'webgl_metadata_masked', `Masked WebGL vendor/renderer fingerprint on ${currentHostname || 'page'}`);
              return 'Google Inc.';
            }
            if (param === 0x9246) {
              dispatchFingerprintEvent('webgl', 'webgl_metadata_masked', `Masked WebGL vendor/renderer fingerprint on ${currentHostname || 'page'}`);
              return 'ANGLE (Generic Enterprise GPU)';
            }
          }
          return origGetParam.apply(this, arguments);
        };
      } catch (e) {}
    };
    if (typeof WebGLRenderingContext !== 'undefined') wrapWebGlProto(WebGLRenderingContext);
    if (typeof WebGL2RenderingContext !== 'undefined') wrapWebGlProto(WebGL2RenderingContext);

    // 3. Canvas 2D readback & toDataURL deterministic perturbation
    try {
      if (typeof CanvasRenderingContext2D !== 'undefined' && CanvasRenderingContext2D.prototype && typeof CanvasRenderingContext2D.prototype.getImageData === 'function') {
        const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
        CanvasRenderingContext2D.prototype.getImageData = function () {
          const img = origGetImageData.apply(this, arguments);
          if (shouldEnforceFingerprint() && img && img.data && img.data.length >= 4) {
            img.data[0] = img.data[0] ^ ((hostSeed & 1) || 1);
            dispatchFingerprintEvent('canvas', 'canvas_readback_hardened', `Perturbed Canvas 2D readback entropy on ${currentHostname || 'page'}`);
          }
          return img;
        };
      }

      if (typeof HTMLCanvasElement !== 'undefined' && HTMLCanvasElement.prototype && typeof HTMLCanvasElement.prototype.toDataURL === 'function') {
        const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
        HTMLCanvasElement.prototype.toDataURL = function () {
          if (shouldEnforceFingerprint() && this.width > 0 && this.height > 0 && this.width <= 4096 && this.height <= 4096) {
            try {
              const clone = document.createElement('canvas');
              clone.width = this.width;
              clone.height = this.height;
              const cloneCtx = clone.getContext && clone.getContext('2d');
              if (cloneCtx && typeof cloneCtx.drawImage === 'function') {
                cloneCtx.drawImage(this, 0, 0);
                const px = cloneCtx.getImageData(0, 0, 1, 1);
                if (px && px.data && px.data.length >= 4) {
                  px.data[0] = px.data[0] ^ ((hostSeed & 3) || 1);
                  cloneCtx.putImageData(px, 0, 0);
                }
                dispatchFingerprintEvent('canvas', 'canvas_readback_hardened', `Perturbed Canvas toDataURL hash on ${currentHostname || 'page'}`);
                return origToDataURL.apply(clone, arguments);
              }
            } catch (err) {}
          }
          return origToDataURL.apply(this, arguments);
        };
      }
    } catch (e) {}
  }

  function shouldEnforceSensorLockdown() {
    return state.active && state.sensorLockdownShield && !isHostWhitelisted();
  }

  function makeSensorDeniedError(message) {
    if (typeof DOMException === 'function') {
      return new DOMException(message, 'NotAllowedError');
    }
    const err = new Error(message);
    err.name = 'NotAllowedError';
    return err;
  }

  function dispatchSensorEvent(action, details) {
    try {
      window.dispatchEvent(new CustomEvent('__bc_sensor_shield_event', {
        detail: JSON.stringify({ action, details })
      }));
    } catch (e) {}
  }

  function installSensorLockdownShield() {
    if (window.__bc_sensor_lockdown_active || !shouldEnforceSensorLockdown()) return;
    window.__bc_sensor_lockdown_active = true;

    const nav = typeof navigator !== 'undefined' ? navigator : null;
    if (!nav) return;

    // 1. Geolocation API guard
    try {
      if (nav.geolocation) {
        const geo = nav.geolocation;
        if (typeof geo.getCurrentPosition === 'function') {
          const origGetPos = geo.getCurrentPosition.bind(geo);
          geo.getCurrentPosition = function (_success, errorCb) {
            if (shouldEnforceSensorLockdown()) {
              dispatchSensorEvent('geolocation_blocked', `Blocked Geolocation API probe on ${currentHostname || 'page'}`);
              if (typeof errorCb === 'function') {
                errorCb({ code: 1, message: 'BrowseClean Sensor Lockdown blocked Geolocation access' });
              }
              return;
            }
            return origGetPos.apply(this, arguments);
          };
        }
        if (typeof geo.watchPosition === 'function') {
          const origWatchPos = geo.watchPosition.bind(geo);
          geo.watchPosition = function (_success, errorCb) {
            if (shouldEnforceSensorLockdown()) {
              dispatchSensorEvent('geolocation_blocked', `Blocked Geolocation watchPosition probe on ${currentHostname || 'page'}`);
              if (typeof errorCb === 'function') {
                errorCb({ code: 1, message: 'BrowseClean Sensor Lockdown blocked Geolocation tracking' });
              }
              return 0;
            }
            return origWatchPos.apply(this, arguments);
          };
        }
      }
    } catch (e) {}

    // 2. Camera, Microphone & Display-Capture guard (exempts approved conferencing suites)
    try {
      if (nav.mediaDevices) {
        const md = nav.mediaDevices;
        if (typeof md.getUserMedia === 'function') {
          const origGetUserMedia = md.getUserMedia.bind(md);
          md.getUserMedia = function () {
            if (shouldEnforceSensorLockdown() && !isConferencingHost()) {
              dispatchSensorEvent('media_capture_blocked', `Blocked camera/microphone capture request on ${currentHostname || 'page'}`);
              return Promise.reject(makeSensorDeniedError('BrowseClean Sensor Lockdown blocked Camera/Microphone access'));
            }
            return origGetUserMedia.apply(this, arguments);
          };
        }
        if (typeof md.getDisplayMedia === 'function') {
          const origGetDisplayMedia = md.getDisplayMedia.bind(md);
          md.getDisplayMedia = function () {
            if (shouldEnforceSensorLockdown() && !isConferencingHost()) {
              dispatchSensorEvent('display_capture_blocked', `Blocked screen-capture request on ${currentHostname || 'page'}`);
              return Promise.reject(makeSensorDeniedError('BrowseClean Sensor Lockdown blocked Screen Capture access'));
            }
            return origGetDisplayMedia.apply(this, arguments);
          };
        }
      }
    } catch (e) {}

    // 3. Hardware Peripheral Pickers (WebUSB, WebBluetooth, WebSerial, WebHID)
    const peripheralGuards = [
      { key: 'usb', method: 'requestDevice', action: 'webusb_blocked', label: 'WebUSB device enumeration' },
      { key: 'bluetooth', method: 'requestDevice', action: 'webbluetooth_blocked', label: 'WebBluetooth device pairing' },
      { key: 'serial', method: 'requestPort', action: 'webserial_blocked', label: 'WebSerial hardware port' },
      { key: 'hid', method: 'requestDevice', action: 'webhid_blocked', label: 'WebHID input device access' }
    ];
    peripheralGuards.forEach(({ key, method, action, label }) => {
      try {
        const apiObj = nav[key];
        if (apiObj && typeof apiObj[method] === 'function') {
          const origFn = apiObj[method].bind(apiObj);
          apiObj[method] = function () {
            if (shouldEnforceSensorLockdown()) {
              dispatchSensorEvent(action, `Blocked ${label} on ${currentHostname || 'page'}`);
              return Promise.reject(makeSensorDeniedError(`BrowseClean Sensor Lockdown blocked ${label}`));
            }
            return origFn.apply(this, arguments);
          };
        }
      } catch (e) {}
    });
  }

  // Receive configuration updates from isolated-world engine.js
  window.addEventListener('__bc_config_sync', (e) => {
    try {
      const parsed = typeof e.detail === 'string' ? JSON.parse(e.detail) : e.detail;
      if (!parsed || typeof parsed !== 'object') return;
      Object.assign(state, parsed);
      const listedWhitelist = Array.isArray(state.whitelistedDomains) && state.whitelistedDomains.some((d) => {
        if (typeof d !== 'string') return false;
        const clean = d.trim().toLowerCase();
        return clean && (currentHostname === clean || currentHostname.endsWith('.' + clean));
      });
      state.active = parsed.active !== undefined ? !!parsed.active && !listedWhitelist : !listedWhitelist;
      try {
        if (!state.active) {
          sessionStorage.setItem('__bc_whitelisted', 'true');
        } else {
          sessionStorage.removeItem('__bc_whitelisted');
        }
      } catch (err) {}
      if (state.active && !isHostWhitelisted()) {
        applyAntiTamper();
        applySessionSpyStubs();
        installWebRtcShield();
        installNetworkExfiltrationGuard();
        installLinkTargetGuard();
        installAntiFingerprintShield();
        installSensorLockdownShield();
      }
    } catch (err) {}
  });

  if (state.active) {
    applyAntiTamper();
    applySessionSpyStubs();
    installWebRtcShield();
    installNetworkExfiltrationGuard();
    installLinkTargetGuard();
    installAntiFingerprintShield();
    installSensorLockdownShield();
  }
})();
