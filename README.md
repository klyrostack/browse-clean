# BrowseClean

A lightweight, zero-telemetry Chrome extension (Manifest V3) that blocks cookie banners, newsletter popups, live chat widgets, and restores scroll-locks automatically.

Built with vanilla JavaScript and declarative CSS. No external dependencies, no background polling servers, and zero data collection.

---

## How It Works

BrowseClean uses a two-phase approach to handle page clutter without layout shifts:

1. **Pre-Paint CSS (`cleaner.css`)**: Injected at `document_start` across all frames. Known CMP frameworks (Sourcepoint, OneTrust, Cookiebot, Didomi) and chat widgets are hidden before the browser paints the first frame, preventing visible flash of unstyled content (FOUC).
2. **DOM Engine (`engine.js`)**: A `MutationObserver` runs on `document.documentElement` to catch dynamically injected dialogs. It dispatches synthetic pointer and click events to decline buttons (`"No, thank you"`, `"Reject all"`, `"Necessary only"`) and strips modal lock classes from `<html>` and `<body>` to keep scrolling functional.

---

## Supported Targets

* **Cookie Consent Walls (CMPs)**: Sourcepoint, OneTrust, Cookiebot, Didomi, Usercentrics, Quantcast Choice, Google Funding Choices, TrustArc, Axeptio, CookieYes, Klaro.
* **Lead-Gen & Newsletter Modals**: Klaviyo, Privy, OptinMonster, Sumo, Sleeknote, Reddit desktop app upsells.
* **Customer Chat SDKs**: Intercom, Drift, Zendesk / Zopim, Crisp, Tawk.to, HubSpot, Freshchat, Zoho SalesIQ.
* **Soft-Paywall Unblurrer**: Removes artificial CSS `filter: blur()`, height constraints, and gradient fade-out overlays on articles.
* **Anti-Adblock Wall Bypasser**: Neutralizes Admiral, BlockAdBlock, and aggressive "disable your ad blocker" detection overlays.
* **Forced Login Wall Destroyer**: Bypasses full-screen registration gates, unmasks hidden answers/reviews, and restores scrolling on Quora, Glassdoor, Pinterest, Reddit, Scribd, and SlideShare.
* **Universal Selection & Right-Click Unlocker**: Bypasses contextmenu blocking, re-enables text selection, and prevents clipboard tracking hijacking.
* **URL Tracker Cleaner**: Strips `utm_*`, `fbclid`, `gclid`, `si`, and other tracking parameters automatically when copying links.
* **Viewport Reclaim Engine**: Compresses oversized sticky navigation bars and un-sticks floating announcement ribbons and bottom promotional docks on scroll.
* **Session Replay & DOM Spy Neutralizer (DLP)**: Stubs and neutralizes Hotjar, FullStory, LogRocket, Clarity, and keystroke surveillance recorders to stop unauthorized corporate data harvesting.
* **Anti-Tamper & Form DLP Shield**: Shields sensitive credential and payment input fields from unauthorized script harvesting, and isolates DOM prototypes against malicious poisoning.
* **WebRTC Private LAN IP Leak Shield (Zero-Trust Network Defense)**: Dual-layer zero-trust architecture combining Chromium socket-level policy (`default_public_interface_only`) with in-page SDP and RTCPeerConnection virtualization to completely block internal LAN IP leaks (RFC 1918, RFC 3927, RFC 4193), carrier-grade NAT discovery, and VPN bypass deanonymization.
* **Homoglyph & Punycode Phishing Detector**: Detects deceptive IDN Punycode domains, mixed-script homoglyphs, and lookalike brand impersonation, rendering an active security warning barrier.
* **Bidirectional Clipboard DLP & Watermark Sanitizer**: Scrubs invisible zero-width tracking watermarks from copied text and shields high-risk API keys from clipboard siphoning.
* **Shadow-AI & Sensitive Data Exfiltration Guard (Upload/Paste DLP)**: Inspects pastes, form submissions, `<input type="file">` uploads, and drag-and-drop payloads on non-whitelisted domains for API keys, PEM private keys, PII (SSNs, Luhn-validated cards), and admin-defined regex patterns, enforcing `block` or `audit` policies and emitting `formDlp` SIEM alerts.
* **Cryptographic Audit Logging (Native Web Crypto API)**: Maintains an on-device, sequential SHA-256 hash-chained ledger powered by `crypto.subtle.digest('SHA-256')`. Each intervention block binds to the preceding block's hash, enabling client-side mathematical verification of zero tampering or record deletion, exportable as signed JSON and CSV compliance packages.
* **Pre-Paint Execution & Performance Architecture (Zero-FOUC)**: Declarative CSS injection at document_start paired with CSS layout containment (contain: strict, content-visibility: hidden) and synchronous microtask bootstrapping to eliminate Flash of Unstyled Content (FOUC), layout thrashing, and Cumulative Layout Shift (CLS = 0.00).
* **Declarative Supply-Chain Defense & Dynamic CSP (declarativeNetRequest)**: C++ socket-level wire blocking of third-party session harvesters (Hotjar, FullStory, LogRocket, Clarity) and cryptominers before network packets reach the renderer, combined with dynamic CSP response header injection (`object-src 'none'`, `base-uri 'self'`) to neutralize supply-chain script injections.
* **Element Zapper (Alt+Z)**: Interactive click-to-kill tool that permanently removes any element on a website and remembers it.
* **Scroll Traps**: Clears inline `overflow: hidden`, `position: fixed`, and modal lock classes (`sp-message-open`, `modal-open`, `overflow-hidden`).
* **Autoplay Media**: Pauses unprompted background video playback.

---

## Permissions Audit

BrowseClean requests the minimum permissions required to function locally:

| Permission | Purpose |
|---|---|
| `storage` | Stores user toggle preferences and domain whitelist locally on your machine via `chrome.storage.local`. |
| `activeTab` | Allows the popup to query the active tab's domain and clean state. |
| `tabs` | Updates the blocked element counter badge on the extension toolbar icon. |
| `privacy` | Enforces `chrome.privacy.network.webRTCIPHandlingPolicy` (`default_public_interface_only`) to block internal LAN IP leakage at the browser socket level. |
| `declarativeNetRequest` | Enforces dynamic socket-level network blocking of third-party session scrapers, cryptojackers, and exfiltrators before network packets reach the renderer, and modifies HTTP response headers for dynamic CSP injection. |
| `alarms` | Schedules periodic Manifest V3 background heartbeats (`chrome.alarms`) for endpoint posture reporting and automated policy drift verification. |

Host permissions (`http://*/*`, `https://*/*`) permit declarative header modification (CSP hardening, cross-site header stripping) and dynamic rule evaluation across web traffic.

By default, the extension makes **zero** outbound network requests (`fetch`, `XMLHttpRequest`, `WebSocket`, or analytics beacons). Outbound HTTPS requests occur **only** when explicitly enabled by the user or IT administrator for optional SIEM log forwarding (`siemForwarding`), Posture Heartbeat streaming (`streamPostureToSiem`), or Signed Fleet Policy Sync (`fleetPolicySync`) to their configured collector/controller endpoint.

---

## Installation

### Load Unpacked (Development / Manual)

1. Clone or download this repository:
   ```bash
   git clone https://github.com/klyrostack/browse-clean.git
   ```
2. Open Chrome and navigate to `chrome://extensions/`.
3. Enable **Developer mode** using the toggle in the top-right corner.
4. Click **Load unpacked** in the top-left corner.
5. Select the `browse-clean` directory.

### Build Zip for Chrome Web Store

To generate a clean `.zip` archive ready for submission to the [Chrome Developer Dashboard](https://chrome.google.com/webstore/devconsole):

```bash
npm run ci            # Validate schema/manifest/DOM invariants, run unit suite, build .zip + .crx3
npm run lint          # Static hygiene check + ESLint
npm run test:e2e      # Chromium MV3 Playwright E2E suite
npm run start:fleet   # Start self-hosted Central Fleet Console on 127.0.0.1:8443
```

---

## Directory Structure

```
browse-clean/
├── manifest.json           # Manifest V3 configuration (v1.2.0)
├── managed_schema.json     # Chrome Enterprise policy schema (51 policy keys, draft-03)
├── cleaner.css             # Pre-paint stylesheet (runs at document_start)
├── engine.js               # DOM observer, phishing shield, DLP, and download guard
├── main_world.js           # MAIN-world prototype hardening, WebRTC SDP & network DLP
├── background.js           # Service worker, DNR compiler, crypto audit ledger & fleet sync
├── popup.html / .css / .js # Toolbar popup interface & enterprise lock handler
├── options.html / .css /.js# Compliance dashboard, PAM, attestation & GPO/MDM exporter
├── _locales/en/            # Chrome Web Store localization message catalog
├── fleet-console/          # Self-hosted Central Fleet Console (NDJSON ingest + ECDSA policy publisher)
├── scripts/                # Static validator, reproducible ZIP packager, and CRX3 enterprise signer
├── tests/                  # Node unit/integration tests and Chromium MV3 Playwright E2E suite
├── icons/                  # 16px, 32px, 48px, 128px assets
├── PRIVACY.md              # Chrome Web Store zero-telemetry privacy policy
├── PERMISSIONS.md          # Enterprise InfoSec permission justification matrix
├── SECURITY.md             # Vulnerability disclosure and cryptographic architecture
├── EULA.md                 # Enterprise End User License Agreement & DPA
├── CHANGELOG.md            # Release changelog
└── README.md               # Project documentation
```

---

## Chrome Enterprise Policy Deployment

BrowseClean natively integrates with `chrome.storage.managed` via [`managed_schema.json`](managed_schema.json), allowing enterprise IT administrators to enforce organization-wide protection policies across fleet workstations.

### Supported Policy Keys

* `whitelistedDomains`: Array of mandatory corporate intranet domains (e.g. `["corp.internal", "jira.company.com"]`) that are permanently exempt from filtering.
* `blockedScriptDomains`: Array of custom third-party script, telemetry, and tracker domains compiled dynamically into socket-level DNR block rules.
* `blockedNavigationDomains`: Array of Shadow-AI or unapproved SaaS domains blocked across top-level navigations, sub-frames, and API requests.
* `cspExemptDomains`: Array of trusted legacy or internal domains excluded from dynamic Content-Security-Policy header injection.
* `dlpCustomPatterns`: Array of admin-defined regular expression strings enforced across paste, form submission, file-picker, and drag-and-drop DLP inspection.
* `forcedLockedSettings`: Array of configuration keys that end-users are strictly prohibited from toggling.
* Any standard module key (`blockCookies`, `blockNewsletters`, `blockChats`, `restoreScroll`, `stopAutoplay`, `blockNotifications`, `blockSurveys`, `unblurContent`, `unlockCopy`, `cleanUrls`, `blockAntiAdblock`, `blockLoginWalls`, `reclaimViewport`, `blockSessionSpies`, `auditLogging`, `antiTamperDlp`, `blockWebRtcLeak`, `blockPhishingSpoofs`, `clipboardDlp`, `uploadPasteDlp`, `dlpEnforcementMode`, `postureMonitoring`, `postureHeartbeatMinutes`, `autoHealDrift`, `streamPostureToSiem`, `strictLockdownMode`, `autoLockdownOnCriticalThreat`, `declarativeSupplyChain`, `dynamicCspHardening`, `cspMode`, `stripCrossSiteHeaders`, `referrerSanitizeMode`, `blockRiskyDownloads`, `riskyDownloadExtensions`, `fleetPolicySync`, `fleetPolicyUrl`, `fleetPolicyPublicKeyJwk`, `fleetPolicySyncMinutes`) enforced by enterprise policy overrides local user preferences.

### Deployment Channels

* **Windows GPO / Active Directory Registry:**
  `HKEY_LOCAL_MACHINE\Software\Policies\Google\Chrome\3rdparty\extensions\<extension-id>\policy`
  (Administrative `.reg` template exportable directly from Options > Fleet Management).
* **macOS Configuration Profiles (Jamf / MDM):**
  Managed preferences payload targeting `com.google.Chrome.extensions.<extension-id>`.
* **Google Admin Console (Chrome Enterprise Core):**
  Upload `managed_schema.json` directly under **Devices > Chrome > Apps & extensions > Users & browsers** (Policy JSON payload exportable from Options > Fleet Management).

---

## Cryptographic Audit Ledger (Native Web Crypto API)

BrowseClean maintains a fully client-side, sequential cryptographic hash-chained ledger powered by the browser's native Web Crypto API (`crypto.subtle.digest('SHA-256')`).

### Mathematical Mechanics
* **Genesis Anchor**: Block sequence `#0` anchors to a fixed 64-character genesis hash (`0000000000000000000000000000000000000000000000000000000000000000`).
* **Sequential Chaining**: Each logged intervention calculates its entry digest by cryptographically binding the record payload with the preceding block's hash:
  `EntryHash = SHA256(sequence | timestamp | domain | category | action | details | prevHash)`
* **Tamper-Evident Verification**: The Options dashboard provides a mathematical integrity auditor that traverses the entire chain from Genesis to root. Any altered field, deleted record, or reordered sequence invalidates subsequent block hashes and flags the exact index of the compromised block.
* **ECDSA P-256 Device Attestation & Signed Exports**: Generates an on-device Web Crypto ECDSA P-256 keypair (`crypto.subtle`) to sign canonicalized JSON payloads for both SOC 2 / ISO 27001 compliance manifests and policy snapshots (excluding SIEM auth secrets), complete with public key JWK export, PAM-gated key rotation, and an offline signature + Merkle-chain verifier in Options.
* **Compliance Manifest**: Exports a structured, ECDSA-signed SOC 2 / ISO 27001 compliance verification package containing the ledger root hash, sequence proofs, attestation envelope, and cryptographic verification status with zero external network dependencies.

---

## Zero-Trust Network Defense: WebRTC Private LAN IP Leak Shield

Modern web applications can invoke WebRTC's ICE/STUN discovery mechanism to silently extract a user's internal local area network IP addresses (such as `192.168.x.x` or `10.x.x.x`), even behind corporate VPNs or commercial proxies.

BrowseClean defends against this via a **dual-layer zero-trust architecture**:

1. **Tier 1: Chromium Socket-Level Policy (`chrome.privacy.network`)**:
   - Enforces configurable socket-level policy: `default_public_interface_only` (standard) or `disable_non_proxied_udp` (strict enterprise lockdown).
   - Prohibits WebRTC sockets at Chromium's C++ network layer from binding to non-default internal interfaces, preventing RFC 1918, RFC 3927, RFC 4193, and carrier-grade NAT address disclosure across all frames and background workers.

2. **Tier 2: In-Memory SDP & RTCPeerConnection Virtualization (`engine.js`)**:
   - Strips untrusted STUN/TURN servers from connection configurations.
   - Rewrites Session Description Protocol (SDP) payloads in `createOffer()`, `createAnswer()`, `setLocalDescription()`, and `setRemoteDescription()` to remove private IP candidate lines.
   - Virtualizes all six session description getters (`localDescription`, `currentLocalDescription`, `pendingLocalDescription`, `remoteDescription`, `currentRemoteDescription`, `pendingRemoteDescription`) so direct `.sdp` reads return scrubbed payloads.
   - Intercepts `addIceCandidate()` and `RTCIceCandidate` constructor to drop private LAN candidate injections.
   - Proxies `pc.onicecandidate`, `addEventListener('icecandidate')`, and `getStats()` to scrub local candidate IP and address reports.
   - Secures dynamic `<iframe>` creation against window prototype extraction.
   - Whitelists legitimate enterprise collaboration suites (`meet.google.com`, `teams.microsoft.com`, `zoom.us`, `webex.com`, `slack.com`, `discord.com`).
   - Includes an interactive **Live WebRTC Leak Audit Simulator** in the Options dashboard to mathematically verify zero address disclosure.

---

## Pre-Paint Execution & Performance Architecture (Zero-FOUC)

A fundamental engineering challenge in content blocking and decluttering extensions is eliminating **Flash of Unstyled Content (FOUC)** and **Cumulative Layout Shift (CLS)**. Traditional extensions wait for `DOMContentLoaded` or `document_idle`, causing noticeable visual flicker, content pops, and reflow penalties.

BrowseClean solves this through a four-stage pre-paint execution pipeline:

1. **Declarative User-Agent Pre-Paint Style Layer (`cleaner.css`)**:
   Injected at `run_at: "document_start"` across all frames. Matches CSS selectors during HTML parsing before the First Contentful Paint (FCP), collapsing CMPs, modal veils, and chat bubbles with zero visible frames.

2. **CSS Layout Containment & Render Tree Isolation**:
   Suppressed containers enforce `contain: strict !important;` and `content-visibility: hidden !important;`. Chromium's Blink rendering engine completely skips layout calculations and rasterization for matching subtrees, preserving Core Web Vitals (0.00 CLS).

3. **Synchronous Pre-Paint JavaScript Bootstrap (`engine.js`)**:
   Security shields (anti-tamper prototypes, DLP form guards, WebRTC proxies, session spy stubs) execute synchronously at `document_start` before page scripts or inline `<head>` scripts can execute.

4. **Zero-Layout-Thrashing Mutation Engine**:
   DOM sweeping operates with strict read/write decoupling scheduled through `requestAnimationFrame` microtask batches, eliminating forced synchronous reflows and guaranteeing silky 60fps scrolling performance.

---

## Enterprise SIEM Ingestion & Standardized Event Schemas (CEF / ECS / RFC 5424)

BrowseClean bridges client-side endpoint defense with enterprise Security Operations Center (SOC) pipelines by serializing cryptographic audit events into standard enterprise logging formats and streaming them to centralized SIEM ingestion collectors.

### Supported Standardized Event Schemas

1. **Elastic Common Schema (ECS 8.11 / NDJSON)**:
   - Formats intervention events into normalized JSON objects categorized under ECS taxonomy (`event.category`, `event.type`, `event.action`, `url.domain`, `service.name`, `host.name`, `hash.sha256`).
   - Supports single event JSON streaming and Newline Delimited JSON (NDJSON) batch payloads ready for direct bulk ingestion into Elasticsearch, Logstash, and Kibana dashboards.

2. **ArcSight / Splunk Common Event Format (CEF:0)**:
   - Formats events into standard pipe-delimited CEF header syntax:
     `CEF:0|BrowseClean|EndpointShield|1.2.0|<category>|<eventName>|<severity>|<extensions>`
   - Serializes security metadata including receipt timestamp (`rt`), destination host (`dhost`), action (`act`), sequence counter (`cn1`), cryptographic previous hash (`cs1`), block hash (`cs2`), and event identifiers (`externalId`).

3. **IETF RFC 5424 Syslog Protocol**:
   - Formats security logs according to the modern Syslog standard:
     `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [STRUCTURED-DATA] MSG`
   - Dynamically calculates priority (`PRI`) based on `authpriv` facility (10) and threat severity (Notice, Warning, Error), encoding structured parameter sets (`[audit@53288 ...]`) for seamless ingestion into rsyslog, syslog-ng, Datadog, or Microsoft Sentinel syslog forwarders.

### Streaming Pipeline & Air-Gapped Export Suite

- **In-Memory Forwarder Queue**: Events are buffered in memory and batched according to enterprise policy (`siemBatchSize`), automatically dispatched via HTTP POST with custom authorization headers (e.g., `Splunk <HEC-TOKEN>` or `Bearer <TOKEN>`).
- **Resilient Retry Handling**: Outbound failures (network drops, HTTP 4xx/5xx) are automatically caught and retained in memory with exponential retry buffering.
- **Air-Gapped Compliance Suite**: Direct 1-click export of the active cryptographic ledger into `.ndjson`, `.cef`, and `.log` files from the Options dashboard for air-gapped forensic audits and offline SIEM ingestion.
- **Canary Heartbeat Probe**: Interactive test harness to verify SSL termination, token authorization, and ingestion pipeline reachability on demand.
- **Fleet Posture Heartbeat & Policy Drift Monitor**: Powered by `chrome.alarms`, periodically audits the endpoint's canonical `policyHash`, active DNR rule count/IDs, WebRTC socket policy, WebAuthn PAM lock state, and SHA-256 audit chain integrity—automatically healing drifted DNR rules, WebRTC socket policies, and overridden managed keys (`autoHealDrift`) while streaming structured `posture` telemetry to the SIEM collector.

---

## Zero-Trust Privileged Access Management (WebAuthn / FIDO2)

To prevent local tampering with administrative configurations, whitelist rules, or the cryptographic audit ledger on shared or unattended workstations, BrowseClean incorporates a hardware-backed Privileged Access Management (PAM) architecture powered by the W3C Web Authentication API (`navigator.credentials`).

### Core PAM Architecture

1. **Hardware-Backed User Verification**:
   - Binds the administrator's browser instance to platform authenticators (Windows Hello, Touch ID, Face ID) or external roaming security tokens (YubiKey, FIDO2 USB/NFC keys).
   - Generates asymmetric key pairs via `navigator.credentials.create()` (ES256 / RS256) with zero external server dependencies, storing the credential reference locally.

2. **Ephemeral Session Key Ticketing**:
   - Intercepts high-risk administrative operations:
     - Purging local cryptographic audit ledgers
     - Resetting extension configuration to factory defaults
     - Exporting raw SOC 2 / ISO 27001 compliance packages
     - Disabling administrative security shields
   - Performing a privileged operation requires physical user verification via `navigator.credentials.get()`. Once verified, an in-memory ephemeral session ticket is granted for 5 minutes, eliminating redundant prompts while maintaining strict zero-trust hygiene.

3. **PBKDF2 Cryptographic Fallback**:
   - For environments or legacy workstations lacking biometric or platform authenticator hardware, BrowseClean provides a master admin passphrase fallback derived using PBKDF2-SHA256 with 100,000 iterations and a cryptographically random 16-byte salt via the native Web Crypto API.

4. **Cryptographic Ledger Auditing**:
   - All biometric registrations, step-up verifications, failures, and privileged session grants are cryptographically chained and recorded into the SHA-256 audit ledger under the `adminAuth` category and streamed to configured enterprise SIEM collectors.

---

## Declarative Supply-Chain Defense & Dynamic CSP Hardening (declarativeNetRequest)

Client-side DOM manipulation scripts run inside the webpage JavaScript execution context. Even when stubs and prototype freezes are applied, advanced client-side supply-chain attacks (such as Magecart skimmers, compromised npm dependencies, and polyfill supply-chain attacks) may execute before or in parallel with user scripts.

BrowseClean implements **Declarative Supply-Chain Defense & Dynamic CSP Hardening** directly at the Chromium C++ socket layer via the Manifest V3 `declarativeNetRequest` API:

### Core Architecture & Mechanics

1. **Chromium Socket-Level Wire Blocking (`declarativeNetRequest.updateDynamicRules`)**:
   - Compiles known data exfiltration endpoints, session recording beacons, and cryptominers into optimized Chromium C++ internal rule structures:
     - Hotjar (`||hotjar.com^`)
     - FullStory (`||fullstory.com^`)
     - LogRocket (`||logrocket.com^`)
     - Microsoft Clarity (`||clarity.ms^`)
     - Mouseflow (`||mouseflow.com^`)
     - Coinhive (`||coinhive.com^`)
     - Web-Stat (`||web-stat.com^`)
     - ClickTale (`||clicktale.net^`)
     - Smartlook (`||smartlook.com^`)
     - Inspectlet (`||inspectlet.com^`)
   - Blocks network traffic across all resource types (`script`, `xmlhttprequest`, `sub_frame`, `ping`, `other`) directly at the socket level. Network payloads are aborted before bytes ever enter the renderer process or execute in V8.
   - Compiles IT-managed and custom `blockedScriptDomains` (rule IDs `3000+`) and `blockedNavigationDomains` (`main_frame`, `sub_frame`, `xmlhttprequest`, `ping`, `other`, rule IDs `4000+`) dynamically for Shadow-AI and unapproved SaaS enforcement.
   - Respects enterprise whitelists through dynamic `excludedInitiatorDomains` and `excludedRequestDomains`.

2. **Dynamic Content-Security-Policy (CSP) Header Hardening (`modifyHeaders`)**:
   - Injects declarative `Content-Security-Policy` response headers across HTTP and HTTPS web navigation responses via `modifyHeaders`:
     - **Standard Mode**: Appends `object-src 'none'; base-uri 'self'`, instantly neutralizing legacy Flash/plugin exploits and `<base>` tag hijacking attacks across any website.
     - **Strict Mode**: Appends `object-src 'none'; base-uri 'self'; require-trusted-types-for 'script'`, enforcing W3C Trusted Types to prevent DOM-based Cross-Site Scripting (XSS).
   - Supports custom CSP exceptions via `cspExemptDomains` (`excludedRequestDomains`) for legacy internal portals and SSO endpoints.
   - Complies with W3C CSP Level 3 additive header evaluation: browsers enforce the intersection of all declared policies, guaranteeing that defense-in-depth is applied without stripping or breaking the target website's existing CSP.

3. **Cross-Site Header & Referrer Sanitization (`modifyHeaders`)**:
   - Strips privacy-leaking request and response headers at the Chromium socket layer (rule IDs `2201`–`2202`), governed by `stripCrossSiteHeaders` and `referrerSanitizeMode`:
     - **Cross-Origin Only (`cross_origin_strip`)**: Strips `Referer`, `Ping-From`, and high-entropy Client Hints (`Sec-CH-UA-Full-Version*`, `Sec-CH-UA-Platform-Version`, `Sec-CH-UA-Model`, `Sec-CH-UA-Arch`, `Sec-CH-UA-Bitness`) on `thirdParty` requests (preserving same-origin CSRF headers), plus `X-Client-Data` globally.
     - **Strict Global Strip (`strict_all_strip`)**: Strips `Referer`, `Ping-From`, `X-Client-Data`, and high-entropy `Sec-CH-UA-*` request headers across all requests, and removes `Accept-CH` / `Critical-CH` response headers on frames.
   - Exempts `whitelistedDomains` via both `excludedInitiatorDomains` and `excludedRequestDomains`.

4. **Live Rules Auditor & Enterprise Governance**:
   - The Options dashboard provides a real-time inspection panel querying `chrome.declarativeNetRequest.getDynamicRules()` to verify active socket rules, risky executable/keyfile download blocks (`rule #2301` via `blockRiskyDownloads`), and CSP status on demand.
   - All supply chain, download guard, lockdown containment, and CSP settings are fully integrated into `managed_schema.json`, GPO `.reg` generators, macOS `.mobileconfig`, Linux `3rdparty` policy JSON, Google Admin MDM payloads, and the cryptographic SIEM audit pipeline under `supplyChain` and `riskyDownload` categories.

---

## Fleet Governance, Zero-Trust Lockdown & Support Diagnostics

- **Signed Fleet Policy Sync & ECDSA Pinning (`fleet-console/`)**: Endpoints pull signed policy envelopes (`browseclean-fleet-policy-v1`) over HTTPS on a `chrome.alarms` schedule, fail-closed verifying ECDSA-P256-SHA256 signatures against a pinned public JWK and rejecting payload tampering or timestamp rollbacks. The self-hosted Fleet Console supports persistent state via `FLEET_DATA_FILE` and persistent ECDSA signing keys via `FLEET_KEY_FILE` or `FLEET_PRIVATE_KEY_PEM` (auto-saved alongside `FLEET_DATA_FILE` when enabled).
- **Zero-Trust Endpoint Lockdown & Auto-Quarantine (`strictLockdownMode`, `autoLockdownOnCriticalThreat`)**: Engages maximum browser isolation (`disable_non_proxied_udp` WebRTC policy, `strict` Trusted Types CSP, global header sanitization, mandatory DLP blocking, and risky download blocking) manually or automatically when a tampered SHA-256 audit chain is detected.
- **One-Click Sanitized Support Bundle**: Exports IT diagnostic JSON from Options with SIEM auth tokens, URL path/query credentials, raw regex patterns, domain lists, PAM hashes, and `auditTrail` browsing history stripped.

---

## License

MIT © 2026 Klyrostack
