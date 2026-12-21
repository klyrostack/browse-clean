# Chrome Web Store & Enterprise InfoSec Permission Justification

This document details every Manifest V3 permission, host permission, and execution capability declared in `manifest.json` for **BrowseClean (v1.2.0)**.

## 1. Host Permissions (`http://*/*`, `https://*/*`)
- **Required By:** Content filtering (`engine.js`, `cleaner.css`), CSP-isolated `world: "MAIN"` protections (`main_world.js`), and `declarativeNetRequest` `modifyHeaders` rules (dynamic Content-Security-Policy hardening and cross-origin `Referer` / tracking header sanitization).
- **Justification:** Because BrowseClean acts as a universal browser decluttering, supply-chain blocker, WebRTC IP-leak shield, and Data Loss Prevention (DLP) endpoint control across arbitrary websites visited by users or corporate employees, static single-domain host permissions cannot protect against unapproved SaaS, Shadow-AI portals, or newly observed phishing domains. All inspection runs locally on-device.

## 2. API Permissions

| Permission | Feature & Justification |
| :--- | :--- |
| `storage` | Stores user/admin settings in `chrome.storage.local`, persistent SIEM retry batches (`siemPendingQueue`), hash-chained compliance logs (`auditLog`), and reads read-only MDM/GPO enterprise policies via `chrome.storage.managed`. |
| `activeTab` | Allows user-initiated actions from the extension popup (manual page sweep and interactive Element Zapper activation) to act on the currently active tab. |
| `tabs` | Queries the active tab hostname to display domain shield status in `popup.html`, measures pre-paint metrics for `options.html`, and broadcasts live policy updates (`policyUpdated`) when MDM or Options settings change. |
| `privacy` | Controls `chrome.privacy.network.webRTCIPHandlingPolicy` (`default_public_interface_only` or `disable_non_proxied_udp`) to prevent internal LAN IP (RFC 1918) and VPN-bypass leaks at the Chromium socket layer, plus drift detection/healing. |
| `declarativeNetRequest` | Compiles socket-layer wire rules (`updateDynamicRules`) to block session-replay trackers and cryptominers (IDs `2001–2010`), admin-managed blocked script/navigation domains (IDs `3000+`, `4000+`), append CSP response headers (`2100`), strip cross-origin `Referer` / client-hint tracking headers (`2201–2202`), and block high-risk executable/keyfile downloads (`2301`). |
| `alarms` | Drives MV3 service-worker-safe scheduled tasks: periodic Fleet Posture Heartbeat & Drift Healing (`browseclean_posture_heartbeat`), Signed Fleet Policy Sync polling (`browseclean_fleet_policy_sync`), and reliable SIEM retry queue draining (`browseclean_siem_retry`) across worker sleep cycles. |

## 3. Additional Manifest Capabilities
- **`content_scripts` with `"world": "MAIN"` (`main_world.js`)**: Executes prototype hardening, session-spy global stubs, WebRTC `RTCPeerConnection` SDP/ICE sanitization, and outbound `fetch`/`Request`/`Blob`/`ArrayBuffer`/`XMLHttpRequest`/`sendBeacon` DLP directly in the page's main JavaScript world at `document_start` without injecting inline `<script>` tags into target pages.
- **`storage.managed_schema` (`managed_schema.json`)**: Defines the 51 enterprise MDM/GPO configuration keys enforceable via Windows Registry, macOS `.mobileconfig`, Linux `/etc/opt/chrome/policies/managed/`, and Google Admin Console.
- **`content_security_policy.extension_pages` (`script-src 'self'; object-src 'none'; base-uri 'self'`)**: Prohibits remote scripts, inline script execution, and plugin objects on `options.html` and `popup.html`.
