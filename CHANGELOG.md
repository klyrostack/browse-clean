# Changelog

All notable production releases of **BrowseClean (Enterprise MV3)** are documented in this file.

## [1.2.0] — 2026-12-21

### Enterprise Security & Governance
- **Signed Fleet Policy Sync & ECDSA Pinning:** Background worker (`background.js`) and `fleet-console/server.mjs` support periodic HTTPS pulling of `browseclean-fleet-policy-v1` snapshots verified against a pinned ECDSA P-256 public JWK, with monotonic rollback timestamp rejection and allowlist sanitization.
- **Zero-Trust Endpoint Lockdown & Auto-Quarantine:** Added `strictLockdownMode` and `autoLockdownOnCriticalThreat` enforcing `disable_non_proxied_udp` WebRTC socket policy, `strict` Trusted Types CSP, `strict_all_strip` header sanitization, blocking DLP, and risky download blocking, with Fleet Console `riskScore` telemetry.
- **Enterprise Executable & Keyfile Download Guard:** Added `blockRiskyDownloads` (`declarativeNetRequest` RE2 rule `#2301` + `<a download>` click intercept) blocking high-risk executables, scripts, installers, and private keyfiles (`.exe`, `.msi`, `.ps1`, `.pem`, `.key`, `.pfx`, `.kdbx`, plus custom policy extensions).
- **Live Security Incident Timeline & Sanitized Support Bundle:** Added category-filtered intervention inspection in Options alongside one-click diagnostic bundle export with SIEM tokens, URL credentials, custom regexes, PAM hashes, and `auditTrail` browsing records stripped.
- **Chromium Web Store Readiness:** Added `_locales/en/messages.json`, WCAG keyboard focus rings and ARIA tablist semantics, `PRIVACY.md`, `PERMISSIONS.md`, `SECURITY.md`, and `EULA.md`.

### Hardening & Bug Fixes
- Eliminated remaining `.innerHTML` sinks in `engine.js` (phishing barrier and element zapper banner) and enforced the static invariant in `scripts/validate-extension.mjs`.
- Closed `fetch(new Request(...))`, `Blob`, and `ArrayBuffer`/`Uint8Array` network DLP bypasses plus runtime un-whitelisting state drift in `main_world.js`.
- Fixed subdomain brand impersonation detection and subdomain whitelist matching in `engine.js` and `popup.js`.
- Fixed `popup.js` `persistSettings()` so toggling switches patches only changed keys in `chrome.storage.local` without clobbering SIEM or fleet configurations.
- Stripped privileged credentials (`siemAuthHeader`, `fleetPolicyPublicKeyJwk`) from webpage content-script `getEffectiveSettings` responses and `policyUpdated` tab broadcasts.
- Added `chrome.runtime.onStartup` policy/alarm recovery and graceful `SIGINT`/`SIGTERM` shutdown + frame-ancestors CSP hardening in `fleet-console/server.mjs`.
