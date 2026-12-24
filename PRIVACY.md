# Privacy Policy — BrowseClean Enterprise Edition

**Effective Date:** December 16, 2026  
**Applies To:** BrowseClean Browser Extension (Manifest V3) & Optional Self-Hosted Fleet Console

## 1. Zero Default Telemetry
BrowseClean operates **100% locally** inside your browser by default. The extension does not operate any central analytics server, does not phone home, and does not collect, sell, share, or transmit browsing history, form inputs, clipboard contents, cookies, or personal identifiers to the extension authors or any third party.

## 2. Local Data Stored on Device
Depending on the modules enabled by you or your IT administrator, BrowseClean stores only the following state locally in Chromium extension storage (`chrome.storage.local`) and IndexedDB (`browseclean_crypto`):

- **Extension Preferences & Policies:** Active module toggles, domain allowlists/blocklists, custom CSS selectors, and optional Data Loss Prevention (DLP) regular expressions (`settings`).
- **Tamper-Evident Audit Ledger (`auditLog`):** Local SHA-256 hash-chained records of blocked trackers, WebRTC candidate sanitizations, phishing blocks, DLP events, and administrative step-up events.
- **Cryptographic Attestation Keys:** An ECDSA P-256 public/private keypair generated via Web Crypto (`crypto.subtle`) where the non-extractable private `CryptoKey` handle stays isolated in IndexedDB (`browseclean_crypto`) and only public metadata (`attestationPublicMeta`) is stored in `chrome.storage.local`.
- **Privileged Access Management (PAM):** Optional WebAuthn/FIDO2 public key (`SPKI`), credential ID, monotonic signature counter, and/or salted PBKDF2-SHA256 hash (100,000 iterations) of your local master passphrase. No biometric data leaves your OS authenticator.
- **Enterprise Managed Policy (`chrome.storage.managed`):** Read-only configuration pushed by your organization via Windows Registry GPO, macOS `.mobileconfig`, Linux `/etc/opt/chrome/policies/managed/`, or Google Admin Console.

## 3. Optional User/Admin-Configured SIEM & Fleet Sync
Outbound network transmission occurs **only** if you or your organization's administrator explicitly enables optional enterprise features and configures an endpoint URL (HTTPS required, or `http://localhost` / `127.0.0.1` for local testing):
- **SIEM Forwarding & Posture Heartbeats (`siemForwarding` / `streamPostureToSiem` -> `siemEndpoint`):** Serialized audit logs (ECS NDJSON, CEF, or RFC 5424) and endpoint posture heartbeats are transmitted solely to the collector you configured. Pending retry batches remain buffered locally in `siemPendingQueue` until delivery succeeds.
- **Signed Fleet Policy Sync (`fleetPolicySync` -> `fleetPolicyUrl`):** Periodically fetches read-only ECDSA P-256 signed policy envelopes from your organization's Fleet Console endpoint, verifying the signature against your pinned `fleetPolicyPublicKeyJwk`.

## 4. Upload/Paste & Clipboard DLP Processing
All Upload, Paste, Form, `fetch`/`XMLHttpRequest`/`sendBeacon`, and Clipboard DLP inspections run synchronously and asynchronously **on-device** inside the browser context. Inspected text, filenames, or payloads are never uploaded externally by BrowseClean; only redacted metadata event entries (e.g., rule category, host, and secret label—not raw secret values) are written to the local audit ledger and, if configured, your SIEM collector.

## 5. Data Retention, Sanitized Support Export & Deletion
- Users or administrators can clear audit logs or reset all local extension storage and IndexedDB cryptographic keys at any time via **Data Management -> Reset Configuration**.
- The **Export Sanitized Support Bundle** feature redacts `siemAuthHeader`, URL query credentials, `auditTrail` browsing records, custom regex patterns, and authentication secrets (`pamPassphraseHash`, `webAuthnCredential`) before exporting diagnostics.

## 6. Contact
For privacy inquiries, Chrome Web Store review questions, or enterprise DPA requests, open a security/privacy inquiry at `https://github.com/klyrostack/browse-clean`.
