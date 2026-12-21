# Security Policy & Architecture Overview — BrowseClean

## Supported Versions

| Version | Security Support |
| :--- | :--- |
| `1.2.x` (Manifest V3) | Active security maintenance |
| `< 1.2.0` | Unsupported; upgrade to `1.2.x` |

## Security Architecture Highlights
- **Non-Extractable Device Keys:** ECDSA P-256 attestation keys are generated with `extractable: false` and stored inside IndexedDB (`browseclean_crypto`); private keys are never persisted as plaintext JWK in `chrome.storage.local`.
- **Cryptographic Privileged Access Management (PAM):** WebAuthn step-up verification cryptographically checks `clientDataJSON` (`type`, `origin`, challenge), `authenticatorData` (`rpIdHash`, User Present flag, monotonic `signCount`), and P-256/RS256 signatures against pinned SPKI keys; passphrase fallback uses salted PBKDF2-SHA256 (`100,000` iterations) via an accessible in-page modal (`#pamPassphraseModal`).
- **Strict Transport & CSP:** SIEM forwarding and Signed Fleet Policy Sync reject plaintext non-loopback `http://` URLs (`https://` required; `http://localhost` / `127.0.0.1` permitted for local testing). Extension pages enforce `script-src 'self'; object-src 'none'; base-uri 'self'`, the Central Fleet Console enforces `X-Frame-Options: DENY` and `frame-ancestors 'none'`, and UI/content rendering (`options.js`, `engine.js`, `fleet-console/public/app.js`) uses DOM node creation (`textContent`) with zero `.innerHTML` sinks.
- **Fail-Closed Fleet Policy Pinning & Credential Isolation:** Pulled `browseclean-fleet-policy-v1` policies require valid ECDSA-P256-SHA256 signatures matching a pinned public JWK (`fleetPolicyPublicKeyJwk`) and reject rollback timestamps. Privileged credentials (`siemAuthHeader`, `fleetPolicyPublicKeyJwk`) are scrubbed before any webpage content-script `getEffectiveSettings` response or `policyUpdated` tab broadcast.
- **No Inline Script Injection:** Main-world hooks (`main_world.js`) execute via MV3 `world: "MAIN"` content script registration rather than `<script>` tag injection.

## Reporting a Vulnerability
If you discover a security vulnerability in BrowseClean or the self-hosted Central Fleet Console:
1. **Do not** disclose the exploit publicly before remediation.
2. Report details (reproduction steps, affected version, extension component, and impact) privately via GitHub Security Advisories at `https://github.com/klyrostack/browse-clean/security/advisories/new`.
3. Include minimal reproduction artifacts (redacted URLs/tokens). Reports are acknowledged within 48 hours, with prioritized patches issued for confirmed High/Critical issues.

## Out of Scope
- Security issues arising from intentionally compromised host operating systems or root/admin access to local Chrome profile storage.
- Findings targeting third-party websites bypassed via user-configured `whitelistedDomains`.
- Plaintext HTTP collectors run locally on `127.0.0.1` / `localhost` for development testing.
