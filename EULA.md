# End-User License Agreement (EULA) & Data Processing Addendum (DPA)

## Part A — End-User License Agreement

BrowseClean is licensed under the terms of [LICENSE](LICENSE) unless governed by a separate executed enterprise commercial agreement. By installing or deploying BrowseClean across managed endpoints, you ("Customer" or "User") agree to the terms below:

1. **Permitted Enterprise Deployment:** Customer may repackage, sign (`.crx3`), distribute via MDM/GPO (`ExtensionInstallForcelist`), and operate the companion Central Fleet Console internally across Customer-owned or Customer-managed devices.
2. **Customer Policy & Collector Responsibility:** Customer is solely responsible for the configuration of managed policy schemas (`managed_schema.json`), allowlists, custom DLP regex rules, and the security/availability of any Customer-operated SIEM or Central Fleet Console endpoint (`siemEndpoint`).
3. **As-Is Warranty & Limitation of Liability:** Unless superseded by a commercial enterprise support contract, the software is provided "AS IS" without warranty of any kind. Security shields (DLP, DNR, WebRTC, and Phishing guards) provide defense-in-depth and do not replace network firewalls, endpoint EDR, or DLP gateways.

---

## Part B — Standard Data Processing Addendum (DPA)

1. **Roles of the Parties:** For local browser filtering and audit logging, **zero** personal data is transferred to or processed by the BrowseClean maintainers; Customer acts as sole Data Controller and Data Processor on its own endpoints.
2. **Sub-Processors:** BrowseClean utilizes **zero** third-party cloud sub-processors, analytics SDKs, or telemetry APIs. Any external data flow is restricted exclusively to endpoints explicitly configured by Customer (`siemEndpoint`).
3. **Technical & Organizational Measures:**
   - Tamper-evident sequential SHA-256 hash-chained audit logs (`auditLog`).
   - Non-extractable Web Crypto ECDSA P-256 device attestation keys stored in IndexedDB.
   - HTTPS transport enforcement for remote SIEM/posture delivery and WebAuthn/PBKDF2 PAM locks.
   - One-click **Export Sanitized Support Bundle** stripping credentials (`siemAuthHeader`), hashes, and browsing audit records prior to helpdesk sharing.
4. **Data Subject Rights & Erasure:** Local audit records and settings reside exclusively on Customer endpoints and can be cleared immediately using Chrome profile clearing or BrowseClean **Reset Configuration**.
