import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const CONSOLE_DIR = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(CONSOLE_DIR, 'public');
const MAX_BODY_BYTES = 1024 * 1024; // 1 MB ingest cap
const MAX_ALERT_FEED = 500;

export function canonicalizeJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => (item === undefined ? 'null' : canonicalizeJson(item))).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  const pairs = [];
  for (const k of keys) {
    if (value[k] !== undefined) {
      pairs.push(`${JSON.stringify(k)}:${canonicalizeJson(value[k])}`);
    }
  }
  return '{' + pairs.join(',') + '}';
}

function timingSafeTokenEqual(provided, expected) {
  const a = Buffer.from(String(provided || ''), 'utf8');
  const b = Buffer.from(String(expected || ''), 'utf8');
  if (a.length !== b.length || a.length === 0) return false;
  return crypto.timingSafeEqual(a, b);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Request payload exceeds 1 MB limit'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', reject);
  });
}

function parseIngestEvents(rawText) {
  const trimmed = String(rawText || '').trim();
  if (!trimmed) return [];

  // Single JSON object or array
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) return parsed;
      if (parsed && Array.isArray(parsed.events)) return parsed.events;
      return [parsed];
    } catch {
      // Fall through to NDJSON parsing
    }
  }

  const events = [];
  for (const line of trimmed.split(/\r?\n/)) {
    const clean = line.trim();
    if (!clean) continue;
    events.push(JSON.parse(clean));
  }
  return events;
}

function loadOrCreateSigningKeyPair(options = {}, dataFile = '') {
  const inlinePem = options.privateKeyPem || process.env.FLEET_PRIVATE_KEY_PEM || '';
  if (inlinePem) {
    const privateKey = crypto.createPrivateKey(inlinePem);
    const publicKey = crypto.createPublicKey(privateKey);
    if (privateKey.asymmetricKeyType !== 'ec') {
      throw new Error('Fleet Console signing key must be an ECDSA P-256 private key');
    }
    return { privateKey, publicKey, persistent: true };
  }

  const keyFile = options.keyFile || process.env.FLEET_KEY_FILE || (dataFile ? `${dataFile}.signing-key.pem` : '');
  if (keyFile && fs.existsSync(keyFile)) {
    const privateKey = crypto.createPrivateKey(fs.readFileSync(keyFile, 'utf8'));
    const publicKey = crypto.createPublicKey(privateKey);
    if (privateKey.asymmetricKeyType !== 'ec') {
      throw new Error(`Signing key at ${keyFile} must be an ECDSA P-256 private key`);
    }
    return { privateKey, publicKey, persistent: true };
  }

  const kp = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  if (keyFile) {
    try {
      fs.mkdirSync(path.dirname(keyFile), { recursive: true });
      const pem = kp.privateKey.export({ type: 'pkcs8', format: 'pem' });
      fs.writeFileSync(keyFile, pem, { encoding: 'utf8', mode: 0o600 });
      return { privateKey: kp.privateKey, publicKey: kp.publicKey, persistent: true };
    } catch {
      return { privateKey: kp.privateKey, publicKey: kp.publicKey, persistent: false };
    }
  }
  return { privateKey: kp.privateKey, publicKey: kp.publicKey, persistent: false };
}

export function createFleetConsoleServer(options = {}) {
  const authToken = options.authToken !== undefined
    ? options.authToken
    : (process.env.FLEET_AUTH_TOKEN || '');
  const dataFile = options.dataFile || process.env.FLEET_DATA_FILE || '';

  const kp = loadOrCreateSigningKeyPair(options, dataFile);
  const publicKeyJwk = kp.publicKey.export({ format: 'jwk' });
  const spkiDer = kp.publicKey.export({ type: 'spki', format: 'der' });
  const spkiFingerprint = crypto.createHash('sha256').update(spkiDer).digest('hex');
  const keyId = spkiFingerprint.slice(0, 16);
  const publicKeyInfo = {
    algorithm: 'ECDSA-P256-SHA256',
    keyId,
    spkiFingerprint,
    publicKeyJwk
  };

  const state = {
    endpoints: new Map(),
    alerts: [],
    signedPolicy: null,
    policyRevision: 0,
    policyHistory: []
  };

  if (dataFile && fs.existsSync(dataFile)) {
    try {
      const loaded = JSON.parse(fs.readFileSync(dataFile, 'utf8'));
      if (Array.isArray(loaded.endpoints)) {
        loaded.endpoints.forEach((ep) => {
          if (ep && ep.endpointId) state.endpoints.set(ep.endpointId, ep);
        });
      }
      if (Array.isArray(loaded.alerts)) state.alerts = loaded.alerts.slice(0, MAX_ALERT_FEED);
      if (loaded.signedPolicy) state.signedPolicy = loaded.signedPolicy;
      if (typeof loaded.policyRevision === 'number') state.policyRevision = loaded.policyRevision;
      if (Array.isArray(loaded.policyHistory)) state.policyHistory = loaded.policyHistory.slice(0, 20);
    } catch {}
  }

  function persistState() {
    if (!dataFile) return;
    try {
      fs.mkdirSync(path.dirname(dataFile), { recursive: true });
      fs.writeFileSync(
        dataFile,
        JSON.stringify(
          {
            endpoints: Array.from(state.endpoints.values()),
            alerts: state.alerts,
            signedPolicy: state.signedPolicy,
            policyRevision: state.policyRevision,
            policyHistory: state.policyHistory
          },
          null,
          2
        ),
        'utf8'
      );
    } catch {}
  }

  function signPolicySnapshot(policyObject, note = '') {
    const revision = ++state.policyRevision;
    const signedAt = new Date().toISOString();
    const policyHash = crypto.createHash('sha256').update(canonicalizeJson(policyObject)).digest('hex');
    const unsigned = {
      schemaVersion: 'browseclean-fleet-policy-v1',
      revision,
      signedAt,
      policyHash,
      note: String(note || ''),
      policy: policyObject
    };
    const canonical = canonicalizeJson(unsigned);
    const sigRaw = crypto.sign('sha256', Buffer.from(canonical, 'utf8'), {
      key: kp.privateKey,
      dsaEncoding: 'ieee-p1363'
    });
    const signedEnvelope = {
      ...unsigned,
      attestation: {
        algorithm: 'ECDSA-P256-SHA256',
        keyId,
        publicKeyJwk,
        signature: sigRaw.toString('base64')
      }
    };
    state.policyHistory.unshift({
      revision,
      signedAt,
      policyHash,
      note: unsigned.note,
      keyId
    });
    if (state.policyHistory.length > 20) {
      state.policyHistory.length = 20;
    }
    return signedEnvelope;
  }

  // Seed default baseline policy if none loaded
  if (!state.signedPolicy) {
    state.signedPolicy = signPolicySnapshot(
      {
        declarativeSupplyChain: true,
        dynamicCspHardening: true,
        cspMode: 'standard',
        stripCrossSiteHeaders: true,
        referrerSanitizeMode: 'cross_origin_strip',
        blockWebRtcLeak: true,
        webRtcPolicyMode: 'default_public_interface_only',
        uploadPasteDlp: true,
        dlpEnforcementMode: 'block',
        postureMonitoring: true,
        autoHealDrift: true,
        postureHeartbeatMinutes: 15
      },
      'Initial BrowseClean Zero-Trust Enterprise Baseline'
    );
  }

  function isAuthorized(req) {
    if (!authToken) return true;
    const authHdr = String(req.headers.authorization || '');
    const bearer = authHdr.toLowerCase().startsWith('bearer ') ? authHdr.slice(7).trim() : '';
    const customHdr = String(req.headers['x-fleet-token'] || '').trim();
    return timingSafeTokenEqual(bearer, authToken) || timingSafeTokenEqual(customHdr, authToken);
  }

  function recordIngestedEvent(ev) {
    if (!ev || typeof ev !== 'object') return;
    const timestamp = ev['@timestamp'] || ev.timestamp || new Date().toISOString();
    const hostName = ev.host?.name || ev.endpointName || 'endpoint-client';
    const posture = ev.posture || (ev.dnrRuleCount !== undefined ? ev : null);

    if (posture && typeof posture === 'object') {
      const extId = posture.extensionId || ev.labels?.extension_id || 'unknown-ext';
      const endpointId = `${extId}@${hostName}`;
      state.endpoints.set(endpointId, {
        endpointId,
        hostName,
        extensionId: extId,
        extensionVersion: posture.extensionVersion || ev.service?.version || '1.2.0',
        status: posture.status || 'healthy',
        lockdownActive: Boolean(posture.lockdownActive),
        riskScore: typeof posture.riskScore === 'number' ? posture.riskScore : (posture.auditChainIntegrity?.valid === false ? 45 : (posture.status === 'drift_detected' ? 25 : 0)),
        policyHash: posture.policyHash || '',
        dnrRuleCount: posture.dnrRuleCount ?? 0,
        expectedDnrRuleCount: posture.expectedDnrRuleCount ?? 0,
        webRtcSocketPolicy: posture.webRtcSocketPolicy || 'unknown',
        pamEnabled: Boolean(posture.pamLockStatus?.enabled),
        auditChainValid: posture.auditChainIntegrity?.valid !== false,
        auditChainLength: posture.auditChainIntegrity?.chainLength ?? 0,
        driftsDetected: Array.isArray(posture.driftsDetected) ? posture.driftsDetected : [],
        driftsHealed: Array.isArray(posture.driftsHealed) ? posture.driftsHealed : [],
        lastSeenAt: timestamp
      });

      if ((posture.driftsDetected && posture.driftsDetected.length > 0) || posture.auditChainIntegrity?.valid === false || posture.lockdownActive) {
        state.alerts.unshift({
          timestamp,
          endpointId,
          severity: (posture.auditChainIntegrity?.valid === false || posture.lockdownActive) ? 'critical' : (posture.status === 'healed' ? 'info' : 'warning'),
          category: posture.lockdownActive ? 'lockdown' : 'posture',
          action: posture.lockdownActive ? 'lockdown_active' : (posture.status || 'drift_detected'),
          message: posture.driftsDetected.map((d) => `${d.type}: ${d.details}`).join(' | ') || (posture.lockdownActive ? 'Zero-Trust Endpoint Lockdown active' : 'Posture anomaly reported')
        });
      }
    } else if (ev.event || ev.action) {
      const cat = ev.rule?.category || ev.category || 'general';
      const act = ev.event?.action || ev.action || 'intervene';
      const extId = ev.labels?.extension_id || 'endpoint';
      state.alerts.unshift({
        timestamp,
        endpointId: `${extId}@${hostName}`,
        severity: cat === 'lockdown' ? 'critical' : ((ev.event?.risk_score >= 80 || cat === 'formDlp' || cat === 'phishing') ? 'high' : 'info'),
        category: cat,
        action: act,
        message: ev.message || ev.details || `${cat}:${act}`
      });
    }

    if (state.alerts.length > MAX_ALERT_FEED) {
      state.alerts.length = MAX_ALERT_FEED;
    }
  }

  function sendJson(res, statusCode, body) {
    const payload = JSON.stringify(body);
    res.writeHead(statusCode, {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store'
    });
    res.end(payload);
  }

  function serveStatic(res, filePath, contentType) {
    if (!fs.existsSync(filePath)) {
      sendJson(res, 404, { error: 'Not found' });
      return;
    }
    res.writeHead(200, {
      'Content-Type': contentType,
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    });
    res.end(fs.readFileSync(filePath));
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');

    if (req.method === 'GET' && url.pathname === '/health') {
      const endpoints = Array.from(state.endpoints.values());
      sendJson(res, 200, {
        ok: true,
        service: 'browseclean-fleet-console',
        version: '1.2.0',
        endpointsTracked: endpoints.length,
        activeDrifts: endpoints.filter((e) => e.status === 'drift_detected' || !e.auditChainValid).length,
        lockedDownEndpoints: endpoints.filter((e) => e.lockdownActive).length
      });
      return;
    }

    if (req.method === 'POST' && (url.pathname === '/api/v1/ingest' || url.pathname === '/ingest')) {
      if (!isAuthorized(req)) {
        sendJson(res, 401, { error: 'Unauthorized: missing or invalid fleet token' });
        return;
      }
      try {
        const raw = await readJsonBody(req);
        const events = parseIngestEvents(raw);
        events.forEach(recordIngestedEvent);
        persistState();
        sendJson(res, 202, { accepted: events.length, endpointsTracked: state.endpoints.size });
      } catch (err) {
        sendJson(res, err.statusCode || 400, { error: err.message || 'Malformed ingest payload' });
      }
      return;
    }

    if (req.method === 'GET' && url.pathname === '/api/v1/fleet/summary') {
      const endpoints = Array.from(state.endpoints.values())
        .sort((a, b) => String(b.lastSeenAt).localeCompare(String(a.lastSeenAt)));
      sendJson(res, 200, {
        generatedAt: new Date().toISOString(),
        authRequired: Boolean(authToken),
        counts: {
          totalEndpoints: endpoints.length,
          healthy: endpoints.filter((e) => e.status === 'healthy' && e.auditChainValid).length,
          healed: endpoints.filter((e) => e.status === 'healed').length,
          drifted: endpoints.filter((e) => e.status === 'drift_detected').length,
          lockedDown: endpoints.filter((e) => e.lockdownActive).length,
          tamperedAuditChains: endpoints.filter((e) => !e.auditChainValid).length
        },
        endpoints,
        recentAlerts: state.alerts.slice(0, 100),
        signedPolicy: state.signedPolicy,
        publicKeyInfo,
        policyHistory: state.policyHistory
      });
      return;
    }

    if (req.method === 'GET' && url.pathname === '/api/v1/policy/public-key') {
      sendJson(res, 200, publicKeyInfo);
      return;
    }

    if (req.method === 'GET' && url.pathname === '/api/v1/policy') {
      sendJson(res, 200, state.signedPolicy);
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/v1/policy') {
      if (!isAuthorized(req)) {
        sendJson(res, 401, { error: 'Unauthorized: missing or invalid fleet token' });
        return;
      }
      try {
        const raw = await readJsonBody(req);
        const body = JSON.parse(raw);
        const policyObj = (body && typeof body.policy === 'object' && body.policy !== null) ? body.policy : body;
        if (!policyObj || typeof policyObj !== 'object' || Array.isArray(policyObj) || Object.keys(policyObj).length === 0) {
          sendJson(res, 400, { error: 'Policy payload must be a non-empty JSON object' });
          return;
        }
        state.signedPolicy = signPolicySnapshot(policyObj, body.note || 'Published from Central Fleet Console');
        persistState();
        sendJson(res, 200, state.signedPolicy);
      } catch (err) {
        sendJson(res, err.statusCode || 400, { error: err.message || 'Invalid JSON policy' });
      }
      return;
    }

    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      serveStatic(res, path.join(PUBLIC_DIR, 'index.html'), 'text/html; charset=utf-8');
      return;
    }
    if (req.method === 'GET' && url.pathname === '/app.js') {
      serveStatic(res, path.join(PUBLIC_DIR, 'app.js'), 'application/javascript; charset=utf-8');
      return;
    }
    if (req.method === 'GET' && url.pathname === '/styles.css') {
      serveStatic(res, path.join(PUBLIC_DIR, 'styles.css'), 'text/css; charset=utf-8');
      return;
    }

    sendJson(res, 404, { error: 'Route not found' });
  });

  return {
    server,
    state,
    signPolicySnapshot,
    listen: (port = Number(process.env.PORT || 8443), host = process.env.HOST || '127.0.0.1') =>
      new Promise((resolve) => {
        server.listen(port, host, () => resolve(server.address()));
      }),
    close: () => new Promise((resolve) => server.close(resolve))
  };
}

const isCliRun = path.resolve(process.argv[1] || '') === fileURLToPath(import.meta.url);
if (isCliRun) {
  const consoleApp = createFleetConsoleServer();
  consoleApp.listen().then((addr) => {
    console.log(`BrowseClean Central Fleet Console listening on http://${addr.address}:${addr.port}`);
  });
  const shutdown = () => {
    consoleApp.close().then(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
