(function () {
  'use strict';

  const tokenInput = document.getElementById('fleetTokenInput');
  const refreshBtn = document.getElementById('refreshBtn');
  const kpiTotal = document.getElementById('kpiTotal');
  const kpiHealthy = document.getElementById('kpiHealthy');
  const kpiHealed = document.getElementById('kpiHealed');
  const kpiDrifted = document.getElementById('kpiDrifted');
  const kpiTampered = document.getElementById('kpiTampered');
  const kpiLockedDown = document.getElementById('kpiLockedDown');
  const lastUpdatedLabel = document.getElementById('lastUpdatedLabel');
  const endpointsTbody = document.getElementById('endpointsTbody');
  const alertsList = document.getElementById('alertsList');
  const policyMetaBox = document.getElementById('policyMetaBox');
  const policyPublicKeyBox = document.getElementById('policyPublicKeyBox');
  const copyPublicKeyBtn = document.getElementById('copyPublicKeyBtn');
  const policyHistoryList = document.getElementById('policyHistoryList');
  const policyJsonEditor = document.getElementById('policyJsonEditor');
  const policyNoteInput = document.getElementById('policyNoteInput');
  const publishPolicyBtn = document.getElementById('publishPolicyBtn');
  const publishLockdownBtn = document.getElementById('publishLockdownBtn');
  const downloadSignedPolicyBtn = document.getElementById('downloadSignedPolicyBtn');
  const publishStatusBox = document.getElementById('publishStatusBox');

  let currentSignedPolicy = null;
  let currentPublicKeyInfo = null;

  function renderEndpoints(endpoints) {
    endpointsTbody.replaceChildren();
    if (!endpoints || endpoints.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 10;
      td.className = 'muted';
      td.textContent = 'No endpoints have streamed posture heartbeats yet.';
      tr.appendChild(td);
      endpointsTbody.appendChild(tr);
      return;
    }

    endpoints.forEach((ep) => {
      const tr = document.createElement('tr');
      const cells = [
        ep.endpointId || 'unknown',
        ep.status || 'unknown',
        ep.policyHash ? `${ep.policyHash.slice(0, 14)}...` : 'N/A',
        `${ep.dnrRuleCount ?? 0}/${ep.expectedDnrRuleCount ?? 0}`,
        ep.webRtcSocketPolicy || 'unknown',
        ep.pamEnabled ? 'Enabled' : 'Disabled',
        ep.lockdownActive ? 'LOCKDOWN' : 'Standard',
        String(ep.riskScore ?? 0),
        ep.auditChainValid ? `Valid (${ep.auditChainLength ?? 0})` : 'Compromised',
        ep.lastSeenAt || ''
      ];
      cells.forEach((text, idx) => {
        const td = document.createElement('td');
        td.textContent = text;
        if (idx === 1) {
          td.className = ep.status === 'healthy' ? 'ok' : (ep.status === 'healed' ? 'info' : 'danger');
        }
        if (idx === 6) {
          td.className = ep.lockdownActive ? 'danger' : 'ok';
        }
        if (idx === 7) {
          td.className = (ep.riskScore ?? 0) >= 40 ? 'danger' : ((ep.riskScore ?? 0) > 0 ? 'warn' : 'ok');
        }
        if (idx === 8) {
          td.className = ep.auditChainValid ? 'ok' : 'danger';
        }
        tr.appendChild(td);
      });
      endpointsTbody.appendChild(tr);
    });
  }

  function renderAlerts(alerts) {
    alertsList.replaceChildren();
    if (!alerts || alerts.length === 0) {
      const li = document.createElement('li');
      li.className = 'alert-item muted';
      li.textContent = 'No drift or security alerts recorded.';
      alertsList.appendChild(li);
      return;
    }

    alerts.forEach((alert) => {
      const li = document.createElement('li');
      li.className = 'alert-item';

      const head = document.createElement('strong');
      head.className = alert.severity === 'critical' || alert.severity === 'high' ? 'danger' : 'warn';
      head.textContent = `[${alert.severity || 'info'}] ${alert.endpointId} — ${alert.category}:${alert.action}`;

      const body = document.createElement('span');
      body.textContent = alert.message || '';

      const ts = document.createElement('span');
      ts.className = 'muted';
      ts.textContent = alert.timestamp || '';

      li.appendChild(head);
      li.appendChild(body);
      li.appendChild(ts);
      alertsList.appendChild(li);
    });
  }

  function renderPolicyPanel(signed, publicKeyInfo, history) {
    currentSignedPolicy = signed || null;
    if (publicKeyInfo) {
      currentPublicKeyInfo = publicKeyInfo;
      policyPublicKeyBox.textContent = `Root Key Pin: Key ID ${publicKeyInfo.keyId || 'N/A'} | SPKI ${(publicKeyInfo.spkiFingerprint || '').slice(0, 20)}...`;
    }
    if (signed) {
      const revLabel = signed.revision !== undefined ? `Rev #${signed.revision} | ` : '';
      policyMetaBox.textContent = `${revLabel}Key ID: ${signed.attestation?.keyId || 'N/A'} | Hash: ${(signed.policyHash || '').slice(0, 20)}... | Signed: ${signed.signedAt}`;
      if (!policyJsonEditor.dataset.dirty) {
        policyJsonEditor.value = JSON.stringify(signed.policy || {}, null, 2);
      }
    }
    if (policyHistoryList) {
      policyHistoryList.replaceChildren();
      if (!Array.isArray(history) || history.length === 0) {
        const li = document.createElement('li');
        li.className = 'alert-item muted';
        li.textContent = 'No signed policy revisions published yet.';
        policyHistoryList.appendChild(li);
      } else {
        history.forEach((item) => {
          const li = document.createElement('li');
          li.className = 'alert-item';
          const head = document.createElement('strong');
          head.className = 'info';
          head.textContent = `Revision #${item.revision ?? '?'} — Hash ${(item.policyHash || '').slice(0, 14)}...`;
          const noteSpan = document.createElement('span');
          noteSpan.textContent = item.note || 'No release note';
          const tsSpan = document.createElement('span');
          tsSpan.className = 'muted';
          tsSpan.textContent = `${item.signedAt || ''} (Key ${item.keyId || 'N/A'})`;
          li.appendChild(head);
          li.appendChild(noteSpan);
          li.appendChild(tsSpan);
          policyHistoryList.appendChild(li);
        });
      }
    }
  }

  async function readJsonSafe(res) {
    const rawText = await res.text();
    if (!rawText) return {};
    try {
      return JSON.parse(rawText);
    } catch {
      return { error: rawText.slice(0, 180) || `HTTP ${res.status}` };
    }
  }

  async function refreshSummary() {
    try {
      const res = await fetch('/api/v1/fleet/summary');
      const data = await readJsonSafe(res);
      if (!res.ok) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      kpiTotal.textContent = String(data.counts?.totalEndpoints ?? 0);
      kpiHealthy.textContent = String(data.counts?.healthy ?? 0);
      kpiHealed.textContent = String(data.counts?.healed ?? 0);
      kpiDrifted.textContent = String(data.counts?.drifted ?? 0);
      kpiTampered.textContent = String(data.counts?.tamperedAuditChains ?? 0);
      if (kpiLockedDown) {
        kpiLockedDown.textContent = String(data.counts?.lockedDown ?? 0);
      }
      lastUpdatedLabel.textContent = `Updated ${new Date().toLocaleTimeString()}`;

      renderEndpoints(data.endpoints);
      renderAlerts(data.recentAlerts);
      renderPolicyPanel(data.signedPolicy, data.publicKeyInfo, data.policyHistory);
    } catch (err) {
      lastUpdatedLabel.textContent = `Sync error: ${err.message}`;
    }
  }

  if (copyPublicKeyBtn) {
    copyPublicKeyBtn.addEventListener('click', async () => {
      const jwk = currentPublicKeyInfo?.publicKeyJwk || currentSignedPolicy?.attestation?.publicKeyJwk;
      if (!jwk) return;
      const serialized = JSON.stringify({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y });
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(serialized);
        }
        publishStatusBox.hidden = false;
        publishStatusBox.className = 'status-banner ok';
        publishStatusBox.textContent = `Copied pinned ECDSA P-256 JWK (${currentPublicKeyInfo?.keyId || 'active'}) to clipboard.`;
      } catch (err) {
        publishStatusBox.hidden = false;
        publishStatusBox.className = 'status-banner danger';
        publishStatusBox.textContent = `Clipboard copy blocked: ${err.message}`;
      }
    });
  }

  policyJsonEditor.addEventListener('input', () => {
    policyJsonEditor.dataset.dirty = 'true';
  });

  publishPolicyBtn.addEventListener('click', async () => {
    publishStatusBox.hidden = false;
    try {
      const parsedPolicy = JSON.parse(policyJsonEditor.value);
      if (!parsedPolicy || typeof parsedPolicy !== 'object' || Array.isArray(parsedPolicy)) {
        throw new Error('Policy payload must be a JSON object.');
      }
      const headers = { 'Content-Type': 'application/json' };
      const token = tokenInput.value.trim();
      if (token) headers.Authorization = `Bearer ${token}`;

      const res = await fetch('/api/v1/policy', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          policy: parsedPolicy,
          note: policyNoteInput.value.trim()
        })
      });
      const data = await readJsonSafe(res);
      if (!res.ok) {
        publishStatusBox.className = 'status-banner danger';
        publishStatusBox.textContent = data.error || `HTTP ${res.status}`;
        return;
      }
      delete policyJsonEditor.dataset.dirty;
      renderPolicyPanel(data, currentPublicKeyInfo, null);
      refreshSummary();
      publishStatusBox.className = 'status-banner ok';
      publishStatusBox.textContent = `Signed & published policy (${(data.policyHash || '').slice(0, 16)}...)`;
    } catch (err) {
      publishStatusBox.className = 'status-banner danger';
      publishStatusBox.textContent = `Publish error: ${err.message}`;
    }
  });

  if (publishLockdownBtn) {
    publishLockdownBtn.addEventListener('click', async () => {
      publishStatusBox.hidden = false;
      try {
        let basePolicy = {};
        try {
          const parsedBase = JSON.parse(policyJsonEditor.value || '{}');
          basePolicy = (parsedBase && typeof parsedBase === 'object' && !Array.isArray(parsedBase)) ? parsedBase : {};
        } catch {
          basePolicy = {};
        }
        const lockdownPolicy = Object.assign({}, basePolicy, {
          strictLockdownMode: true,
          webRtcPolicyMode: 'disable_non_proxied_udp',
          cspMode: 'strict',
          referrerSanitizeMode: 'strict_all_strip',
          dlpEnforcementMode: 'block'
        });
        const headers = { 'Content-Type': 'application/json' };
        const token = tokenInput.value.trim();
        if (token) headers.Authorization = `Bearer ${token}`;

        const res = await fetch('/api/v1/policy', {
          method: 'POST',
          headers,
          body: JSON.stringify({
            policy: lockdownPolicy,
            note: policyNoteInput.value.trim() || 'Emergency Zero-Trust Fleet Lockdown'
          })
        });
        const data = await readJsonSafe(res);
        if (!res.ok) {
          publishStatusBox.className = 'status-banner danger';
          publishStatusBox.textContent = data.error || `HTTP ${res.status}`;
          return;
        }
        delete policyJsonEditor.dataset.dirty;
        renderPolicyPanel(data, currentPublicKeyInfo, null);
        refreshSummary();
        publishStatusBox.className = 'status-banner ok';
        publishStatusBox.textContent = `Published ECDSA-signed Lockdown policy (${(data.policyHash || '').slice(0, 16)}...)`;
      } catch (err) {
        publishStatusBox.className = 'status-banner danger';
        publishStatusBox.textContent = `Lockdown publish error: ${err.message}`;
      }
    });
  }

  downloadSignedPolicyBtn.addEventListener('click', () => {
    if (!currentSignedPolicy) return;
    const blob = new Blob([JSON.stringify(currentSignedPolicy, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `browseclean-signed-policy-${currentSignedPolicy.attestation?.keyId || 'fleet'}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  });

  refreshBtn.addEventListener('click', refreshSummary);
  refreshSummary();
  setInterval(refreshSummary, 15000);
})();
