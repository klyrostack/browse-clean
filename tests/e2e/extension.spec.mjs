import { test, expect, chromium } from '@playwright/test';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createFleetConsoleServer } from '../../fleet-console/server.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

function startFixtureServer() {
  let receivedHeaders = {};
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    if (url.pathname === '/echo-headers') {
      receivedHeaders = req.headers;
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*'
      });
      res.end(JSON.stringify({ referer: req.headers.referer || null }));
      return;
    }

    if (url.pathname === '/api/chat') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<!DOCTYPE html>
      <html>
        <head><title>BrowseClean E2E Fixture</title></head>
        <body>
          <div id="onetrust-consent-sdk">Cookie Banner</div>
          <p id="article">Enterprise content</p>
          <textarea id="promptInput"></textarea>
        </body>
      </html>`);
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        port: addr.port,
        getLastHeaders: () => receivedHeaders,
        close: () => new Promise((r) => server.close(r))
      });
    });
  });
}

test.describe('BrowseClean MV3 Extension E2E', () => {
  let userDataDir;
  let context;
  let extensionId;
  let server;

  test.beforeAll(async () => {
    server = await startFixtureServer();
    userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'browseclean-e2e-'));
    context = await chromium.launchPersistentContext(userDataDir, {
      channel: 'chromium',
      headless: process.env.HEADLESS !== '0',
      args: [
        `--disable-extensions-except=${REPO_ROOT}`,
        `--load-extension=${REPO_ROOT}`,
        '--no-sandbox'
      ]
    });

    let [serviceWorker] = context.serviceWorkers();
    if (!serviceWorker) {
      serviceWorker = await context.waitForEvent('serviceworker', { timeout: 15_000 });
    }
    extensionId = new URL(serviceWorker.url()).host;

    // Wait until dynamic DNR rules are compiled on initial extension install
    await expect.poll(async () => {
      return serviceWorker.evaluate(() => new Promise((r) => globalThis.chrome.declarativeNetRequest.getDynamicRules((rules) => r(rules.length))));
    }, { timeout: 10_000 }).toBeGreaterThanOrEqual(13);
  });

  test.afterAll(async () => {
    if (context) await context.close();
    if (server) await server.close();
    if (userDataDir) fs.rmSync(userDataDir, { recursive: true, force: true });
  });

  test('options and popup pages render cleanly without uncaught errors', async () => {
    const errors = [];
    const page = await context.newPage();
    page.on('pageerror', (err) => errors.push(err.message));

    await page.goto(`chrome-extension://${extensionId}/options.html`, { waitUntil: 'domcontentloaded' });
    await expect(page.locator('#opt-anti-clickjacking')).toBeAttached();
    await expect(page.locator('#opt-link-safety')).toBeChecked();
    await expect(page.locator('#opt-anti-fingerprint')).toBeAttached();
    await expect(page.locator('#opt-sensor-lockdown')).toBeAttached();
    await page.locator('.nav-link[data-tab="backup"]').click();
    await expect(page.locator('#runPostureCheckBtn')).toBeVisible();
    await page.locator('#runPostureCheckBtn').click();
    await expect(page.locator('#postureResultBox')).toBeVisible();

    await page.goto(`chrome-extension://${extensionId}/popup.html`, { waitUntil: 'domcontentloaded' });
    await expect(page.locator('body')).toContainText('BrowseClean');
    expect(errors).toEqual([]);
    await page.close();
  });

  test('declarativeNetRequest blocks skimmer requests and enforces cross-origin Referer stripping + CSP', async () => {
    const page = await context.newPage();
    await page.goto(`http://127.0.0.1:${server.port}/fixture`, { waitUntil: 'domcontentloaded' });

    const headersRes = await page.evaluate(async (port) => {
      const resp = await fetch(`http://localhost:${port}/echo-headers`);
      return resp.json();
    }, server.port);
    expect(headersRes.referer).toBeNull();

    const dnrBlockResult = await page.evaluate(async () => {
      try {
        await fetch('https://static.hotjar.com/c/hotjar-123.js');
        return 'allowed';
      } catch {
        return 'blocked';
      }
    });
    expect(dnrBlockResult).toBe('blocked');
    await page.close();
  });

  test('MAIN-world Shadow-AI DLP blocks outbound secret fetch and logs audit entry', async () => {
    const page = await context.newPage();
    await page.goto(`http://127.0.0.1:${server.port}/fixture`, { waitUntil: 'domcontentloaded' });

    const fetchOutcome = await page.evaluate(async (port) => {
      const secretSample = ['sk', 'proj', 'abcdefghijklmnopqrstuvwxyz123456'].join('-');
      try {
        await fetch(`http://127.0.0.1:${port}/api/chat`, {
          method: 'POST',
          body: JSON.stringify({ prompt: secretSample })
        });
        return 'sent';
      } catch (err) {
        return err.message;
      }
    }, server.port);
    expect(fetchOutcome).toMatch(/BrowseClean DLP blocked/);

    await page.goto(`chrome-extension://${extensionId}/options.html`, { waitUntil: 'domcontentloaded' });
    await expect(page.locator('#opt-anti-clickjacking')).toBeAttached();
    await expect(page.locator('#opt-link-safety')).toBeChecked();
    await expect(page.locator('#opt-anti-fingerprint')).toBeAttached();
    await expect(page.locator('#opt-sensor-lockdown')).toBeAttached();
    await page.locator('.nav-link[data-tab="backup"]').click();
    await page.locator('#auditDnrBtn').click();
    await expect(page.locator('#dnrAuditResultBox')).toContainText('Declarative Net Request Engine Verified');
    await page.close();
  });

  test('Options UI pulls and cryptographically verifies ECDSA P-256 signed policy from live Fleet Console', async () => {
    const fleetApp = createFleetConsoleServer();
    const addr = await fleetApp.listen(0, '127.0.0.1');
    const fleetBaseUrl = `http://127.0.0.1:${addr.port}`;
    const page = await context.newPage();

    try {
      const pkRes = await fetch(`${fleetBaseUrl}/api/v1/policy/public-key`);
      const pkInfo = await pkRes.json();

      await page.goto(`chrome-extension://${extensionId}/options.html`, { waitUntil: 'domcontentloaded' });
      await page.locator('.nav-link[data-tab="backup"]').click();

      await expect(page.locator('#syncFleetPolicyNowBtn')).toBeVisible();
      await page.locator('#opt-fleet-policy-url').fill(`${fleetBaseUrl}/api/v1/policy`);
      await page.locator('#opt-fleet-policy-jwk').fill(JSON.stringify(pkInfo.publicKeyJwk));
      await page.locator('#syncFleetPolicyNowBtn').click();

      await expect(page.locator('#fleetPolicySyncAlertBox')).toContainText('Signed Fleet Policy Verified & Applied:');
      await expect(page.locator('#fleetSyncStatusVal')).toContainText('Verified');
    } finally {
      await page.close();
      await fleetApp.close();
    }
  });

  test('Zero-Trust Lockdown engages Risky Download DNR rule #2301 and locks Popup download toggle', async () => {
    const page = await context.newPage();
    try {
      await page.goto(`chrome-extension://${extensionId}/options.html`, { waitUntil: 'domcontentloaded' });
      await page.locator('.nav-link[data-tab="backup"]').click();
      await expect(page.locator('#toggleLockdownBtn')).toBeVisible();

      await page.locator('#toggleLockdownBtn').click();
      await expect(page.locator('#lockdownStatusVal')).toContainText('LOCKDOWN');

      await page.locator('#auditDnrBtn').click();
      await expect(page.locator('#dnrAuditResultBox')).toContainText('Rule #2301 (Risky Download Guard)');
      await expect(page.locator('#dnrAuditResultBox')).toContainText('Rule #2401 (Anti-Clickjacking Frame Shield)');
      await expect(page.locator('#dnrAuditResultBox')).toContainText('Rule #2501 (Anti-Fingerprinting Beacon Block)');
      await expect(page.locator('#dnrAuditResultBox')).toContainText('Rule #2601 (Permissions-Policy Sensor Lockdown)');

      const popupPage = await context.newPage();
      await popupPage.goto(`chrome-extension://${extensionId}/popup.html`, { waitUntil: 'domcontentloaded' });
      await expect(popupPage.locator('#lockdownBanner')).toBeVisible();
      await expect(popupPage.locator('#toggleRiskyDownloads')).toBeDisabled();
      await expect(popupPage.locator('#toggleRiskyDownloads')).toBeChecked();
      await expect(popupPage.locator('#toggleFingerprintShield')).toBeDisabled();
      await expect(popupPage.locator('#toggleFingerprintShield')).toBeChecked();
      await expect(popupPage.locator('#toggleSensorLockdown')).toBeDisabled();
      await expect(popupPage.locator('#toggleSensorLockdown')).toBeChecked();
      await popupPage.close();

      await page.locator('#toggleLockdownBtn').click();
      await expect(page.locator('#lockdownStatusVal')).toContainText('Standard');
    } finally {
      await page.close();
    }
  });
});
