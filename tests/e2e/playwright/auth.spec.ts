import { expect, test } from '@playwright/test';
import { ManagedServer, startNetpingTriggerServer } from './helpers';

test.describe('Phase 0 ctop-Style Authentication UI & Session Security', () => {
  let srv: ManagedServer;

  test.beforeEach(async () => {
    srv = await startNetpingTriggerServer({ enableAuth: true });
  });

  test.afterEach(async () => {
    if (srv) {
      await srv.stop();
    }
  });

  test('gates unauthenticated dashboard with #authModal, authenticates with HttpOnly cookie, unlocks SSE telemetry, and locks on logout', async ({ page, request }) => {
    // 1. Direct API endpoints must reject unauthenticated browser requests with 401.
    const unauthMetrics = await request.get(`${srv.baseURL}/api/v1/metrics`);
    expect(unauthMetrics.status()).toBe(401);
    const unauthStream = await request.get(`${srv.baseURL}/api/v1/stream`);
    expect(unauthStream.status()).toBe(401);

    // 2. Loading the dashboard displays the ctop-aligned Security Guard modal with zero unauthenticated SSE/metrics calls.
    const lockedProtectedRequests: string[] = [];
    const onReq = (req: { url: () => string }) => {
      const u = req.url();
      if (u.includes('/api/v1/stream') || u.includes('/api/v1/metrics')) {
        lockedProtectedRequests.push(u);
      }
    };
    page.on('request', onReq);
    await page.goto(srv.baseURL);
    const authModal = page.locator('#authModal');
    await expect(authModal).toBeVisible();
    await expect(page.locator('#logoutBtn')).toBeHidden();
    expect(lockedProtectedRequests).toEqual([]);
    page.off('request', onReq);

    // 3. Invalid token stays locked and reveals error banner.
    await page.fill('#authTokenInput', 'invalid-token-attempt');
    await page.click('#authSubmitBtn');
    await expect(page.locator('#authErrorMsg')).toBeVisible();
    await expect(authModal).toBeVisible();

    // 4. Valid 64+ char token from --token-file unlocks the UI & sets HttpOnly SameSite=Strict cookie.
    await page.fill('#authTokenInput', srv.token);
    await page.click('#authSubmitBtn');
    await expect(authModal).toBeHidden();
    await expect(page.locator('#logoutBtn')).toBeVisible();

    // Verify raw session ID / token is NOT exposed to client-side document.cookie JS!
    const jsCookies = await page.evaluate(() => document.cookie);
    expect(jsCookies).not.toContain('netping_session');

    // Verify actual HttpOnly + SameSite=Strict attributes in browser context cookie jar.
    const browserCookies = await page.context().cookies();
    const sessionCookie = browserCookies.find((c) => c.name === 'netping_session');
    expect(sessionCookie).toBeDefined();
    expect(sessionCookie?.httpOnly).toBe(true);
    expect(sessionCookie?.sameSite).toBe('Strict');

    // 5. Trigger a live probe over REST with bearer token and confirm live telemetry updates UI.
    const trigResp = await request.post(`${srv.baseURL}/api/v1/trigger`, {
      headers: {
        Authorization: `Bearer ${srv.token}`,
        'Content-Type': 'application/json',
      },
      data: {
        host: '127.0.0.1',
        port: srv.targetPort,
        protocol: 'tcp',
        timeout: '1s',
        broadcast: true,
      },
    });
    expect(trigResp.status()).toBe(200);
    await expect(page.locator('#logTableBody')).toContainText(`127.0.0.1:${srv.targetPort}`);
    await expect(page.locator('#targetBadge')).toContainText(`127.0.0.1:${srv.targetPort}`);

    // 6. Reload stays authenticated while HttpOnly session cookie is active.
    await page.reload();
    await expect(authModal).toBeHidden();
    await expect(page.locator('#logoutBtn')).toBeVisible();

    // 7. Clicking Lock (#logoutBtn) revokes server session, clears cookie, and re-locks UI.
    await page.click('#logoutBtn');
    await expect(authModal).toBeVisible();
    await expect(page.locator('#logoutBtn')).toBeHidden();

    // Reloading after logout still requires authentication.
    await page.reload();
    await expect(authModal).toBeVisible();
  });

  test('rate-limits repeated invalid login attempts with 429', async ({ request }) => {
    let sawRateLimit = false;
    for (let i = 0; i < 8; i++) {
      const resp = await request.post(`${srv.baseURL}/api/v1/auth/login`, {
        data: { token: 'wrong-token-' + i },
      });
      if (resp.status() === 429) {
        sawRateLimit = true;
        break;
      }
      expect(resp.status()).toBe(401);
    }
    expect(sawRateLimit).toBe(true);
  });

  test('rejects URL ?token= / ?auth= query tokens with 401 and auto-locks on accelerated --session-timeout', async ({ browser, request }) => {
    // 1. Query-string credentials must be rejected across UI and API routes (Zero-Leak policy).
    const qRootResp = await request.get(`${srv.baseURL}/?token=${encodeURIComponent(srv.token)}`);
    expect(qRootResp.status()).toBe(401);
    const qTokenResp = await request.get(`${srv.baseURL}/api/v1/metrics?token=${encodeURIComponent(srv.token)}`);
    expect(qTokenResp.status()).toBe(401);
    const qAuthResp = await request.get(`${srv.baseURL}/api/v1/auth/status?auth=${encodeURIComponent(srv.token)}`);
    expect(qAuthResp.status()).toBe(401);

    // 2. Spin up a short-lived server with --session-timeout 2 to verify automatic idle lock.
    await srv.stop();
    srv = await startNetpingTriggerServer({ enableAuth: true, sessionTimeoutSec: 2 });

    const page = await browser.newPage();
    try {
      await page.goto(srv.baseURL);
      await expect(page.locator('#authModal')).toBeVisible();

      await page.fill('#authTokenInput', srv.token);
      await page.click('#authSubmitBtn');
      await expect(page.locator('#authModal')).toBeHidden();
      await expect(page.locator('#logoutBtn')).toBeVisible();

      // Leave page idle past the 2s session timeout and assert UI re-locks automatically.
      await expect(page.locator('#authModal')).toBeVisible({ timeout: 8_000 });
      await expect(page.locator('#statusText')).toHaveText('LOCKED');
      await expect(page.locator('#logoutBtn')).toBeHidden();
    } finally {
      await page.close();
    }
  });

  test('enforces Secure cookie, auth unlock, and live SSE telemetry over HTTPS TLS (--web-tls-cert / --web-tls-key)', async ({ browser }) => {
    await srv.stop();
    srv = await startNetpingTriggerServer({ enableAuth: true, enableTLS: true });

    const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
    const page = await ctx.newPage();
    try {
      await page.goto(srv.baseURL);
      await expect(page.locator('#authModal')).toBeVisible();

      await page.fill('#authTokenInput', srv.token);
      await page.click('#authSubmitBtn');
      await expect(page.locator('#authModal')).toBeHidden();
      await expect(page.locator('#statusText')).toHaveText('LIVE MONITORING');

      const cookies = await ctx.cookies();
      const sessionCookie = cookies.find((c) => c.name === 'netping_session');
      expect(sessionCookie).toBeDefined();
      expect(sessionCookie?.httpOnly).toBe(true);
      expect(sessionCookie?.sameSite).toBe('Strict');
      expect(sessionCookie?.secure).toBe(true);

      const trigResp = await ctx.request.post(`${srv.baseURL}/api/v1/trigger`, {
        headers: {
          Authorization: `Bearer ${srv.token}`,
          'Content-Type': 'application/json',
        },
        data: {
          host: '127.0.0.1',
          port: srv.targetPort,
          protocol: 'tcp',
          timeout: '1s',
          broadcast: true,
        },
      });
      expect(trigResp.status()).toBe(200);
      await expect(page.locator('#logTableBody')).toContainText(`127.0.0.1:${srv.targetPort}`);
    } finally {
      await ctx.close();
    }
  });
});
