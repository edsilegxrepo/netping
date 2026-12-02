/**
 * @file xss-security.spec.ts
 *
 * Objectives:
 *   End-to-end Playwright security verification covering DOM XSS neutralization in
 *   telemetry rendering, self-contained `/docs` asset serving with strict HTTP
 *   security headers, export path-traversal sandboxing, and method enforcement.
 *
 * Core Components:
 *   - `test.describe('Phase 0 XSS Neutralization & Security Headers')`:
 *     Lifecycle-managed suite running against an authenticated `ManagedServer`.
 *
 * Functionality & Data Flow:
 *   Tests authenticate via `#authModal`, intercept `/api/v1/stream*` with Playwright
 *   route mocking to inject crafted `<img onerror>` / `<script>` payloads into live
 *   SSE events, inspect rendered DOM tables/legends/canvas tooltips, verify `/docs`
 *   network isolation and headers, and test `#exportModal` + `/api/v1/reset` guards.
 *
 * Test Strategy:
 *   - Mocks & Fixtures: Uses `page.route` on `/api/v1/stream*` to deterministically
 *     deliver multi-target SSE events containing HTML/JS injection payloads alongside
 *     a benign target, while backend HTTP/auth/export checks hit the real server.
 *   - Key Assertions: Zero `dialog` alerts and `window.__xssExecuted === undefined`,
 *     zero injected `<img>`/`<script>` nodes in `#logTableBody`, `#fleetTableBody`,
 *     `#chartLegend`, and `#chartTooltip` (all payloads escaped as visible text);
 *     `/docs` enforces 401 when unauthenticated, returns `nosniff`, `X-Frame-Options`,
 *     and `Content-Security-Policy`, and makes zero external/CDN network requests.
 *   - Edge & Failure Cases: Path traversal (`../escape.json`) inside `#exportModal`
 *     returns a 403 sandbox toast without closing the modal, and `GET /api/v1/reset`
 *     is rejected with 405 Method Not Allowed while `POST /api/v1/reset` succeeds.
 */

import { expect, test } from '@playwright/test';
import { ManagedServer, startNetpingTriggerServer } from './helpers';

// ==================================================
// XSS Neutralization & Security Headers E2E Suite
// ==================================================

test.describe('Phase 0 XSS Neutralization & Security Headers', () => {
  let srv: ManagedServer;

  // Spin up an authenticated server before each security test for isolated state.
  test.beforeEach(async () => {
    srv = await startNetpingTriggerServer({ enableAuth: true });
  });

  test.afterEach(async () => {
    if (srv) {
      await srv.stop();
    }
  });

  // ==================================================
  // 1. SSE Payload XSS Neutralization (DOM & Tooltip)
  // ==================================================

  test('renders malicious HTML/JS probe diagnostics as safe text with zero script execution', async ({ page, request }) => {
    let dialogFired = false;
    page.on('dialog', async (d) => {
      dialogFired = true;
      await d.dismiss();
    });

    await page.goto(srv.baseURL);
    await page.fill('#authTokenInput', srv.token);
    await page.click('#authSubmitBtn');
    await expect(page.locator('#authModal')).toBeHidden();

    // Intercept SSE telemetry stream so crafted HTML/JS payloads hit BOTH #logTableBody and multi-target #fleetTableBody + #chartLegend.
    const xssPayload = `<img src=x onerror="window.__xssExecuted=1"><script>window.__xssExecuted=2</script>`;
    await page.route('**/api/v1/stream*', async (route) => {
      const ev1 = JSON.stringify({
        timestamp: '12:00:00',
        sequence: 1,
        success: false,
        rtt: 10.5,
        target: `${xssPayload}:80`,
        hostname: xssPayload,
        ip: '127.0.0.1',
        port: 80,
        protocol: 'HTTP',
        diagnostics: xssPayload,
        error: xssPayload,
        total_sent: 1,
        total_success: 0,
        total_failed: 1,
        packet_loss: 100,
      });
      const ev2 = JSON.stringify({
        timestamp: '12:00:01',
        sequence: 2,
        success: true,
        rtt: 4.2,
        target: `127.0.0.1:${srv.targetPort}`,
        hostname: '127.0.0.1',
        ip: '127.0.0.1',
        port: srv.targetPort,
        protocol: 'TCP',
        diagnostics: 'OK',
        total_sent: 1,
        total_success: 1,
        total_failed: 0,
        packet_loss: 0,
      });
      await route.fulfill({
        status: 200,
        headers: {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
        },
        body: `data: ${ev1}\n\ndata: ${ev2}\n\n`,
      });
    });

    await page.reload();
    await expect(page.locator('#logTableBody')).toContainText('<img src=x');
    await expect(page.locator('#fleetTableBody')).toContainText('<img src=x');
    await expect(page.locator('#fleetTableBody')).toContainText(`127.0.0.1:${srv.targetPort}`);

    // Verify zero XSS globals were executed and zero unexpected <img>/<script> nodes entered #logTableBody, #fleetTableBody, or #chartLegend.
    const executed = await page.evaluate(() => (window as unknown as Record<string, unknown>).__xssExecuted);
    expect(executed).toBeUndefined();
    expect(dialogFired).toBe(false);

    const injectedNodes = await page
      .locator('#logTableBody img, #logTableBody script, #fleetTableBody img, #fleetTableBody script, #chartLegend img, #chartLegend script')
      .count();
    expect(injectedNodes).toBe(0);

    // Hover the rightmost data column on #rttChart to trigger #chartTooltip rendering with XSS diagnostics.
    const chartCanvas = page.locator('#rttChart');
    await chartCanvas.scrollIntoViewIfNeeded();
    const dims = await chartCanvas.evaluate((el) => {
      const c = el as HTMLCanvasElement;
      const r = c.getBoundingClientRect();
      return { w: c.width, cssW: r.width, cssH: r.height };
    });
    const hoverX = Math.max(60, Math.min(dims.cssW - 5, ((dims.w - 11) / dims.w) * dims.cssW));
    await chartCanvas.hover({ position: { x: Math.floor(hoverX), y: Math.floor(dims.cssH / 2) } });
    const tooltip = page.locator('#chartTooltip');
    await expect(tooltip).toBeVisible();
    await expect(tooltip).toContainText('<img src=x');
    expect(await tooltip.locator('img, script').count()).toBe(0);
    expect(await page.evaluate(() => (window as unknown as Record<string, unknown>).__xssExecuted)).toBeUndefined();
  });

  // ==================================================
  // 2. Self-Contained /docs & HTTP Security Headers
  // ==================================================

  test('/docs is self-contained with zero external network requests and strict security headers', async ({ page, request }) => {
    // When auth is enabled, unauthenticated /docs must be rejected with 401.
    const unauthResp = await request.get(`${srv.baseURL}/docs`);
    expect(unauthResp.status()).toBe(401);

    const resp = await request.get(`${srv.baseURL}/docs`, {
      headers: { Authorization: `Bearer ${srv.token}` },
    });
    expect(resp.status()).toBe(200);
    const headers = resp.headers();
    expect(headers['x-content-type-options']).toBe('nosniff');
    expect(['DENY', 'SAMEORIGIN']).toContain(headers['x-frame-options']);
    expect(headers['content-security-policy']).toBeTruthy();

    const body = await resp.text();
    expect(body).not.toContain('unpkg.com');

    // Unlock in browser so session cookie authorizes navigating to /docs directly.
    await page.goto(srv.baseURL);
    await page.fill('#authTokenInput', srv.token);
    await page.click('#authSubmitBtn');
    await expect(page.locator('#authModal')).toBeHidden();

    const externalURLs: string[] = [];
    page.on('request', (req) => {
      const u = req.url();
      if (!u.startsWith(srv.baseURL) && !u.startsWith('data:') && !u.startsWith('blob:')) {
        externalURLs.push(u);
      }
    });

    await page.goto(`${srv.baseURL}/docs`);
    await expect(page.locator('body')).toContainText('netping');
    expect(externalURLs).toEqual([]);
  });

  // ==================================================
  // 3. Export Sandbox Traversal & POST-Only Reset Guard
  // ==================================================

  test('rejects path traversal inside #exportModal and enforces POST-only telemetry reset', async ({ page, request }) => {
    await page.goto(srv.baseURL);
    await page.fill('#authTokenInput', srv.token);
    await page.click('#authSubmitBtn');
    await expect(page.locator('#authModal')).toBeHidden();

    // 1. GET /api/v1/reset must fail with 405 Method Not Allowed.
    const getResetResp = await request.get(`${srv.baseURL}/api/v1/reset`, {
      headers: { Authorization: `Bearer ${srv.token}` },
    });
    expect(getResetResp.status()).toBe(405);

    // 2. Opening Export modal and submitting ../escape.json triggers 403 sandbox toast inside #exportModal flow.
    await page.click('.table-header button.btn-primary:has-text("Export")');
    await expect(page.locator('#exportModal')).toBeVisible();
    await page.fill('#exportFilePath', '../escape.json');
    await page.click('button:has-text("Save on Host")');
    await expect(page.locator('#toast')).toBeVisible();
    await expect(page.locator('#toast')).toContainText('Export failed');
    await expect(page.locator('#exportModal')).toBeVisible();
    await page.click('#exportModal .modal-close');

    // 3. Reset action dispatches POST /api/v1/reset and confirms via toast.
    await page.click('#btnActionMenu');
    const resetReqPromise = page.waitForResponse(
      (res) => res.url().includes('/api/v1/reset') && res.request().method() === 'POST'
    );
    await page.click('button:has-text("Reset Telemetry Session")');
    const resetResp = await resetReqPromise;
    expect(resetResp.status()).toBe(200);
    await expect(page.locator('#toast')).toContainText('reset');
  });
});
