/**
 * @file dashboard.spec.ts
 *
 * Objectives:
 *   End-to-end Playwright verification of the netping Web Dashboard's core UX,
 *   real-time telemetry visualization, multi-target fleet transitions, exports,
 *   and reverse-proxy URL prefix routing.
 *
 * Core Components:
 *   - `test.describe('Phase 3 Core Dashboard UX, Canvas & Reverse Proxy E2E')`:
 *     Exercises single-target KPIs, canvas chart interactions, multi-target fleet
 *     summary tables, export downloads, and `--url-prefix` subpath routing.
 *
 * Functionality & Data Flow:
 *   Starts an unauthenticated `netping --trigger-mode` instance (and a secondary
 *   local TCP echo target for fleet tests), triggers live TCP probes via
 *   `POST /api/v1/trigger` with `broadcast: true`, and validates DOM/canvas updates
 *   delivered over the `/api/v1/stream` SSE pipeline.
 *
 * Test Strategy:
 *   - Fixtures & Isolation: Uses `startNetpingTriggerServer({ enableAuth: false })`
 *     plus `startEchoTCPTarget()` for deterministic multi-target fleet creation,
 *     with unconditional `afterEach` cleanup.
 *   - Key Assertions: Single-target KPI card updates (`#singleKpiGrid`, `#kpiLoss`),
 *     latency breakdown mode toggling (Curves, Bars, Stacked %), canvas drag-zoom and
 *     `#btnResetZoom`, auto-transition to `#fleetSummaryContainer` on a second target,
 *     live `#streamFilterInput` filtering, JSON & PNG file download verification,
 *     SSE `DISCONNECTED` badge state on server shutdown, and `/probe` reverse-proxy
 *     routing for `/api/openapi.json` and `/probe/docs`.
 *   - Edge & Failure Cases: Verifies server termination mid-stream cleanly transitions
 *     `#statusText` and `#statusIndicator` to the disconnected state.
 */

import { expect, test } from '@playwright/test';
import * as fs from 'fs';
import { ManagedServer, startEchoTCPTarget, startNetpingTriggerServer } from './helpers';

// ==================================================
// Core Dashboard UX & Reverse Proxy E2E Suite
// ==================================================

test.describe('Phase 3 Core Dashboard UX, Canvas & Reverse Proxy E2E', () => {
  let srv: ManagedServer;
  let extraTarget: { port: number; close: () => Promise<void> } | null = null;

  // Ensure both the secondary echo target and managed server are released even on failure.
  test.afterEach(async () => {
    if (extraTarget) {
      await extraTarget.close();
      extraTarget = null;
    }
    if (srv) {
      await srv.stop();
    }
  });

  // ==================================================
  // 1. KPIs, Chart Modes, Fleet Transition & Exports
  // ==================================================

  test('KPI cards, fleet table transitions, stream filter, latency modes, zoom, exports, and SSE disconnect badge', async ({ page, request }) => {
    srv = await startNetpingTriggerServer({ enableAuth: false });
    extraTarget = await startEchoTCPTarget();

    await page.goto(srv.baseURL);
    await expect(page.locator('#statusText')).toHaveText('LIVE MONITORING');

    const triggerProbe = async (host: string, port: number) => {
      const resp = await request.post(`${srv.baseURL}/api/v1/trigger`, {
        headers: { 'Content-Type': 'application/json' },
        data: {
          host,
          port,
          protocol: 'tcp',
          timeout: '1s',
          broadcast: true,
        },
      });
      expect(resp.status()).toBe(200);
    };

    // 1. Single-target probes update KPI cards and single badges.
    for (let i = 0; i < 4; i++) {
      await triggerProbe('127.0.0.1', srv.targetPort);
    }

    await expect(page.locator('#singleKpiGrid')).toBeVisible();
    await expect(page.locator('#fleetSummaryContainer')).toBeHidden();
    await expect(page.locator('#targetBadge')).toContainText(`127.0.0.1:${srv.targetPort}`);
    await expect(page.locator('#protoBadge')).toHaveText('TCP');
    await expect(page.locator('#kpiTotalProbes')).toContainText('Total Probes: 4');
    await expect(page.locator('#kpiCurrentRTT')).toContainText('ms');
    await expect(page.locator('#kpiLoss')).toHaveText('0.0%');

    // 2. Toggle Latency Breakdown modes (Curves, Bars, Stacked %) and verify UI updates.
    await page.click('#btnToggleLatencyComp');
    await expect(page.locator('#latencyModeSelector')).toBeVisible();
    await expect(page.locator('#chartLegend')).toContainText('DNS');
    await expect(page.locator('#chartLegend')).toContainText('Total');

    await page.click('#btnLatModeBars');
    await expect(page.locator('#chartLegend')).not.toContainText('Total');

    await page.click('#btnLatModeStacked');
    await expect(page.locator('#chartLegend')).toContainText('Server');

    await page.click('#btnLatModeCurves');
    await expect(page.locator('#chartLegend')).toContainText('Total');
    await page.click('#btnToggleLatencyComp');

    // 3. Chart drag zoom + Reset Zoom button.
    const canvas = page.locator('#rttChart');
    const box = await canvas.boundingBox();
    expect(box).not.toBeNull();
    if (box) {
      const startX = box.x + 120;
      const endX = box.x + Math.min(360, box.width - 40);
      const midY = box.y + box.height / 2;
      await page.mouse.move(startX, midY);
      await page.mouse.down();
      await page.mouse.move(endX, midY, { steps: 6 });
      await page.mouse.up();
    }
    const resetZoomBtn = page.locator('#btnResetZoom');
    await expect(resetZoomBtn).toBeVisible();
    await resetZoomBtn.click();
    await expect(resetZoomBtn).toBeHidden();

    // 4. Trigger 2nd target -> auto-transitions into Multi-Target Fleet Summary UI.
    await triggerProbe('127.0.0.1', extraTarget.port);
    await expect(page.locator('#singleKpiGrid')).toBeHidden();
    await expect(page.locator('#fleetSummaryContainer')).toBeVisible();
    await expect(page.locator('#fleetAggregateBar')).toBeVisible();
    await expect(page.locator('#fleetTargetCountBadge')).toHaveText('Targets: 2');
    await expect(page.locator('#fleetTableBody tr')).toHaveCount(2);

    // 5. Live stream filter narrows and clears rows cleanly.
    const visibleRows = page.locator('#logTableBody tr:visible');
    await expect(visibleRows).toHaveCount(5);
    await page.fill('#streamFilterInput', String(extraTarget.port));
    await expect(visibleRows).toHaveCount(1);
    await expect(visibleRows.first()).toContainText(`127.0.0.1:${extraTarget.port}`);
    await page.click('#streamFilterClear');
    await expect(visibleRows).toHaveCount(5);

    // 6. Client JSON export via Export modal triggers real GET /api/v1/export download.
    await page.click('.table-header button.btn-primary:has-text("Export")');
    await expect(page.locator('#exportModal')).toBeVisible();
    const jsonDownloadPromise = page.waitForEvent('download');
    await page.click('button:has-text("Download [Enter]")');
    const jsonDownload = await jsonDownloadPromise;
    expect(jsonDownload.suggestedFilename()).toMatch(/\.json$/);
    const jsonPath = await jsonDownload.path();
    expect(jsonPath).toBeTruthy();
    if (jsonPath) {
      expect(fs.statSync(jsonPath).size).toBeGreaterThan(20);
    }

    // 7. Export Graph as PNG via Actions dropdown uses shared renderChartOnContext().
    await page.click('#btnActionMenu');
    const pngDownloadPromise = page.waitForEvent('download');
    await page.click('#menuItemExportPng');
    const pngDownload = await pngDownloadPromise;
    expect(pngDownload.suggestedFilename()).toMatch(/^netping-telemetry-snapshot-.*\.png$/);
    const pngPath = await pngDownload.path();
    expect(pngPath).toBeTruthy();
    if (pngPath) {
      expect(fs.statSync(pngPath).size).toBeGreaterThan(1000);
    }

    // 8. Stopping the server triggers evtSource.onerror -> DISCONNECTED badge state.
    await srv.stop();
    await expect(page.locator('#statusText')).toHaveText('DISCONNECTED');
    await expect(page.locator('#statusIndicator')).toHaveClass(/disconnected/);
  });

  // ==================================================
  // 2. Reverse Proxy Subpath (--url-prefix) & OpenAPI
  // ==================================================

  test('supports reverse proxy --url-prefix /probe with OpenAPI spec & API Specs modal', async ({ page, request }) => {
    srv = await startNetpingTriggerServer({
      enableAuth: false,
      urlPrefix: '/probe',
    });

    await page.goto(`${srv.baseURL}/`);
    await expect(page.locator('#statusText')).toHaveText('LIVE MONITORING');

    const trigResp = await request.post(`${srv.baseURL}/api/v1/trigger`, {
      headers: { 'Content-Type': 'application/json' },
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

    const openapiResp = await request.get(`${srv.baseURL}/api/openapi.json`);
    expect(openapiResp.status()).toBe(200);
    const spec = await openapiResp.json();
    expect(spec.openapi).toBe('3.0.3');

    await page.click('.table-header button.btn-api:has-text("API Specs")');
    await expect(page.locator('#apiSpecsModal')).toBeVisible();
    await expect(page.locator('#apiDocsFrame')).toHaveAttribute('src', '/probe/docs');
  });
});
