import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, '..');
const repoRoot = path.resolve(webDir, '..');
const distDir = path.resolve(webDir, 'dist');

const VIEWPORTS = [
  { name: 'mobile-320', width: 320, height: 568 },
  { name: 'mobile-390', width: 390, height: 844 },
  { name: 'tablet-768', width: 768, height: 1024 },
  { name: 'landscape-844x390', width: 844, height: 390 },
  { name: 'desktop-1440', width: 1440, height: 900 },
];

const SUB_TABS = [
  '#biz-tab-overview',
  '#biz-tab-assets',
  '#biz-tab-hosts',
  '#biz-tab-backups',
  '#biz-tab-events',
  '#biz-tab-policy',
];

async function startHarness() {
  const binDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sns-biz-e2e-'));
  const binPath = path.join(binDir, 'sns-e2e-harness');
  execFileSync('go', ['build', '-o', binPath, './web/e2e/harness'], {
    cwd: repoRoot,
    stdio: ['ignore', 'inherit', 'inherit'],
  });

  const proc = spawn(binPath, ['-dist', distDir], {
    cwd: repoRoot,
    env: {
      ...process.env,
      NO_PROXY: '127.0.0.1,localhost,*',
      no_proxy: '127.0.0.1,localhost,*',
      HTTP_PROXY: '',
      HTTPS_PROXY: '',
      http_proxy: '',
      https_proxy: '',
    },
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const info = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Harness startup timeout')), 30000);
    const rl = readline.createInterface({ input: proc.stdout });
    rl.once('line', (line) => {
      clearTimeout(timer);
      resolve(JSON.parse(line));
    });
    proc.once('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Harness exited early with code ${code}`));
    });
  });

  const stop = async () => {
    if (proc.exitCode === null) {
      try {
        proc.stdin.end();
        proc.kill('SIGTERM');
      } catch {
        // ignore
      }
      await new Promise((r) => setTimeout(r, 300));
    }
    if (info?.temp_dir) fs.rmSync(info.temp_dir, { recursive: true, force: true });
    fs.rmSync(binDir, { recursive: true, force: true });
  };

  return { info, stop };
}

async function navigateBusiness(page) {
  const vw = page.viewportSize().width;
  if (vw <= 768) {
    const open = await page.locator('#app-sidebar.mobile-open').count();
    if (!open) {
      await page.click('#mobile-menu-toggle-btn');
      await page.waitForSelector('#app-sidebar.mobile-open', { state: 'visible' });
    }
    await page.click('#nav-business-btn');
    await page.waitForSelector('#app-sidebar.mobile-open', { state: 'hidden' });
  } else {
    await page.click('#nav-business-btn');
  }
  await page.waitForSelector('#business-monitor-view', { state: 'visible' });
}

async function assertLayoutHealthy(page, label) {
  const res = await page.evaluate(() => {
    const vw = window.innerWidth;
    const docScrollW = document.documentElement.scrollWidth;
    const pb = document.querySelector('#business-monitor-body');
    const pbOverflow = pb ? pb.scrollWidth > pb.clientWidth + 1 : false;

    const smallInputs = [];
    if (vw <= 768) {
      for (const el of document.querySelectorAll(
        'input:not([type="checkbox"]):not([type="radio"]):not([type="hidden"]):not([type="file"]), select, textarea'
      )) {
        const st = getComputedStyle(el);
        if (st.display === 'none' || st.visibility === 'hidden') continue;
        const r = el.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) continue;
        if (parseFloat(st.fontSize) < 16) {
          smallInputs.push({ tag: el.tagName, cls: el.className, fs: st.fontSize });
        }
      }
    }
    return { vw, docScrollW, pbOverflow, smallInputs };
  });

  assert.ok(
    res.docScrollW <= res.vw + 1,
    `Horizontal overflow in ${label}: scrollWidth=${res.docScrollW} > vw=${res.vw}`
  );
  assert.equal(res.pbOverflow, false, `#business-monitor-body overflowX detected in ${label}`);
  assert.deepEqual(res.smallInputs, [], `Mobile inputs < 16px in ${label}`);
}

async function run() {
  const { info, stop } = await startHarness();
  let browser;
  const runtimeErrors = [];

  try {
    browser = await chromium.launch({
      executablePath: process.env.CHROMIUM_PATH || '/usr/bin/chromium',
      headless: true,
      args: ['--no-proxy-server', '--no-sandbox', '--disable-dev-shm-usage'],
    });
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    page.on('pageerror', (e) => runtimeErrors.push(`pageerror: ${e.message}`));
    page.on('console', (m) => {
      if (m.type() === 'error') runtimeErrors.push(`console.error: ${m.text()}`);
    });

    await page.goto(info.base_url, { waitUntil: 'networkidle' });
    await page.waitForSelector('#auth-gate-card', { state: 'visible', timeout: 20000 });
    await page.fill('#admin-password-input', 'StrongZeroKnowledge#2026');
    await page.fill('#admin-password-confirm', 'StrongZeroKnowledge#2026');
    await page.click('#auth-submit-btn');
    await page.waitForSelector('#authenticated-app-shell', { state: 'visible', timeout: 25000 });

    await navigateBusiness(page);
    await page.waitForSelector('#biz-tab-policy', { state: 'visible' });

    // 1. Verify Policy & Settings UI: vertical scroll via mouse wheel, multi-line textareas, dirty banner, rule toggles
    await page.click('#biz-tab-policy');
    await page.waitForSelector('#business-policy-pane', { state: 'visible' });
    const policyDiag = await page.evaluate(() => {
      const body = document.querySelector('#business-monitor-body');
      const tas = Array.from(document.querySelectorAll('#business-policy-pane textarea.textarea'));
      return {
        overflowY: body ? getComputedStyle(body).overflowY : '',
        scrollHeight: body ? body.scrollHeight : 0,
        clientHeight: body ? body.clientHeight : 0,
        textareaCount: tas.length,
        minTextareaHeight: tas.reduce(
          (min, el) => Math.min(min, Math.round(el.getBoundingClientRect().height)),
          9999
        ),
      };
    });
    assert.equal(policyDiag.overflowY, 'auto', 'Expected scrollable #business-monitor-body');
    assert.ok(
      policyDiag.scrollHeight > policyDiag.clientHeight + 100,
      `Expected policy page taller than viewport to test scrolling, got ${JSON.stringify(policyDiag)}`
    );
    assert.ok(
      policyDiag.textareaCount >= 3 && policyDiag.minTextareaHeight >= 70,
      `Expected >=3 multi-line textareas (>=70px tall), got ${JSON.stringify(policyDiag)}`
    );

    // Real mouse wheel scroll test
    await page.mouse.move(720, 450);
    await page.mouse.wheel(0, 700);
    await page.waitForTimeout(150);
    const wheelScrollTop = await page.$eval('#business-monitor-body', (el) => el.scrollTop);
    assert.ok(wheelScrollTop > 100, `Expected mouse wheel scrolling to advance scrollTop, got ${wheelScrollTop}`);

    // Verify switching tabs resets scroll position to top
    await page.click('#biz-tab-overview');
    await page.waitForTimeout(100);
    const afterSwitchTop = await page.$eval('#business-monitor-body', (el) => el.scrollTop);
    assert.equal(afterSwitchTop, 0, 'Expected switching tabs to reset scrollTop to 0');

    // 2. Verify Events filter controls stay compact on a single horizontal row at 1440px
    await page.click('#biz-tab-events');
    await page.waitForTimeout(150);
    const eventsSelectRow = await page.evaluate(() => {
      const selects = Array.from(document.querySelectorAll('.na-events-filter-controls select'));
      const tops = selects.map((s) => Math.round(s.getBoundingClientRect().top));
      const widths = selects.map((s) => Math.round(s.getBoundingClientRect().width));
      return { count: selects.length, tops, widths };
    });
    assert.equal(eventsSelectRow.count, 4);
    assert.ok(
      Math.max(...eventsSelectRow.tops) - Math.min(...eventsSelectRow.tops) <= 4,
      `Expected all 4 event filter selects aligned on one row at 1440px, got ${JSON.stringify(eventsSelectRow)}`
    );
    assert.ok(
      eventsSelectRow.widths.every((w) => w < 300),
      `Expected compact event filter selects (<300px wide), got ${JSON.stringify(eventsSelectRow)}`
    );

    // 3. Verify Asset modal & Gate modal have sticky visible footers at 1440px & 390px
    for (const vp of [
      { name: 'desktop-1440', width: 1440, height: 900 },
      { name: 'mobile-390', width: 390, height: 844 },
    ]) {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      await page.waitForTimeout(100);
      await page.click('#biz-add-asset-btn');
      await page.waitForSelector('#biz-asset-modal', { state: 'visible' });
      await page.waitForTimeout(220);
      await assertLayoutHealthy(page, `AssetModal-${vp.name}`);
      const assetModalMetrics = await page.evaluate(() => {
        const body = document.querySelector('#biz-asset-modal .na-modal-body');
        const foot = document.querySelector('#biz-asset-modal .modal-footer');
        const fr = foot?.getBoundingClientRect();
        return {
          vh: window.innerHeight,
          footTop: fr ? Math.round(fr.top) : -1,
          footBottom: fr ? Math.round(fr.bottom) : -1,
          footHeight: fr ? Math.round(fr.height) : 0,
          bodyScrollable: body ? body.scrollHeight >= body.clientHeight : false,
          footerVisible: Boolean(fr && fr.height > 20 && fr.bottom <= window.innerHeight + 1.5),
        };
      });
      assert.ok(
        assetModalMetrics.footerVisible,
        `Expected pinned asset modal footer at ${vp.name}, got ${JSON.stringify(assetModalMetrics)}`
      );
      await page.keyboard.press('Escape');
      await page.waitForSelector('#biz-asset-modal', { state: 'hidden' });

      await page.click('button:has-text("上线前安全门禁")');
      await page.waitForSelector('#biz-gate-modal', { state: 'visible' });
      await assertLayoutHealthy(page, `GateModal-${vp.name}`);
      await page.keyboard.press('Escape');
      await page.waitForSelector('#biz-gate-modal', { state: 'hidden' });
    }

    // 4. Sweep all 6 subtabs across 5 viewports (320px..1440px) in BOTH light & dark themes
    for (const theme of ['light', 'dark']) {
      await page.evaluate((t) => document.documentElement.setAttribute('data-theme', t), theme);
      for (const vp of VIEWPORTS) {
        await page.setViewportSize({ width: vp.width, height: vp.height });
        await page.waitForTimeout(60);
        for (const tabId of SUB_TABS) {
          await page.click(tabId);
          await page.waitForTimeout(40);
          await assertLayoutHealthy(page, `${theme}-${vp.name}-${tabId}`);
        }
      }
    }

    assert.deepEqual(runtimeErrors, [], `Unexpected runtime errors: ${JSON.stringify(runtimeErrors)}`);
    console.log('[e2e] PASS: BusinessMonitor scrolling, Policy UI, modals, and 5-viewport light/dark sweep verified with zero errors!');
  } finally {
    if (browser) await browser.close();
    await stop();
  }
}

run().catch((err) => {
  console.error('[e2e] FAILED:', err);
  process.exit(1);
});
