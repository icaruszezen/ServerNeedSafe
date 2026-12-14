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
  { name: 'laptop-1280x720', width: 1280, height: 720 },
  { name: 'desktop-1440', width: 1440, height: 900 },
];

async function startHarness() {
  const binDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sns-vuln-e2e-'));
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

async function navigateVulns(page) {
  const vw = page.viewportSize().width;
  if (vw <= 768) {
    const open = await page.locator('#app-sidebar.mobile-open').count();
    if (!open) {
      await page.click('#mobile-menu-toggle-btn');
      await page.waitForSelector('#app-sidebar.mobile-open', { state: 'visible' });
    }
    await page.click('#nav-vulns-btn');
    await page.waitForSelector('#app-sidebar.mobile-open', { state: 'hidden' });
  } else {
    await page.click('#nav-vulns-btn');
  }
  await page.waitForSelector('#vuln-center-page', { state: 'visible' });
  await page.waitForSelector('.vuln-card', { state: 'visible' });
}

async function assertLayoutHealthy(page, label) {
  const res = await page.evaluate(() => {
    const vw = window.innerWidth;
    const docScrollW = document.documentElement.scrollWidth;
    const pb = document.querySelector('#vuln-center-body');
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
  assert.equal(res.pbOverflow, false, `#vuln-center-body overflowX detected in ${label}`);
  assert.deepEqual(res.smallInputs, [], `Mobile inputs < 16px in ${label}: ${JSON.stringify(res.smallInputs)}`);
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
    const context = await browser.newContext({ viewport: { width: 1280, height: 720 } });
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

    await navigateVulns(page);

    // 1. Verify vertical scrolling via real mouse wheel across desktop, mobile, and short landscape viewports
    for (const vp of [
      { name: 'laptop-1280x720', width: 1280, height: 720 },
      { name: 'mobile-390x844', width: 390, height: 844 },
      { name: 'landscape-844x390', width: 844, height: 390 },
    ]) {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      await page.waitForTimeout(100);
      await page.$eval('#vuln-center-body', (el) => {
        el.scrollTop = 0;
      });

      const diag = await page.evaluate(() => {
        const root = document.querySelector('#vuln-center-page');
        const body = document.querySelector('#vuln-center-body');
        const ticker = document.querySelector('.vuln-ticker-bar');
        const filter = document.querySelector('.vuln-filter-card');
        const rootRect = root?.getBoundingClientRect();
        const bodyRect = body?.getBoundingClientRect();
        return {
          vh: window.innerHeight,
          rootBottom: rootRect ? Math.round(rootRect.bottom) : 0,
          overflowY: body ? getComputedStyle(body).overflowY : '',
          scrollHeight: body ? body.scrollHeight : 0,
          clientHeight: body ? body.clientHeight : 0,
          bodyCenterX: bodyRect ? Math.round(bodyRect.left + bodyRect.width / 2) : 0,
          bodyCenterY: bodyRect ? Math.round(bodyRect.top + bodyRect.height / 2) : 0,
          tickerHeight: ticker ? Math.round(ticker.getBoundingClientRect().height) : 0,
          filterHeight: filter ? Math.round(filter.getBoundingClientRect().height) : 0,
        };
      });

      assert.ok(
        diag.rootBottom <= diag.vh + 1.5,
        `Expected #vuln-center-page constrained inside viewport at ${vp.name}, got ${JSON.stringify(diag)}`
      );
      assert.equal(diag.overflowY, 'auto', `Expected overflow-y: auto on #vuln-center-body at ${vp.name}`);
      assert.ok(
        diag.scrollHeight > diag.clientHeight + 80,
        `Expected #vuln-center-body to be scrollable at ${vp.name}, got ${JSON.stringify(diag)}`
      );
      assert.ok(
        diag.tickerHeight >= 32 && diag.filterHeight >= 80,
        `Expected ticker & filter card not collapsed by flex-shrink at ${vp.name}, got ${JSON.stringify(diag)}`
      );

      // Real mouse wheel scroll on body
      await page.mouse.move(diag.bodyCenterX, diag.bodyCenterY);
      await page.mouse.wheel(0, 600);
      await page.waitForTimeout(150);
      const afterWheelTop = await page.$eval('#vuln-center-body', (el) => el.scrollTop);
      assert.ok(
        afterWheelTop > 80,
        `Expected mouse wheel scrolling to advance #vuln-center-body.scrollTop at ${vp.name}, got ${afterWheelTop}`
      );

      // Scroll all the way to the bottom and confirm the last advisory card is reachable inside the viewport
      const bottomCheck = await page.evaluate(() => {
        const body = document.querySelector('#vuln-center-body');
        body.scrollTop = body.scrollHeight;
        const lastCard = Array.from(document.querySelectorAll('.vuln-card')).at(-1);
        const cr = lastCard?.getBoundingClientRect();
        const br = body.getBoundingClientRect();
        return {
          scrollTop: body.scrollTop,
          cardBottom: cr ? Math.round(cr.bottom) : -1,
          bodyBottom: Math.round(br.bottom),
        };
      });
      assert.ok(
        bottomCheck.cardBottom <= bottomCheck.bodyBottom + 2,
        `Expected last advisory card reachable inside scroll viewport at ${vp.name}, got ${JSON.stringify(bottomCheck)}`
      );
    }

    // 2. Verify Detail Drawer, App Picker Modal, and Settings Modal (with Webhook expanded) scroll cleanly & stay opaque with pinned footers
    for (const vp of [
      { name: 'laptop-1280x720', width: 1280, height: 720 },
      { name: 'landscape-844x390', width: 844, height: 390 },
      { name: 'mobile-390x844', width: 390, height: 844 },
    ]) {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      await page.waitForTimeout(80);
      await page.$eval('#vuln-center-body', (el) => {
        el.scrollTop = 0;
      });

      // 2a. Detail Drawer
      await page.locator('.vuln-card').first().click();
      await page.waitForSelector('.vuln-drawer', { state: 'visible' });
      await page.waitForTimeout(120);
      const drawerDiag = await page.evaluate(() => {
        const body = document.querySelector('.vuln-drawer-body');
        const br = body?.getBoundingClientRect();
        return {
          overflowY: body ? getComputedStyle(body).overflowY : '',
          scrollHeight: body ? body.scrollHeight : 0,
          clientHeight: body ? body.clientHeight : 0,
          cx: br ? Math.round(br.left + br.width / 2) : 0,
          cy: br ? Math.round(br.top + br.height / 2) : 0,
        };
      });
      assert.equal(drawerDiag.overflowY, 'auto', `Expected scrollable .vuln-drawer-body at ${vp.name}`);
      if (drawerDiag.scrollHeight > drawerDiag.clientHeight + 20) {
        await page.mouse.move(drawerDiag.cx, drawerDiag.cy);
        await page.mouse.wheel(0, 400);
        await page.waitForTimeout(120);
        const drawerTop = await page.$eval('.vuln-drawer-body', (el) => el.scrollTop);
        assert.ok(drawerTop > 20, `Expected mouse wheel scrolling in .vuln-drawer-body at ${vp.name}, got ${drawerTop}`);
      }
      await assertLayoutHealthy(page, `DetailDrawer-${vp.name}`);
      await page.keyboard.press('Escape');
      await page.waitForSelector('.vuln-drawer', { state: 'hidden' });

      // 2b. App Picker Modal
      await page.click('#vuln-watch-apps-btn');
      await page.waitForSelector('.vuln-picker-modal', { state: 'visible' });
      await page.waitForTimeout(150);
      const pickerDiag = await page.evaluate(() => {
        const modal = document.querySelector('.vuln-picker-modal');
        const body = modal?.querySelector('.vuln-picker-body');
        const foot = modal?.querySelector('.modal-footer');
        const br = body?.getBoundingClientRect();
        const fr = foot?.getBoundingClientRect();
        return {
          vh: window.innerHeight,
          bg: modal ? getComputedStyle(modal).backgroundColor : '',
          scrollHeight: body ? body.scrollHeight : 0,
          clientHeight: body ? body.clientHeight : 0,
          cx: br ? Math.round(br.left + br.width / 2) : 0,
          cy: br ? Math.round(br.top + br.height / 2) : 0,
          footerVisible: Boolean(fr && fr.height > 20 && fr.bottom <= window.innerHeight + 1.5),
        };
      });
      assert.notEqual(pickerDiag.bg, 'rgba(0, 0, 0, 0)', `Expected opaque .vuln-picker-modal at ${vp.name}`);
      assert.ok(pickerDiag.footerVisible, `Expected pinned picker footer at ${vp.name}, got ${JSON.stringify(pickerDiag)}`);
      assert.ok(
        pickerDiag.scrollHeight > pickerDiag.clientHeight + 50,
        `Expected scrollable .vuln-picker-body at ${vp.name}, got ${JSON.stringify(pickerDiag)}`
      );
      await page.mouse.move(pickerDiag.cx, pickerDiag.cy);
      await page.mouse.wheel(0, 500);
      await page.waitForTimeout(120);
      const pickerScrollTop = await page.$eval('.vuln-picker-body', (el) => el.scrollTop);
      assert.ok(pickerScrollTop > 50, `Expected mouse wheel scrolling in .vuln-picker-body at ${vp.name}, got ${pickerScrollTop}`);
      await assertLayoutHealthy(page, `PickerModal-${vp.name}`);
      await page.keyboard.press('Escape');
      await page.waitForSelector('.vuln-picker-modal', { state: 'hidden' });

      // 2c. Settings Modal -> Sync tab with Webhook expanded
      await page.click('#vuln-settings-btn');
      await page.waitForSelector('.vuln-settings-modal', { state: 'visible' });
      await page.click('.vuln-settings-modal .vuln-modal-tab:nth-child(2)');
      await page.waitForTimeout(100);
      const webhookCb = page.locator('.vuln-webhook-box input[type="checkbox"]').first();
      if (!(await webhookCb.isChecked())) {
        await webhookCb.check();
      }
      await page.waitForTimeout(120);
      const settingsDiag = await page.evaluate(() => {
        const modal = document.querySelector('.vuln-settings-modal');
        const body = modal?.querySelector('.modal-body');
        const foot = modal?.querySelector('.modal-footer');
        const br = body?.getBoundingClientRect();
        const fr = foot?.getBoundingClientRect();
        return {
          vh: window.innerHeight,
          bg: modal ? getComputedStyle(modal).backgroundColor : '',
          scrollHeight: body ? body.scrollHeight : 0,
          clientHeight: body ? body.clientHeight : 0,
          cx: br ? Math.round(br.left + br.width / 2) : 0,
          cy: br ? Math.round(br.top + br.height / 2) : 0,
          footerVisible: Boolean(fr && fr.height > 20 && fr.bottom <= window.innerHeight + 1.5),
        };
      });
      assert.notEqual(settingsDiag.bg, 'rgba(0, 0, 0, 0)', `Expected opaque .vuln-settings-modal at ${vp.name}`);
      assert.ok(settingsDiag.footerVisible, `Expected pinned settings footer at ${vp.name}, got ${JSON.stringify(settingsDiag)}`);
      if (settingsDiag.scrollHeight > settingsDiag.clientHeight + 20) {
        await page.mouse.move(settingsDiag.cx, settingsDiag.cy);
        await page.mouse.wheel(0, 400);
        await page.waitForTimeout(120);
        const settingsTop = await page.$eval('.vuln-settings-modal .modal-body', (el) => el.scrollTop);
        assert.ok(
          settingsTop > 20,
          `Expected mouse wheel scrolling in settings modal body at ${vp.name}, got ${settingsTop}`
        );
      }
      await assertLayoutHealthy(page, `SettingsModal-${vp.name}`);
      await page.keyboard.press('Escape');
      await page.waitForSelector('.vuln-settings-modal', { state: 'hidden' });
    }

    // 3. Sweep all 6 viewports (320px..1440px) in BOTH light & dark themes
    for (const theme of ['light', 'dark']) {
      await page.evaluate((t) => document.documentElement.setAttribute('data-theme', t), theme);
      for (const vp of VIEWPORTS) {
        await page.setViewportSize({ width: vp.width, height: vp.height });
        await page.waitForTimeout(60);
        await assertLayoutHealthy(page, `${theme}-${vp.name}`);
      }
    }

    assert.deepEqual(runtimeErrors, [], `Unexpected runtime errors: ${JSON.stringify(runtimeErrors)}`);
    console.log('[e2e] PASS: VulnCenter scrolling, detail drawer, modals, and 6-viewport light/dark sweep verified with zero errors!');
  } finally {
    if (browser) await browser.close();
    await stop();
  }
}

run().catch((err) => {
  console.error('[e2e] FAILED:', err);
  process.exit(1);
});
