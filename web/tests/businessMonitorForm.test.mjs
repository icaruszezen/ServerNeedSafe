import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, '..');

test('BusinessMonitor layout, scrolling shell, form controls, and CSS classes are intact', () => {
  const tsx = fs.readFileSync(path.join(webDir, 'src/components/BusinessMonitor.tsx'), 'utf8');
  const css =
    fs.readFileSync(path.join(webDir, 'src/styles/index.css'), 'utf8') +
    '\n' +
    fs.readFileSync(path.join(webDir, 'src/styles/mobile.css'), 'utf8');

  // 1. Must use the standard .workspace-surface + scrollable .page-body shell so vertical scrolling works
  assert.match(tsx, /className="workspace-surface"[^>]*id="business-monitor-view"/);
  assert.match(tsx, /className="page-body biz-page-body"/);
  assert.doesNotMatch(tsx, /className="page-shell biz-shell"/);

  // 2. Textareas must use .textarea (not .input which clamps height to 36px)
  assert.doesNotMatch(tsx, /<textarea[^>]*className="[^"]*\binput\b/);

  // 3. Every static className token used in BusinessMonitor.tsx must exist in index.css or mobile.css
  const classes = new Set();
  for (const m of tsx.matchAll(/className="([^"]+)"/g)) {
    for (const c of m[1].split(/\s+/)) if (c) classes.add(c);
  }
  for (const m of tsx.matchAll(/className=\{`([^`]+)`\}/g)) {
    const cleaned = m[1].replace(/\$\{[^}]+\}/g, ' ');
    for (const c of cleaned.split(/\s+/)) if (c && !c.endsWith('-')) classes.add(c);
  }

  const missing = [];
  for (const c of [...classes].sort()) {
    const esc = c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    if (!new RegExp(`\\.${esc}(?![A-Za-z0-9_-])`).test(css)) {
      missing.push(c);
    }
  }
  assert.deepEqual(
    missing,
    [],
    `Found BusinessMonitor.tsx CSS classes missing from stylesheets: ${missing.join(', ')}`
  );
});

test('BusinessMonitor CDN provider normalization, toggle, and payload round-trip behave cleanly', async () => {
  const vite = await createServer({
    root: webDir,
    logLevel: 'silent',
    server: { middlewareMode: true },
    appType: 'custom',
  });

  try {
    const {
      normalizeCDNProviderForForm,
      applyBehindCDNToggle,
      resolveCDNProviderForPayload,
      formFromAsset,
    } = await vite.ssrLoadModule('/src/components/BusinessMonitor.tsx');

    const servers = [
      { id: 'srv-1', name: 'Edge-1', host: '203.0.113.10', port: 22, username: 'root', auth_type: 'password', monitor_enabled: true },
    ];

    // 1. Existing non-CDN asset stored with cdn_provider='none' must normalize to 'cloudflare' in form state
    //    so checking behind_cdn later renders a valid <select> option instead of unmatched 'none'.
    const nonCDNAsset = {
      id: 'biz-1',
      name: 'Origin Web',
      kind: 'web_api',
      sensitivity_group: 'core',
      enabled: true,
      server_id: 'srv-1',
      behind_cdn: false,
      cdn_provider: 'none',
      check_homepage: true,
      skip_tls_verify: false,
      active_mutation_probe: false,
      has_admin_token: false,
      auto_discovered: false,
    };
    const f1 = formFromAsset(nonCDNAsset, servers);
    assert.equal(f1.behind_cdn, false);
    assert.equal(f1.cdn_provider, 'cloudflare');
    assert.equal(resolveCDNProviderForPayload(f1.behind_cdn, f1.cdn_provider), 'none');

    // 2. Enabling behind_cdn on a form that somehow holds 'none' or '' coerces to 'cloudflare'.
    const fEnabledFromNone = applyBehindCDNToggle({ ...f1, cdn_provider: 'none' }, true);
    assert.equal(fEnabledFromNone.behind_cdn, true);
    assert.equal(fEnabledFromNone.cdn_provider, 'cloudflare');
    assert.equal(resolveCDNProviderForPayload(fEnabledFromNone.behind_cdn, fEnabledFromNone.cdn_provider), 'cloudflare');

    const fEnabledFromEmpty = applyBehindCDNToggle({ ...f1, cdn_provider: '' }, true);
    assert.equal(fEnabledFromEmpty.cdn_provider, 'cloudflare');

    // 3. Selecting "自动 / 其他" ('auto') with behind_cdn=true must persist as 'auto' (not coerced back to 'cloudflare')
    //    and survive toggling behind_cdn off -> on and reloading via formFromAsset.
    const fAuto = { ...fEnabledFromNone, cdn_provider: 'auto' };
    assert.equal(resolveCDNProviderForPayload(fAuto.behind_cdn, fAuto.cdn_provider), 'auto');
    const fAutoOff = applyBehindCDNToggle(fAuto, false);
    assert.equal(fAutoOff.behind_cdn, false);
    assert.equal(fAutoOff.cdn_provider, 'auto');
    assert.equal(resolveCDNProviderForPayload(fAutoOff.behind_cdn, fAutoOff.cdn_provider), 'none');
    const fAutoBackOn = applyBehindCDNToggle(fAutoOff, true);
    assert.equal(fAutoBackOn.behind_cdn, true);
    assert.equal(fAutoBackOn.cdn_provider, 'auto');

    const reloadedAuto = formFromAsset({ ...nonCDNAsset, behind_cdn: true, cdn_provider: 'auto' }, servers);
    assert.equal(reloadedAuto.behind_cdn, true);
    assert.equal(reloadedAuto.cdn_provider, 'auto');

    // 4. Switching to a concrete provider (e.g. 'aliyun') round-trips cleanly.
    const reloadedAliyun = formFromAsset({ ...nonCDNAsset, behind_cdn: true, cdn_provider: 'aliyun' }, servers);
    assert.equal(reloadedAliyun.cdn_provider, 'aliyun');
    assert.equal(resolveCDNProviderForPayload(true, reloadedAliyun.cdn_provider), 'aliyun');

    // 5. Defensive normalization handles casing & whitespace.
    assert.equal(normalizeCDNProviderForForm('  NONE  '), 'cloudflare');
    assert.equal(normalizeCDNProviderForForm('  Aliyun '), 'aliyun');
    assert.equal(normalizeCDNProviderForForm(undefined), 'cloudflare');
  } finally {
    await vite.close();
  }
});
