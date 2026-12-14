import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, '..');

test('VulnCenter uses scrollable workspace-surface shell, proper modals, and defined CSS classes', () => {
  const tsx = fs.readFileSync(path.join(webDir, 'src/components/VulnCenter.tsx'), 'utf8');
  const indexCss = fs.readFileSync(path.join(webDir, 'src/styles/index.css'), 'utf8');
  const mobileCss = fs.readFileSync(path.join(webDir, 'src/styles/mobile.css'), 'utf8');
  const css = `${indexCss}\n${mobileCss}`;

  // 1. Root container must use .workspace-surface (flex height-constrained shell) rather than undefined .page-container
  assert.match(tsx, /className="workspace-surface"[^>]*id="vuln-center-page"/);
  assert.doesNotMatch(tsx, /className="page-container"/);

  // 2. Scrollable body must wrap its flex column stack in .vuln-shell inside .page-body so flex-shrink cannot collapse children
  assert.match(tsx, /className="page-body vuln-page-body"[^>]*id="vuln-center-body"/);
  assert.match(tsx, /className="vuln-shell"/);

  // 3. Modals must use .modal-panel (not undefined .modal-card) and settings form must constrain scroll height via .vuln-settings-form
  assert.doesNotMatch(tsx, /\bmodal-card\b/);
  assert.match(tsx, /className="modal-panel vuln-picker-modal"/);
  assert.match(tsx, /className="modal-panel vuln-settings-modal"/);
  assert.match(tsx, /className="vuln-settings-form"/);

  // 4. Verify critical scroll rules exist in index.css
  const vulnBodyRule = indexCss.match(/\.vuln-page-body\s*\{[^}]*\}/);
  assert.ok(vulnBodyRule, 'Expected .vuln-page-body CSS rule in index.css');
  assert.doesNotMatch(
    vulnBodyRule[0],
    /display\s*:\s*flex/,
    '.vuln-page-body must stay a block scroll container (flex layout belongs on .vuln-shell)'
  );
  assert.match(
    indexCss,
    /\.vuln-settings-form\s*\{[^}]*display:\s*flex;[^}]*flex-direction:\s*column;[^}]*min-height:\s*0;[^}]*overflow:\s*hidden;/s
  );
  assert.match(
    indexCss,
    /\.vuln-drawer-body\s*\{[^}]*min-height:\s*0;[^}]*overflow-y:\s*auto;/s
  );

  // 5. Every static className token used in VulnCenter.tsx must exist in index.css or mobile.css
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
    `Found VulnCenter.tsx CSS classes missing from stylesheets: ${missing.join(', ')}`
  );
});
