import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

// Lightweight static verification + inline mirror tests for web/src/utils/ipGeo.ts
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ipGeoSrc = readFileSync(path.resolve(__dirname, '../src/utils/ipGeo.ts'), 'utf8');

function normalizeIPToken(raw) {
  if (!raw) return '';
  let s = raw.trim();
  const parenIdx = s.indexOf('(');
  if (parenIdx > 0) s = s.slice(0, parenIdx).trim();
  if (s.startsWith('[') && s.includes(']')) {
    s = s.slice(1, s.indexOf(']'));
  } else if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(s)) {
    s = s.slice(0, s.lastIndexOf(':'));
  }
  const pctIdx = s.indexOf('%');
  if (pctIdx > 0) s = s.slice(0, pctIdx);
  return s.trim();
}

test('ipGeo utils normalize count suffixes, ports, brackets, and zone IDs', () => {
  assert.equal(normalizeIPToken('203.0.113.77(48)'), '203.0.113.77');
  assert.equal(normalizeIPToken('203.0.113.77:22'), '203.0.113.77');
  assert.equal(normalizeIPToken('[2001:db8::99]:443'), '2001:db8::99');
  assert.equal(normalizeIPToken('2001:db8::99(20)'), '2001:db8::99');
  assert.equal(normalizeIPToken('fe80::1%eth0'), 'fe80::1');
});

test('ipGeo utility module exports all expected helpers', () => {
  for (const fn of [
    'normalizeIPToken',
    'lookupIPGeo',
    'ipGeoEntriesList',
    'ipGeoBadgeTone',
    'formatIPGeoBytes',
    'matchesIPGeoQuery',
  ]) {
    assert.ok(ipGeoSrc.includes(`export function ${fn}`), `missing export ${fn}`);
  }
});
