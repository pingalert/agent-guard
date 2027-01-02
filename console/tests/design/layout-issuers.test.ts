import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';

const components = readFileSync(new URL('../../design/components.css', import.meta.url), 'utf8');

test('issuer and data plane forms keep a gap and a long subject wraps', () => {
  const block = components.slice(components.indexOf('/* Set up: issuers and data planes */'), components.indexOf('/* Govern: change-request review */'));
  expect(block).toContain('.ag-issuer-group > * + :not(.ag-dialog-backdrop) { margin-top: var(--ag-space-4); }');
  expect(block).toContain('.ag-detail + .ag-issuer-group, .ag-issuer-group + * { margin-top: var(--ag-space-4); }');
  expect(block).toContain('.ag-issuer-row { display: flex; flex-wrap: wrap;');
  expect(block).toContain('.ag-issuer-text { overflow-wrap: anywhere; }');
});
