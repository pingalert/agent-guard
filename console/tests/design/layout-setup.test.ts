import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';

const components = readFileSync(new URL('../../design/components.css', import.meta.url), 'utf8');

test('a form above a table keeps a gap', () => {
  expect(components).toContain('.ag-form + .ag-table-wrap { margin-top: var(--ag-space-4); }');
});

test('each Set up area has its own place for later rules', () => {
  for (const area of ['Set up: tools', 'Set up: events and exports', 'Set up: connectors and checklist', 'Set up: issuers and data planes',
    'Govern: change-request review']) {
    expect(components.split(`/* ${area} */`), area).toHaveLength(2);
  }
});
