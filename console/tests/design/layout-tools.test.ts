import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';

const components = readFileSync(new URL('../../design/components.css', import.meta.url), 'utf8');

test('tool forms are wide enough for JSON and keep a gap below', () => {
  const block = components.slice(components.indexOf('/* Set up: tools */'), components.indexOf('/* Set up: events and exports */'));
  expect(block).toContain('.ag-tool-form > .ag-form { max-width: 720px; }');
  expect(block).toContain('.ag-tool-form > .ag-form ~ :not(.ag-dialog-backdrop) { margin-top: var(--ag-space-4); }');
});
