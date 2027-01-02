import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';

const components = readFileSync(new URL('../../design/components.css', import.meta.url), 'utf8');

test('event forms and logs keep a gap from their notice and their neighbours', () => {
  const block = components.slice(components.indexOf('/* Set up: events and exports */'), components.indexOf('/* Set up: connectors and checklist */'));
  expect(block).toContain('.ag-event-group > * + :not(.ag-dialog-backdrop) { margin-top: var(--ag-space-4); }');
  expect(block).toContain('.ag-detail + .ag-event-group, .ag-event-group + * { margin-top: var(--ag-space-4); }');
});
