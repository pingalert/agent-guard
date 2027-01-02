import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';

const components = readFileSync(new URL('../../design/components.css', import.meta.url), 'utf8');

test('wrapping detail values break long unbroken text', () => {
  expect(components).toContain('.ag-detail-field dd { margin: 2px 0 0; overflow-wrap: anywhere; }');
});
const shell = readFileSync(new URL('../../app/shell.css', import.meta.url), 'utf8');

test('stacked detail panels keep a gap except in the account grid', () => {
  expect(components).toContain('.ag-detail + .ag-detail { margin-top: var(--ag-space-4); }');
  expect(shell).toContain('.ag-account > .ag-detail + .ag-detail { margin-top: 0; }');
});

test('long JSON lines scroll inside their detail panel', () => {
  expect(components).toContain('.ag-detail pre.ag-code { overflow-x: auto; max-width: 100%; }');
});

test('a panel above a table keeps a gap', () => {
  expect(components).toContain('.ag-detail + .ag-table-wrap { margin-top: var(--ag-space-4); }');
});

test('the directory tabs lay out in a row', () => {
  expect(components).toContain('.ag-tabs { display: flex; gap: var(--ag-space-2); list-style: none; margin: 0 0 var(--ag-space-3); padding: 0; }');
});

test('the policy editor spans the column in the code face', () => {
  expect(components).toContain('.ag-form-wide { max-width: none; }');
  expect(components).toContain('.ag-code-input { min-height: 240px; font-family: var(--ag-font-mono); font-size: var(--ag-font-size-small); }');
});

test('wrapping cells wrap their text and IDs', () => {
  expect(components).toContain('.ag-table td.ag-cell-wrap { white-space: normal; }');
  expect(components).toContain('.ag-cell-wrap .ag-copyable .ag-code { white-space: normal; overflow-wrap: anywhere; }');
});

test('the idle notice keeps space below it', () => {
  expect(shell).toContain('.ag-idle-notice { margin-bottom: var(--ag-space-4); }');
  expect(shell).toContain('.ag-idle-notice .ag-button { margin-top: var(--ag-space-2); }');
});

test('the role order lines its buttons up', () => {
  expect(shell).toContain('.ag-order-role { display: inline-block; min-width: 9em; }');
});

test('decision buttons sit in one row with a gap', () => {
  expect(components).toContain('.ag-detail-actions { display: flex; gap: var(--ag-space-2); }');
});

test('every block of the main column keeps the panel gap below the one before it', () => {
  expect(components).toContain('.ag-main > * + :not(h1, h2, .ag-dialog-backdrop) { margin-top: var(--ag-space-4); }');
  expect(components).toContain('.ag-main > .ag-button { display: flex; width: fit-content; }');
});

test('whatever follows the facts of a panel keeps the panel gap below them', () => {
  expect(components).toContain('.ag-detail-fields ~ :not(.ag-dialog-backdrop) { margin-top: var(--ag-space-4); }');
});

test('a form keeps its own gap between its fields after a list of facts', () => {
  expect(components).toContain('.ag-form > .ag-detail-fields ~ * { margin-top: 0; }');
});

test('a panel with no facts keeps no empty list of facts', () => {
  expect(components).toContain('.ag-detail-fields:empty { display: none; }');
});

test('forms stack their fields with a gap and keep their actions in a row', () => {
  expect(components).toContain('.ag-form { display: flex; flex-direction: column; gap: var(--ag-space-3); max-width: 480px; }');
  expect(components).toContain('.ag-form-actions { display: flex; gap: var(--ag-space-2); }');
});

test('a panel after a table or an empty state has the panel gap', () => {
  expect(components).toContain('.ag-main > * + :not(h1, h2, .ag-dialog-backdrop) { margin-top: var(--ag-space-4); }');
  expect(components).not.toMatch(/\.ag-(table-wrap|empty|state) \+ \.ag-detail/);
});
test('JSON text wraps and scrolls inside its frame', () => {
  expect(components).toContain('.ag-pre { margin: 0; padding: var(--ag-space-2); max-height: 480px; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; background: var(--ag-surface-sunken); border-radius: var(--ag-radius-1); }');
});
test('the active rail entry carries the accent marker', () => {
  expect(components).toContain('.ag-rail-link[aria-current="page"] { color: var(--ag-text); background: var(--ag-surface-sunken); box-shadow: inset 2px 0 0 var(--ag-accent); }');
});

test('detail action buttons sit in one row with a gap', () => {
  expect(components).toContain('.ag-detail-actions { display: flex; gap: var(--ag-space-2); }');
});

test('reason codes and related links wrap in a row', () => {
  expect(components).toContain('.ag-inline-list { display: flex; flex-wrap: wrap; gap: var(--ag-space-2) var(--ag-space-3); list-style: none; margin: 0; padding: 0; }');
});

test('a payload opens just below its summary', () => {
  expect(components).toContain('.ag-payload > .ag-pre { margin-top: var(--ag-space-1); }');
});

test('grant forms keep their field gap and action row', () => {
  expect(components).toContain('.ag-form { display: flex; flex-direction: column; gap: var(--ag-space-3); max-width: 480px; }');
  expect(components).toContain('.ag-form-actions { display: flex; gap: var(--ag-space-2); }');
});
