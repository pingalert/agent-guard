import { readFileSync } from 'node:fs';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { expect, test } from 'vitest';
import { IssuerSubjects } from '../../areas/govern/names';
import { ReviewPanel } from '../../areas/govern/ReviewPanel';
import { DetailPanel } from '../../design';

const components = readFileSync(new URL('../../design/components.css', import.meta.url), 'utf8');

test('a review table breaks a long address inside its cell', () => {
  const own = components.split('/* Govern: change-request review */')[1].split(/\n\/\* (?:Set up|Govern|Operate|Audit)[^*]*: /)[0];
  expect(own).toContain('.ag-review td { padding-block: var(--ag-space-2); vertical-align: top; }');
  expect(own).toMatch(/\n\.ag-review td\.ag-cell-wrap \{[^}]* overflow-wrap: anywhere; \}/);
});

test('a review table keeps a short word whole and scrolls in its frame', () => {
  // A word such as Confidential needs about 7em, and the cell's padding of 24px about 2em.
  const least = /\n\.ag-review td\.ag-cell-wrap \{ min-width: (\d+)em; /.exec(components);
  expect(Number(least?.[1]), 'the least width in em').toBeGreaterThanOrEqual(9);
  expect(components).toMatch(/\n\.ag-table-wrap \{[^}]* overflow-x: auto; \}/);
  const table = renderToStaticMarkup(ReviewPanel({
    kind: 'trusted_issuer', review: { kind: 'issuer', current: null }, names: {}, waiting: true,
    payload: { action: 'put', name: 'idp', issuer: 'https://idp.example.com', audience: 'a', jwks_uri: 'https://idp.example.com/keys', agent_claim: 'sub', max_lifetime_seconds: 900, subjects: {} },
  }));
  // The rules reach the table only through these classes.
  expect(table).toContain('<div class="ag-table-wrap ag-review"><table class="ag-table">');
  expect(table).toContain('<td class="ag-cell-wrap">None</td><td class="ag-cell-wrap">https://idp.example.com/keys</td>');
});

test('an ID in a list of a detail field wraps and is never cut', () => {
  const agent = '01900000-0000-7000-8000-000000000001';
  const value = IssuerSubjects({ subjects: { 'svc-a': agent }, names: { [agent]: 'Code Review Bot' } });
  const html = renderToStaticMarkup(createElement(DetailPanel, { title: 'What changes', fields: [{ label: 'Subjects and their agents', value }] }));
  // The rule below reaches the ID only through these classes.
  expect(html).toMatch(new RegExp(`<div class="ag-detail-field">.*<ul class="ag-inline-list"><li>.*Code Review Bot <span class="ag-copyable"><code class="ag-code">${agent}</code>`));
  expect(components).toContain('.ag-detail-field .ag-inline-list .ag-copyable .ag-code { white-space: normal; overflow-wrap: anywhere; }');
});
