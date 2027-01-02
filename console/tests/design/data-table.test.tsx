import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { DataTable, type PageState, pageHref } from '../../design/components/DataTable';
import { pageQuery } from '../../lib/api/paging';

type Row = { id: string; agent: string };
const ALLOWED = { state: ['held', 'approved'], risk: ['low', 'high'] } as const;
const FILTERS = [
  { key: 'state', label: 'State', options: [{ value: 'held', label: 'Held' }, { value: 'approved', label: 'Approved' }] },
  { key: 'risk', label: 'Risk', options: [{ value: 'low', label: 'Low' }, { value: 'high', label: 'High' }] },
];
const ROWS: Row[] = [{ id: 'call-0001', agent: 'payments-reconciler' }, { id: 'call-0002', agent: 'ledger-auditor' }];

function table(query: string, nextCursor?: string | null, rows: Row[] = ROWS) {
  const page: PageState = pageQuery(new URLSearchParams(query), ALLOWED);
  return renderToStaticMarkup(
    <DataTable caption="Held calls" basePath="/operate/approvals" page={page} nextCursor={nextCursor} filters={FILTERS}
      columns={[{ key: 'agent', header: 'Agent', cell: row => row.agent }]} rows={rows} rowKey={row => row.id} />);
}

describe('DataTable', () => {
  it('DataTable keeps filters in the next-page link and drops the cursor on a filter change', () => {
    expect(pageHref('/operate/approvals', { state: 'held', risk: 'high' }, 'abc~1')).toBe(
      '/operate/approvals?state=held&risk=high&cursor=abc%7E1');
    expect(pageHref('/operate/approvals', {})).toBe('/operate/approvals');
    const html = table('state=held&cursor=page-2', 'page-3');
    expect(html).toContain('<a class="ag-table-page" rel="next" href="/operate/approvals?state=held&amp;cursor=page-3">Next page</a>');
    expect(html).toContain('<a class="ag-table-page" href="/operate/approvals?state=held">First page</a>');
    expect(html).toContain('<form class="ag-table-filters" action="/operate/approvals" method="get">');
    expect(html).not.toContain('name="cursor"');
    expect(html).toMatch(/<option value="held" selected="">Held<\/option>/);
    expect(html).toContain('<td>payments-reconciler</td>');
    const last = table('state=held');
    expect(last).not.toContain('Next page');
    expect(last).not.toContain('First page');
    expect(table('state=held', null)).not.toContain('rel="next"');
    const empty = table('state=approved', null, []);
    expect(empty).toContain('class="ag-empty"');
    expect(empty).not.toContain('<tbody');
  });

  it('DataTable shows the error state for a tampered cursor or filter', () => {
    for (const query of ['cursor=%3Cx%3E', 'cursor=' + 'x'.repeat(513), 'state=Held', 'state=held&state=held', 'cursor=a&cursor=b']) {
      const html = table(query, 'page-3');
      expect(html, query).toContain('This list address is not valid');
      expect(html, query).toContain('<a class="ag-button" href="/operate/approvals">Show the first page</a>');
      expect(html, query).not.toContain('<table');
      expect(html, query).not.toContain('Next page');
      expect(html, query).not.toContain('&lt;x&gt;');
      expect(html, query).not.toContain('xxxxxxxx');
    }
  });
});
