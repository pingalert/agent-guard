import { renderToStaticMarkup as render } from 'react-dom/server';
import { expect, test } from 'vitest';
import { FilterForm } from '../../areas/audit/FilterForm';

test('FilterForm keeps the window and the filters in a GET form', () => {
  const hour = { from: '2026-12-31T11:00:00Z', to: '2026-12-31T12:00:00Z' };
  const html = render(<FilterForm basePath="/audit/trail" window={{ from: '2026-12-30T12:00:00Z', to: '2026-12-31T12:00:00Z' }}
    presets={[{ label: 'Last hour', window: hour }]} values={{ action: 'agp.tool.invoke', outcome: '' }}
    fields={[{ kind: 'text', name: 'action', label: 'Action' }, { kind: 'select', name: 'outcome', label: 'Outcome', options: [{ value: 'denied', label: 'Denied' }] }]} />);
  expect(html).toContain('<form class="ag-form" aria-label="Filters" action="/audit/trail" method="get">');
  expect(html).toMatch(/<input(?=[^>]*name="from")(?=[^>]*type="datetime-local")(?=[^>]*value="2026-12-30T12:00:00")[^>]*>/);
  expect(html).toMatch(/<input(?=[^>]*name="to")(?=[^>]*type="datetime-local")(?=[^>]*value="2026-12-31T12:00:00")[^>]*>/);
  expect(html).toContain('From (UTC)');
  expect(html).toContain('href="/audit/trail?action=agp.tool.invoke&amp;from=2026-12-31T11%3A00%3A00Z&amp;to=2026-12-31T12%3A00%3A00Z">Last hour</a>');
  expect(html).toMatch(/<input(?=[^>]*name="action")(?=[^>]*value="agp\.tool\.invoke")[^>]*>/);
  expect(html).toContain('<option value="" selected="">Any</option><option value="denied">Denied</option>');
  expect(html).toContain('>Apply</button>');
  expect(html).toContain('<a class="ag-button" href="/audit/trail">Clear</a>');
  expect(html).not.toContain('<script');
  expect(html).not.toContain('style=');
});

test('FilterForm carries hidden fields into presets and Clear', () => {
  const hour = { from: '2026-12-31T11:00:00Z', to: '2026-12-31T12:00:00Z' };
  const html = render(<FilterForm basePath="/audit/trail" hidden={{ view: 'agent' }} window={hour} presets={[{ label: 'Last hour', window: hour }]}
    values={{ agent_id: 'a1' }} fields={[{ kind: 'text', name: 'agent_id', label: 'Agent ID' }]} />);
  expect(html).toContain('<form class="ag-form" aria-label="Filters" action="/audit/trail" method="get"><input type="hidden" name="view" value="agent"/>');
  expect(html).toContain('href="/audit/trail?view=agent&amp;agent_id=a1&amp;from=2026-12-31T11%3A00%3A00Z&amp;to=2026-12-31T12%3A00%3A00Z">Last hour</a>');
  expect(html).toContain('<a class="ag-button" href="/audit/trail?view=agent">Clear</a>');
  expect(html.match(/type="hidden"/g)).toHaveLength(1);
});
