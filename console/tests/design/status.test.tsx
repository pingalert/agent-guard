import { renderToStaticMarkup } from 'react-dom/server';
import { expect, it, test } from 'vitest';
import { StatusBadge } from '../../design/components/StatusBadge';
import { ICONS } from '../../design/icons';
import { STATUSES, statusMeta } from '../../design/status';

test('StatusBadge shows the label with the status icon in light and dark', () => {
  for (const theme of ['light', 'dark']) {
    const html = renderToStaticMarkup(<div data-theme={theme}><StatusBadge status="killed" label="Suspended by a kill" /></div>);
    expect(html).toContain('class="ag-badge ag-status-killed"');
    expect(html).toContain('data-icon="power"');
    expect(html).toContain('>Suspended by a kill</span>');
    expect(html).not.toContain('>Killed</span>');
    expect(html).not.toContain('style=');
  }
  expect(renderToStaticMarkup(<StatusBadge status="killed" />)).toContain('>Killed</span>');
});

it('every status has a label and an icon', () => {
  expect(STATUSES).toEqual(['allowed', 'denied', 'held', 'killed', 'tainted', 'pending']);
  const labels = new Set<string>();
  const icons = new Set<string>();
  for (const s of STATUSES) {
    const meta = statusMeta(s);
    expect(meta.label, s).toMatch(/^[A-Z][a-z]+$/);
    expect(Object.keys(ICONS), s).toContain(meta.icon);
    expect(meta.token).toBe(`ag-status-${s}`);
    labels.add(meta.label);
    icons.add(meta.icon);
    const html = renderToStaticMarkup(<StatusBadge status={s} />);
    expect(html).toContain(`class="ag-badge ag-status-${s}"`);
    expect(html).toContain(`data-icon="${meta.icon}"`);
    expect(html).toContain(`>${meta.label}</span>`);
    expect(html).toContain('aria-hidden="true"');
  }
  expect(labels.size, 'labels are distinct').toBe(STATUSES.length);
  expect(icons.size, 'icons are distinct').toBe(STATUSES.length);
});
