import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import DesignPage, { metadata } from '../../app/design/page';

afterEach(() => {
  vi.unstubAllEnvs();
});

function digestOf(render: () => unknown): string | undefined {
  try {
    render();
  } catch (error) {
    return (error as { digest?: string }).digest;
  }
  return undefined;
}

describe('design page', () => {
  it('the design page is 404 without CONSOLE_DESIGN_PAGE', () => {
    for (const value of [undefined, '', 'true', '1', 'Enabled', ' enabled', 'enabled ']) {
      vi.stubEnv('CONSOLE_DESIGN_PAGE', value);
      expect(digestOf(() => DesignPage()), String(value)).toBe('NEXT_HTTP_ERROR_FALLBACK;404');
    }
    vi.stubEnv('CONSOLE_DESIGN_PAGE', 'enabled');
    expect(digestOf(() => DesignPage())).toBeUndefined();
    expect(metadata.robots).toEqual({ index: false, follow: false });
  });

  it('the design page renders the three key screens when enabled', () => {
    vi.stubEnv('CONSOLE_DESIGN_PAGE', 'enabled');
    const html = renderToStaticMarkup(DesignPage());
    expect(html).toContain('<h1 class="ag-design-title">Design system</h1>');
    for (const heading of ['Colour tokens', 'Type and density', 'Statuses', 'Components', 'Home', 'Approvals inbox', 'Agent detail']) {
      expect(html, heading).toMatch(new RegExp(`<h2[^>]*>${heading}</h2>`));
    }
    for (const label of ['Allowed', 'Denied', 'Held', 'Killed', 'Tainted', 'Pending']) expect(html, label).toContain(`>${label}</span>`);
    expect(html).toContain('payments-reconciler');
    expect(html).toContain('role="dialog"');
  });
});
