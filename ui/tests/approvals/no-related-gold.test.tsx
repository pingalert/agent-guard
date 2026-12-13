import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { InboxList, toInboxItems } from '../../components/approvals/InboxList';
import InboxPage from '../../app/approvals/inbox/page';
import fixture from '../../e2e/fixtures/hitl-inbox-redact.json';

// The related-gold panel left with the data plane: the inbox lists, shows arguments and
// risk, approves and denies, and makes no gold request at all.

beforeEach(() => {
  vi.stubEnv('APP_MODE', 'local');
  vi.stubEnv('APP_MOCK_AUTH', 'enabled');
});
afterEach(() => { vi.unstubAllEnvs(); vi.unstubAllGlobals(); });

describe('approval inbox without related gold', () => {
  it('the page fetches the list and the arguments, and never a gold case', async () => {
    const urls: string[] = [];
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      urls.push(String(url));
      return String(url).includes('/v1/approvals?state=pending') ? Response.json({ items: [fixture.recorded_item] }) : new Response('{}', { status: 404 });
    }));
    const markup = renderToStaticMarkup(await InboxPage());
    expect(urls.some((url) => url.includes('/v1/approvals?state=pending'))).toBe(true);
    expect(urls.some((url) => url.includes(`/v1/approvals/${fixture.recorded_item.id}/arguments`))).toBe(true);
    expect(urls.filter((url) => /gold/.test(url))).toEqual([]);
    expect(markup).toContain('data-testid="inbox-list"');
    expect(markup).toContain('data-testid="risk-breakdown"');
    expect(markup).toContain('Approve');
    expect(markup).toContain('Deny');
    expect(markup).not.toMatch(/related-gold|Related gold/i);
  });

  it('a row carrying a stray related field renders no gold panel', () => {
    const items = toInboxItems({ items: [fixture.recorded_item] })!;
    const markup = renderToStaticMarkup(<InboxList items={[{ ...items[0], related: { status: 'unavailable' } } as never]} />);
    expect(markup).not.toMatch(/related-gold|Related gold/i);
  });
});
