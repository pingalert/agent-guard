import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { isValidElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { ArgsValues } from '../../components/approvals/ArgsValues';
import { toCallBinding } from '../../components/approvals/ArgsDisplay';
import { InboxList, toInboxItems } from '../../components/approvals/InboxList';
import { containsSecret, fetchApprovalArguments, toApprovalArguments, type ArgumentsResult } from '../../lib/api/approval-arguments';
import fixture from '../../e2e/fixtures/hitl-inbox-redact.json';

// argument-values view. GET /v1/approvals/{id}/arguments returns the stored
// arguments already redacted by the server (secret-scan.v1) or withholds them. The UI renders
// redacted arguments read-only, the withheld reason as text, and "unavailable, retry" for any
// non-200 or unverifiable body. Defense in depth: a body that still carries a secret-shaped
// value (a misbehaving server) is unverifiable and nothing from it is rendered.

const recorded = fixture.recorded_item;
const binding = toCallBinding(recorded)!;

/** One sentinel per secret-scan.v1 rule; each must never reach DOM, props or console. */
const RULE_SENTINELS: Record<string, string> = {
  private_key_block: '-----BEGIN RSA PRIVATE ' + 'KEY-----\nMIIEsentinelPRIVATEKEYbody\n-----END RSA PRIVATE KEY-----',
  aws_access_key_id: 'AK' + 'IASENTINEL00000001',
  aws_secret_access_key: 'aws_secret_' + 'access_key=SENTINELabcdefghijklmnopqrstuvwxyz0123456789',
  github_token: 'gh' + 'p_SENTINELabcdefghijklmnopqrstuv',
  github_pat: 'github_' + 'pat_SENTINEL_abcdefghijklmnopqrst',
  slack_token: 'xo' + 'xb-SENTINEL-1234567890',
  stripe_key: 'sk_' + 'live_SENTINELabcdefgh',
  provider_api_key: 'sk' + '-SENTINELabcdefghijklmnopq',
  google_api_key: 'AI' + 'zaSENTINEL0123456789abcdefghijklmnopq',
  jwt: 'ey' + 'JSENTINELhdr.eyJSENTINELpay.SENTINELsig',
  bearer_token: 'Bear' + 'er SENTINELabcdefghijklmnop',
  basic_auth_header: 'Bas' + 'ic SENTINELdXNlcjpwYXNz',
  url_credentials: 'https://svc:' + 'SENTINELpw@db.example.com/x',
  credential_assignment: 'refresh_' + 'token=SENTINELvalue99',
};
const KEY_SENTINEL = 'SENTINELcredkeyvalue';

function body(patch: Record<string, unknown> = {}) {
  return {
    schema_version: 'approval-arguments.v1', approval_id: recorded.id, args_sha256: recorded.args_sha256,
    state: 'redacted', arguments: { refund_id: 'rf_1001', amount_minor: 4200, api_key: '[REDACTED]', note: 'use [REDACTED] please', items: [{ sku: 'a-1' }] },
    withheld_reason: null, redaction: { rules_version: 'secret-scan.v1', redacted_count: 2 }, ...patch,
  };
}
const withheld = (reason: string) => body({ state: 'withheld', arguments: null, withheld_reason: reason, redaction: { rules_version: 'secret-scan.v1', redacted_count: 0 } });

function render(result: ArgumentsResult) {
  return renderToStaticMarkup(<ArgsValues result={result} binding={binding} />);
}
const ok = (raw: unknown): ArgumentsResult => {
  const view = toApprovalArguments(raw, recorded.id);
  return view ? { status: 'ok', view } : { status: 'unavailable' };
};

let consoleCalls: unknown[][] = [];
beforeEach(() => {
  consoleCalls = [];
  for (const method of ['log', 'info', 'warn', 'error', 'debug', 'trace'] as const) {
    vi.spyOn(console, method).mockImplementation((...args: unknown[]) => { consoleCalls.push(args); });
  }
});
afterEach(() => {
  expect(consoleCalls).toEqual([]);
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function walkProps(node: ReactNode, visit: (props: unknown) => void) {
  if (Array.isArray(node)) { for (const child of node) walkProps(child, visit); return; }
  if (!isValidElement(node)) return;
  const { children, ...props } = node.props as Record<string, unknown> & { children?: ReactNode };
  visit(props);
  if (node.type === ArgsValues) walkProps((node.type as (p: unknown) => ReactNode)(node.props), visit);
  walkProps(children, visit);
}

describe('ArgsValues', () => {
  it('ArgsValuesRendersRedactedArguments', () => {
    const html = render(ok(body()));
    expect(html).toContain('data-testid="args-values"');
    expect(html).toContain('data-state="redacted"');
    expect(html).toContain('rf_1001');
    expect(html).toContain('4200');
    expect(html).toContain('a-1');
    expect(html).toContain('[REDACTED]');
    expect(html).toMatch(/data-testid="args-redaction"[^>]*>[^<]*2 values/);
    expect(html).toContain('secret-scan.v1');
    // Read-only: no input, form or button.
    expect(html).not.toMatch(/<(input|textarea|form|button|select)\b/);
    // Zero redactions is still a passed pipeline.
    expect(render(ok(body({ redaction: { rules_version: 'secret-scan.v1', redacted_count: 0 } })))).toMatch(/0 values/);
  });

  it('ArgsValuesWithheldRendersNoValues', () => {
    for (const reason of ['classification_withheld', 'classification_unknown', 'pii_withheld', 'unsafe_output']) {
      const result = ok(withheld(reason));
      expect(result.status).toBe('ok');
      const html = render(result);
      expect(html).toContain(`data-reason="${reason}"`);
      expect(html).not.toContain('rf_1001');
      expect(html).not.toContain('args-tree');
      const props: unknown[] = [];
      walkProps(<ArgsValues result={result} binding={binding} />, (p) => props.push(p));
      expect(JSON.stringify(props)).not.toContain('rf_1001');
    }
    // A withheld body that still carries arguments is unverifiable: nothing from it renders.
    const smuggled = ok({ ...withheld('pii_withheld'), arguments: { email: 'person@example.com' } });
    expect(smuggled.status).toBe('unavailable');
    expect(render(smuggled)).not.toContain('person@example.com');
  });

  it('ArgsValuesNeverRendersSecretSentinels', () => {
    const planted: Record<string, unknown> = { client_secret: KEY_SENTINEL };
    for (const [rule, value] of Object.entries(RULE_SENTINELS)) planted[`f_${rule.replace(/_/g, '')}`] = `value ${value}`;
    const bodies = [
      body({ arguments: planted }),
      ...Object.values(RULE_SENTINELS).map((v) => body({ arguments: { note: v } })),
      ...Object.values(RULE_SENTINELS).map((v) => body({ arguments: { [`k ${v}`]: 'x' } })),
      body({ arguments: { nested: [{ deeper: { password: KEY_SENTINEL } }] } }),
    ];
    for (const raw of bodies) {
      expect(containsSecret((raw as { arguments: unknown }).arguments), JSON.stringify(raw)).toBe(true);
      const result = ok(raw);
      expect(result.status).toBe('unavailable');
      const element = <ArgsValues result={result} binding={binding} />;
      const html = renderToStaticMarkup(element);
      const props: unknown[] = [];
      walkProps(element, (p) => props.push(p));
      for (const surface of [html, JSON.stringify(props), JSON.stringify(result)]) {
        expect(surface).not.toContain('SENTINEL');
        expect(surface).not.toContain(KEY_SENTINEL);
      }
    }
    // A credential-named key holding exactly the server's marker is fine.
    expect(containsSecret({ password: '[REDACTED]', Authorization: '[REDACTED]' })).toBe(false);
  });

  it('ArgsValuesNon200Unavailable', async () => {
    for (const status of [400, 401, 403, 404, 412, 500, 503]) {
      vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ code: 'X', message: 'm', request_id: 'r', details: [] }), { status })));
      const result = await fetchApprovalArguments(recorded.id, { base: 'http://api.test' });
      expect(result.status, String(status)).toBe('unavailable');
      const html = render(result);
      expect(html).toContain('data-testid="args-unavailable"');
      expect(html).toMatch(/unavailable/i);
      expect(html).toMatch(/retry/i);
      expect(html).not.toMatch(/no secrets/i);
    }
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('network'); }));
    expect((await fetchApprovalArguments(recorded.id, { base: 'http://api.test' })).status).toBe('unavailable');
    // 200 is read with GET from exactly the documented path.
    const fetchMock = vi.fn(async (_url: string, _init?: RequestInit) => new Response(JSON.stringify(body()), { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    const result = await fetchApprovalArguments(recorded.id, { base: 'http://api.test', headers: { 'X-Test': '1' } });
    expect(result.status).toBe('ok');
    expect(fetchMock.mock.calls[0][0]).toBe(`http://api.test/v1/approvals/${recorded.id}/arguments`);
    expect(fetchMock.mock.calls[0][1]?.method ?? 'GET').toBe('GET');
    // A non-canonical id is never requested.
    fetchMock.mockClear();
    expect((await fetchApprovalArguments('../x', { base: 'http://api.test' })).status).toBe('unavailable');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('ArgumentsMapperRejectsMalformed', () => {
    expect(toApprovalArguments(body(), recorded.id)).not.toBeNull();
    const bad: unknown[] = [
      undefined, null, 'x', [], body({ schema_version: 'approval-arguments.v2' }), body({ approval_id: '01999999-0000-7000-8000-00000000a002' }),
      body({ args_sha256: 'A'.repeat(64) }), body({ state: 'partial' }), body({ arguments: null }), body({ arguments: [1] }),
      body({ arguments: 'x' }), body({ withheld_reason: 'pii_withheld' }), withheld('because'), withheld(''),
      { ...withheld('pii_withheld'), withheld_reason: null }, body({ redaction: { rules_version: 'secret-scan.v2', redacted_count: 0 } }),
      body({ redaction: { rules_version: 'secret-scan.v1', redacted_count: -1 } }), body({ redaction: { rules_version: 'secret-scan.v1', redacted_count: 1.5 } }),
      body({ redaction: { rules_version: 'secret-scan.v1' } }), body({ redaction: { rules_version: 'secret-scan.v1', redacted_count: 0, offsets: [] } }),
      body({ envelope: {} }), body({ dry_run: false }),
    ];
    for (const key of Object.keys(body())) {
      const missing = body() as Record<string, unknown>;
      delete missing[key];
      bad.push(missing);
    }
    for (const raw of bad) expect(toApprovalArguments(raw, recorded.id), JSON.stringify(raw)).toBeNull();
    // The digest must equal the inbox item's binding: ArgsValues renders unavailable otherwise.
    const other = ok(body({ args_sha256: 'f'.repeat(64) }));
    expect(other.status).toBe('ok');
    const html = render(other);
    expect(html).toContain('data-testid="args-unavailable"');
    expect(html).not.toContain('rf_1001');
  });
});

describe('InboxList composition', () => {
  it('renders ArgsValues under the bound call only when the page loaded arguments', () => {
    const items = toInboxItems({ items: [recorded] })!;
    const without = renderToStaticMarkup(<InboxList items={items} />);
    expect(without).not.toContain('args-values');
    const withArgs = renderToStaticMarkup(<InboxList items={[{ ...items[0], args: ok(body()) }]} />);
    expect(withArgs.indexOf('args-binding')).toBeLessThan(withArgs.indexOf('args-values'));
    expect(withArgs).toContain('rf_1001');
  });
});
