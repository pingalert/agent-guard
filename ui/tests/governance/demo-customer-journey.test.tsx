import { afterEach, describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { draftCreateBody, toSigningKeys } from '../../lib/api/policy';
import { injectionIntoExtra, injectionProblem, injectionToForm } from '../../lib/governance/policy-form';
import { InjectionFields } from '../../components/governance/PolicyInjectionForm';
import { toDecisionVerification, verifyDecision, decisionVerifyPath } from '../../lib/api/decisions';
import { toReportVerification, verifyComplianceReport } from '../../lib/api/compliance';
import { CopyAgentId, shortAgentId } from '../../components/agents/CopyAgentId';
import { VerifyReport } from '../../components/audit/VerifyReport';
import { VerifyDecision } from '../../components/governance/VerifyDecision';

afterEach(() => vi.unstubAllGlobals());
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

describe('policy draft from a template', () => {
  it('starts from the current overlay only when the template matches', () => {
    expect(draftCreateBody('tool-injection', 'tool-injection')).toEqual({ source: 'current' });
    expect(draftCreateBody('tool-injection', 'tool-access')).toEqual({ source: 'template', template_id: 'tool-injection' });
    expect(draftCreateBody('tool-injection', null)).toEqual({ source: 'template', template_id: 'tool-injection' });
  });
});

describe('injection check', () => {
  it('defaults to off, 70, deny', () => {
    expect(injectionToForm({})).toEqual({ enabled: false, threshold: '70', outcome: 'deny' });
  });
  it('writes enabled, threshold and outcome and keeps the other injection keys', () => {
    const extra = { injection: { enabled: false, instruction_authority: true, task_alignment: true, on_model_unavailable: 'hold' }, other: 1 };
    const next = injectionIntoExtra(extra, { enabled: true, threshold: '55', outcome: 'require_approval' });
    expect(next).toEqual({ injection: { enabled: true, threshold: 55, outcome: 'require_approval', instruction_authority: true, task_alignment: true, on_model_unavailable: 'hold' }, other: 1 });
    expect(extra.injection.enabled).toBe(false);
  });
  it('refuses a threshold outside 1 to 100', () => {
    for (const t of ['0', '101', '', '7.5', 'x']) expect(injectionProblem({ enabled: true, threshold: t, outcome: 'deny' })).not.toBeNull();
    expect(injectionProblem({ enabled: true, threshold: '100', outcome: 'deny' })).toBeNull();
  });
  it('renders the fieldset with its three controls', () => {
    const html = renderToStaticMarkup(<InjectionFields value={{ enabled: true, threshold: '70', outcome: 'deny' }} onChange={() => undefined} />);
    expect(html).toContain('Injection check');
    expect(html).toContain('Enabled');
    expect(html).toContain('Threshold (1 to 100)');
    expect(html).toContain('Require approval');
  });
});

describe('signing keys', () => {
  it('reads key id, status and not_after', () => {
    expect(toSigningKeys({ keys: [{ key_id: 'k1', status: 'active', not_after: null }, { key_id: 'k0', status: 'retired', not_after: '2026-12-01T00:00:00Z' }] }))
      .toEqual([{ key_id: 'k1', status: 'active', not_after: null }, { key_id: 'k0', status: 'retired', not_after: '2026-12-01T00:00:00Z' }]);
    expect(toSigningKeys(null)).toEqual([]);
  });
});

describe('verify a compliance report', () => {
  it('posts the file text to the verify route and parses the answer', async () => {
    const fetchMock = vi.fn(async () => json(200, { valid: false, key_id: 'k1', reason: 'manifest_mismatch' }));
    vi.stubGlobal('fetch', fetchMock);
    const r = await verifyComplianceReport('{"version":"compliance-report/v1"}');
    expect(r).toEqual({ status: 'ok', verification: { valid: false, key_id: 'k1', reason: 'manifest_mismatch' } });
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe('/v1/compliance/report/verify');
    expect(init.method).toBe('POST');
    expect(init.body).toBe('{"version":"compliance-report/v1"}');
  });
  it('refuses a file that is not JSON without calling the server', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    expect(await verifyComplianceReport('not json')).toEqual({ status: 'not_json' });
    expect(fetchMock).not.toHaveBeenCalled();
  });
  it('parses the verdict and renders a file input', () => {
    expect(toReportVerification({ valid: true, key_id: 'k1', reason: 'verified' })?.valid).toBe(true);
    expect(toReportVerification({})).toBeNull();
    expect(renderToStaticMarkup(<VerifyReport />)).toContain('Verify a report');
  });
});

describe('verify a decision signature', () => {
  it('calls the verify route and parses outcome and key id', async () => {
    const fetchMock = vi.fn(async () => json(200, { decision_id: 'd', valid: true, signed_at: '2026-12-01T00:00:00Z', key_id: 'k0', reason: 'retired_key', verdict_version: 2, stage_signed: true }));
    vi.stubGlobal('fetch', fetchMock);
    const id = '01999999-0000-7000-8000-000000000010';
    const r = await verifyDecision(id);
    expect((fetchMock.mock.calls[0] as unknown as [string])[0]).toBe(decisionVerifyPath(id));
    expect(r).toMatchObject({ status: 'ok', value: { valid: true, reason: 'retired_key', key_id: 'k0' } });
    expect(toDecisionVerification({ valid: 'yes' })).toBeNull();
    expect(renderToStaticMarkup(<VerifyDecision id={id} />)).toContain('Verify signature');
  });
  it('maps a 404', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => json(404, {})));
    expect(await verifyDecision('x')).toEqual({ status: 'not_found' });
  });
});

describe('agent id copy', () => {
  it('shows a shortened id with the full id in the title and a Copy button', () => {
    const id = '01999999-0000-7000-8000-000000000abc';
    const html = renderToStaticMarkup(<CopyAgentId id={id} />);
    expect(html).toContain(`title="${id}"`);
    expect(html).toContain(shortAgentId(id));
    expect(html).not.toContain(`>${id}<`);
    expect(html).toContain('>Copy<');
  });
});
