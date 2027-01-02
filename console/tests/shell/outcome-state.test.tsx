import { renderToStaticMarkup as render } from 'react-dom/server';
import { expect, test } from 'vitest';
import { type ApiOutcome, errorOutcome } from '../../lib/api/errors';
import { OutcomeState } from '../../lib/shell/OutcomeState';

function page(outcome: Exclude<ApiOutcome<unknown>, { kind: 'ok' }>) {
  return render(<OutcomeState outcome={outcome} capability="entitlement.manage" retryHref="/setup/roles" />);
}

test('OutcomeState names the page capability when the API names none', () => {
  expect(page({ kind: 'forbidden' })).toContain('<code class="ag-code">entitlement.manage</code>');
  const html = page({ kind: 'forbidden', capability: 'agent.manage' });
  expect(html).toContain('<code class="ag-code">agent.manage</code>');
  expect(html).not.toContain('entitlement.manage');
});

test('OutcomeState maps each outcome kind', () => {
  const signIn = page({ kind: 'unauthenticated' });
  expect(signIn).toContain('Signing you in');
  expect(signIn).toContain('href="/auth/login?return=%2F"');
  expect(signIn).not.toContain('<main');
  expect(page({ kind: 'not_found' })).toContain('Not found');
  const conflict = page({ kind: 'conflict' });
  expect(conflict).toContain('This changed since you loaded it');
  expect(conflict).toContain('href="/setup/roles">Reload</a>');
  const requestId = '01890000-0000-7000-8000-000000000001';
  const retry = page({ kind: 'retry', requestId });
  expect(retry).toContain(requestId);
  expect(retry).toContain('href="/setup/roles">Try again</a>');
  expect(page({ kind: 'field', fields: {} })).toContain('Something went wrong');
});

test('OutcomeState renders LicenceRequired for enterprise_licence_required with the Edition link only for managers', () => {
  const licence = { kind: 'forbidden', feature: 'evidence.signed_packs', reason: 'enterprise_licence_required' } as const;
  const member = page(licence);
  expect(member).toContain('Not included in your licence');
  expect(member).toContain('<strong>Signed compliance evidence</strong>');
  expect(member).toContain('Ask an administrator about the licence.');
  expect(member).not.toContain('href="/setup/edition"');
  expect(member).not.toContain('You do not have permission');
  const manager = render(<OutcomeState outcome={licence} capability="audit.read" retryHref="/audit/compliance" canManageLicence />);
  expect(manager).toContain('<a class="ag-button" href="/setup/edition">Edition and licence</a>');
  expect(manager).not.toContain('Ask an administrator about the licence.');
  const refused = errorOutcome(403, { details: ['feature:evidence.signed_packs'], reason_code: 'enterprise_licence_required' });
  expect(page(refused as Exclude<ApiOutcome<unknown>, { kind: 'ok' }>)).toContain('<strong>Signed compliance evidence</strong>');
  expect(page({ kind: 'forbidden', feature: 'tenancy.other', reason: 'enterprise_licence_required' })).toContain('<strong>tenancy.other</strong>');
  for (const outcome of [{ kind: 'forbidden', feature: 'evidence.signed_packs' }, { kind: 'forbidden', reason: 'enterprise_licence_required' }] as const) {
    const html = page(outcome);
    expect(html).toContain('You do not have permission');
    expect(html).not.toContain('Not included in your licence');
  }
});
