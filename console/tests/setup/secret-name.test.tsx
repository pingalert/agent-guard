import { readFileSync } from 'node:fs';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { expect, test } from 'vitest';
import {
  readSecretName, SECRET_NAME_TEXT, secretNameHint, secretNameOf, secretNameProblem, type SecretNameProblem,
} from '../../areas/setup/secret-name';
import { SecretNameField } from '../../areas/setup/SecretNameField';
import { Form } from '../../design/components/Form';

// The shape of a real token, put together here so that no scanner takes the test for one.
const PASTED = `ghp_${'0aB1'.repeat(9)}`;
const PASTED_UUID = `${'0a1b'.repeat(2)}-${'0a1b-'.repeat(3)}${'0a1b'.repeat(3)}`;
const form = (value: string) => {
  const input = { value };
  return { input, elements: { namedItem: (name: string) => (name === 'secret_ref' ? input : null) } };
};
const field = (problem?: SecretNameProblem | null, fields = {}) =>
  render(<SecretNameField label="Signing secret name" name="secret_ref" hint="The name only." problem={problem} fields={fields} />);

test('secretNameProblem follows the name rules of the API', () => {
  for (const name of ['demo-hook', 'splunk-prod', 'splunk-hmac', 'a', '0', 'a.b_c-d', 'a'.repeat(63), 'splunkproduction2026', '0a1b'.repeat(4).slice(1)]) expect(secretNameProblem(name), name).toBeNull();
  expect(secretNameProblem('')).toBe('empty');
  for (const name of ['a'.repeat(64), 'Demo', '-demo', '.demo', '_demo', 'a..b', 'a/b', 'a b', 'é', 'demo\n']) expect(secretNameProblem(name), name).toBe('pattern');
  for (const name of [PASTED, 'hec-token', 'my-secret', 'password1', 'passwd', 'authorization', 'credentials', 'bearer-x', 'sk_live_1', 'AKIA0',
    'akia', 'api_key', 'api-key', 'apikey', 'github_pat_1', 'xoxb-1', '-----BEGIN', 'Bearer abc', 'a/token', '0a1b'.repeat(4), `hook-${'0a1b'.repeat(8)}`, `${'a'.repeat(15)}1`,
    PASTED_UUID, PASTED_UUID.toUpperCase(), `hook-${PASTED_UUID}`]) {
    expect(secretNameProblem(name), name).toBe('credential');
  }
});

test('a credential-shaped value is refused and cleared and never rendered', () => {
  for (const [typed, problem] of [[PASTED, 'credential'], [` ${PASTED}\n`, 'credential'], [PASTED_UUID, 'credential'],
    [PASTED_UUID.toUpperCase(), 'credential'], [`hook-${PASTED_UUID}`, 'credential'], ['Not A Name', 'pattern'], ['  ', 'empty']] as const) {
    const sent = form(typed);
    const read = readSecretName(sent, 'secret_ref');
    expect(read, typed).toStrictEqual({ ok: false, problem });
    expect(sent.input.value, typed).toBe('');
    if (read.ok) continue;
    const html = field(read.problem);
    expect(html).toContain(SECRET_NAME_TEXT[read.problem]);
    expect(html).toContain('aria-invalid="true" aria-describedby="field-secret_ref-hint field-secret_ref-error"');
    expect(html).toContain('<p class="ag-field-error" id="field-secret_ref-error" role="alert">');
    if (typed.trim() !== '') expect(html).not.toContain(typed.trim());
  }
  const good = form(' demo-hook ');
  expect(readSecretName(good, 'secret_ref')).toStrictEqual({ ok: true, value: 'demo-hook' });
  expect(good.input.value).toBe(' demo-hook ');
  expect(readSecretName(good, 'other')).toStrictEqual({ ok: false, problem: 'empty' });
});

test('the secret name field turns autofill off and shows no value', () => {
  const html = field();
  expect(html).toContain('<label class="ag-field-label" for="field-secret_ref">Signing secret name</label>');
  expect(html).toContain('autoComplete="off" autoCapitalize="none" spellCheck="false" aria-describedby="field-secret_ref-hint" name="secret_ref"/>');
  expect(html).toContain('<span class="ag-field-hint" id="field-secret_ref-hint">The name only.</span>');
  expect(html).not.toMatch(/value=|aria-invalid|field-secret_ref-error/);
  expect(field(null, { secret_ref: 'invalid' })).toContain('This value was not accepted. Check it and try again.');
  for (const calm of [html, field(null, { secret_ref: 'invalid' })]) expect(calm).not.toContain('role="alert"');
  expect(field('credential', { secret_ref: 'invalid' }).match(/ag-field-error/g)).toHaveLength(1);
  const source = readFileSync(new URL('../../areas/setup/SecretNameField.tsx', import.meta.url), 'utf8');
  expect(source).not.toMatch(/defaultValue|useState|value=/);
});

test('a stored reference shows only its last part', () => {
  const tenant = '0189abcd-0000-7000-8000-000000000001';
  expect(secretNameOf(`tenants/${tenant}/event-subscriptions/demo-hook`)).toBe('demo-hook');
  expect(secretNameOf('demo-hook')).toBe('demo-hook');
});

test('the secret name hint names the key the operator uses for each store', () => {
  const tenant = '0189abcd-0000-7000-8000-000000000001';
  expect(secretNameHint('event-subscriptions', tenant)).toBe(`The name only, never the value. Your operator stores the value as tenants/${tenant}/event-subscriptions/ followed by this name.`);
  for (const store of ['siem-export', 'shadow-connectors'] as const) {
    expect(secretNameHint(store, tenant), store).toBe(`The name only, never the value. Your operator stores the value under the key ${tenant}.<name>, where <name> is this name.`);
  }
});

test('a form never sends its fields in the address', () => {
  expect(render(<Form label="Add" submitLabel="Add">{null}</Form>)).toMatch(/^<form [^>]*method="post"/);
});
