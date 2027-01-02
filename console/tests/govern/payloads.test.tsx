import { renderToStaticMarkup as render } from 'react-dom/server';
import { expect, test } from 'vitest';
import { baseMapping, payloadFields } from '../../areas/govern/payloads';
import { CUT_TEXT } from '../../areas/operate/approvals';
import type { DetailField } from '../../design';

const FUTURE = '2999-01-01T00:00:00Z';
const AGENT = '0189abcd-0000-7000-8000-000000000002';
const KILL = '0189abcd-0000-7000-8000-000000000001';
const DRAFT = '0189abcd-0000-7000-8000-000000000003';

/** Each fact as its label and its text with the markup taken out (escaped characters stay escaped). */
function facts(fields: DetailField[] | null): [string, string][] | null {
  return fields === null ? null : fields.map(({ label, value }) => [label, render(<>{value}</>).replace(/<[^>]+>/g, '')]);
}
const markup = (fields: DetailField[] | null, label: string) => render(<>{fields?.find(field => field.label === label)?.value}</>);

test('policy change payloads read the tool flag or the policy draft', () => {
  expect(facts(payloadFields('policy_change', { target: 'tool_high_consequence', tool_name: 'crm.update', tool_version: 3, high_consequence: true })))
    .toEqual([['Target', 'High-consequence tool flag'], ['Tool', 'crm.update'], ['Version', '3'], ['High consequence', 'Yes']]);
  const overlay = { target: 'policy_overlay', action: 'rollback', template_id: 'baseline', template_digest: 'a'.repeat(64), draft_id: DRAFT,
    content_digest: 'b'.repeat(64), base_version: 4, source_version: 2, summary: 'restore v2' };
  expect(facts(payloadFields('policy_change', overlay))).toEqual([['Target', 'Policy'], ['Action', 'Roll back'], ['Template', 'baseline'], ['Draft', DRAFT],
    ['Replaces version', '4'], ['Restores version', '2'], ['Summary', 'restore v2'], ['Template digest', 'a'.repeat(64)], ['Content digest', 'b'.repeat(64)]]);
  expect(facts(payloadFields('policy_change', { ...overlay, action: 'publish', base_version: 0, source_version: 0 }))).toEqual([['Target', 'Policy'],
    ['Action', 'Publish'], ['Template', 'baseline'], ['Draft', DRAFT], ['Replaces version', 'None'], ['Summary', 'restore v2'],
    ['Template digest', 'a'.repeat(64)], ['Content digest', 'b'.repeat(64)]]);
  for (const bad of [{ ...overlay, action: 'delete' }, { ...overlay, bundle: 'x' }, { ...overlay, base_version: -1 }, { target: 'other' },
    { target: 'tool_high_consequence', tool_name: 'crm.update', tool_version: 3, high_consequence: 'yes' }]) {
    expect(payloadFields('policy_change', bad), JSON.stringify(bad)).toBeNull();
  }
});

test('break-glass and kill recovery payloads read their target', () => {
  const grant = { target_type: 'agent_version', target_id: AGENT, reason: '<b>incident</b> 42', expires_at: FUTURE };
  const shown = payloadFields('break_glass', grant);
  expect(facts(shown)).toEqual([['Target type', 'Agent version'], ['Target', AGENT], ['Reason', '&lt;b&gt;incident&lt;/b&gt; 42'], ['Grant ends', expect.any(String)]]);
  expect(markup(shown, 'Grant ends')).toContain('dateTime="2999-01-01T00:00:00.000Z"');
  for (const bad of [{ ...grant, expires_at: 'soon' }, { ...grant, target_type: 'tenant' }, { ...grant, reason: '' }]) {
    expect(payloadFields('break_glass', bad), JSON.stringify(bad)).toBeNull();
  }
  const kill = { kill_id: KILL, scope: 'tool', scope_id: 'crm.update' };
  expect(facts(payloadFields('kill_recovery', kill))).toEqual([['Kill', KILL], ['Scope', 'Tool'], ['Target', 'crm.update']]);
  expect(markup(payloadFields('kill_recovery', kill), 'Kill')).not.toContain('href=');
  expect(markup(payloadFields('kill_recovery', kill, { killLinks: true }), 'Kill')).toBe(`<a href="/operate/kills/${KILL}">${KILL}</a>`);
  expect(facts(payloadFields('kill_recovery', { ...kill, scope: 'galaxy' }))?.[1], 'an unknown scope shows as sent').toEqual(['Scope', 'galaxy']);
  expect(payloadFields('kill_recovery', { kill_id: KILL, scope: 'tool' })).toBeNull();
});

test('entitlement audit and tool classification payloads read their fields', () => {
  expect(facts(payloadFields('entitlement_prod', { pack: 'agp.policy', enabled: false, environment: 'hybrid-control' })))
    .toEqual([['Pack', 'agp.policy'], ['Change', 'Turn off'], ['Environment', 'Hybrid control plane']]);
  expect(facts(payloadFields('entitlement_prod', { pack: 'agp.policy', enabled: true, environment: 'prod-saas' })))
    .toEqual([['Pack', 'agp.policy'], ['Change', 'Turn on'], ['Environment', 'Production (SaaS)']]);
  expect(facts(payloadFields('audit_admin', { action: 'legal_hold_release', target: 'hold-7' }))).toEqual([['Action', 'Release a legal hold'], ['Target', 'hold-7']]);
  expect(facts(payloadFields('tool_classification', { tool_name: 'crm.update', tool_version: 2, base_risk: 'high', reversibility: 'compensable' })))
    .toEqual([['Tool', 'crm.update'], ['Version', '2'], ['Base risk', 'High'], ['Reversibility', 'Compensable']]);
  expect(payloadFields('entitlement_prod', { pack: 'agp.policy', enabled: true, environment: 'prod' })).toBeNull();
  expect(payloadFields('audit_admin', { action: 'purge', target: 'hold-7' })).toBeNull();
  expect(payloadFields('tool_classification', { tool_name: 'crm.update', tool_version: 2, base_risk: 'severe', reversibility: 'compensable' })).toBeNull();
});

test('tool attributes trusted issuer and matrix payloads read their fields as text', () => {
  const attributes = { tool_name: 'crm.update', tool_version: 2, output_classification: 'confidential', reads_private_data: true,
    ingests_untrusted_content: false, external_egress: true, output_schema: null, base_revision: 5 };
  expect(facts(payloadFields('tool_attributes', attributes))).toEqual([['Tool', 'crm.update'], ['Version', '2'], ['Output classification', 'Confidential'],
    ['Reads private data', 'Yes'], ['Ingests untrusted content', 'No'], ['External egress', 'Yes'], ['Replaces revision', '5'], ['Output schema', 'None']]);
  expect(markup(payloadFields('tool_attributes', { ...attributes, output_schema: { type: 'object' } }), 'Output schema'))
    .toBe('<pre class="ag-pre">{\n  &quot;type&quot;: &quot;object&quot;\n}</pre>');
  const issuer = { action: 'put', name: 'partner', issuer: 'https://idp.example.com', audience: 'tool-gw:t', jwks_uri: 'https://idp.example.com/jwks',
    agent_claim: 'sub', max_lifetime_seconds: 900, subjects: { 'svc-a': AGENT } };
  expect(facts(payloadFields('trusted_issuer', issuer))).toEqual([['Action', 'Add or replace'], ['Name', 'partner'],
    ['Replaces revision', 'Any: whatever is registered when it is approved'], ['Issuer', 'https://idp.example.com'],
    ['Audience', 'tool-gw:t'], ['Key set address', 'https://idp.example.com/jwks'], ['Agent claim', 'sub'], ['Longest token lifetime', '900 seconds'],
    ['Subjects and their agents', `svc-a acts as ${AGENT}`]]);
  expect(facts(payloadFields('trusted_issuer', { action: 'remove', name: 'partner' }))).toEqual([['Action', 'Remove'], ['Name', 'partner'],
    ['Replaces revision', 'Any: whatever is registered when it is approved']]);
  expect(facts(payloadFields('sod_matrix', { matrix: { rules: {} }, base_version: 3 }))).toEqual([['Replaces version', '3'], ['Matrix', '{\n  &quot;rules&quot;: {}\n}']]);
  expect(markup(payloadFields('sod_matrix', { matrix: { blob: 'x'.repeat(70_000) }, base_version: 3 }), 'Matrix')).toContain(CUT_TEXT);
  for (const [kind, bad] of [['trusted_issuer', { ...issuer, subjects: { 'svc-a': 7 } }], ['trusted_issuer', { action: 'remove', name: 'partner', issuer: 'x' }],
    ['sod_matrix', { matrix: [], base_version: 3 }], ['tool_attributes', { ...attributes, output_schema: 'none' }]] as const) {
    expect(payloadFields(kind, bad), `${kind} ${JSON.stringify(bad).slice(0, 60)}`).toBeNull();
  }
});

test('a payload that does not read gives null', () => {
  for (const kind of ['benchmark_change', 'constructor', '__proto__', '']) expect(payloadFields(kind, {}), kind).toBeNull();
  for (const payload of [null, 'x', [], 7]) expect(payloadFields('audit_admin', payload), JSON.stringify(payload)).toBeNull();
  expect(payloadFields('audit_admin', { action: 'archive_export', target: 'a', extra: 1 }), 'a closed payload with another key').toBeNull();
  expect(facts(payloadFields('role_mapping', { document: { groups: { a: 'admin' }, precedence: [] }, base_revision: 2 }))).toEqual([['Replaces revision', '2']]);
  expect(payloadFields('role_mapping', { document: { groups: { a: 'admin' }, precedence: [] }, base_revision: 2, note: 'x' })).toBeNull();
  expect(baseMapping({ groups: { a: 'admin' }, precedence: ['admin'] })).toEqual({ groups: { a: 'admin' }, precedence: ['admin'] });
  for (const value of [null, undefined, [], { groups: { a: 'root' } }]) expect(baseMapping(value), JSON.stringify(value)).toBeNull();
});

test('an issuer change shows the revision it was written against', () => {
  const put = { action: 'put', name: 'partner', issuer: 'https://idp.example.com', audience: 'tool-gw:t', jwks_uri: 'https://idp.example.com/jwks',
    agent_claim: 'sub', max_lifetime_seconds: 900, subjects: { 'svc-a': AGENT } };
  for (const payload of [put, { action: 'remove', name: 'partner' }]) {
    for (const [base, text] of [[4, '4'], [0, 'None: the name must not be registered']] as const) {
      expect(facts(payloadFields('trusted_issuer', { ...payload, base_revision: base })), `${payload.action} ${base}`).toContainEqual(['Replaces revision', text]);
    }
    for (const base of [-1, 1.5, '4', null, undefined]) {
      expect(payloadFields('trusted_issuer', { ...payload, base_revision: base }), `${payload.action} ${base}`).toBeNull();
    }
  }
});

test('payload targets carry the names of agents only', () => {
  const names = { [AGENT]: 'Billing bot' };
  const grant = { reason: 'incident', expires_at: FUTURE, target_id: AGENT };
  const target = (kind: string, payload: unknown) => facts(payloadFields(kind, payload, { killLinks: false, names }))?.find(([label]) => label === 'Target')?.[1];
  expect(target('break_glass', { ...grant, target_type: 'agent' })).toBe(`Billing bot ${AGENT}`);
  expect(target('break_glass', { ...grant, target_type: 'agent_version' })).toBe(AGENT);
  expect(target('kill_recovery', { kill_id: KILL, scope: 'agent', scope_id: AGENT })).toBe(`Billing bot ${AGENT}`);
  expect(target('kill_recovery', { kill_id: KILL, scope: 'tool', scope_id: 'crm.update' })).toBe('crm.update');
});
