import { describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import type { ReactElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: () => undefined }) }));

import { AccessProvider } from '../../components/access';
import { CreateChangeRequest, DecideChangeRequest, ToolClassificationPayload } from '../../components/governance/ChangeRequestActions';
import { buildPayload, CHANGE_KINDS, kindLabel, kindSpec, rolePairText, toolClassificationRows } from '../../lib/governance/change-requests';

// the tool_classification change request kind in the UI.
const PAYLOAD = { tool_name: 'repo.read_file', tool_version: 2, base_risk: 'low', reversibility: 'reversible' };
const MAKER = '018f6b2a-7c3e-7a11-9b4d-00000000d0a5';
const asRole = (role: string, ui: ReactElement) => renderToStaticMarkup(<AccessProvider access={{ role, capabilities: role === 'change-approver' ? ['change_request.decide'] : ['agent.manage'], principalId: '018f6b2a-7c3e-7a11-9b4d-00000000d0aa' }}>{ui}</AccessProvider>);

describe('tool_classification kind', () => {
  it('is a listed kind: agent-owner, operator and admin make it, only the change approver checks it', () => {
    const spec = kindSpec('tool_classification');
    expect(CHANGE_KINDS.map((k) => k.kind)).toContain('tool_classification');
    expect(spec?.makers).toEqual(['admin', 'operator', 'agent-owner']);
    expect(spec?.checkers).toEqual(['change-approver']);
    expect(spec?.beyondCap).toEqual([]);
    expect(kindLabel('tool_classification', PAYLOAD)).toContain('Tool classification');
    expect(rolePairText(spec!)).toContain('Makers: admin, operator, agent-owner');
  });

  it('builds exactly the closed payload the server validates', () => {
    const built = buildPayload(kindSpec('tool_classification')!, { tool_name: ' repo.read_file ', tool_version: '2', base_risk: 'low', reversibility: 'reversible' }, (v) => v);
    expect(built).toEqual({ payload: PAYLOAD });
    expect(buildPayload(kindSpec('tool_classification')!, { ...PAYLOAD, tool_version: '0' } as never, (v) => v)).toHaveProperty('error');
  });

  it('shows the tool version and the declared class to the approver, and nothing for another payload', () => {
    expect(toolClassificationRows(PAYLOAD)?.map((r) => [r.label, r.value])).toEqual([
      ['Tool', 'repo.read_file'], ['Version', '2'], ['Declared base risk', 'low'], ['Declared reversibility', 'reversible']]);
    for (const bad of [null, 'x', [], { target: 'policy_overlay' }, { tool_name: 'a', tool_version: '2' }]) expect(toolClassificationRows(bad)).toBeNull();
    const html = renderToStaticMarkup(<ToolClassificationPayload kind="tool_classification" payload={PAYLOAD} />);
    expect(html).toContain('data-testid="tool-classification-payload"');
    expect(html).toContain('repo.read_file');
    expect(renderToStaticMarkup(<ToolClassificationPayload kind="policy_change" payload={PAYLOAD} />)).toBe('');
  });

  it('tells a change approver it is a valid checker, and an agent owner it is not', () => {
    const decide = <DecideChangeRequest id="018f6b2a-7c3e-7a11-9b4d-00000000f001" kind="tool_classification" makerId={MAKER} />;
    expect(asRole('change-approver', decide)).toContain('is a valid checker for this kind');
    expect(asRole('agent-owner', decide)).toContain('is not a checker for this kind');
  });

  it('offers the kind in the propose form', () => {
    const html = asRole('agent-owner', <CreateChangeRequest />);
    expect(html).toContain('<option value="tool_classification">');
  });

  it('the change-request page renders the rows in the detail panel', () => {
    const page = readFileSync(path.resolve(__dirname, '../../app/governance/change-requests/page.tsx'), 'utf8');
    expect(page).toContain('<ToolClassificationPayload kind={text(cr.kind)} payload={cr.payload} />');
  });
});
