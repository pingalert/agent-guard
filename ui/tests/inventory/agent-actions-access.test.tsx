import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { AccessProvider } from '../../components/access';
import { AgentActions, postRun } from '../../components/agents/AgentActions';
import { EXECUTE_DEFAULT_ENVIRONMENT, EXECUTE_DEFAULT_PURPOSE, type InventoryAction } from '../../lib/api/agents';
import { NextSteps } from '../../components/agents/AgentRegister';

// a role without a right does not see the button for it (the notice says why), and the
// "Next:" sentence names the version it is about.
const AGENT = '01999999-0000-7000-8000-0000000000b1';
// The server keeps sending `qualify` in available_actions until the data plane is gone; the UI does not know it.
const render = (caps: string[], actions: string[] = ['execute', 'qualify']) => renderToStaticMarkup(
  <AccessProvider access={{ role: 'agent_owner', capabilities: caps }}>
    <AgentActions agentId={AGENT} actions={actions as InventoryAction[]} />
  </AccessProvider>);

describe('AgentActions by role', () => {
  it('shows no action buttons to a role with neither agent.manage nor dataset.write, only the reason', () => {
    const html = render([]);
    for (const a of ['execute', 'break-glass']) expect(html).not.toContain(`data-action="${a}"`);
    expect(html).toContain('no access');
  });
  // run-start break-glass left with the qualification gate it bypassed:
  // the route is unmounted, so no role is offered it; agent.manage alone, or with dataset.write, sees Execute.
  it('shows Execute and never Break-glass', () => {
    for (const caps of [['agent.manage'], ['agent.manage', 'dataset.write'], ['dataset.write'], []]) {
      const html = render(caps);
      expect(html).not.toContain('data-action="break-glass"');
      expect(html).not.toContain('Break-glass run');
      expect(html).not.toContain('break-glass');
      if (caps.includes('agent.manage')) expect(html).toContain('data-action="execute"');
      else expect(html).not.toContain('data-action="execute"');
    }
  });
  it('renders nothing for an action it does not know (qualify), and never a Qualify control', () => {
    expect(render(['agent.manage', 'dataset.write'], ['qualify'])).toBe('');
    const html = render(['agent.manage', 'dataset.write']);
    expect(html).not.toContain('data-action="qualify"');
    expect(html).not.toContain('Qualify');
  });
});

describe('NextSteps', () => {
  it('names the version', () => {
    expect(renderToStaticMarkup(<NextSteps ordinal={3} />)).toContain('grant version 3 tools on');
    expect(renderToStaticMarkup(<NextSteps />)).toContain('grant the version tools on');
    expect(renderToStaticMarkup(<NextSteps ordinal={3} />)).not.toContain('/eval');
  });
});

describe('postRun refusals', () => {
  // the composed server has no run-start qualification guard, so a 412 is an ordinary refusal.
  it('a 412 is the server\'s refusal, with no qualification wording', async () => {
    const fetcher = async () => new Response(JSON.stringify({ message: 'precondition failed' }), { status: 412 });
    const outcome = await postRun(AGENT, '01999999-0000-7000-8000-0000000000c1', EXECUTE_DEFAULT_PURPOSE, EXECUTE_DEFAULT_ENVIRONMENT, 'agent-owner', fetcher);
    expect(outcome?.tone).toBe('error');
    expect(outcome?.text.startsWith('Execute refused (412)')).toBe(true);
    expect(outcome?.text).not.toContain('qualification');
  });
});
