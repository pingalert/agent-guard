import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { canReenable, toRecoveryView, type KillRecoveryViewV1Wire, type RecoveryViewRow } from '../../lib/api/kill';
import { RecoveryWizard } from '../../components/operator/RecoveryWizard';
import { KillConsole } from '../../components/operator/KillConsole';
import fixture from '../../e2e/fixtures/kill-one-agent.json';

// operator kill console + recovery wizard. Unit tests required: scope
// validation, expiry, acknowledgement, and state-transition -- on the UI side that means
// toRecoveryView's presence-checked mapping (fails closed to 'invalid'), canReenable's
// fail-closed scope confirmation gate (mirrors the server's "re-enable of a different
// scope fails closed"), and RecoveryWizard/KillConsole's structural (not CSS-hidden)
// per-state rendering -- same convention as ui/tests/inventory/badges.test.tsx.

interface FixtureState extends KillRecoveryViewV1Wire {
  expected_ui_state: RecoveryViewRow['state'];
  expected_actions: string[];
}

const states = fixture.states as unknown as Record<
  'engaged' | 'acknowledged' | 'reenabled' | 'expired' | 'expired_after_acknowledged' | 'invalid',
  FixtureState
>;
const wrongScope = fixture.wrong_scope_confirmation;

describe('toRecoveryView — presence-checked, fails closed', () => {
  for (const [name, state] of Object.entries(states)) {
    it(`${name}: maps to ui state ${state.expected_ui_state}`, () => {
      const row = toRecoveryView(state);
      expect(row.state).toBe(state.expected_ui_state);
    });
  }

  it('mttk_ms round-trips for the acknowledged fixture', () => {
    const row = toRecoveryView(states.acknowledged);
    expect(row.mttk_ms).toBe(states.acknowledged.mttk_ms);
  });

  it('null/undefined input fails closed to invalid without throwing', () => {
    expect(() => toRecoveryView(null)).not.toThrow();
    expect(() => toRecoveryView(undefined)).not.toThrow();
    expect(toRecoveryView(null).state).toBe('invalid');
  });

  it('an unrecognized scope value fails closed to invalid', () => {
    const row = toRecoveryView({ id: 'x', scope: 'workspace', scope_id: 'y', reason: 'r', expires_at: null, ack_at: null, status: 'engaged' });
    expect(row.state).toBe('invalid');
    expect(row.scope).toBe('unknown');
  });

  it('a missing or unrecognized status fails closed to invalid even with valid id/scope/scope_id', () => {
    const missing = toRecoveryView({ id: 'x', scope: 'agent', scope_id: 'y', reason: 'r', expires_at: null, ack_at: null });
    expect(missing.state).toBe('invalid');
    const malformed = toRecoveryView({ id: 'x', scope: 'agent', scope_id: 'y', reason: 'r', expires_at: null, ack_at: null, status: 'unheard_of' });
    expect(malformed.state).toBe('invalid');
  });

  it('expired maps straight from the wire status, distinct from acknowledged even though ack_at is set', () => {
    const row = toRecoveryView(states.expired_after_acknowledged);
    expect(row.state).toBe('expired');
    expect(row.ack_at).not.toBeNull();
  });
});

describe('canReenable — the fail-closed scope confirmation gate (a different scope fails closed)', () => {
  const acknowledged = toRecoveryView(states.acknowledged);
  const engaged = toRecoveryView(states.engaged);
  const reenabled = toRecoveryView(states.reenabled);

  it('exact scope + scope_id confirmation on an acknowledged row is allowed', () => {
    expect(canReenable(acknowledged, acknowledged.scope, acknowledged.scope_id)).toBe(true);
  });

  it('the fixture wrong-scope confirmation is blocked', () => {
    expect(canReenable(acknowledged, wrongScope.scope, wrongScope.scope_id)).toBe(false);
  });

  it('a merely-similar scope_id (not an exact match) is blocked', () => {
    expect(canReenable(acknowledged, acknowledged.scope, acknowledged.scope_id + 'x')).toBe(false);
    expect(canReenable(acknowledged, acknowledged.scope, '')).toBe(false);
  });

  it('an engaged (not yet acknowledged) row can never be confirmed for re-enable', () => {
    expect(canReenable(engaged, engaged.scope, engaged.scope_id)).toBe(false);
  });

  it('an already-reenabled row can never be confirmed again', () => {
    expect(canReenable(reenabled, reenabled.scope, reenabled.scope_id)).toBe(false);
  });

  it('an expired row can never be confirmed for re-enable, even with the exact scope/scope_id', () => {
    const expired = toRecoveryView(states.expired);
    expect(canReenable(expired, expired.scope, expired.scope_id)).toBe(false);
    const expiredAfterAck = toRecoveryView(states.expired_after_acknowledged);
    expect(canReenable(expiredAfterAck, expiredAfterAck.scope, expiredAfterAck.scope_id)).toBe(false);
  });
});

describe('RecoveryWizard — structural per-state rendering, not CSS-hidden', () => {
  it('engaged: only an acknowledge control, no re-enable form', () => {
    const html = renderToStaticMarkup(<RecoveryWizard row={toRecoveryView(states.engaged)} />);
    expect(html).toContain('data-action="acknowledge"');
    expect(html).not.toContain('data-testid="reenable-form"');
    expect(html).not.toContain('data-action="reenable"');
  });

  it('acknowledged: a re-enable form whose submit starts disabled (no confirmation typed yet)', () => {
    const html = renderToStaticMarkup(<RecoveryWizard row={toRecoveryView(states.acknowledged)} />);
    expect(html).not.toContain('data-action="acknowledge"');
    expect(html).toContain('data-testid="reenable-form"');
    const submitMatch = html.match(/<button[^>]*data-testid="reenable-submit"[^>]*>/);
    expect(submitMatch).not.toBeNull();
    expect(submitMatch![0]).toMatch(/\bdisabled=""/);
    expect(html).toContain(states.acknowledged.mttk_ms + ' ms');
  });

  it('reenabled: a recovered notice, no mutating control at all', () => {
    const html = renderToStaticMarkup(<RecoveryWizard row={toRecoveryView(states.reenabled)} />);
    expect(html).toContain('data-testid="recovered-notice"');
    expect(html).not.toContain('data-action="acknowledge"');
    expect(html).not.toContain('data-action="reenable"');
    expect(html).not.toContain('<button');
  });

  it('expired: a distinct expired notice, no acknowledge or re-enable control at all', () => {
    const html = renderToStaticMarkup(<RecoveryWizard row={toRecoveryView(states.expired)} />);
    expect(html).toContain('data-testid="expired-notice"');
    expect(html).not.toContain('data-testid="recovered-notice"');
    expect(html).not.toContain('data-action="acknowledge"');
    expect(html).not.toContain('data-action="reenable"');
    expect(html).not.toContain('<button');
    expect(html).not.toContain('<form');
  });

  it('expired after acknowledged: still the expired notice, not "acknowledged", and no re-enable form', () => {
    const html = renderToStaticMarkup(<RecoveryWizard row={toRecoveryView(states.expired_after_acknowledged)} />);
    expect(html).toContain('data-testid="expired-notice"');
    expect(html).not.toContain('data-testid="reenable-form"');
    expect(html).not.toContain('<button');
  });

  it('invalid: an alert only, no form and no button at all', () => {
    const html = renderToStaticMarkup(<RecoveryWizard row={toRecoveryView(states.invalid)} />);
    expect(html).toContain('role="alert"');
    expect(html).not.toContain('<button');
    expect(html).not.toContain('<form');
  });

  it('never claims Copilot or hosted control anywhere', () => {
    for (const state of Object.values(states)) {
      const html = renderToStaticMarkup(<RecoveryWizard row={toRecoveryView(state)} />).toLowerCase();
      expect(html).not.toContain('copilot');
      expect(html).not.toContain('hosted control');
    }
  });
});

describe('KillConsole — engage form requires scope, scope_id and reason before it can submit', () => {
  it('renders the engage form with the submit disabled until scope_id and reason are present', () => {
    const html = renderToStaticMarkup(<KillConsole />);
    expect(html).toContain('data-testid="engage-form"');
    const submitMatch = html.match(/<button[^>]*data-testid="engage-submit"[^>]*>/);
    expect(submitMatch).not.toBeNull();
    expect(submitMatch![0]).toMatch(/\bdisabled=""/);
  });

  it('shows no engaged kills before any engage call', () => {
    const html = renderToStaticMarkup(<KillConsole />);
    expect(html).toContain('data-testid="no-kills"');
  });

  it('offers every known scope in the scope selector', () => {
    const html = renderToStaticMarkup(<KillConsole />);
    for (const scope of ['agent_version', 'agent', 'tool', 'purpose', 'tenant']) {
      expect(html).toContain(`value="${scope}"`);
    }
  });
});
