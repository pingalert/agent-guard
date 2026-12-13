import { describe, expect, it } from 'vitest';
import { refusalText } from '../../components/agents/AgentRegister';

// the registry has no unique-name rule (migration 0001 has only the idempotency key
// unique), so a 409 on POST /v1/agents is an idempotency conflict, never a duplicate name.
describe('agent registration refusal copy', () => {
  it('does not claim a duplicate name for a 409', () => {
    const text = refusalText('agent', 409, 'admin');
    expect(text).not.toMatch(/name/i);
    expect(text).toMatch(/repeat/);
  });
  it('keeps the version 409 sentence', () => {
    expect(refusalText('version', 409, 'admin')).toContain('conflicts with one that already exists');
  });
});
