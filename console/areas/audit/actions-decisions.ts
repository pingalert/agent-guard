'use server';

import { decisionVerify, policyDrafts, policyVersions } from '../../lib/api/calls';
import { request } from '../../lib/api/request';
import { type TargetList, type VerifyResult, draftOptions, isDecisionId, versionOptions } from './decision';

/** Verify signature: one read of the verify route, only on request, because each check appends an audit row. */
export async function verifyDecision(id: string): Promise<VerifyResult> {
  if (!isDecisionId(id)) return { kind: 'failed', outcome: { kind: 'not_found' } };
  const outcome = await request(decisionVerify, { id });
  if (outcome.kind !== 'ok') return { kind: 'failed', outcome };
  const view = outcome.data;
  const usable = view !== null && typeof view === 'object' && typeof view.valid === 'boolean' && typeof view.reason === 'string'
    && typeof view.stage_signed === 'boolean';
  return usable ? { kind: 'result', view } : { kind: 'failed', outcome: { kind: 'retry' } };
}

/** The replay targets of one kind, read only once the person chooses that kind: published versions, or drafts. */
export async function replayTargets(kind: 'version' | 'draft'): Promise<TargetList> {
  if (kind === 'version') {
    const outcome = await request(policyVersions, {});
    if (outcome.kind !== 'ok') return { kind: 'failed', outcome };
    return Array.isArray(outcome.data?.items) ? { kind: 'ok', options: versionOptions(outcome.data.items) } : { kind: 'failed', outcome: { kind: 'retry' } };
  }
  const outcome = await request(policyDrafts, {}, { query: { state: 'draft' } });
  if (outcome.kind !== 'ok') return { kind: 'failed', outcome };
  return Array.isArray(outcome.data?.items) ? { kind: 'ok', options: draftOptions(outcome.data.items) } : { kind: 'failed', outcome: { kind: 'retry' } };
}
