'use server';

import { agentRunTimeline } from '../../lib/api/calls';
import { request } from '../../lib/api/request';
import { type TimelineRead, parseTimeline } from './runs';

/** The run detail's poll: one passive timeline read, so it neither slides the idle timer nor marks the session seen. */
export async function refreshRun(runId: string): Promise<TimelineRead> {
  const outcome = await request(agentRunTimeline, { run: runId }, { passive: true });
  if (outcome.kind === 'unauthenticated') return { kind: 'signed_out' };
  const timeline = outcome.kind === 'ok' ? parseTimeline(outcome.data) : null;
  return timeline === null ? { kind: 'failed' } : { kind: 'ok', timeline };
}
