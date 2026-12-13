/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// the advisor header strip's "Run now" (POST /v1/policy/advisor/run, agent.manage). It shows
// the created and unchanged counts, then refreshes the server page so the list and the status follow.
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { runAdvisor } from '../../lib/api/advisor';
import { forbiddenCopy, POLICY_DRAFT } from '../../lib/access';
import { useActionGate } from '../access';
import { Button } from '../ui/Button';
import { Alert } from '../ui/States';

export function AdvisorRunBar() {
  const router = useRouter();
  const gate = useActionGate(POLICY_DRAFT);
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<{ tone: 'success' | 'warning'; text: string } | null>(null);

  async function run() {
    setBusy(true);
    setOutcome(null);
    const result = await runAdvisor();
    setBusy(false);
    if (result.ok) {
      const { created, unchanged, open } = result.value;
      setOutcome({ tone: 'success', text: `The advisor ran: ${created} new, ${unchanged} unchanged, ${open} open.` });
      router.refresh();
    } else if (result.status === 403) setOutcome({ tone: 'warning', text: forbiddenCopy(gate.role) });
    else if (result.status === 401) setOutcome({ tone: 'warning', text: 'Your session has ended. Sign in again to continue.' });
    else if (result.status === 404) setOutcome({ tone: 'warning', text: 'Run now: not found, or the advisor is not enabled.' });
    // a run now less than a minute after the tenant's last run is refused.
    else if (result.status === 429) setOutcome({ tone: 'warning', text: 'The advisor ran less than a minute ago. Nothing was changed. Try again in a minute.' });
    else setOutcome({ tone: 'warning', text: 'The advisor could not run right now. Nothing was changed. Try again.' });
  }

  return <div className="stack-tight">
    <div className="button-row">
      <Button variant="primary" data-testid="advisor-run" disabled={busy} onClick={() => void run()}
        denied={!gate.allowed} disabledReason={gate.allowed ? undefined : gate.reason}>{busy ? 'Running…' : 'Run now'}</Button>
    </div>
    {outcome ? <Alert tone={outcome.tone} role="status" data-testid="advisor-run-outcome">{outcome.text}</Alert> : null}
  </div>;
}
