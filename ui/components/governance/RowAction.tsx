/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// one POST from a table row (revoke, retire): the button, gated on the capabilities
// (all of them), and its answer inline under it. The list refreshes after a success.
import { govWrite, text } from '../../lib/api/gov';
import { Button, type ButtonVariant } from '../ui/Button';
import { useActionGate } from '../access';
import { OutcomeAlert, useAction, useGateAll } from './shared';

export function RowAction({ label, busyLabel, path, keyKind, capabilities, action: matrixAction, variant = 'danger', body, done, testId }: {
  label: string; busyLabel: string; path: string; keyKind: string; capabilities?: readonly string[]; variant?: ButtonVariant;
  /** One action of rbac.matrix.v2 the control needs (a scoped one is offered to agent.manage holders too); replaces `capabilities`. */
  action?: string;
  body?: Record<string, unknown>; done: string; testId?: string;
}) {
  const everyCapability = useGateAll(capabilities ?? []);
  const oneAction = useActionGate(matrixAction ?? '');
  const gate = matrixAction ? oneAction : everyCapability;
  const action = useAction();
  return <div className="stack-tight">
    <div className="button-row"><Button size="sm" variant={variant} data-action={testId ?? keyKind} disabled={action.busy}
      denied={!gate.allowed} disabledReason={gate.allowed ? undefined : gate.reason}
      onClick={() => void action.run(label, () => govWrite('POST', path, keyKind, body ?? {}), (b) => `${done}${b.state ? ` (${text(b.state)})` : ''}.`)}>
      {action.busy ? busyLabel : label}
    </Button></div>
    <OutcomeAlert outcome={action.outcome} />
  </div>;
}
