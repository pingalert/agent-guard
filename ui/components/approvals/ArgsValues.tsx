/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required (Playwright's own
// jsx transform, exercised by ui/e2e/approval-review.spec.ts).
//
// argument values for one approval, under T01's ArgsDisplay (which shows the
// bound call and digest and stays unchanged). The values come only from
// GET /v1/approvals/{id}/arguments (ui/lib/api/approval-arguments.ts), already redacted by the
// server with the secret-scan.v1 rules, or withheld with a reason. Rendered read-only. A body
// whose args_sha256 is not the digest the approval binds, or any non-200 or unverifiable
// response, renders "unavailable, retry" and nothing from the body. Arguments are never
// rendered when the state is withheld. Nothing here logs.

import type { CallBinding } from './ArgsDisplay';
import type { ArgumentsResult, JsonValue, WithheldReason } from '../../lib/api/approval-arguments';

export const WITHHELD_COPY: Record<WithheldReason, string> = {
  classification_withheld: 'Withheld: the call is labeled confidential or secret, so its arguments are never shown here.',
  classification_unknown: 'Withheld: the call carries a classification label the server could not verify.',
  pii_withheld: 'Withheld: the call is labeled as carrying personal data.',
  unsafe_output: 'Withheld: the server could not prove the redacted arguments free of secrets.',
};

function Value({ value }: { value: JsonValue }) {
  if (value === null || typeof value !== 'object') {
    return <code data-testid="args-scalar">{value === null ? 'null' : String(value)}</code>;
  }
  if (Array.isArray(value)) {
    return <ol className="args-list">{value.map((item, i) => <li key={i}><Value value={item} /></li>)}</ol>;
  }
  return (
    <dl className="args-object">
      {Object.entries(value).map(([key, child]) => (
        <div key={key} className="args-entry">
          <dt><code>{key}</code></dt>
          <dd><Value value={child} /></dd>
        </div>
      ))}
    </dl>
  );
}

export function ArgsValues({ result, binding }: { result: ArgumentsResult; binding: CallBinding }) {
  if (result.status !== 'ok' || result.view.approvalId !== binding.approvalId || result.view.argsSha256 !== binding.argsSha256) {
    return (
      <section className="args-values" data-testid="args-values" data-state="unavailable" aria-label="Argument values">
        <p data-testid="args-unavailable">Argument values are unavailable right now; retry by reloading the inbox.</p>
      </section>
    );
  }
  const { view } = result;
  if (view.state === 'withheld' || !view.arguments) {
    const reason = view.withheldReason ?? 'unsafe_output';
    return (
      <section className="args-values" data-testid="args-values" data-state="withheld" aria-label="Argument values">
        <p data-testid="args-withheld-reason" data-reason={reason}>{WITHHELD_COPY[reason]}</p>
      </section>
    );
  }
  const count = view.redactedCount;
  return (
    <section className="args-values" data-testid="args-values" data-state="redacted" aria-label="Argument values">
      <p data-testid="args-redaction">
        {`The server redacted ${count} ${count === 1 ? 'value' : 'values'} (${view.rulesVersion}) before sending these arguments.`}
      </p>
      <div data-testid="args-tree"><Value value={view.arguments} /></div>
    </section>
  );
}
