'use client';

import { type ReactElement, useState } from 'react';
import { Button, CopyableId, DetailPanel, StatusBadge } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import { COMPLIANCE_CAPABILITY, COMPLIANCE_PATH, VERIFY_INTRO, VERIFY_MAX_BYTES, VERIFY_TITLE, type VerifyResult, verifyNotice, verifyReport } from './compliance';

/** The chosen file (never its text) and the last answer. */
export type VerifyState = { file: File | null; busy: boolean; result: VerifyResult | null };

export function VerifyAnswer({ result, canManageLicence }: { result: VerifyResult; canManageLicence: boolean }): ReactElement {
  if (result.kind === 'failed') {
    return <OutcomeState outcome={result.outcome} capability={COMPLIANCE_CAPABILITY} retryHref={COMPLIANCE_PATH} canManageLicence={canManageLicence} />;
  }
  const notice = verifyNotice(result);
  return (
    <div role="status">
      <p><StatusBadge status={notice.badge.status} label={notice.badge.label} /></p>
      <p>{notice.text}</p>
      {notice.code !== null ? <p>Answer <code className="ag-code">{notice.code}</code></p> : null}
      {notice.keyId !== null ? <p>Signing key <CopyableId value={notice.keyId} label="signing key ID" /></p> : null}
    </div>
  );
}

export function VerifyReportView({ state, canManageLicence, onChoose, onVerify }: {
  state: VerifyState; canManageLicence: boolean; onChoose: (file: File | null) => void; onVerify: () => void;
}): ReactElement {
  return (
    <DetailPanel title={VERIFY_TITLE} fields={[]}>
      <p>{VERIFY_INTRO}</p>
      <div className="ag-field">
        <label className="ag-field-label" htmlFor="verify-file">Report file (JSON)</label>
        <input className="ag-input" id="verify-file" type="file" accept="application/json,.json" onChange={event => onChoose(event.currentTarget.files?.[0] ?? null)} />
      </div>
      <div className="ag-form-actions">
        <Button variant="primary" disabled={state.file === null || state.busy} onClick={onVerify}>Verify</Button>
      </div>
      {state.result !== null ? <VerifyAnswer result={state.result} canManageLicence={canManageLicence} /> : null}
    </DetailPanel>
  );
}

export function VerifyReport({ canManageLicence }: { canManageLicence: boolean }): ReactElement {
  const [keeper] = useState({ keep: keyKeeper() });
  const [state, setState] = useState<VerifyState>({ file: null, busy: false, result: null });

  async function verify() {
    const file = state.file;
    if (file === null || state.busy) return;
    setState({ file, busy: true, result: null });
    // The text lives only in this call: it is posted and dropped, never put in state, the page, a URL or storage.
    const text = file.size > VERIFY_MAX_BYTES ? null : await file.text();
    const result: VerifyResult = text === null ? { kind: 'too_large' } : await verifyReport(text, keeper.keep(text));
    setState({ file, busy: false, result });
  }

  return <VerifyReportView state={state} canManageLicence={canManageLicence}
    onChoose={file => setState({ file, busy: false, result: null })}
    onVerify={() => void verify()} />;
}
