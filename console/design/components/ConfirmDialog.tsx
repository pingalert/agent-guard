'use client';

import { type KeyboardEvent, useEffect, useId, useRef, useState } from 'react';
import { Button } from './Button';
import { CopyableId } from './CopyableId';

export type ReasonRule = 'none' | 'optional' | 'required';
export const REASON_MAX = 500;

/** Why the reason cannot be sent: counted in characters after trimming; 1 to 500 when required, 0 to 500 when optional. */
export function reasonProblem(reason: string, rule: ReasonRule): 'missing' | 'too_long' | null {
  if (rule === 'none') return null;
  const length = [...reason.trim()].length;
  if (rule === 'required' && length === 0) return 'missing';
  if (length > REASON_MAX) return 'too_long';
  return null;
}

/** The reason handed to onConfirm: trimmed, or undefined when the rule takes none or nothing was written. */
export function confirmedReason(text: string, rule: ReasonRule): string | undefined {
  const trimmed = text.trim();
  return rule === 'none' || trimmed === '' ? undefined : trimmed;
}

/**
 * Moves focus into an opened dialog (its reason box, else the dialog itself) and returns the function that gives
 * focus back to `active`, the element that held it before. The dialog is fixed in place, so nothing scrolls.
 */
export function focusDialog(dialog: Pick<HTMLElement, 'focus' | 'querySelector'>, active: Pick<HTMLElement, 'focus'> | null): () => void {
  (dialog.querySelector('textarea') ?? dialog).focus({ preventScroll: true });
  return () => active?.focus({ preventScroll: true });
}

export type ConfirmTarget = { label: string; name: string; id?: string };

export type ConfirmDialogProps = {
  open: boolean;
  title: string;
  confirmLabel: string;
  target: ConfirmTarget;
  reason?: ReasonRule;
  defaultReason?: string;
  destructive?: boolean;
  busy?: boolean;
  /** The trimmed reason, or undefined when there is none. */
  onConfirm: (reason: string | undefined) => void;
  onCancel: () => void;
};

/** Confirms a destructive or privileged action, naming its target; asks for a reason where the API takes one. */
export function ConfirmDialog({ open, title, confirmLabel, target, reason = 'none', defaultReason = '', destructive, busy, onConfirm, onCancel }: ConfirmDialogProps) {
  const [text, setText] = useState(defaultReason);
  const id = useId();
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    if (!open || dialog === null) return undefined;
    const active = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    return focusDialog(dialog, active);
  }, [open]);
  if (!open) return null;
  const problem = reasonProblem(text, reason);
  const length = [...text.trim()].length;
  function onKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === 'Escape') onCancel();
  }
  return (
    <div className="ag-dialog-backdrop">
      <div className="ag-dialog" ref={ref} tabIndex={-1} role="dialog" aria-modal="true" aria-labelledby={`${id}-title`} aria-describedby={`${id}-target`} onKeyDown={onKeyDown}>
        <h2 className="ag-dialog-title" id={`${id}-title`}>{title}</h2>
        <p className="ag-dialog-target" id={`${id}-target`}>
          {target.label} <strong>{target.name}</strong>
          {target.id ? <CopyableId value={target.id} /> : null}
        </p>
        {reason !== 'none' ? (
          <div className="ag-field">
            <label className="ag-field-label" htmlFor={`${id}-reason`}>{reason === 'required' ? 'Reason' : 'Reason (optional)'}</label>
            <textarea className="ag-input ag-textarea" id={`${id}-reason`} name="reason" required={reason === 'required'}
              aria-invalid={problem === 'too_long' ? 'true' : undefined} value={text} onChange={event => setText(event.target.value)} />
            <span className="ag-dialog-count">{length} / {REASON_MAX}</span>
            {problem === 'too_long' ? <p className="ag-field-error">Use {REASON_MAX} characters at most.</p> : null}
          </div>
        ) : null}
        <div className="ag-dialog-actions">
          <Button onClick={onCancel}>Cancel</Button>
          <Button variant={destructive ? 'danger' : 'primary'} disabled={busy || problem !== null}
            onClick={() => onConfirm(confirmedReason(text, reason))}>{confirmLabel}</Button>
        </div>
      </div>
    </div>
  );
}
