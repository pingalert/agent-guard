import { renderToStaticMarkup } from 'react-dom/server';
import { expect, it } from 'vitest';
import { ConfirmDialog, type ReasonRule, REASON_MAX, confirmedReason, focusDialog, reasonProblem } from '../../design/components/ConfirmDialog';

const noop = () => undefined;
const target = { label: 'Agent', name: 'payments-reconciler', id: 'agent-placeholder-1' };

function dialog(reason: ReasonRule, defaultReason?: string) {
  return renderToStaticMarkup(
    <ConfirmDialog open title="Kill this agent?" confirmLabel="Kill agent" destructive target={target}
      reason={reason} defaultReason={defaultReason} onConfirm={noop} onCancel={noop} />);
}

function confirmButton(html: string): string {
  const match = /<button[^>]*>Kill agent<\/button>/.exec(html);
  expect(match, 'the confirm button').not.toBeNull();
  return match?.[0] ?? '';
}

it('ConfirmDialog requires the reason when asked and names the target', () => {
  expect(REASON_MAX).toBe(500);
  expect(reasonProblem('', 'required')).toBe('missing');
  expect(reasonProblem('   ', 'required')).toBe('missing');
  expect(reasonProblem('x', 'required')).toBeNull();
  expect(reasonProblem('x'.repeat(500), 'required')).toBeNull();
  expect(reasonProblem(' ' + 'x'.repeat(500) + ' ', 'required')).toBeNull();
  expect(reasonProblem('x'.repeat(501), 'required')).toBe('too_long');
  expect(reasonProblem('', 'optional')).toBeNull();
  expect(reasonProblem('x'.repeat(501), 'optional')).toBe('too_long');
  expect(reasonProblem('', 'none')).toBeNull();
  expect(confirmedReason('  x  ', 'required')).toBe('x');
  expect(confirmedReason('', 'optional')).toBeUndefined();
  expect(confirmedReason('   ', 'optional')).toBeUndefined();
  expect(confirmedReason('x', 'none')).toBeUndefined();

  const required = dialog('required');
  expect(required).toContain('role="dialog"');
  expect(required).toContain('aria-modal="true"');
  expect(required).toMatch(/<div class="ag-dialog"[^>]* tabindex="-1"/);
  expect(required).toContain('Agent <strong>payments-reconciler</strong>');
  expect(required).toContain('>agent-placeholder-1</code>');
  expect(required).toMatch(/<textarea[^>]* name="reason"[^>]* required=""/);
  expect(confirmButton(required)).toContain('disabled=""');
  expect(confirmButton(dialog('required', 'Rotating its credentials'))).not.toContain('disabled');
  const tooLong = dialog('required', 'x'.repeat(501));
  expect(confirmButton(tooLong)).toContain('disabled=""');
  expect(tooLong).toContain('Use 500 characters at most.');
  const optional = dialog('optional');
  expect(optional).toContain('Reason (optional)');
  expect(optional).not.toMatch(/<textarea[^>]* required=""/);
  expect(confirmButton(optional)).not.toContain('disabled');
  const none = dialog('none');
  expect(none).not.toContain('<textarea');
  expect(confirmButton(none)).not.toContain('disabled');
  // Opening moves focus to the reason box, or to the dialog when there is none; closing gives it back.
  const focused: string[] = [];
  const node = (name: string) => ({ focus: () => { focused.push(name); } });
  const withReason = { ...node('dialog'), querySelector: () => node('reason') };
  const withoutReason = { ...node('dialog'), querySelector: () => null };
  const giveBack = focusDialog(withReason as unknown as HTMLElement, node('opener') as unknown as HTMLElement);
  expect(focused).toEqual(['reason']);
  giveBack();
  expect(focused).toEqual(['reason', 'opener']);
  focusDialog(withoutReason as unknown as HTMLElement, null)();
  expect(focused).toEqual(['reason', 'opener', 'dialog']);
  expect(renderToStaticMarkup(
    <ConfirmDialog open={false} title="Kill this agent?" confirmLabel="Kill agent" target={target} onConfirm={noop} onCancel={noop} />,
  )).toBe('');
});
