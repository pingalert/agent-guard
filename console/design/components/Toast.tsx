import type { ReactNode } from 'react';
import { Icon, type IconName } from '../icons';

export type ToastTone = 'success' | 'error' | 'info';
const ICON: Record<ToastTone, IconName> = { success: 'check', error: 'alert', info: 'info' };

/** The result of an asynchronous action. Errors are announced at once; the others politely. */
export function Toast({ tone, title, children, onDismiss }: { tone: ToastTone; title: string; children?: ReactNode; onDismiss?: () => void }) {
  return (
    <div className={`ag-toast ag-toast-${tone}`} role={tone === 'error' ? 'alert' : 'status'}>
      <Icon name={ICON[tone]} />
      <div className="ag-toast-body">
        <p className="ag-toast-title">{title}</p>
        {children}
      </div>
      {onDismiss ? <button type="button" className="ag-icon-button" aria-label="Dismiss" onClick={onDismiss}><Icon name="close" /></button> : null}
    </div>
  );
}
