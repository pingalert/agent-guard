import type { MouseEventHandler, ReactNode } from 'react';

export type ButtonProps = {
  variant?: 'default' | 'primary' | 'danger';
  type?: 'button' | 'submit';
  disabled?: boolean;
  /** Its work is running: it reads as unavailable but keeps the focus, which `disabled` would drop. It still takes a press, so whoever sets this refuses it. */
  busy?: boolean;
  onClick?: MouseEventHandler<HTMLButtonElement>;
  children: ReactNode;
};

export function Button({ variant = 'default', type = 'button', disabled, busy, onClick, children }: ButtonProps) {
  const className = variant === 'default' ? 'ag-button' : `ag-button ag-button-${variant}`;
  return <button type={type} className={className} disabled={disabled} aria-disabled={busy || undefined} onClick={onClick}>{children}</button>;
}
