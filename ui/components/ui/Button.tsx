/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// buttons. Variants primary, secondary, danger and ghost. A button with a disabledReason
// is disabled and shows the reason beside it, linked by aria-describedby; a denied one (the role
// lacks the capability) also carries data-denied and the "no access" label, never colour alone.
import { useId, type AnchorHTMLAttributes, type ButtonHTMLAttributes } from 'react';
import { NoAccess } from '../access';

export type ButtonVariant = 'primary' | 'secondary' | 'danger' | 'ghost';
export type ButtonSize = 'md' | 'sm';

export function buttonClass(variant: ButtonVariant = 'secondary', size: ButtonSize = 'md', extra?: string): string {
  return ['btn', `btn-${variant}`, size === 'sm' ? 'btn-sm' : '', extra ?? ''].filter(Boolean).join(' ');
}

export type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: ButtonVariant;
  size?: ButtonSize;
  /** Disables the button and shows why next to it. */
  disabledReason?: string;
  /** The reason is the role's missing capability. */
  denied?: boolean;
};

export function Button({ variant = 'secondary', size = 'md', disabledReason, denied = false, className, disabled, type = 'button', children, ...rest }: ButtonProps) {
  const id = useId();
  const reason = disabledReason || undefined;
  const reasonId = `${id}-reason`;
  const button = <button {...rest} type={type} className={buttonClass(variant, size, className)} disabled={disabled || reason !== undefined}
    data-denied={denied ? 'true' : undefined} title={reason ?? rest.title} aria-describedby={reason ? reasonId : rest['aria-describedby']}>{children}</button>;
  if (!reason) return button;
  return <span className="btn-with-reason">{button}<span id={reasonId} className="btn-reason">{denied ? <NoAccess /> : null}{reason}</span></span>;
}

/** A link styled as a button (navigation, never an action). */
export function ButtonLink({ variant = 'secondary', size = 'md', className, ...rest }: AnchorHTMLAttributes<HTMLAnchorElement> & { variant?: ButtonVariant; size?: ButtonSize }) {
  return <a {...rest} className={buttonClass(variant, size, className)} />;
}
