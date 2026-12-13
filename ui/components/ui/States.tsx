/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
// inline states. Results, refusals and failures render where the action happened
// (Alert), lists without rows render an EmptyState, failed loads an ErrorState with a retry,
// and loads in flight a Skeleton. None is a full-page card.
import type { HTMLAttributes, ReactNode } from 'react';

export type AlertTone = 'info' | 'success' | 'warning' | 'danger' | 'neutral';

type DivProps = Omit<HTMLAttributes<HTMLDivElement>, 'title'>;

/** An inline message. Danger and warning default to role="alert"; the others to role="status". */
export function Alert({ tone = 'info', title, actions, role, className, children, ...rest }: DivProps & { tone?: AlertTone; title?: ReactNode; actions?: ReactNode }) {
  return <div role={role ?? (tone === 'danger' || tone === 'warning' ? 'alert' : 'status')} className={`alert alert-${tone}${className ? ` ${className}` : ''}`} {...rest}>
    {title ? <strong className="alert-title">{title}</strong> : null}
    {children}
    {actions ? <div className="alert-actions">{actions}</div> : null}
  </div>;
}

export function EmptyState({ title, actions, children, ...rest }: DivProps & { title: ReactNode; actions?: ReactNode }) {
  return <div className="empty-state" {...rest}>
    <p className="empty-title">{title}</p>
    {children ? <p>{children}</p> : null}
    {actions ? <div className="empty-actions">{actions}</div> : null}
  </div>;
}

/**
 * A failed load. retryHref reloads a server-rendered page; onRetry re-runs a browser fetch
 * (client components only).
 */
export function ErrorState({ title = 'Something went wrong', retryHref, retryLabel = 'Retry', onRetry, retryTestId, children, ...rest }: DivProps & {
  title?: ReactNode; retryHref?: string; retryLabel?: string; onRetry?: () => void; retryTestId?: string;
}) {
  const retry = retryHref ? <a className="btn btn-secondary btn-sm" href={retryHref} data-testid={retryTestId}>{retryLabel}</a>
    : onRetry ? <button type="button" className="btn btn-secondary btn-sm" onClick={onRetry} data-testid={retryTestId}>{retryLabel}</button> : null;
  return <Alert tone="danger" title={title} actions={retry} {...rest}>{children}</Alert>;
}

/** Placeholder lines while content loads; the label is read to screen readers. */
export function Skeleton({ lines = 3, label = 'Loading…', block = false }: { lines?: number; label?: string; block?: boolean }) {
  return <div role="status" aria-busy="true" className="skeleton-group">
    <span className="sr-only">{label}</span>
    {block ? <span className="skeleton skeleton-block" aria-hidden="true" />
      : Array.from({ length: lines }, (_, i) => <span key={i} className="skeleton skeleton-line" aria-hidden="true" />)}
  </div>;
}

/** The route-level loading view (loading.tsx): a header and a table-shaped placeholder. */
export function PageSkeleton({ label }: { label: string }) {
  return <main className="content" aria-busy="true">
    <div className="page-header" aria-hidden="true"><div className="page-header-text"><span className="skeleton skeleton-line" /><span className="skeleton skeleton-title" /></div></div>
    <span className="skeleton skeleton-block" aria-hidden="true" />
    <Skeleton lines={4} label={label} />
  </main>;
}
