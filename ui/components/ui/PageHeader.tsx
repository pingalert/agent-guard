/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required (Playwright's own jsx
// transform compiles feature components that import these primitives).
// the one page header (eyebrow, title, subtitle, actions) and the panel every section sits in.
import type { HTMLAttributes, ReactNode } from 'react';

export function PageHeader({ eyebrow, title, subtitle, actions }: { eyebrow?: ReactNode; title: ReactNode; subtitle?: ReactNode; actions?: ReactNode }) {
  return <header className="page-header">
    <div className="page-header-text">
      {eyebrow ? <p className="page-eyebrow">{eyebrow}</p> : null}
      <h1 className="page-title">{title}</h1>
      {subtitle ? <p className="page-subtitle">{subtitle}</p> : null}
    </div>
    {actions ? <div className="page-actions">{actions}</div> : null}
  </header>;
}

type PanelProps = Omit<HTMLAttributes<HTMLElement>, 'title'> & { title?: ReactNode; description?: ReactNode; actions?: ReactNode; headingLevel?: 2 | 3 };

/** A titled surface. The heading is an h2 unless headingLevel says otherwise. */
export function Panel({ title, description, actions, headingLevel = 2, className, children, ...rest }: PanelProps) {
  const Heading = headingLevel === 3 ? 'h3' : 'h2';
  return <section className={className ? `panel ${className}` : 'panel'} {...rest}>
    {title || actions ? <div className="panel-header">
      <div>{title ? <Heading>{title}</Heading> : null}{description ? <p className="panel-description">{description}</p> : null}</div>
      {actions ? <div className="button-row">{actions}</div> : null}
    </div> : null}
    {children}
  </section>;
}
