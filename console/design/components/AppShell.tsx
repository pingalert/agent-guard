import type { ReactNode } from 'react';

export type RailLink = { label: string; href: string };
export type RailItem = RailLink & { children?: readonly RailLink[] };

function link(item: RailLink, currentHref: string) {
  return <a className="ag-rail-link" href={item.href} aria-current={item.href === currentHref ? 'page' : undefined}>{item.label}</a>;
}

/** The page frame: top bar, left rail and main area. What the rail lists is the caller's decision. */
export function AppShell({ productName, rail, currentHref, topBar, children }: {
  productName: string; rail: readonly RailItem[]; currentHref: string; topBar?: ReactNode; children: ReactNode;
}) {
  return (
    <div className="ag-shell">
      <a className="ag-skip" href="#ag-main">Skip to content</a>
      <header className="ag-topbar">
        <span className="ag-brand">{productName}</span>
        <div className="ag-topbar-end">{topBar}</div>
      </header>
      <nav className="ag-rail" aria-label="Main">
        <ul className="ag-rail-list">
          {rail.map(item => (
            <li key={item.href}>
              {link(item, currentHref)}
              {item.children && item.children.length > 0 ? (
                <ul className="ag-rail-sub">{item.children.map(child => <li key={child.href}>{link(child, currentHref)}</li>)}</ul>
              ) : null}
            </li>
          ))}
        </ul>
      </nav>
      <main className="ag-main" id="ag-main">{children}</main>
    </div>
  );
}
