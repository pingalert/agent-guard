'use client';

import { EmptyState, ErrorState, StatusBadge, Timestamp } from '../../design';
import { LIVE_POLL_MS, useLiveData } from '../../lib/session/live';
import { refreshHome } from './actions';
import type { SectionResult } from './attention';

export const HOME_POLL_MS = LIVE_POLL_MS;

function SectionBody({ section }: { section: SectionResult }) {
  if (section.state === 'error') return <ErrorState variant="retry" requestId={section.requestId} />;
  if (section.count === 0 && section.id !== 'setup') return <p className="ag-home-muted">Nothing waiting</p>;
  return <>
    <ul className="ag-home-list">
      {section.items.map(item => <li key={item.id}>
        <span><StatusBadge status={item.status} label={item.label} /> {item.href ? <a href={item.href}>{item.title}</a> : item.title}
          {item.detail && <><br /><span className="ag-home-muted">{item.detail}</span></>}
        </span>
        {item.at && <Timestamp value={item.at} />}
      </li>)}
    </ul>
    <a href={section.href}>{section.id === 'setup' ? `View checklist (${section.count} pending)` : `View all (${section.more ? '200+' : section.count})`}</a>
  </>;
}

export function HomeSections({ sections }: { sections: SectionResult[] }) {
  return <>
    <div className="ag-home-heading"><h1>Needs your attention</h1></div>
    {sections.length === 0 ? <EmptyState title="Nothing needs your attention" /> : (
      <div className="ag-home-cards">
        {sections.map(section => <section key={section.id} className="ag-home-card">
          <h2>{section.title}</h2>
          <SectionBody section={section} />
        </section>)}
      </div>
    )}
  </>;
}

export function HomeLive({ initial }: { initial: SectionResult[] }) {
  const sections = useLiveData(initial, refreshHome);
  return <HomeSections sections={sections} />;
}
