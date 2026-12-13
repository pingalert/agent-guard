import { redirect } from 'next/navigation';
import { getPacks } from '../lib/packs';
import { navSections, productRoutes } from '../lib/nav';
import { getSessionIdentity } from '../lib/session';
import { allows } from '../lib/access';
import { PageHeader } from '../components/ui/PageHeader';
import { EmptyState, ErrorState } from '../components/ui/States';
import { NoAccess } from '../components/access';

export const dynamic = 'force-dynamic';

// what each workspace is for, one line per route (ui/lib/nav.ts hrefs).
const PURPOSE: Readonly<Record<string, string>> = {
  '/agents/inventory': 'Every agent, its origin and coverage.',
  '/agents/connectors': 'Discovery connectors: configure, enable and sync AWS, Google and HTTP feeds.',
  '/agents/runs': 'Every agent run and its timeline of calls, approvals and kills.',
  '/agents/graph': 'Registered agents, tools and can-invoke edges.',
  '/a2a': 'Which peer calls reach enforce-mode agents.',
  '/agents/delegations': 'Who may act for whom, with which capabilities, where and until when.',
  '/agents/peer-calls': 'Agent-to-agent call grants: create, list and revoke.',
  '/agents/tools': 'Registered tools, their versions and risk, and MCP servers.',
  '/agents/data-planes': 'Hybrid runtimes: register, watch heartbeats, retire.',
  '/marketplace': 'Signed agent listings: submit, look up, clone.',
  '/approvals': 'Tool calls waiting for a human decision.',
  '/approvals/inbox': 'Each held call with its arguments and risk.',
  '/governance/change-requests': 'Maker-checker changes: propose, approve or reject, with evidence.',
  '/governance/risk-context': 'Agent trust scores and tool blast radius, changed by proposal.',
  '/governance/policy': 'The signed policy in force, its history and the draft that changes it.',
  '/governance/policy/decisions': "The Tool Gateway's decision on each tool call, with its reason and risk.",
  '/governance/policy/advisor': 'Proposals from the decision log; a person decides each one.',
  '/audit/trail': 'The hash-chained evidence trail of an agent.',
  '/operator/kill': 'Engage a scoped kill and recover from it.',
  '/operator/edition': 'See the edition, the licence status and which enterprise features are unlocked.',
  '/status': 'The six golden signals.',
};

export default async function Home() {
  // the rail (navigation, who is signed in, Sign out) is the shared shell's (ui/app/layout.tsx).
  const result = await getPacks();
  if (result.status === 'unauthorized') redirect('/login');
  const identity = result.status === 'ok' ? await getSessionIdentity() : null;
  const access = identity ? { role: identity.role, capabilities: identity.capabilities } : null;
  return <main className="content">
    <PageHeader eyebrow="Workspace / overview" title="Build with clear boundaries."
      subtitle="Your shared fabric is ready. Product workspaces appear only when their packs are enabled by the control API." />
    {result.status === 'unavailable'
      ? <ErrorState title="Connection interrupted" retryHref="/" retryLabel="Retry connection">
        <p>The pack list is unavailable. No workspace access is assumed.</p></ErrorState>
      : <div className="stack">
        {productRoutes(result.packs).length === 0
          ? <EmptyState title="No packs enabled">This installation has no product workspaces yet. The shared fabric remains available.</EmptyState>
          : <p className="muted">Available workspaces are listed below and in the navigation.</p>}
        {navSections(result.packs).map((section) => <section key={section.group} aria-labelledby={`home-${section.group}`}>
          <h2 id={`home-${section.group}`}>{section.group}</h2>
          <ul className="card-grid workspace-cards">
            {section.routes.map((route) => {
              const denied = !allows(access, route.capabilities);
              return <li key={route.href} className="workspace-card" data-denied={denied ? 'true' : undefined}>
                <a href={route.href}><strong>{route.label}</strong>{denied ? <> <NoAccess /></> : null}</a>
                <p>{PURPOSE[route.href] ?? ''}</p>
              </li>;
            })}
          </ul>
        </section>)}
      </div>}
  </main>;
}
