'use client';

import type { ReactNode } from 'react';
import {
  AppShell, Button, ConfirmDialog, CopyableId, DataTable, DetailPanel, EmptyState, ErrorState, Form, PermissionDenied,
  STATUSES, StatusBadge, TextField, Timestamp, Toast,
} from '../../design';
import { FIXTURE_NOW, REQUEST_ID_SAMPLE, agent, heldCalls, home } from '../../design/fixtures';
import type { AgentRun, AgentVersion, AttentionItem, HeldCall } from '../../design/fixtures';

const NOW = new Date(FIXTURE_NOW);
const noop = () => undefined;
const SWATCHES = ['bg', 'surface', 'surface-raised', 'surface-sunken', 'border', 'border-strong', 'text', 'text-muted', 'accent', 'danger'];
const RAIL = [
  { label: 'Home', href: '/' },
  { label: 'Operate', href: '/operate', children: [{ label: 'Approvals', href: '/operate/approvals' }, { label: 'Agents', href: '/operate/agents' }] },
  { label: 'Govern', href: '/govern' },
  { label: 'Audit', href: '/audit' },
  { label: 'Set up', href: '/setup' },
];
const HELD_COLUMNS = [
  { key: 'status', header: 'Status', cell: (row: HeldCall) => <StatusBadge status={row.status} /> },
  { key: 'agent', header: 'Agent', cell: (row: HeldCall) => row.agent },
  { key: 'tool', header: 'Tool', cell: (row: HeldCall) => <code className="ag-code">{row.tool}</code> },
  { key: 'risk', header: 'Risk', cell: (row: HeldCall) => row.risk },
  { key: 'sponsor', header: 'Sponsor', cell: (row: HeldCall) => row.sponsor },
  { key: 'held', header: 'Held', cell: (row: HeldCall) => <Timestamp value={row.heldAt} now={NOW} /> },
  { key: 'id', header: 'Call', cell: (row: HeldCall) => <CopyableId value={row.id} label="call ID" /> },
];
const HELD_FILTERS = [
  { key: 'state', label: 'State', options: [{ value: 'held', label: 'Held' }, { value: 'pending', label: 'Pending' }] },
  { key: 'risk', label: 'Risk', options: [{ value: 'low', label: 'Low' }, { value: 'medium', label: 'Medium' }, { value: 'high', label: 'High' }] },
];

function Section({ title, children }: { title: string; children: ReactNode }) {
  return <section className="ag-design-section"><h2>{title}</h2>{children}</section>;
}

function Item({ title, children }: { title: string; children: ReactNode }) {
  return <div className="ag-design-item"><h3>{title}</h3>{children}</div>;
}

function Screen({ title, current, children }: { title: string; current: string; children: ReactNode }) {
  return (
    <Section title={title}>
      <div className="ag-design-screen">
        <AppShell productName="Agent Guard" rail={RAIL} currentHref={current}
          topBar={<><span>Placeholder organisation</span><span className="ag-badge ag-status-pending">Enterprise</span><span>Placeholder Person A</span></>}>
          {children}
        </AppShell>
      </div>
    </Section>
  );
}

function AttentionList({ items }: { items: readonly AttentionItem[] }) {
  return (
    <ul className="ag-design-list">
      {items.map(item => (
        <li key={item.id}>
          <span><StatusBadge status={item.status} /> {item.title}<br /><span className="ag-design-muted">{item.detail}</span></span>
          <Timestamp value={item.at} now={NOW} />
        </li>
      ))}
    </ul>
  );
}

function HomeScreen() {
  return (
    <Screen title="Home" current="/">
      <div className="ag-design-heading"><h1>Needs your attention</h1></div>
      <div className="ag-design-cards">
        <div className="ag-design-card">
          <h3>Held calls awaiting your approval</h3>
          <ul className="ag-design-list">
            {home.approvals.map(call => (
              <li key={call.id}>
                <span><StatusBadge status={call.status} /> {call.agent}: <code className="ag-code">{call.tool}</code></span>
                <Timestamp value={call.heldAt} now={NOW} />
              </li>
            ))}
          </ul>
        </div>
        <div className="ag-design-card"><h3>Change requests awaiting you</h3><AttentionList items={home.changeRequests} /></div>
        <div className="ag-design-card"><h3>Active kills</h3><AttentionList items={home.kills} /></div>
        <div className="ag-design-card"><h3>Recent denials on agents you sponsor</h3><AttentionList items={home.denials} /></div>
        <div className="ag-design-card">
          <h3>Setup checklist</h3>
          <ul className="ag-design-list">
            {home.setup.map(step => (
              <li key={step.label}><span>{step.label}</span><StatusBadge status={step.done ? 'allowed' : 'pending'} /></li>
            ))}
          </ul>
        </div>
      </div>
    </Screen>
  );
}

function ApprovalsScreen() {
  return (
    <Screen title="Approvals inbox" current="/operate/approvals">
      <div className="ag-design-heading"><h1>Approvals</h1></div>
      <DataTable caption="Held calls" basePath="/operate/approvals" page={{ filters: { state: 'held' }, invalid: false }}
        nextCursor="next-page-placeholder" columns={HELD_COLUMNS} rows={heldCalls} rowKey={row => row.id} filters={HELD_FILTERS} />
    </Screen>
  );
}

function AgentScreen() {
  return (
    <Screen title="Agent detail" current="/operate/agents">
      <div className="ag-design-stack">
        <DetailPanel title={agent.name} subtitle={<CopyableId value={agent.id} label="agent ID" />}
          actions={<><Button>New version</Button><Button variant="danger">Kill agent</Button></>}
          fields={[
            { label: 'Status', value: <StatusBadge status={agent.status} /> },
            { label: 'Taint', value: <StatusBadge status={agent.taint} /> },
            { label: 'Sponsor', value: agent.sponsor },
            { label: 'Trust score', value: agent.trustScore },
          ]} />
        <DataTable caption="Versions" basePath="/operate/agents/placeholder" page={{ filters: {}, invalid: false }}
          columns={[
            { key: 'version', header: 'Version', cell: (row: AgentVersion) => row.version },
            { key: 'status', header: 'Status', cell: (row: AgentVersion) => <StatusBadge status={row.status} /> },
            { key: 'published', header: 'Published', cell: (row: AgentVersion) => <Timestamp value={row.publishedAt} now={NOW} /> },
          ]} rows={agent.versions} rowKey={row => row.version} />
        <DataTable caption="Recent runs" basePath="/operate/runs" page={{ filters: {}, invalid: false }}
          columns={[
            { key: 'status', header: 'Status', cell: (row: AgentRun) => <StatusBadge status={row.status} /> },
            { key: 'tool', header: 'Tool', cell: (row: AgentRun) => <code className="ag-code">{row.tool}</code> },
            { key: 'started', header: 'Started', cell: (row: AgentRun) => <Timestamp value={row.startedAt} now={NOW} /> },
            { key: 'id', header: 'Run', cell: (row: AgentRun) => <CopyableId value={row.id} label="run ID" /> },
          ]} rows={agent.runs} rowKey={row => row.id} />
      </div>
    </Screen>
  );
}

/** Everything the design system offers, on one page, in the browser's theme. */
export function DesignShowcase() {
  return (
    <div className="ag-design">
      <h1 className="ag-design-title">Design system</h1>
      <p className="ag-design-lead">Agent Guard console: tokens, components and three key screens from fixture data, in this browser&apos;s theme.</p>

      <Section title="Colour tokens">
        <div className="ag-design-swatches">
          {SWATCHES.map(name => (
            <span className="ag-swatch" key={name}><span className={`ag-swatch-chip ag-swatch-${name}`} />--ag-{name}</span>
          ))}
        </div>
      </Section>

      <Section title="Type and density">
        <div className="ag-design-type">
          <p className="ag-design-h1">Heading 20 px</p>
          <p className="ag-design-h2">Heading 16 px</p>
          <p>Body 13 px: tables are the main surface, at 32 px rows.</p>
          <p className="ag-design-small">Small 12 px, muted</p>
          <p className="ag-design-mono">Monospace: agent-placeholder-0001</p>
        </div>
      </Section>

      <Section title="Statuses">
        <div className="ag-design-row">{STATUSES.map(s => <StatusBadge key={s} status={s} />)}</div>
      </Section>

      <Section title="Components">
        <div className="ag-design-grid">
          <Item title="Buttons">
            <div className="ag-design-row"><Button>Cancel</Button><Button variant="primary">Approve</Button><Button variant="danger">Kill agent</Button><Button disabled>Disabled</Button></div>
          </Item>
          <Item title="Form with a field error">
            <Form label="Rename agent" submitLabel="Save" fields={{ display_name: 'invalid' }}>
              <TextField label="Display name" name="display_name" defaultValue="payments reconciler" fields={{ display_name: 'invalid' }} />
              <TextField label="Description" name="description" hint="Shown to approvers." multiline />
            </Form>
          </Item>
          <Item title="Confirm dialog">
            <div className="ag-design-stage">
              <ConfirmDialog open title="Kill this agent?" confirmLabel="Kill agent" destructive reason="required"
                target={{ label: 'Agent', name: agent.name, id: agent.id }} onConfirm={noop} onCancel={noop} />
            </div>
          </Item>
          <Item title="Toasts">
            <div className="ag-design-stack">
              <Toast tone="success" title="Agent killed" onDismiss={noop}>payments-reconciler stops at its next call.</Toast>
              <Toast tone="error" title="Could not approve" onDismiss={noop}>Try again in a moment.</Toast>
              <Toast tone="info" title="Policy bundle published" />
            </div>
          </Item>
          <Item title="Empty state">
            <EmptyState title="No held calls" action={{ label: 'Open policies', href: '/govern' }}>Calls a policy holds for approval appear here.</EmptyState>
          </Item>
          <Item title="Error states">
            <div className="ag-design-stack">
              <ErrorState variant="retry" requestId={REQUEST_ID_SAMPLE} />
              <ErrorState variant="conflict" action={{ label: 'Reload', href: '/design' }} />
            </div>
          </Item>
          <Item title="Permission denied">
            <PermissionDenied capability="approvals.decide" />
          </Item>
          <Item title="Timestamps and IDs">
            <div className="ag-design-stack">
              <span>Held <Timestamp value="2026-12-01T09:57:00Z" now={NOW} /></span>
              <CopyableId value={agent.id} label="agent ID" />
            </div>
          </Item>
          <Item title="Tampered list address">
            <DataTable caption="Held calls" basePath="/operate/approvals" page={{ filters: {}, invalid: true }}
              columns={HELD_COLUMNS} rows={heldCalls} rowKey={row => row.id} />
          </Item>
        </div>
      </Section>

      <HomeScreen />
      <ApprovalsScreen />
      <AgentScreen />
    </div>
  );
}
