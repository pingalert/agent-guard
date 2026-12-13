/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// Discovery connectors: list, create, enable/disable, delete and "Sync now". Reads are server rendered by the
// page; every write goes through ui/lib/api/connectors.ts (CSRF + Idempotency-Key). The server decides the role.
import { useRouter } from 'next/navigation';
import { useState, type FormEvent, type ReactNode } from 'react';
import {
  KIND_OPTIONS, buildCreateBody, connectorFailure, createConnector, deleteConnector, parseSync, setConnectorEnabled, syncConnector,
  type ConnectorKind, type ConnectorRow, type CreateForm, type SyncSummary,
} from '../../lib/api/connectors';
import { vendorForKind } from '../../lib/api/vendors';
import { useAccess, useGate } from '../access';
import { Badge } from '../ui/Badge';
import { Button } from '../ui/Button';
import { FormActions, FormGrid, SelectField, TextField } from '../ui/Form';
import { LicenceRequired } from '../ui/LicenceRequired';
import { Alert, EmptyState } from '../ui/States';

const MANAGE = ['entitlement.manage'] as const;
const BLANK: CreateForm = { kind: 'http_inventory', name: '', authRef: '', enabled: false, endpoint: '', region: '', project: '', location: '' };

type Notice = { tone: 'success' | 'danger'; body: ReactNode } | null;

export function KindBadge({ kind }: { kind: string }) {
  const vendor = vendorForKind(kind);
  return <span className="button-row">{vendor ? <Badge tone="accent" data-vendor={vendor.vendor}>{vendor.label}</Badge> : null}<code>{kind}</code></span>;
}

function settingsText(row: ConnectorRow): string {
  const c = row.config;
  if (row.kind === 'aws_agent_registry') return `region ${c.region ?? '?'}`;
  if (row.kind === 'google_agent_registry') return `project ${c.project ?? '?'}, location ${c.location ?? '?'}`;
  return c.endpoint;
}

export function SyncResultView({ result, kind }: { result: SyncSummary; kind: string }) {
  const vendor = vendorForKind(kind);
  const reasons = Object.entries(result.quarantineReasons);
  return <div data-testid="sync-result">
    <p>Observed {result.observed}: {result.created} new, {result.existing} already known, {result.quarantined} quarantined
      {result.transport ? ` (transport ${result.transport})` : ''}.</p>
    {reasons.length ? <p>Quarantine reasons: {reasons.map(([k, v]) => `${k} ${v}`).join(', ')}.</p> : null}
    {vendor ? <p><a href={`/agents/inventory?source=${vendor.vendor}`} data-testid="sync-inventory-link">View {vendor.label} agents in the inventory</a></p> : null}
  </div>;
}

export function ConnectorsPanel({ rows }: { rows: ConnectorRow[] }) {
  const router = useRouter();
  const role = useAccess()?.role ?? '';
  const gate = useGate(MANAGE);
  const [form, setForm] = useState<CreateForm>(BLANK);
  const [busy, setBusy] = useState('');
  const [createNotice, setCreateNotice] = useState<Notice>(null);
  const [notices, setNotices] = useState<Record<string, Notice>>({});
  const [confirmDelete, setConfirmDelete] = useState('');
  const set = (patch: Partial<CreateForm>) => setForm((f) => ({ ...f, ...patch }));
  const fields = KIND_OPTIONS.find((k) => k.value === form.kind)?.fields ?? [];
  const note = (id: string, n: Notice) => setNotices((prev) => ({ ...prev, [id]: n }));

  function failure(action: string, r: Parameters<typeof connectorFailure>[1], kind: string): Notice {
    if (r.licence && r.status === 403) return { tone: 'danger', body: <LicenceRequired feature={r.licence.feature} /> };
    return { tone: 'danger', body: connectorFailure(action, r, kind, role) };
  }

  async function create(event: FormEvent) {
    event.preventDefault();
    const built = buildCreateBody(form);
    if (!built.ok) { setCreateNotice({ tone: 'danger', body: built.error }); return; }
    setBusy('create'); setCreateNotice(null);
    const r = await createConnector(built.body);
    setBusy('');
    if (!r.ok) { setCreateNotice(failure('Create', r, form.kind)); return; }
    setCreateNotice({ tone: 'success', body: `Connector "${form.name.trim()}" created${form.enabled ? '' : ' (disabled; enable it to sync)'}.` });
    setForm(BLANK);
    router.refresh();
  }

  async function toggle(row: ConnectorRow) {
    setBusy(row.id); note(row.id, null);
    const r = await setConnectorEnabled(row.id, !row.enabled);
    setBusy('');
    if (!r.ok) { note(row.id, failure(row.enabled ? 'Disable' : 'Enable', r, row.kind)); return; }
    router.refresh();
  }

  async function remove(row: ConnectorRow) {
    setBusy(row.id); note(row.id, null);
    const r = await deleteConnector(row.id);
    setBusy(''); setConfirmDelete('');
    if (!r.ok) { note(row.id, failure('Delete', r, row.kind)); return; }
    router.refresh();
  }

  async function sync(row: ConnectorRow) {
    setBusy(row.id); note(row.id, null);
    const r = await syncConnector(row.id);
    setBusy('');
    if (!r.ok) { note(row.id, failure('Sync', r, row.kind)); return; }
    const summary = parseSync(r.body);
    note(row.id, summary ? { tone: 'success', body: <SyncResultView result={summary} kind={row.kind} /> } : { tone: 'danger', body: 'Sync: the answer could not be read.' });
  }

  return <div className="stack">
    {rows.length === 0
      ? <EmptyState title="No discovery connectors configured" data-testid="connectors-empty">Create one below to start discovering agents.</EmptyState>
      : <div className="stack" data-testid="connectors-list">{rows.map((row) => {
        const n = notices[row.id];
        return <div key={row.id} className="panel" data-connector={row.id} data-enabled={String(row.enabled)}>
          <div className="button-row">
            <strong>{row.name}</strong>
            <KindBadge kind={row.kind} />
            <Badge tone={row.enabled ? 'success' : 'neutral'}>{row.enabled ? 'Enabled' : 'Disabled'}</Badge>
          </div>
          <p className="muted">{settingsText(row)} · credential <code>{row.authRef}</code> · updated {row.updatedAt || 'unknown'}</p>
          <p className="muted">Last sync: no sync from this page yet (the registry keeps no sync status).</p>
          <div className="button-row">
            <Button size="sm" variant="primary" data-action="sync" disabled={busy === row.id || !row.enabled} denied={!gate.allowed}
              disabledReason={!gate.allowed ? gate.reason : !row.enabled ? 'Enable the connector to sync it.' : undefined} onClick={() => void sync(row)}>
              {busy === row.id ? 'Working…' : 'Sync now'}</Button>
            <Button size="sm" data-action="toggle" disabled={busy === row.id} denied={!gate.allowed} disabledReason={gate.allowed ? undefined : gate.reason}
              onClick={() => void toggle(row)}>{row.enabled ? 'Disable' : 'Enable'}</Button>
            {confirmDelete === row.id
              ? <><Button size="sm" variant="danger" data-action="confirm-delete" disabled={busy === row.id} onClick={() => void remove(row)}>Confirm delete</Button>
                <Button size="sm" variant="ghost" onClick={() => setConfirmDelete('')}>Cancel</Button></>
              : <Button size="sm" variant="danger" data-action="delete" disabled={busy === row.id} denied={!gate.allowed}
                disabledReason={gate.allowed ? undefined : gate.reason} onClick={() => setConfirmDelete(row.id)}>Delete</Button>}
          </div>
          {n ? <Alert tone={n.tone} data-testid="connector-notice">{n.body}</Alert> : null}
        </div>;
      })}</div>}

    <form className="form-panel" aria-label="Create a discovery connector" onSubmit={(e) => void create(e)}>
      <FormGrid>
        <SelectField id="cn-kind" label="Kind" value={form.kind} onChange={(e) => set({ kind: e.target.value as ConnectorKind })}>
          {KIND_OPTIONS.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}
        </SelectField>
        <TextField id="cn-name" label="Name" required maxLength={128} value={form.name} onChange={(e) => set({ name: e.target.value })} />
        <TextField id="cn-auth" label="Credential name (auth_ref)" required value={form.authRef} onChange={(e) => set({ authRef: e.target.value })}
          placeholder="aws-demo" help="A plain name in this tenant's credential store, never the secret itself." />
        {fields.includes('endpoint') ? <TextField id="cn-endpoint" label="Feed endpoint" required value={form.endpoint} onChange={(e) => set({ endpoint: e.target.value })} placeholder="https://inventory.example.com/feed" /> : null}
        {fields.includes('region') ? <TextField id="cn-region" label="AWS region" required value={form.region} onChange={(e) => set({ region: e.target.value })} placeholder="us-east-1" /> : null}
        {fields.includes('project') ? <TextField id="cn-project" label="Google project id" required value={form.project} onChange={(e) => set({ project: e.target.value })} placeholder="acme-demo" /> : null}
        {fields.includes('location') ? <TextField id="cn-location" label="Google location" required value={form.location} onChange={(e) => set({ location: e.target.value })} placeholder="us-central1" /> : null}
      </FormGrid>
      <label className="field-label"><input type="checkbox" checked={form.enabled} onChange={(e) => set({ enabled: e.target.checked })} /> Enable on create</label>
      <FormActions><Button type="submit" variant="primary" data-action="create-connector" disabled={busy === 'create'} denied={!gate.allowed}
        disabledReason={gate.allowed ? undefined : gate.reason}>{busy === 'create' ? 'Creating…' : 'Create connector'}</Button></FormActions>
      {createNotice ? <Alert tone={createNotice.tone} data-testid="create-notice">{createNotice.body}</Alert> : null}
    </form>
  </div>;
}
