import { lstatSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import type { ReactElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import * as design from '../../design';
import { errorOutcome } from '../../lib/api/errors';
import DesignPage from '../../app/design/page';

const ROOT = path.resolve(__dirname, '../..');
const COMPONENTS_CSS = readFileSync(path.join(ROOT, 'design/components.css'), 'utf8');
const NOW = new Date('2026-12-01T10:00:00Z');
const noop = () => undefined;
const page = { filters: { state: 'held' }, invalid: false };

const SAMPLES: [string, string, ReactElement][] = [
  ['AppShell', 'ag-shell', (
    <design.AppShell productName="Agent Guard" currentHref="/" topBar={<span>Placeholder organisation</span>}
      rail={[{ label: 'Home', href: '/' }, { label: 'Operate', href: '/operate', children: [{ label: 'Approvals', href: '/operate/approvals' }] }]}>
      <p>Body</p>
    </design.AppShell>
  )],
  ['Button', 'ag-button', <design.Button variant="danger">Kill agent</design.Button>],
  ['DataTable', 'ag-table', (
    <design.DataTable caption="Held calls" basePath="/operate/approvals" page={page} nextCursor="next-page-placeholder"
      columns={[{ key: 'agent', header: 'Agent', cell: (row: { agent: string }) => row.agent }]}
      rows={[{ agent: 'payments-reconciler' }]} rowKey={row => row.agent}
      filters={[{ key: 'state', label: 'State', options: [{ value: 'held', label: 'Held' }] }]} />
  )],
  ['DetailPanel', 'ag-detail', <design.DetailPanel title="payments-reconciler" fields={[{ label: 'Sponsor', value: 'Placeholder Person' }]} />],
  ['Form', 'ag-form', (
    <design.Form label="Rename" submitLabel="Save" fields={{ name: 'invalid' }}>
      <design.TextField label="Name" name="name" fields={{ name: 'invalid' }} />
    </design.Form>
  )],
  ['TextField', 'ag-field', <design.TextField label="Name" name="name" />],
  ['SelectField', 'ag-field', <design.SelectField label="Role" name="role" options={[{ value: 'operator', label: 'Operator' }]} />],
  ['FieldError', 'ag-field-error', <design.FieldError name="name" fields={{ name: 'invalid' }} />],
  ['ConfirmDialog', 'ag-dialog', (
    <design.ConfirmDialog open title="Kill this agent?" confirmLabel="Kill agent" destructive reason="required"
      target={{ label: 'Agent', name: 'payments-reconciler', id: 'agent-placeholder-1' }} onConfirm={noop} onCancel={noop} />
  )],
  ['StatusBadge', 'ag-badge', <design.StatusBadge status="held" />],
  ['EmptyState', 'ag-empty', <design.EmptyState title="Nothing held" action={{ label: 'Open policies', href: '/govern' }} />],
  ['ErrorState', 'ag-state', <design.ErrorState variant="retry" requestId="01890000-0000-7000-8000-000000000001" />],
  ['PermissionDenied', 'ag-state', <design.PermissionDenied capability="approvals.decide" />],
  ['Toast', 'ag-toast', <design.Toast tone="success" title="Agent killed" onDismiss={noop} />],
  ['Timestamp', 'ag-timestamp', <design.Timestamp value="2026-12-01T09:57:00Z" now={NOW} />],
  ['CopyableId', 'ag-copyable', <design.CopyableId value="agent-placeholder-1" />],
  ['Icon', 'ag-icon', <design.Icon name="check" />],
];

function classes(html: string): string[] {
  return [...new Set([...html.matchAll(/class="([^"]*)"/g)].flatMap(m => m[1].split(/\s+/)).filter(Boolean))].sort();
}

function sourceFiles(dir: string): string[] {
  const found: string[] = [];
  const walk = (current: string) => {
    for (const name of readdirSync(current)) {
      const file = path.join(current, name);
      const stat = lstatSync(file);
      if (stat.isDirectory()) walk(file);
      else if (stat.isFile() && /\.(ts|tsx|js)$/.test(name)) found.push(path.relative(ROOT, file));
    }
  };
  walk(path.join(ROOT, dir));
  return found;
}

describe('design components', () => {
  it('every component renders in light and dark', () => {
    const components = Object.entries(design).filter(([name, value]) => /^[A-Z]/.test(name) && typeof value === 'function')
      .map(([name]) => name).sort();
    expect(SAMPLES.map(([name]) => name).sort()).toEqual(components);
    for (const [name, root, element] of SAMPLES) {
      const light = renderToStaticMarkup(<div data-theme="light">{element}</div>);
      const dark = renderToStaticMarkup(<div data-theme="dark">{element}</div>);
      expect(dark.replace('data-theme="dark"', 'data-theme="light"'), name).toBe(light);
      const used = classes(light);
      expect(used, name).toContain(root);
      for (const cls of used) {
        expect(cls, `${name} class`).toMatch(/^ag-[a-z0-9-]+$/);
        expect(new RegExp(`\\.${cls}(?![a-z0-9-])`).test(COMPONENTS_CSS), `${name}: .${cls} is styled`).toBe(true);
      }
    }
    // A table wider than its frame scrolls inside it rather than being cut off.
    expect(COMPONENTS_CSS).toMatch(/\.ag-table-wrap\s*\{[^}]*overflow-x:\s*auto/);
    expect(COMPONENTS_CSS).not.toMatch(/\.ag-table-wrap\s*\{[^}]*overflow:\s*hidden/);
  });

  it('no component emits a style attribute', () => {
    vi.stubEnv('CONSOLE_DESIGN_PAGE', 'enabled');
    try {
      const pages = [renderToStaticMarkup(DesignPage()), ...SAMPLES.map(([, , element]) => renderToStaticMarkup(element))];
      for (const html of pages) {
        expect(html).not.toMatch(/\sstyle=/);
        expect(html).not.toContain('<style');
      }
    } finally {
      vi.unstubAllEnvs();
    }
    const files = [...sourceFiles('design'), ...sourceFiles('app'), ...sourceFiles('public')];
    expect(files).toEqual(expect.arrayContaining(['design/components/DataTable.tsx', 'app/design/showcase.tsx', 'app/layout.tsx', 'public/theme-init.js']));
    for (const file of files) {
      const text = readFileSync(path.join(ROOT, file), 'utf8');
      expect(text, file).not.toMatch(/\bstyle\s*[=:]|<style|createElement\(\s*['"]style['"]|\.style\b|insertRule|CSSStyleSheet|setAttribute\(\s*['"]style['"]/);
    }
  });

  it('SelectField renders in light and dark with its label', () => {
    const options = [{ value: 'admin', label: '<b>x</b>' }, { value: 'operator', label: 'Operator' }];
    const field = <design.SelectField label="Role" name="role" options={options} defaultValue="operator" fields={{ role: 'invalid' }} />;
    const light = renderToStaticMarkup(<div data-theme="light">{field}</div>);
    const dark = renderToStaticMarkup(<div data-theme="dark">{field}</div>);
    expect(dark.replace('data-theme="dark"', 'data-theme="light"')).toBe(light);
    for (const text of ['for="field-role">Role</label>', 'id="field-role"', 'name="role"',
      '<option value="operator" selected="">Operator</option>', 'aria-invalid="true"', 'aria-describedby="field-role-error"',
      design.FIELD_MESSAGE, '&lt;b&gt;x&lt;/b&gt;']) expect(light).toContain(text);
  });

  it('FieldError shows a fixed message for a field the API rejected', () => {
    const outcome = errorOutcome(400, { details: ['field:display_name'] });
    if (outcome.kind !== 'field') throw new Error('expected a field outcome');
    const html = renderToStaticMarkup(<design.FieldError name="display_name" fields={outcome.fields} />);
    expect(html).toContain('id="field-display_name-error"');
    expect(html).toContain(design.FIELD_MESSAGE);
    const raw = renderToStaticMarkup(<design.FieldError name="display_name" fields={{ display_name: '<b>server text</b>' }} />);
    expect(raw).toContain(design.FIELD_MESSAGE);
    expect(raw).not.toContain('server text');
    expect(renderToStaticMarkup(<design.FieldError name="constructor" fields={{}} />)).toBe('');
    expect(renderToStaticMarkup(<design.FieldError name="display_name" />)).toBe('');
    const field = renderToStaticMarkup(<design.TextField label="Display name" name="display_name" fields={outcome.fields} />);
    expect(field).toContain('<label class="ag-field-label" for="field-display_name">');
    expect(field).toContain('id="field-display_name"');
    expect(field).toContain('aria-invalid="true"');
    expect(field).toContain('aria-describedby="field-display_name-error"');
    const form = renderToStaticMarkup(
      <design.Form label="Rename" submitLabel="Save" fields={outcome.fields}><span /></design.Form>);
    expect(form).toContain('1 field needs attention.');
  });

  it('ErrorState shows the request ID only for retry', () => {
    const id = '01890000-0000-7000-8000-000000000001';
    const outcome = errorOutcome(503, { request_id: id });
    if (outcome.kind !== 'retry') throw new Error('expected a retry outcome');
    const retry = renderToStaticMarkup(<design.ErrorState variant={outcome.kind} requestId={outcome.requestId} />);
    expect(retry).toContain(`>${id}</code>`);
    expect(retry).toContain('Request ID');
    const conflict = renderToStaticMarkup(<design.ErrorState variant="conflict" requestId={id} />);
    expect(conflict).not.toContain(id);
    expect(conflict).toContain('This changed since you loaded it');
    expect(renderToStaticMarkup(<design.ErrorState variant="not_found" />)).toContain('Not found');
    expect(renderToStaticMarkup(<design.ErrorState variant="retry" />)).not.toContain('Request ID');
  });

  it('PermissionDenied names the capability', () => {
    const outcome = errorOutcome(403, { details: ['capability:approvals.decide'] });
    if (outcome.kind !== 'forbidden') throw new Error('expected a forbidden outcome');
    const html = renderToStaticMarkup(<design.PermissionDenied capability={outcome.capability} />);
    expect(html).toContain('<code class="ag-code">approvals.decide</code>');
    const generic = renderToStaticMarkup(<design.PermissionDenied />);
    expect(generic).toContain('You do not have permission');
    expect(generic).not.toContain('<code');
  });
});
