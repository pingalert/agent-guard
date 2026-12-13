import { redirect } from 'next/navigation';
import { authMode } from '../../../lib/api/transport';
import { govRead, itemsOf, strings, text, utc, type GovRead, type Json } from '../../../lib/api/gov';
import { getSessionIdentity } from '../../../lib/session';
import { PageHeader, Panel } from '../../../components/ui/PageHeader';
import { DataTable } from '../../../components/ui/DataTable';
import { Badge } from '../../../components/ui/Badge';
import { EmptyState } from '../../../components/ui/States';
import { guardPrimary, ReadProblem } from '../../../components/governance/ReadState';
import { AddToolVersion, CreateMcpServer, CreateTool } from '../../../components/governance/ToolForms';

// the tool registry (agp.tools, agent.manage). GET /v1/tools and, per tool, GET
// /v1/tools/{name}/versions (each version: JSON schema, base risk, reversibility, environments);
// GET /v1/mcp-servers. Writes: POST /v1/tools, POST /v1/tools/{name}/versions, POST
// /v1/mcp-servers. All of it works locally.
export const dynamic = 'force-dynamic';

const MAX_TOOLS_WITH_VERSIONS = 60;
const RISK_TONE: Readonly<Record<string, 'success' | 'warning' | 'danger'>> = { low: 'success', medium: 'warning', high: 'danger' };
const REV_TONE: Readonly<Record<string, 'success' | 'warning' | 'danger'>> = { reversible: 'success', compensable: 'warning', irreversible: 'danger' };

export default async function Tools() {
  if (authMode() === 'none') redirect('/login');
  const [read, mcpRead, identity] = await Promise.all([govRead('/v1/tools'), govRead('/v1/mcp-servers'), getSessionIdentity()]);
  guardPrimary(read);
  const tools = read.status === 'ok' ? itemsOf(read.body) : [];
  const versions = new Map<string, { read: GovRead; items: Json[] }>();
  await Promise.all(tools.slice(0, MAX_TOOLS_WITH_VERSIONS).map(async (tool) => {
    const name = text(tool.name);
    const v = await govRead(`/v1/tools/${encodeURIComponent(name)}/versions`, { item: true });
    versions.set(name, { read: v, items: v.status === 'ok' ? itemsOf(v.body).sort((a, b) => Number(b.ordinal) - Number(a.ordinal)) : [] });
  }));
  const servers = mcpRead.status === 'ok' ? itemsOf(mcpRead.body) : [];
  const role = identity?.role;

  return <main className="content">
    <PageHeader eyebrow="Agents / tools" title="Tools"
      subtitle="Every tool an agent can call is registered here with versioned argument schemas, a base risk, how reversible its effect is and where it may run. MCP servers declare which tools they serve." />
    <div className="stack">
      <Panel title="Registered tools" description="Newest version first under each tool.">
        <ReadProblem result={read} what="Tools" retryHref="/agents/tools" role={role} />
        {read.status === 'ok' ? <DataTable label="Tools" testId="tools-list" rows={tools} rowKey={(t, i) => text(t.name) || String(i)}
          empty={<EmptyState title="No tools yet">Register the first tool below.</EmptyState>}
          columns={[
            { key: 'name', header: 'Tool', cell: (t) => <span><code>{text(t.name)}</code><span className="cell-sub">{text(t.description)}</span></span> },
            { key: 'mcp', header: 'MCP server', cell: (t) => t.mcp_server_ref ? <code>{text(t.mcp_server_ref)}</code> : <span className="muted">—</span> },
            { key: 'versions', header: 'Versions', cell: (t) => {
              const v = versions.get(text(t.name));
              if (!v) return <span className="muted">Not loaded</span>;
              if (v.read.status !== 'ok') return <span className="muted">Versions could not be read.</span>;
              if (v.items.length === 0) return <span className="muted">No versions yet</span>;
              return <ul className="stack-tight" aria-label={`Versions of ${text(t.name)}`}>{v.items.map((ver) => <li key={text(ver.ordinal)} className="button-row">
                <strong>v{text(ver.ordinal)}</strong>
                <Badge tone={RISK_TONE[text(ver.base_risk)] ?? 'neutral'}>risk {text(ver.base_risk) || '—'}</Badge>
                <Badge tone={REV_TONE[text(ver.reversibility)] ?? 'neutral'}>{text(ver.reversibility) || '—'}</Badge>
                <span className="mono small">{strings(ver.environments).join(', ')}</span>
              </li>)}</ul>;
            } },
            { key: 'updated', header: 'Updated', cell: (t) => <span className="mono">{utc(t.updated_at)}</span> },
          ]} /> : null}
        {tools.length > MAX_TOOLS_WITH_VERSIONS ? <p className="muted small">Versions are shown for the first {MAX_TOOLS_WITH_VERSIONS} tools.</p> : null}
      </Panel>
      <div className="gov-split">
        <Panel title="Register a tool"><CreateTool servers={servers.map((s) => text(s.name)).filter(Boolean)} /></Panel>
        <Panel title="Add a version" description="A new immutable version with its JSON Schema (2020-12, at most 64 KiB)."><AddToolVersion tools={tools.map((t) => text(t.name)).filter(Boolean)} /></Panel>
      </div>
      <Panel title="MCP servers">
        <ReadProblem result={mcpRead} what="MCP servers" retryHref="/agents/tools" role={role} />
        {mcpRead.status === 'ok' ? <DataTable label="MCP servers" testId="mcp-servers-list" rows={servers} rowKey={(s, i) => text(s.name) || String(i)}
          empty={<EmptyState title="No MCP servers yet">Register one below.</EmptyState>}
          columns={[
            { key: 'name', header: 'Server', cell: (s) => <code>{text(s.name)}</code> },
            { key: 'endpoint', header: 'Endpoint ref', cell: (s) => <code>{text(s.endpoint_ref)}</code> },
            { key: 'tools', header: 'Declared tools', cell: (s) => <span className="mono small">{strings(s.declared_tools).join(', ') || '—'}</span> },
            { key: 'created', header: 'Created', cell: (s) => <span className="mono">{utc(s.created_at)}</span> },
          ]} /> : null}
        <CreateMcpServer />
      </Panel>
    </div>
  </main>;
}
