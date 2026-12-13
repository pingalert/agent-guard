/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// tool-registry writes. POST /v1/tools {name (dotted, at most 128), description (at most
// 1024), mcp_server_ref?}; POST /v1/tools/{name}/versions {json_schema (a JSON Schema 2020-12
// object), base_risk low|medium|high, reversibility reversible|compensable|irreversible,
// environments[]}; POST /v1/mcp-servers {name, endpoint_ref "scheme:ref", declared_tools[]}.
import { useState, type FormEvent } from 'react';
import { govWrite, text } from '../../lib/api/gov';
import { MCP_REGISTER, TOOL_REGISTER } from '../../lib/access';
import { useActionGate } from '../access';
import { Button } from '../ui/Button';
import { FormActions, FormGrid, SelectField, TextAreaField, TextField } from '../ui/Form';
import { Alert } from '../ui/States';
import { CheckList, OutcomeAlert, splitList, useAction } from './shared';

const TOOL_ENVIRONMENTS = ['local', 'ci', 'staging', 'prod-saas', 'dedicated', 'hybrid-control', 'hybrid-dp'] as const;
const DEFAULT_SCHEMA = JSON.stringify({
  $schema: 'https://json-schema.org/draft/2020-12/schema', type: 'object',
  properties: { order_id: { type: 'string' }, amount: { type: 'number', minimum: 0 } }, required: ['order_id'], additionalProperties: false,
}, null, 2);

export function CreateTool({ servers }: { servers: string[] }) {
  const gate = useActionGate(TOOL_REGISTER);
  const action = useAction();
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [server, setServer] = useState('');
  async function submit(event: FormEvent) {
    event.preventDefault();
    const body: Record<string, unknown> = { name: name.trim(), description: description.trim() };
    if (server) body.mcp_server_ref = server;
    await action.run('Register', () => govWrite('POST', '/v1/tools', 'tool-create', body), (b) => <>Registered <code>{text(b.name)}</code>. Add its first version next.</>);
  }
  return <form className="form-panel" aria-label="Register a tool" onSubmit={(e) => void submit(e)}>
    <TextField id="tool-name" label="Name" required maxLength={128} value={name} onChange={(e) => setName(e.target.value)} placeholder="payments.refund"
      help="Dotted lowercase name, e.g. payments.refund." pattern="[a-z][a-z0-9_\-]*(\.[a-z][a-z0-9_\-]*)+" />
    <TextAreaField id="tool-desc" label="Description" rows={2} maxLength={1024} value={description} onChange={(e) => setDescription(e.target.value)} />
    <SelectField id="tool-mcp" label="MCP server (optional)" value={server} onChange={(e) => setServer(e.target.value)}>
      <option value="">None</option>{servers.map((s) => <option key={s} value={s}>{s}</option>)}
    </SelectField>
    <FormActions><Button type="submit" variant="primary" data-action="create-tool" disabled={action.busy || !name.trim()}
      denied={!gate.allowed} disabledReason={gate.allowed ? undefined : gate.reason}>{action.busy ? 'Registering…' : 'Register tool'}</Button></FormActions>
    <OutcomeAlert outcome={action.outcome} />
  </form>;
}

export function AddToolVersion({ tools }: { tools: string[] }) {
  const gate = useActionGate(TOOL_REGISTER);
  const action = useAction();
  const [tool, setTool] = useState(tools[0] ?? '');
  const [schema, setSchema] = useState(DEFAULT_SCHEMA);
  const [risk, setRisk] = useState('medium');
  const [reversibility, setReversibility] = useState('reversible');
  const [environments, setEnvironments] = useState<string[]>(['staging']);
  const [problem, setProblem] = useState<string | null>(null);
  async function submit(event: FormEvent) {
    event.preventDefault();
    let parsed: unknown;
    try { parsed = JSON.parse(schema); } catch { setProblem('The schema is not valid JSON.'); return; }
    setProblem(null);
    await action.run('Add version', () => govWrite('POST', `/v1/tools/${encodeURIComponent(tool)}/versions`, 'tool-version',
      { json_schema: parsed, base_risk: risk, reversibility, environments }),
    (b) => <>Added <code>{text(b.name)}</code> version <strong>{text(b.ordinal)}</strong>.</>);
  }
  if (tools.length === 0) return <p className="muted">Register a tool first.</p>;
  return <form className="form-panel" aria-label="Add a tool version" onSubmit={(e) => void submit(e)}>
    <FormGrid>
      <SelectField id="tv-tool" label="Tool" value={tool} onChange={(e) => setTool(e.target.value)}>{tools.map((t) => <option key={t} value={t}>{t}</option>)}</SelectField>
      <SelectField id="tv-risk" label="Base risk" value={risk} onChange={(e) => setRisk(e.target.value)}>
        <option value="low">low</option><option value="medium">medium</option><option value="high">high</option></SelectField>
      <SelectField id="tv-rev" label="Reversibility" value={reversibility} onChange={(e) => setReversibility(e.target.value)}>
        <option value="reversible">reversible</option><option value="compensable">compensable</option><option value="irreversible">irreversible</option></SelectField>
    </FormGrid>
    <CheckList legend="Environments" name="tv-env" values={TOOL_ENVIRONMENTS} selected={environments} onChange={setEnvironments} />
    <TextAreaField id="tv-schema" label="Argument JSON Schema" rows={10} className="mono" value={schema} onChange={(e) => setSchema(e.target.value)} spellCheck={false} />
    {problem ? <Alert tone="warning">{problem}</Alert> : null}
    <FormActions><Button type="submit" variant="primary" data-action="add-tool-version" disabled={action.busy || !tool || environments.length === 0}
      denied={!gate.allowed} disabledReason={gate.allowed ? undefined : gate.reason}>{action.busy ? 'Adding…' : 'Add version'}</Button></FormActions>
    <OutcomeAlert outcome={action.outcome} />
  </form>;
}

export function CreateMcpServer() {
  const gate = useActionGate(MCP_REGISTER);
  const action = useAction();
  const [name, setName] = useState('');
  const [endpoint, setEndpoint] = useState('');
  const [declared, setDeclared] = useState('');
  async function submit(event: FormEvent) {
    event.preventDefault();
    await action.run('Register', () => govWrite('POST', '/v1/mcp-servers', 'mcp-create', { name: name.trim(), endpoint_ref: endpoint.trim(), declared_tools: splitList(declared) }),
      (b) => <>Registered MCP server <code>{text(b.name)}</code>.</>);
  }
  return <form className="inline-form" aria-label="Register an MCP server" onSubmit={(e) => void submit(e)}>
    <FormGrid>
      <TextField id="mcp-name" label="Name" required value={name} onChange={(e) => setName(e.target.value)} placeholder="crm.mcp" help="Dotted lowercase name." />
      <TextField id="mcp-endpoint" label="Endpoint ref" required value={endpoint} onChange={(e) => setEndpoint(e.target.value)} placeholder="k8s:crm-mcp.tools"
        help="scheme:ref, e.g. k8s:crm-mcp.tools (a reference, never a URL with credentials)." />
      <TextField id="mcp-tools" label="Declared tools" value={declared} onChange={(e) => setDeclared(e.target.value)} placeholder="crm.lookup crm.update"
        help="Dotted tool names separated by commas or spaces (at most 256)." />
    </FormGrid>
    <FormActions><Button type="submit" variant="secondary" data-action="create-mcp" disabled={action.busy || !name.trim() || !endpoint.trim()}
      denied={!gate.allowed} disabledReason={gate.allowed ? undefined : gate.reason}>{action.busy ? 'Registering…' : 'Register MCP server'}</Button></FormActions>
    <OutcomeAlert outcome={action.outcome} />
  </form>;
}
