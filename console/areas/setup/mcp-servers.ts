import { type McpServerView, createMcpServer } from '../../lib/api/calls';
import { mutate } from '../../lib/api/mutate';
import { secretNameProblem } from './secret-name';
import { type Failed, NAME_PROBLEM, type Problems, isToolName } from './tools';

export const MCP_CAPABILITY = 'mcp.register';
export const PERMANENT_TEXT = 'An MCP server cannot be changed or removed once it is registered.';
export const REGISTER_SERVER_TITLE = 'Register this MCP server? It cannot be changed or removed.';
export const OPERATOR_TEXT = 'Your operator sets the address and the access token of each server at the gateway, and which of its tools serves which tool here. The console stores neither.';
export const SERVER_NAME_HINT = 'At least two parts joined by full stops, such as github.mcp. Your operator uses this name to give the gateway the address of the server.';
export const REFERENCE_HINT = 'A label for your own records, such as mcp:github-cloud. Never an address, a token or a password. The gateway does not read it.';
export const REFERENCE_PROBLEM = 'That is not a valid reference, or it looks like an address or a secret value, so it was cleared and not sent. Use a short scheme, a colon and a name, such as mcp:github-cloud.';
export const DECLARED_HINT = 'Optional, for your own records. The names of the tools here that this server serves, one on each line, at most 256.';
export const DECLARED_PROBLEM = 'Use one tool name on each line, such as github.pr.merge, with none twice and at most 256.';
export const SERVER_TAKEN_TEXT = 'An MCP server with this name is already registered.';
export const SERVER_REGISTERED_TEXT = 'MCP server registered. Give its name to your operator, who sets its address at the gateway.';

const REFERENCE = /^[a-z][a-z0-9-]{0,31}:[a-z0-9][a-z0-9._-]{0,127}$/;
const DECLARED_LIMIT = 256;

/** Where the operator puts the address and the token of a server, as names in the secret store of the gateway. */
export function gatewaySecrets(tenantId: string, name: string): { address: string; token: string } {
  return { address: `toolgw/mcp/${tenantId}/${name}/url`, token: `toolgw/mcp/${tenantId}/${name}/access-token` };
}

/** Whether the API takes this reference and it does not look like a secret value. */
export function isReference(value: string): boolean {
  return REFERENCE.test(value) && !value.includes('..') && secretNameProblem(value.slice(value.indexOf(':') + 1)) !== 'credential';
}

type FormLike = { elements: { namedItem(name: string): unknown } };

/** Reads the reference on submit. A refused value is cleared from the field here, so no state, message or request can hold it. */
export function takeReference(form: FormLike): string | null {
  const input = form.elements.namedItem('endpoint_ref') as { value?: unknown } | null;
  const value = typeof input?.value === 'string' ? input.value.trim() : '';
  if (isReference(value)) return value;
  if (input) input.value = '';
  return null;
}

export type ServerInput = { name: string; endpoint_ref: string; declared_tools: string[] };

export const linesOf = (text: string): string[] => text.split('\n').map(line => line.trim()).filter(line => line !== '');

export function serverProblems(input: { name: string; endpoint_ref: string | null; declared_tools: readonly string[] }): Problems {
  const { declared_tools: declared } = input;
  return {
    ...(isToolName(input.name) ? {} : { name: NAME_PROBLEM }),
    ...(input.endpoint_ref === null ? { endpoint_ref: REFERENCE_PROBLEM } : {}),
    ...(declared.length <= DECLARED_LIMIT && declared.every(isToolName) && new Set(declared).size === declared.length ? {} : { declared_tools: DECLARED_PROBLEM }),
  };
}

export type ServerResult = { kind: 'registered'; name: string } | { kind: 'taken' } | { kind: 'failed'; outcome: Failed };

export async function registerServer(input: ServerInput, key: string): Promise<ServerResult> {
  const outcome = await mutate(createMcpServer, {}, input, { idempotencyKey: key });
  if (outcome.kind === 'ok') return { kind: 'registered', name: input.name };
  if (outcome.kind === 'conflict') return { kind: 'taken' };
  return { kind: 'failed', outcome };
}

export function readServer(item: unknown): McpServerView | null {
  if (typeof item !== 'object' || item === null) return null;
  const { name, endpoint_ref: reference, declared_tools: declared, created_at: created } = item as Record<string, unknown>;
  if (typeof name !== 'string' || name === '' || typeof reference !== 'string' || typeof created !== 'string'
    || !Array.isArray(declared) || !declared.every(tool => typeof tool === 'string')) return null;
  return item as McpServerView;
}
