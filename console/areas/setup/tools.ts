import {
  type McpDefinitionView, type OutputClassification, type ToolAttributesView, type ToolVersionView, type ToolView, createChangeRequest, createTool, createToolVersion, deleteTool,
  updateTool, validateToolArgs,
} from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import { ENVIRONMENT_TEXT } from '../govern/payloads';
import { CLASSIFICATION_STATE_TEXT, PINNED_WAITING_TEXT } from './setup-labels';
import { textOf } from './roles';

export const TOOLS_PATH = '/setup/tools';
export const NEW_TOOL_PATH = '/setup/tools/new';
export const MCP_SERVERS_PATH = '/setup/tools/mcp-servers';
export const READ_CAPABILITY = 'agent.manage';
export const REGISTER_CAPABILITY = 'tool.register';
export const CLASSIFY_CAPABILITY = 'tool.classify';

export const NAME_HINT = 'At least two parts joined by full stops, such as github.pr.merge. Each part starts with a lower-case letter and holds lower-case letters, digits, hyphens and underscores.';
export const NAME_PROBLEM = 'That is not a valid name. Use at least two parts joined by full stops, each starting with a lower-case letter, and at most 128 characters.';
export const DESCRIPTION_PROBLEM = 'Use 1,024 characters at most.';
export const ENVIRONMENT_PROBLEM = 'Choose at least one environment.';
export const CHOICE_PROBLEM = 'Choose one of the listed values.';
export const NOT_ACCEPTED_TEXT = 'The API did not accept these values. Check them and try again.';
export const RETRY_TEXT = 'No answer came back, so this may or may not have gone through. Try again before you leave this page: the same values are then recorded only once.';
export const CHECK_RETRY_TEXT = 'No answer came back. Try again.';
export const RATE_TEXT = 'Too many requests at once. Wait a moment, then try again.';
export const NAME_TAKEN_TEXT = 'This name is taken. It may belong to a deleted tool, whose name can never be used again.';
export const NO_SERVER_TEXT = 'The MCP server was not found, so the tool was not registered. Reload the page and choose again.';
export const REGISTERED_TEXT = 'Tool registered. It can be called once it has a version.';
export const REGISTER_TITLE = 'Register this tool? Its name and description can never be changed.';
export const BINDING_HINT = 'A new version can pin the definition this server gives for the tool. Versions already added stay as they are.';
export const BOUND_TEXT = 'Saved. The tool has its new MCP server setting.';
export const SAME_TEXT = 'Nothing to save: this is already the setting.';
export const TOOL_CHANGED_TEXT = 'Someone else changed this tool since you opened it, so nothing was saved. Reload to see it as it is now; your choice here will be lost.';
export const TOOL_MOVED_TEXT = 'Someone else changed this tool while you were editing. Reload to see it as it is now; your choice here will be lost.';
export const GONE_TEXT = 'The tool or its MCP server was not found. The tool may have been deleted.';
export const DELETE_TITLE = 'Delete this tool? Its name can never be used again.';
export const DELETE_TEXT = 'The gateway refuses every call of a deleted tool. Its versions stay on record, and its name can never be used again.';
export const DELETE_CHANGED_TEXT = 'Someone else changed this tool since you opened it, so it was not deleted. Reload to see it as it is now.';
export const DELETED_TEXT = 'Tool deleted. Its name can never be used again.';
export const ADD_TITLE = 'Add this version? It cannot be changed or removed.';
export const ADD_REFUSED_TEXT = 'The API did not accept this version and does not say why. Check that the schema is valid JSON Schema (draft 2020-12) and refers to nothing outside itself. If you pasted a definition, check that the tool still has an MCP server.';
export const CLASS_HINT = 'A class lower than that of the version before it needs a second person to approve it. So does a first version below high and irreversible. A version added while the one before it waits is compared with high and irreversible.';
export const PIN_HINT = 'Paste the whole entry for this tool from the tools/list answer of its MCP server. The version takes its arguments and description from it, and always needs a second person to approve it.';
export const UNPINNED_TEXT = 'The gateway does not call the MCP server for a version without the server\'s definition.';
export const SCHEMA_HINT = 'A JSON Schema (draft 2020-12) whose type is "object", at most 64 KiB. It cannot refer to other files or addresses.';
export const REQUEST_TITLE = 'Request approval of this class? A request cannot be withdrawn.';
export const SENT_TEXT = 'Sent for approval. A change approver decides it.';
export const OPEN_CLASS_TEXT = 'A request to approve this class is waiting for a change approver.';
export const OPEN_ATTRIBUTES_TEXT = 'A change to these attributes is already waiting for approval. Once it is approved, a second change based on the values shown here can no longer apply.';
export const UNCHECKED_TEXT = 'The console could not check whether a request is already waiting.';
export const ASK_TEXT = 'Ask an operator or an administrator to request approval.';
export const APPROVALS_OFF_TEXT = 'Approvals are turned off here: they need the packs agp.identity and exec.temporal. Ask your administrator to turn them on.';
export const NOT_PENDING_TEXT = 'This version is no longer waiting for approval, so nothing was sent. Its class may have been approved, or the tool deleted.';
export const MAKER_REFUSED_TEXT = 'The approval rules of your organisation do not let your role request this change.';
export const ATTRIBUTES_TITLE = 'Send these attributes for approval? A request cannot be withdrawn.';
export const UNSET_TEXT = 'No attributes have been approved for this version, so the gateway assumes the worst case shown here.';
export const ATTRIBUTES_CHANGED_TEXT = 'These attributes have changed since you opened this form, or the tool was deleted, so nothing was sent. Reload to see the latest values; your changes here will be lost.';
export const ATTRIBUTES_MOVED_TEXT = 'Someone else changed these attributes while you were editing. Reload to see the latest values; your changes here will be lost.';
export const OUTPUT_SCHEMA_HINT = 'Optional. A JSON Schema (draft 2020-12) whose type is "object", at most 8 KiB. Leave it empty for none. Very large numbers may be rounded.';
export const QUARANTINED_TEXT = 'The MCP server no longer gives this definition, so the gateway refuses every call of this version for good. To use the tool again, add a new version with the definition the server gives now.';
export const FLAGGED_TEXT = 'This definition reads like an attempt to give an agent instructions. Read all of it before anyone approves it.';
export const CHECK_HINT = 'A JSON object with the arguments of one call. Nothing is called and nothing is stored.';
export const ACCEPTED_TEXT = 'Accepted: these arguments match the schema of this version.';
export const REFUSED_TEXT = 'Refused: these arguments do not match the schema of this version. The API does not say which part.';

export type ToolEnvironment = ToolVersionView['environments'][number];
/** Every environment a tool version can name, in the API's order. */
export const TOOL_ENVIRONMENT_TEXT: Readonly<Record<ToolEnvironment, string>> = {
  local: 'Local', ci: 'CI', staging: 'Staging', 'prod-saas': ENVIRONMENT_TEXT['prod-saas'], dedicated: ENVIRONMENT_TEXT.dedicated,
  'hybrid-control': ENVIRONMENT_TEXT['hybrid-control'], 'hybrid-dp': 'Hybrid data plane',
};
export const TOOL_ENVIRONMENTS = Object.keys(TOOL_ENVIRONMENT_TEXT) as readonly ToolEnvironment[];
export const BASE_RISKS = ['low', 'medium', 'high'] as const;
export const REVERSIBILITIES = ['reversible', 'compensable', 'irreversible'] as const;
export const OUTPUT_CLASSIFICATIONS: readonly OutputClassification[] = ['public', 'internal', 'confidential', 'secret'];

const NAME = /^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$/;
const UPSTREAM_NAME = /^[A-Za-z0-9_.-]{1,128}$/;
const DRAFT = /^https:\/\/json-schema\.org\/draft\/2020-12\/schema#?$/;
const KIB = 1024;
const SCHEMA_LIMIT = 64 * KIB;
const DEFINITION_LIMIT = 192 * KIB;
const ARGUMENTS_LIMIT = 512 * KIB;
const OUTPUT_SCHEMA_LIMIT = 8 * KIB;

type Fields = Record<string, unknown>;
const record = (value: unknown): value is Fields => typeof value === 'object' && value !== null && !Array.isArray(value);
const bytes = (text: string): number => new TextEncoder().encode(text).length;
const filled = (value: unknown): value is string => typeof value === 'string' && value !== '';
const textOrNull = (value: unknown): value is string | null => value === null || typeof value === 'string';
const whole = (value: unknown, least: number): value is number => typeof value === 'number' && Number.isInteger(value) && value >= least;
const texts = (value: unknown): value is string[] => Array.isArray(value) && value.every(item => typeof item === 'string');

/** A tool's or an MCP server's name, as the API takes it. A page checks it before any read. */
export function isToolName(value: string): boolean {
  return value.length <= 128 && NAME.test(value);
}

export const toolHref = (name: string): string => `${TOOLS_PATH}/${encodeURIComponent(name)}`;
export const newVersionHref = (name: string): string => `${toolHref(name)}/versions/new`;
export const versionHref = (name: string, ordinal: number): string => `${toolHref(name)}/versions/${ordinal}`;
export const serverHref = (name: string): string => `${MCP_SERVERS_PATH}/${encodeURIComponent(name)}`;
// Not change-requests.ts: it reaches a server action, and these forms run in the browser.
export const requestHref = (id: string): string => `/govern/change-requests/${encodeURIComponent(id)}`;

/** A version number from the address, or null. */
export function ordinalOf(text: string): number | null {
  return /^[1-9][0-9]{0,8}$/.test(text) ? Number(text) : null;
}

export const environmentsText = (values: readonly string[]): string => values.map(value => textOf(TOOL_ENVIRONMENT_TEXT, value, value)).join(', ');

/** What the gateway does with a version whose class is waiting: it refuses one that pins a definition, and treats any other as the worst class. */
export function waitingText(pinned: boolean): string {
  return pinned ? PINNED_WAITING_TEXT : CLASSIFICATION_STATE_TEXT.pending_classification;
}

/** What the model said about a pinned definition when the version was added. */
export function modelText(model: McpDefinitionView['injection']['model']): string {
  if (model === null) return 'No model was set up when this version was added';
  switch (model.status) {
    case 'scored': return `${model.score ?? 'No score'} of 100, by ${model.classifier ?? 'an unnamed model'}`;
    case 'unusable': return 'The model gave no usable score';
    case 'unavailable': return 'The model failed or did not answer in time';
    case 'not_entitled': return 'Model checks are turned off for this organisation';
    default: return model.status;
  }
}

// Reads.

export function readTool(item: unknown): ToolView | null {
  if (!record(item) || !filled(item.name) || typeof item.description !== 'string' || !textOrNull(item.mcp_server_ref) || !whole(item.version, 1)
    || typeof item.created_at !== 'string' || typeof item.updated_at !== 'string') return null;
  return item as ToolView;
}

function attributesRead(value: unknown): boolean {
  return record(value) && filled(value.state) && filled(value.output_classification) && typeof value.reads_private_data === 'boolean'
    && typeof value.ingests_untrusted_content === 'boolean' && typeof value.external_egress === 'boolean'
    && (value.output_schema === null || record(value.output_schema)) && whole(value.revision, 0);
}

function definitionRead(value: unknown): boolean {
  if (value === null || value === undefined) return true;
  if (!record(value) || !filled(value.server) || !filled(value.name) || !record(value.definition) || !filled(value.digest)) return false;
  const { quarantine, injection } = value;
  if (quarantine !== null && !(record(quarantine) && textOrNull(quarantine.observed_digest) && filled(quarantine.quarantined_at))) return false;
  return record(injection) && whole(injection.score, 0) && texts(injection.signals) && typeof injection.flagged === 'boolean' && textOrNull(injection.scored_at)
    && (injection.model === null || (record(injection.model) && filled(injection.model.status)));
}

export function readVersion(item: unknown): ToolVersionView | null {
  if (!record(item) || !filled(item.name) || !whole(item.ordinal, 1) || !textOrNull(item.description) || !record(item.json_schema)
    || !filled(item.base_risk) || !filled(item.reversibility) || !texts(item.environments) || !filled(item.classification)
    || !textOrNull(item.classified_by) || !textOrNull(item.approved_by) || !textOrNull(item.classification_change_request_id)
    || typeof item.created_at !== 'string' || !attributesRead(item.output_attributes) || !definitionRead(item.mcp_definition)) return null;
  return item as ToolVersionView;
}

/** A list's items, each read whole. One item that does not read makes the list null, never a shorter list. */
export function readAll<T>(items: unknown, read: (item: unknown) => T | null): T[] | null {
  if (!Array.isArray(items)) return null;
  const rows = items.map(read);
  return rows.some(row => row === null) ? null : rows as T[];
}

/** The open request about this version among the pending requests of one kind, or null. */
export function openRequest(items: unknown, name: string, ordinal: number, now: Date): string | null {
  if (!Array.isArray(items)) return null;
  const found = items.find(item => record(item) && filled(item.id) && item.state === 'pending' && Date.parse(String(item.expires_at)) > now.getTime()
    && record(item.payload) && item.payload.tool_name === name && item.payload.tool_version === ordinal);
  return found === undefined ? null : found.id;
}

// JSON a person pastes. It is checked here and sent as typed.

export type JsonProblem = 'empty' | 'json' | 'not_object' | 'not_schema' | 'draft' | 'too_large' | 'upstream_name' | 'input_schema' | 'upstream_draft' | 'upstream_description';
export const JSON_PROBLEM_TEXT: Readonly<Record<JsonProblem, string>> = {
  empty: 'Paste the JSON here.',
  json: 'This is not valid JSON.',
  not_object: 'This must be one JSON object, in curly brackets.',
  not_schema: 'The schema must have "type": "object" at its top level.',
  draft: 'The schema names another draft. Use draft 2020-12, or leave out "$schema".',
  too_large: 'This is larger than the API accepts.',
  upstream_name: 'The definition must have a "name" of 1 to 128 letters, digits, hyphens, underscores and full stops. Paste one tool, not the whole list.',
  input_schema: 'The definition must have an "inputSchema" that is a JSON Schema with "type": "object", at most 64 KiB.',
  upstream_draft: 'A schema in this definition names another draft in "$schema". Only draft 2020-12 is accepted, so the tool cannot be added until its server gives that draft. Do not edit the definition: the gateway refuses one that differs from what the server gives.',
  upstream_description: 'The "description" is longer than the 1,024 characters the API accepts, so the tool cannot be added until its server gives a shorter one. Do not edit the definition: the gateway refuses one that differs from what the server gives.',
};
const PINNED_MEMBERS = ['name', 'title', 'description', 'inputSchema', 'outputSchema', 'annotations'];

function objectOf(text: string): Fields | JsonProblem {
  if (text.trim() === '') return 'empty';
  try {
    const value: unknown = JSON.parse(text.trim());
    return record(value) ? value : 'not_object';
  } catch {
    return 'json';
  }
}

function shapeProblem(schema: Fields): JsonProblem | null {
  if (schema.type !== 'object') return 'not_schema';
  return schema.$schema === undefined || (typeof schema.$schema === 'string' && DRAFT.test(schema.$schema)) ? null : 'draft';
}

export function schemaProblem(text: string): JsonProblem | null {
  const schema = objectOf(text);
  if (typeof schema === 'string') return schema;
  // The API measures the text as it was sent, spaces included.
  return bytes(text.trim()) > SCHEMA_LIMIT ? 'too_large' : shapeProblem(schema);
}

export function definitionProblem(text: string): JsonProblem | null {
  const definition = objectOf(text);
  if (typeof definition === 'string') return definition;
  if (typeof definition.name !== 'string' || !UPSTREAM_NAME.test(definition.name)) return 'upstream_name';
  const { inputSchema: input, outputSchema: output, description } = definition;
  if ([input, output].some(schema => record(schema) && shapeProblem(schema) === 'draft')) return 'upstream_draft';
  if (!record(input) || shapeProblem(input) !== null || bytes(JSON.stringify(input)) > SCHEMA_LIMIT) return 'input_schema';
  if (typeof description === 'string' && [...description].length > 1024) return 'upstream_description';
  // The API pins these members only and measures them compact.
  return bytes(JSON.stringify(Object.fromEntries(PINNED_MEMBERS.map(key => [key, definition[key]])))) > DEFINITION_LIMIT ? 'too_large' : null;
}

/** An empty output schema is none. The API measures it compact, with HTML characters escaped. */
export function outputSchemaProblem(text: string): JsonProblem | null {
  if (text.trim() === '') return null;
  const schema = objectOf(text);
  if (typeof schema === 'string') return schema;
  return bytes(JSON.stringify(schema).replace(/[<>&]/g, '\\u0000')) > OUTPUT_SCHEMA_LIMIT ? 'too_large' : shapeProblem(schema);
}

export function argumentsProblem(text: string): JsonProblem | null {
  const value = objectOf(text);
  if (typeof value === 'string') return value;
  return bytes(text.trim()) > ARGUMENTS_LIMIT ? 'too_large' : null;
}

/**
 * The text of a JSON object with one more member, given as JSON text. A pasted document goes out as typed: parsing it and
 * writing it again would turn 1.0 into 1, and a pinned definition would then never match the one its server gives.
 */
export function withMember(base: Fields, name: string, json: string): string {
  const head = JSON.stringify(base).slice(0, -1);
  return `${head}${head === '{' ? '' : ','}${JSON.stringify(name)}:${json}}`;
}

// Writes. Each takes the caller's key, so a second click after no answer lands on the first one's record.

export type Failed = Exclude<ApiOutcome<never>, { kind: 'ok' }>;
export type Problems = Readonly<Record<string, string>>;

/** Whether no answer came back: only then does the next try repeat its key. */
export const unanswered = (result: { kind: string; outcome?: Failed }): boolean => result.kind === 'failed' && result.outcome?.kind === 'retry';
export const signedOut = (result: { kind: string; outcome?: Failed }): boolean => result.kind === 'failed' && result.outcome?.kind === 'unauthenticated';

export type ToolInput = { name: string; description: string; server: string };
export type RegisterResult = { kind: 'registered'; name: string } | { kind: 'taken' } | { kind: 'no_server' } | { kind: 'failed'; outcome: Failed };

export function toolProblems(input: ToolInput): Problems {
  return {
    ...(isToolName(input.name) ? {} : { name: NAME_PROBLEM }),
    ...([...input.description].length > 1024 ? { description: DESCRIPTION_PROBLEM } : {}),
    ...(input.server === '' || isToolName(input.server) ? {} : { mcp_server_ref: CHOICE_PROBLEM }),
  };
}

export async function registerTool(input: ToolInput, key: string): Promise<RegisterResult> {
  const body = { name: input.name, description: input.description, ...(input.server === '' ? {} : { mcp_server_ref: input.server }) };
  const outcome = await mutate(createTool, {}, body, { idempotencyKey: key });
  if (outcome.kind === 'ok') return { kind: 'registered', name: input.name };
  if (outcome.kind === 'conflict') return { kind: 'taken' };
  if (outcome.kind === 'not_found') return { kind: 'no_server' };
  return { kind: 'failed', outcome };
}

export type BoundTool = { name: string; version: number; server: string | null };
export type BindingResult = { kind: 'saved'; tool: BoundTool } | { kind: 'changed' } | { kind: 'gone' } | { kind: 'same' } | { kind: 'failed'; outcome: Failed };

/** Changes the MCP server of the tool at the version the person was looking at. */
export async function saveBinding(tool: BoundTool, server: string | null, key: string): Promise<BindingResult> {
  const outcome = await mutate(updateTool, { name: tool.name }, { mcp_server_ref: server }, { idempotencyKey: key, ifMatch: `"${tool.version}"` });
  if (outcome.kind === 'ok') {
    const saved = readTool(outcome.data);
    return saved === null ? { kind: 'failed', outcome: { kind: 'retry' } } : { kind: 'saved', tool: { name: saved.name, version: saved.version, server: saved.mcp_server_ref } };
  }
  if (outcome.kind === 'conflict') return { kind: 'changed' };
  if (outcome.kind === 'not_found') return { kind: 'gone' };
  return { kind: 'failed', outcome };
}

export type DeleteResult = { kind: 'deleted' } | { kind: 'changed' } | { kind: 'gone' } | { kind: 'failed'; outcome: Failed };

export async function removeTool(name: string, version: number, key: string): Promise<DeleteResult> {
  const outcome = await mutate(deleteTool, { name }, undefined, { idempotencyKey: key, ifMatch: `"${version}"` });
  if (outcome.kind === 'ok') return { kind: 'deleted' };
  if (outcome.kind === 'conflict') return { kind: 'changed' };
  if (outcome.kind === 'not_found') return { kind: 'gone' };
  return { kind: 'failed', outcome };
}

export type VersionInput = {
  source: 'schema' | 'definition'; schema: string; definition: string; description: string; baseRisk: string; reversibility: string; environments: readonly string[];
};
export type AddResult = { kind: 'added'; ordinal: number; waiting: boolean; pinned: boolean } | { kind: 'waiting'; requestId: string | null }
  | { kind: 'refused' } | { kind: 'gone' } | { kind: 'failed'; outcome: Failed };

const listed = (values: readonly string[], value: string): boolean => values.includes(value);

export function versionProblems(input: VersionInput): Problems {
  const pinned = input.source === 'definition';
  const json = pinned ? definitionProblem(input.definition) : schemaProblem(input.schema);
  return {
    ...(json === null ? {} : { [pinned ? 'mcp_definition' : 'json_schema']: JSON_PROBLEM_TEXT[json] }),
    ...(!pinned && [...input.description.trim()].length > 1024 ? { description: DESCRIPTION_PROBLEM } : {}),
    ...(listed(BASE_RISKS, input.baseRisk) ? {} : { base_risk: CHOICE_PROBLEM }),
    ...(listed(REVERSIBILITIES, input.reversibility) ? {} : { reversibility: CHOICE_PROBLEM }),
    ...(input.environments.length > 0 && input.environments.every(value => listed(TOOL_ENVIRONMENTS, value)) ? {} : { environments: ENVIRONMENT_PROBLEM }),
  };
}

/** A version's request text: a pasted definition goes without a schema or a description, which the API then refuses. */
export function versionBody(input: VersionInput): string {
  const description = input.description.trim();
  const base = { base_risk: input.baseRisk, reversibility: input.reversibility, environments: TOOL_ENVIRONMENTS.filter(value => input.environments.includes(value)) };
  if (input.source === 'definition') return withMember(base, 'mcp_definition', input.definition.trim());
  return withMember({ ...base, ...(description === '' ? {} : { description }) }, 'json_schema', input.schema.trim());
}

export async function addVersion(name: string, body: string, key: string): Promise<AddResult> {
  const outcome = await mutate(createToolVersion, { name }, undefined, { rawBody: body, idempotencyKey: key });
  if (outcome.kind === 'ok') {
    const version = readVersion(outcome.data);
    if (version === null) return { kind: 'failed', outcome: { kind: 'retry' } };
    return { kind: 'added', ordinal: version.ordinal, waiting: version.classification === 'pending_classification', pinned: Boolean(version.mcp_definition) };
  }
  if (outcome.kind === 'conflict' && outcome.reason === 'classification_pending') return { kind: 'waiting', requestId: outcome.changeRequestId ?? null };
  if (outcome.kind === 'field') return { kind: 'refused' };
  if (outcome.kind === 'not_found') return { kind: 'gone' };
  return { kind: 'failed', outcome };
}

export type SendResult = { kind: 'sent'; id: string } | { kind: 'stale' } | { kind: 'maker_refused' } | { kind: 'off' } | { kind: 'failed'; outcome: Failed };

/** Files one change request, sent once: a second click after no answer sends the same key, which the API answers with the first request. */
async function fileRequest(body: string, staleReason: string, key: string): Promise<SendResult> {
  const outcome = await mutate(createChangeRequest, {}, undefined, { rawBody: body, retry: false, idempotencyKey: key });
  if (outcome.kind === 'ok') return filled(outcome.data?.id) ? { kind: 'sent', id: outcome.data.id } : { kind: 'failed', outcome: { kind: 'retry' } };
  if (outcome.kind === 'conflict' && outcome.reason === staleReason) return { kind: 'stale' };
  if (outcome.kind === 'forbidden' && outcome.reason === 'conflicting_roles') return { kind: 'maker_refused' };
  if (outcome.kind === 'not_found') return { kind: 'off' };
  return { kind: 'failed', outcome };
}

export type ClassifiedVersion = Pick<ToolVersionView, 'name' | 'ordinal' | 'base_risk' | 'reversibility'>;

/** The request names the class the version already has: the API takes no other. */
export function classificationBody(version: ClassifiedVersion): string {
  return JSON.stringify({ kind: 'tool_classification',
    payload: { tool_name: version.name, tool_version: version.ordinal, base_risk: version.base_risk, reversibility: version.reversibility } });
}

export const requestClassification = (body: string, key: string): Promise<SendResult> => fileRequest(body, 'classification_not_pending', key);

export type AttributesInput = { classification: string; readsPrivate: boolean; ingestsUntrusted: boolean; egress: boolean; schema: string };

export function attributesInput(view: ToolAttributesView): AttributesInput {
  return { classification: view.output_classification, readsPrivate: view.reads_private_data, ingestsUntrusted: view.ingests_untrusted_content,
    egress: view.external_egress, schema: view.output_schema === null ? '' : JSON.stringify(view.output_schema, null, 2) };
}

export function attributesProblems(input: AttributesInput): Problems {
  const schema = outputSchemaProblem(input.schema);
  return {
    ...(listed(OUTPUT_CLASSIFICATIONS, input.classification) ? {} : { output_classification: CHOICE_PROBLEM }),
    ...(schema === null ? {} : { output_schema: JSON_PROBLEM_TEXT[schema] }),
  };
}

export function attributesBody(name: string, ordinal: number, baseRevision: number, input: AttributesInput): string {
  const payload = { tool_name: name, tool_version: ordinal, output_classification: input.classification, reads_private_data: input.readsPrivate,
    ingests_untrusted_content: input.ingestsUntrusted, external_egress: input.egress, base_revision: baseRevision };
  return withMember({ kind: 'tool_attributes' }, 'payload', withMember(payload, 'output_schema', input.schema.trim() || 'null'));
}

export const requestAttributes = (body: string, key: string): Promise<SendResult> => fileRequest(body, 'tool_attributes_not_applicable', key);

export type CheckResult = { kind: 'accepted' } | { kind: 'refused' } | { kind: 'gone' } | { kind: 'failed'; outcome: Failed };

export async function checkArguments(name: string, ordinal: number, text: string, key: string): Promise<CheckResult> {
  const outcome = await mutate(validateToolArgs, { name, ordinal }, undefined, { rawBody: withMember({}, 'args', text.trim()), idempotencyKey: key });
  if (outcome.kind === 'ok') return outcome.data?.valid === true ? { kind: 'accepted' } : { kind: 'failed', outcome: { kind: 'retry' } };
  if (outcome.kind === 'field') return { kind: 'refused' };
  if (outcome.kind === 'not_found') return { kind: 'gone' };
  return { kind: 'failed', outcome };
}
