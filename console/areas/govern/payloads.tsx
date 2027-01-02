import { CopyableId, type DetailField, Timestamp } from '../../design';
import { CUT_TEXT, argumentsText } from '../operate/approvals';
import { killHref } from '../operate/kills';
import { SCOPE_TEXT } from '../operate/labels';
import { type MappingDocument, parseRoleMappingPayload, textOf } from '../setup/roles';
import { IssuerSubjects, Named, type Names } from './names';

export type PayloadOptions = { killLinks: boolean; names?: Names };
type Payload = Record<string, unknown>;
type Reader = (payload: Payload, options: PayloadOptions) => DetailField[] | null;

export const TARGET_TYPE_TEXT: Readonly<Record<string, string>> = { agent: 'Agent', agent_version: 'Agent version', tool: 'Tool' };
export const ENVIRONMENT_TEXT: Readonly<Record<string, string>> = { 'prod-saas': 'Production (SaaS)', dedicated: 'Dedicated', 'hybrid-control': 'Hybrid control plane' };
export const AUDIT_ACTION_TEXT: Readonly<Record<string, string>> = {
  retention_change: 'Change retention', legal_hold_release: 'Release a legal hold', archive_export: 'Export the archive',
};
export const RISK_TEXT: Readonly<Record<string, string>> = { low: 'Low', medium: 'Medium', high: 'High' };
export const REVERSIBILITY_TEXT: Readonly<Record<string, string>> = { reversible: 'Reversible', compensable: 'Compensable', irreversible: 'Irreversible' };
export const CLASSIFICATION_TEXT: Readonly<Record<string, string>> = { public: 'Public', internal: 'Internal', confidential: 'Confidential', secret: 'Secret' };
export const OVERLAY_ACTION_TEXT: Readonly<Record<string, string>> = { publish: 'Publish', rollback: 'Roll back' };
export const ISSUER_ACTION_TEXT: Readonly<Record<string, string>> = { put: 'Add or replace', remove: 'Remove' };

const text = (value: unknown): value is string => typeof value === 'string' && value !== '';
const whole = (value: unknown): value is number => typeof value === 'number' && Number.isInteger(value) && value >= 0;
const time = (value: unknown): value is string => typeof value === 'string' && Number.isFinite(Date.parse(value));
const object = (value: unknown): value is Payload => value !== null && typeof value === 'object' && !Array.isArray(value);
const oneOf = (table: Readonly<Record<string, string>>, value: unknown): value is string => typeof value === 'string' && Object.hasOwn(table, value);
const subjectMap = (value: unknown): value is Record<string, string> => object(value) && Object.values(value).every(text);
const yesNo = (value: boolean): string => (value ? 'Yes' : 'No');

/** The API's payloads are closed: a payload with any other key is a shape the console does not know, so it does not read. */
function keysAre(payload: Payload, keys: readonly string[]): boolean {
  const own = Object.keys(payload);
  return own.length === keys.length && keys.every(key => Object.hasOwn(payload, key));
}

/** JSON as text in its frame, cut with a note past the shown length. */
export function Json({ value }: { value: unknown }) {
  const shown = argumentsText(value);
  return <>
    <pre className="ag-pre">{shown.text}</pre>
    {shown.cut ? <p className="ag-home-muted">{CUT_TEXT}</p> : null}
  </>;
}

const OVERLAY_KEYS = ['target', 'action', 'template_id', 'template_digest', 'draft_id', 'content_digest', 'base_version', 'source_version', 'summary'];

function policyChange(payload: Payload): DetailField[] | null {
  const { target, tool_name: tool, tool_version: version, high_consequence: high } = payload;
  if (target === 'tool_high_consequence') {
    if (!keysAre(payload, ['target', 'tool_name', 'tool_version', 'high_consequence']) || !text(tool) || !whole(version) || typeof high !== 'boolean') return null;
    return [{ label: 'Target', value: 'High-consequence tool flag' }, { label: 'Tool', value: tool }, { label: 'Version', value: version },
      { label: 'High consequence', value: yesNo(high) }];
  }
  const { action, template_id: template, template_digest: templateDigest, draft_id: draft, content_digest: contentDigest,
    base_version: base, source_version: source, summary } = payload;
  if (target !== 'policy_overlay' || !keysAre(payload, OVERLAY_KEYS) || !oneOf(OVERLAY_ACTION_TEXT, action) || !text(template) || !text(templateDigest)
    || !text(draft) || !text(contentDigest) || !whole(base) || !whole(source) || !text(summary)) return null;
  const fields: DetailField[] = [{ label: 'Target', value: 'Policy' }, { label: 'Action', value: textOf(OVERLAY_ACTION_TEXT, action, action) },
    { label: 'Template', value: template }, { label: 'Draft', value: <CopyableId value={draft} label="draft ID" /> },
    { label: 'Replaces version', value: base === 0 ? 'None' : base }];
  if (action === 'rollback') fields.push({ label: 'Restores version', value: source });
  fields.push({ label: 'Summary', value: summary }, { label: 'Template digest', value: <CopyableId value={templateDigest} label="template digest" /> },
    { label: 'Content digest', value: <CopyableId value={contentDigest} label="content digest" /> });
  return fields;
}

function breakGlass(payload: Payload, { names = {} }: PayloadOptions): DetailField[] | null {
  const { target_type: type, target_id: target, reason, expires_at: ends } = payload;
  if (!keysAre(payload, ['target_type', 'target_id', 'reason', 'expires_at']) || !oneOf(TARGET_TYPE_TEXT, type) || !text(target) || !text(reason) || !time(ends)) return null;
  return [{ label: 'Target type', value: textOf(TARGET_TYPE_TEXT, type, type) }, { label: 'Target', value: <Named id={target} names={type === 'agent' ? names : {}} label="target ID" /> },
    { label: 'Reason', value: reason }, { label: 'Grant ends', value: <Timestamp value={ends} /> }];
}

function killRecovery(payload: Payload, options: PayloadOptions): DetailField[] | null {
  const { kill_id: kill, scope, scope_id: target } = payload;
  if (!keysAre(payload, ['kill_id', 'scope', 'scope_id']) || !text(kill) || !text(scope) || !text(target)) return null;
  return [{ label: 'Kill', value: options.killLinks ? <a href={killHref(kill)}>{kill}</a> : <CopyableId value={kill} label="kill ID" /> },
    { label: 'Scope', value: textOf(SCOPE_TEXT, scope, scope) },
    { label: 'Target', value: scope === 'agent' ? <Named id={target} names={options.names ?? {}} label="target ID" /> : target }];
}

function entitlementProd(payload: Payload): DetailField[] | null {
  const { pack, enabled, environment } = payload;
  if (!keysAre(payload, ['pack', 'enabled', 'environment']) || !text(pack) || typeof enabled !== 'boolean' || !oneOf(ENVIRONMENT_TEXT, environment)) return null;
  return [{ label: 'Pack', value: pack }, { label: 'Change', value: enabled ? 'Turn on' : 'Turn off' },
    { label: 'Environment', value: textOf(ENVIRONMENT_TEXT, environment, environment) }];
}

function auditAdmin(payload: Payload): DetailField[] | null {
  const { action, target } = payload;
  if (!keysAre(payload, ['action', 'target']) || !oneOf(AUDIT_ACTION_TEXT, action) || !text(target)) return null;
  return [{ label: 'Action', value: textOf(AUDIT_ACTION_TEXT, action, action) }, { label: 'Target', value: target }];
}

function toolClassification(payload: Payload): DetailField[] | null {
  const { tool_name: tool, tool_version: version, base_risk: risk, reversibility } = payload;
  if (!keysAre(payload, ['tool_name', 'tool_version', 'base_risk', 'reversibility']) || !text(tool) || !whole(version)
    || !oneOf(RISK_TEXT, risk) || !oneOf(REVERSIBILITY_TEXT, reversibility)) return null;
  return [{ label: 'Tool', value: tool }, { label: 'Version', value: version }, { label: 'Base risk', value: textOf(RISK_TEXT, risk, risk) },
    { label: 'Reversibility', value: textOf(REVERSIBILITY_TEXT, reversibility, reversibility) }];
}

const ATTRIBUTE_KEYS = ['tool_name', 'tool_version', 'output_classification', 'reads_private_data', 'ingests_untrusted_content', 'external_egress',
  'output_schema', 'base_revision'];

function toolAttributes(payload: Payload): DetailField[] | null {
  const { tool_name: tool, tool_version: version, output_classification: classification, reads_private_data: reads,
    ingests_untrusted_content: ingests, external_egress: egress, output_schema: schema, base_revision: base } = payload;
  if (!keysAre(payload, ATTRIBUTE_KEYS) || !text(tool) || !whole(version) || !oneOf(CLASSIFICATION_TEXT, classification) || typeof reads !== 'boolean'
    || typeof ingests !== 'boolean' || typeof egress !== 'boolean' || !(schema === null || object(schema)) || !whole(base)) return null;
  return [{ label: 'Tool', value: tool }, { label: 'Version', value: version },
    { label: 'Output classification', value: textOf(CLASSIFICATION_TEXT, classification, classification) },
    { label: 'Reads private data', value: yesNo(reads) }, { label: 'Ingests untrusted content', value: yesNo(ingests) },
    { label: 'External egress', value: yesNo(egress) }, { label: 'Replaces revision', value: base },
    { label: 'Output schema', value: schema === null ? 'None' : <Json value={schema} /> }];
}

const ISSUER_KEYS = ['action', 'name', 'issuer', 'audience', 'jwks_uri', 'agent_claim', 'max_lifetime_seconds', 'subjects'];

/** The revision an issuer change was written against. It is optional: without one the change takes whatever is there when it is approved. */
function issuerBase(payload: Payload): DetailField | null {
  if (!Object.hasOwn(payload, 'base_revision')) return { label: 'Replaces revision', value: 'Any: whatever is registered when it is approved' };
  const base = payload.base_revision;
  return whole(base) ? { label: 'Replaces revision', value: base === 0 ? 'None: the name must not be registered' : base } : null;
}

function trustedIssuer(payload: Payload, { names = {} }: PayloadOptions): DetailField[] | null {
  const { action, name, issuer, audience, jwks_uri: keys, agent_claim: claim, max_lifetime_seconds: lifetime, subjects } = payload;
  const base = issuerBase(payload);
  const optional = Object.hasOwn(payload, 'base_revision') ? ['base_revision'] : [];
  if (base === null) return null;
  if (action === 'remove') {
    return keysAre(payload, ['action', 'name', ...optional]) && text(name) ? [{ label: 'Action', value: ISSUER_ACTION_TEXT.remove }, { label: 'Name', value: name }, base] : null;
  }
  if (action !== 'put' || !keysAre(payload, [...ISSUER_KEYS, ...optional]) || !text(name) || !text(issuer) || !text(audience) || !text(keys) || !text(claim)
    || !whole(lifetime) || !subjectMap(subjects)) return null;
  return [{ label: 'Action', value: ISSUER_ACTION_TEXT.put }, { label: 'Name', value: name }, base, { label: 'Issuer', value: issuer },
    { label: 'Audience', value: audience }, { label: 'Key set address', value: keys }, { label: 'Agent claim', value: claim },
    { label: 'Longest token lifetime', value: `${lifetime} seconds` }, { label: 'Subjects and their agents', value: <IssuerSubjects subjects={subjects} names={names} /> }];
}

function sodMatrix(payload: Payload): DetailField[] | null {
  const { matrix, base_version: base } = payload;
  if (!keysAre(payload, ['matrix', 'base_version']) || !object(matrix) || !whole(base)) return null;
  return [{ label: 'Replaces version', value: base }, { label: 'Matrix', value: <Json value={matrix} /> }];
}

function roleMapping(payload: Payload): DetailField[] | null {
  const proposed = keysAre(payload, ['document', 'base_revision']) ? parseRoleMappingPayload(payload) : null;
  return proposed === null ? null : [{ label: 'Replaces revision', value: proposed.baseRevision }];
}

const READERS: Readonly<Record<string, Reader>> = {
  policy_change: policyChange, break_glass: breakGlass, kill_recovery: killRecovery, entitlement_prod: entitlementProd, audit_admin: auditAdmin,
  tool_classification: toolClassification, tool_attributes: toolAttributes, trusted_issuer: trustedIssuer, sod_matrix: sodMatrix, role_mapping: roleMapping,
};

/** A change request's payload as the facts a checker reads, field by field; null for an unknown kind or a payload that does not read as its kind. */
export function payloadFields(kind: string, payload: unknown, options: PayloadOptions = { killLinks: false }): DetailField[] | null {
  if (!Object.hasOwn(READERS, kind) || !object(payload)) return null;
  return READERS[kind](payload, options);
}

/** The stored mapping a role-mapping change replaces, or null when the API sends none or it does not read. */
export function baseMapping(value: unknown): MappingDocument | null {
  return object(value) ? parseRoleMappingPayload({ document: value, base_revision: 0 })?.document ?? null : null;
}
