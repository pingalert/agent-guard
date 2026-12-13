// the draft form's state and its conversion to and from the API's overlay and test cases.
// Fields are strings while editing (a number box can be empty); the server validates everything, this
// only builds the document and catches what cannot be sent at all (JSON that does not parse).

import { isObj, type Json } from '../api/gov';
import { overlayBody, type Overlay, type PolicyCase } from '../api/policy';

export interface CapRow { capability: string; principal_types: string[]; max_risk: string; environments: string[] }
export interface DenyAgentRow { agent_id: string; capability: string }
export interface PreRow { agent_id: string; capability: string; max_per_day: string }
export interface OverlayForm { capabilities: CapRow[]; deny_capabilities: string[]; deny_agent_capabilities: DenyAgentRow[]; pre_approvals: PreRow[] }

export const emptyCap = (): CapRow => ({ capability: '', principal_types: ['agent'], max_risk: 'low', environments: [] });
export const emptyDenyAgent = (): DenyAgentRow => ({ agent_id: '', capability: '' });
export const emptyPre = (): PreRow => ({ agent_id: '', capability: '', max_per_day: '10' });

export function overlayToForm(o: Overlay): OverlayForm {
  return {
    capabilities: o.capabilities.map((c) => ({ ...c, principal_types: [...c.principal_types], environments: [...c.environments] })),
    deny_capabilities: [...o.deny_capabilities],
    deny_agent_capabilities: o.deny_agent_capabilities.map((c) => ({ ...c })),
    pre_approvals: o.pre_approvals.map((p) => ({ agent_id: p.agent_id, capability: p.capability, max_per_day: String(p.max_per_day) })),
  };
}

/** The overlay document to send. A cap that is not a whole number is sent as-is (0) so the server names the field. */
export function formToOverlay(f: OverlayForm, extra: Json): Json {
  return overlayBody({
    capabilities: f.capabilities.map((c) => ({ ...c, capability: c.capability.trim() })),
    deny_capabilities: f.deny_capabilities.map((c) => c.trim()),
    deny_agent_capabilities: f.deny_agent_capabilities.map((c) => ({ agent_id: c.agent_id.trim(), capability: c.capability.trim() })),
    pre_approvals: f.pre_approvals.map((p) => ({ agent_id: p.agent_id.trim(), capability: p.capability.trim(), max_per_day: /^\d{1,9}$/.test(p.max_per_day.trim()) ? Number(p.max_per_day.trim()) : 0 })),
    extra,
  });
}

// ---- test cases ----

export interface CaseForm {
  name: string; principal_type: string; principal_id: string; capability: string; environment: string; risk_level: string;
  /** The rest of the input document as JSON text (purpose, resource, classification, labels, risk score, delegation chain). */
  rest: string; expected_outcome: string; expected_reason: string;
}

export const PRINCIPAL_TYPE_VALUES = [['PRINCIPAL_TYPE_V1_AGENT', 'agent'], ['PRINCIPAL_TYPE_V1_USER', 'user'], ['PRINCIPAL_TYPE_V1_SERVICE', 'service']] as const;
export const RISK_LEVEL_VALUES = [['RISK_LEVEL_V1_LOW', 'low'], ['RISK_LEVEL_V1_MEDIUM', 'medium'], ['RISK_LEVEL_V1_HIGH', 'high']] as const;

const DEFAULT_REST = '{\n  "purpose": "",\n  "resource": {"type": "tool", "id": ""},\n  "classification": ["internal"],\n  "risk": {"score": 0}\n}';

export const emptyCase = (): CaseForm => ({
  name: '', principal_type: 'PRINCIPAL_TYPE_V1_AGENT', principal_id: '', capability: '', environment: 'local', risk_level: 'RISK_LEVEL_V1_LOW',
  rest: DEFAULT_REST, expected_outcome: 'allow', expected_reason: '',
});

const textOf = (v: unknown): string => (typeof v === 'string' ? v : '');

/** The common parts become fields; what is left stays in the JSON text area. */
export function caseToForm(c: PolicyCase): CaseForm {
  const rest: Json = { ...c.input };
  const principal = isObj(rest.principal) ? { ...rest.principal } : {};
  const risk = isObj(rest.risk) ? { ...rest.risk } : {};
  const form: CaseForm = {
    name: c.name, principal_type: textOf(principal.type), principal_id: textOf(principal.id), capability: textOf(rest.capability),
    environment: textOf(rest.environment), risk_level: textOf(risk.level), rest: '', expected_outcome: c.expected_outcome, expected_reason: c.expected_reason,
  };
  delete principal.type; delete principal.id; delete risk.level; delete rest.capability; delete rest.environment;
  if (Object.keys(principal).length > 0) rest.principal = principal; else delete rest.principal;
  if (Object.keys(risk).length > 0) rest.risk = risk; else delete rest.risk;
  form.rest = JSON.stringify(rest, null, 2);
  return form;
}

/** The case document to send, or the line that says why the JSON text area cannot be used. */
export function formToCase(f: CaseForm): { value: Json } | { error: string } {
  let rest: unknown;
  try {
    rest = f.rest.trim() === '' ? {} : JSON.parse(f.rest);
  } catch {
    return { error: 'The remaining input is not valid JSON.' };
  }
  if (!isObj(rest)) return { error: 'The remaining input must be a JSON object.' };
  const input: Json = { ...rest };
  const principal: Json = isObj(rest.principal) ? { ...rest.principal } : {};
  const risk: Json = isObj(rest.risk) ? { ...rest.risk } : {};
  if (f.principal_type) principal.type = f.principal_type;
  if (f.principal_id.trim()) principal.id = f.principal_id.trim();
  if (f.risk_level) risk.level = f.risk_level;
  input.principal = principal;
  input.risk = risk;
  if (f.capability.trim()) input.capability = f.capability.trim();
  if (f.environment.trim()) input.environment = f.environment.trim();
  const value: Json = { name: f.name.trim(), input, expected_outcome: f.expected_outcome };
  if (f.expected_reason.trim()) value.expected_reason = f.expected_reason.trim();
  return { value };
}

// ---- error pointers ----

const FIELDS: Readonly<Record<string, readonly string[]>> = {
  capabilities: ['capability', 'principal_types', 'max_risk', 'environments'],
  deny_capabilities: [],
  deny_agent_capabilities: ['agent_id', 'capability'],
  pre_approvals: ['agent_id', 'capability', 'max_per_day'],
  test_cases: ['name', 'input', 'expected_outcome', 'expected_reason'],
};

/**
 * Where a JSON pointer from the API lands: "<section>/<row>/<field>" (field '' when the pointer names the
 * row itself or a field this form has no control for, such as one of the test case's remaining JSON), or
 * null when no row of that section exists, in which case the pointer is listed on its own.
 */
export function placePointer(pointer: string, counts: Readonly<Record<string, number>>): string | null {
  const [, section, index, field] = pointer.split('/');
  if (!section || !(section in FIELDS) || index === undefined || !/^\d+$/.test(index)) return null;
  if (Number(index) >= (counts[section] ?? 0)) return null;
  return `${section}/${index}/${field && FIELDS[section].includes(field) ? field : ''}`;
}

export type PointerMap = ReadonlyMap<string, string[]>;

/** The placed pointers by key, and the ones that could not be placed. */
export function placePointers(pointers: readonly string[], counts: Readonly<Record<string, number>>): { placed: PointerMap; unplaced: string[] } {
  const placed = new Map<string, string[]>();
  const unplaced: string[] = [];
  for (const p of pointers) {
    const key = placePointer(p, counts);
    if (key === null) unplaced.push(p);
    else placed.set(key, [...(placed.get(key) ?? []), p]);
  }
  return { placed, unplaced };
}

/** The error text for a field: its own pointers, else (for a row-level pointer) a note on the row's first field. */
export function fieldError(placed: PointerMap, section: string, index: number, field: string): string | undefined {
  return placed.has(`${section}/${index}/${field}`) ? 'The server refused this value.' : undefined;
}

export function rowError(placed: PointerMap, section: string, index: number): string | undefined {
  return placed.has(`${section}/${index}/`) ? 'The server refused something in this row (not one of its fields).' : undefined;
}

// ---- injection check (template tool-injection) ----

export const INJECTION_TEMPLATE = 'tool-injection';
export const INJECTION_OUTCOMES = [['deny', 'Deny'], ['require_approval', 'Require approval']] as const;
export interface InjectionForm { enabled: boolean; threshold: string; outcome: string }

/** The form's view of overlay.injection (kept in the overlay's extra). Defaults: off, threshold 70, deny. */
export function injectionToForm(extra: Json): InjectionForm {
  const inj = isObj(extra.injection) ? extra.injection : {};
  return {
    enabled: inj.enabled === true,
    threshold: typeof inj.threshold === 'number' ? String(inj.threshold) : '70',
    outcome: inj.outcome === 'require_approval' ? 'require_approval' : 'deny',
  };
}

/** A message when the threshold is not a whole number 1..100, else null. */
export function injectionProblem(f: InjectionForm): string | null {
  const t = f.threshold.trim();
  return /^\d{1,3}$/.test(t) && Number(t) >= 1 && Number(t) <= 100 ? null : 'Injection check: the threshold must be a whole number from 1 to 100.';
}

/** The extra with injection.enabled, threshold and outcome set; every other injection key (instruction_authority, task_alignment, ...) stays as it was. */
export function injectionIntoExtra(extra: Json, f: InjectionForm): Json {
  const inj: Json = isObj(extra.injection) ? { ...extra.injection } : {};
  inj.enabled = f.enabled;
  inj.threshold = Number(f.threshold.trim());
  inj.outcome = f.outcome;
  return { ...extra, injection: inj };
}
