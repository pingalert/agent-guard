import type { ReactElement, ReactNode } from 'react';
import { CopyableId } from '../../design';

/** Display names by ID. They are untrusted text and identify nobody, so the ID always stands beside a name. */
export type Names = Readonly<Record<string, string>>;

/** The names an answer carries, entry by entry: a blank one, or one that holds an @, is left out, so the ID shows instead. */
export function readNames(value: unknown): Names {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return {};
  return Object.fromEntries(Object.entries(value).flatMap(([id, name]: [string, unknown]) =>
    (typeof name === 'string' && name.trim() !== '' && !name.includes('@') ? [[id, name.trim()]] : [])));
}

export function nameIn(names: Names, id: string): string | null {
  return Object.hasOwn(names, id) ? names[id] : null;
}

/** A person or an agent: the name when there is one, and the ID, which can always be copied. */
export function Named({ id, names, label }: { id: string; names: Names; label: string }): ReactElement {
  const name = nameIn(names, id);
  return name === null ? <CopyableId value={id} label={label} /> : <>{name} <CopyableId value={id} label={label} /></>;
}

export function Person({ id, names, me }: { id: string; names: Names; me: string }): ReactElement {
  return id === me ? <>You</> : <Named id={id} names={names} label="principal ID" />;
}

/** What a request is about: a named agent, or the target of a kill in words, else the subject as the API sends it. */
export function Subject({ kind, subject, payload, names }: { kind: string; subject: string; payload: unknown; names: Names }): ReactNode {
  const facts = payload !== null && typeof payload === 'object' ? payload as Record<string, unknown> : {};
  if (kind === 'break_glass' && facts.target_type === 'agent' && typeof facts.target_id === 'string' && nameIn(names, facts.target_id) !== null) {
    return <Named id={facts.target_id} names={names} label="agent ID" />;
  }
  if (kind === 'kill_recovery' && typeof facts.kill_id === 'string' && typeof facts.scope_id === 'string') {
    const kill = <CopyableId value={facts.kill_id} label="kill ID" />;
    // Two agents can have one name, so the agent's ID stands here too.
    if (facts.scope === 'agent') return <>Kill on <Named id={facts.scope_id} names={names} label="agent ID" />, kill {kill}</>;
    if (facts.scope === 'tool' || facts.scope === 'purpose') return <>Kill on {facts.scope_id} {kill}</>;
  }
  return subject;
}

/** Which agent each subject of a trusted issuer acts as. */
export function IssuerSubjects({ subjects, names }: { subjects: Readonly<Record<string, string>>; names: Names }): ReactElement {
  return <ul className="ag-inline-list">
    {Object.entries(subjects).map(([subject, agent]) => <li key={subject}><code className="ag-code">{subject}</code> acts as <Named id={agent} names={names} label="agent ID" /></li>)}
  </ul>;
}
