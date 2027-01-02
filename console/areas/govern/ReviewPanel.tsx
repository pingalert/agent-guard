import type { ReactElement, ReactNode } from 'react';
import { CopyableId, type DetailField, DetailPanel, StatusBadge, Timestamp } from '../../design';
import type { ToolAttributesReview, ToolClassificationReview, TrustedIssuerReview } from '../../lib/api/calls';
import { badgeOf } from '../operate/labels';
import { CLASSIFICATION_STATE, CLASSIFICATION_STATE_TEXT, PINNED_WAITING_TEXT } from '../setup/setup-labels';
import { textOf } from '../setup/roles';
import { IssuerSubjects, type Names } from './names';
import { CLASSIFICATION_TEXT, REVERSIBILITY_TEXT, RISK_TEXT } from './payloads';

export const NOW_TEXT = 'Now is what is stored at this moment. It may have changed since the request was made.';
export const DECIDED_NOW_TEXT = 'Now is what is stored today, which may already include this change. It is not what the change replaced.';
export const NO_DEFINITION_TITLE = 'The definition could not be shown';
export const NO_REVIEW_TITLE = 'What this replaces could not be shown';
export const UNREADABLE_TEXT = 'Without it, this change can be rejected but not approved here. Reload to try again.';
export const GONE_TEXT = 'The tool or this version of it may have been deleted.';
export const CLOSED_TEXT = 'This request is no longer waiting for a decision.';
export const FIRST_VERSION_TEXT = 'No earlier version of this tool is stored, so there is no class to compare with.';
export const PREVIOUS_CLASS_TEXT = 'The class of the version before is the one in force for it now. A version that is itself still waiting for approval counts as high risk and irreversible, whatever was declared for it.';
export const CLASS_APPROVED_TEXT = 'Once this change is approved, that ends and the gateway uses the proposed class.';
export const NO_PIN_TEXT = 'This version pins no MCP definition.';
export const FLAGGED_TEXT = 'This definition reads like an attempt to give an agent instructions. Read all of it before you decide.';
export const QUARANTINED_TEXT = 'The MCP server no longer gives this definition, so the gateway refuses every call of this version, approved or not.';
export const DEFINITION_HINT = 'The definition scrolls inside the box below. Read all of it, to the last line. Very large numbers in it may be rounded.';
export const SCHEMA_HINT = 'Very large numbers in the output schema may be rounded.';
export const WORST_CASE_TEXT = 'No attributes are approved for this version yet, so the gateway assumes the worst case: secret output that reads private data, takes in untrusted content and leaves your organisation.';
export const NO_ATTRIBUTES_TEXT = `${WORST_CASE_TEXT} Approving this change replaces that.`;
export const NO_ISSUER_TEXT = 'No issuer is registered under this name now.';

type Current<T extends { current: unknown }> = NonNullable<T['current']>;
type Pin = NonNullable<ToolClassificationReview['mcp']>;
export type Review =
  | { kind: 'none' }
  | { kind: 'unreadable' }
  | { kind: 'classification'; version: ToolClassificationReview['version']; previous: ToolClassificationReview['previous']; mcp: Pin | null }
  | { kind: 'attributes'; current: Current<ToolAttributesReview> | null }
  | { kind: 'issuer'; current: Current<TrustedIssuerReview> | null };

type Loose = Record<string, unknown>;
const object = (value: unknown): value is Loose => value !== null && typeof value === 'object' && !Array.isArray(value);
const text = (value: unknown): value is string => typeof value === 'string' && value !== '';
const whole = (value: unknown, least: number): value is number => typeof value === 'number' && Number.isInteger(value) && value >= least;
const known = (table: Readonly<Record<string, unknown>>, value: unknown): boolean => typeof value === 'string' && Object.hasOwn(table, value);
const classed = (value: Loose): boolean => known(RISK_TEXT, value.base_risk) && known(REVERSIBILITY_TEXT, value.reversibility);

/** A pinned definition with its check. Without a definition that is an object, or without the check's result, it does not read. */
function pinned(value: unknown): value is Pin {
  return object(value) && text(value.server) && text(value.name) && text(value.digest) && object(value.definition) && object(value.injection)
    && whole(value.injection.score, 0) && typeof value.injection.flagged === 'boolean'
    && Array.isArray(value.injection.signals) && value.injection.signals.every(signal => typeof signal === 'string')
    && (value.quarantined_at === null || (typeof value.quarantined_at === 'string' && Number.isFinite(Date.parse(value.quarantined_at))));
}

function attributes(value: unknown): value is Current<ToolAttributesReview> {
  return object(value) && known(CLASSIFICATION_TEXT, value.output_classification) && typeof value.reads_private_data === 'boolean'
    && typeof value.ingests_untrusted_content === 'boolean' && typeof value.external_egress === 'boolean'
    && (value.output_schema === null || object(value.output_schema)) && whole(value.revision, 1);
}

function registration(value: unknown): value is Current<TrustedIssuerReview> {
  return object(value) && text(value.name) && text(value.issuer) && text(value.audience) && text(value.jwks_uri) && text(value.agent_claim)
    && whole(value.max_lifetime_seconds, 0) && object(value.subjects) && Object.values(value.subjects).every(text) && whole(value.revision, 1);
}

/**
 * What a tool or issuer change replaces, field by field. A review that is missing, null (the tool is gone) or does not
 * read is unreadable, never an empty one, because the page then takes Approve away.
 */
export function readReview(kind: string, review: unknown): Review {
  if (kind !== 'tool_classification' && kind !== 'tool_attributes' && kind !== 'trusted_issuer') return { kind: 'none' };
  if (!object(review)) return { kind: 'unreadable' };
  if (kind === 'tool_classification') {
    const { version, previous, mcp } = review;
    if (!object(version) || !classed(version) || !known(CLASSIFICATION_STATE, version.classification)
      || !(previous === null || (object(previous) && classed(previous) && whole(previous.tool_version, 1)))
      || !(mcp === null || pinned(mcp))) return { kind: 'unreadable' };
    return { kind: 'classification', version, previous, mcp } as Review;
  }
  const { current } = review;
  if (kind === 'tool_attributes') return current === null || attributes(current) ? { kind: 'attributes', current } : { kind: 'unreadable' };
  return current === null || registration(current) ? { kind: 'issuer', current } : { kind: 'unreadable' };
}

/** JSON in full, with every character that does not show written as its code: zero-width, direction marks, variation selectors, blank fillers and any space but the plain one. */
export function wholeJson(value: unknown): string {
  return JSON.stringify(value, null, 2).replace(/(?! )[\p{Cf}\p{DI}\p{Z}\u007f-\u009f\u2800]/gu, mark => `\\u{${mark.codePointAt(0)!.toString(16)}}`);
}

/** The same value, whatever the order of an object's keys. */
export function same(a: unknown, b: unknown): boolean {
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((item, index) => same(item, b[index]));
  if (object(a) && object(b)) {
    const keys = Object.keys(a);
    return keys.length === Object.keys(b).length && keys.every(key => Object.hasOwn(b, key) && same(a[key], b[key]));
  }
  return a === b;
}

type Row = { label: string; now: unknown; next: unknown; show: (value: never) => ReactNode };
const row = <T,>(label: string, now: T | undefined, next: T | undefined, show: (value: T) => ReactNode): Row => ({ label, now, next, show });
const yesNo = (value: boolean) => (value ? 'Yes' : 'No');
const plain = (value: string) => value;

/** Each fact now and as proposed. `undefined` is nothing stored on one side, nothing left on the other. */
function Compare({ caption, nowLabel, rows }: { caption: string; nowLabel: string; rows: readonly Row[] }): ReactElement {
  const cell = (entry: Row, value: unknown) => (value === undefined ? 'None' : entry.show(value as never));
  const change = ({ now, next }: Row) => (now === undefined ? 'New' : next === undefined ? 'Removed' : same(now, next) ? 'Same' : 'Changed');
  return <div className="ag-table-wrap ag-review">
    <table className="ag-table">
      <caption className="ag-table-caption">{caption}</caption>
      <thead><tr><th scope="col">Fact</th><th scope="col">{nowLabel}</th><th scope="col">Proposed</th><th scope="col">Change</th></tr></thead>
      <tbody>
        {rows.map(entry => <tr key={entry.label}>
          <th scope="row">{entry.label}</th>
          <td className="ag-cell-wrap">{cell(entry, entry.now)}</td>
          <td className="ag-cell-wrap">{cell(entry, entry.next)}</td>
          <td>{entry.now === undefined && entry.next === undefined ? 'None' : change(entry)}</td>
        </tr>)}
      </tbody>
    </table>
  </div>;
}

/** Why a waiting change can no longer apply: the revision it was written against is not the one stored. */
export function staleText(base: unknown, stored: number): string | null {
  if (typeof base !== 'number' || base === stored) return null;
  const now = stored === 0 ? 'Nothing is stored now' : `The stored revision is ${stored}`;
  const written = base === 0 ? 'this change was written for a record that did not exist' : `this change was written against revision ${base}`;
  return `${now}, but ${written}, so it cannot be applied. Reject it; the requester can propose it again.`;
}

/** How the gateway treats a version until its class is approved. Nothing for one it set aside: approval does not end that refusal. */
function heldText({ version, mcp }: Pick<ToolClassificationReview, 'version' | 'mcp'>, waiting: boolean): string | null {
  if (version.classification !== 'pending_classification' || (mcp !== null && mcp.quarantined_at !== null)) return null;
  const now = mcp === null ? CLASSIFICATION_STATE_TEXT.pending_classification : PINNED_WAITING_TEXT;
  return waiting ? `${now} ${CLASS_APPROVED_TEXT}` : now;
}

const schemaCell = (value: Record<string, unknown> | null) => (value === null ? 'None' : <pre className="ag-pre">{wholeJson(value)}</pre>);

function Pinned({ pin }: { pin: Pin }): ReactElement {
  const { injection } = pin;
  const fields: DetailField[] = [
    { label: 'MCP server', value: pin.server }, { label: 'Tool on the server', value: pin.name },
    { label: 'Digest', value: <CopyableId value={pin.digest} label="definition digest" /> },
    { label: 'Injection check', value: injection?.flagged ? <StatusBadge status="tainted" label="Flagged" /> : <StatusBadge status="allowed" label="Not flagged" /> },
    { label: 'Injection score', value: `${injection?.score} of 100` },
    { label: 'Signals', value: !injection || injection.signals.length === 0 ? 'None'
      : <ul className="ag-inline-list">{injection.signals.map((signal, index) => <li key={`${index}-${signal}`}><code className="ag-code">{signal}</code></li>)}</ul> },
  ];
  if (pin.quarantined_at !== null) fields.push({ label: 'Set aside', value: <Timestamp value={pin.quarantined_at} /> });
  return <DetailPanel title="MCP definition this version pins" fields={fields}>
    {pin.quarantined_at !== null ? <p>{QUARANTINED_TEXT}</p> : null}
    {injection?.flagged ? <p>{FLAGGED_TEXT}</p> : null}
    <p>{DEFINITION_HINT}</p>
    <pre className="ag-pre" tabIndex={0} role="region" aria-label="MCP definition">{wholeJson(pin.definition)}</pre>
  </DetailPanel>;
}

/** What a tool or issuer change replaces, for the person deciding it. The payload has already been read (payloadFields). */
export function ReviewPanel({ kind, review, payload, names, waiting }: {
  kind: string; review: Review; payload: Record<string, unknown>; names: Names; waiting: boolean;
}): ReactElement | null {
  const when = <p>{waiting ? NOW_TEXT : DECIDED_NOW_TEXT}</p>;
  switch (review.kind) {
    case 'none': return null;
    case 'unreadable': return <DetailPanel title={kind === 'tool_classification' ? NO_DEFINITION_TITLE : NO_REVIEW_TITLE} fields={[]}>
      <p>{waiting ? UNREADABLE_TEXT : CLOSED_TEXT}{kind === 'trusted_issuer' ? null : ` ${GONE_TEXT}`}</p>
    </DetailPanel>;
    case 'classification': {
      const { version, previous, mcp } = review;
      const next = payload as { base_risk: string; reversibility: string };
      const held = heldText(review, waiting);
      return <>
        <DetailPanel title="Class of this version" fields={[{ label: 'State now', value: <StatusBadge {...badgeOf(CLASSIFICATION_STATE, version.classification)} /> }]}>
          {previous === null ? <p>{FIRST_VERSION_TEXT}</p>
            : <><p>{PREVIOUS_CLASS_TEXT}</p><Compare caption="Class compared with the version before" nowLabel={`Version ${previous.tool_version}, class in force now`} rows={[
              row('Base risk', previous.base_risk as string, next.base_risk, value => textOf(RISK_TEXT, value, value)),
              row('Reversibility', previous.reversibility as string, next.reversibility, value => textOf(REVERSIBILITY_TEXT, value, value)),
            ]} /></>}
          {held === null ? null : <p>{held}</p>}
          {mcp === null ? <p>{NO_PIN_TEXT}</p> : null}
        </DetailPanel>
        {mcp === null ? null : <Pinned pin={mcp} />}
      </>;
    }
    case 'attributes': {
      const now = review.current ?? undefined;
      const next = payload as Omit<Current<ToolAttributesReview>, 'revision'>;
      const stale = waiting ? staleText(payload.base_revision, now?.revision ?? 0) : null;
      return <DetailPanel title="Now and proposed" fields={[{ label: 'Stored revision', value: now?.revision ?? 'None' }]}>
        {when}
        {now === undefined ? <p>{waiting ? NO_ATTRIBUTES_TEXT : WORST_CASE_TEXT}</p> : null}
        {stale === null ? null : <p role="alert">{stale}</p>}
        <Compare caption="Tool attributes" nowLabel="Now" rows={[
          row('Output classification', now?.output_classification as string | undefined, next.output_classification, value => textOf(CLASSIFICATION_TEXT, value, value)),
          row('Reads private data', now?.reads_private_data, next.reads_private_data, yesNo),
          row('Ingests untrusted content', now?.ingests_untrusted_content, next.ingests_untrusted_content, yesNo),
          row('External egress', now?.external_egress, next.external_egress, yesNo),
          row('Output schema', now?.output_schema, next.output_schema, schemaCell),
        ]} />
        {now?.output_schema || next.output_schema ? <p>{SCHEMA_HINT}</p> : null}
      </DetailPanel>;
    }
    case 'issuer': {
      const now = review.current ?? undefined;
      const next = payload.action === 'remove' ? undefined : payload as Omit<Current<TrustedIssuerReview>, 'revision'>;
      const stale = waiting ? staleText(payload.base_revision, now?.revision ?? 0) : null;
      const seconds = (value: number) => `${value} seconds`;
      return <DetailPanel title="Now and proposed" fields={[{ label: 'Stored revision', value: now?.revision ?? 'None' }]}>
        {when}
        {now === undefined ? <p>{NO_ISSUER_TEXT}</p> : null}
        {stale === null ? null : <p role="alert">{stale}</p>}
        {now === undefined && next === undefined ? null : <Compare caption="Trusted issuer" nowLabel="Now" rows={[
          row('Issuer', now?.issuer, next?.issuer, plain),
          row('Audience', now?.audience, next?.audience, plain),
          row('Key set address', now?.jwks_uri, next?.jwks_uri, plain),
          row('Agent claim', now?.agent_claim as string | undefined, next?.agent_claim, plain),
          row('Longest token lifetime', now?.max_lifetime_seconds, next?.max_lifetime_seconds, seconds),
          row('Subjects and their agents', now?.subjects, next?.subjects, value => <IssuerSubjects subjects={value} names={names} />),
        ]} />}
      </DetailPanel>;
    }
  }
}
