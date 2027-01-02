import type { Badge } from '../operate/labels';

// The class and attribute words are Govern's own: a request and the tool it is about read the same.
export { CLASSIFICATION_TEXT, REVERSIBILITY_TEXT, RISK_TEXT } from '../govern/payloads';

// Show a state with Operate's badgeOf and a code with textOf(table, code, code): a value not listed here shows as its own plain text.

/** A tool version's class (`classification`). */
export const CLASSIFICATION_STATE: Readonly<Record<string, Badge>> = {
  legacy: { status: 'pending', label: 'Recorded before class checks' },
  declared: { status: 'allowed', label: 'Declared' },
  pending_classification: { status: 'held', label: 'Waiting for approval' },
  approved: { status: 'allowed', label: 'Approved' },
};
export const CLASSIFICATION_STATE_TEXT: Readonly<Record<string, string>> = {
  legacy: 'This version was recorded before classes were checked. It keeps the class it was given.',
  declared: "This class needed no approval, because it does not lower the tool's risk class.",
  pending_classification: 'The gateway treats this version as high risk and irreversible until a second person approves its class.',
  approved: 'A second person approved this class.',
};
/** For a waiting version that pins an MCP definition, in place of the waiting text: the gateway refuses its calls outright. */
export const PINNED_WAITING_TEXT = 'The gateway refuses every call of this version until a second person approves it.';

/** A subscription (`state`) and its format. */
export const SUBSCRIPTION_STATE: Readonly<Record<string, Badge>> = {
  active: { status: 'allowed', label: 'Active' },
  deleted: { status: 'denied', label: 'Deleted' },
};
export const FORMAT_TEXT: Readonly<Record<string, string>> = {
  cloudevents: 'CloudEvents', ocsf: 'OCSF audit stream', sentinel: 'Microsoft Sentinel audit stream', secops: 'Google Security Operations audit stream',
};

/** A delivery (`state`). */
export const DELIVERY_STATE: Readonly<Record<string, Badge>> = {
  pending: { status: 'pending', label: 'Waiting' },
  delivered: { status: 'allowed', label: 'Delivered' },
  dead: { status: 'denied', label: 'Failed' },
};
/** Why a delivery, or the batch a stream stopped at, was not delivered (`reason`; empty when there is none to give). */
export const DELIVERY_REASON_TEXT: Readonly<Record<string, string>> = {
  receiver_unavailable: 'The receiver could not be reached, or answered that it was busy or failing.',
  receiver_rejected: 'The receiver refused it.',
  redirect_refused: 'The receiver answered with a redirect, which is never followed.',
  address_refused: 'The address leads to a private or blocked network, so nothing was sent.',
  endpoint_refused: 'Your operator no longer allows this address, so nothing was sent.',
  secret_unavailable: 'The named secret could not be read. Ask your operator to check it.',
  subscription_deleted: 'The subscription was deleted before this was sent.',
  outbox_row_missing: 'The event is no longer stored, so it cannot be sent.',
  invalid_event: 'The event could not be put in the format this subscription uses.',
};

/** An audit stream (`state`). */
export const STREAM_STATE: Readonly<Record<string, Badge>> = {
  active: { status: 'allowed', label: 'Active' },
  halted: { status: 'denied', label: 'Halted' },
};

/** A SIEM export (`state`) and why one failed (`failure_reason`). */
export const EXPORT_STATE: Readonly<Record<string, Badge>> = {
  queued: { status: 'pending', label: 'Queued' },
  running: { status: 'pending', label: 'Running' },
  succeeded: { status: 'allowed', label: 'Finished' },
  failed: { status: 'denied', label: 'Failed' },
};
export const EXPORT_FAILURE_TEXT: Readonly<Record<string, string>> = {
  endpoint_not_allowed: 'Your operator no longer allows this address.',
  secret_unavailable: 'A named secret could not be read. Ask your operator to check both names.',
  delivery_rejected: 'Splunk refused the events. Check the token and the index.',
  deadline_exceeded: 'The export ran out of time. Start another with a shorter window.',
  tenant_not_active: 'This organisation was not active, so the export stopped.',
};

/** The connector kinds an admin can add (`kind`). */
export const CONNECTOR_KIND_TEXT: Readonly<Record<string, string>> = {
  http_inventory: 'HTTP inventory', aws_agent_registry: 'AWS agent registry', google_agent_registry: 'Google agent registry',
};
/** Why a sync set an entry, or the whole feed, aside (the keys of `quarantine_reasons`). */
export const QUARANTINE_REASON_TEXT: Readonly<Record<string, string>> = {
  invalid_feed: 'The feed could not be read',
  kind_mismatch: 'Not the kind of entry this connector reads',
  too_many_items: 'The feed holds more entries than one sync accepts',
  missing_field: 'A required field is missing',
  invalid_field: 'A field has a value that is not accepted',
  credential_like_content: 'A field looks like a credential, so it was not stored',
  duplicate_item: 'The same entry appears more than once',
};

/** A data plane (`state`), and the note beside its last heartbeat while `stale` is true. */
export const DATA_PLANE_STATE: Readonly<Record<string, Badge>> = {
  active: { status: 'allowed', label: 'Active' },
  retired: { status: 'denied', label: 'Retired' },
};
export const STALE_HEARTBEAT_TEXT = 'No recent heartbeat';
