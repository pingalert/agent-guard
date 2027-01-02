import type { Badge } from '../operate/labels';

/** Fixed copy for a value of the API, or null when the value is not one the console knows (show it as code text). */
export function fixedText(map: Readonly<Record<string, string>>, value: string): string | null {
  return Object.hasOwn(map, value) ? map[value] : null;
}

export const DECISION_OUTCOME: Readonly<Record<string, Badge>> = {
  allowed: { status: 'allowed', label: 'Allowed' },
  denied: { status: 'denied', label: 'Denied' },
  failed: { status: 'denied', label: 'Failed' },
  flagged: { status: 'pending', label: 'Flagged' },
  steered: { status: 'pending', label: 'Steered' },
};

export const HASH_CHECK: Readonly<Record<string, Badge>> = {
  true: { status: 'allowed', label: 'Verified' },
  false: { status: 'denied', label: 'Does not verify' },
};

export const SIGNATURE_STATE: Readonly<Record<string, Badge>> = {
  verified: { status: 'allowed', label: 'Verified' },
  retired_key: { status: 'allowed', label: 'Verified with a retired key' },
  unsigned: { status: 'pending', label: 'Not signed' },
};

export const NOT_VERIFIED: Badge = { status: 'denied', label: 'Not verified' };

/** A signature check: allowed only when valid and verified or retired_key; unsigned is pending; anything else is denied. */
export function verifyBadge(valid: boolean, reason: string): Badge {
  if (reason === 'unsigned') return SIGNATURE_STATE.unsigned;
  return valid && (reason === 'verified' || reason === 'retired_key') ? SIGNATURE_STATE[reason] : NOT_VERIFIED;
}

export const STAGE_TEXT: Readonly<Record<string, string>> = {
  identity: 'Caller identity',
  run_token: 'Run token',
  run_taint: 'Run taint',
  guardrail: 'Injection guardrail',
  capability: 'Tool and environment',
  arguments: 'Argument schema',
  policy: 'Policy',
  delegation: 'Delegation',
  risk: 'Risk score',
  approval: 'Approval',
  pre_approval: 'Pre-approval',
  autonomy: 'Autonomy limit',
  peer_call: 'Peer call chain',
  bundle: 'Policy bundle',
  kill: 'Kill switch',
  observe: 'Observe mode',
  executor: 'Tool execution',
  sanitize: 'Output withheld',
};

export const CHAIN_RESULT_TEXT: Readonly<Record<string, string>> = {
  ok: 'Checked',
  is_agent: 'The chain starts with an agent, not a person',
  not_live: 'Not active',
  missing: 'Missing',
  unknown: 'Not found',
  mismatch: 'Does not match the call',
  suspended: 'Suspended',
  revoked: 'Revoked',
  expired: 'Expired',
  not_yet_valid: 'Not valid yet',
  tier: 'Trust tier too low',
  invalid: 'Not valid',
};

export const VERDICT_VERIFY_TEXT: Readonly<Record<string, string>> = {
  verified: 'The signature is valid.',
  retired_key: 'The signature is valid. It was made with a key that has since been retired.',
  unsigned: 'This decision was not signed.',
  unknown_key: 'The signature was made with a key this installation does not know.',
  key_expired: 'The signature was made after its key expired, so it is not accepted.',
  invalid_signature: 'The signature does not match the decision.',
  verdict_key_unavailable: 'Signatures cannot be checked because no signing key is set up on this installation.',
  verdict_v1_retired: 'The decision has only an older form of signature, which is no longer accepted.',
  key_tenant_mismatch: 'The signature was made with a key that belongs to another organisation.',
};

export const REPORT_VERIFY_TEXT: Readonly<Record<string, string>> = {
  verified: 'The report and its signature are valid.',
  retired_key: 'The report is valid. It was signed with a key that has since been retired.',
  unsigned: 'The report is not signed.',
  manifest_mismatch: 'The report has changed since it was exported: its contents do not match its manifest.',
  tenant_mismatch: 'The report belongs to another organisation.',
  unknown_key: 'The report was signed with a key this installation does not know.',
  key_expired: 'The report was signed after its key expired, so the signature is not accepted.',
  invalid_signature: 'The signature does not match the report.',
  invalid_body: 'This is not a compliance report as it was exported: fields are missing, added or changed.',
};

export const REPLAY_REASON_TEXT: Readonly<Record<string, string>> = {
  ...VERDICT_VERIFY_TEXT,
  input_unavailable: 'This decision has no stored policy input, so it cannot be replayed.',
  signature_invalid: 'The signature of this decision does not verify, so its record is not trusted and it is not replayed.',
  recorded_policy_unavailable: 'The policy that made this decision is no longer one of your published versions. Choose a published version or a draft.',
  policy_sandbox_unavailable: 'Replay is not available on this installation.',
  stage_not_replayed: 'This decision was made at a later step than the policy, which replay does not run. The result shows what the policy alone decides.',
  stage_outcome_mismatch: 'The recorded outcome cannot have come from the policy step, so the replay does not match it.',
};

export const ACTOR_KIND: Readonly<Record<string, string>> = { principal: 'Person', service: 'Service', system: 'System' };
export const OTHER_ACTOR_TEXT = 'Other';

/** The kind of an audit actor from its prefix (`principal`, `service` or `system`). */
export function actorKindText(prefix: string): string {
  return Object.hasOwn(ACTOR_KIND, prefix) ? ACTOR_KIND[prefix] : OTHER_ACTOR_TEXT;
}
