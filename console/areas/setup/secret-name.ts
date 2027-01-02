// A credential on the Set up screens is the name of a secret in the operator's store, never its value. These rules are the API's own.

export type SecretNameProblem = 'empty' | 'pattern' | 'credential';

const NAME = /^[a-z0-9][a-z0-9._-]{0,62}$/;
// The words the connector, event-subscription and export routes refuse in a name, together: a value pasted as its name.
const CREDENTIAL = /password|passwd|secret|token|authorization|credential|bearer|api[_-]?key|sk_live_|ghp_|github_pat_|xox[bpas]-|akia|-----begin/i;
// A long run of hexadecimal digits, or a UUID, is a generated value, not a name.
const LONG_CODE = /(?=[a-f]*\d)[0-9a-f]{16,}|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}/i;

/** What is wrong with a secret's name, or null. Credential-like text is named first, whatever else is wrong with it. */
export function secretNameProblem(value: string): SecretNameProblem | null {
  if (value === '') return 'empty';
  if (CREDENTIAL.test(value) || LONG_CODE.test(value)) return 'credential';
  return NAME.test(value) && !value.includes('..') ? null : 'pattern';
}

export const SECRET_NAME_TEXT: Readonly<Record<SecretNameProblem, string>> = {
  empty: 'Enter the name your operator gave this secret.',
  pattern: 'That is not a valid name, so it was cleared and not sent. Use up to 63 lower-case letters, digits, hyphens, underscores and single full stops, starting with a letter or digit.',
  credential: 'That looks like a secret value, so it was cleared and not sent. Enter the name only. A name cannot contain words such as password, secret or token, or a long code.',
};

/** The kinds of secret a name can stand for, as they appear in a reference the API returns. */
export type SecretStore = 'shadow-connectors' | 'event-subscriptions' | 'siem-export';

/** Where the operator keeps the value: a path for an event subscription, a key of a mounted Secret for an export or a connector. */
export function secretNameHint(store: SecretStore, tenantId: string): string {
  return store === 'event-subscriptions'
    ? `The name only, never the value. Your operator stores the value as tenants/${tenantId}/${store}/ followed by this name.`
    : `The name only, never the value. Your operator stores the value under the key ${tenantId}.<name>, where <name> is this name.`;
}

/** The name in a reference the API returns (tenants/<tenant>/<store>/<name>). */
export function secretNameOf(ref: string): string {
  return ref.slice(ref.lastIndexOf('/') + 1);
}

type FormLike = { elements: { namedItem(name: string): unknown } };

/** Reads a SecretNameField on submit. A refused value is cleared from the field here and is not in the answer, so no state, message or request can hold it. */
export function readSecretName(form: FormLike, name: string): { ok: true; value: string } | { ok: false; problem: SecretNameProblem } {
  const input = form.elements.namedItem(name) as { value?: unknown } | null;
  const value = typeof input?.value === 'string' ? input.value.trim() : '';
  const problem = secretNameProblem(value);
  if (problem === null) return { ok: true, value };
  if (input) input.value = '';
  return { ok: false, problem };
}
