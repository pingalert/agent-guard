/**
 * The control API origin, from CONSOLE_CONTROL_API_ORIGIN, read on every call (at request time, never at build):
 * the value is read through the `env` parameter, so no bundler can inline it. Only a canonical
 * `http(s)://host[:port]` is accepted: no path (not even a trailing slash), query, fragment or credentials, a
 * lower-case host and no default port. Anything else, unset or empty included, is null.
 */
export function controlApiOrigin(env: NodeJS.ProcessEnv = process.env): string | null {
  const raw = env.CONSOLE_CONTROL_API_ORIGIN;
  if (raw === undefined || raw === '') return null;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  if (raw !== url.origin) return null;
  return url.origin;
}
