// The control API's SafeReturnPath applies the same rules, and one table of cases pins both
// (internal/shared/identity/testdata/return_paths.json). A lone surrogate (Cs) is refused as Go refuses text that
// is not UTF-8.
const CONTROL = /[\p{Cc}\p{Cf}\p{Cs}]/u;
const ENCODED = /%[0-9a-f]{2}/i;
const MAX_BYTES = 2048;

export function safeReturnPath(raw: string | null | undefined): string {
  if (typeof raw !== 'string' || !raw.startsWith('/')) return '/';
  if (new TextEncoder().encode(raw).length > MAX_BYTES) return '/';
  let path: string;
  try {
    path = decodeURIComponent(raw);
  } catch {
    return '/';
  }
  if (path.startsWith('//')) return '/';
  if (path.includes('\\')) return '/';
  if (CONTROL.test(path)) return '/';
  if (ENCODED.test(path)) return '/';
  // Preserve escaped query delimiters in the original URL.
  return raw;
}

export function signInUrl(currentPath: string): string {
  return '/auth/login?return=' + encodeURIComponent(safeReturnPath(currentPath));
}

/** Call after an unauthenticated mutate() result; server pages use redirect(signInUrl(path)) for a null session. */
export function goToSignIn(): void {
  window.location.assign(signInUrl(window.location.pathname + window.location.search));
}
