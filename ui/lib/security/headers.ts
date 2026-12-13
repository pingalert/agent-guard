// response security headers for the UI.
//
// The Content-Security-Policy is strict: scripts and styles load only
// from this origin or carry the per-request nonce that proxy.ts generates (Next.js applies it to
// its own scripts and styles during dynamic rendering, and every page here is dynamic). There is
// no 'unsafe-eval', no 'unsafe-inline' and no wildcard; framing is refused. Components therefore
// never server-render style="" attributes (see components/csp/useCssomStyle.ts).

export const STATIC_SECURITY_HEADERS: ReadonlyArray<{ key: string; value: string }> = [
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'Referrer-Policy', value: 'same-origin' },
];

const NONCE = /^[A-Za-z0-9+/]{16,}={0,2}$/;

/**
 * The production policy is the default. `development` (`next dev` only, never deployed:
 * ui/Dockerfile runs the production server) relaxes style-src alone to 'unsafe-inline' without a
 * nonce, because Next's dev overlay injects nonce-less <style> elements; script-src stays strict.
 */
export function contentSecurityPolicy(nonce: string, options: { development?: boolean } = {}): string {
  if (!NONCE.test(nonce)) throw new Error('CSP nonce must be base64');
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
    options.development ? "style-src 'self' 'unsafe-inline'" : `style-src 'self' 'nonce-${nonce}'`,
    "img-src 'self'",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ');
}

/** 128 random bits, base64: fresh for every request. */
export function newNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return btoa(String.fromCharCode(...bytes));
}
