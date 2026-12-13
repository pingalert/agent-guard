// Editions: any enterprise route without a licence answers 403 with the standard error body
// {code, message, reason_code: "enterprise_licence_required", details: ["feature:<id>"]}.
// This module maps that answer to a feature id so every caller can render one friendly panel
// (components/ui/LicenceRequired.tsx) instead of a generic refusal.

export const LICENCE_REASON = 'enterprise_licence_required';
const FEATURE = /^[a-z][a-z0-9_]{0,31}(\.[a-z][a-z0-9_]{0,31}){0,2}$/;

export type LicenceRequired = { feature: string };

/** The feature a 403 body is asking a licence for, or null when this is not a licence refusal. */
export function licenceRequired(status: number, body: unknown): LicenceRequired | null {
  if (status !== 403 || !body || typeof body !== 'object' || Array.isArray(body)) return null;
  const b = body as Record<string, unknown>;
  if (b.reason_code !== LICENCE_REASON) return null;
  const details = Array.isArray(b.details) ? b.details : [];
  for (const d of details) {
    if (typeof d === 'string' && d.startsWith('feature:') && FEATURE.test(d.slice(8))) return { feature: d.slice(8) };
  }
  return { feature: 'unknown' };
}

/** Reads a Response body (never throws) and maps it. */
export async function licenceRequiredFrom(response: Response): Promise<LicenceRequired | null> {
  if (response.status !== 403) return null;
  try {
    return licenceRequired(403, (await response.json()) as unknown);
  } catch {
    return null;
  }
}
