// Cross-vendor inventory: shadow-discovery connectors carry a kind; agents they discover appear in the
// inventory with it. kind -> vendor badge. Kinds this table does not know stay as they were (no vendor).
export type Vendor = 'aws' | 'google';

const VENDOR_BY_KIND: Readonly<Record<string, { vendor: Vendor; label: string }>> = {
  aws_agent_registry: { vendor: 'aws', label: 'AWS' },
  google_agent_registry: { vendor: 'google', label: 'Google' },
};

export const VENDOR_LABELS: Readonly<Record<Vendor, string>> = { aws: 'AWS', google: 'Google' };

/** The vendor a connector kind belongs to, or null for any other (existing) kind. */
export function vendorForKind(kind: string): { vendor: Vendor; label: string } | null {
  return Object.prototype.hasOwnProperty.call(VENDOR_BY_KIND, kind) ? VENDOR_BY_KIND[kind] : null;
}
