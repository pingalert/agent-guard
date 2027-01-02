import { edition, packs, setupStatus } from '../api/calls';
import { request } from '../api/request';

export async function enabledPacks(opts?: { passive?: boolean }): Promise<string[]> {
  const outcome = await request(packs, {}, opts);
  if (outcome.kind !== 'ok' || !Array.isArray(outcome.data?.packs)) return [];
  const enabled: string[] = [];
  for (const entry of outcome.data.packs) {
    if (typeof entry?.pack_id !== 'string' || !entry.pack_id || typeof entry.enabled !== 'boolean') return [];
    if (entry.enabled === true) enabled.push(entry.pack_id);
  }
  return enabled;
}

function editionName(value: unknown): string | null {
  switch (value) {
    case 'oss': return 'Open source';
    case 'enterprise': return 'Enterprise';
    case 'evaluation': return 'Evaluation';
    case 'development': return 'Development';
    default: return null;
  }
}

/** One edition read: the label the top bar shows and the features the licence turns on. */
export async function readEdition(): Promise<{ label: string | null; features: string[] }> {
  const outcome = await request(edition, {});
  if (outcome.kind !== 'ok') return { label: null, features: [] };
  const listed = Array.isArray(outcome.data?.features) ? outcome.data.features : [];
  const features = listed.filter(feature => typeof feature?.id === 'string' && feature.enabled === true).map(feature => feature.id);
  return { label: editionName(outcome.data?.edition), features };
}

export async function editionLabel(): Promise<string | null> {
  return (await readEdition()).label;
}

export async function signedOutTarget(): Promise<'setup-incomplete' | 'sign-in'> {
  const outcome = await request(setupStatus, {}, { passive: true });
  if (outcome.kind === 'ok' && (!outcome.data || typeof outcome.data !== 'object')) return 'sign-in';
  return outcome.kind === 'ok' && outcome.data.state === 'incomplete' ? 'setup-incomplete' : 'sign-in';
}
