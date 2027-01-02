'use server';

import { getSession } from '../../lib/session/session';
import { enabledPacks } from '../../lib/shell/reads';
import { loadAttention, type SectionResult } from './attention';

export async function refreshHome(): Promise<SectionResult[] | null> {
  const current = await getSession({ passive: true });
  if (!current) return null;
  const packs = await enabledPacks({ passive: true });
  return loadAttention(current, packs, { passive: true });
}
