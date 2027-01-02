import { loadAttention } from '../../areas/home/attention';
import { HomeLive } from '../../areas/home/HomeLive';
import { getSession } from '../../lib/session/session';
import { enabledPacks } from '../../lib/shell/reads';

export default async function Home() {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const sections = await loadAttention(session, packs);
  return <HomeLive initial={sections} />;
}
