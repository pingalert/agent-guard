import { redirect } from 'next/navigation';
import { fetchEdition } from '../../../lib/api/edition';
import { EditionPanel } from '../../../components/edition/EditionPanel';
import { PageHeader } from '../../../components/ui/PageHeader';

// Editions: the licence status and the ten enterprise features (GET /v1/edition). Shared fabric
// route: no pack. A 404 or an unreachable control API says so; nothing is guessed.
export const dynamic = 'force-dynamic';

export default async function EditionPage() {
  const result = await fetchEdition();
  if (result.status === 'unauthorized') redirect('/login');
  return <main className="content">
    <PageHeader eyebrow="Operations / edition" title="Edition"
      subtitle="Which edition this control plane runs, the state of its licence, and which enterprise features are unlocked." />
    <EditionPanel result={result} />
  </main>;
}
