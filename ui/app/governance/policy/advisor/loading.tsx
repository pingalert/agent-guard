import { PageSkeleton } from '../../../../components/ui/States';

// route-level loading skeleton (structure only, no data).
export default function Loading() {
  return <PageSkeleton label="Loading the policy advisor…" />;
}
