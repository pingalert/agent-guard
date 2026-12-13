import { SloTiles, toPageView, type StatusPageV1Wire } from '../../components/status/SloTiles';
import { controlApiOrigin } from '../../lib/api/transport';
import { PageHeader } from '../../components/ui/PageHeader';
import { ErrorState } from '../../components/ui/States';

// customer status/SLO page: public, tenant-free, sourced only from the six
// named golden signals internal/shared/statuspage.PageV1 (GET /status) defines. Unlike
// ui/app/agents/inventory/page.tsx or ui/app/operator/kill/page.tsx, this route never
// redirects to /login and never sends the local-mode mock-identity headers those routes
// use (ui/lib/api/agents.ts, ui/lib/api/kill.ts) -- spec "Route is public status, not
// tenant control-plane": there is no tenant session to gate on, and this page must never
// read or forward one.
//
// control-api mounts `GET /status` with `CONTROL_API_STATUS_PAGE=enabled`. Five tiles are this server's own
// readings; outbox backlog is install-wide. With CONTROL_API_STATUS_PROMETHEUS_URL set, a tile the server marks
// scope "fleet" is measured across all replicas, and the tile says so.
export const dynamic = 'force-dynamic';

type StatusResult = { status: 'ok'; page: StatusPageV1Wire } | { status: 'unavailable' };

async function fetchStatusPage(): Promise<StatusResult> {
  try {
    // No auth header of any kind: this is the public status surface (spec "Route is
    // public status, not tenant control-plane"), never gated by a tenant session.
    const origin = controlApiOrigin();
    if (origin === null) return { status: 'unavailable' };
    const response = await fetch(origin + '/status', { cache: 'no-store' });
    if (!response.ok) return { status: 'unavailable' };
    return { status: 'ok', page: (await response.json()) as StatusPageV1Wire };
  } catch {
    return { status: 'unavailable' };
  }
}

export default async function StatusPage() {
  const result = await fetchStatusPage();
  const tiles = toPageView(result.status === 'ok' ? result.page : null);
  return (
    <main className="content">
        <PageHeader eyebrow="Operations / golden signals" title="Platform status"
          subtitle="Request rate, error rate, latency, saturation, dependency readiness and outbox backlog: the only signals this page reports. A missing or stale source renders unknown or degraded; it is never shown as available. No SLA or ROI claim." />
        <div className="stack">
          {result.status === 'unavailable' ? (
            <ErrorState title="Status temporarily unavailable" retryHref="/status" retryLabel="Reload" data-testid="status-unavailable">
              <p>No signal is being fabricated.</p>
            </ErrorState>
          ) : null}
          <SloTiles tiles={tiles} />
        </div>
    </main>
  );
}
