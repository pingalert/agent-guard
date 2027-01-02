import { badgeOf } from '../../../../../areas/operate/labels';
import { nameFor, principalNames } from '../../../../../areas/setup/bindings';
import { DeleteSubscription } from '../../../../../areas/setup/DeleteSubscription';
import { Deliveries } from '../../../../../areas/setup/Deliveries';
import {
  DELETED_SUBSCRIPTION_TEXT, DELIVERIES_PAGE, EVENTS_PATH, MANAGE_CAPABILITY, NO_EDIT_TEXT, SECRET_LABEL, SLOW_STATE_TEXT, isId, isStream, readAll, readDelivery, readStream,
  readSubscription, subscriptionHref,
} from '../../../../../areas/setup/events';
import { searchParamsOf, textOf } from '../../../../../areas/setup/roles';
import { secretNameOf } from '../../../../../areas/setup/secret-name';
import { DELIVERY_STATE, FORMAT_TEXT, SUBSCRIPTION_STATE } from '../../../../../areas/setup/setup-labels';
import { StreamStatus } from '../../../../../areas/setup/StreamStatus';
import { CopyableId, DetailPanel, ErrorState, type PageState, PermissionDenied, StatusBadge, Timestamp, pageHref } from '../../../../../design';
import { type EventSubscriptionView, eventDeliveries, eventStream, eventSubscription } from '../../../../../lib/api/calls';
import { pageQuery } from '../../../../../lib/api/paging';
import { request } from '../../../../../lib/api/request';
import { gateFor } from '../../../../../lib/nav';
import { can, getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../../lib/shell/reads';

/** The delivery log of a CloudEvents subscription. A failed read shows here, so the facts and Delete stay on the page. */
async function log(id: string, page: PageState, canReplay: boolean, canManage: boolean) {
  const query = { order: 'desc', ...page.filters, ...(page.cursor === undefined ? {} : { after: page.cursor }) };
  const outcome = await request(eventDeliveries, { id }, { query });
  const rows = outcome.kind === 'ok' ? readAll(outcome.data?.items, readDelivery) : null;
  const failed = outcome.kind === 'ok' ? { kind: 'retry' as const } : outcome;
  const here = subscriptionHref(id);
  return (
    <Deliveries id={id} rows={rows} page={page} canReplay={canReplay} nextCursor={rows?.length === DELIVERIES_PAGE ? rows[DELIVERIES_PAGE - 1].id : null}>
      <OutcomeState outcome={failed} capability={MANAGE_CAPABILITY} retryHref={pageHref(here, page.filters, page.cursor)} canManageLicence={canManage} />
      {failed.kind === 'retry' && page.filters.state !== undefined ? <p>{SLOW_STATE_TEXT} <a href={here}>Read every state</a></p> : null}
    </Deliveries>
  );
}

async function stream(subscription: EventSubscriptionView, active: boolean, canManage: boolean) {
  const { id, format } = subscription;
  const outcome = await request(eventStream, { id });
  const failed = outcome.kind === 'ok' ? { kind: 'retry' as const } : outcome;
  return (
    <StreamStatus id={id} format={format} stream={outcome.kind === 'ok' ? readStream(outcome.data) : null} active={active} canManage={canManage}>
      <OutcomeState outcome={failed} capability={MANAGE_CAPABILITY} retryHref={subscriptionHref(id)} canManageLicence={canManage} />
    </StreamStatus>
  );
}

export default async function EventSubscriptionPage({ params, searchParams }: {
  params: Promise<{ id: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'events');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { id } = await params;
  if (!isId(id)) return <ErrorState variant="not_found" />;
  const href = subscriptionHref(id);
  const page = pageQuery(searchParamsOf(await searchParams), { state: Object.keys(DELIVERY_STATE) });
  if (page.invalid || (page.cursor !== undefined && !isId(page.cursor))) {
    return <ErrorState variant="bad_address" action={{ label: 'Show the subscription', href }} />;
  }
  const canManage = can(session, MANAGE_CAPABILITY);
  const [outcome, names] = await Promise.all([request(eventSubscription, { id }), principalNames()]);
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={MANAGE_CAPABILITY} retryHref={href} canManageLicence={canManage} />;
  const subscription = readSubscription(outcome.data);
  if (subscription === null) return <ErrorState variant="retry" action={{ label: 'Try again', href }} />;
  const active = subscription.state === 'active';
  const streams = isStream(subscription.format);
  return <>
    <h1>{streams ? 'Audit stream' : 'Event subscription'}</h1>
    <p><a href={EVENTS_PATH}>All event subscriptions</a></p>
    <RefreshOnFocus />
    <DetailPanel title="Details" fields={[
      { label: 'Address', value: subscription.endpoint },
      { label: 'State', value: <StatusBadge {...badgeOf(SUBSCRIPTION_STATE, subscription.state)} /> },
      { label: 'Format', value: textOf(FORMAT_TEXT, subscription.format, subscription.format) },
      { label: 'Event types', value: subscription.event_types.join(', ') },
      { label: textOf(SECRET_LABEL, subscription.format, 'Secret name'), value: secretNameOf(subscription.secret_ref) },
      { label: 'Created', value: <Timestamp value={subscription.created_at} /> },
      { label: 'Created by', value: nameFor(names, subscription.created_by, 'user') ?? <CopyableId value={subscription.created_by} label="person ID" /> },
      ...(subscription.deleted_at === undefined ? [] : [{ label: 'Deleted', value: <Timestamp value={subscription.deleted_at} /> }]),
      { label: 'ID', value: <CopyableId value={subscription.id} label="subscription ID" /> },
    ]}>
      <p>{active ? NO_EDIT_TEXT : DELETED_SUBSCRIPTION_TEXT}</p>
    </DetailPanel>
    {streams ? await stream(subscription, active, canManage) : await log(id, page, canManage && active, canManage)}
    {canManage ? <DeleteSubscription id={id} address={subscription.endpoint} active={active} /> : null}
  </>;
}
