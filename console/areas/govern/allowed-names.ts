import { agents, principals } from '../../lib/api/calls';
import { request } from '../../lib/api/request';
import { gateFor } from '../../lib/nav';
import { can, type ConsoleSession } from '../../lib/session/session';
import { agentNames } from '../operate/peer-calls';
import { type Names, readNames } from './names';

/** The people the directory names. A name that is only the login stays out: the ID shows instead. */
function peopleNames(items: unknown): Names {
  if (!Array.isArray(items)) return {};
  return readNames(Object.fromEntries((items as ({ principal_id?: unknown; user_name?: unknown; display_name?: unknown } | null)[])
    .flatMap(item => (typeof item?.principal_id === 'string' && item.display_name !== item.user_name ? [[item.principal_id, item.display_name]] : []))));
}

/** Names for the principals an access list allows, from the reads this person holds; an ID nobody names stands alone. */
export async function allowedNames(session: ConsoleSession, packs: readonly string[]): Promise<Names> {
  const [people, machines] = await Promise.all([
    can(session, 'directory.read') ? request(principals, {}, { query: { limit: '200' } }) : null,
    gateFor(session, packs, 'agents').kind === 'ok' ? request(agents, {}) : null,
  ]);
  return {
    ...(people?.kind === 'ok' ? peopleNames((people.data as { items?: unknown } | null)?.items) : {}),
    ...(machines?.kind === 'ok' ? readNames(Object.fromEntries(agentNames(machines.data?.items))) : {}),
  };
}
