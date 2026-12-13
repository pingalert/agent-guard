import { afterEach, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { CHANGE_KINDS } from '../../lib/governance/change-requests';
import { DEMO_PEOPLE, loadDirectory, loadedDirectory, personFromDirectory, personLabel, resetDirectory } from '../../lib/directory';

// the people pickers read the tenant's principal directory (GET /v1/principals).

const AVERY = DEMO_PEOPLE[0].principalId;
const NEW_HIRE = '018f6b2a-7c3e-7a11-9b4d-00000000d0ff';
const NEXT = '018f6b2a-7c3e-7a11-9b4d-00000000d0fe';

const json = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status }));

afterEach(() => resetDirectory());

describe('principal directory', () => {
  it('DEMO_PEOPLE is the demo story\'s users: one role each', () => {
    const story = JSON.parse(readFileSync(path.resolve(__dirname, '../../../deploy/local/demo/seed/story.json'), 'utf8')) as
      { users: { principal: string; name: string; role: string }[] };
    expect(DEMO_PEOPLE.map((p) => ({ ...p }))).toEqual(story.users.map((u) => ({ principalId: u.principal, name: u.name, role: u.role })));
  });

  it('only the change approver checks a change request of any kind (sod matrix)', () => {
    expect(CHANGE_KINDS.length).toBeGreaterThan(0);
    for (const spec of CHANGE_KINDS) expect(spec.checkers, spec.kind).toEqual(['change-approver']);
  });

  it('maps an item to a person, with the role of a known seeded person only', () => {
    expect(personFromDirectory({ principal_id: AVERY, user_name: 'avery', display_name: 'Avery Stone' })).toEqual({ principalId: AVERY, name: 'Avery Stone', role: 'admin' });
    expect(personFromDirectory({ principal_id: NEW_HIRE, user_name: 'noah', display_name: '' })).toEqual({ principalId: NEW_HIRE, name: 'noah', role: '' });
    expect(personFromDirectory({ principal_id: NEW_HIRE, user_name: '', display_name: '' })?.name).toBe('…' + NEW_HIRE.slice(-8));
    for (const bad of [null, 'x', {}, { principal_id: 'nope' }]) expect(personFromDirectory(bad)).toBeNull();
    expect(personFromDirectory({ principal_id: NEW_HIRE, display_name: 'a‮b', user_name: 'noah' })?.name).toBe('noah');
  });

  it('follows next_cursor and then labels the tenant\'s people', async () => {
    const asked: string[] = [];
    const people = await loadDirectory((path) => {
      asked.push(path);
      return path.includes('cursor=') ? json({ items: [{ principal_id: NEW_HIRE, user_name: 'noah', display_name: 'Noah Lindqvist' }], next_cursor: null })
        : json({ items: [{ principal_id: AVERY, user_name: 'avery', display_name: 'Avery Stone' }], next_cursor: NEXT });
    });
    expect(asked).toEqual(['/v1/principals?limit=200', `/v1/principals?limit=200&cursor=${NEXT}`]);
    expect(people.map((p) => p.name)).toEqual(['Avery Stone', 'Noah Lindqvist']);
    expect(loadedDirectory()).toEqual(people);
    expect(personLabel(NEW_HIRE)).toBe('Noah Lindqvist');
  });

  it('keeps the seeded people when the directory cannot be read or is empty', async () => {
    expect(await loadDirectory(() => json({}, 403))).toBe(DEMO_PEOPLE);
    expect(await loadDirectory(() => Promise.reject(new Error('down')))).toBe(DEMO_PEOPLE);
    expect(await loadDirectory(() => json({ items: [] }))).toBe(DEMO_PEOPLE);
    expect(await loadDirectory(() => json({ items: 'x' }))).toBe(DEMO_PEOPLE);
    expect(loadedDirectory()).toBeNull();
    expect(personLabel(AVERY)).toBe('Avery Stone');
  });
});
