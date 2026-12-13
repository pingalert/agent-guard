// the people pickers' source. Client components call useDirectory(); it starts from the seeded
// people (or the directory already loaded), loads GET /v1/principals once and re-renders with the tenant's people.
import { useEffect, useState } from 'react';
import { apiFetch } from './api/transport';
import { DEMO_PEOPLE, loadDirectory, loadedDirectory, type DirectoryPerson } from './directory';

let inflight: Promise<readonly DirectoryPerson[]> | null = null;

export function useDirectory(): readonly DirectoryPerson[] {
  const [people, setPeople] = useState<readonly DirectoryPerson[]>(() => loadedDirectory() ?? DEMO_PEOPLE);
  useEffect(() => {
    let live = true;
    inflight ??= loadDirectory((path) => apiFetch(path, { method: 'GET' })).finally(() => { inflight = null; });
    void inflight.then((next) => { if (live) setPeople(next); });
    return () => { live = false; };
  }, []);
  return people;
}
