const CURSOR = /^[A-Za-z0-9_.~=-]{1,512}$/;

export function pageQuery(searchParams: URLSearchParams, allowedFilters: Record<string, readonly string[]>):
  { cursor?: string; filters: Record<string, string>; invalid: boolean } {
  const filters: Record<string, string> = {};
  let invalid = false;
  function single(key: string) {
    const values = searchParams.getAll(key);
    if (values.length > 1) invalid = true;
    return values.length === 1 ? values[0] : '';
  }
  for (const [key, allowed] of Object.entries(allowedFilters)) {
    const value = single(key);
    if (!value) continue;
    if (allowed.includes(value)) filters[key] = value;
    else invalid = true;
  }
  const cursor = single('cursor');
  if (cursor && CURSOR.test(cursor)) return { cursor, filters, invalid };
  return { filters, invalid: invalid || !!cursor };
}
