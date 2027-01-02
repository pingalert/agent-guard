import { expect, test } from 'vitest';
import { pageQuery } from '../../lib/api/paging';

const allowed = { state: ['open', 'closed'] };
test('drops an oversized or odd cursor', () => {
  for (const cursor of ['x'.repeat(513), 'a/../b', '<x>']) {
    expect(pageQuery(new URLSearchParams({ cursor }), allowed)).toStrictEqual({ filters: {}, invalid: true });
  }
  const cursor = 'a'.repeat(512);
  expect(pageQuery(new URLSearchParams({ cursor }), allowed)).toEqual({ cursor, filters: {}, invalid: false });
});

test('drops an unknown filter value and flags invalid', () => {
  for (const query of ['state=Open', 'state=open&state=open', 'cursor=a&cursor=b']) {
    expect(pageQuery(new URLSearchParams(query), allowed)).toStrictEqual({ filters: {}, invalid: true });
  }
});

test('keeps allowed filters and ignores unknown keys', () => {
  expect(pageQuery(new URLSearchParams('state=open&other=x&cursor='), allowed))
    .toStrictEqual({ filters: { state: 'open' }, invalid: false });
  expect(pageQuery(new URLSearchParams('state='), allowed)).toStrictEqual({ filters: {}, invalid: false });
});
