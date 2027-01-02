import { expect, test } from 'vitest';
import { callPath, defineCall, registeredCalls, retireDataPlane, toolVersion } from '../../lib/api/calls';

test('defineCall refuses //host and absolute paths', () => {
  const paths = ['https://evil.example/v1', '//evil.example/v1', 'evil.example/v1', '', '/v1//agents', '/v1/x?u=http://evil',
    '/\\evil.example/x', '/\t/evil.example/x', '/\n/evil.example', '/v1/\u0000', '/v1/\u200b'];
  for (const [index, path] of paths.entries()) {
    const id = `unsafe-${index}`;
    expect(() => defineCall({ id, method: 'GET', path, fields: [] })).toThrow(`Unsafe call path: ${id}`);
  }
  const safe = defineCall<{ id: string }, unknown>({ id: 'safe', method: 'GET', path: '/v1/safe/{id}', fields: [] });
  expect(callPath(safe, { id: 'a/b' })).toBe('/v1/safe/a%2Fb');
});

test('the Set up calls name every route the screens use and nothing else', () => {
  const setup = registeredCalls().filter(({ path }) => /^\/v1\/(tools|mcp-servers|shadow|trusted-issuers|event-subscriptions|audit\/exports|hybrid|policy-bundles)(\/|$)/.test(path));
  expect(setup.map(({ method, path }) => `${method} ${path}`)).toEqual([
    'GET /v1/tools', 'GET /v1/tools/{name}', 'POST /v1/tools', 'PATCH /v1/tools/{name}', 'DELETE /v1/tools/{name}', 'GET /v1/tools/{name}/versions',
    'GET /v1/tools/{name}/versions/{ordinal}', 'POST /v1/tools/{name}/versions', 'POST /v1/tools/{name}/versions/{ordinal}/validate-args',
    'GET /v1/mcp-servers', 'GET /v1/mcp-servers/{name}', 'POST /v1/mcp-servers',
    'GET /v1/shadow/connector-configs', 'GET /v1/shadow/connector-configs/{id}', 'POST /v1/shadow/connector-configs',
    'PATCH /v1/shadow/connector-configs/{id}', 'DELETE /v1/shadow/connector-configs/{id}', 'POST /v1/shadow/connectors/{id}/sync',
    'GET /v1/trusted-issuers', 'GET /v1/trusted-issuers/{name}',
    'GET /v1/event-subscriptions', 'GET /v1/event-subscriptions/{id}', 'POST /v1/event-subscriptions', 'DELETE /v1/event-subscriptions/{id}',
    'GET /v1/event-subscriptions/{id}/deliveries', 'POST /v1/event-subscriptions/{id}/replay', 'GET /v1/event-subscriptions/{id}/stream',
    'POST /v1/event-subscriptions/{id}/stream/resume', 'GET /v1/audit/exports', 'GET /v1/audit/exports/{id}', 'POST /v1/audit/exports',
    'GET /v1/hybrid/dataplanes', 'POST /v1/hybrid/dataplanes', 'POST /v1/hybrid/dataplanes/{id}/retire',
  ]);
  expect(callPath(toolVersion, { name: 'crm.contacts.search', ordinal: 2 })).toBe('/v1/tools/crm.contacts.search/versions/2');
  expect(callPath(retireDataPlane, { id: '..' })).toBeNull();
});
