// Fixture data for the design review page: three key screens drawn from made-up records. Nothing here comes from
// or goes to the API.
import type { Status } from './status';

export const FIXTURE_NOW = '2026-12-01T10:00:00Z';

export type HeldCall = { id: string; agent: string; tool: string; sponsor: string; risk: 'low' | 'medium' | 'high'; status: Status; heldAt: string };
export type AttentionItem = { id: string; title: string; detail: string; status: Status; at: string };
export type AgentVersion = { version: string; status: Status; publishedAt: string };
export type AgentRun = { id: string; tool: string; status: Status; startedAt: string };

export const heldCalls: readonly HeldCall[] = [
  { id: 'call-0001', agent: 'payments-reconciler', tool: 'bank.transfer', sponsor: 'Placeholder Person A', risk: 'high', status: 'held', heldAt: '2026-12-01T09:57:00Z' },
  { id: 'call-0002', agent: 'ledger-auditor', tool: 'ledger.export', sponsor: 'Placeholder Person B', risk: 'medium', status: 'held', heldAt: '2026-12-01T09:41:00Z' },
  { id: 'call-0003', agent: 'support-triage', tool: 'crm.update_contact', sponsor: 'Placeholder Person C', risk: 'low', status: 'pending', heldAt: '2026-12-01T08:15:00Z' },
  { id: 'call-0004', agent: 'payments-reconciler', tool: 'bank.refund', sponsor: 'Placeholder Person A', risk: 'high', status: 'held', heldAt: '2026-11-30T17:02:00Z' },
];

export const home = {
  approvals: heldCalls.slice(0, 2),
  changeRequests: [
    { id: 'change-0001', title: 'Publish policy bundle payments-v12', detail: 'Waiting for you as second person', status: 'pending', at: '2026-12-01T09:20:00Z' },
  ] as readonly AttentionItem[],
  kills: [
    { id: 'kill-0001', title: 'support-triage is killed', detail: 'Kill switch engaged by Placeholder Person C', status: 'killed', at: '2026-12-01T07:45:00Z' },
  ] as readonly AttentionItem[],
  denials: [
    { id: 'call-0005', title: 'ledger-auditor: ledger.delete_entry', detail: 'Denied by policy no-destructive-ledger', status: 'denied', at: '2026-12-01T09:05:00Z' },
    { id: 'call-0006', title: 'payments-reconciler: email.send', detail: 'Input tainted by an untrusted source', status: 'tainted', at: '2026-12-01T08:52:00Z' },
  ] as readonly AttentionItem[],
  setup: [
    { label: 'Identity provider signs people in', done: true },
    { label: 'Groups arrive from the identity provider', done: true },
    { label: 'First policy bundle published', done: false },
  ],
};

export const agent = {
  name: 'payments-reconciler',
  id: 'agent-placeholder-0001',
  sponsor: 'Placeholder Person A',
  trustScore: '82 / 100',
  status: 'allowed' as Status,
  taint: 'tainted' as Status,
  versions: [
    { version: '1.4.0', status: 'allowed', publishedAt: '2026-11-28T12:00:00Z' },
    { version: '1.3.2', status: 'denied', publishedAt: '2026-11-12T12:00:00Z' },
  ] as readonly AgentVersion[],
  runs: [
    { id: 'run-0001', tool: 'bank.transfer', status: 'held', startedAt: '2026-12-01T09:57:00Z' },
    { id: 'run-0002', tool: 'ledger.read', status: 'allowed', startedAt: '2026-12-01T09:30:00Z' },
    { id: 'run-0003', tool: 'email.send', status: 'tainted', startedAt: '2026-12-01T08:52:00Z' },
  ] as readonly AgentRun[],
};

export const REQUEST_ID_SAMPLE = '01890000-0000-7000-8000-000000000001';
