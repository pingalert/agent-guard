// the Agent runs page's control for the local demo agent. GET reads the agent's state, POST
// starts one of its four scripted scenarios. Server side only; every rule (off unless the local
// demo configures it, who may call it, what is sent to the agent and what comes back) is in
// ui/lib/demo-agent-server.ts. Any other method is 405 (Next answers it).
import { demoAgentStart, demoAgentStatus } from '../../../lib/demo-agent-server';

export const dynamic = 'force-dynamic';

export function GET(request: Request): Promise<Response> {
  return demoAgentStatus(request);
}

export function POST(request: Request): Promise<Response> {
  return demoAgentStart(request);
}
