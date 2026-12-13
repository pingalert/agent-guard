import { spawnSync } from 'node:child_process';

/** True when `docker info` succeeds (honours DOCKER_HOST). The HITL specs skip, with a message, when it is false. */
export function dockerAvailable(env: Record<string, string | undefined> = process.env): boolean {
  const result = spawnSync('docker', ['info'], { env: env as NodeJS.ProcessEnv, timeout: 15_000, stdio: 'ignore' });
  return !result.error && result.status === 0;
}
