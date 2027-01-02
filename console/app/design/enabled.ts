/**
 * Whether the design review page is served: only when CONSOLE_DESIGN_PAGE is exactly `enabled`, read on every
 * request through the `env` parameter (never inlined at build). The image never sets it.
 */
export function designPageEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.CONSOLE_DESIGN_PAGE === 'enabled';
}
