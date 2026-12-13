# Non-live Playwright suite

`ui/playwright.config.ts` runs every `ui/e2e/*.spec.ts` except `*.live.spec.ts` (those run only from `playwright.live.config.ts`
against the compose stack). It starts the control API (`go run ./cmd/control-api`) and a production build of the UI, so it needs Go,
Node and a Chromium headless shell.

## Run it

```
cd ui
node_modules/.bin/playwright test --reporter=list
```

## Docker dependency

`approval-approve`, `approval-inbox` and `approval-review` start a Go integration backend with testcontainers (Postgres), so they need
Docker. `ui/e2e/support/docker.ts` runs `docker info` (honouring `DOCKER_HOST`); when it fails the three specs are **skipped** with
"HITL e2e needs Docker for the Go integration backend (testcontainers); start Docker and run the suite again".
With Docker present, a failing backend is a failure, not a skip. To run just these three specs:

```
ui/node_modules/.bin/playwright test --config ui/playwright.config.ts --reporter=list approval-approve approval-inbox approval-review
```

## Browser override

Playwright 1.63 wants headless shell build 1243. If another build is installed, point both configs at it (the default is unchanged when
the variable is unset or empty; nothing is installed for you):

```
PLAYWRIGHT_CHROMIUM_EXECUTABLE=$HOME/Library/Caches/ms-playwright/chromium_headless_shell-1248/chrome-headless-shell-mac-arm64/chrome-headless-shell \
  node_modules/.bin/playwright test --reporter=list
```

## Worktrees: Turbopack and the symlinked node_modules

The config builds with `corepack pnpm build`. In a git worktree `ui/node_modules` is a symlink, which Turbopack refuses, and a host
without pnpm cannot run the command. Use an untracked copy of the config that replaces the build with
`node_modules/.bin/next build --webpack` (never commit it).
