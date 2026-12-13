"""`python -m demo_agent`: read the configuration, build the graph once, serve until SIGTERM."""

import os
import signal
import sys
import threading

from .config import ConfigError, load
from .server import App, json_log, serve


def main() -> int:
    log = json_log()
    try:
        config = load(os.environ)
    except ConfigError as error:
        print(f"demo-agent: {error}", file=sys.stderr)
        return 2
    from .runner import Runner  # imports langgraph: after the configuration is known to be usable

    runner = Runner(config, log=log)
    app = App(runner, runner.scenarios, info={"agent_id": config.agent_id, "tenant_id": config.tenant_id}, log=log)
    server = serve(app, config.host, config.port)
    # A container's first process ignores SIGTERM unless it handles it; stop from another thread
    # because shutdown() waits for serve_forever() to return.
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown, daemon=True).start())
    log("listening", addr=f"{config.host}:{config.port}", agent_id=config.agent_id, scenarios=list(runner.scenarios),
        tool_gateway=config.tool_gateway_url, control_api=config.control_api_url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    log("stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
