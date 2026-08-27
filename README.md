# radkit-mcp-server-community for Accedian

The goal of this fork is to provide an mcp-server to access instances
accessible only through a radkit.

## How to run it

It is assumed that `EMAIL` contains your cisco email address.

Run it with uv
```bash
RADKIT_SERVICE_USERNAME=$EMAIL RADKIT_DEFAULT_SERVICE_SERIAL=$ASK_JIM RADKIT_AUTH_MODE=sso MCP_TRANSPORT=http MCP_HOST=127.0.0.1 MCP_PORT=11050 uv run --frozen radkit-mcp-server
```

or poetry
```bash
poetry install
RADKIT_SERVICE_USERNAME=$EMAIL  RADKIT_DEFAULT_SERVICE_SERIAL=$ASK_JIM RADKIT_AUTH_MODE=sso MCP_TRANSPORT=http MCP_HOST=127.0.0.1 MCP_PORT=11050 poetry run radkit-mcp-server
```

You should then read the logs and login to the url printed in the logs.

## How to use it in your codex context

```bash
codex mcp add radkit --url http://localhost:11050/mcp
```

or add in your `~/.codex/config.toml`
```toml
[mcp_servers.radkit]
url = "http://127.0.0.1:11050/mcp"
```


## Additional features
Here is the list of additional features:
 * support of poetry to install/run
 * allow (radkit) login with SSO
 * add an SCP capability (upload/download) to the MCP
 * add a port-forwarding capability to the MCP

## TODO/limitations
 * SSO support is experimental and a bit hackishly implemented. Typically it is unknown how SSO expiration/invalidation is handled. TODO: robustify.
 * ...
