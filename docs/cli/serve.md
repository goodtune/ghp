# ghp serve

Start the ghp server.

    ghp serve [--config path/to/config.yaml] [--migrate] [--force-dev-mode]

## Description

Starts the ghp server, which provides:

- GitHub API proxy with scope enforcement and credential injection
- Transparent passthrough for `github.com` and `*.githubcopilot.com` traffic
- Management web UI and token API
- Prometheus metrics on a dedicated port
- Built-in documentation at `/docs/` on the management host

The server runs until interrupted (`SIGINT`/`SIGTERM`). Configuration can be
reloaded without a restart by sending `SIGUSR1` — see
[Hot Reloading](../admin/configuration.md#hot-reloading).

## Flags

| Flag | Description |
|------|-------------|
| `--config` | Path to server configuration file (or set `GHP_CONFIG`) |
| `--migrate` | Automatically apply pending database migrations before starting |
| `--force-dev-mode` | In dev mode, start on non-loopback listeners and serve `/auth/test-login` to any client. Unsafe; there is no config key or environment variable for it. Has no effect when dev mode is off |

## Dev Mode

With `dev_mode` on, `ghp serve` refuses to start unless every listener serving
the proxy and web UI is bound to a loopback address or a unix socket, and
`/auth/test-login` answers only loopback clients without forwarding headers.
`--force-dev-mode` lifts both checks. See
[Development](../development.md#dev-mode).

## Server Modes

**TLS mode** (recommended for production): Set `server.https_listen` and
provide TLS certificates. Optionally set `server.http_listen` to run an
HTTP-to-HTTPS redirect server.

**Plain HTTP mode** (development or behind reverse proxy): Set `server.listen`
only. No TLS certificates needed.

**Systemd socket activation**: Set `server.systemd_socket_activation` to accept
file descriptors from systemd socket units instead of binding addresses directly.
In TLS mode, one socket provides HTTPS; two sockets provide HTTP (fd 3) and
HTTPS (fd 4).

## Systemd Integration

The server supports systemd readiness notification (`Type=notify`): it sends
`READY=1` once all listeners are active. See
[Deployment](../admin/deployment.md) for a complete systemd unit file.

## Examples

Development:

    GHP_DEV_MODE=true GHP_SERVER_LISTEN=127.0.0.1:8080 \
      GHP_DATABASE_DRIVER=sqlite GHP_DATABASE_DSN=ghp.db \
      GHP_ENCRYPTION_KEY=$(openssl rand -hex 32) \
      ghp serve --migrate

Production:

    ghp serve --config /etc/ghp/server.yaml
