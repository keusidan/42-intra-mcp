# 42-intra-mcp

A remote MCP (Model Context Protocol) server for the [42 intra API](https://api.intra.42.fr/apidoc).
You sign in with your 42 account over OAuth; an MCP client (claude.ai custom connector,
Claude Code, Claude Desktop, MCP Inspector, ...) can then read your profile, projects,
evaluations, slots, locations, events and exams, and manage your evaluation slots and
event/exam registrations.

Written in Rust with the official SDK [`rmcp`](https://github.com/modelcontextprotocol/rust-sdk)
(Streamable HTTP transport).

## How authorization works

The server is both the MCP resource server and its own OAuth 2.1 authorization server,
following the [MCP authorization specification](https://modelcontextprotocol.io/specification/latest/basic/authorization):

1. The MCP client gets `401` with `WWW-Authenticate: Bearer resource_metadata=...` and discovers
   `/.well-known/oauth-protected-resource/mcp` (RFC 9728) and
   `/.well-known/oauth-authorization-server` (RFC 8414).
2. The client identifies itself with a Client ID Metadata Document (an https `client_id`) or
   registers with Dynamic Client Registration (`/register`, RFC 7591).
3. `/authorize` (PKCE S256 required) shows a consent page naming the client and its redirect URI.
4. On "Allow" you are sent to 42 to log in. 42 redirects to `/oauth/callback`; the server exchanges
   the code with the 42 client secret and reads `/v2/me`.
5. The client receives this server's own authorization code and exchanges it at `/token`.
   Access tokens live 1 hour, refresh tokens 30 days and rotate on every use.

The 42 tokens never leave the server (no token passthrough). The server refreshes them itself.

Only redirect URIs in `ALLOWED_REDIRECT_URIS` (plus loopback, unless disabled) are accepted, at
registration, for client metadata documents and again at `/authorize`, so a stranger's client cannot
receive codes even if someone is tricked into approving it.

Protections: per-client consent page (not frameable), a browser-binding cookie checked on the
consent POST and on the 42 callback (CSRF and login-injection), single-use codes, exact redirect
URI matching (any port for `http://localhost`), `resource` (RFC 8707) checking, `iss` in the
authorization response (RFC 9207), SSRF checks when fetching client metadata documents, and
tokens stored only as SHA-256 hashes.

## Tools

| Tool | 42 endpoint | Kind |
| --- | --- | --- |
| `get_me` | `GET /v2/me` (summary unless `full`) | read |
| `get_user` | `GET /v2/users/:user` | read |
| `list_projects_users` | `GET /v2/users/:user/projects_users` | read |
| `list_scale_teams` | `GET /v2/me/scale_teams[/as_corrector\|/as_corrected]` | read |
| `get_scale_team` | `GET /v2/scale_teams/:id` | read |
| `list_my_slots` | `GET /v2/me/slots` | read |
| `list_project_slots` | `GET /v2/projects/:project/slots` | read |
| `get_project` | `GET /v2/projects/:project` | read |
| `list_locations` | `GET /v2/users/:user/locations` | read |
| `list_campus_locations` | `GET /v2/campus/:id/locations?filter[active]=true` | read |
| `list_campus_events` | `GET /v2/campus/:id/events` | read |
| `list_my_events` | `GET /v2/users/:me/events` | read |
| `list_campus_exams` | `GET /v2/campus/:id/exams` | read |
| `list_coalitions` | `GET /v2/users/:user/coalitions` | read |
| `create_slot` | `POST /v2/slots` | write |
| `delete_slot` | `DELETE /v2/slots/:id` | write (destructive) |
| `subscribe_event` | `POST /v2/events_users` | write |
| `unsubscribe_event` | `DELETE /v2/events_users/:id` | write (destructive) |
| `register_exam` | `POST /v2/exams/:id/exams_users` | write |
| `unregister_exam` | `DELETE /v2/exams/:id/exams_users/:id` | write (destructive) |

Write tools carry MCP annotations (`readOnlyHint: false`, `destructiveHint`) so clients can ask
before calling them. One rate limiter (2 requests/second, 1200 requests/hour, the 42 defaults)
is shared by all users of the server.

## Setup

1. Create an application at <https://profile.intra.42.fr/oauth/applications/new>:
   - Redirect URI: `<PUBLIC_URL>/oauth/callback`
   - Scopes: `public`, `projects`, `profile` (or set `FT_SCOPES` to what you selected)
2. Put the server behind HTTPS at `PUBLIC_URL`, for example with
   [Tailscale Funnel](https://tailscale.com/kb/1223/funnel): `tailscale funnel --bg 8742`.
3. Run it:

```sh
export PUBLIC_URL=https://your-host.example   # no path, no trailing slash
# 42 credentials: systemd encrypted credentials, the keyring, or FT_UID / FT_SECRET (see below)
export FT_ALLOWED_LOGINS=yourlogin            # recommended: who may sign in
./ft-intra-mcp
```

   Check that the credentials can be found without starting the server:
   `./ft-intra-mcp --check-credentials` (prints only their lengths).

4. Connect a client to `<PUBLIC_URL>/mcp`:
   - claude.ai: Settings → Connectors → Add custom connector.
   - Claude Code: `claude mcp add --transport http 42-intra <PUBLIC_URL>/mcp`, then `/mcp` to sign in.

### Environment variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `PUBLIC_URL` | required | Public base URL (https; http only for localhost) |
| `FT_UID`, `FT_SECRET` | see below | 42 application credentials; when both are set they win |
| `FT_ALLOWED_LOGINS` | everyone | Comma-separated 42 logins allowed to sign in |
| `FT_SCOPES` | `public projects profile` | Scopes requested from 42 |
| `BIND` | `127.0.0.1:8742` | Listen address |
| `DATA_DIR` | `./data` | Where `store.json` (mode 0600) is kept |
| `ACCESS_TOKEN_TTL` / `REFRESH_TOKEN_TTL` | `3600` / `2592000` | Token lifetimes in seconds |
| `EXTRA_ALLOWED_HOSTS` | — | Extra `Host` values accepted on `/mcp` |
| `ALLOWED_REDIRECT_URIS` | claude.ai / claude.com connector callbacks | Comma-separated exact redirect URIs codes may be sent to |
| `ALLOW_LOOPBACK_REDIRECTS` | `true` | Also allow `http://localhost` / `127.0.0.1` / `[::1]` redirects (local clients such as Claude Code) |
| `RUST_LOG` | `info` | Log filter |

### Credentials

Looked up in this order:

1. `FT_UID` / `FT_SECRET` environment variables.
2. systemd credentials: files `ft_uid` / `ft_secret` in `$CREDENTIALS_DIRECTORY`. Recommended for an
   unattended service: keep them encrypted with `systemd-creds encrypt --user` and load them with
   `LoadCredentialEncrypted=`; see [`contrib/ft-intra-mcp.service`](contrib/ft-intra-mcp.service).
   The encrypted files are useless without the host key (`/var/lib/systemd/credential.secret`,
   root-only, or a TPM2) and are bound to your user.
3. The desktop keyring, described next.

When neither of the first two is available, the server reads them at startup from the desktop
keyring (gnome-keyring or another Secret Service provider) over the D-Bus session bus. It looks
for items labelled `42-uid` (also `42-apis-uid`, `42_uid`, `intra42_uid`) and `42-apis-secret`
(also `42-secret`, `42_secret`, `intra42_secret`). A locked collection is unlocked through the
keyring's prompt, so the keyring must be unlocked (or able to show its prompt) when the server
starts; it does not need to stay unlocked afterwards.

`DATA_DIR/store.json` holds your 42 tokens. Keep the directory private and back it up only to
private places.

## Build and test

```sh
cargo build --release
cargo test
scripts/smoke.sh target/release/ft-intra-mcp   # starts the binary and checks the HTTP endpoints
```

On a host without a C toolchain, `scripts/cargo-docker.sh` runs the same cargo commands in the
`rust:1` container (`scripts/cargo-docker.sh build --release`; output in `target-docker/`).
