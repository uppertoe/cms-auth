# cms-auth

A tiny, stateless **auth broker for a Git-based CMS** (Decap CMS and other
Netlify-CMS-protocol editors). It lets editors who have **no GitHub account**
sign in through an **authenticating reverse proxy** (gateway mode) and commit
through a **single shared GitHub App**, with each commit **authored as the
signed-in editor**. Gateway mode is the default and the one the servers run.
Signing in with an **OIDC provider** instead is optional, and is described
under "OIDC mode (optional)".

The GitHub App credential is minted and held **server-side** and never reaches
the browser.

## Why this exists

Decap's `github` backend normally makes each editor authenticate with their own
GitHub account and commits directly from the browser with that user's token. If
your editors don't (and won't) have GitHub accounts, that model doesn't work.

`cms-auth` replaces it with:

1. **Sign-in.** The CMS opens a popup at `/auth`. In gateway mode, the
   reverse proxy has already signed the editor in, and the broker reads the
   editor's email address and roles from the headers the proxy sets (see
   "Gateway mode"). In OIDC mode, the broker instead runs an OIDC
   authorization-code flow against your provider, reads the editor's email
   address and name from `userinfo`, and can require a group claim
   (`OIDC_EDITOR_GROUP`). Either way, the broker hands the CMS a signed,
   short-lived **session token**, not a GitHub credential.
2. **A commit proxy.** The CMS points its `api_root` at `/api`. The broker
   validates the session token, injects a **GitHub App installation token**
   (scoped to the one repository the request names, `contents:write`, ~1 h,
   cached for each repository), rewrites
   each commit's **author** to the editor (committer stays the bot), and forwards
   to `api.github.com`.

Decap's `github` backend is written for a per-user OAuth token, so the proxy also
presents the small **identity/access surface** an App installation token can't
produce natively (the same shape the `aws-cognito-github-proxy` backend relies on):

| Call | What the proxy does | Why |
| --- | --- | --- |
| `GET /user` | **synthesised** from the signed-in editor (not proxied) | installation tokens have no user; keeps the CMS's displayed identity == the stamped commit author |
| `GET /repos/{owner}/{repo}` | forwarded, then a `permissions` block **injected** with `admin`, `maintain`, `push`, `triage` and `pull` all set to true | `hasWriteAccess()` reads `permissions.push`, absent from an installation-token response; the block only answers the CMS's check and does not widen the token, which stays limited to `contents:write` on that one repository |
| `POST .../git/commits` | commit **author** set to the editor, committer to the bot | the "who edited" record, sourced from the sign-in |

The proxy forwards only the calls Decap's `github` backend makes with
`publish_mode: simple`, read from the backend's source at `decap-cms@3.14.1`
and listed in `decapAllowed` (`internal/relay/proxy.go`):

| Method | Path under `/repos/{owner}/{repo}` | Decap's use |
| --- | --- | --- |
| `GET` | the repository itself | `hasWriteAccess` |
| `GET` | `branches/{branch}` | `getDefaultBranch` |
| `GET` | `git/trees/{ref}:{folder}` | `listFiles`, `getFileSha` |
| `GET` | `git/blobs/{sha}` | `readFile` and the media library |
| `GET` | `commits?path=…&sha=…` | `readFileMetadata` (who changed a file last) |
| `POST` | `git/blobs`, `git/trees`, `git/commits` | `uploadBlob`, `createTree`, `createCommit` |
| `PATCH` | `git/refs/heads/{branch}` | `patchBranch` |

Every other call, including the Contents API, webhooks, collaborators,
GraphQL, and the editorial workflow's pull requests and labels, is refused
with 403 before it reaches GitHub. A site that turns on the editorial
workflow or open authoring needs this list widened first. The surface is
version-coupled to the `github` backend, so the CMS bundle is pinned and
the list and the three behaviours above are covered by tests. Before a Decap
upgrade, compare the backend's `API.ts` with the list.

One broker + one GitHub App serves any number of CMS sites: each site points its
config here and is added to `ALLOWED_ORIGINS` and `ALLOWED_REPOS`.

## Endpoints

| Route | Purpose |
| --- | --- |
| `GET /auth` | gateway mode: read the proxy's identity headers, mint session, postMessage handshake. OIDC mode: set state cookie, 302 to the OIDC provider |
| `GET /callback` | verify state, exchange code, read userinfo, mint session, postMessage handshake (OIDC mode only) |
| `/api/*` | validate session, inject App token, stamp author, proxy to GitHub |
| `GET /healthz` | liveness (`200 ok`) |

## Configuration (environment)

| Var | Required | Default | Notes |
| --- | --- | --- | --- |
| `BASE_URL` | ✅ | | public origin of this broker, e.g. `https://cms-auth.example.org`. Redirect URI is `${BASE_URL}/callback`. |
| `ALLOWED_ORIGINS` | ✅ | | comma-separated CMS admin origins (postMessage target **and** CORS allow-list) |
| `ALLOWED_REPOS` | ✅ | | comma-separated `owner/name` the proxy may touch; each installation token is scoped to one of these |
| `AUTH_MODE` | | `gateway` | `gateway` trusts an authenticating reverse proxy (see "Gateway mode"); `oidc` runs the optional OIDC flow |
| `GATEWAY_SECRET` | gateway | | 32+ characters; the proxy injects it as `X-Gateway-Secret`, and the identity headers are ignored without it |
| `TRUST_REMOTE_ROLES` | gateway | `false` | must be `true` in gateway mode, once the proxy strips a client-sent `Remote-Roles` |
| `REPO_ROLES` | gateway | | comma-separated `owner/name=role` entries giving each site its own editing role (see "Editors for each site"); every repository must be in `ALLOWED_REPOS` |
| `OIDC_ISSUER` | oidc | | issuer base, e.g. `https://sso.example.org` (endpoints via discovery) |
| `OIDC_CLIENT_ID` | oidc | | OIDC client id registered with the provider |
| `OIDC_CLIENT_SECRET` | oidc | | OIDC client secret (confidential client) |
| `OIDC_EDITOR_GROUP` | | | if set, the identity must carry this group claim, else login is refused |
| `OIDC_SCOPES` | | `openid profile email groups` | requested scopes |
| `GITHUB_APP_ID` | ✅ | | the shared GitHub App's id |
| `GITHUB_APP_INSTALLATION_ID` | ✅ | | the App's installation id on your repo(s) |
| `GITHUB_APP_PRIVATE_KEY_B64` | ✅* | | the App private key PEM, base64-encoded onto one line; the servers use this one, because it travels in the app's `.env` whatever uid the container runs as |
| `GITHUB_APP_PRIVATE_KEY_FILE` | ✅* | | path to the App private key PEM, mounted as a file |
| `GITHUB_APP_PRIVATE_KEY` | ✅* | | the PEM inline, on several lines (`*` provide exactly one of the three key settings) |
| `COMMITTER_NAME` | | `CMS Bot` | committer name stamped on commits |
| `COMMITTER_EMAIL` | ✅ | | committer email (e.g. the App bot's noreply address) |
| `SESSION_SECRET` | | random | HMAC key for the state cookie + session tokens; **set it** to survive restarts / run replicas |
| `SESSION_TTL` | | `12h` | session-token lifetime (an editing session; the GitHub token is re-minted server-side regardless) |
| `TRUST_FORWARDED` | | `true` | honour `X-Forwarded-For` for rate-limit identity. Safe only behind a proxy that **overwrites** XFF. Set `false` if exposed directly |
| `GITHUB_API_ROOT` | | `https://api.github.com` | upstream API base (override for GHES/tests) |
| `LISTEN_ADDR` | | `:8080` | |

Endpoint overrides `OIDC_AUTH_URL` / `OIDC_TOKEN_URL` / `OIDC_USERINFO_URL` skip
discovery (used in tests / providers without a discovery document).

`EDITOR_ROLE` and `EDITOR_GROUP` are no longer read. In gateway mode the
broker refuses to start if either is set, so that nobody is left believing
one of them still limits who edits; `REPO_ROLES` replaces both.

### Gateway mode

With `AUTH_MODE=gateway`, the broker runs behind an authenticating reverse
proxy that signs the editor in before `/auth` is reached. `/auth` then reads
`Remote-Email` and `Remote-Roles`, checks the roles against `REPO_ROLES`, and
completes the postMessage handshake at once; there is no `/callback`. The commit author's
name is built from the email address ("jane.citizen@…" becomes "Jane
Citizen"). The proxy must:

- gate `/auth` only, and leave `/api` to the session token (the CMS calls it
  cross-origin without the proxy's cookie);
- strip client-sent `Remote-*` headers and inject `X-Gateway-Secret`;
- be the only route to the broker.

Break-glass identities (`breakglass:…`) and anything that is not a plain
email address are refused.

The broker checks `X-Gateway-Secret` first, then the email, then the
editor's roles. The proxy must strip any client-sent `Remote-Roles` before
setting its own, as the gateway's guards do; `TRUST_REMOTE_ROLES=true`
records that it does, and gateway mode refuses to start without it.
`Remote-Groups` is not read.

### Editors for each site

Gateway mode requires `REPO_ROLES`, which gives each site its own editing
role:

```
REPO_ROLES=your-org/handbook-site=handbook,your-org/regional-site=regional
```

Each entry names a repository and the gateway role whose holders may commit
to it. A role may be listed against several repositories, and a repository
against several roles. The broker refuses to start if an entry is not in the
form `owner/name=role`, if the role is not a role name, if the repository is
not in `ALLOWED_REPOS`, or if `REPO_ROLES` is empty.

The broker admits an editor whose `Remote-Roles` holds at least one mapped
role, and the session token lists exactly the repositories those roles
allow. The proxy refuses any other repository. A request without
`Remote-Roles` is refused. A session token issued before `REPO_ROLES` was set carries no list, so
the proxy refuses it and the CMS asks the editor to sign in again. Removing
a repository from `REPO_ROLES` stops issued tokens reaching it straight away,
not at their expiry.

Declare the roles on the gateway's CMS app, and give each editor the role
for their site before the broker starts requiring it. The guard on `/auth`
should require the CMS app's `user` role, which the gateway grants to anyone
holding any of the app's roles.

## Wiring a CMS site to it

In the site's Decap config (`admin/config.yml`):

```yaml
backend:
  name: github
  repo: your-org/your-hugo-site
  branch: main
  base_url: https://cms-auth.example.org   # this broker (sign-in popup)
  api_root: https://cms-auth.example.org/api  # this broker (commit proxy)
```

Add that site's `admin/` origin to `ALLOWED_ORIGINS` and its repo to
`ALLOWED_REPOS`, and install the GitHub App on that repo.

## GitHub App setup (the shared "bot")

Create one GitHub App (org or user), **Repository permissions → Contents:
Read & write**, install it on each CMS repo, download the private key, and note
the **App ID** and **Installation ID**. There is no bot *user* and no PAT; the
private key stays on the host and the browser never sees a GitHub credential.

## Run

```sh
docker run --rm -p 8080:8080 \
  -e BASE_URL=https://cms-auth.example.org \
  -e ALLOWED_ORIGINS=https://handbook.example.org \
  -e ALLOWED_REPOS=your-org/your-hugo-site \
  -e AUTH_MODE=gateway -e GATEWAY_SECRET=… \
  -e TRUST_REMOTE_ROLES=true -e REPO_ROLES=your-org/your-hugo-site=editor \
  -e GITHUB_APP_ID=… -e GITHUB_APP_INSTALLATION_ID=… \
  -e GITHUB_APP_PRIVATE_KEY_B64=… \
  -e COMMITTER_EMAIL=bot@example.org \
  ghcr.io/uppertoe/cms-auth:latest
```

## OIDC mode (optional)

OIDC mode is for an organisation that has an OIDC provider and no gateway.
No server in the platform runs it, and whether it stays in the broker is an
open decision. To use it, set `AUTH_MODE=oidc`, leave out the gateway
settings, and set `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` and,
if only one group may edit, `OIDC_EDITOR_GROUP`. An OIDC editor can commit to
every repository in `ALLOWED_REPOS`, because the provider's claims do not
name sites; each request still carries a token for its one repository.

Image `HEALTHCHECK`: run the binary with `-healthcheck` (probes local `/healthz`).

Stdlib-only Go (no third-party modules); distroless/static image; the GitHub App
JWT is signed with `crypto/rsa`.
