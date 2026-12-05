---
title: Signing in and who may edit
summary: How an editor is signed in through the gateway, how each site has its own editors, and how long an editing session lasts.
weight: 1
lastmod: 2026-12-06
---

## The path of a sign-in

```mermaid
sequenceDiagram
    participant E as Editor's browser
    participant C as Caddy
    participant G as Gateway
    participant B as Broker
    participant GH as GitHub
    E->>C: Opens the sign-in window at /auth
    C->>G: Does this person hold a CMS role?
    G-->>C: Yes, with these roles
    C->>B: /auth, with identity, roles and the shared secret
    B-->>E: A session token, passed to the /admin page
    E->>B: Saves a page, presenting the session token
    B->>GH: The same change, with the App's token and the editor as author
```

When an editor presses the sign-in button on a site's `/admin` page, the
content editor opens a small window at the broker's `/auth` address. Caddy,
the server's reverse proxy, asks the gateway about that request before the
broker sees it. If the editor has no gateway session, the gateway asks them
to sign in with their emailed code in the usual way. Caddy admits the request
only if the editor holds a role in the gateway's CMS app.

Caddy then passes the request to the broker with the editor's email address,
the roles they hold in the CMS app, and a shared secret that only Caddy and
the broker know. Caddy removes any copy of these headers that the browser
sent, and replaces any secret the browser sent with its own. The broker
trusts the identity only when the secret matches, so a request that reaches
the broker by any other path cannot claim to be anyone.

The broker accepts only a plain email address. It refuses a break-glass
session, which carries no person's address. Having admitted the editor, the broker builds the
author's name from the address, so that an address beginning
`jane.citizen` becomes Jane Citizen. It then signs a session token and
hands it to the `/admin` page that opened the window. The window passes the
token only to a site on the broker's list of allowed sites, so a page
elsewhere that opened the window receives nothing.

Only the `/auth` address sits behind the gateway. The content editor sends
its later requests to the broker from the site's own address, without the
gateway's cookie, so the broker checks those requests against the session
token instead.

## Who may edit which site

Each site has its own editing role in the gateway's CMS app. On one server,
for example, the roles are Handbook editor, Home page editor and Regional
editor. An administrator gives a person the role for the site they
edit on the CMS app's page in the gateway, as
[the gateway's pages](../gateway/_index.md) describe.

The broker holds a map from each site's repository to the role that may edit
it. When an editor signs in, the broker writes into the session token the
repositories that the editor's roles allow, and refuses the sign-in if the
editor holds none of the mapped roles. The broker then refuses any request
for a repository that is not in the token. An editor of the handbook
therefore cannot change the home page, even though one broker serves both.

The broker checks the map again on every request. If the owner removes a
site from the map, tokens already issued stop reaching that site at once.
The broker refuses to start without the map, if the map names a repository
it is not allowed to touch, or if it names a role in the wrong form.

## How long a session lasts

A session token lasts four hours on the data lab's servers. The broker's own
default is twelve hours, and each server sets the shorter time. When the
token expires, the content editor asks the editor to sign in again, which is
quick while their gateway session lasts.

The broker cannot end a single session early. Taking a person's role away
on the gateway stops them signing in again, but a token they already hold
keeps working until it expires. The only way to end every session at once is
to change the broker's signing key, which signs every editor out.

## The other way to sign in

The broker can also sign editors in through an OpenID Connect provider, which
it did before the platform had its own gateway. Gateway mode is the default,
and the data lab's servers run it. The OpenID Connect mode is optional and
remains in the code for other deployments; whether it stays is an open
decision.
