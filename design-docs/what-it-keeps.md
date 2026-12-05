---
title: What it keeps
summary: The broker keeps no records; this page lists what it holds in memory, in its settings and in its logs.
weight: 3
lastmod: 2026-12-06
---

The broker is stateless. It has no database, and its container runs with a
read-only file system and writes nothing. A restart loses nothing that
matters, and the broker needs no backup.

| What | Where it is held | How long |
|---|---|---|
| The App's private key, the broker's signing key and the secret shared with Caddy | The server's encrypted settings, read at start | Until the owner changes them |
| A GitHub installation token for each site's repository | The broker's memory | About an hour, then a new one is issued |
| A count of recent sign-in attempts from each address | The broker's memory | Up to about a quarter of an hour after the last attempt; the broker allows thirty a minute from one address |
| Each editor's session token | The editor's browser, not the broker | Four hours on the data lab's servers |
| A line for each sign-in, naming the editor, and for each refusal, giving the reason | The container's log | As long as the server keeps container logs |

The session token is not a GitHub credential. It means something only to the
broker, and the broker checks its signature and expiry on every request. If
a token were copied from an editor's browser, it could change only the sites
that editor may edit, through the broker, until it expires.

The broker's signing key is set in the server's settings, so that tokens
survive a restart. A broker started without one makes up a random key, and
every editor must then sign in again after each restart.
