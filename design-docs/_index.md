---
title: The content editor's broker
summary: A small stateless service that signs editors in through the gateway and commits their changes to a static site's repository in their own name, so that no editor needs a GitHub account.
status: live
contact: Eamonn Upperton
decided-by: Eamonn Upperton, for the department's data lab, with the owner of each site
weight: 8
lastmod: 2026-12-05
---

The broker is a shared service of Backbar, and any Backbar instance may run
it. Each static site that allows editing in the browser has a content editor at
`/admin`. The editor is Decap CMS, which normally expects every person to have
their own GitHub account and to commit from the browser with it. Most
editors have no GitHub account and will not have one. The broker, `cms-auth`, takes the place of those
accounts. It runs once on each server, at `cms-auth.` followed by the
server's domain, and serves every site on that server.

The broker does two jobs. It signs an editor in through the platform's
[sign-in gateway](../gateway/_index.md) and gives the editor's browser a
short-lived session token. It then passes the editor's changes on to GitHub
through one shared GitHub App, and records each change with the editor as its
author. The App's private key stays on the server, and no GitHub credential
ever reaches the browser.

The broker keeps no records. It has no database and writes nothing to disk,
so there is nothing of its own to back up.

## The pages

[Signing in and who may edit](signing-in.md) follows an editor from the
`/admin` page to a session token, and sets out how each site has its own
editors. [What it may do on GitHub](what-it-may-do-on-github.md) covers the
shared App, the limits on what the broker forwards, and how each change is
put in the editor's name. [What it keeps](what-it-keeps.md) lists the little
the broker holds in memory and in its logs. [How a change goes live](how-a-change-goes-live.md)
follows a saved page from the editor to the published site.

The [static site template](../site-template/_index.md) describes the sites
that use the editor, and the [site builder](../orchestrator/_index.md)
describes how a commit becomes a published site.
